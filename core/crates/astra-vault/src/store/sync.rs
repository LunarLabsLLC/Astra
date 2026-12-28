use super::*;
use crate::commit::{Leaf, RekeyRecords, SealedRecord, verify_rekey};
use crate::merge::{pick_scalar, remote_hlc_accepted};
use crate::registry::RegistryTail;
use crate::store::rotation::{
    EpochRecovery, ExpectedRotationBlob, RotationSeals, open_rotation_blob,
};
use crate::{Envelope, Receipt, ReceiptVault, counter_drift};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Clone, Copy)]
pub enum SyncScope {
    Registration,
    Push(VaultId),
    Pull,
    Pairing,
}

pub struct EpochKeys<'a> {
    pub blob: &'a [u8],
    pub recovery_blob: Option<&'a [u8]>,
    pub device_key: Option<&'a dyn DeviceWrappingKey>,
    pub password: Option<RotationPassword<'a>>,
}

struct EpochInstall<'a> {
    user_key: SymmetricKey,
    keyring: Keyring,
    seals: RotationSeals<'a>,
    recovery_blob: Option<Vec<u8>>,
    recovery_public: Option<SealingPublicKey>,
}

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    registry: ByteBuf,
    vaults: Vec<CheckpointVault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry_head: Option<(u64, ByteArray<32>)>,
}

#[derive(Serialize, Deserialize)]
struct CheckpointVault {
    receipt: ByteBuf,
    vault: ByteArray<{ crate::ID_LEN }>,
    head: ByteBuf,
    records: Vec<CheckpointRecord>,
}

#[derive(Serialize, Deserialize)]
struct CheckpointRecord {
    item: ByteArray<{ crate::ID_LEN }>,
    version: u64,
    live: Option<(ByteBuf, ByteBuf)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRecord {
    pub item: ItemId,
    pub version: u64,
    pub state: SyncRecordState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRecordState {
    Live {
        envelope: Vec<u8>,
        wrapped_key: Vec<u8>,
    },
    Deleted,
}

impl SyncRecord {
    fn row(
        &self,
        vault: VaultId,
        envelope: &[u8],
        wrapped_key: &[u8],
    ) -> Result<db::RecordRow, VaultError> {
        Ok(db::RecordRow {
            vault,
            item: self.item,
            version: self.version,
            envelope: Envelope::from_cbor(envelope)?,
            wrapped_key: WrappedKey::from_cbor(wrapped_key)?,
        })
    }

    fn leaf(&self) -> Leaf {
        Leaf {
            item: self.item,
            version: self.version,
            live: match &self.state {
                SyncRecordState::Live {
                    envelope,
                    wrapped_key,
                } => Some((sha256(envelope), sha256(wrapped_key))),
                SyncRecordState::Deleted => None,
            },
        }
    }

    fn persist(&self, connection: &Connection, vault: VaultId) -> Result<(), VaultError> {
        match &self.state {
            SyncRecordState::Live {
                wrapped_key,
                envelope,
            } => db::put_sealed_record(
                connection,
                &RecordContext {
                    vault_id: vault,
                    item_id: self.item,
                    item_version: self.version,
                },
                wrapped_key,
                envelope,
            ),
            SyncRecordState::Deleted => {
                db::put_sync_tombstone(connection, vault, self.item, self.version)
            }
        }
    }
}

#[derive(Clone)]
struct SyncVault {
    head: Commit,
    records: BTreeMap<ItemId, SyncRecord>,
}

#[derive(Clone)]
pub struct SyncState {
    registry: Registry,
    entries: Vec<Vec<u8>>,
    vaults: BTreeMap<VaultId, SyncVault>,
    device: DeviceId,
    lineage: BTreeSet<DeviceId>,
    checkpoint: Option<Hash>,
    registry_receipt: Option<Receipt>,
    receipts: BTreeMap<VaultId, Receipt>,
    received: BTreeMap<VaultId, Vec<Commit>>,
}

impl VaultStore {
    pub fn sync_state(&self) -> Result<SyncState, VaultError> {
        self.sync_ready()?;
        if !self.is_synced() || !self.recovery_displayed {
            self.require_confirmed_recovery_key()?;
        }
        if db::slot(&self.connection, PENDING_EPOCH_SLOT)?.is_some()
            || db::slot(&self.connection, PENDING_REVOKE_SLOT)?.is_some()
        {
            return Err(VaultError::RotationRequired);
        }
        self.sync_snapshot()
    }

    pub(super) fn sync_snapshot(&self) -> Result<SyncState, VaultError> {
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let tx = self.connection.unchecked_transaction()?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        let mut vaults: BTreeMap<_, _> = self
            .vaults
            .iter()
            .map(|(id, state)| {
                (
                    *id,
                    SyncVault {
                        head: state.head.clone(),
                        records: BTreeMap::new(),
                    },
                )
            })
            .collect();
        for row in db::records(&tx)? {
            let vault = vaults.get_mut(&row.vault).ok_or(VaultError::Tampered)?;
            vault.records.insert(
                row.item,
                SyncRecord {
                    item: row.item,
                    version: row.version,
                    state: SyncRecordState::Live {
                        envelope: row.envelope.to_cbor(),
                        wrapped_key: row.wrapped_key.to_cbor(),
                    },
                },
            );
        }
        for (id, item, version) in db::tombstones(&tx)? {
            let vault = vaults.get_mut(&id).ok_or(VaultError::Tampered)?;
            if vault
                .records
                .insert(
                    item,
                    SyncRecord {
                        item,
                        version,
                        state: SyncRecordState::Deleted,
                    },
                )
                .is_some()
            {
                return Err(VaultError::Tampered);
            }
        }
        for (id, vault) in &vaults {
            if vault.head.header().kind == VaultKind::Organisation {
                return Err(VaultError::OrganisationVault);
            }
            verify_records(
                *id,
                &vault.head,
                vault.records.values().map(SyncRecord::leaf),
            )?;
        }
        let entries = db::registry(&tx)?;
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        if registry.head() != self.registry.head() {
            return Err(VaultError::Tampered);
        }
        tx.commit()?;
        let lineage = device_lineage(&entries, self.device)?;
        Ok(SyncState {
            registry,
            entries,
            vaults,
            device: self.device,
            lineage,
            checkpoint: None,
            registry_receipt: None,
            receipts: BTreeMap::new(),
            received: BTreeMap::new(),
        })
    }

    pub fn prepare_server_pin(
        &self,
        url: &str,
        receipt_key: VerifyingKey,
    ) -> Result<SyncState, VaultError> {
        let mut state = self.sync_state()?;
        if state.server_pin().is_some() {
            return Err(VaultError::InvalidField);
        }
        let mut registry = state.registry.clone();
        let entry = registry.append(
            EntryKind::Server {
                url: url.to_owned(),
                receipt_key,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        self.check_current()?;
        state.registry = registry;
        state.entries.push(entry);
        Ok(state)
    }

    pub fn prepare_pairing(
        &self,
        state: &mut SyncState,
        device: DeviceId,
        dsk: VerifyingKey,
        dek: SealingPublicKey,
        credential: Unlock<'_>,
    ) -> Result<SymmetricKey, VaultError> {
        let local = self.sync_state()?;
        if local.registry_head() != state.registry_head()
            || local.account() != state.account()
            || local.device() != state.device()
            || state
                .registry_receipt()
                .is_none_or(|receipt| receipt.registry != state.registry_head())
            || state.server_pin().is_none()
        {
            return Err(VaultError::Stale);
        }
        let opened = self.reauthenticated(credential)?;
        let mut registry = state.registry.clone();
        let entry = registry.append(
            EntryKind::AddDevice {
                device,
                key: dsk,
                encryption: Some(dek),
                via: Via::Pairing,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        if !registry.within_cap() {
            return Err(VaultError::TooLarge);
        }
        self.check_current()?;
        state.registry = registry;
        state.entries.push(entry);
        Ok(opened.user_key)
    }

    pub fn pairing_recovery_blob(&self) -> Result<Option<Vec<u8>>, VaultError> {
        self.check_current()?;
        db::slot(&self.connection, RECOVERY_SLOT)
    }

    pub fn sync_signer(&self) -> Result<SyncSigner<'_>, VaultError> {
        self.check_current()?;
        if self.read_only.is_some()
            || self.registry.is_local()
            || self.registry.active(self.device) != Some(self.signer.verifying_key())
        {
            return Err(VaultError::UnknownSigner);
        }
        Ok(SyncSigner {
            server: self.registry.server(),
            account: self.registry.account(),
            device: self.device,
            key: &self.signer,
            connection: &self.connection,
        })
    }

    pub fn own_commit_with_counter(
        &self,
        vault: VaultId,
        after: u64,
        counter: u64,
    ) -> Result<Option<(u64, Hash)>, VaultError> {
        self.check_current()?;
        let Some(state) = self.vaults.get(&vault) else {
            return Ok(None);
        };
        let head = state.head.header().seq;
        for bytes in db::commits(&self.connection, vault)? {
            let commit = Commit::from_cbor(&bytes)?;
            let header = commit.header();
            if header.seq > after
                && header.seq <= head
                && header.device == self.device
                && header.counters.get(&self.device) == Some(&counter)
            {
                return Ok(Some((header.seq, commit.hash())));
            }
        }
        Ok(None)
    }
}

impl VaultStore {
    pub(super) fn signer_for<'a>(
        &'a self,
        device: DeviceId,
        key: &'a SigningKey,
    ) -> SyncSigner<'a> {
        SyncSigner {
            server: self.registry.server(),
            account: self.registry.account(),
            device,
            key,
            connection: &self.connection,
        }
    }
}

pub struct SyncSigner<'a> {
    server: &'a str,
    account: AccountId,
    device: DeviceId,
    key: &'a SigningKey,
    connection: &'a Connection,
}

impl SyncSigner<'_> {
    pub fn first_upload_history(
        &self,
        vault: VaultId,
        head: &[u8],
    ) -> Result<Vec<Vec<u8>>, VaultError> {
        let mut commits = db::commits(self.connection, vault)?;
        if commits.pop().as_deref() != Some(head) {
            return Err(VaultError::Stale);
        }
        Ok(commits)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn sign_proof(
        &self,
        server: &str,
        account: AccountId,
        device: DeviceId,
        body: &[u8],
    ) -> Result<astra_crypto::Signature, VaultError> {
        if self.server != server || self.account != account || self.device != device {
            return Err(VaultError::UnknownSigner);
        }
        Ok(self.key.sign(&[b"astra/v1/request-proof", body].concat()))
    }
}

impl SyncState {
    pub fn server_pin(&self) -> Option<(&str, VerifyingKey)> {
        Some((self.registry.server(), self.registry.receipt_key()?))
    }

    pub fn account(&self) -> AccountId {
        self.registry.account()
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    pub fn epoch(&self) -> u64 {
        self.registry.epoch()
    }

    pub fn verify_pairing_registry(
        entries: Vec<Vec<u8>>,
        pin: (u64, Hash),
        account: AccountId,
        identity: (DeviceId, VerifyingKey, SealingPublicKey),
        approver: VerifyingKey,
        epoch: u64,
        user_key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        let (device, dsk, dek) = identity;
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        let last = RegistryEntry::from_cbor(entries.last().ok_or(VaultError::NotFound)?)?;
        if registry.head().0 < pin.0 {
            return Err(VaultError::Rollback);
        }
        if registry.head().0 != pin.0 {
            return Err(VaultError::Stale);
        }
        if registry.head().1 != pin.1 {
            return Err(VaultError::Fork);
        }
        if registry.account() != account
            || registry.epoch() != epoch
            || last.kind
                != (EntryKind::AddDevice {
                    device,
                    key: dsk,
                    encryption: Some(dek),
                    via: Via::Pairing,
                })
            || !matches!(last.signer, Signer::Device(signer) if registry.active(signer) == Some(approver))
            || registry
                .vaults()
                .values()
                .any(|kind| *kind == VaultKind::Organisation)
        {
            return Err(VaultError::Tampered);
        }
        if registry
            .user_key_id()
            .is_some_and(|id| id != user_key.user_key_id())
        {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            user_key,
            account,
            epoch,
            registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        check_account_keys(&registry, &keyring)?;
        Ok(Self {
            registry,
            entries,
            vaults: BTreeMap::new(),
            device,
            lineage: BTreeSet::from([device]),
            checkpoint: None,
            registry_receipt: None,
            receipts: BTreeMap::new(),
            received: BTreeMap::new(),
        })
    }

    pub fn registry_entry_hash(&self, seq: u64) -> Option<Hash> {
        let bytes = self.entries.get(usize::try_from(seq).ok()?)?;
        Some(RegistryEntry::from_cbor(bytes).ok()?.hash())
    }

    pub fn registry_head(&self) -> (u64, Hash) {
        self.registry.head()
    }

    pub fn device_key(&self, device: DeviceId) -> Option<VerifyingKey> {
        self.registry.active(device)
    }

    pub fn registry_tail(&self) -> RegistryTail {
        RegistryTail(self.registry.clone())
    }

    pub fn registry_entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    pub fn vault_ids(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.registry.vaults().keys().copied()
    }

    pub fn vault_head(&self, vault: VaultId) -> Option<(u64, Hash, u64)> {
        let head = &self.vaults.get(&vault)?.head;
        Some((
            head.header().seq,
            head.hash(),
            head.header()
                .counters
                .get(&self.device)
                .copied()
                .unwrap_or(0),
        ))
    }

    pub fn vault_snapshot(&self, vault: VaultId) -> Option<(Vec<u8>, Vec<SyncRecord>)> {
        let state = self.vaults.get(&vault)?;
        Some((
            state.head.to_cbor(),
            state.records.values().cloned().collect(),
        ))
    }

    pub fn receive_registry(&mut self, entries: &[Vec<u8>]) -> Result<(), VaultError> {
        let decoded = entries
            .iter()
            .map(|entry| RegistryEntry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let last_epoch = decoded
            .iter()
            .rposition(|entry| matches!(entry.kind, EntryKind::Epoch { .. }));
        if decoded.iter().enumerate().any(|(index, entry)| {
            !matches!(
                entry.kind,
                EntryKind::VaultAdd { .. }
                    | EntryKind::VaultDelete { .. }
                    | EntryKind::AddDevice { .. }
                    | EntryKind::ReplaceDevice { .. }
                    | EntryKind::RevokeDevice { .. }
                    | EntryKind::Epoch { .. }
            ) && !(matches!(
                entry.kind,
                EntryKind::SetRecovery { recovery: Some(_) } | EntryKind::Keyring { .. }
            ) && last_epoch.is_some_and(|epoch| index < epoch))
        }) {
            return Err(VaultError::UnsupportedVersion);
        }
        let counters = self
            .vaults
            .iter()
            .map(|(id, vault)| (*id, vault.head.header().counters.clone()))
            .collect();
        let mut registry = self.registry.clone();
        registry.receive(&decoded, &counters)?;
        if registry.active(self.device).is_none() {
            return Err(VaultError::DeviceRevoked);
        }
        if registry
            .vaults()
            .values()
            .any(|kind| *kind == VaultKind::Organisation)
        {
            return Err(VaultError::OrganisationVault);
        }
        self.vaults
            .retain(|id, _| registry.vaults().contains_key(id));
        self.registry = registry;
        self.entries.extend_from_slice(entries);
        self.received.retain(|id, _| self.vaults.contains_key(id));
        Ok(())
    }

    pub fn install_pairing(
        self,
        path: &Path,
        protection: Protection<'_>,
        anchor: Option<Arc<dyn FreshnessAnchor>>,
        keys: (SymmetricKey, SigningKey, SymmetricKey),
        recovery_blob: Option<&[u8]>,
    ) -> Result<VaultStore, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let (user_key, signer, encryption) = keys;
        let identity = Identity {
            device: self.device,
            signer,
            encryption,
        };
        if self.registry.active(self.device) != Some(identity.signer.verifying_key())
            || !self
                .registry
                .encryption_key(self.device)
                .is_some_and(|key| key.belongs_to(&identity.encryption))
            || !self.vault_ids().eq(self.receipts.keys().copied())
            || !self.vault_ids().eq(self.received.keys().copied())
        {
            return Err(VaultError::Tampered);
        }
        let store = StoreId(crate::envelope::random_id()?);
        let mut slots = vec![
            Change::Slot(STORE_SLOT, store_to_cbor(store)),
            Change::Slot(IDENTITY_SLOT, StoredIdentity::to_cbor(self.device)),
            Change::Slot(SYNC_SLOT, self.encode_checkpoint()?),
        ];
        let unlock = match protection {
            Protection::Device(key) => {
                slots.push(device_slot(key, store, identity.parts(), &user_key)?);
                Unlock::Device(key)
            }
            Protection::Password(password, profile) => {
                crate::keys::require_strength(password)?;
                let (slot, identity_key) = PasswordSlot::seal_deriving(
                    password,
                    profile,
                    PasswordTarget::UserKey,
                    &user_key,
                )?;
                slots.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                slots.push(password_identity_slot(
                    &identity_key,
                    store,
                    identity.parts(),
                )?);
                Unlock::Password(password)
            }
        };
        let keyring = Keyring::open(
            &user_key,
            self.account(),
            self.epoch(),
            self.registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        let recovery_public = keyring.recovery.as_ref().map(|public| public.seal.clone());
        if recovery_public.is_some() != recovery_blob.is_some() {
            return Err(VaultError::Tampered);
        }
        check_recovery(
            &self.registry,
            &keyring,
            recovery_public.clone(),
            recovery_blob,
            None,
        )?;
        let wrapping = user_key.derive(Purpose::KeyWrap);
        if let (Some(public), Some(blob)) = (recovery_public.as_ref(), recovery_blob) {
            slots.push(Change::Slot(RECOVERY_SLOT, blob.to_vec()));
            for (name, context) in [
                (RECOVERY_PUBLIC_SLOT, WrapContext::RecoveryPublicKey),
                (RECOVERY_DISPLAYED_SLOT, WrapContext::RecoveryKeyDisplayed),
            ] {
                let sealed = WrappedKey::seal_bytes(&wrapping, &context, &public.fingerprint())?;
                slots.push(Change::Slot(name, sealed.to_cbor()));
            }
        }
        if let Some(auth) = keyring.backup_auth() {
            let sealed = WrappedKey::seal_bytes(&wrapping, &WrapContext::BackupAuth, &auth)?;
            slots.push(Change::Slot(BACKUP_AUTH_SLOT, sealed.to_cbor()));
        }

        let temporary = path.with_file_name(format!(
            ".astra-pairing-{:032x}",
            u128::from_be_bytes(store.0)
        ));
        let (mut connection, _file) = db::create(&temporary)?;
        let tx = connection.transaction()?;
        for change in slots {
            if let Change::Slot(name, bytes) = change {
                db::put_slot(&tx, name, &bytes)?;
            }
        }
        for (seq, entry) in self.entries.iter().enumerate() {
            db::put_registry(&tx, seq as u64, entry)?;
        }
        let mut vaults = BTreeMap::new();
        for (id, vault) in &self.vaults {
            vaults.insert(*id, (vault.head.header().seq, vault.head.hash()));
            for commit in &self.received[id] {
                db::put_commit(&tx, *id, commit.header().seq, &commit.to_cbor())?;
            }
            for record in vault.records.values() {
                record.persist(&tx, *id)?;
            }
        }
        let mut account = AccountState {
            account: self.account(),
            generation: 1,
            epoch: self.epoch(),
            registry: self.registry_head(),
            vaults,
            slots: slot_digests(&tx)?,
            stale: BTreeSet::new(),
            password_reentry: false,
            restored: BTreeMap::new(),
            server: String::new(),
            receipt_key: None,
        };
        account.adopt_server(&self.registry);
        db::put_slot(&tx, ACCOUNT_SLOT, &account.seal(&user_key, store)?)?;
        db::put_authenticated_time(
            &tx,
            self.registry_receipt
                .as_ref()
                .ok_or(VaultError::NotFound)?
                .time,
        )?;
        tx.commit()?;
        drop(connection);
        let mut opened = VaultStore::unlock(&temporary, unlock)?;
        opened.sync_checkpoint()?;
        opened.anchor = anchor;
        opened.reconcile_anchor()?;
        std::fs::hard_link(&temporary, path).map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => VaultError::AlreadyExists,
            _ => VaultError::Storage,
        })?;
        match db::open(path) {
            Ok(connection) => {
                opened.connection = connection;
                Ok(opened)
            }
            Err(error) => {
                db::remove(path);
                Err(error)
            }
        }
    }

    pub fn check_history(
        &self,
        vault: VaultId,
        buffered: &[Vec<u8>],
        page: &[Vec<u8>],
        pinned: Option<u64>,
    ) -> Result<(), VaultError> {
        let mut previous = match buffered.last() {
            Some(bytes) => Some(Commit::from_cbor(bytes)?),
            None => self.vaults.get(&vault).map(|state| state.head.clone()),
        };
        for bytes in page {
            let commit = Commit::from_cbor(bytes)?;
            if commit.header().vault != vault {
                return Err(VaultError::InvalidField);
            }
            match &previous {
                Some(previous) => commit.check_follows(previous)?,
                None => commit.check_genesis()?,
            }
            if pinned.is_none_or(|pinned| commit.header().seq > pinned) {
                verify_signer(&self.registry, &commit)?;
            }
            previous = Some(commit);
        }
        Ok(())
    }

    pub fn receive_pairing_snapshot(
        &mut self,
        vault: VaultId,
        pin: (u64, Hash),
        history: &[Vec<u8>],
        records: Vec<SyncRecord>,
        receipt: Receipt,
    ) -> Result<(), VaultError> {
        self.verify_receipt(&receipt)?;
        if self.vaults.contains_key(&vault) || receipt.registry != self.registry_head() {
            return Err(VaultError::Stale);
        }
        let commits = history
            .iter()
            .map(|entry| Commit::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let expected = receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .ok_or(VaultError::NotFound)?;
        if expected.seq < pin.0 {
            return Err(VaultError::Rollback);
        }
        let first = commits.first().ok_or(VaultError::Rollback)?;
        if commits
            .get(usize::try_from(pin.0).map_err(|_| VaultError::InvalidField)?)
            .ok_or(VaultError::Rollback)?
            .hash()
            != pin.1
        {
            return Err(VaultError::Fork);
        }
        let (_, head) = verify_chain(
            &self.registry,
            &commits,
            (0, first.hash()),
            (expected.seq, expected.hash),
        )?;
        let header = head.header();
        if header.vault != vault
            || self.registry.vaults().get(&vault) != Some(&header.kind)
            || header.epoch != self.registry.epoch()
            || expected.counter != 0
            || header.counters.contains_key(&self.device)
        {
            return Err(VaultError::InvalidField);
        }
        for commit in &commits {
            let h = commit.header();
            let cited = self
                .entries
                .get(usize::try_from(h.registry.0).map_err(|_| VaultError::InvalidField)?)
                .ok_or(VaultError::Rollback)?;
            if RegistryEntry::from_cbor(cited)?.epoch != h.epoch {
                return Err(VaultError::Tampered);
            }
        }
        let mut received = BTreeMap::new();
        for record in records {
            if received.insert(record.item, record).is_some() {
                return Err(VaultError::Tampered);
            }
        }
        verify_records(vault, head, received.values().map(SyncRecord::leaf))?;
        self.vaults.insert(
            vault,
            SyncVault {
                head: head.clone(),
                records: received,
            },
        );
        self.received.insert(vault, commits);
        if self
            .registry_receipt
            .as_ref()
            .is_none_or(|old| (old.registry.0, old.time) <= (receipt.registry.0, receipt.time))
        {
            self.registry_receipt = Some(receipt.clone());
        }
        self.receipts.insert(vault, receipt);
        Ok(())
    }

    pub fn receive_vault(
        &mut self,
        vault: VaultId,
        commits: &[Vec<u8>],
        records: Vec<SyncRecord>,
    ) -> Result<(), VaultError> {
        self.receive_vault_with_pins(vault, commits, records, &[])
    }

    pub fn receive_vault_with_pins(
        &mut self,
        vault: VaultId,
        commits: &[Vec<u8>],
        records: Vec<SyncRecord>,
        pins: &[ReceiptVault],
    ) -> Result<(), VaultError> {
        if commits.is_empty() {
            return Err(VaultError::Rollback);
        }
        let kind = self
            .registry
            .vaults()
            .get(&vault)
            .ok_or(VaultError::NotFound)?;
        let commits = commits
            .iter()
            .map(|commit| Commit::from_cbor(commit))
            .collect::<Result<Vec<_>, _>>()?;
        let previous = self.vaults.get(&vault);
        let mut head = previous.map(|state| &state.head);
        let mut leaves: BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|state| state.records.values())
            .map(|record| (record.item, record.leaf()))
            .collect();
        let mut changed = BTreeSet::new();
        let mut unsealed = BTreeSet::new();
        for commit in &commits {
            let header = commit.header();
            let epoch = head.map_or(header.epoch, |head| head.header().epoch);
            let expected = if header.rekey {
                head.and(epoch.checked_add(1))
            } else {
                Some(epoch)
            };
            if header.vault != vault
                || header.kind != *kind
                || Some(header.epoch) != expected
                || header.epoch > self.registry.epoch()
                || (header.rekey && !header.changes.is_empty())
            {
                return Err(VaultError::InvalidField);
            }
            if let Some(previous) = head {
                commit.check_follows(previous)?;
            } else {
                commit.check_genesis()?;
            }
            let cited = self
                .entries
                .get(usize::try_from(header.registry.0).map_err(|_| VaultError::InvalidField)?)
                .ok_or(VaultError::Rollback)?;
            if RegistryEntry::from_cbor(cited)?.epoch != header.epoch {
                return Err(VaultError::Tampered);
            }
            verify_signer(&self.registry, commit)?;
            if header.rekey {
                unsealed.extend(leaves.keys().copied());
                changed.extend(leaves.keys().copied());
            }
            for pin in pins.iter().filter(|pin| pin.seq == header.seq) {
                if pin.hash != commit.hash() {
                    return Err(VaultError::Fork);
                }
                if header.counters.get(&self.device).copied().unwrap_or(0) != pin.counter {
                    return Err(VaultError::Tampered);
                }
            }
            for change in &header.changes {
                let before = leaves.get(&change.item);
                let version = before.map_or(0, |leaf| leaf.version);
                if change.base != version
                    || change.version <= version
                    || (before.is_none() && change.put.is_none())
                {
                    return Err(VaultError::Rollback);
                }
                leaves.insert(
                    change.item,
                    Leaf {
                        item: change.item,
                        version: change.version,
                        live: change.put,
                    },
                );
                changed.insert(change.item);
                unsealed.remove(&change.item);
            }
            if unsealed.is_empty() && !header.rekey {
                verify_records(vault, commit, leaves.values().copied())?;
            }
            head = Some(commit);
        }
        let head = head.ok_or(VaultError::Rollback)?;
        if previous.is_none() && head.header().epoch != self.registry.epoch() {
            return Err(VaultError::Tampered);
        }
        let mut received = BTreeMap::new();
        for record in records {
            let leaf = record.leaf();
            let expected = leaves.get(&record.item).copied();
            let matches = if unsealed.remove(&record.item) {
                expected.is_some_and(|expected| {
                    expected.version == leaf.version
                        && expected.live.is_some() == leaf.live.is_some()
                })
            } else {
                expected == Some(leaf)
            };
            if !changed.remove(&record.item) || !matches {
                return Err(VaultError::Tampered);
            }
            leaves.insert(record.item, leaf);
            received.insert(record.item, record);
        }
        if !changed.is_empty() || !unsealed.is_empty() {
            return Err(VaultError::Tampered);
        }
        verify_records(vault, head, leaves.values().copied())?;
        let mut records = previous
            .map(|state| state.records.clone())
            .unwrap_or_default();
        records.append(&mut received);
        self.vaults.insert(
            vault,
            SyncVault {
                head: head.clone(),
                records,
            },
        );
        self.received.entry(vault).or_default().extend(commits);
        Ok(())
    }
}

fn device_lineage(entries: &[Vec<u8>], device: DeviceId) -> Result<BTreeSet<DeviceId>, VaultError> {
    let mut lineage = BTreeSet::from([device]);
    for entry in entries.iter().rev() {
        if let EntryKind::ReplaceDevice { old, new, .. } = RegistryEntry::from_cbor(entry)?.kind
            && lineage.contains(&new)
        {
            lineage.insert(old);
        }
    }
    Ok(lineage)
}

fn verify_records(
    vault: VaultId,
    commit: &Commit,
    leaves: impl Iterator<Item = Leaf>,
) -> Result<(), VaultError> {
    let leaves: Vec<_> = leaves.collect();
    if commit.header().records
        != (
            leaves.len() as u64,
            record_set_digest(vault, commit.header().epoch, &leaves),
        )
    {
        return Err(VaultError::Tampered);
    }
    Ok(())
}

impl SyncState {
    pub(super) fn adopt_registry_receipt(
        &mut self,
        receipt: &[u8],
        head: (u64, Hash),
        full_registry: &Registry,
        devices: [DeviceId; 2],
    ) -> Result<Vec<u8>, VaultError> {
        let receipt = Receipt::from_cbor(receipt)?;
        let (url, key) = self.server_pin().ok_or(VaultError::InvalidField)?;
        receipt.verify_for_pin(url, &key, self.account())?;
        if !devices.contains(&receipt.device) {
            return Err(VaultError::UnknownSigner);
        }
        if receipt.registry != full_registry.head() {
            return Err(VaultError::Stale);
        }
        let latest = self
            .registry_receipt
            .iter()
            .chain(self.receipts.values())
            .map(|receipt| receipt.time)
            .max();
        if latest.is_some_and(|time| receipt.time < time) {
            return Err(VaultError::Rollback);
        }
        let moved = receipt.registry != head;
        if moved {
            if receipt.registry.0 <= head.0 {
                return Err(VaultError::Stale);
            }
            for vault in &receipt.vaults {
                if !full_registry.vaults().contains_key(&vault.vault) {
                    return Err(VaultError::NotFound);
                }
                if let Some(local) = self.vaults.get(&vault.vault) {
                    let local_head = &local.head;
                    let counter = local_head
                        .header()
                        .counters
                        .get(&receipt.device)
                        .copied()
                        .unwrap_or(0);
                    if vault.seq < local_head.header().seq
                        || (vault.seq == local_head.header().seq && vault.hash != local_head.hash())
                        || counter_drift(counter, vault.counter).is_some()
                    {
                        return Err(VaultError::Rollback);
                    }
                } else if counter_drift(0, vault.counter).is_some() {
                    return Err(VaultError::Rollback);
                }
            }
            for id in self.vaults.keys() {
                if full_registry.vaults().contains_key(id)
                    && !receipt.vaults.iter().any(|head| head.vault == *id)
                {
                    return Err(VaultError::Rollback);
                }
            }
        } else {
            for vault in &receipt.vaults {
                self.check_receipt_head(vault.vault, &receipt)?;
            }
        }
        self.registry_receipt = Some(receipt);
        self.encode_checkpoint_with(moved.then_some((head.0, ByteArray::new(head.1))))
    }

    pub fn commits_include_rekey(commits: &[Vec<u8>]) -> Result<bool, VaultError> {
        for commit in commits {
            if Commit::from_cbor(commit)?.header().rekey {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn is_rekey_head(&self, vault: VaultId) -> bool {
        self.vaults
            .get(&vault)
            .is_some_and(|state| state.head.header().rekey)
    }

    pub fn stage_first_upload(&mut self, local: &Self, vault: VaultId) -> Result<(), VaultError> {
        if self.registry_head() != local.registry_head() || self.receipts.contains_key(&vault) {
            return Err(VaultError::Stale);
        }
        let snapshot = local.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        self.vaults.insert(vault, snapshot.clone());
        Ok(())
    }

    pub fn registry_receipt(&self) -> Option<&Receipt> {
        self.registry_receipt.as_ref()
    }

    pub fn receipt(&self, vault: VaultId) -> Option<&Receipt> {
        self.receipts.get(&vault)
    }

    fn verify_receipt(&self, receipt: &Receipt) -> Result<(), VaultError> {
        self.verify_stored_receipt(receipt)?;
        if receipt.device != self.device {
            return Err(VaultError::UnknownSigner);
        }
        Ok(())
    }

    fn verify_stored_receipt(&self, receipt: &Receipt) -> Result<(), VaultError> {
        let (url, key) = self.server_pin().ok_or(VaultError::InvalidField)?;
        receipt.verify_for_pin(url, &key, self.account())?;
        if !self.lineage.contains(&receipt.device) {
            return Err(VaultError::UnknownSigner);
        }
        Ok(())
    }

    fn check_receipt_head(&self, vault: VaultId, receipt: &Receipt) -> Result<(), VaultError> {
        let expected = receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .ok_or(VaultError::NotFound)?;
        let head = &self.vaults.get(&vault).ok_or(VaultError::NotFound)?.head;
        let counter = head
            .header()
            .counters
            .get(&receipt.device)
            .copied()
            .unwrap_or(0);
        if (head.header().seq, head.hash()) != (expected.seq, expected.hash)
            || counter_drift(counter, expected.counter).is_some()
        {
            return Err(VaultError::Rollback);
        }
        Ok(())
    }

    fn encode_checkpoint(&self) -> Result<Vec<u8>, VaultError> {
        self.encode_checkpoint_with(None)
    }

    fn encode_checkpoint_with(
        &self,
        registry_head: Option<(u64, ByteArray<32>)>,
    ) -> Result<Vec<u8>, VaultError> {
        let registry = self.registry_receipt.as_ref().ok_or(VaultError::NotFound)?;
        let vaults = self
            .receipts
            .iter()
            .map(|(id, receipt)| {
                let vault = self.vaults.get(id).ok_or(VaultError::NotFound)?;
                Ok(CheckpointVault {
                    receipt: ByteBuf::from(receipt.to_cbor()),
                    vault: ByteArray::new(id.0),
                    head: ByteBuf::from(vault.head.to_cbor()),
                    records: vault
                        .records
                        .values()
                        .map(|record| CheckpointRecord {
                            item: ByteArray::new(record.item.0),
                            version: record.version,
                            live: match &record.state {
                                SyncRecordState::Live {
                                    envelope,
                                    wrapped_key,
                                } => Some((
                                    ByteBuf::from(envelope.clone()),
                                    ByteBuf::from(wrapped_key.clone()),
                                )),
                                SyncRecordState::Deleted => None,
                            },
                        })
                        .collect(),
                })
            })
            .collect::<Result<Vec<_>, VaultError>>()?;
        Ok(encode(&Checkpoint {
            registry: ByteBuf::from(registry.to_cbor()),
            vaults,
            registry_head,
        }))
    }
}

impl VaultStore {
    pub fn sync_checkpoint(&self) -> Result<SyncState, VaultError> {
        if !self.is_synced() || !self.recovery_displayed {
            self.require_confirmed_recovery_key()?;
        }
        self.read_sync_checkpoint(self.sync_snapshot()?)
    }

    pub fn rekey_unsent(&self) -> Result<bool, VaultError> {
        self.rekey_unsent_in(&self.connection)
    }

    pub(super) fn rekey_unsent_in(
        &self,
        connection: &rusqlite::Connection,
    ) -> Result<bool, VaultError> {
        if !self.is_synced() || !self.vaults.values().any(|state| state.head.header().rekey) {
            return Ok(false);
        }
        let bytes = db::slot(connection, SYNC_SLOT)?;
        if bytes.as_deref().map(sha256).as_ref() != self.account.slots.get(SYNC_SLOT) {
            return Err(VaultError::Tampered);
        }
        let Some(bytes) = bytes else {
            return Ok(false);
        };
        let checkpoint: Checkpoint = crate::cbor::decode_canonical(&bytes, bytes.len())?;
        for acknowledged in checkpoint.vaults {
            let Some(local) = self.vaults.get(&VaultId(acknowledged.vault.into_array())) else {
                continue;
            };
            if local.head.header().rekey
                && Commit::from_cbor(&acknowledged.head)?.hash() != local.head.hash()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn read_sync_checkpoint(
        &self,
        mut state: SyncState,
    ) -> Result<SyncState, VaultError> {
        let bytes = db::slot(&self.connection, SYNC_SLOT)?;
        if bytes.as_deref().map(sha256).as_ref() != self.account.slots.get(SYNC_SLOT) {
            return Err(VaultError::Tampered);
        }
        let Some(bytes) = bytes else {
            return Ok(state);
        };
        state.checkpoint = Some(sha256(&bytes));
        let checkpoint: Checkpoint = crate::cbor::decode_canonical(&bytes, bytes.len())?;
        let registry = Receipt::from_cbor(&checkpoint.registry)?;
        state.verify_stored_receipt(&registry)?;
        let expected_head = match checkpoint.registry_head {
            Some((seq, hash)) => {
                if registry.registry.0 <= seq {
                    return Err(VaultError::Rollback);
                }
                (seq, hash.into_array())
            }
            None => registry.registry,
        };
        let count =
            usize::try_from(next_position(expected_head.0)?).map_err(|_| VaultError::Rollback)?;
        if count > state.entries.len() {
            return Err(VaultError::Rollback);
        }
        state.entries.truncate(count);
        state.registry = Registry::from_entries(state.entries.iter().map(Vec::as_slice))?;
        if state.registry_head() != expected_head {
            return Err(VaultError::Rollback);
        }
        state.registry_receipt = Some(registry);
        state
            .vaults
            .retain(|id, _| state.registry.vaults().contains_key(id));
        for vault in checkpoint.vaults {
            let id = VaultId(vault.vault.into_array());
            let receipt = Receipt::from_cbor(&vault.receipt)?;
            state.verify_stored_receipt(&receipt)?;
            let head = Commit::from_cbor(&vault.head)?;
            if head.header().vault != id
                || state.registry.vaults().get(&id) != Some(&head.header().kind)
            {
                return Err(VaultError::Tampered);
            }
            let mut records = BTreeMap::new();
            for record in vault.records {
                let item = ItemId(record.item.into_array());
                let record = SyncRecord {
                    item,
                    version: record.version,
                    state: match record.live {
                        Some((envelope, wrapped_key)) => SyncRecordState::Live {
                            envelope: envelope.into_vec(),
                            wrapped_key: wrapped_key.into_vec(),
                        },
                        None => SyncRecordState::Deleted,
                    },
                };
                if records.insert(item, record).is_some() {
                    return Err(VaultError::Tampered);
                }
            }
            verify_records(id, &head, records.values().map(SyncRecord::leaf))?;
            state.vaults.insert(id, SyncVault { head, records });
            state.check_receipt_head(id, &receipt)?;
            if state.receipts.insert(id, receipt).is_some() {
                return Err(VaultError::Tampered);
            }
        }
        self.check_current()?;
        Ok(state)
    }

    pub fn persist_sync(
        &mut self,
        state: &mut SyncState,
        receipt_bytes: &[u8],
        scope: SyncScope,
    ) -> Result<(), VaultError> {
        self.persist_sync_with(state, receipt_bytes, scope, None)
    }

    pub fn persist_sync_epoch(
        &mut self,
        state: &mut SyncState,
        receipt_bytes: &[u8],
        keys: &EpochKeys<'_>,
    ) -> Result<(), VaultError> {
        self.persist_sync_with(state, receipt_bytes, SyncScope::Pull, Some(keys))
    }

    pub fn return_to_local_only(&mut self) -> Result<(), VaultError> {
        const CHUNK_SIZE: usize = 500;
        if let Some(error) = self.read_only {
            return Err(error);
        }
        if self.registry.active(self.device) != Some(self.signer.verifying_key()) {
            return Err(VaultError::UnknownSigner);
        }
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        self.publish_anchor()?;
        check_outbox_index(&tx, &self.account.slots, self.legacy_outbox.as_ref())?;
        if db::slot(&tx, DEVICE_SLOT)?.is_none() && db::slot(&tx, PASSWORD_SLOT)?.is_none() {
            return Err(VaultError::NotEnrolled);
        }
        let new_account = AccountId(crate::envelope::random_id()?);
        let mut keyring = Keyring::generate(None)?;
        let personal = self.registry.personal();
        let encryption =
            SealingKey::from_seed_for_suite(Suite::SEALING, &self.encryption)?.public_key();
        let (mut registry, mut entries) = new_registry(
            new_account,
            &self.user_key,
            &keyring,
            (self.device, &self.signer),
            encryption,
            personal,
            None,
        )?;
        for (&vault_id, state) in &self.vaults {
            if vault_id != personal {
                entries.push(registry.append(
                    EntryKind::VaultAdd {
                        vault: vault_id,
                        kind: state.vault.kind(),
                    },
                    Signer::Device(self.device),
                    &[&self.signer],
                )?);
            }
        }
        let mut recovery_slots = Vec::new();
        let mut recovery_public = None;
        if self.recovery_public.is_some() {
            let recovery_key = RecoveryKey::generate()?;
            let (changes, recovery_keyring, public) = self.recovery_changes(
                &mut registry,
                &keyring,
                &recovery_key,
                false,
                true,
                Suite::SEALING,
            )?;
            for change in changes {
                match change {
                    Change::Registry(entry) => entries.push(entry),
                    Change::Slot(slot, data) => recovery_slots.push((slot, data)),
                    _ => return Err(VaultError::Tampered),
                }
            }
            keyring = recovery_keyring;
            recovery_public = Some(public);
        }
        let mut vault_leaves = BTreeMap::new();
        for &vault_id in self.vaults.keys() {
            vault_leaves.insert(vault_id, db::record_leaves(&tx, vault_id)?);
        }
        db::clear_for_local_reset(&tx)?;
        for (seq, entry) in (0u64..).zip(&entries) {
            db::put_registry(&tx, seq, entry)?;
        }
        let mut new_heads = BTreeMap::new();
        let mut vault_pins = BTreeMap::new();
        for (&vault_id, state) in &self.vaults {
            let leaves = vault_leaves.remove(&vault_id).unwrap_or_default();
            let wrapped_vault_key = WrappedKey::wrap(
                &self.user_key.derive(Purpose::KeyWrap),
                &WrapContext::VaultKey { vault: vault_id },
                &state.key,
            )?;
            let min_suite = state.head.header().min_suite.max(Suite::One.id());
            let chunks: Vec<&[(ItemId, u64, Hash, Hash)]> = if leaves.is_empty() {
                vec![&[][..]]
            } else {
                leaves.chunks(CHUNK_SIZE).collect()
            };
            let mut accumulated = Vec::with_capacity(leaves.len());
            let mut previous: Option<Commit> = None;
            for chunk in chunks {
                let mut header = CommitHeader::after(
                    previous.as_ref(),
                    vault_id,
                    state.vault.kind(),
                    self.device,
                )?;
                header.registry = registry.head();
                header.epoch = registry.epoch();
                header.min_suite = min_suite;
                header.argon2 = self.argon2;
                if previous.is_none() {
                    header.vault_key = Some(wrapped_vault_key);
                }
                header.hlc = self.next_hlc()?;
                let mut changes = Vec::with_capacity(chunk.len());
                for &(item, version, env_hash, key_hash) in chunk {
                    let hlc = self.next_hlc()?;
                    changes.push(RecordChange {
                        item,
                        version,
                        base: 0,
                        hlc,
                        put: Some((env_hash, key_hash)),
                    });
                    accumulated.push(Leaf {
                        item,
                        version,
                        live: Some((env_hash, key_hash)),
                    });
                }
                header.changes = changes;
                header.records = (
                    accumulated.len() as u64,
                    record_set_digest(vault_id, header.epoch, &accumulated),
                );
                let commit = Commit::seal(&self.signer, header, &state.key, &state.vault)?;
                match &previous {
                    Some(prev) => commit.check_follows(prev)?,
                    None => commit.check_genesis()?,
                }
                verify_signer(&registry, &commit)?;
                db::put_commit(&tx, vault_id, commit.header().seq, &commit.to_cbor())?;
                previous = Some(commit);
            }
            let head = previous.ok_or(VaultError::NotFound)?;
            vault_pins.insert(vault_id, (head.header().seq, head.hash()));
            new_heads.insert(vault_id, head);
        }
        for slot in [
            SYNC_SLOT,
            OUTGOING_EPOCH_SLOT,
            ROTATION_BLOBS_SLOT,
            PENDING_EPOCH_SLOT,
            PENDING_REVOKE_SLOT,
            RECOVERY_SLOT,
            RECOVERY_PUBLIC_SLOT,
            BACKUP_AUTH_SLOT,
            RECOVERY_DISPLAYED_SLOT,
            RECOVERY_PENDING_SLOT,
        ] {
            db::delete_slot(&tx, slot)?;
        }
        for (slot, data) in &recovery_slots {
            db::put_slot(&tx, slot, data)?;
        }
        let account = AccountState {
            account: new_account,
            generation: next_position(self.account.generation)?,
            epoch: registry.epoch(),
            registry: registry.head(),
            vaults: vault_pins,
            slots: slot_digests(&tx)?,
            stale: BTreeSet::new(),
            password_reentry: self.account.password_reentry,
            restored: self.account.restored.clone(),
            server: crate::registry::LOCAL_SERVER.to_owned(),
            receipt_key: None,
        };
        let sealed = account.seal(&self.user_key, self.store)?;
        db::put_slot(&tx, ACCOUNT_SLOT, &sealed)?;
        self.note_anchor_intent(account.generation, &sealed)?;
        tx.commit()?;
        self.revision = self.revision.wrapping_add(1);
        self.registry = registry;
        self.pending.clear();
        self.enrolment_until = None;
        self.keyring = keyring;
        self.account = account;
        self.account_slot = Some(sealed);
        self.recovery_public = recovery_public;
        self.recovery_displayed = false;
        for (vault_id, head) in new_heads {
            if let Some(state) = self.vaults.get_mut(&vault_id) {
                state.head = head;
                state.tombstones.clear();
            }
        }
        self.outbox.clear();
        self.outbox_sizes.clear();
        self.legacy_outbox = None;
        self.authenticated_ms = None;
        let _ = self.publish_anchor();
        Ok(())
    }

    fn persist_sync_with(
        &mut self,
        state: &mut SyncState,
        receipt_bytes: &[u8],
        scope: SyncScope,
        keys: Option<&EpochKeys<'_>>,
    ) -> Result<(), VaultError> {
        let local = self.sync_state()?;
        let base = self.read_sync_checkpoint(local.clone())?;
        let registration_pin = matches!(scope, SyncScope::Registration)
            && base.server_pin().is_none()
            && state.server_pin().is_some();
        if state.checkpoint != base.checkpoint
            || state.account() != base.account()
            || state.device != base.device
            || (!registration_pin && state.server_pin() != base.server_pin())
            || local.registry_head() != base.registry_head()
            || !state.entries.starts_with(&base.entries)
        {
            return Err(VaultError::Stale);
        }
        let receipt = Receipt::from_cbor(receipt_bytes)?;
        state.verify_receipt(&receipt)?;
        let previous_time = base
            .registry_receipt
            .iter()
            .chain(base.receipts.values())
            .map(|receipt| receipt.time)
            .max();
        if previous_time.is_some_and(|time| receipt.time < time)
            || state.registry_head() != receipt.registry
        {
            return Err(VaultError::Rollback);
        }
        if let Some(previous) = &base.registry_receipt {
            let (seq, hash) = previous.registry;
            if receipt.registry.0 < seq
                || (receipt.registry.0 == seq && receipt.registry.1 != hash)
                || (receipt.registry.0 > seq && state.registry_entry_hash(seq) != Some(hash))
            {
                return Err(VaultError::Rollback);
            }
        }
        for head in &receipt.vaults {
            state.check_receipt_head(head.vault, &receipt)?;
        }
        let mut next = state.clone();
        let mut acknowledged = BTreeSet::new();
        match scope {
            SyncScope::Registration => {
                if base.registry_receipt.is_some() || !receipt.vaults.is_empty() {
                    return Err(VaultError::InvalidField);
                }
                if registration_pin {
                    if state.entries.len() != base.entries.len() + 1
                        || !matches!(
                            RegistryEntry::from_cbor(
                                state.entries.last().ok_or(VaultError::Stale)?
                            )?
                            .kind,
                            EntryKind::Server { .. }
                        )
                    {
                        return Err(VaultError::Stale);
                    }
                } else if state.registry_head() != local.registry_head() {
                    return Err(VaultError::InvalidField);
                }
            }
            SyncScope::Push(vault) => {
                if base.registry_receipt.is_none()
                    || state.registry_head() != local.registry_head()
                    || state.vault_head(vault) != local.vault_head(vault)
                {
                    return Err(VaultError::Stale);
                }
                state.check_receipt_head(vault, &receipt)?;
                if receipt.vaults.iter().any(|head| {
                    head.vault != vault
                        && base.vault_head(head.vault) != state.vault_head(head.vault)
                }) {
                    return Err(VaultError::Stale);
                }
                next.receipts.insert(vault, receipt.clone());
                acknowledged.insert(vault);
            }
            SyncScope::Pairing => {
                if base.registry_receipt.is_none()
                    || state.entries.len() != base.entries.len() + 1
                    || !matches!(
                        RegistryEntry::from_cbor(state.entries.last().ok_or(VaultError::Stale)?)?
                            .kind,
                        EntryKind::AddDevice {
                            via: Via::Pairing,
                            ..
                        }
                    )
                    || !state.vault_ids().eq(base.vault_ids())
                    || state
                        .vault_ids()
                        .any(|vault| state.vault_head(vault) != base.vault_head(vault))
                {
                    return Err(VaultError::Stale);
                }
            }
            SyncScope::Pull => {
                if base.registry_receipt.is_none()
                    || !state
                        .vault_ids()
                        .eq(receipt.vaults.iter().map(|head| head.vault))
                {
                    return Err(VaultError::InvalidField);
                }
                next.receipts
                    .retain(|vault, _| state.vault_head(*vault).is_some());
                for head in &receipt.vaults {
                    let vault = head.vault;
                    if base.receipt(vault).is_none()
                        || base.vault_head(vault) != state.vault_head(vault)
                    {
                        next.receipts.insert(vault, receipt.clone());
                    }
                    if local.vault_head(vault) == state.vault_head(vault) {
                        acknowledged.insert(vault);
                    }
                }
            }
        }
        next.registry_receipt = Some(receipt.clone());
        let bytes = next.encode_checkpoint()?;
        if matches!(scope, SyncScope::Pull) && !self.has_master_password()? {
            self.argon2 = super::strongest_argon2(
                self.argon2,
                state.vaults.values().map(|vault| &vault.head),
            );
        }
        let mut install = self.epoch_install(&base, state, scope, keys)?;
        if let Some(install) = install.as_mut() {
            std::mem::swap(&mut self.user_key, &mut install.user_key);
        }
        let clock = self.clock.get();
        if let Err(error) = self.write_sync(
            (&base, &local),
            state,
            scope,
            &acknowledged,
            (&bytes, receipt.time),
            install.as_ref(),
        ) {
            self.clock.set(clock);
            if let Some(install) = install.as_mut() {
                std::mem::swap(&mut self.user_key, &mut install.user_key);
            }
            return Err(error);
        }
        if let Some(install) = install {
            self.keyring = install.keyring;
            self.recovery_public = install.recovery_public;
        }
        next.checkpoint = Some(sha256(&bytes));
        next.received.clear();
        *state = next;
        self.publish_anchor()
    }
}

impl VaultStore {
    fn epoch_install<'a>(
        &self,
        base: &SyncState,
        next: &SyncState,
        scope: SyncScope,
        keys: Option<&EpochKeys<'a>>,
    ) -> Result<Option<EpochInstall<'a>>, VaultError> {
        let registry = &next.registry;
        if registry.epoch() == base.registry.epoch() {
            return Ok(None);
        }
        self.require_confirmed_recovery_key()?;
        if !matches!(scope, SyncScope::Pull) {
            return Err(VaultError::InvalidField);
        }
        if next
            .vaults
            .values()
            .any(|vault| vault.head.header().epoch != registry.epoch())
        {
            return Err(VaultError::RekeyPending);
        }
        let keys = keys.ok_or(VaultError::KeyUpdateRequired)?;
        if registry.recovery().is_some() && keys.recovery_blob.is_none() {
            return Err(VaultError::RekeyPending);
        }
        let epoch_entry = next.entries[base.entries.len()..]
            .iter()
            .rev()
            .map(|entry| RegistryEntry::from_cbor(entry))
            .find(|entry| {
                entry
                    .as_ref()
                    .map_or(true, |entry| matches!(entry.kind, EntryKind::Epoch { .. }))
            })
            .transpose()?;
        let Some(RegistryEntry {
            kind: EntryKind::Epoch {
                user_key, sealed, ..
            },
            ..
        }) = epoch_entry
        else {
            return Err(VaultError::InvalidField);
        };
        let suite = registry
            .encryption_key(self.device)
            .ok_or(VaultError::KeyUpdateRequired)?
            .suite();
        let opened = open_rotation_blob(
            &SealingKey::from_seed_for_suite(suite, &self.encryption)?,
            keys.blob,
            &ExpectedRotationBlob {
                account: registry.account(),
                epoch: registry.epoch(),
                device: self.device,
                blob_hash: sealed
                    .get(&self.device)
                    .copied()
                    .ok_or(VaultError::KeyUpdateRequired)?,
                user_key_id: user_key,
            },
        )?;
        let keyring = Keyring::open(
            &opened,
            registry.account(),
            registry.epoch(),
            registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|_| VaultError::Tampered)?;
        check_account_keys(registry, &keyring)?;
        let replaced =
            registry.recovery().map(|info| info.id) != base.registry.recovery().map(|info| info.id);
        let recovery_public = if replaced {
            keyring.recovery.as_ref().map(|public| public.seal.clone())
        } else {
            self.recovery_public.clone()
        };
        check_recovery(
            registry,
            &keyring,
            recovery_public.clone(),
            keys.recovery_blob,
            None,
        )?;
        let seals = self.rotation_seals(&Rotation {
            recovery: RotationRecovery::None,
            device_key: keys.device_key,
            password: keys.password,
        })?;
        Ok(Some(EpochInstall {
            user_key: opened,
            keyring,
            seals,
            recovery_blob: keys.recovery_blob.map(<[u8]>::to_vec),
            recovery_public,
        }))
    }

    fn write_epoch_install(
        &self,
        install: &EpochInstall<'_>,
        account: &mut AccountState,
        epoch: u64,
    ) -> Result<(), VaultError> {
        account.password_reentry = install.seals.password_missing()
            && (account.password_reentry || db::slot(&self.connection, PASSWORD_SLOT)?.is_some());
        account.epoch = epoch;
        self.write_epoch_slots(
            &install.seals,
            self.parts(),
            &self.user_key,
            EpochRecovery {
                blob: install.recovery_blob.clone(),
                public: install.recovery_public.clone(),
                displayed: self.recovery_displayed,
                backup_auth: install.keyring.backup_auth(),
            },
        )
    }
}

fn check_rekeyed(
    id: VaultId,
    before: (&SyncVault, &SymmetricKey),
    after: (&SyncVault, &SymmetricKey),
    commits: &[Commit],
) -> Result<(), VaultError> {
    let touched: BTreeSet<ItemId> = commits
        .iter()
        .filter(|commit| !commit.header().rekey)
        .flat_map(|commit| commit.header().changes.iter().map(|change| change.item))
        .collect();
    let side =
        |vault: &SyncVault| -> Result<(Vec<SealedRecord>, BTreeMap<ItemId, u64>), VaultError> {
            let mut records = Vec::new();
            let mut tombstones = BTreeMap::new();
            for record in vault
                .records
                .values()
                .filter(|record| !touched.contains(&record.item))
            {
                match &record.state {
                    SyncRecordState::Live {
                        envelope,
                        wrapped_key,
                    } => records.push(SealedRecord {
                        item: record.item,
                        version: record.version,
                        wrapped_key: WrappedKey::from_cbor(wrapped_key)?,
                        envelope: Envelope::from_cbor(envelope)?,
                    }),
                    SyncRecordState::Deleted => {
                        tombstones.insert(record.item, record.version);
                    }
                }
            }
            Ok((records, tombstones))
        };
    let (old_records, old_tombstones) = side(before.0)?;
    let (new_records, new_tombstones) = side(after.0)?;
    let old_meta = before.0.head.open_meta(before.1)?;
    let new_meta = if commits.last().is_some_and(|commit| commit.header().rekey) {
        after.0.head.open_meta(after.1)?
    } else {
        before.0.head.open_meta(before.1)?
    };
    verify_rekey(
        id,
        RekeyRecords {
            key: before.1,
            records: &old_records,
            tombstones: &old_tombstones,
        },
        RekeyRecords {
            key: after.1,
            records: &new_records,
            tombstones: &new_tombstones,
        },
        &old_meta,
        &new_meta,
        before.0.head.header().min_suite,
    )
}

struct RebasedVault {
    changes: Vec<Change>,
    merged: BTreeMap<ItemId, Presence>,
    remote_entries: BTreeMap<ItemId, LiveEntry>,
}

struct SyncInstall {
    base: Option<u64>,
    remote: VaultState,
    changes: Vec<Change>,
    merged: BTreeMap<ItemId, Presence>,
    remote_entries: BTreeMap<ItemId, LiveEntry>,
}

impl VaultStore {
    fn write_sync(
        &mut self,
        (base, local): (&SyncState, &SyncState),
        next: &SyncState,
        scope: SyncScope,
        acknowledged: &BTreeSet<VaultId>,
        checkpoint: (&[u8], u64),
        install: Option<&EpochInstall<'_>>,
    ) -> Result<(), VaultError> {
        let (bytes, authenticated) = checkpoint;
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        self.publish_anchor()?;
        check_outbox_index(&tx, &self.account.slots, self.legacy_outbox.as_ref())?;
        let mut account = self.account.clone();
        let mut installs = BTreeMap::new();
        let mut removed = BTreeSet::new();
        let mut changes = Vec::new();
        let mut staged = Staged::default();
        let mut sizes = BTreeMap::new();
        if matches!(scope, SyncScope::Pull | SyncScope::Pairing)
            || (matches!(scope, SyncScope::Registration) && next.entries.len() > base.entries.len())
        {
            let registry_entries = &next.entries[base.entries.len()..];
            let registry = self.received_registry(&tx, registry_entries)?;
            if registry.head() != next.registry_head() {
                return Err(VaultError::Tampered);
            }
            for (seq, entry) in (next_position(base.registry_head().0)?..).zip(registry_entries) {
                db::put_registry(&tx, seq, entry)?;
            }
            account.registry = registry.head();
            account.adopt_server(&registry);
        }
        if matches!(scope, SyncScope::Pull) {
            for id in base.vault_ids().filter(|id| !next.vaults.contains_key(id)) {
                if base.receipt(id).is_none() || local.vault_head(id) != base.vault_head(id) {
                    return Err(VaultError::Stale);
                }
                let state = self.vaults.get(&id).ok_or(VaultError::NotFound)?;
                db::delete_vault(&tx, id, state.entries.len() + state.folders.len())?;
                db::clear_outbox(&tx, id)?;
                account.vaults.remove(&id);
                account.restored.retain(|_, target| *target != id);
                removed.insert(id);
            }
            for id in next.vault_ids() {
                let base_head = base.vault_head(id);
                let local_head = local.vault_head(id);
                let next_head = next.vault_head(id).ok_or(VaultError::NotFound)?;
                let commits = next.received.get(&id).map_or(&[][..], Vec::as_slice);
                if base_head.is_some()
                    && base.receipt(id).is_none()
                    && local_head != Some(next_head)
                {
                    return Err(VaultError::Stale);
                }
                if base_head != Some(next_head) {
                    let first = commits.first().ok_or(VaultError::Rollback)?;
                    if let Some(previous) = base.vaults.get(&id) {
                        first.check_follows(&previous.head)?;
                    } else {
                        first.check_genesis()?;
                    }
                }
                if local_head == Some(next_head)
                    || (base_head == Some(next_head)
                        && local_head.is_some_and(|head| head.0 <= next_head.0.saturating_add(1)))
                {
                    continue;
                }
                let vault = &next.vaults[&id];
                let SyncInstall {
                    base: pin,
                    remote,
                    changes: edits,
                    merged,
                    remote_entries,
                } = self.prepare_sync_install(id, base, local, vault, commits, authenticated)?;
                db::replace_sync_rows(&tx, id, pin)?;
                for commit in commits {
                    db::put_commit(&tx, id, commit.header().seq, &commit.to_cbor())?;
                    self.observe_hlc(commit.header().hlc);
                    for change in &commit.header().changes {
                        self.observe_hlc(change.hlc);
                    }
                }
                for record in vault.records.values() {
                    record.persist(&tx, id)?;
                }
                db::clear_outbox(&tx, id)?;
                let mut remote = remote;
                if !edits.is_empty() {
                    let old_vault = self.vaults.insert(id, remote);
                    let old_outbox = self.outbox.remove(&id);
                    let result = (|| {
                        for edit in &edits {
                            self.write(&tx, edit, &mut staged)?;
                        }
                        let commit = self.commit(&tx, &next.registry, &mut staged, id)?;
                        if let Some(outbox) = staged.outbox.get_mut(&id) {
                            for (item, local) in merged {
                                if let Some(delta) = outbox.items.get_mut(&item) {
                                    if let Presence::Live(live) = &local
                                        && let Presence::Live(written) = &mut delta.local
                                    {
                                        written.clock = live.clock;
                                    }
                                    delta.base = remote_entries.get(&item).cloned();
                                }
                            }
                        }
                        db::put_commit(&tx, id, commit.header().seq, &commit.to_cbor())?;
                        staged.heads.insert(id, commit);
                        Ok::<(), VaultError>(())
                    })();
                    remote = self.vaults.remove(&id).expect("installed remote vault");
                    if let Some(old) = old_vault {
                        self.vaults.insert(id, old);
                    }
                    if let Some(old) = old_outbox {
                        self.outbox.insert(id, old);
                    }
                    result?;
                }
                let head = staged.heads.get(&id).unwrap_or(&remote.head);
                account.vaults.insert(id, (head.header().seq, head.hash()));
                installs.insert(id, remote);
                changes.extend(edits);
            }
            sizes = self.persist_outbox(&tx, &staged, true)?;
        }
        if let Some(install) = install {
            self.write_epoch_install(install, &mut account, next.registry.epoch())?;
        }
        for id in acknowledged {
            db::clear_outbox(&tx, *id)?;
        }
        db::put_slot(&tx, SYNC_SLOT, bytes)?;
        db::put_authenticated_time(&tx, authenticated)?;
        account.generation = next_position(account.generation)?;
        account.slots = slot_digests(&tx)?;
        let sealed = account.seal(&self.user_key, self.store)?;
        db::put_slot(&tx, ACCOUNT_SLOT, &sealed)?;
        self.note_anchor_intent(account.generation, &sealed)?;
        tx.commit()?;
        self.account = account;
        self.account_slot = Some(sealed);
        self.authenticated_ms = Some(authenticated);
        self.registry = next.registry.clone();
        self.enrolment_until = None;
        self.revision = self.revision.wrapping_add(1);
        for id in removed {
            self.vaults.remove(&id);
            self.outbox.remove(&id);
        }
        for id in acknowledged.iter().chain(installs.keys()) {
            self.outbox.remove(id);
        }
        self.outbox_sizes
            .retain(|id, _| self.outbox.contains_key(id));
        self.outbox_sizes.extend(sizes);
        self.legacy_outbox = None;
        self.vaults.extend(installs);
        self.absorb(changes, staged);
        Ok(())
    }

    fn prepare_sync_install(
        &self,
        id: VaultId,
        base: &SyncState,
        local: &SyncState,
        vault: &SyncVault,
        commits: &[Commit],
        authenticated: u64,
    ) -> Result<SyncInstall, VaultError> {
        let previous = self.vaults.get(&id);
        let history = db::commits(&self.connection, id)?
            .iter()
            .map(|bytes| Commit::from_cbor(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let base_head = base.vaults.get(&id).map(|vault| &vault.head);
        let prefix = match base_head {
            Some(head) => {
                let count = usize::try_from(next_position(head.header().seq)?)
                    .map_err(|_| VaultError::Rollback)?;
                let prefix = history.get(..count).ok_or(VaultError::Rollback)?;
                let pin = (head.header().seq, head.hash());
                verify_chain(&base.registry, prefix, pin, pin)?;
                prefix
            }
            None => &[],
        };
        let key = prefix
            .iter()
            .chain(commits)
            .rev()
            .find_map(|commit| commit.header().vault_key)
            .ok_or(VaultError::NotFound)?
            .unwrap(
                &self.user_key.derive(Purpose::KeyWrap),
                &WrapContext::VaultKey { vault: id },
            )?;
        let mut remote = VaultState {
            vault: vault.head.open_meta(&key)?,
            key,
            head: vault.head.clone(),
            folders: BTreeMap::new(),
            entries: BTreeMap::new(),
            tombstones: BTreeMap::new(),
        };
        for record in vault.records.values() {
            match &record.state {
                SyncRecordState::Live {
                    envelope,
                    wrapped_key,
                } => remote.open_record(&record.row(id, envelope, wrapped_key)?)?,
                SyncRecordState::Deleted => {
                    remote.tombstones.insert(record.item, record.version);
                }
            }
        }
        if let (Some(pinned), Some(previous)) = (base.vaults.get(&id), previous)
            && commits.iter().any(|commit| commit.header().rekey)
        {
            check_rekeyed(id, (pinned, &previous.key), (vault, &remote.key), commits)?;
        }
        let Some(pinned) = base.vaults.get(&id) else {
            return Ok(SyncInstall {
                base: None,
                remote,
                changes: Vec::new(),
                merged: BTreeMap::new(),
                remote_entries: BTreeMap::new(),
            });
        };
        let mut changes = Vec::new();
        let mut merged = BTreeMap::new();
        let mut remote_entries = BTreeMap::new();
        let pin = pinned.head.header().seq;
        let local = &local.vaults[&id];
        if local.head != pinned.head {
            let previous = previous.ok_or(VaultError::NotFound)?;
            let unsent = &history[prefix.len()..];
            let landed = commits
                .iter()
                .zip(unsent)
                .take_while(|(incoming, held)| incoming.hash() == held.hash())
                .count();
            if commits[landed..]
                .iter()
                .any(|commit| commit.header().device == self.device)
            {
                return Err(VaultError::Stale);
            }
            if landed < unsent.len() {
                let rebased = self.rebase_sync_vault(
                    (pinned, local, vault),
                    (previous, &remote),
                    RebaseHistory {
                        local: &history,
                        prefix,
                        remote: commits,
                    },
                    authenticated,
                )?;
                changes = rebased.changes;
                merged = rebased.merged;
                remote_entries = rebased.remote_entries;
            }
        }
        Ok(SyncInstall {
            base: Some(pin),
            remote,
            changes,
            merged,
            remote_entries,
        })
    }
}

struct RebaseHistory<'a> {
    local: &'a [Commit],
    prefix: &'a [Commit],
    remote: &'a [Commit],
}

impl VaultStore {
    fn rebase_sync_vault(
        &self,
        snapshots: (&SyncVault, &SyncVault, &SyncVault),
        opened: (&VaultState, &VaultState),
        history: RebaseHistory<'_>,
        authenticated: u64,
    ) -> Result<RebasedVault, VaultError> {
        let (base, local, remote) = snapshots;
        let (previous, target) = opened;
        let id = target.head.header().vault;
        let mut changes = Vec::new();
        let mut folders: BTreeSet<_> = target.folders.keys().copied().collect();
        let mut outbox = self.outbox.get(&id).cloned().unwrap_or_default();
        outbox
            .items
            .retain(|item, _| base.records.get(item) != local.records.get(item));
        let mut local_clocks = BTreeMap::new();
        for commit in history.local {
            for change in &commit.header().changes {
                local_clocks.insert(change.item, change.hlc);
            }
        }
        let mut remote_suffix_clocks = BTreeMap::new();
        for commit in history.remote {
            for change in &commit.header().changes {
                remote_suffix_clocks.insert(change.item, change.hlc);
            }
        }
        let remote_rekeyed = history.remote.iter().any(|commit| commit.header().rekey);
        for (item, record) in &local.records {
            let before = base.records.get(item);
            if before == Some(record)
                || remote.records.get(item) == Some(record)
                || (matches!(record.state, SyncRecordState::Deleted)
                    && remote
                        .records
                        .get(item)
                        .is_some_and(|remote| matches!(remote.state, SyncRecordState::Deleted)))
            {
                outbox.items.remove(item);
                continue;
            }
            if previous.folders.contains_key(item) || target.folders.contains_key(item) {
                outbox.items.remove(item);
            }
            if !previous.folders.contains_key(item)
                && !target.folders.contains_key(item)
                && let Some(slot) = outbox.items.get_mut(item)
            {
                let matches = match (&record.state, &slot.local) {
                    (SyncRecordState::Live { .. }, Presence::Live(live)) => {
                        live.version == record.version
                    }
                    (SyncRecordState::Deleted, Presence::Deleted { .. }) => {
                        slot.base.as_ref().map(|base| base.version)
                            == before
                                .filter(|base| matches!(base.state, SyncRecordState::Live { .. }))
                                .map(|base| base.version)
                    }
                    _ => false,
                };
                if !matches {
                    return Err(VaultError::Tampered);
                }
                if before.is_none() {
                    slot.base = None;
                }
                continue;
            }
            if previous.entries.contains_key(item) || outbox.items.contains_key(item) {
                return Err(VaultError::InvalidField);
            }
            let local_folder = previous.folders.get(item);
            let remote_folder = target.folders.get(item);
            let same_folder = match (local_folder, remote_folder) {
                (Some(local), Some(remote)) => {
                    local.value.same_fields(&remote.value)
                        && (!write_folder_field_clocks()
                            || local.value == remote.value
                            || local.value.clocks().zip(remote.value.clocks()).is_none())
                }
                (None, None) => true,
                _ => false,
            };
            if same_folder {
                continue;
            }
            if remote.records.get(item) != before {
                match remote_suffix_clocks.get(item).copied() {
                    Some(remote_clock) => {
                        let local_clock = *local_clocks.get(item).ok_or(VaultError::NotFound)?;
                        if let (Some(local), Some(remote), Some(base_record)) =
                            (local_folder, remote_folder, before)
                            && let SyncRecordState::Live {
                                envelope,
                                wrapped_key,
                            } = &base_record.state
                        {
                            let (_, plaintext) = db::open_record(
                                &base_record.row(id, envelope, wrapped_key)?,
                                &previous.key,
                                base.head.header().min_suite,
                            )?;
                            let base = Folder::from_cbor(plaintext.as_bytes())?;
                            let local = &local.value;
                            let remote = &remote.value;
                            let auth = Some(authenticated);
                            let clocks = local.clocks().zip(remote.clocks());
                            let (
                                [local_name, local_parent, local_order],
                                [remote_name, remote_parent, remote_order],
                            ) = clocks.unwrap_or(([local_clock; 3], [remote_clock; 3]));
                            let (name, name_clock) = pick_scalar(
                                Some(&base.name()),
                                (&local.name(), local_name),
                                (&remote.name(), remote_name),
                                auth,
                            );
                            let (parent, parent_clock) = pick_scalar(
                                Some(&base.parent()),
                                (&local.parent(), local_parent),
                                (&remote.parent(), remote_parent),
                                auth,
                            );
                            let (order, order_clock) = pick_scalar(
                                Some(&base.order()),
                                (&local.order(), local_order),
                                (&remote.order(), remote_order),
                                auth,
                            );
                            let mut folder = Folder::new(name.to_owned(), parent, order)?;
                            folder.set_clocks([name_clock, parent_clock, order_clock]);
                            if !folder.same_fields(remote)
                                || (write_folder_field_clocks()
                                    && clocks.is_some()
                                    && &folder != remote)
                            {
                                changes.push(Change::Folder(id, *item, folder));
                            }
                            continue;
                        }
                        if remote_folder.is_none()
                            || (remote_hlc_accepted(remote_clock, Some(authenticated))
                                && local_clock < remote_clock)
                        {
                            continue;
                        }
                    }
                    None if !remote_rekeyed => return Err(VaultError::Tampered),
                    None => {}
                }
            }
            if let Some(folder) = local_folder {
                folders.insert(*item);
                changes.push(Change::Folder(id, *item, folder.value.clone()));
            } else {
                folders.remove(item);
                changes.push(Change::Delete(id, *item));
            }
        }
        let mut merged_folders: BTreeMap<ItemId, Folder> = target
            .folders
            .iter()
            .map(|(item, row)| (*item, row.value.clone()))
            .collect();
        for change in &changes {
            match change {
                Change::Folder(_, item, folder) => {
                    merged_folders.insert(*item, folder.clone());
                }
                Change::Delete(_, item) => {
                    merged_folders.remove(item);
                }
                _ => {}
            }
        }
        let misplaced: Vec<ItemId> = merged_folders
            .iter()
            .filter(|(_, folder)| {
                folder.parent().is_some_and(|parent| {
                    merged_folders
                        .get(&parent)
                        .is_none_or(|parent| parent.parent().is_some())
                })
            })
            .map(|(item, _)| *item)
            .collect();
        for item in misplaced {
            let mut lifted = merged_folders[&item].clone();
            lifted.set_parent(None);
            let same_as_remote = target.folders.get(&item).is_some_and(|row| {
                if write_folder_field_clocks() {
                    row.value == lifted
                } else {
                    row.value.same_fields(&lifted)
                }
            });
            if same_as_remote {
                changes.retain(|existing| {
                    !matches!(existing, Change::Folder(_, changed, _) if *changed == item)
                });
            } else {
                let change = Change::Folder(id, item, lifted);
                let existing = changes.iter_mut().find(
                    |existing| matches!(existing, Change::Folder(_, changed, _) if *changed == item),
                );
                match existing {
                    Some(existing) => *existing = change,
                    None => changes.push(change),
                }
            }
        }
        if outbox
            .items
            .keys()
            .any(|item| !local.records.contains_key(item))
        {
            return Err(VaultError::Tampered);
        }
        let mut clocks = BTreeMap::new();
        for commit in history.prefix.iter().chain(history.remote) {
            for change in &commit.header().changes {
                clocks.insert(change.item, change.hlc);
            }
        }
        let mut snapshot = BTreeMap::new();
        for (item, row) in &target.entries {
            let hlc = *clocks.get(item).ok_or(VaultError::Tampered)?;
            let mut remote_entry = live_from_entry(&row.value, row.version, FieldClock::at(hlc))?;
            if let Some(base) = outbox
                .items
                .get(item)
                .and_then(|pending| pending.base.as_ref())
            {
                remote_entry.clock = FieldClock::changed_since(base, &remote_entry.fields, hlc);
            }
            snapshot.insert(*item, Presence::Live(Box::new(remote_entry)));
        }
        for item in target.tombstones.keys() {
            if outbox.items.contains_key(item) {
                snapshot.insert(*item, Presence::Deleted { counter: 0 });
            }
        }
        let meta = |state: &VaultState| VaultMeta {
            name: state.vault.name().to_owned(),
            order: state.vault.order(),
            hlc: state.head.header().hlc,
        };
        let remote_meta = meta(target);
        let local_meta = meta(previous);
        let delta = outbox.meta.as_ref();
        let mut fresh = BTreeSet::new();
        let mut random_error = None;
        let rebased = rebase(
            &outbox.items,
            &snapshot,
            &folders,
            MetaSides {
                base: delta.map_or(&local_meta, |delta| &delta.base),
                local: &local_meta,
                remote: &remote_meta,
            },
            Some(authenticated),
            &mut || match crate::envelope::random_id() {
                Ok(bytes) => {
                    let item = ItemId(bytes);
                    if !fresh.insert(item)
                        || local.records.contains_key(&item)
                        || remote.records.contains_key(&item)
                    {
                        random_error = Some(VaultError::InvalidField);
                    }
                    item
                }
                Err(error) => {
                    random_error = Some(error.into());
                    ItemId([0; crate::ID_LEN])
                }
            },
        );
        if let Some(error) = random_error {
            return Err(error);
        }
        if (remote_meta.name, remote_meta.order) != (rebased.meta.name.clone(), rebased.meta.order)
        {
            changes.push(Change::Vault(
                id,
                Vault::new(target.vault.kind(), rebased.meta.name, rebased.meta.order)?,
            ));
        }
        for (item, presence) in &rebased.entries {
            match presence {
                Presence::Live(entry)
                    if !matches!(
                        snapshot.get(item),
                        Some(Presence::Live(remote)) if remote.fields == entry.fields
                    ) =>
                {
                    changes.push(Change::Entry(
                        id,
                        *item,
                        Box::new(Entry::from_merged(entry.fields.clone())?),
                    ))
                }
                Presence::Deleted { .. } if target.entries.contains_key(item) => {
                    changes.push(Change::Delete(id, *item));
                }
                _ => {}
            }
        }
        let remote_entries = snapshot
            .into_iter()
            .filter_map(|(item, presence)| match presence {
                Presence::Live(entry) => Some((item, *entry)),
                Presence::Deleted { .. } => None,
            })
            .collect();
        Ok(RebasedVault {
            changes,
            merged: rebased.entries,
            remote_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_remote_suffix_rebases_unacknowledged_local_changes_and_survives_reopen() {
        let fixture = super::super::tests::fixture();
        let password = b"correct horse battery";
        let mut store = VaultStore::create(
            &fixture.path,
            Protection::Password(password, Argon2Profile::Constrained),
        )
        .unwrap();
        let id = store.personal_vault();
        let otp = OtpUri::parse("otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP").unwrap();
        let AddOutcome::Added(item) = store.add_entry(id, otp, false).unwrap() else {
            panic!("expected synthetic entry");
        };
        let (peer, peer_key) = super::super::tests::paired_device(&mut store);
        let key = SigningKey::generate().unwrap();
        store
            .pin_server("https://example.test", key.verifying_key())
            .unwrap();
        let mut state = store.sync_checkpoint().unwrap();
        let now = unix_now_ms().unwrap();
        let receipt = |state: &SyncState, time, include_vault: bool| {
            let (seq, hash, counter) = state.vault_head(id).unwrap();
            Receipt::sign(
                &key,
                "https://example.test",
                state.account(),
                state.device(),
                [0; crate::JTI_LEN],
                time,
                state.registry_head(),
                if include_vault {
                    vec![crate::ReceiptVault {
                        vault: id,
                        seq,
                        hash,
                        counter,
                    }]
                } else {
                    Vec::new()
                },
            )
            .unwrap()
            .to_cbor()
        };
        let registered = receipt(&state, now, false);
        store
            .persist_sync(&mut state, &registered, SyncScope::Registration)
            .unwrap();
        let uploaded = receipt(&state, now + 1, true);
        store
            .persist_sync(&mut state, &uploaded, SyncScope::Push(id))
            .unwrap();

        let peer_path = fixture.path.with_file_name("peer.sqlite");
        std::fs::copy(&fixture.path, &peer_path).unwrap();
        let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(password)).unwrap();
        remote.device = peer;
        remote.signer = peer_key;
        let remote_folder = remote.create_folder(id, "Remote", None).unwrap();
        remote
            .edit_entry(id, item, EntryEdit::Name(Some("Peer label".into())))
            .unwrap();
        let remote_view = remote.sync_state().unwrap();
        let (_, records) = remote_view.vault_snapshot(id).unwrap();
        let commits = db::commits(&remote.connection, id)
            .unwrap()
            .into_iter()
            .skip((state.vault_head(id).unwrap().0 + 1) as usize)
            .collect::<Vec<_>>();

        let local_folder = store.create_folder(id, "Local", None).unwrap();
        store
            .rename_folder(id, local_folder, "Offline rename")
            .unwrap();
        store
            .edit_entry(id, item, EntryEdit::Tags(vec!["offline".into()]))
            .unwrap();
        let local_head = store.sync_state().unwrap().vault_head(id).unwrap();
        let mut corrupt = records.clone();
        let record = corrupt
            .iter_mut()
            .find(|record| record.item == item)
            .unwrap();
        let SyncRecordState::Live { envelope, .. } = &mut record.state else {
            panic!("expected live synthetic entry");
        };
        *envelope.last_mut().unwrap() ^= 1;
        let leaf = record.leaf();
        let mut header = Commit::from_cbor(commits.last().unwrap())
            .unwrap()
            .header()
            .clone();
        header
            .changes
            .iter_mut()
            .find(|change| change.item == item)
            .unwrap()
            .put = leaf.live;
        header.records.1 = record_set_digest(
            id,
            header.epoch,
            &corrupt.iter().map(SyncRecord::leaf).collect::<Vec<_>>(),
        );
        let damaged = Commit::seal(
            &remote.signer,
            header,
            &remote.vaults[&id].key,
            &remote.vaults[&id].vault,
        )
        .unwrap();
        let mut damaged_chain = commits.clone();
        *damaged_chain.last_mut().unwrap() = damaged.to_cbor();
        let mut rejected = state.clone();
        rejected.receive_vault(id, &damaged_chain, corrupt).unwrap();
        let invalid = receipt(&rejected, now + 2, true);
        assert!(
            store
                .persist_sync(&mut rejected, &invalid, SyncScope::Pull)
                .is_err()
        );
        assert_eq!(store.sync_state().unwrap().vault_head(id), Some(local_head));
        assert_eq!(
            store.sync_checkpoint().unwrap().vault_head(id),
            state.vault_head(id)
        );

        let mut candidate = state.clone();
        candidate.receive_vault(id, &commits, records).unwrap();
        let pulled = receipt(&candidate, now + 2, true);
        assert_eq!(
            store.persist_sync(&mut candidate, &uploaded, SyncScope::Pull),
            Err(VaultError::Rollback)
        );
        assert_eq!(store.sync_state().unwrap().vault_head(id), Some(local_head));
        store
            .persist_sync(&mut candidate, &pulled, SyncScope::Pull)
            .unwrap();
        let accepted = candidate.vault_head(id).unwrap();
        let local_head = store.sync_state().unwrap().vault_head(id).unwrap();
        assert_eq!(local_head.0, accepted.0 + 1);
        assert_eq!(local_head.2, accepted.2 + 1);

        drop(store);
        let store = VaultStore::unlock(&fixture.path, Unlock::Password(password)).unwrap();
        assert_eq!(
            store.sync_checkpoint().unwrap().vault_head(id),
            Some(accepted)
        );
        let entry = store.entry(id, item).unwrap();
        assert_eq!(entry.name(), Some("Peer label"));
        assert_eq!(entry.tags(), &["offline"]);
        assert_eq!(store.authenticated_time(), Some(now + 2));
        assert_eq!(
            store
                .folders(id)
                .unwrap()
                .into_iter()
                .map(|(id, folder)| (id, folder.name()))
                .collect::<BTreeMap<_, _>>(),
            BTreeMap::from([(local_folder, "Offline rename"), (remote_folder, "Remote")])
        );
    }

    #[test]
    fn legacy_outbox_replay_with_mismatched_version_or_state_is_refused_in_rebase() {
        for delete_local in [false, true] {
            let fixture = super::super::tests::fixture();
            let password = b"correct horse battery";
            let mut store = VaultStore::create(
                &fixture.path,
                Protection::Password(password, Argon2Profile::Constrained),
            )
            .unwrap();
            let id = store.personal_vault();
            let first_otp =
                OtpUri::parse("otpauth://totp/GitHub:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
            let second_otp =
                OtpUri::parse("otpauth://totp/Second:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
            let AddOutcome::Added(item) = store.add_entry(id, first_otp, false).unwrap() else {
                panic!("expected first entry");
            };
            let AddOutcome::Added(other) = store.add_entry(id, second_otp, false).unwrap() else {
                panic!("expected second entry");
            };
            let (peer, peer_key) = super::super::tests::paired_device(&mut store);
            let key = SigningKey::generate().unwrap();
            store
                .pin_server("https://example.test", key.verifying_key())
                .unwrap();
            let mut state = store.sync_checkpoint().unwrap();
            let now = unix_now_ms().unwrap();
            let receipt = |state: &SyncState, time, include_vault: bool| {
                let (seq, hash, counter) = state.vault_head(id).unwrap();
                Receipt::sign(
                    &key,
                    "https://example.test",
                    state.account(),
                    state.device(),
                    [0; crate::JTI_LEN],
                    time,
                    state.registry_head(),
                    if include_vault {
                        vec![crate::ReceiptVault {
                            vault: id,
                            seq,
                            hash,
                            counter,
                        }]
                    } else {
                        Vec::new()
                    },
                )
                .unwrap()
                .to_cbor()
            };
            let registered = receipt(&state, now, false);
            store
                .persist_sync(&mut state, &registered, SyncScope::Registration)
                .unwrap();
            let uploaded = receipt(&state, now + 1, true);
            store
                .persist_sync(&mut state, &uploaded, SyncScope::Push(id))
                .unwrap();

            let peer_path = fixture.path.with_file_name("peer.sqlite");
            std::fs::copy(&fixture.path, &peer_path).unwrap();
            let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(password)).unwrap();
            remote.device = peer;
            remote.signer = peer_key;
            remote
                .edit_entry(id, item, EntryEdit::Tags(vec!["remote".into()]))
                .unwrap();
            let remote_view = remote.sync_state().unwrap();
            let (_, records) = remote_view.vault_snapshot(id).unwrap();
            let records: Vec<_> = records
                .into_iter()
                .filter(|record| record.item == item)
                .collect();
            let commits = db::commits(&remote.connection, id)
                .unwrap()
                .into_iter()
                .skip((state.vault_head(id).unwrap().0 + 1) as usize)
                .collect::<Vec<_>>();

            store
                .edit_entry(id, item, EntryEdit::Name(Some("Older".into())))
                .unwrap();
            let plain = crate::merge::vault_outbox_to_cbor(&store.outbox[&id]).unwrap();
            let (nonce, data) = seal_outbox(&store.user_key, id, None, &plain).unwrap();
            if delete_local {
                store.trash_entry(id, item).unwrap();
                store.delete_forever(id, item).unwrap();
            } else {
                store
                    .edit_entry(id, item, EntryEdit::Name(Some("Final".into())))
                    .unwrap();
            }

            let mut legacy = store.account.clone();
            legacy.slots.remove(OUTBOX_DIGEST);
            legacy.slots.remove(OUTBOX_ITEMS_DIGEST);
            let sealed = legacy.seal(&store.user_key, store.store).unwrap();
            db::put_slot(&store.connection, ACCOUNT_SLOT, &sealed).unwrap();
            db::clear_outbox(&store.connection, id).unwrap();
            db::put_outbox(&store.connection, id, nonce.as_bytes(), &data).unwrap();
            store
                .connection
                .execute_batch("DROP TABLE outbox_items; PRAGMA user_version = 3;")
                .unwrap();
            drop(store);

            let mut store = VaultStore::unlock(&fixture.path, Unlock::Password(password)).unwrap();
            store
                .edit_entry(id, other, EntryEdit::Name(Some("Resealed".into())))
                .unwrap();

            let mut candidate = state.clone();
            candidate.receive_vault(id, &commits, records).unwrap();
            let pulled = receipt(&candidate, now + 2, true);
            assert_eq!(
                store.persist_sync(&mut candidate, &pulled, SyncScope::Pull),
                Err(VaultError::Tampered)
            );
        }
    }

    #[test]
    fn return_to_local_only_keeps_vaults_entries_and_folders_and_clears_sync_state() {
        use std::sync::Mutex;

        use crate::AnchorStamp;

        struct MemoryAnchor(Mutex<BTreeMap<StoreId, AnchorStamp>>);

        impl FreshnessAnchor for MemoryAnchor {
            fn read(&self, store: StoreId) -> Result<Option<AnchorStamp>, VaultError> {
                Ok(self.0.lock().unwrap().get(&store).copied())
            }

            fn write(
                &self,
                store: StoreId,
                generation: u64,
                digest: [u8; astra_crypto::KEY_LEN],
            ) -> Result<(), VaultError> {
                self.0
                    .lock()
                    .unwrap()
                    .insert(store, AnchorStamp { generation, digest });
                Ok(())
            }
        }

        let fixture = super::super::tests::fixture();
        let password = b"correct horse battery";
        let anchor = Arc::new(MemoryAnchor(Mutex::new(BTreeMap::new())));
        let mut store = VaultStore::create_anchored(
            &fixture.path,
            Protection::Password(password, Argon2Profile::Constrained),
            anchor.clone(),
        )
        .unwrap();
        let personal = store.personal_vault();
        let folder = store.create_folder(personal, "Work", None).unwrap();
        let otp = OtpUri::parse("otpauth://totp/GitHub:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
        let AddOutcome::Added(entry_id) = store.add_entry(personal, otp, false).unwrap() else {
            panic!("expected added entry");
        };
        store
            .edit_entry(personal, entry_id, EntryEdit::Folder(Some(folder)))
            .unwrap();
        let removed_otp =
            OtpUri::parse("otpauth://totp/Temp:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
        let AddOutcome::Added(removed_id) = store.add_entry(personal, removed_otp, false).unwrap()
        else {
            panic!("expected temporary entry");
        };
        store.trash_entry(personal, removed_id).unwrap();
        store.delete_forever(personal, removed_id).unwrap();
        let extra = store.create_vault("Shared").unwrap();
        let extra_otp = OtpUri::parse("otpauth://totp/Extra:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
        let AddOutcome::Added(extra_entry) = store.add_entry(extra, extra_otp, false).unwrap()
        else {
            panic!("expected extra entry");
        };
        store
            .install_recovery_key(&RecoveryKey::generate().unwrap(), true)
            .unwrap();
        let (peer, _) = super::super::tests::paired_device(&mut store);
        let server_key = SigningKey::generate().unwrap();
        store
            .pin_server("https://sync.example/astra", server_key.verifying_key())
            .unwrap();
        let mut state = store.sync_checkpoint().unwrap();
        let old_account = state.account();
        let now = unix_now_ms().unwrap();
        let make_receipt = |state: &SyncState, time: u64, vaults: &[VaultId]| {
            let mut entries: Vec<_> = vaults
                .iter()
                .map(|&vault| {
                    let (seq, hash, counter) = state.vault_head(vault).unwrap();
                    crate::ReceiptVault {
                        vault,
                        seq,
                        hash,
                        counter,
                    }
                })
                .collect();
            entries.sort_by_key(|entry| entry.vault);
            Receipt::sign(
                &server_key,
                "https://sync.example/astra",
                state.account(),
                state.device(),
                [0; crate::JTI_LEN],
                time,
                state.registry_head(),
                entries,
            )
            .unwrap()
            .to_cbor()
        };
        let registered = make_receipt(&state, now, &[]);
        store
            .persist_sync(&mut state, &registered, SyncScope::Registration)
            .unwrap();
        let pushed_personal = make_receipt(&state, now + 1, &[personal]);
        store
            .persist_sync(&mut state, &pushed_personal, SyncScope::Push(personal))
            .unwrap();
        let pushed_extra = make_receipt(&state, now + 2, &[personal, extra]);
        store
            .persist_sync(&mut state, &pushed_extra, SyncScope::Push(extra))
            .unwrap();
        store
            .edit_entry(personal, entry_id, EntryEdit::Name(Some("Offline".into())))
            .unwrap();
        assert!(!store.outbox.is_empty());
        assert!(store.is_synced());
        assert!(store.authenticated_time().is_some());

        store.return_to_local_only().unwrap();

        assert!(!store.is_synced());
        assert!(store.authenticated_time().is_none());
        assert!(store.outbox.is_empty());
        assert!(db::outbox_rows(&store.connection).unwrap().is_empty());
        assert!(
            db::outbox_item_digests(&store.connection)
                .unwrap()
                .is_empty()
        );
        assert!(db::tombstones(&store.connection).unwrap().is_empty());
        assert!(db::slot(&store.connection, SYNC_SLOT).unwrap().is_none());
        assert!(store.pending_recovery_key().unwrap().is_some());
        assert_eq!(
            store.sync_checkpoint().err(),
            Some(VaultError::RecoveryKeyUnconfirmed)
        );
        store.confirm_recovery_key().unwrap();
        let checkpoint = store.sync_checkpoint().unwrap();
        assert_ne!(checkpoint.account(), old_account);
        assert!(checkpoint.server_pin().is_none());
        assert!(checkpoint.registry_receipt().is_none());
        assert_eq!(store.registry.active(peer), None);
        assert!(
            VaultStore::unlock_methods(&fixture.path)
                .unwrap()
                .recovery_key
        );

        let kept = store.entry(personal, entry_id).unwrap();
        assert_eq!(kept.name(), Some("Offline"));
        assert_eq!(kept.folder(), Some(folder));
        assert_eq!(store.folders(personal).unwrap().len(), 1);
        assert_eq!(
            store.entry(extra, extra_entry).unwrap().issuer(),
            Some("Extra")
        );

        drop(store);
        let mut reopened =
            VaultStore::unlock_anchored(&fixture.path, Unlock::Password(password), anchor.clone())
                .unwrap();
        assert!(!reopened.is_synced());
        assert_eq!(
            reopened.entry(personal, entry_id).unwrap().name(),
            Some("Offline")
        );
        assert_eq!(reopened.folders(personal).unwrap().len(), 1);
        assert_eq!(
            reopened.entry(extra, extra_entry).unwrap().issuer(),
            Some("Extra")
        );
        reopened
            .edit_entry(personal, entry_id, EntryEdit::Tags(vec!["local".into()]))
            .unwrap();
        let next_key = SigningKey::generate().unwrap();
        reopened
            .pin_server("https://other.example/astra", next_key.verifying_key())
            .unwrap();
        assert_eq!(
            reopened
                .sync_checkpoint()
                .unwrap()
                .server_pin()
                .map(|(url, _)| url),
            Some("https://other.example/astra")
        );
    }
    #[test]
    fn return_to_local_only_requires_a_new_recovery_key_and_keeps_device_unlock() {
        let fixture = super::super::tests::fixture();
        let device_key = super::super::tests::FixedKey::fixed();
        let mut store = VaultStore::create(&fixture.path, Protection::Device(&device_key)).unwrap();
        let old_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let personal = store.personal_vault();
        let otp = OtpUri::parse("otpauth://totp/GitHub:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
        let AddOutcome::Added(entry_id) = store.add_entry(personal, otp, false).unwrap() else {
            panic!("expected added entry");
        };

        store.return_to_local_only().unwrap();

        let new_key = store.pending_recovery_key().unwrap().unwrap();
        assert!(!store.recovery_key_displayed());
        store.confirm_recovery_key().unwrap();
        assert!(store.pending_recovery_key().unwrap().is_none());
        let backup = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        crate::BackupFile::from_bytes(&backup)
            .unwrap()
            .open(crate::BackupUnlock::RecoveryKey(&new_key))
            .unwrap();
        drop(store);

        assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&old_key)).is_err());
        let recovered = VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&new_key)).unwrap();
        assert!(recovered.entry(personal, entry_id).is_ok());
        drop(recovered);
        let unlocked = VaultStore::unlock(&fixture.path, Unlock::Device(&device_key)).unwrap();
        assert!(unlocked.entry(personal, entry_id).is_ok());
        assert!(!unlocked.is_synced());
    }
}
