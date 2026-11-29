mod db;
mod device;
mod identity;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use astra_crypto::{
    Argon2Profile, CryptoError, DeviceWrappingKey, Purpose, RecoveryKey, SealingPublicKey,
    SigningKey, Suite, SymmetricKey, VerifyingKey,
};
use astra_otp::OtpUri;
use rusqlite::Connection;

use crate::model::duplicates::account_key;
use crate::model::folder::{RecordKind, record_kind};
use crate::store::identity::{Chain, StoredIdentity, store_from_cbor, store_to_cbor};
use crate::{
    DeviceId, Entry, EntryEdit, EnvelopeError, Folder, ItemId, KeyId, ManifestHeader,
    ManifestHistory, Match, PasswordSlot, PasswordTarget, RecordContext, SignedManifest, StoreId,
    Vault, VaultError, VaultId, VaultKind, WrapContext, WrappedKey, classify,
};

const DEVICE_SLOT: &str = "device";
const RECOVERY_SLOT: &str = "recovery";
const PASSWORD_SLOT: &str = "password";
const IDENTITY_SLOT: &str = "identity";
const STORE_SLOT: &str = "store";
const CHAIN_SLOT: &str = "chain";
const RECOVERY_PUBLIC_SLOT: &str = "recovery-public";
const RECOVERY_DISPLAYED_SLOT: &str = "recovery-displayed";
const PERSONAL_NAME: &str = "Personal";

pub enum Protection<'a> {
    Device(&'a dyn DeviceWrappingKey),
    Password(&'a [u8], Argon2Profile),
}

pub enum Unlock<'a> {
    Device(&'a dyn DeviceWrappingKey),
    RecoveryKey(&'a RecoveryKey),
    Password(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockMethods {
    pub device: bool,
    pub recovery_key: bool,
    pub password: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Existing {
    pub item: ItemId,
    pub in_trash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    Added(ItemId),
    Duplicate(Existing),
    PossibleSeedSwap(Vec<Existing>),
}

pub(crate) struct Sealed<T> {
    pub(crate) value: T,
    version: u64,
    key: SymmetricKey,
    kid: KeyId,
}

pub(crate) struct VaultState {
    pub(crate) vault: Vault,
    key: SymmetricKey,
    wrapped_key: WrappedKey,
    history: ManifestHistory,
    pub(crate) folders: BTreeMap<ItemId, Sealed<Folder>>,
    pub(crate) entries: BTreeMap<ItemId, Sealed<Entry>>,
}

pub(crate) enum Change {
    Slot(&'static str, Vec<u8>),
    Vault(VaultId, Vault),
    DeleteVault(VaultId),
    Entry(VaultId, ItemId, Box<Entry>),
    Folder(VaultId, ItemId, Folder),
    Delete(VaultId, ItemId),
}

#[derive(Default)]
struct Staged {
    vault_keys: BTreeMap<VaultId, (SymmetricKey, WrappedKey)>,
    histories: BTreeMap<VaultId, ManifestHistory>,
    item_keys: BTreeMap<(VaultId, ItemId), (SymmetricKey, KeyId)>,
    versions: BTreeMap<(VaultId, ItemId), u64>,
    kinds: BTreeMap<(VaultId, ItemId), RecordKind>,
    entry_counts: BTreeMap<VaultId, usize>,
}

pub struct VaultStore {
    connection: Connection,
    user_key: SymmetricKey,
    store: StoreId,
    identity: Option<(DeviceId, VerifyingKey)>,
    device: DeviceId,
    signer: SigningKey,
    chain: Chain,
    chain_slot: Option<Vec<u8>>,
    recovery_public: Option<SealingPublicKey>,
    recovery_displayed: bool,
    argon2: Argon2Profile,
    pub(crate) vaults: BTreeMap<VaultId, VaultState>,
    pub(crate) instance: [u8; crate::ID_LEN],
    pub(crate) revision: u64,
}

impl VaultStore {
    pub fn create(path: &Path, protection: Protection<'_>) -> Result<Self, VaultError> {
        Self::create_with(path, protection, Self::apply)
    }

    fn create_with(
        path: &Path,
        protection: Protection<'_>,
        apply: impl FnOnce(&mut Self, Vec<Change>) -> Result<(), VaultError>,
    ) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let user_key = SymmetricKey::generate()?;
        let store = StoreId(crate::envelope::random_id()?);
        let personal = VaultId(crate::envelope::random_id()?);
        let device = DeviceId(crate::envelope::random_id()?);
        let signer = SigningKey::generate()?;
        let mut changes = vec![Change::Slot(STORE_SLOT, store_to_cbor(store))];
        let (identity, argon2) = match protection {
            Protection::Device(device_key) => {
                changes.extend(device_slots(device_key, store, device, &signer, &user_key)?);
                (
                    Some((device, signer.verifying_key())),
                    Argon2Profile::Constrained,
                )
            }
            Protection::Password(password, profile) => {
                crate::keys::require_strength(password)?;
                let slot =
                    PasswordSlot::seal(password, profile, PasswordTarget::UserKey, &user_key)?;
                changes.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                (None, profile)
            }
        };
        let (connection, file) = db::create(path)?;
        let mut vault_store = Self {
            connection,
            user_key,
            store,
            identity,
            device,
            signer,
            chain: Chain::new(personal),
            chain_slot: None,
            recovery_public: None,
            recovery_displayed: false,
            argon2,
            vaults: BTreeMap::new(),
            instance: crate::envelope::random_id()?,
            revision: 0,
        };
        changes.push(Change::Vault(
            personal,
            Vault::new(VaultKind::Personal, PERSONAL_NAME.to_owned(), 0)?,
        ));
        apply(&mut vault_store, changes)?;
        file.keep();
        Ok(vault_store)
    }

    pub fn discard(self) {
        let path = self.connection.path().map(std::path::PathBuf::from);
        drop(self);
        if let Some(path) = path.filter(|path| !path.as_os_str().is_empty()) {
            db::remove(&path);
        }
    }

    pub fn unlock_methods(path: &Path) -> Result<UnlockMethods, VaultError> {
        let connection = db::open(path)?;
        Ok(UnlockMethods {
            device: db::slot(&connection, DEVICE_SLOT)?.is_some(),
            recovery_key: db::slot(&connection, RECOVERY_SLOT)?.is_some(),
            password: db::slot(&connection, PASSWORD_SLOT)?.is_some(),
        })
    }

    pub fn unlock(path: &Path, unlock: Unlock<'_>) -> Result<Self, VaultError> {
        let connection = db::open(path)?;
        let required = |name| db::slot(&connection, name)?.ok_or(VaultError::NotFound);
        let store = store_from_cbor(&required(STORE_SLOT)?)?;
        let identity_slot = db::slot(&connection, IDENTITY_SLOT)?;
        let password_slot = db::slot(&connection, PASSWORD_SLOT)?
            .map(|slot| PasswordSlot::from_cbor(&slot))
            .transpose()?;
        let device_key = match &unlock {
            Unlock::Device(device_key) => Some(*device_key),
            Unlock::RecoveryKey(_) | Unlock::Password(_) => None,
        };
        let (user_key, device_session, legacy) = open_user_key(&connection, store, unlock)?;
        let mut vault_store = Self::open_unlocked(
            connection,
            store,
            identity_slot,
            password_slot,
            user_key,
            device_session,
        )
        .map_err(damage)?;
        if legacy
            && let Some(device_key) = device_key
            && !vault_store
                .connection
                .is_readonly(rusqlite::MAIN_DB)
                .unwrap_or(true)
        {
            let _ = vault_store.migrate_device_slot(device_key);
        }
        Ok(vault_store)
    }

    fn migrate_device_slot(
        &mut self,
        device_key: &dyn DeviceWrappingKey,
    ) -> Result<(), VaultError> {
        let slots = device_slots(
            device_key,
            self.store,
            self.device,
            &self.signer,
            &self.user_key,
        )?;
        self.apply(slots)
    }

    fn open_unlocked(
        connection: Connection,
        store: StoreId,
        identity_slot: Option<Vec<u8>>,
        password_slot: Option<PasswordSlot>,
        user_key: SymmetricKey,
        device_session: Option<(DeviceId, SigningKey)>,
    ) -> Result<Self, VaultError> {
        connection.execute_batch("BEGIN DEFERRED")?;
        let chain_slot = db::slot(&connection, CHAIN_SLOT)?.ok_or(VaultError::NotFound)?;
        let chain = Chain::open(&user_key, store, &chain_slot)?;
        let (identity, device, signer) = match device_session {
            Some((device, signer)) => {
                let key = signer.verifying_key();
                if chain.signers.get(&device) != Some(&key) {
                    return Err(VaultError::UnknownSigner);
                }
                (Some((device, key)), device, signer)
            }
            None => (
                identity_slot
                    .and_then(|slot| StoredIdentity::from_cbor(&slot).ok())
                    .and_then(|identity| {
                        chain
                            .signers
                            .get(&identity.device)
                            .map(|key| (identity.device, *key))
                    }),
                DeviceId(crate::envelope::random_id()?),
                SigningKey::generate()?,
            ),
        };
        let recovery_public = db::slot(&connection, RECOVERY_PUBLIC_SLOT)?
            .map(|slot| open_recovery_public(&user_key, &slot))
            .transpose()?;
        let recovery_displayed = match (
            recovery_public,
            db::slot(&connection, RECOVERY_DISPLAYED_SLOT)?,
        ) {
            (Some(public), Some(slot)) => WrappedKey::from_cbor(&slot)
                .and_then(|sealed| {
                    sealed.open_bytes(
                        &user_key.derive(Purpose::KeyWrap),
                        &WrapContext::RecoveryKeyDisplayed,
                    )
                })
                .is_ok_and(|shown| shown == public.to_bytes()),
            _ => false,
        };
        let argon2 = password_slot
            .as_ref()
            .map_or(Argon2Profile::Constrained, PasswordSlot::profile);
        let mut vault_store = Self {
            connection,
            user_key,
            store,
            identity,
            device,
            signer,
            chain,
            chain_slot: Some(chain_slot),
            recovery_public,
            recovery_displayed,
            argon2,
            vaults: BTreeMap::new(),
            instance: crate::envelope::random_id()?,
            revision: 0,
        };
        vault_store.load()?;
        vault_store.connection.execute_batch("COMMIT")?;
        if vault_store
            .vaults
            .values()
            .any(|state| vault_store.argon2.is_weaker_than(state.history.argon2()))
        {
            return Err(VaultError::Downgrade);
        }
        Ok(vault_store)
    }

    pub fn reauthenticate(&self, unlock: Unlock<'_>) -> Result<(), VaultError> {
        let (user_key, device_session, _) = open_user_key(&self.connection, self.store, unlock)?;
        if user_key.recovery_id() != self.user_key.recovery_id() {
            return Err(VaultError::Crypto(CryptoError::Decrypt));
        }
        if let Some((device, signer)) = device_session
            && self.identity != Some((device, signer.verifying_key()))
        {
            return Err(VaultError::UnknownSigner);
        }
        Ok(())
    }

    pub fn check_current(&self) -> Result<(), VaultError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Deferred,
        )?;
        let current = db::slot(&tx, CHAIN_SLOT)?;
        tx.commit()?;
        if current == self.chain_slot {
            Ok(())
        } else {
            Err(VaultError::Stale)
        }
    }

    pub fn export_entry_uri(
        &self,
        vault: VaultId,
        item: ItemId,
    ) -> Result<zeroize::Zeroizing<String>, VaultError> {
        self.check_current()?;
        Ok(self.entry(vault, item)?.export_uri())
    }

    pub fn needs_device_enrolment(&self) -> bool {
        self.identity
            .is_none_or(|(device, _)| device != self.device)
    }

    fn signers(&self) -> BTreeMap<DeviceId, VerifyingKey> {
        let mut signers: BTreeMap<_, _> = self.identity.into_iter().collect();
        signers.insert(self.device, self.signer.verifying_key());
        signers
    }

    fn needs_resigning(&self) -> bool {
        self.chain.signers != self.signers()
            || self
                .chain
                .heads
                .values()
                .any(|(device, _)| *device != self.device)
    }

    fn load(&mut self) -> Result<(), VaultError> {
        for row in db::vaults(&self.connection)? {
            let header = *row.manifest.unverified_header();
            if header.vault != row.vault {
                return Err(VaultError::InvalidField);
            }
            let verifying = *self
                .chain
                .signers
                .get(&header.device)
                .ok_or(VaultError::UnknownSigner)?;
            if self.chain.heads.get(&row.vault) != Some(&(header.device, header.counter)) {
                return Err(VaultError::Rollback);
            }
            let key = row.wrapped_key.unwrap(
                &self.user_key.derive(Purpose::KeyWrap),
                &WrapContext::VaultKey { vault: row.vault },
            )?;
            let vault = row.manifest.open(&verifying, &key)?;
            row.history.check(&row.manifest)?;
            if row.history.min_suite() != header.min_suite || row.history.argon2() != header.argon2
            {
                return Err(VaultError::Downgrade);
            }
            if row.history.latest() != Some(header.device)
                || row.history.counter(header.device) != Some(header.counter)
            {
                return Err(VaultError::Rollback);
            }
            self.vaults.insert(
                row.vault,
                VaultState {
                    vault,
                    key,
                    wrapped_key: row.wrapped_key,
                    history: row.history,
                    folders: BTreeMap::new(),
                    entries: BTreeMap::new(),
                },
            );
        }
        if self.vaults.len() != self.chain.heads.len() {
            return Err(VaultError::Rollback);
        }
        if self.state(self.chain.personal)?.vault.kind() != VaultKind::Personal {
            return Err(VaultError::OrganisationVault);
        }
        for row in db::records(&self.connection)? {
            let state = self
                .vaults
                .get_mut(&row.vault)
                .ok_or(VaultError::NotFound)?;
            let (key, plaintext) = db::open_record(&row, &state.key, state.history.min_suite())?;
            let kid = *row.envelope.kid();
            match record_kind(plaintext.as_bytes())? {
                RecordKind::Entry => {
                    let value = Entry::from_cbor(plaintext.as_bytes())?;
                    state.entries.insert(
                        row.item,
                        Sealed {
                            value,
                            version: row.version,
                            key,
                            kid,
                        },
                    );
                }
                RecordKind::Folder => {
                    let value = Folder::from_cbor(plaintext.as_bytes())?;
                    state.folders.insert(
                        row.item,
                        Sealed {
                            value,
                            version: row.version,
                            key,
                            kid,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    pub fn device_id(&self) -> DeviceId {
        self.device
    }

    pub fn set_device_key(
        &mut self,
        device_key: &dyn DeviceWrappingKey,
        credential: Option<Unlock<'_>>,
    ) -> Result<(), VaultError> {
        match credential {
            Some(credential) => self.reauthenticate(credential)?,
            None if db::slot(&self.connection, DEVICE_SLOT)?.is_some() => {
                return Err(VaultError::CredentialRequired);
            }
            None => {}
        }
        let device = DeviceId(crate::envelope::random_id()?);
        let signer = SigningKey::generate()?;
        let slots = device_slots(device_key, self.store, device, &signer, &self.user_key)?;
        let previous_identity = self.identity.replace((device, signer.verifying_key()));
        let previous_device = std::mem::replace(&mut self.device, device);
        let previous_signer = std::mem::replace(&mut self.signer, signer);
        if let Err(error) = self.apply(slots) {
            self.identity = previous_identity;
            self.device = previous_device;
            self.signer = previous_signer;
            return Err(error);
        }
        Ok(())
    }

    pub fn set_master_password(
        &mut self,
        password: &[u8],
        profile: Argon2Profile,
    ) -> Result<(), VaultError> {
        crate::keys::require_strength(password)?;
        if self
            .vaults
            .values()
            .any(|state| profile.is_weaker_than(state.history.argon2()))
        {
            return Err(VaultError::Downgrade);
        }
        let slot = PasswordSlot::seal(password, profile, PasswordTarget::UserKey, &self.user_key)?;
        let previous = std::mem::replace(&mut self.argon2, profile);
        let mut changes = vec![Change::Slot(PASSWORD_SLOT, slot.to_cbor())];
        changes.extend(self.resign_all());
        self.apply(changes).inspect_err(|_| self.argon2 = previous)
    }

    pub fn create_recovery_key(&mut self) -> Result<RecoveryKey, VaultError> {
        let recovery_key = RecoveryKey::generate()?;
        self.install_recovery_key(&recovery_key, false)?;
        Ok(recovery_key)
    }

    pub fn install_recovery_key(
        &mut self,
        recovery_key: &RecoveryKey,
        displayed: bool,
    ) -> Result<(), VaultError> {
        let public = recovery_key.sealing_key()?.public_key();
        let wrapped = WrappedKey::wrap(
            &recovery_key.wrapping_key(),
            &WrapContext::UserKeyByRecovery,
            &self.user_key,
        )?;
        let sealed_public = WrappedKey::seal_bytes(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryPublicKey,
            &public.to_bytes(),
        )?;
        let mut changes = vec![
            Change::Slot(RECOVERY_SLOT, wrapped.to_cbor()),
            Change::Slot(RECOVERY_PUBLIC_SLOT, sealed_public.to_cbor()),
        ];
        if displayed {
            changes.push(self.displayed_slot(&public)?);
        }
        self.apply(changes)?;
        self.recovery_public = Some(public);
        self.recovery_displayed = displayed;
        Ok(())
    }

    pub fn mark_recovery_key_displayed(&mut self) -> Result<(), VaultError> {
        let public = self.recovery_public.ok_or(VaultError::NoRecoveryKey)?;
        let slot = self.displayed_slot(&public)?;
        self.apply(vec![slot])?;
        self.recovery_displayed = true;
        Ok(())
    }

    pub fn recovery_key_displayed(&self) -> bool {
        self.recovery_displayed
    }

    fn displayed_slot(&self, public: &SealingPublicKey) -> Result<Change, VaultError> {
        let sealed = WrappedKey::seal_bytes(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryKeyDisplayed,
            &public.to_bytes(),
        )?;
        Ok(Change::Slot(RECOVERY_DISPLAYED_SLOT, sealed.to_cbor()))
    }

    pub(crate) fn recovery_public(&self) -> Option<SealingPublicKey> {
        self.recovery_public
    }

    pub(crate) fn has_master_password(&self) -> Result<bool, VaultError> {
        Ok(db::slot(&self.connection, PASSWORD_SLOT)?.is_some())
    }

    pub fn personal_vault(&self) -> VaultId {
        self.chain.personal
    }

    pub fn vaults(&self) -> Vec<(VaultId, &Vault)> {
        let mut vaults: Vec<_> = self
            .vaults
            .iter()
            .map(|(id, state)| (*id, &state.vault))
            .collect();
        vaults.sort_by_key(|(id, vault)| (vault.order(), *id));
        vaults
    }

    pub fn vault(&self, vault: VaultId) -> Option<&Vault> {
        self.vaults.get(&vault).map(|state| &state.vault)
    }

    pub fn create_vault(&mut self, name: &str) -> Result<VaultId, VaultError> {
        let id = VaultId(crate::envelope::random_id()?);
        let order = after_last(self.vaults.values().map(|state| state.vault.order()))?;
        self.apply(vec![Change::Vault(
            id,
            Vault::new(VaultKind::Personal, name.to_owned(), order)?,
        )])?;
        Ok(id)
    }

    pub fn rename_vault(&mut self, vault: VaultId, name: &str) -> Result<(), VaultError> {
        let mut updated = self.personal_state(vault)?.vault.clone();
        updated.set_name(name.to_owned())?;
        self.apply(vec![Change::Vault(vault, updated)])
    }

    pub fn reorder_vault(&mut self, vault: VaultId, index: usize) -> Result<(), VaultError> {
        self.state(vault)?;
        let ids: Vec<VaultId> = self.vaults().into_iter().map(|(id, _)| id).collect();
        let changes = renumber(&ids, vault, index)
            .into_iter()
            .filter_map(|(id, order)| {
                let state = &self.vaults[&id];
                (state.vault.order() != order).then(|| {
                    let mut updated = state.vault.clone();
                    updated.set_order(order);
                    Change::Vault(id, updated)
                })
            })
            .collect();
        self.apply(changes)
    }

    pub fn delete_vault(&mut self, vault: VaultId, into_trash: bool) -> Result<(), VaultError> {
        let personal = self.chain.personal;
        if vault == personal {
            return Err(VaultError::PersonalVault);
        }
        self.personal_state(personal)?;
        let state = self.personal_state(vault)?;
        let now = unix_now();
        let mut moved: Vec<_> = state.entries.iter().collect();
        moved.sort_by_key(|(id, sealed)| (sealed.value.order(), **id));
        let mut changes = Vec::new();
        let mut order = self.next_entry_order(personal)?;
        for (item, sealed) in moved {
            let mut entry = sealed.value.duplicate()?;
            entry.apply(EntryEdit::Folder(None))?;
            entry.set_order(order);
            order = next_position(order)?;
            if into_trash && entry.trashed().is_none() {
                entry.set_trashed(Some(now));
            }
            entry.touch(now);
            let target = self.free_id(personal, *item)?;
            changes.push(Change::Entry(personal, target, Box::new(entry)));
        }
        changes.push(Change::DeleteVault(vault));
        self.apply(changes)
    }

    pub fn folders(&self, vault: VaultId) -> Result<Vec<(ItemId, &Folder)>, VaultError> {
        let mut folders: Vec<_> = self
            .state(vault)?
            .folders
            .iter()
            .map(|(id, sealed)| (*id, &sealed.value))
            .collect();
        folders.sort_by_key(|(id, folder)| (folder.order(), *id));
        Ok(folders)
    }

    pub fn create_folder(
        &mut self,
        vault: VaultId,
        name: &str,
        parent: Option<ItemId>,
    ) -> Result<ItemId, VaultError> {
        let state = self.personal_state(vault)?;
        self.check_parent(state, parent)?;
        let order = after_last(
            state
                .folders
                .values()
                .filter(|sealed| sealed.value.parent() == parent)
                .map(|sealed| sealed.value.order()),
        )?;
        let id = ItemId(crate::envelope::random_id()?);
        self.apply(vec![Change::Folder(
            vault,
            id,
            Folder::new(name.to_owned(), parent, order)?,
        )])?;
        Ok(id)
    }

    pub fn rename_folder(
        &mut self,
        vault: VaultId,
        folder: ItemId,
        name: &str,
    ) -> Result<(), VaultError> {
        let mut updated = self.folder(vault, folder)?.clone();
        updated.set_name(name.to_owned())?;
        self.apply(vec![Change::Folder(vault, folder, updated)])
    }

    pub fn move_folder(
        &mut self,
        vault: VaultId,
        folder: ItemId,
        parent: Option<ItemId>,
    ) -> Result<(), VaultError> {
        let state = self.personal_state(vault)?;
        let mut updated = self.folder(vault, folder)?.clone();
        self.check_parent(state, parent)?;
        let has_children = state
            .folders
            .values()
            .any(|sealed| sealed.value.parent() == Some(folder));
        if parent == Some(folder) || (parent.is_some() && has_children) {
            return Err(VaultError::FolderDepth);
        }
        updated.set_parent(parent);
        self.apply(vec![Change::Folder(vault, folder, updated)])
    }

    pub fn reorder_folder(
        &mut self,
        vault: VaultId,
        folder: ItemId,
        index: usize,
    ) -> Result<(), VaultError> {
        self.personal_state(vault)?;
        let parent = self.folder(vault, folder)?.parent();
        let siblings: Vec<ItemId> = self
            .folders(vault)?
            .into_iter()
            .filter(|(_, sibling)| sibling.parent() == parent)
            .map(|(id, _)| id)
            .collect();
        let mut changes = Vec::new();
        for (id, order) in renumber(&siblings, folder, index) {
            let current = self.folder(vault, id)?;
            if current.order() != order {
                let mut updated = current.clone();
                updated.set_order(order);
                changes.push(Change::Folder(vault, id, updated));
            }
        }
        self.apply(changes)
    }

    pub fn delete_folder(&mut self, vault: VaultId, folder: ItemId) -> Result<(), VaultError> {
        let state = self.personal_state(vault)?;
        self.folder(vault, folder)?;
        let mut changes: Vec<Change> = state
            .folders
            .iter()
            .filter(|(_, sealed)| sealed.value.parent() == Some(folder))
            .map(|(id, sealed)| {
                let mut child = sealed.value.clone();
                child.set_parent(None);
                Change::Folder(vault, *id, child)
            })
            .collect();
        changes.push(Change::Delete(vault, folder));
        self.apply(changes)
    }

    pub fn entry(&self, vault: VaultId, item: ItemId) -> Result<&Entry, VaultError> {
        self.state(vault)?
            .entries
            .get(&item)
            .map(|sealed| &sealed.value)
            .ok_or(VaultError::NotFound)
    }

    pub fn entry_folder(&self, vault: VaultId, item: ItemId) -> Result<Option<ItemId>, VaultError> {
        let state = self.state(vault)?;
        Ok(self
            .entry(vault, item)?
            .folder()
            .filter(|folder| state.folders.contains_key(folder)))
    }

    pub fn entries(&self, vault: VaultId) -> Result<Vec<(ItemId, &Entry)>, VaultError> {
        let mut entries: Vec<_> = self
            .state(vault)?
            .entries
            .iter()
            .filter(|(_, sealed)| sealed.value.trashed().is_none())
            .map(|(id, sealed)| (*id, &sealed.value))
            .collect();
        entries.sort_by_key(|(id, entry)| (entry.order(), *id));
        Ok(entries)
    }

    pub fn add_entry(
        &mut self,
        vault: VaultId,
        otp: OtpUri,
        allow_seed_swap: bool,
    ) -> Result<AddOutcome, VaultError> {
        let state = self.personal_state(vault)?;
        let mut seed_swaps = Vec::new();
        for (id, sealed) in &state.entries {
            let existing = Existing {
                item: *id,
                in_trash: sealed.value.trashed().is_some(),
            };
            match classify(sealed.value.otp(), &otp) {
                Match::Duplicate => return Ok(AddOutcome::Duplicate(existing)),
                Match::PossibleSeedSwap => seed_swaps.push(existing),
                Match::Distinct => {}
            }
        }
        if !seed_swaps.is_empty() && !allow_seed_swap {
            return Ok(AddOutcome::PossibleSeedSwap(seed_swaps));
        }
        let mut entry = Entry::new(otp, unix_now());
        entry.set_order(self.next_entry_order(vault)?);
        let id = ItemId(crate::envelope::random_id()?);
        self.apply(vec![Change::Entry(vault, id, Box::new(entry))])?;
        Ok(AddOutcome::Added(id))
    }

    pub fn edit_entry(
        &mut self,
        vault: VaultId,
        item: ItemId,
        edit: EntryEdit,
    ) -> Result<(), VaultError> {
        if let EntryEdit::Folder(Some(folder)) = edit {
            self.folder(vault, folder)?;
        }
        self.update_entry(vault, item, |entry| entry.apply(edit))
    }

    pub fn reorder_entry(
        &mut self,
        vault: VaultId,
        item: ItemId,
        index: usize,
    ) -> Result<(), VaultError> {
        self.live_entry(vault, item)?;
        let ids: Vec<ItemId> = self.entries(vault)?.into_iter().map(|(id, _)| id).collect();
        let mut changes = Vec::new();
        for (id, order) in renumber(&ids, item, index) {
            let entry = self.entry(vault, id)?;
            if entry.order() != order {
                let mut updated = entry.duplicate()?;
                updated.set_order(order);
                updated.touch(unix_now());
                changes.push(Change::Entry(vault, id, Box::new(updated)));
            }
        }
        self.apply(changes)
    }

    pub fn move_entry_to_vault(
        &mut self,
        vault: VaultId,
        item: ItemId,
        target: VaultId,
        folder: Option<ItemId>,
    ) -> Result<ItemId, VaultError> {
        self.personal_state(target)?;
        self.personal_state(vault)?;
        if let Some(folder) = folder {
            self.folder(target, folder)?;
        }
        let mut entry = self.live_entry(vault, item)?.duplicate()?;
        if vault == target {
            self.edit_entry(vault, item, EntryEdit::Folder(folder))?;
            return Ok(item);
        }
        entry.apply(EntryEdit::Folder(folder))?;
        entry.set_order(self.next_entry_order(target)?);
        entry.touch(unix_now());
        let moved = self.free_id(target, item)?;
        self.apply(vec![
            Change::Delete(vault, item),
            Change::Entry(target, moved, Box::new(entry)),
        ])?;
        Ok(moved)
    }

    pub fn advance_counter(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        self.update_entry(vault, item, Entry::advance_counter)
    }

    pub fn set_favourite(
        &mut self,
        vault: VaultId,
        item: ItemId,
        favourite: bool,
    ) -> Result<(), VaultError> {
        let position = favourite
            .then(|| {
                after_last(
                    self.vaults
                        .values()
                        .flat_map(|state| state.entries.values())
                        .filter_map(|sealed| sealed.value.favourite()),
                )
            })
            .transpose()?;
        if self.live_entry(vault, item)?.favourite().is_some() == favourite {
            return Ok(());
        }
        self.update_entry(vault, item, |entry| {
            entry.set_favourite(position);
            Ok(())
        })
    }

    pub fn favourites(&self) -> Vec<(VaultId, ItemId)> {
        let mut favourites: Vec<_> = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, sealed)| (*vault, *item, &sealed.value))
            })
            .filter(|(_, _, entry)| entry.trashed().is_none())
            .filter_map(|(vault, item, entry)| {
                entry.favourite().map(|position| (position, vault, item))
            })
            .collect();
        favourites.sort();
        favourites
            .into_iter()
            .map(|(_, vault, item)| (vault, item))
            .collect()
    }

    pub fn reorder_favourite(
        &mut self,
        vault: VaultId,
        item: ItemId,
        index: usize,
    ) -> Result<(), VaultError> {
        if self.live_entry(vault, item)?.favourite().is_none() {
            return Err(VaultError::NotFound);
        }
        let ids = self.favourites();
        let mut changes = Vec::new();
        for ((vault, item), position) in renumber(&ids, (vault, item), index) {
            let entry = self.entry(vault, item)?;
            if entry.favourite() != Some(position) {
                let mut updated = entry.duplicate()?;
                updated.set_favourite(Some(position));
                updated.touch(unix_now());
                changes.push(Change::Entry(vault, item, Box::new(updated)));
            }
        }
        self.apply(changes)
    }

    pub fn trash_entry(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        let now = unix_now();
        self.update_entry(vault, item, |entry| {
            entry.set_trashed(Some(now));
            Ok(())
        })
    }

    pub fn restore_entry(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        let mut entry = self.trashed_entry(vault, item)?.duplicate()?;
        entry.set_trashed(None);
        entry.touch(unix_now());
        self.apply(vec![Change::Entry(vault, item, Box::new(entry))])
    }

    pub fn delete_forever(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        self.trashed_entry(vault, item)?;
        self.apply(vec![Change::Delete(vault, item)])
    }

    pub fn delete_forever_selection(
        &mut self,
        selection: &[(VaultId, ItemId)],
    ) -> Result<(), VaultError> {
        let unique: BTreeSet<(VaultId, ItemId)> = selection.iter().copied().collect();
        for (vault, item) in &unique {
            self.trashed_entry(*vault, *item)?;
        }
        self.apply(
            unique
                .into_iter()
                .map(|(vault, item)| Change::Delete(vault, item))
                .collect(),
        )
    }

    pub fn trash(&self) -> Vec<(VaultId, ItemId)> {
        let mut trashed: Vec<_> = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, sealed)| (*vault, *item, &sealed.value))
            })
            .filter_map(|(vault, item, entry)| {
                entry
                    .trashed()
                    .map(|when| (std::cmp::Reverse(when), vault, item))
            })
            .collect();
        trashed.sort();
        trashed
            .into_iter()
            .map(|(_, vault, item)| (vault, item))
            .collect()
    }

    pub fn search(&self, query: &str) -> Vec<(VaultId, ItemId)> {
        let query = query.trim().to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&query);
        self.vaults()
            .into_iter()
            .flat_map(|(vault, _)| {
                self.entries(vault)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(_, entry)| {
                        entry.issuer().is_some_and(matches)
                            || matches(entry.account())
                            || entry.name().is_some_and(matches)
                            || entry.tags().iter().any(|tag| matches(tag))
                    })
                    .map(move |(item, _)| (vault, item))
            })
            .collect()
    }

    pub fn possible_seed_swaps(&self, vault: VaultId) -> Result<BTreeSet<ItemId>, VaultError> {
        let mut groups: HashMap<(String, String), Vec<(ItemId, &Entry)>> = HashMap::new();
        for (id, sealed) in &self.state(vault)?.entries {
            if sealed.value.trashed().is_some() {
                continue;
            }
            groups
                .entry(account_key(sealed.value.otp()))
                .or_default()
                .push((*id, &sealed.value));
        }
        let mut flagged = BTreeSet::new();
        for members in groups.values() {
            for (index, (first, first_entry)) in members.iter().enumerate() {
                for (second, second_entry) in &members[index + 1..] {
                    if classify(first_entry.otp(), second_entry.otp()) == Match::PossibleSeedSwap {
                        flagged.insert(*first);
                        flagged.insert(*second);
                    }
                }
            }
        }
        Ok(flagged)
    }

    #[cfg(test)]
    pub(crate) fn insert_organisation_vault(
        &mut self,
        vault: VaultId,
        name: &str,
    ) -> Result<(), VaultError> {
        self.apply(vec![Change::Vault(
            vault,
            Vault::new(VaultKind::Organisation, name.to_owned(), 99)?,
        )])
    }

    pub(crate) fn state(&self, vault: VaultId) -> Result<&VaultState, VaultError> {
        self.vaults.get(&vault).ok_or(VaultError::NotFound)
    }

    fn personal_state(&self, vault: VaultId) -> Result<&VaultState, VaultError> {
        let state = self.state(vault)?;
        match state.vault.kind() {
            VaultKind::Personal => Ok(state),
            VaultKind::Organisation => Err(VaultError::OrganisationVault),
        }
    }

    fn folder(&self, vault: VaultId, folder: ItemId) -> Result<&Folder, VaultError> {
        self.state(vault)?
            .folders
            .get(&folder)
            .map(|sealed| &sealed.value)
            .ok_or(VaultError::NotFound)
    }

    fn check_parent(&self, state: &VaultState, parent: Option<ItemId>) -> Result<(), VaultError> {
        match parent {
            None => Ok(()),
            Some(parent) => match state.folders.get(&parent) {
                None => Err(VaultError::NotFound),
                Some(sealed) if sealed.value.parent().is_some() => Err(VaultError::FolderDepth),
                Some(_) => Ok(()),
            },
        }
    }

    fn live_entry(&self, vault: VaultId, item: ItemId) -> Result<&Entry, VaultError> {
        self.personal_state(vault)?;
        let entry = self.entry(vault, item)?;
        match entry.trashed() {
            Some(_) => Err(VaultError::Trashed),
            None => Ok(entry),
        }
    }

    fn trashed_entry(&self, vault: VaultId, item: ItemId) -> Result<&Entry, VaultError> {
        self.personal_state(vault)?;
        let entry = self.entry(vault, item)?;
        match entry.trashed() {
            Some(_) => Ok(entry),
            None => Err(VaultError::NotTrashed),
        }
    }

    fn update_entry(
        &mut self,
        vault: VaultId,
        item: ItemId,
        change: impl FnOnce(&mut Entry) -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        let mut entry = self.live_entry(vault, item)?.duplicate()?;
        change(&mut entry)?;
        entry.touch(unix_now());
        self.apply(vec![Change::Entry(vault, item, Box::new(entry))])
    }

    pub(crate) fn next_entry_order(&self, vault: VaultId) -> Result<u64, VaultError> {
        after_last(
            self.vaults
                .get(&vault)
                .into_iter()
                .flat_map(|state| state.entries.values())
                .map(|sealed| sealed.value.order()),
        )
    }

    fn free_id(&self, vault: VaultId, item: ItemId) -> Result<ItemId, VaultError> {
        let taken = self.vaults.get(&vault).is_some_and(|state| {
            state.entries.contains_key(&item) || state.folders.contains_key(&item)
        });
        if taken {
            Ok(ItemId(crate::envelope::random_id()?))
        } else {
            Ok(item)
        }
    }

    fn resign_all(&self) -> Vec<Change> {
        self.vaults
            .iter()
            .map(|(id, state)| Change::Vault(*id, state.vault.clone()))
            .collect()
    }

    pub(crate) fn apply(&mut self, changes: Vec<Change>) -> Result<(), VaultError> {
        if changes.is_empty() {
            return Ok(());
        }
        let changes = if self.needs_resigning() {
            self.resign_all().into_iter().chain(changes).collect()
        } else {
            changes
        };
        let mut staged = Staged::default();
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, CHAIN_SLOT)? != self.chain_slot {
            return Err(VaultError::Stale);
        }
        for change in &changes {
            self.write(&tx, change, &mut staged)?;
        }
        let mut chain = self.chain.clone();
        chain.signers = self.signers();
        for change in &changes {
            if let Change::DeleteVault(vault) = change {
                chain.heads.remove(vault);
            }
        }
        for (vault, history) in &staged.histories {
            let device = history.latest().ok_or(VaultError::InvalidField)?;
            let counter = history.counter(device).ok_or(VaultError::InvalidField)?;
            chain.heads.insert(*vault, (device, counter));
        }
        chain.generation = next_position(chain.generation)?;
        let sealed = chain.seal(&self.user_key, self.store)?;
        db::put_slot(&tx, CHAIN_SLOT, &sealed)?;
        tx.commit()?;
        self.revision = self.revision.wrapping_add(1);
        self.chain = chain;
        self.chain_slot = Some(sealed);
        self.absorb(changes, staged);
        Ok(())
    }

    fn write(
        &self,
        connection: &Connection,
        change: &Change,
        staged: &mut Staged,
    ) -> Result<(), VaultError> {
        match change {
            Change::Slot(name, data) => db::put_slot(connection, name, data)?,
            Change::Vault(id, vault) => {
                if !self.vaults.contains_key(id) && !staged.vault_keys.contains_key(id) {
                    let key = SymmetricKey::generate()?;
                    let wrapped = WrappedKey::wrap(
                        &self.user_key.derive(Purpose::KeyWrap),
                        &WrapContext::VaultKey { vault: *id },
                        &key,
                    )?;
                    staged.vault_keys.insert(*id, (key, wrapped));
                }
                let mut history = staged
                    .histories
                    .get(id)
                    .cloned()
                    .or_else(|| self.vaults.get(id).map(|state| state.history.clone()))
                    .unwrap_or_else(|| ManifestHistory::new(Suite::One.id(), self.argon2));
                history.keep_only(self.device);
                let (key, wrapped) = self.vault_key(staged, *id)?;
                let header = ManifestHeader {
                    vault: *id,
                    kind: vault.kind(),
                    device: self.device,
                    counter: next_position(history.counter(self.device).unwrap_or(0))?,
                    min_suite: history.min_suite().max(Suite::One.id()),
                    argon2: self.argon2,
                };
                let manifest = SignedManifest::seal(&self.signer, header, key, vault)?;
                history.accept(&manifest)?;
                db::put_vault(connection, *id, wrapped, &manifest, &history)?;
                staged.histories.insert(*id, history);
            }
            Change::DeleteVault(id) => {
                let known = self
                    .vaults
                    .get(id)
                    .map_or(0, |state| state.entries.len() + state.folders.len());
                db::delete_vault(connection, *id, known)?;
            }
            Change::Entry(vault, item, entry) => self.write_record(
                connection,
                staged,
                *vault,
                *item,
                RecordKind::Entry,
                &entry.to_cbor(),
            )?,
            Change::Folder(vault, item, folder) => self.write_record(
                connection,
                staged,
                *vault,
                *item,
                RecordKind::Folder,
                &folder.to_cbor(),
            )?,
            Change::Delete(vault, item) => {
                db::delete_record(connection, *vault, *item)?;
                staged.versions.remove(&(*vault, *item));
                staged.kinds.remove(&(*vault, *item));
            }
        }
        Ok(())
    }

    fn write_record(
        &self,
        connection: &Connection,
        staged: &mut Staged,
        vault: VaultId,
        item: ItemId,
        kind: RecordKind,
        plaintext: &[u8],
    ) -> Result<(), VaultError> {
        let state = self.vaults.get(&vault);
        let other_kind = state.is_some_and(|state| match kind {
            RecordKind::Entry => state.folders.contains_key(&item),
            RecordKind::Folder => state.entries.contains_key(&item),
        });
        if other_kind
            || staged
                .kinds
                .get(&(vault, item))
                .is_some_and(|staged| *staged != kind)
        {
            return Err(VaultError::InvalidField);
        }
        let existing = state.and_then(|state| match kind {
            RecordKind::Entry => state
                .entries
                .get(&item)
                .map(|sealed| (&sealed.key, sealed.kid, sealed.version)),
            RecordKind::Folder => state
                .folders
                .get(&item)
                .map(|sealed| (&sealed.key, sealed.kid, sealed.version)),
        });
        if existing.is_none() && !staged.item_keys.contains_key(&(vault, item)) {
            if kind == RecordKind::Entry {
                let count = staged
                    .entry_counts
                    .entry(vault)
                    .or_insert_with(|| state.map_or(0, |state| state.entries.len()));
                *count += 1;
                if *count > crate::MAX_VAULT_ENTRIES {
                    return Err(VaultError::TooLarge);
                }
            }
            staged.item_keys.insert(
                (vault, item),
                (
                    SymmetricKey::generate()?,
                    KeyId(crate::envelope::random_id()?),
                ),
            );
        }
        let version = next_position(
            staged
                .versions
                .get(&(vault, item))
                .copied()
                .or(existing.map(|(_, _, version)| version))
                .unwrap_or(0),
        )?;
        let (item_key, kid) = match existing {
            Some((key, kid, _)) => (key, kid),
            None => staged
                .item_keys
                .get(&(vault, item))
                .map(|(key, kid)| (key, *kid))
                .ok_or(VaultError::NotFound)?,
        };
        db::put_record(
            connection,
            &RecordContext {
                vault_id: vault,
                item_id: item,
                item_version: version,
            },
            &db::RecordKeys {
                vault_key: self.vault_key(staged, vault)?.0,
                item_key,
                kid,
            },
            plaintext,
        )?;
        staged.versions.insert((vault, item), version);
        staged.kinds.insert((vault, item), kind);
        Ok(())
    }

    fn vault_key<'a>(
        &'a self,
        staged: &'a Staged,
        vault: VaultId,
    ) -> Result<(&'a SymmetricKey, &'a WrappedKey), VaultError> {
        self.vaults
            .get(&vault)
            .map(|state| (&state.key, &state.wrapped_key))
            .or_else(|| {
                staged
                    .vault_keys
                    .get(&vault)
                    .map(|(key, wrapped)| (key, wrapped))
            })
            .ok_or(VaultError::NotFound)
    }

    fn absorb(&mut self, changes: Vec<Change>, mut staged: Staged) {
        for change in changes {
            match change {
                Change::Slot(..) => {}
                Change::Vault(id, vault) => {
                    let Some(history) = staged.histories.get(&id).cloned() else {
                        continue;
                    };
                    if let Some((key, wrapped_key)) = staged.vault_keys.remove(&id) {
                        self.vaults.insert(
                            id,
                            VaultState {
                                vault,
                                key,
                                wrapped_key,
                                history,
                                folders: BTreeMap::new(),
                                entries: BTreeMap::new(),
                            },
                        );
                    } else if let Some(state) = self.vaults.get_mut(&id) {
                        state.vault = vault;
                        state.history = history;
                    }
                }
                Change::DeleteVault(id) => {
                    self.vaults.remove(&id);
                }
                Change::Entry(vault, item, entry) => {
                    let version = staged.versions.get(&(vault, item)).copied().unwrap_or(1);
                    let fresh = staged.item_keys.remove(&(vault, item));
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        insert(&mut state.entries, item, *entry, version, fresh);
                    }
                }
                Change::Folder(vault, item, folder) => {
                    let version = staged.versions.get(&(vault, item)).copied().unwrap_or(1);
                    let fresh = staged.item_keys.remove(&(vault, item));
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        insert(&mut state.folders, item, folder, version, fresh);
                    }
                }
                Change::Delete(vault, item) => {
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.entries.remove(&item);
                        state.folders.remove(&item);
                    }
                }
            }
        }
    }
}

fn insert<T>(
    records: &mut BTreeMap<ItemId, Sealed<T>>,
    item: ItemId,
    value: T,
    version: u64,
    fresh: Option<(SymmetricKey, KeyId)>,
) {
    match (records.get_mut(&item), fresh) {
        (Some(sealed), _) => {
            sealed.value = value;
            sealed.version = version;
        }
        (None, Some((key, kid))) => {
            records.insert(
                item,
                Sealed {
                    value,
                    version,
                    key,
                    kid,
                },
            );
        }
        (None, None) => {}
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn remove_store_files(path: &Path) {
    db::remove(path);
}

#[cfg(feature = "fuzzing")]
pub(crate) fn decode_slot(selector: u8, bytes: &[u8], device_key: &dyn DeviceWrappingKey) -> bool {
    let ids = DeviceId([7; crate::ID_LEN]);
    let store = StoreId([9; crate::ID_LEN]);
    match selector % 4 {
        0 => {
            device::slot_version(bytes).is_ok()
                && device::open_keys(device_key, ids, store, bytes).is_ok()
        }
        1 => StoredIdentity::from_cbor(bytes).is_ok(),
        2 => Chain::open(&SymmetricKey::from_bytes([3; 32]), store, bytes).is_ok(),
        _ => store_from_cbor(bytes).is_ok_and(|decoded| store_to_cbor(decoded) == bytes),
    }
}

fn renumber<T: Copy + PartialEq>(ids: &[T], moved: T, index: usize) -> Vec<(T, u64)> {
    let mut ordered: Vec<T> = ids.iter().copied().filter(|id| *id != moved).collect();
    ordered.insert(index.min(ordered.len()), moved);
    ordered.into_iter().zip(0u64..).collect()
}

pub(crate) fn next_position(position: u64) -> Result<u64, VaultError> {
    position.checked_add(1).ok_or(VaultError::InvalidField)
}

pub(crate) fn after_last(positions: impl Iterator<Item = u64>) -> Result<u64, VaultError> {
    positions.max().map_or(Ok(0), next_position)
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn damage(error: VaultError) -> VaultError {
    match error {
        VaultError::Crypto(_)
        | VaultError::Malformed
        | VaultError::NonCanonical
        | VaultError::InvalidField
        | VaultError::TooLarge
        | VaultError::NotFound
        | VaultError::Envelope(
            EnvelopeError::Crypto(_)
            | EnvelopeError::Malformed
            | EnvelopeError::NonCanonical
            | EnvelopeError::TooLarge
            | EnvelopeError::WrongPurpose,
        ) => VaultError::Damaged,
        other => other,
    }
}

fn open_recovery_public(
    user_key: &SymmetricKey,
    bytes: &[u8],
) -> Result<SealingPublicKey, VaultError> {
    let public = WrappedKey::from_cbor(bytes)?.open_bytes(
        &user_key.derive(Purpose::KeyWrap),
        &WrapContext::RecoveryPublicKey,
    )?;
    Ok(SealingPublicKey::from_bytes(public)?)
}

type OpenedUserKey = (SymmetricKey, Option<(DeviceId, SigningKey)>, bool);

fn open_user_key(
    connection: &Connection,
    store: StoreId,
    unlock: Unlock<'_>,
) -> Result<OpenedUserKey, VaultError> {
    let required = |name| db::slot(connection, name)?.ok_or(VaultError::NotFound);
    Ok(match unlock {
        Unlock::Device(device_key) => {
            let identity = StoredIdentity::from_cbor(&required(IDENTITY_SLOT)?)?;
            let slot = required(DEVICE_SLOT)?;
            if device::slot_version(&slot)? == device::COMBINED_SLOT_VERSION {
                let keys = device::open_keys(device_key, identity.device, store, &slot)?;
                (keys.user_key, Some((identity.device, keys.signer)), false)
            } else {
                let user_key = device::open_legacy(
                    device_key,
                    &WrapContext::UserKeyByDevice {
                        device: identity.device,
                        store,
                    },
                    &slot,
                )?;
                let signer = identity.open_legacy(device_key)?;
                (user_key, Some((identity.device, signer)), true)
            }
        }
        Unlock::RecoveryKey(recovery_key) => (
            WrappedKey::from_cbor(&required(RECOVERY_SLOT)?)?.unwrap(
                &recovery_key.wrapping_key(),
                &WrapContext::UserKeyByRecovery,
            )?,
            None,
            false,
        ),
        Unlock::Password(password) => (
            PasswordSlot::from_cbor(&required(PASSWORD_SLOT)?)?
                .open(password, PasswordTarget::UserKey)?,
            None,
            false,
        ),
    })
}

fn device_slots(
    device_key: &dyn DeviceWrappingKey,
    store: StoreId,
    device: DeviceId,
    signer: &SigningKey,
    user_key: &SymmetricKey,
) -> Result<Vec<Change>, VaultError> {
    let slot = device::seal_keys(device_key, device, store, user_key, signer)?;
    let round_trips = device::open_keys(device_key, device, store, &slot).is_ok_and(|opened| {
        opened.user_key.recovery_id() == user_key.recovery_id()
            && opened.signer.verifying_key() == signer.verifying_key()
    });
    if !round_trips {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    }
    Ok(vec![
        Change::Slot(DEVICE_SLOT, slot),
        Change::Slot(IDENTITY_SLOT, StoredIdentity::to_cbor(device)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        directory: std::path::PathBuf,
        path: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn fixture() -> Fixture {
        let directory = std::env::temp_dir().join(format!(
            "astra-store-{}",
            hex::encode(astra_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        Fixture { directory, path }
    }

    struct Counting {
        key: astra_crypto::SubKey,
        wraps: std::cell::Cell<u32>,
        unwraps: std::cell::Cell<u32>,
    }

    impl Counting {
        fn new() -> Self {
            Self {
                key: SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap),
                wraps: std::cell::Cell::new(0),
                unwraps: std::cell::Cell::new(0),
            }
        }

        fn take(&self) -> (u32, u32) {
            (self.wraps.take(), self.unwraps.take())
        }
    }

    impl DeviceWrappingKey for Counting {
        fn kind(&self) -> astra_crypto::DeviceKeyKind {
            astra_crypto::DeviceKeyKind::Wrapping
        }

        fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
            self.wraps.set(self.wraps.get() + 1);
            let nonce = astra_crypto::Nonce::generate()?;
            let mut wrapped = nonce.as_bytes().to_vec();
            wrapped.extend(astra_crypto::encrypt(&self.key, &nonce, aad, key)?);
            Ok(wrapped)
        }

        fn unwrap(
            &self,
            aad: &[u8],
            wrapped: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            self.unwraps.set(self.unwraps.get() + 1);
            let (nonce, ciphertext) = wrapped
                .split_first_chunk::<{ astra_crypto::NONCE_LEN }>()
                .ok_or(CryptoError::DeviceKey)?;
            let plaintext = astra_crypto::decrypt(
                &self.key,
                &astra_crypto::Nonce::from_bytes(*nonce),
                aad,
                ciphertext,
            )?;
            Ok(zeroize::Zeroizing::new(plaintext.as_bytes().to_vec()))
        }
    }

    fn write_legacy_slots(store: &VaultStore, key: &Counting) {
        let kind = key.kind();
        let legacy = |context: &WrapContext, secret: &SymmetricKey| {
            let aad = device::slot_aad(crate::FORMAT_VERSION, context, kind);
            let blob = astra_crypto::wrap_with_device(key, &aad, secret).unwrap();
            device::slot_to_cbor(crate::FORMAT_VERSION, kind, blob)
        };
        let device_slot = legacy(
            &WrapContext::UserKeyByDevice {
                device: store.device,
                store: store.store,
            },
            &store.user_key,
        );
        let identity_key = legacy(
            &WrapContext::DeviceSigningKey {
                device: store.device,
            },
            store.signer.seed(),
        );
        db::put_slot(&store.connection, DEVICE_SLOT, &device_slot).unwrap();
        db::put_slot(
            &store.connection,
            IDENTITY_SLOT,
            &StoredIdentity::legacy_to_cbor(store.device, identity_key),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_two_slot_store_moves_to_one_device_slot_on_the_next_device_unlock() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = fixture();
        let key = Counting::new();
        let store = VaultStore::create(&fixture.path, Protection::Device(&key)).unwrap();
        assert_eq!(key.take(), (1, 1));
        let device = store.device;
        write_legacy_slots(&store, &key);
        let legacy = db::slot(&store.connection, DEVICE_SLOT).unwrap();
        key.take();
        drop(store);

        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o400)).unwrap();
        for _ in 0..2 {
            let read_only = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
            assert_eq!(key.take(), (0, 2));
            assert_eq!(read_only.device_id(), device);
            assert!(!read_only.needs_device_enrolment());
        }
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let connection = db::open(&fixture.path).unwrap();
        assert_eq!(db::slot(&connection, DEVICE_SLOT).unwrap(), legacy);
        drop(connection);
        key.take();

        let migrated = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (1, 3));
        assert_eq!(migrated.device_id(), device);
        assert!(!migrated.needs_device_enrolment());
        let slot = db::slot(&migrated.connection, DEVICE_SLOT)
            .unwrap()
            .unwrap();
        assert_eq!(
            device::slot_version(&slot).unwrap(),
            device::COMBINED_SLOT_VERSION
        );
        let identity = db::slot(&migrated.connection, IDENTITY_SLOT)
            .unwrap()
            .unwrap();
        assert_eq!(identity, StoredIdentity::to_cbor(device));
        drop(migrated);

        let unlocked = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (0, 1));
        unlocked.reauthenticate(Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (0, 1));
    }

    fn password() -> Protection<'static> {
        Protection::Password(b"correct horse battery", Argon2Profile::Constrained)
    }

    #[test]
    fn a_create_that_fails_after_the_file_exists_removes_it() {
        let fixture = fixture();
        assert_eq!(
            VaultStore::create_with(&fixture.path, password(), |_, _| Err(VaultError::Storage))
                .err(),
            Some(VaultError::Storage)
        );
        assert!(!fixture.path.exists());
        let panicked = std::panic::catch_unwind(|| {
            VaultStore::create_with(&fixture.path, password(), |_, _| panic!("injected"))
        });
        assert!(panicked.is_err());
        assert!(!fixture.path.exists());
        VaultStore::create(&fixture.path, password()).unwrap();
        assert!(fixture.path.exists());
        assert_eq!(
            VaultStore::create(&fixture.path, password()).err(),
            Some(VaultError::AlreadyExists)
        );
        assert!(fixture.path.exists());
    }

    #[test]
    fn discarding_a_new_store_removes_its_files() {
        let fixture = fixture();
        let store = VaultStore::create(&fixture.path, password()).unwrap();
        store.discard();
        assert!(!fixture.path.exists());
        VaultStore::create(&fixture.path, password()).unwrap();
    }

    #[test]
    fn delete_vault_refuses_a_personal_pointer_to_an_organisation_vault() {
        let fixture = fixture();
        let mut store = VaultStore::create(
            &fixture.path,
            Protection::Password(b"plain test password", Argon2Profile::Constrained),
        )
        .unwrap();
        let organisation = VaultId([9; crate::ID_LEN]);
        store
            .insert_organisation_vault(organisation, "Scala Studios")
            .unwrap();
        let client = store.create_vault("Calder Works").unwrap();
        store.chain.personal = organisation;
        assert_eq!(
            store.delete_vault(client, false).err(),
            Some(VaultError::OrganisationVault)
        );
        assert!(store.vault(client).is_some());
        store.rename_vault(client, "Calder Works Ltd").unwrap();
        drop(store);
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).err(),
            Some(VaultError::OrganisationVault)
        );
    }

    #[test]
    fn the_personal_pointer_and_signers_live_only_inside_the_sealed_chain() {
        let fixture = fixture();
        let store = VaultStore::create(
            &fixture.path,
            Protection::Password(b"plain test password", Argon2Profile::Constrained),
        )
        .unwrap();
        let personal = store.personal_vault();
        let chain = db::slot(&store.connection, CHAIN_SLOT).unwrap().unwrap();
        assert!(
            !chain
                .windows(crate::ID_LEN)
                .any(|window| window == personal.0)
        );
        let opened = Chain::open(&store.user_key, store.store, &chain).unwrap();
        assert_eq!(opened, store.chain);
        assert_eq!(opened.personal, personal);
        assert!(Chain::open(&store.user_key, StoreId([0; crate::ID_LEN]), &chain).is_err());
        let store_slot = db::slot(&store.connection, STORE_SLOT).unwrap().unwrap();
        assert_eq!(store_from_cbor(&store_slot).unwrap(), store.store);
        drop(store);
        let connection = db::open(&fixture.path).unwrap();
        let mut tampered = chain.clone();
        let last = tampered.len() - 20;
        tampered[last] ^= 1;
        db::put_slot(&connection, CHAIN_SLOT, &tampered).unwrap();
        assert!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).is_err()
        );
    }
}
