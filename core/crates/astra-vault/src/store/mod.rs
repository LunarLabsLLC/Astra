mod account;
mod db;
mod device;
mod identity;
mod legacy;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use astra_crypto::{
    Argon2Profile, CryptoError, DeviceWrappingKey, Purpose, RecoveryKey, SealingKey,
    SealingPublicKey, SigningKey, SubKey, Suite, SymmetricKey, VerifyingKey, sha256,
};
use astra_otp::{OtpKind, OtpUri};
use rusqlite::Connection;

use crate::backup::derive_restored_vault_id;
use crate::commit::{
    Commit, CommitHeader, RecordChange, record_set_digest, verify_chain, verify_signer,
};
use crate::model::duplicates::account_key;
use crate::model::folder::{RecordKind, record_kind};
use crate::registry::{
    Entry as RegistryEntry, EntryKind, Hash, LEGACY_REGISTRY_VERSION, RecoveryInfo, Registry,
    Signer, Via,
};
use crate::store::account::{AccountState, Keyring, RecoveryPublic};
use crate::store::identity::{Identity, StoredIdentity, store_from_cbor, store_to_cbor};
use crate::{
    AccountId, DeviceId, Entry, EntryEdit, EnvelopeError, Folder, ItemId, KeyId, Match,
    PasswordSlot, PasswordTarget, RecordContext, StoreId, Vault, VaultError, VaultId, VaultKind,
    WrapContext, WrappedKey, classify,
};

const DEVICE_SLOT: &str = "device";
const RECOVERY_SLOT: &str = "recovery";
const PASSWORD_SLOT: &str = "password";
const IDENTITY_SLOT: &str = "identity";
const STORE_SLOT: &str = "store";
const ACCOUNT_SLOT: &str = "account";
const RECOVERY_PUBLIC_SLOT: &str = "recovery-public";
const RECOVERY_DISPLAYED_SLOT: &str = "recovery-displayed";
const RECOVERY_PENDING_SLOT: &str = "recovery-pending";
const PASSWORD_IDENTITY_SLOT: &str = "password-identity";
const BOUND_SLOTS: [&str; 7] = [
    PASSWORD_SLOT,
    PASSWORD_IDENTITY_SLOT,
    RECOVERY_SLOT,
    RECOVERY_PUBLIC_SLOT,
    RECOVERY_DISPLAYED_SLOT,
    RECOVERY_PENDING_SLOT,
    IDENTITY_SLOT,
];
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
    pub recovery_key_saved: bool,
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
    head: Commit,
    pub(crate) folders: BTreeMap<ItemId, Sealed<Folder>>,
    pub(crate) entries: BTreeMap<ItemId, Sealed<Entry>>,
    tombstones: BTreeMap<ItemId, u64>,
}

pub(crate) enum Change {
    Slot(&'static str, Vec<u8>),
    DeleteSlot(&'static str),
    Registry(Vec<u8>),
    Vault(VaultId, Vault),
    DeleteVault(VaultId),
    Entry(VaultId, ItemId, Box<Entry>),
    Folder(VaultId, ItemId, Folder),
    Delete(VaultId, ItemId),
}

pub(crate) enum Fallback {
    Recovery(Box<SigningKey>, Hash, SealingPublicKey),
    Password,
}

enum Sealer<'a> {
    Device(&'a dyn DeviceWrappingKey),
    Password(SubKey),
}

struct Opened {
    user_key: SymmetricKey,
    session: Option<Identity>,
    password_identity: Option<SubKey>,
    legacy_slot: bool,
}

#[derive(Default)]
struct Staged {
    vault_keys: BTreeMap<VaultId, (SymmetricKey, WrappedKey)>,
    metas: BTreeMap<VaultId, Vault>,
    heads: BTreeMap<VaultId, Commit>,
    changes: BTreeMap<VaultId, BTreeMap<ItemId, RecordChange>>,
    item_keys: BTreeMap<(VaultId, ItemId), (SymmetricKey, KeyId)>,
    versions: BTreeMap<(VaultId, ItemId), u64>,
    tombstones: BTreeMap<(VaultId, ItemId), u64>,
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
    encryption: SymmetricKey,
    registry: Registry,
    pending: Vec<Vec<u8>>,
    read_only: Option<VaultError>,
    keyring: Keyring,
    account: AccountState,
    account_slot: Option<Vec<u8>>,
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
        let account = AccountId(crate::envelope::random_id()?);
        let personal = VaultId(crate::envelope::random_id()?);
        let identity = Identity::generate()?;
        let keyring = Keyring::generate(None)?;
        let (registry, pending) = new_registry(
            account,
            &user_key,
            &keyring,
            (identity.device, &identity.signer),
            Some(identity.encryption_public()?),
            personal,
            None,
        )?;
        let mut changes = vec![Change::Slot(STORE_SLOT, store_to_cbor(store))];
        let argon2 = match protection {
            Protection::Device(device_key) => {
                changes.extend(device_slots(
                    device_key,
                    store,
                    identity.parts(),
                    &user_key,
                )?);
                Argon2Profile::Constrained
            }
            Protection::Password(password, profile) => {
                crate::keys::require_strength(password)?;
                let (slot, identity_key) = PasswordSlot::seal_deriving(
                    password,
                    profile,
                    PasswordTarget::UserKey,
                    &user_key,
                )?;
                changes.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                changes.extend(password_identity_slots(
                    &identity_key,
                    store,
                    identity.parts(),
                )?);
                profile
            }
        };
        let Identity {
            device,
            signer,
            encryption,
        } = identity;
        let (connection, file) = db::create(path)?;
        let mut vault_store = Self {
            connection,
            user_key,
            store,
            identity: Some((device, signer.verifying_key())),
            device,
            signer,
            encryption,
            account: AccountState {
                account,
                generation: 0,
                epoch: registry.epoch(),
                registry: (0, [0; astra_crypto::KEY_LEN]),
                vaults: BTreeMap::new(),
                slots: BTreeMap::new(),
                fallback: None,
            },
            registry,
            pending,
            read_only: None,
            keyring,
            account_slot: None,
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
        let (connection, _) = db::open(path)?;
        Ok(UnlockMethods {
            device: db::slot(&connection, DEVICE_SLOT)?.is_some(),
            recovery_key: db::slot(&connection, RECOVERY_SLOT)?.is_some(),
            recovery_key_saved: db::slot(&connection, RECOVERY_SLOT)?.is_some()
                && db::slot(&connection, RECOVERY_DISPLAYED_SLOT)?.is_some(),
            password: db::slot(&connection, PASSWORD_SLOT)?.is_some(),
        })
    }

    pub fn unlock(path: &Path, unlock: Unlock<'_>) -> Result<Self, VaultError> {
        Self::unlock_with(path, unlock, Self::upgrade_identity)
    }

    fn unlock_with(
        path: &Path,
        unlock: Unlock<'_>,
        upgrade: impl FnOnce(&mut Self, &Sealer<'_>, bool) -> Result<(), VaultError>,
    ) -> Result<Self, VaultError> {
        let (connection, version) = db::open(path)?;
        let required = |name| db::slot(&connection, name)?.ok_or(VaultError::NotFound);
        let store = store_from_cbor(&required(STORE_SLOT)?)?;
        let identity_slot = db::slot(&connection, IDENTITY_SLOT)?;
        let password_slot = db::slot(&connection, PASSWORD_SLOT)?
            .map(|slot| PasswordSlot::from_cbor(&slot))
            .transpose()?;
        let (device_key, fallback) = match &unlock {
            Unlock::Device(device_key) => (Some(*device_key), None),
            Unlock::RecoveryKey(recovery_key) => (
                None,
                Some(Fallback::Recovery(
                    Box::new(recovery_key.signing_key()),
                    *recovery_key.recovery_id().as_bytes(),
                    recovery_key.sealing_key()?.public_key(),
                )),
            ),
            Unlock::Password(_) => (None, Some(Fallback::Password)),
        };
        let opened = open_user_key(&connection, store, unlock)?;
        let password_sealed = device_key.is_none() && opened.password_identity.is_some();
        let sealer = match (device_key, opened.password_identity) {
            (Some(device_key), _) => Some(Sealer::Device(device_key)),
            (None, Some(identity_key)) => Some(Sealer::Password(identity_key)),
            (None, None) => None,
        };
        let mut vault_store = Self::open_unlocked(
            connection,
            version,
            store,
            identity_slot,
            password_slot,
            opened.user_key,
            opened.session,
            fallback,
        )
        .map_err(damage)?;
        if let Some(sealer) = sealer
            && !vault_store
                .connection
                .is_readonly(rusqlite::MAIN_DB)
                .unwrap_or(true)
            && (opened.legacy_slot || vault_store.needs_identity_upgrade())
        {
            let _ = upgrade(&mut vault_store, &sealer, opened.legacy_slot);
        }
        if password_sealed && vault_store.needs_device_enrolment() {
            vault_store.read_only = Some(VaultError::NotEnrolled);
        }
        Ok(vault_store)
    }

    fn needs_identity_upgrade(&self) -> bool {
        if self.read_only.is_some() {
            return false;
        }
        let stale_fallback = self.account.fallback.is_some_and(|fallback| {
            fallback != self.device && self.registry.active(fallback).is_some()
        });
        stale_fallback
            || self.needs_device_enrolment()
            || self.registry.encryption_key(self.device) != public_of(&self.encryption)
    }

    fn upgrade_identity(
        &mut self,
        sealer: &Sealer<'_>,
        legacy_slot: bool,
    ) -> Result<(), VaultError> {
        let via = match sealer {
            Sealer::Device(_) => Via::DeviceCredential,
            Sealer::Password(_) => Via::PasswordCredential,
        };
        let mut registry = self.registry.clone();
        let (fresh, mut changes) = self.identity_changes(&mut registry, via, false)?;
        let mut slots = if fresh.is_some() || legacy_slot || self.needs_device_enrolment() {
            let parts = fresh.as_ref().map_or(self.parts(), Identity::parts);
            match sealer {
                Sealer::Device(device_key) => {
                    device_slots(*device_key, self.store, parts, &self.user_key)?
                }
                Sealer::Password(identity_key) => {
                    password_identity_slots(identity_key, self.store, parts)?
                }
            }
        } else {
            Vec::new()
        };
        slots.append(&mut changes);
        self.apply_with_identity(slots, fresh)
    }

    fn parts(&self) -> (DeviceId, &SigningKey, &SymmetricKey) {
        (self.device, &self.signer, &self.encryption)
    }

    fn identity_changes(
        &self,
        registry: &mut Registry,
        via: Via,
        rotate: bool,
    ) -> Result<(Option<Identity>, Vec<Change>), VaultError> {
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let mut changes = Vec::new();
        let stale: BTreeSet<DeviceId> = [
            self.identity.map(|(device, _)| device),
            self.account.fallback,
        ]
        .into_iter()
        .flatten()
        .filter(|old| *old != self.device && registry.active(*old).is_some())
        .collect();
        for old in stale {
            changes.push(Change::Registry(registry.append(
                EntryKind::ReplaceDevice {
                    old,
                    new: self.device,
                    last: final_counters(&self.vaults, old),
                },
                Signer::Device(self.device),
                &[&self.signer],
            )?));
        }
        if !rotate && registry.encryption_key(self.device) == public_of(&self.encryption) {
            return Ok((None, changes));
        }
        let fresh = Identity::generate()?;
        changes.push(Change::Registry(registry.append(
            EntryKind::AddDevice {
                device: fresh.device,
                key: fresh.signer.verifying_key(),
                encryption: Some(fresh.encryption_public()?),
                via,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?));
        changes.push(Change::Registry(registry.append(
            EntryKind::ReplaceDevice {
                old: self.device,
                new: fresh.device,
                last: final_counters(&self.vaults, self.device),
            },
            Signer::Device(fresh.device),
            &[&fresh.signer],
        )?));
        Ok((Some(fresh), changes))
    }

    fn apply_with_identity(
        &mut self,
        changes: Vec<Change>,
        fresh: Option<Identity>,
    ) -> Result<(), VaultError> {
        let previous_identity = self.identity.replace(match &fresh {
            Some(identity) => (identity.device, identity.signer.verifying_key()),
            None => (self.device, self.signer.verifying_key()),
        });
        let previous = fresh.map(|identity| {
            (
                std::mem::replace(&mut self.device, identity.device),
                std::mem::replace(&mut self.signer, identity.signer),
                std::mem::replace(&mut self.encryption, identity.encryption),
            )
        });
        let result = self.apply(changes);
        if result.is_err() {
            self.identity = previous_identity;
            if let Some((device, signer, encryption)) = previous {
                self.device = device;
                self.signer = signer;
                self.encryption = encryption;
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn open_unlocked(
        connection: Connection,
        version: i64,
        store: StoreId,
        identity_slot: Option<Vec<u8>>,
        password_slot: Option<PasswordSlot>,
        user_key: SymmetricKey,
        session: Option<Identity>,
        fallback: Option<Fallback>,
    ) -> Result<Self, VaultError> {
        let migrating = version == db::LEGACY_SCHEMA_VERSION;
        connection.execute_batch(if migrating {
            "BEGIN IMMEDIATE"
        } else {
            "BEGIN DEFERRED"
        })?;
        let password_only = db::slot(&connection, DEVICE_SLOT)?.is_none();
        let sealed_session = session.is_some();
        let Identity {
            device,
            signer,
            encryption,
        } = match session {
            Some(session) => session,
            None => Identity::generate()?,
        };
        let identity_device = identity_slot
            .as_deref()
            .and_then(|slot| StoredIdentity::from_cbor(slot).ok())
            .map(|identity| identity.device);
        if migrating {
            legacy::migrate(
                &connection,
                store,
                &user_key,
                (device, &signer),
                identity_device,
                fallback.as_ref(),
            )?;
        }
        let account_slot = db::slot(&connection, ACCOUNT_SLOT)?.ok_or(VaultError::NotFound)?;
        let account = AccountState::open(&user_key, store, &account_slot)?;
        let entries = db::registry(&connection)?;
        let mut registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        check_account(&registry, &account)?;
        if slot_digests(&connection)? != account.slots {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            &user_key,
            account.account,
            registry.epoch(),
            registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        let recovery_public = db::slot(&connection, RECOVERY_PUBLIC_SLOT)?
            .map(|slot| open_recovery_public(&user_key, &slot))
            .transpose()?;
        check_recovery(
            &registry,
            &keyring,
            recovery_public,
            db::slot(&connection, RECOVERY_SLOT)?.as_deref(),
            fallback.as_ref(),
        )?;
        let session_active = registry.active(device) == Some(signer.verifying_key());
        if sealed_session && !session_active && fallback.is_none() {
            return Err(VaultError::UnknownSigner);
        }
        let identity = if sealed_session && session_active {
            Some((device, signer.verifying_key()))
        } else {
            identity_device
                .and_then(|identity| registry.active(identity).map(|key| (identity, key)))
        };
        let (device, signer, encryption) = if sealed_session && !session_active {
            let fresh = Identity::generate()?;
            (fresh.device, fresh.signer, fresh.encryption)
        } else {
            (device, signer, encryption)
        };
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
            encryption,
            registry: registry.clone(),
            pending: Vec::new(),
            read_only: None,
            keyring,
            account,
            account_slot: Some(account_slot),
            recovery_public,
            recovery_displayed,
            argon2,
            vaults: BTreeMap::new(),
            instance: crate::envelope::random_id()?,
            revision: 0,
        };
        vault_store.load()?;
        if let Some(fallback) = &fallback
            && registry.active(device).is_none()
        {
            let previous = vault_store
                .account
                .fallback
                .filter(|own| Some(*own) != identity.map(|(identity, _)| identity));
            let unsealed_password_store = password_only
                && !(sealed_session
                    || db::slot(&vault_store.connection, PASSWORD_IDENTITY_SLOT)?.is_some());
            match fallback_enrolment(
                &mut registry,
                &vault_store,
                previous,
                fallback,
                unsealed_password_store,
            ) {
                Ok(entries) => {
                    vault_store.pending = entries;
                    vault_store.registry = registry;
                }
                Err(VaultError::NotEnrolled | VaultError::TooLarge) => {
                    vault_store.read_only = Some(VaultError::NotEnrolled);
                }
                Err(error) => return Err(error),
            }
        }
        vault_store.connection.execute_batch("COMMIT")?;
        if vault_store.vaults.values().any(|state| {
            vault_store
                .argon2
                .is_weaker_than(state.head.header().argon2)
        }) {
            return Err(VaultError::Downgrade);
        }
        Ok(vault_store)
    }

    pub fn reauthenticate(&self, unlock: Unlock<'_>) -> Result<(), VaultError> {
        let opened = open_user_key(&self.connection, self.store, unlock)?;
        if opened.user_key.recovery_id() != self.user_key.recovery_id() {
            return Err(VaultError::Crypto(CryptoError::Decrypt));
        }
        if let Some(session) = opened.session
            && self.identity != Some((session.device, session.signer.verifying_key()))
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
        let current = db::slot(&tx, ACCOUNT_SLOT)?;
        tx.commit()?;
        if current == self.account_slot {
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

    fn load(&mut self) -> Result<(), VaultError> {
        let pinned: BTreeSet<VaultId> = self.account.vaults.keys().copied().collect();
        if pinned != self.registry.vaults().keys().copied().collect() {
            return Err(VaultError::Rollback);
        }
        if db::stored_vaults(&self.connection)?
            .iter()
            .any(|vault| !pinned.contains(vault))
        {
            return Err(VaultError::Tampered);
        }
        let mut verified = Vec::new();
        for (vault, pin) in &self.account.vaults {
            let commits = db::commits(&self.connection, *vault)?
                .iter()
                .map(|bytes| Commit::from_cbor(bytes))
                .collect::<Result<Vec<_>, _>>()?;
            let (genesis, head) = verify_chain(&self.registry, &commits, *pin, *pin)?;
            let header = head.header();
            if header.vault != *vault || Some(&header.kind) != self.registry.vaults().get(vault) {
                return Err(VaultError::InvalidField);
            }
            let leaves = db::leaves(&self.connection, *vault)?;
            if header.records
                != (
                    leaves.len() as u64,
                    record_set_digest(*vault, header.epoch, &leaves),
                )
            {
                return Err(VaultError::Tampered);
            }
            verified.push((*vault, genesis.clone(), head.clone()));
        }
        for (vault, genesis, head) in verified {
            let key = genesis
                .header()
                .vault_key
                .ok_or(VaultError::InvalidField)?
                .unwrap(
                    &self.user_key.derive(Purpose::KeyWrap),
                    &WrapContext::VaultKey { vault },
                )?;
            self.vaults.insert(
                vault,
                VaultState {
                    vault: head.open_meta(&key)?,
                    key,
                    head,
                    folders: BTreeMap::new(),
                    entries: BTreeMap::new(),
                    tombstones: BTreeMap::new(),
                },
            );
        }
        if self.state(self.registry.personal())?.vault.kind() != VaultKind::Personal {
            return Err(VaultError::OrganisationVault);
        }
        for row in db::records(&self.connection)? {
            let state = self
                .vaults
                .get_mut(&row.vault)
                .ok_or(VaultError::NotFound)?;
            let (key, plaintext) =
                db::open_record(&row, &state.key, state.head.header().min_suite)?;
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
        for (vault, item, version) in db::tombstones(&self.connection)? {
            self.vaults
                .get_mut(&vault)
                .ok_or(VaultError::NotFound)?
                .tombstones
                .insert(item, version);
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
        let enrolled = !self.needs_device_enrolment();
        let via = match credential {
            Some(credential) => {
                let via = match credential {
                    Unlock::Device(_) => Via::DeviceCredential,
                    Unlock::RecoveryKey(_) => Via::Recovery,
                    Unlock::Password(_) => Via::PasswordCredential,
                };
                self.reauthenticate(credential)?;
                via
            }
            None if enrolled => return Err(VaultError::CredentialRequired),
            None => Via::DeviceCredential,
        };
        let mut registry = self.registry.clone();
        let (fresh, mut changes) = self.identity_changes(&mut registry, via, enrolled)?;
        let parts = fresh.as_ref().map_or(self.parts(), Identity::parts);
        let mut slots = device_slots(device_key, self.store, parts, &self.user_key)?;
        if db::slot(&self.connection, PASSWORD_IDENTITY_SLOT)?.is_some() {
            slots.push(Change::DeleteSlot(PASSWORD_IDENTITY_SLOT));
        }
        slots.append(&mut changes);
        self.apply_with_identity(slots, fresh)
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
            .any(|state| profile.is_weaker_than(state.head.header().argon2))
        {
            return Err(VaultError::Downgrade);
        }
        let (slot, identity_key) = PasswordSlot::seal_deriving(
            password,
            profile,
            PasswordTarget::UserKey,
            &self.user_key,
        )?;
        let mut changes = vec![Change::Slot(PASSWORD_SLOT, slot.to_cbor())];
        let mut fresh = None;
        if db::slot(&self.connection, DEVICE_SLOT)?.is_none() {
            let mut registry = self.registry.clone();
            let (identity, mut entries) =
                self.identity_changes(&mut registry, Via::PasswordCredential, false)?;
            let parts = identity.as_ref().map_or(self.parts(), Identity::parts);
            changes.extend(password_identity_slots(&identity_key, self.store, parts)?);
            changes.append(&mut entries);
            fresh = identity;
        }
        changes.extend(self.resign_all());
        let previous = std::mem::replace(&mut self.argon2, profile);
        self.apply_with_identity(changes, fresh)
            .inspect_err(|_| self.argon2 = previous)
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
        self.install_recovery(recovery_key, displayed, false)
    }

    pub fn install_pending_recovery_key(
        &mut self,
        recovery_key: &RecoveryKey,
    ) -> Result<(), VaultError> {
        self.install_recovery(recovery_key, false, true)
    }

    pub fn pending_recovery_key(&self) -> Result<Option<RecoveryKey>, VaultError> {
        let Some(slot) = db::slot(&self.connection, RECOVERY_PENDING_SLOT)? else {
            return Ok(None);
        };
        let public = self.recovery_public.ok_or(VaultError::Tampered)?;
        let recovery_key = RecoveryKey::from_key(WrappedKey::from_cbor(&slot)?.unwrap(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryKeyPending,
        )?);
        if recovery_key.sealing_key()?.public_key() != public {
            return Err(VaultError::Tampered);
        }
        Ok(Some(recovery_key))
    }

    pub fn confirm_recovery_key(&mut self) -> Result<(), VaultError> {
        let public = self.recovery_public.ok_or(VaultError::NoRecoveryKey)?;
        if db::slot(&self.connection, RECOVERY_PENDING_SLOT)?.is_none() {
            return Err(VaultError::NotFound);
        }
        let displayed = self.displayed_slot(&public)?;
        self.apply(vec![displayed, Change::DeleteSlot(RECOVERY_PENDING_SLOT)])?;
        self.recovery_displayed = true;
        Ok(())
    }

    pub fn discard_pending_recovery_key(&mut self) -> Result<(), VaultError> {
        self.apply(vec![Change::DeleteSlot(RECOVERY_PENDING_SLOT)])
    }

    fn install_recovery(
        &mut self,
        recovery_key: &RecoveryKey,
        displayed: bool,
        pending: bool,
    ) -> Result<(), VaultError> {
        let public = recovery_key.sealing_key()?.public_key();
        let recovery_slot = WrappedKey::wrap(
            &recovery_key.wrapping_key(),
            &WrapContext::UserKeyByRecovery,
            &self.user_key,
        )?
        .to_cbor();
        let sealed_public = WrappedKey::seal_bytes(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryPublicKey,
            &public.to_bytes(),
        )?;
        let recovery_signer = recovery_key.signing_key();
        let keyring = self.keyring.with_recovery(Some(RecoveryPublic {
            seal: public,
            sign: recovery_signer.verifying_key(),
        }));
        let mut registry = self.registry.clone();
        let set = registry.append(
            EntryKind::SetRecovery {
                recovery: Some(Box::new(RecoveryInfo {
                    id: *recovery_key.recovery_id().as_bytes(),
                    sign: recovery_signer.verifying_key(),
                    blob: sha256(&recovery_slot),
                })),
            },
            Signer::Device(self.device),
            &[&self.signer, &recovery_signer],
        )?;
        let ring = registry.append(
            EntryKind::Keyring {
                keyring: keyring.seal(&self.user_key, registry.account(), registry.epoch())?,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        let mut changes = vec![
            Change::Slot(RECOVERY_SLOT, recovery_slot),
            Change::Slot(RECOVERY_PUBLIC_SLOT, sealed_public.to_cbor()),
            Change::Registry(set),
            Change::Registry(ring),
        ];
        if displayed {
            changes.push(self.displayed_slot(&public)?);
        }
        changes.push(if pending {
            let sealed = WrappedKey::wrap(
                &self.user_key.derive(Purpose::KeyWrap),
                &WrapContext::RecoveryKeyPending,
                recovery_key.key(),
            )?;
            Change::Slot(RECOVERY_PENDING_SLOT, sealed.to_cbor())
        } else {
            Change::DeleteSlot(RECOVERY_PENDING_SLOT)
        });
        self.apply(changes)?;
        self.keyring = keyring;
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

    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn require_confirmed_recovery_key(&self) -> Result<(), VaultError> {
        let unconfirmed = self.recovery_public.is_some()
            && (!self.recovery_displayed
                || db::slot(&self.connection, RECOVERY_PENDING_SLOT)?.is_some());
        if unconfirmed {
            return Err(VaultError::RecoveryKeyUnconfirmed);
        }
        Ok(())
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
        self.registry.personal()
    }

    pub(crate) fn restored_vault_id(&self, backup: VaultId) -> Result<VaultId, VaultError> {
        derive_restored_vault_id(&self.user_key, backup, |id| self.registry.retired(id))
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
        let personal = self.registry.personal();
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

    pub fn next_counter_code(
        &mut self,
        vault: VaultId,
        item: ItemId,
    ) -> Result<zeroize::Zeroizing<String>, VaultError> {
        let entry = self.live_entry(vault, item)?;
        let OtpKind::Hotp { .. } = entry.kind() else {
            return Err(VaultError::NotCounterBased);
        };
        let code = zeroize::Zeroizing::new(entry.code(0)?);
        self.advance_counter(vault, item)?;
        Ok(code)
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
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let mut staged = Staged::default();
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        let mut registry = self.registry.clone();
        let mut entries = self.pending.clone();
        for change in &changes {
            match change {
                Change::Registry(entry) => {
                    registry.accept(&RegistryEntry::from_cbor(entry)?)?;
                    entries.push(entry.clone());
                }
                Change::Vault(vault, value) if !registry.vaults().contains_key(vault) => {
                    entries.push(registry.append(
                        EntryKind::VaultAdd {
                            vault: *vault,
                            kind: value.kind(),
                        },
                        Signer::Device(self.device),
                        &[&self.signer],
                    )?);
                }
                Change::DeleteVault(vault) => entries.push(registry.append(
                    EntryKind::VaultDelete { vault: *vault },
                    Signer::Device(self.device),
                    &[&self.signer],
                )?),
                _ => {}
            }
        }
        let first = if self.account_slot.is_some() {
            next_position(self.account.registry.0)?
        } else {
            0
        };
        for (seq, entry) in (first..).zip(&entries) {
            db::put_registry(&tx, seq, entry)?;
        }
        for change in &changes {
            self.write(&tx, change, &mut staged)?;
        }
        let deleted: BTreeSet<VaultId> = changes
            .iter()
            .filter_map(|change| match change {
                Change::DeleteVault(vault) => Some(*vault),
                _ => None,
            })
            .collect();
        let touched: BTreeSet<VaultId> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Vault(vault, _)
                | Change::Entry(vault, ..)
                | Change::Folder(vault, ..)
                | Change::Delete(vault, _) => Some(*vault),
                _ => None,
            })
            .filter(|vault| !deleted.contains(vault))
            .collect();
        for vault in touched {
            let commit = self.commit(&tx, &registry, &mut staged, vault)?;
            db::put_commit(&tx, vault, commit.header().seq, &commit.to_cbor())?;
            staged.heads.insert(vault, commit);
        }
        let mut account = self.account.clone();
        if !self.pending.is_empty() && self.needs_device_enrolment() {
            account.fallback = Some(self.device);
        }
        account.generation = next_position(account.generation)?;
        account.registry = registry.head();
        account.epoch = registry.epoch();
        for vault in &deleted {
            account.vaults.remove(vault);
        }
        for (vault, head) in &staged.heads {
            account
                .vaults
                .insert(*vault, (head.header().seq, head.hash()));
        }
        account.slots = slot_digests(&tx)?;
        let sealed = account.seal(&self.user_key, self.store)?;
        db::put_slot(&tx, ACCOUNT_SLOT, &sealed)?;
        tx.commit()?;
        self.revision = self.revision.wrapping_add(1);
        self.registry = registry;
        self.pending.clear();
        self.account = account;
        self.account_slot = Some(sealed);
        self.absorb(changes, staged);
        Ok(())
    }

    fn commit(
        &self,
        connection: &Connection,
        registry: &Registry,
        staged: &mut Staged,
        vault: VaultId,
    ) -> Result<Commit, VaultError> {
        let changes = staged.changes.remove(&vault).unwrap_or_default();
        let staged: &Staged = staged;
        let state = self.vaults.get(&vault);
        let meta = staged
            .metas
            .get(&vault)
            .or(state.map(|state| &state.vault))
            .ok_or(VaultError::NotFound)?;
        let previous = state.map(|state| &state.head);
        let mut header = CommitHeader::after(previous, vault, meta.kind(), self.device)?;
        header.registry = registry.head();
        header.epoch = registry.epoch();
        header.min_suite = header.min_suite.max(Suite::One.id());
        header.argon2 = self.argon2;
        if previous.is_none() {
            header.vault_key = Some(staged.vault_keys.get(&vault).ok_or(VaultError::NotFound)?.1);
        }
        header.changes = changes.into_values().collect();
        let leaves = db::leaves(connection, vault)?;
        header.records = (
            leaves.len() as u64,
            record_set_digest(vault, header.epoch, &leaves),
        );
        let commit = Commit::seal(&self.signer, header, self.vault_key(staged, vault)?, meta)?;
        match previous {
            Some(previous) => commit.check_follows(previous)?,
            None => commit.check_genesis()?,
        }
        verify_signer(registry, &commit)?;
        Ok(commit)
    }

    fn write(
        &self,
        connection: &Connection,
        change: &Change,
        staged: &mut Staged,
    ) -> Result<(), VaultError> {
        match change {
            Change::Slot(name, data) => db::put_slot(connection, name, data)?,
            Change::DeleteSlot(name) => db::delete_slot(connection, name)?,
            Change::Registry(_) => {}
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
                staged.metas.insert(*id, vault.clone());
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
                let base = self.base_version(*vault, *item);
                let version = next_position(
                    staged
                        .versions
                        .get(&(*vault, *item))
                        .copied()
                        .unwrap_or(base),
                )?;
                db::delete_record(connection, *vault, *item, version)?;
                staged.versions.remove(&(*vault, *item));
                staged.kinds.remove(&(*vault, *item));
                staged.item_keys.remove(&(*vault, *item));
                staged.tombstones.insert((*vault, *item), version);
                staged.changes.entry(*vault).or_default().insert(
                    *item,
                    RecordChange {
                        item: *item,
                        version,
                        base,
                        put: None,
                    },
                );
            }
        }
        Ok(())
    }

    fn base_version(&self, vault: VaultId, item: ItemId) -> u64 {
        self.vaults.get(&vault).map_or(0, |state| {
            state
                .entries
                .get(&item)
                .map(|sealed| sealed.version)
                .or_else(|| state.folders.get(&item).map(|sealed| sealed.version))
                .or_else(|| state.tombstones.get(&item).copied())
                .unwrap_or(0)
        })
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
        let existing = state
            .filter(|_| !staged.tombstones.contains_key(&(vault, item)))
            .and_then(|state| match kind {
                RecordKind::Entry => state
                    .entries
                    .get(&item)
                    .map(|sealed| (&sealed.key, sealed.kid)),
                RecordKind::Folder => state
                    .folders
                    .get(&item)
                    .map(|sealed| (&sealed.key, sealed.kid)),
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
        let base = self.base_version(vault, item);
        let version = next_position(
            staged
                .versions
                .get(&(vault, item))
                .or(staged.tombstones.get(&(vault, item)))
                .copied()
                .unwrap_or(base),
        )?;
        let (item_key, kid) = match existing {
            Some((key, kid)) => (key, kid),
            None => staged
                .item_keys
                .get(&(vault, item))
                .map(|(key, kid)| (key, *kid))
                .ok_or(VaultError::NotFound)?,
        };
        let hashes = db::put_record(
            connection,
            &RecordContext {
                vault_id: vault,
                item_id: item,
                item_version: version,
            },
            &db::RecordKeys {
                vault_key: self.vault_key(staged, vault)?,
                item_key,
                kid,
            },
            plaintext,
        )?;
        staged.versions.insert((vault, item), version);
        staged.kinds.insert((vault, item), kind);
        staged.tombstones.remove(&(vault, item));
        staged.changes.entry(vault).or_default().insert(
            item,
            RecordChange {
                item,
                version,
                base,
                put: Some(hashes),
            },
        );
        Ok(())
    }

    fn vault_key<'a>(
        &'a self,
        staged: &'a Staged,
        vault: VaultId,
    ) -> Result<&'a SymmetricKey, VaultError> {
        self.vaults
            .get(&vault)
            .map(|state| &state.key)
            .or_else(|| staged.vault_keys.get(&vault).map(|(key, _)| key))
            .ok_or(VaultError::NotFound)
    }

    fn absorb(&mut self, changes: Vec<Change>, mut staged: Staged) {
        for change in changes {
            match change {
                Change::Slot(..) | Change::DeleteSlot(_) | Change::Registry(_) => {}
                Change::Vault(id, vault) => {
                    if let Some((key, _)) = staged.vault_keys.remove(&id)
                        && let Some(head) = staged.heads.get(&id)
                    {
                        self.vaults.insert(
                            id,
                            VaultState {
                                vault,
                                key,
                                head: head.clone(),
                                folders: BTreeMap::new(),
                                entries: BTreeMap::new(),
                                tombstones: BTreeMap::new(),
                            },
                        );
                    } else if let Some(state) = self.vaults.get_mut(&id) {
                        state.vault = vault;
                    }
                }
                Change::DeleteVault(id) => {
                    self.vaults.remove(&id);
                }
                Change::Entry(vault, item, entry) => {
                    let version = staged.versions.get(&(vault, item)).copied().unwrap_or(1);
                    let fresh = staged.item_keys.remove(&(vault, item));
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.tombstones.remove(&item);
                        insert(&mut state.entries, item, *entry, version, fresh);
                    }
                }
                Change::Folder(vault, item, folder) => {
                    let version = staged.versions.get(&(vault, item)).copied().unwrap_or(1);
                    let fresh = staged.item_keys.remove(&(vault, item));
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.tombstones.remove(&item);
                        insert(&mut state.folders, item, folder, version, fresh);
                    }
                }
                Change::Delete(vault, item) => {
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.entries.remove(&item);
                        state.folders.remove(&item);
                        if let Some(version) = staged.tombstones.get(&(vault, item)) {
                            state.tombstones.insert(item, *version);
                        }
                    }
                }
            }
        }
        for (vault, head) in staged.heads {
            if let Some(state) = self.vaults.get_mut(&vault) {
                state.head = head;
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
    match selector % 5 {
        0 => {
            device::slot_version(bytes).is_ok()
                && device::open_keys(device_key, ids, store, bytes).is_ok()
        }
        1 => StoredIdentity::from_cbor(bytes).is_ok(),
        2 => AccountState::open(&SymmetricKey::from_bytes([3; 32]), store, bytes).is_ok(),
        3 => store_from_cbor(bytes).is_ok_and(|decoded| store_to_cbor(decoded) == bytes),
        _ => Identity::open_under_password(
            &SymmetricKey::from_bytes([0x70; 32]).derive(Purpose::PasswordIdentity),
            DeviceId([0xd0; crate::ID_LEN]),
            StoreId([0x5a; crate::ID_LEN]),
            bytes,
        )
        .is_ok(),
    }
}

pub(crate) fn new_registry(
    account: AccountId,
    user_key: &SymmetricKey,
    keyring: &Keyring,
    (device, signer): (DeviceId, &SigningKey),
    encryption: Option<SealingPublicKey>,
    personal: VaultId,
    recovery: Option<(RecoveryInfo, &SigningKey)>,
) -> Result<(Registry, Vec<Vec<u8>>), VaultError> {
    let version = if encryption.is_some() {
        crate::registry::REGISTRY_VERSION
    } else {
        LEGACY_REGISTRY_VERSION
    };
    let mut keys = vec![signer];
    keys.extend(recovery.map(|(_, key)| key));
    let (mut registry, genesis) = Registry::genesis(
        version,
        account,
        EntryKind::Genesis {
            device,
            key: signer.verifying_key(),
            encryption,
            personal,
            server: crate::registry::LOCAL_SERVER.to_owned(),
            recovery: recovery.map(|(info, _)| Box::new(info)),
        },
        &keys,
    )?;
    let ring = registry.append_versioned(
        version,
        EntryKind::Keyring {
            keyring: keyring.seal(user_key, account, registry.epoch())?,
        },
        Signer::Device(device),
        &[signer],
    )?;
    Ok((registry, vec![genesis, ring]))
}

fn recovery_hold_ended(registry: &Registry) -> bool {
    registry.is_local()
}

fn fallback_enrolment(
    registry: &mut Registry,
    session: &VaultStore,
    previous: Option<DeviceId>,
    fallback: &Fallback,
    unsealed_password_store: bool,
) -> Result<Vec<Vec<u8>>, VaultError> {
    let (device, signer, encryption) = session.parts();
    let key = signer.verifying_key();
    let mut entries = vec![match fallback {
        Fallback::Recovery(recovery, id, _)
            if registry.recovery().is_some_and(|known| known.id == *id)
                && recovery_hold_ended(registry) =>
        {
            registry.append(
                EntryKind::AddDevice {
                    device,
                    key,
                    encryption: public_of(encryption),
                    via: Via::Recovery,
                },
                Signer::Recovery(*id),
                &[recovery],
            )?
        }
        Fallback::Password if unsealed_password_store && registry.is_legacy() => registry
            .append_versioned(
                LEGACY_REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device,
                    key,
                    encryption: None,
                    via: Via::PasswordCredential,
                },
                Signer::Device(device),
                &[signer],
            )?,
        _ => return Err(VaultError::NotEnrolled),
    }];
    if let Some(old) = previous.filter(|old| *old != device && registry.active(*old).is_some()) {
        entries.push(registry.append(
            EntryKind::ReplaceDevice {
                old,
                new: device,
                last: final_counters(&session.vaults, old),
            },
            Signer::Device(device),
            &[signer],
        )?);
    }
    Ok(entries)
}

fn public_of(encryption: &SymmetricKey) -> Option<SealingPublicKey> {
    SealingKey::from_seed(encryption)
        .ok()
        .map(|key| key.public_key())
}

fn final_counters(
    vaults: &BTreeMap<VaultId, VaultState>,
    device: DeviceId,
) -> BTreeMap<VaultId, u64> {
    vaults
        .iter()
        .filter_map(|(vault, state)| {
            state
                .head
                .header()
                .counters
                .get(&device)
                .map(|counter| (*vault, *counter))
        })
        .collect()
}

fn check_account(registry: &Registry, account: &AccountState) -> Result<(), VaultError> {
    if registry.account() != account.account || registry.epoch() != account.epoch {
        return Err(VaultError::Tampered);
    }
    match registry.head().0.cmp(&account.registry.0) {
        std::cmp::Ordering::Less => Err(VaultError::Rollback),
        std::cmp::Ordering::Equal if registry.head().1 == account.registry.1 => Ok(()),
        _ => Err(VaultError::Tampered),
    }
}

fn check_recovery(
    registry: &Registry,
    keyring: &Keyring,
    recovery_public: Option<SealingPublicKey>,
    recovery_slot: Option<&[u8]>,
    fallback: Option<&Fallback>,
) -> Result<(), VaultError> {
    if let Some(Fallback::Recovery(signer, id, seal)) = fallback
        && (recovery_public.is_some_and(|public| public != *seal)
            || keyring.recovery.is_some_and(|public| public.seal != *seal)
            || registry
                .recovery()
                .is_some_and(|info| info.id != *id || info.sign != signer.verifying_key()))
    {
        return Err(VaultError::Tampered);
    }
    let consistent = match (registry.recovery(), keyring.recovery) {
        (Some(info), Some(public)) => {
            recovery_slot.map(sha256) == Some(info.blob)
                && public.sign == info.sign
                && recovery_public == Some(public.seal)
        }
        (None, None) => true,
        _ => false,
    };
    if consistent {
        Ok(())
    } else {
        Err(VaultError::Tampered)
    }
}

fn slot_digests(connection: &Connection) -> Result<BTreeMap<String, Hash>, VaultError> {
    let mut digests = BTreeMap::new();
    for name in BOUND_SLOTS {
        if let Some(data) = db::slot(connection, name)? {
            digests.insert(name.to_owned(), sha256(&data));
        }
    }
    Ok(digests)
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

fn open_user_key(
    connection: &Connection,
    store: StoreId,
    unlock: Unlock<'_>,
) -> Result<Opened, VaultError> {
    let required = |name| db::slot(connection, name)?.ok_or(VaultError::NotFound);
    Ok(match unlock {
        Unlock::Device(device_key) => {
            let identity = StoredIdentity::from_cbor(&required(IDENTITY_SLOT)?)?;
            let slot = required(DEVICE_SLOT)?;
            let version = device::slot_version(&slot)?;
            let (user_key, signer, encryption) = if version == device::FORMAT_VERSION_LEGACY {
                let user_key = device::open_legacy(
                    device_key,
                    &WrapContext::UserKeyByDevice {
                        device: identity.device,
                        store,
                    },
                    &slot,
                )?;
                (user_key, identity.open_legacy(device_key)?, None)
            } else {
                let keys = device::open_keys(device_key, identity.device, store, &slot)?;
                (keys.user_key, keys.signer, keys.encryption)
            };
            let legacy_slot = encryption.is_none();
            Opened {
                user_key,
                session: Some(Identity {
                    device: identity.device,
                    signer,
                    encryption: match encryption {
                        Some(encryption) => encryption,
                        None => SymmetricKey::generate()?,
                    },
                }),
                password_identity: None,
                legacy_slot,
            }
        }
        Unlock::RecoveryKey(recovery_key) => Opened {
            user_key: WrappedKey::from_cbor(&required(RECOVERY_SLOT)?)?.unwrap(
                &recovery_key.wrapping_key(),
                &WrapContext::UserKeyByRecovery,
            )?,
            session: None,
            password_identity: None,
            legacy_slot: false,
        },
        Unlock::Password(password) => {
            let (user_key, identity_key) = PasswordSlot::from_cbor(&required(PASSWORD_SLOT)?)?
                .open_deriving(password, PasswordTarget::UserKey)?;
            if db::slot(connection, DEVICE_SLOT)?.is_some() {
                return Ok(Opened {
                    user_key,
                    session: None,
                    password_identity: None,
                    legacy_slot: false,
                });
            }
            let session = match (
                db::slot(connection, IDENTITY_SLOT)?,
                db::slot(connection, PASSWORD_IDENTITY_SLOT)?,
            ) {
                (Some(identity), Some(sealed)) => Some(Identity::open_under_password(
                    &identity_key,
                    StoredIdentity::from_cbor(&identity)?.device,
                    store,
                    &sealed,
                )?),
                _ => None,
            };
            Opened {
                user_key,
                session,
                password_identity: Some(identity_key),
                legacy_slot: false,
            }
        }
    })
}

fn device_slots(
    device_key: &dyn DeviceWrappingKey,
    store: StoreId,
    (device, signer, encryption): (DeviceId, &SigningKey, &SymmetricKey),
    user_key: &SymmetricKey,
) -> Result<Vec<Change>, VaultError> {
    let slot = device::seal_keys(device_key, device, store, user_key, signer, encryption)?;
    let round_trips = device::open_keys(device_key, device, store, &slot).is_ok_and(|opened| {
        opened.user_key.recovery_id() == user_key.recovery_id()
            && opened.signer.verifying_key() == signer.verifying_key()
            && opened
                .encryption
                .is_some_and(|opened| public_of(&opened) == public_of(encryption))
    });
    if !round_trips {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    }
    Ok(vec![
        Change::Slot(DEVICE_SLOT, slot),
        Change::Slot(IDENTITY_SLOT, StoredIdentity::to_cbor(device)),
    ])
}

fn password_identity_slots(
    identity_key: &SubKey,
    store: StoreId,
    parts: (DeviceId, &SigningKey, &SymmetricKey),
) -> Result<Vec<Change>, VaultError> {
    let sealed = crate::store::identity::seal_password_identity(
        identity_key,
        store,
        parts,
        astra_crypto::Nonce::generate()?,
    )?;
    Ok(vec![
        Change::Slot(PASSWORD_IDENTITY_SLOT, sealed),
        Change::Slot(IDENTITY_SLOT, StoredIdentity::to_cbor(parts.0)),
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
        fn fixed() -> Self {
            Self {
                key: SymmetricKey::from_bytes([7; 32]).derive(Purpose::KeyWrap),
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

    #[cfg(unix)]
    #[test]
    fn a_two_slot_store_moves_to_one_device_slot_on_the_next_device_unlock() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/v1-two-slot.sqlite"
            ),
            &fixture.path,
        )
        .unwrap();
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([5; 32]));
        drop(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap());
        let key = Counting::fixed();
        let (connection, version) = db::open(&fixture.path).unwrap();
        assert_eq!(version, db::SCHEMA_VERSION);
        let legacy = db::slot(&connection, DEVICE_SLOT).unwrap().unwrap();
        assert_ne!(
            device::slot_version(&legacy).unwrap(),
            device::COMBINED_SLOT_VERSION
        );
        drop(connection);

        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let mut device = None;
        for _ in 0..2 {
            let read_only = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
            assert_eq!(key.take(), (0, 2));
            assert!(!read_only.needs_device_enrolment());
            assert!(device.is_none_or(|device| device == read_only.device_id()));
            device = Some(read_only.device_id());
        }
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (connection, _) = db::open(&fixture.path).unwrap();
        assert_eq!(db::slot(&connection, DEVICE_SLOT).unwrap(), Some(legacy));
        drop(connection);

        let migrated = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (1, 3));
        let old = device.unwrap();
        assert_ne!(migrated.device_id(), old);
        assert!(!migrated.needs_device_enrolment());
        assert_eq!(
            migrated.registry.active_devices().collect::<Vec<_>>(),
            [migrated.device_id()]
        );
        assert_eq!(
            migrated.registry.encryption_key(migrated.device_id()),
            public_of(&migrated.encryption)
        );
        let slot = db::slot(&migrated.connection, DEVICE_SLOT)
            .unwrap()
            .unwrap();
        assert_eq!(
            device::slot_version(&slot).unwrap(),
            device::IDENTITY_SLOT_VERSION
        );
        let identity = db::slot(&migrated.connection, IDENTITY_SLOT)
            .unwrap()
            .unwrap();
        assert_eq!(identity, StoredIdentity::to_cbor(migrated.device_id()));
        drop(migrated);

        let unlocked = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (0, 1));
        unlocked.reauthenticate(Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (0, 1));
    }

    const FIXTURE_PASSWORD: &[u8] = b"legacy master password";

    fn copy_fixture(fixture: &Fixture, name: &str) {
        std::fs::create_dir_all(&fixture.directory).unwrap();
        std::fs::copy(
            format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR")),
            &fixture.path,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    }

    fn assert_one_enrolled_device(store: &VaultStore) {
        assert!(!store.registry.is_legacy());
        assert!(!store.needs_device_enrolment());
        assert_eq!(
            store.registry.active_devices().collect::<Vec<_>>(),
            [store.device]
        );
        assert_eq!(
            store.registry.encryption_key(store.device),
            public_of(&store.encryption)
        );
    }

    #[test]
    fn stores_made_before_version_2_keep_their_device_enrolled() {
        let key = Counting::fixed();
        for (name, unlock) in [
            ("v2-password.sqlite", Unlock::Password(FIXTURE_PASSWORD)),
            (
                "v2-password-recovery.sqlite",
                Unlock::Password(FIXTURE_PASSWORD),
            ),
            ("v2-device.sqlite", Unlock::Device(&key)),
            ("v2-device-password.sqlite", Unlock::Device(&key)),
            ("v2-migrated-device.sqlite", Unlock::Device(&key)),
            (
                "v2-migrated-password.sqlite",
                Unlock::Password(FIXTURE_PASSWORD),
            ),
        ] {
            let fixture = fixture();
            copy_fixture(&fixture, name);
            let again = match unlock {
                Unlock::Device(_) => Unlock::Device(&key),
                _ => Unlock::Password(FIXTURE_PASSWORD),
            };
            let mut store = VaultStore::unlock(&fixture.path, unlock).unwrap();
            assert_one_enrolled_device(&store);
            assert_eq!(store.vaults().len(), 2, "{name}");
            let device = store.device;
            store
                .rename_vault(store.personal_vault(), "Migrated")
                .unwrap();
            drop(store);
            let before = std::fs::read(&fixture.path).unwrap();
            let store = VaultStore::unlock(&fixture.path, again).unwrap();
            assert_one_enrolled_device(&store);
            assert_eq!(store.device, device, "{name}");
            assert_eq!(
                store.vault(store.personal_vault()).unwrap().name(),
                "Migrated"
            );
            drop(store);
            assert_eq!(std::fs::read(&fixture.path).unwrap(), before, "{name}");
        }
    }

    #[test]
    fn a_store_made_before_version_2_still_enrols_with_its_recovery_key() {
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([5; 32]));
        let key = Counting::fixed();
        let fixture = fixture();
        copy_fixture(&fixture, "v2-device.sqlite");
        drop(VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap());
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        store
            .rename_vault(store.personal_vault(), "Recovered")
            .unwrap();
        let replacement = Counting::fixed();
        store.set_device_key(&replacement, None).unwrap();
        assert_one_enrolled_device(&store);
        drop(store);
        assert_one_enrolled_device(
            &VaultStore::unlock(&fixture.path, Unlock::Device(&replacement)).unwrap(),
        );

        let fixture = self::fixture();
        copy_fixture(&fixture, "v2-device-password.sqlite");
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::Password(FIXTURE_PASSWORD)).unwrap();
        assert_eq!(
            store.rename_vault(store.personal_vault(), "Refused").err(),
            Some(VaultError::NotEnrolled)
        );
        assert!(store.registry.is_legacy());
    }

    #[test]
    fn a_password_store_made_before_version_2_first_opened_by_recovery_key_needs_a_new_password() {
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([5; 32]));
        let fixture = fixture();
        copy_fixture(&fixture, "v2-password-recovery.sqlite");
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        store
            .rename_vault(store.personal_vault(), "Recovered")
            .unwrap();
        drop(store);
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::Password(FIXTURE_PASSWORD)).unwrap();
        assert_eq!(
            store.rename_vault(store.personal_vault(), "Refused").err(),
            Some(VaultError::NotEnrolled)
        );
        drop(store);
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        store
            .set_master_password(FIXTURE_PASSWORD, Argon2Profile::Constrained)
            .unwrap();
        assert_one_enrolled_device(&store);
        drop(store);
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::Password(FIXTURE_PASSWORD)).unwrap();
        assert_one_enrolled_device(&store);
        store
            .rename_vault(store.personal_vault(), "Written")
            .unwrap();
    }

    #[test]
    fn a_failed_identity_upgrade_leaves_a_password_store_read_only_and_unchanged() {
        let fixture = fixture();
        copy_fixture(&fixture, "v2-password.sqlite");
        let before = std::fs::read(&fixture.path).unwrap();
        let mut store = VaultStore::unlock_with(
            &fixture.path,
            Unlock::Password(FIXTURE_PASSWORD),
            |_, _, _| Err(VaultError::Storage),
        )
        .unwrap();
        assert!(store.needs_device_enrolment());
        assert_eq!(
            store.create_vault("Work").err(),
            Some(VaultError::NotEnrolled)
        );
        drop(store);
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::Password(FIXTURE_PASSWORD)).unwrap();
        assert_one_enrolled_device(&store);
        store.create_vault("Work").unwrap();
    }

    #[test]
    fn a_recovery_enrolment_waits_for_the_hold_only_on_a_server_registry() {
        let identity = Identity::generate().unwrap();
        let registry = |server: &str| {
            Registry::genesis(
                crate::registry::REGISTRY_VERSION,
                AccountId([1; crate::ID_LEN]),
                EntryKind::Genesis {
                    device: identity.device,
                    key: identity.signer.verifying_key(),
                    encryption: Some(identity.encryption_public().unwrap()),
                    personal: VaultId([2; crate::ID_LEN]),
                    server: server.to_owned(),
                    recovery: None,
                },
                &[&identity.signer],
            )
            .unwrap()
            .0
        };
        assert!(recovery_hold_ended(&registry(
            crate::registry::LOCAL_SERVER
        )));
        assert!(!recovery_hold_ended(&registry("https://sync.scala.gg")));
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
    fn organisation_vaults_are_not_writable_through_personal_operations() {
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
        assert_eq!(
            store.delete_vault(organisation, false).err(),
            Some(VaultError::OrganisationVault)
        );
        assert_eq!(
            store.rename_vault(organisation, "Renamed").err(),
            Some(VaultError::OrganisationVault)
        );
        drop(store);
        let store =
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).unwrap();
        assert_eq!(
            store.vault(organisation).map(Vault::kind),
            Some(VaultKind::Organisation)
        );
        assert_eq!(
            store.vault(store.personal_vault()).map(Vault::kind),
            Some(VaultKind::Personal)
        );
    }

    #[test]
    fn password_unlocks_keep_one_identity_and_never_retire_other_machines() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        let paired = add_devices(&mut store, 1)[0];
        let genesis = store.device;
        drop(store);
        for _ in 0..3 {
            let mut store = unlock_with_password(&fixture.path);
            store.create_vault("Work").unwrap();
            assert_eq!(store.device, genesis);
            assert!(!store.needs_device_enrolment());
            assert_eq!(store.registry.active_devices().count(), 2);
        }
        let mut recovered =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        recovered.create_vault("Recovered").unwrap();
        let session = recovered.device;
        assert!(recovered.needs_device_enrolment());
        assert!(recovered.registry.active(genesis).is_some());
        assert_eq!(recovered.account.fallback, Some(session));
        drop(recovered);
        let store = unlock_with_password(&fixture.path);
        assert_eq!(store.device, genesis);
        assert!(store.registry.active(session).is_none());
        assert!(store.registry.active(paired).is_some());
        assert_eq!(store.registry.active_devices().count(), 2);
    }

    #[test]
    fn a_restored_vault_id_is_not_derived_from_public_data() {
        use crate::{BackupFile, BackupProtection, BackupUnlock};
        use serde_bytes::ByteArray;
        let source_fixture = fixture();
        let target_fixture = fixture();
        let mut source = VaultStore::create(&source_fixture.path, password()).unwrap();
        let work = source.create_vault("Work").unwrap();
        let backup_password = b"correct horse battery";
        let bytes = source
            .create_backup(BackupProtection::Password(backup_password), None)
            .unwrap();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::Password(backup_password))
            .unwrap();
        let mut target = VaultStore::create(&target_fixture.path, password()).unwrap();
        target.restore_backup(&contents).unwrap();
        let personal = target.personal_vault();
        let restored = target
            .vaults()
            .into_iter()
            .map(|(id, _)| id)
            .find(|id| *id != personal)
            .unwrap();
        let public = sha256(&crate::cbor::encode(&(
            "astra/v1/restored-vault",
            ByteArray::new(target.registry.account().0),
            ByteArray::new(work.0),
            0u64,
        )));
        assert_ne!(restored, work);
        assert_ne!(restored.0[..], public[..crate::ID_LEN]);
    }

    #[test]
    fn a_new_store_seals_its_identity_and_records_no_fallback_device() {
        let device_fixture = fixture();
        let device_key = Counting::fixed();
        let store =
            VaultStore::create(&device_fixture.path, Protection::Device(&device_key)).unwrap();
        assert_eq!(store.account.fallback, None);
        assert!(!store.needs_device_enrolment());
        let password_fixture = fixture();
        let store = VaultStore::create(&password_fixture.path, password()).unwrap();
        assert_eq!(store.account.fallback, None);
        assert!(!store.needs_device_enrolment());
        assert_eq!(
            store.registry.encryption_key(store.device),
            public_of(&store.encryption)
        );
        assert!(
            db::slot(&store.connection, PASSWORD_IDENTITY_SLOT)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_recovery_enrolment_at_the_device_cap_opens_read_only() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        add_devices(&mut store, crate::registry::MAX_ACTIVE_DEVICES - 1);
        drop(store);
        let before = std::fs::read(&fixture.path).unwrap();
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        assert_eq!(store.vaults().len(), 1);
        assert_eq!(
            store.create_vault("Work").err(),
            Some(VaultError::NotEnrolled)
        );
        drop(store);
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        unlock_with_password(&fixture.path)
            .create_vault("Work")
            .unwrap();
    }

    fn swapped_recovery_signer(store: &VaultStore, new_id: bool) -> Vec<Change> {
        let other = RecoveryKey::from_key(SymmetricKey::from_bytes([7; 32])).signing_key();
        let current = store.registry.recovery().unwrap();
        let id = if new_id { [0x77; 32] } else { current.id };
        let mut registry = store.registry.clone();
        let set = registry
            .append(
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(RecoveryInfo {
                        id,
                        sign: other.verifying_key(),
                        blob: current.blob,
                    })),
                },
                Signer::Device(store.device),
                &[&store.signer, &other],
            )
            .unwrap();
        let keyring = store.keyring.with_recovery(Some(RecoveryPublic {
            seal: store.keyring.recovery.unwrap().seal,
            sign: other.verifying_key(),
        }));
        let ring = registry
            .append(
                EntryKind::Keyring {
                    keyring: keyring
                        .seal(&store.user_key, registry.account(), registry.epoch())
                        .unwrap(),
                },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
        vec![Change::Registry(set), Change::Registry(ring)]
    }

    #[test]
    fn a_recovery_key_unlock_refuses_a_registry_that_names_another_recovery_signer() {
        for new_id in [false, true] {
            let fixture = fixture();
            let mut store = VaultStore::create(&fixture.path, password()).unwrap();
            let recovery_key = store.create_recovery_key().unwrap();
            store
                .apply(swapped_recovery_signer(&store, new_id))
                .unwrap();
            drop(store);
            let session = unlock_with_password(&fixture.path);
            let fallback = Fallback::Recovery(
                Box::new(recovery_key.signing_key()),
                *recovery_key.recovery_id().as_bytes(),
                recovery_key.sealing_key().unwrap().public_key(),
            );
            assert_eq!(
                check_recovery(
                    &session.registry,
                    &session.keyring,
                    session.recovery_public,
                    db::slot(&session.connection, RECOVERY_SLOT)
                        .unwrap()
                        .as_deref(),
                    Some(&fallback),
                ),
                Err(VaultError::Tampered),
                "new id: {new_id}"
            );
            drop(session);
            assert_eq!(
                VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
                Some(VaultError::Tampered),
                "new id: {new_id}"
            );
        }
    }

    fn planted_recovery_public(store: &VaultStore) -> Vec<Change> {
        let planted = RecoveryKey::from_key(SymmetricKey::from_bytes([6; 32]))
            .sealing_key()
            .unwrap()
            .public_key();
        let sealed = WrappedKey::seal_bytes(
            &store.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryPublicKey,
            &planted.to_bytes(),
        )
        .unwrap();
        let mut changes = vec![Change::Slot(RECOVERY_PUBLIC_SLOT, sealed.to_cbor())];
        if let Some(public) = store.keyring.recovery {
            let keyring = store.keyring.with_recovery(Some(RecoveryPublic {
                seal: planted,
                sign: public.sign,
            }));
            changes.push(Change::Registry(
                store
                    .registry
                    .clone()
                    .append(
                        EntryKind::Keyring {
                            keyring: keyring
                                .seal(
                                    &store.user_key,
                                    store.registry.account(),
                                    store.registry.epoch(),
                                )
                                .unwrap(),
                        },
                        Signer::Device(store.device),
                        &[&store.signer],
                    )
                    .unwrap(),
            ));
        }
        changes
    }

    #[test]
    fn a_recovery_key_unlock_refuses_a_sealing_key_it_does_not_derive() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.apply(planted_recovery_public(&store)).unwrap();
        drop(store);
        assert!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).is_ok()
        );
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn a_migration_refuses_a_recovery_public_slot_the_recovery_key_does_not_derive() {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/v1-password.sqlite"
            ),
            &fixture.path,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([5; 32]));
        let (connection, _) = db::open(&fixture.path).unwrap();
        let store = StoreId([0; crate::ID_LEN]);
        let user_key = open_user_key(&connection, store, Unlock::RecoveryKey(&recovery_key))
            .unwrap()
            .user_key;
        let planted = RecoveryKey::from_key(SymmetricKey::from_bytes([6; 32]))
            .sealing_key()
            .unwrap()
            .public_key();
        let sealed = WrappedKey::seal_bytes(
            &user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryPublicKey,
            &planted.to_bytes(),
        )
        .unwrap();
        db::put_slot(&connection, RECOVERY_PUBLIC_SLOT, &sealed.to_cbor()).unwrap();
        drop(connection);
        let before = std::fs::read(&fixture.path).unwrap();
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
    }

    #[test]
    fn a_pending_or_skipped_recovery_key_blocks_recovery_copies_and_re_keys() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let unconfirmed = Err(VaultError::RecoveryKeyUnconfirmed);
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        let recovery_key = RecoveryKey::generate().unwrap();
        store.install_pending_recovery_key(&recovery_key).unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        store.discard_pending_recovery_key().unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        drop(store);
        let mut store = unlock_with_password(&fixture.path);
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        store.install_pending_recovery_key(&recovery_key).unwrap();
        store.confirm_recovery_key().unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        store.create_recovery_key().unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        store.mark_recovery_key_displayed().unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        drop(store);
        assert_eq!(
            unlock_with_password(&fixture.path).require_confirmed_recovery_key(),
            Ok(())
        );
    }

    fn unlock_with_password(path: &Path) -> VaultStore {
        VaultStore::unlock(path, Unlock::Password(b"correct horse battery")).unwrap()
    }

    fn add_devices(store: &mut VaultStore, count: usize) -> Vec<DeviceId> {
        let mut registry = store.registry.clone();
        let mut changes = Vec::new();
        let mut added = Vec::new();
        for _ in 0..count {
            let device = DeviceId(crate::envelope::random_id().unwrap());
            let key = SigningKey::generate().unwrap();
            changes.push(Change::Registry(
                registry
                    .append(
                        EntryKind::AddDevice {
                            device,
                            key: key.verifying_key(),
                            encryption: public_of(&SymmetricKey::generate().unwrap()),
                            via: Via::Pairing,
                        },
                        Signer::Device(store.device),
                        &[&store.signer],
                    )
                    .unwrap(),
            ));
            added.push(device);
        }
        store.apply(changes).unwrap();
        added
    }

    #[test]
    fn the_account_state_is_sealed_and_bound_to_the_store() {
        let fixture = fixture();
        let store = VaultStore::create(
            &fixture.path,
            Protection::Password(b"plain test password", Argon2Profile::Constrained),
        )
        .unwrap();
        let personal = store.personal_vault();
        let sealed = db::slot(&store.connection, ACCOUNT_SLOT).unwrap().unwrap();
        for hidden in [&personal.0[..], &store.account.registry.1[..]] {
            assert!(!sealed.windows(hidden.len()).any(|window| window == hidden));
        }
        let opened = AccountState::open(&store.user_key, store.store, &sealed).unwrap();
        assert_eq!(opened, store.account);
        assert_eq!(opened.registry, store.registry.head());
        assert!(AccountState::open(&store.user_key, StoreId([0; crate::ID_LEN]), &sealed).is_err());
        let store_slot = db::slot(&store.connection, STORE_SLOT).unwrap().unwrap();
        assert_eq!(store_from_cbor(&store_slot).unwrap(), store.store);
        drop(store);
        let (connection, _) = db::open(&fixture.path).unwrap();
        let mut tampered = sealed.clone();
        let last = tampered.len() - 20;
        tampered[last] ^= 1;
        db::put_slot(&connection, ACCOUNT_SLOT, &tampered).unwrap();
        assert!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).is_err()
        );
    }

    #[test]
    #[ignore]
    fn a_write_to_a_full_vault_costs() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let personal = store.personal_vault();
        let changes = (0..crate::MAX_VAULT_ENTRIES)
            .map(|index| {
                let otp = OtpUri::parse(&format!(
                    "otpauth://totp/Bulk:user{index}?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bulk"
                ))
                .unwrap();
                Change::Entry(
                    personal,
                    ItemId(crate::envelope::random_id().unwrap()),
                    Box::new(Entry::new(otp, 0)),
                )
            })
            .collect();
        let started = std::time::Instant::now();
        store.apply(changes).unwrap();
        println!("one apply with 10000 entries: {:?}", started.elapsed());
        let started = std::time::Instant::now();
        store.rename_vault(personal, "Renamed").unwrap();
        println!("rename on a full vault: {:?}", started.elapsed());
        drop(store);
        let started = std::time::Instant::now();
        drop(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).unwrap(),
        );
        println!("unlock of a full vault: {:?}", started.elapsed());
    }
}
