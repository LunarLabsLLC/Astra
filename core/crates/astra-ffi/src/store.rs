mod import;
mod rotation;
mod sync;

pub use import::{
    ImportCandidate, ImportFormat, ImportMatch, ImportPreview, ImportProgress, ImportSkipReason,
    ImportSkipped, ImportSummary, ImportWarning,
};
pub use rotation::{DeviceLabel, RotationStatus, SyncedDevice, rotation_status};
pub use sync::{
    AccountLinkResult, PairingOffer, PairingScan, SyncLink, SyncMethod, SyncRequest, SyncResponse,
    SyncServerInfo, SyncSignupMode, SyncStatus, SyncTransport, SyncTransportError, VaultSyncStatus,
    pairing_accept, pairing_offer, sync_server_info,
};

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use astra_crypto::{Argon2Profile, DeviceWrappingKey, RecoveryKey};
use astra_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use astra_vault::{
    AddOutcome, BackupFile, BackupUnlock, Entry, EntryEdit, Existing, ID_LEN, ItemId, MAX_LIST_LEN,
    Protection, RestoreReport, Rotation, RotationPassword, RotationRecovery, StoreSnapshot, Unlock,
    VaultError, VaultId, VaultRead, VaultStore,
};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::anchor::{AnchorWarning, FreshnessAnchor, PlatformAnchor};
use crate::device::PlatformKey;
use crate::{
    AddResult, AstraError, BackupCredential, BackupInfo, BackupProtection, Credential, CurrentCode,
    DeviceKey, EntryChange, EntryKind, EntryRef, EntryView, ExistingEntry, FolderView, ManualEntry,
    NewProtection, OtpAlgorithm, PasswordProfile, PasswordStrength, ProtectionLevel,
    RecoveryKeyDisplay, RestoreItemView, RestoreOutcome, RestorePreview, RestoreSummary,
    SecretBytes, UnlockMethods, VaultView,
};

struct Session {
    store: VaultStore,
    protection: Option<ProtectionLevel>,
    epoch: u64,
    new_recovery_key: Option<RecoveryKey>,
    pending_recovery_key: Option<RecoveryKey>,
    pending_restore: Option<(String, astra_vault::RestorePreview)>,
    pending_import: Option<import::PendingImport>,
}

impl Session {
    fn new(store: VaultStore, protection: Option<ProtectionLevel>) -> Self {
        Self {
            store,
            protection,
            epoch: 0,
            new_recovery_key: None,
            pending_recovery_key: None,
            pending_restore: None,
            pending_import: None,
        }
    }
}

struct ReadSnapshot {
    store: StoreSnapshot,
    protection: Option<ProtectionLevel>,
    sync_status: Result<SyncStatus, AstraError>,
    rotation_status: Result<RotationStatus, AstraError>,
}

enum State {
    Locked,
    Opening(u64),
    Open(Box<Session>),
    Busy(u64, Option<Box<ReadSnapshot>>),
    CancellingOpen(u64),
    Cancelled(u64),
}

#[derive(uniffi::Object)]
pub struct AstraStore {
    path: PathBuf,
    state: Mutex<State>,
    anchor: Mutex<Option<Arc<PlatformAnchor>>>,
    unlocked: AtomicBool,
    tickets: AtomicU64,
    locks: AtomicU64,
}

#[uniffi::export]
impl AstraStore {
    #[uniffi::constructor]
    pub fn new(path: String) -> Arc<Self> {
        Arc::new(Self {
            path: PathBuf::from(path),
            state: Mutex::new(State::Locked),
            anchor: Mutex::new(None),
            unlocked: AtomicBool::new(false),
            tickets: AtomicU64::new(0),
            locks: AtomicU64::new(0),
        })
    }

    pub fn bind_anchor(&self, anchor: Arc<dyn FreshnessAnchor>) -> Result<(), AstraError> {
        let state = self.state();
        if !matches!(*state, State::Locked) {
            return Err(AstraError::AlreadyUnlocked);
        }
        *self
            .anchor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(PlatformAnchor::new(anchor));
        Ok(())
    }

    pub fn anchor_warning(&self) -> Result<Option<AnchorWarning>, AstraError> {
        self.with_vault_read(|store| Ok(store.anchor_warning().map(AnchorWarning::from)))
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn unlock_methods(&self) -> Result<UnlockMethods, AstraError> {
        let methods = VaultStore::unlock_methods(&self.path)?;
        Ok(UnlockMethods {
            device_key: methods.device,
            recovery_key: methods.recovery_key,
            password: methods.password,
        })
    }

    pub fn create(&self, protection: NewProtection) -> Result<(), AstraError> {
        self.create_with(protection, true, |store, recovery_key| {
            store.install_recovery_key(recovery_key, false)
        })
    }

    pub fn create_with_pending_recovery_key(
        &self,
        protection: NewProtection,
    ) -> Result<(), AstraError> {
        self.create_with(protection, false, |store, recovery_key| {
            store.install_pending_recovery_key(recovery_key)
        })
    }

    pub fn pending_new_recovery_key(&self) -> Result<Option<Arc<RecoveryKeyDisplay>>, AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .pending_recovery_key()?
                .map(|recovery_key| RecoveryKeyDisplay::of(&recovery_key)))
        })
    }

    pub fn finish_new_recovery_key(&self, saved: bool) -> Result<(), AstraError> {
        self.with(|session| {
            if saved {
                session.store.confirm_recovery_key()?;
            } else {
                session.store.discard_pending_recovery_key()?;
            }
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn take_new_recovery_key(&self) -> Result<Option<Arc<RecoveryKeyDisplay>>, AstraError> {
        self.with(|session| {
            let Some(recovery_key) = session.new_recovery_key.take() else {
                return Ok(None);
            };
            if let Err(error) = session.store.mark_recovery_key_displayed() {
                session.new_recovery_key = Some(recovery_key);
                return Err(error.into());
            }
            Ok(Some(RecoveryKeyDisplay::of(&recovery_key)))
        })
    }

    pub fn recovery_key_displayed(&self) -> Result<bool, AstraError> {
        self.with_vault_read(|store| Ok(store.recovery_key_displayed()))
    }

    pub fn unlock(&self, credential: Credential) -> Result<(), AstraError> {
        self.open_with(false, || {
            let (store, protection) =
                with_credential(credential, |unlock| self.open_store(unlock))?;
            Ok(Session::new(store, protection))
        })
    }

    pub fn lock(&self) {
        self.close(&mut self.state());
    }

    pub fn is_locked(&self) -> bool {
        !self.unlocked.load(Ordering::SeqCst) || self.state.is_poisoned()
    }

    pub fn needs_device_enrolment(&self) -> Result<bool, AstraError> {
        self.with_vault_read(|store| Ok(store.needs_device_enrolment()))
    }

    pub fn device_protection(&self) -> Result<Option<ProtectionLevel>, AstraError> {
        self.with_read(
            |_, protection| Ok(protection),
            |snapshot| Ok(snapshot.protection),
        )
    }

    pub fn enrol_device(
        &self,
        key: DeviceKey,
        credential: Option<Credential>,
    ) -> Result<(), AstraError> {
        self.with_released_write(|session| {
            let platform = PlatformKey::new(&key);
            let enrolled = match credential {
                Some(credential) => {
                    require_hardware(session, &credential)?;
                    with_credential(credential, |unlock| {
                        session.store.set_device_key(&platform, Some(unlock))
                    })
                    .map(|_| ())
                }
                None => session
                    .store
                    .set_device_key(&platform, None)
                    .map_err(AstraError::from),
            };
            enrolled.map_err(|error| match platform.failure() {
                Some(reason) => AstraError::DeviceKey { reason },
                None => error,
            })?;
            session.protection = Some(platform.protection_level());
            Ok(())
        })
    }

    pub fn replace_recovery_key(
        &self,
        credential: Credential,
    ) -> Result<Arc<RecoveryKeyDisplay>, AstraError> {
        self.with_released(|session| {
            reauthenticate(session, credential)?;
            let recovery_key = RecoveryKey::generate().map_err(AstraError::from)?;
            let display = RecoveryKeyDisplay::of(&recovery_key);
            session.pending_recovery_key = Some(recovery_key);
            Ok(display)
        })
    }

    pub fn confirm_recovery_key(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
    ) -> Result<(), AstraError> {
        self.with_released_write(|session| {
            let recovery_key = session
                .pending_recovery_key
                .take()
                .ok_or(AstraError::NoPendingRecoveryKey)?;
            let platform = key.as_ref().map(PlatformKey::new);
            let rotated = session.store.rotate_keys(Rotation {
                recovery: RotationRecovery::Replace(&recovery_key),
                device_key: platform
                    .as_ref()
                    .map(|platform| platform as &dyn DeviceWrappingKey),
                password: password
                    .as_ref()
                    .map(|password| RotationPassword::Current(password.bytes())),
            });
            if let Err(error) = rotated {
                session.pending_recovery_key = Some(recovery_key);
                return Err(match platform.as_ref().and_then(PlatformKey::failure) {
                    Some(reason) => AstraError::DeviceKey { reason },
                    None => error.into(),
                });
            }
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn rotation_pending(&self) -> Result<bool, AstraError> {
        self.with_vault_read(|store| Ok(store.rotation_pending()?))
    }

    pub fn master_password_needs_reentry(&self) -> Result<bool, AstraError> {
        self.with_vault_read(|store| Ok(store.master_password_needs_reentry()))
    }

    pub fn sync_ready(&self) -> Result<(), AstraError> {
        self.with_vault_read(|store| Ok(store.sync_ready()?))
    }

    pub fn revoke_device(
        &self,
        device_id: String,
        credential: Credential,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        recovery_key: Option<SecretBytes>,
    ) -> Result<Arc<RecoveryKeyDisplay>, AstraError> {
        let device = id(&device_id).map(astra_vault::DeviceId)?;
        self.with_released_write(|session| {
            if session.store.is_synced() {
                return Err(AstraError::NotAllowed);
            }
            require_hardware(session, &credential)?;
            let entered = recovery_key.as_ref().map(recovery).transpose()?;
            let platform = key.as_ref().map(PlatformKey::new);
            let extra = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            with_credential(credential, |unlock| {
                let (device_key, typed) = match &unlock {
                    Unlock::Device(key) => (Some(*key), None),
                    Unlock::RecoveryKey(recovery_key) => (extra, Some(*recovery_key)),
                    Unlock::Password(_) => (extra, None),
                };
                session.store.revoke_device(
                    device,
                    unlock,
                    Rotation {
                        recovery: match typed.or(entered.as_ref()) {
                            Some(recovery_key) => RotationRecovery::Entered(recovery_key),
                            None => RotationRecovery::None,
                        },
                        device_key,
                        password: password
                            .as_ref()
                            .map(|password| RotationPassword::Current(password.bytes())),
                    },
                )
            })
            .map(|(key, _)| RecoveryKeyDisplay::of(&key))
            .map_err(
                |error| match platform.as_ref().and_then(PlatformKey::failure) {
                    Some(reason) => AstraError::DeviceKey { reason },
                    None => error,
                },
            )
        })
    }

    pub fn resume_rotation(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        new_password_profile: Option<PasswordProfile>,
    ) -> Result<(), AstraError> {
        self.with_released_write(|session| {
            let platform = key.as_ref().map(PlatformKey::new);
            session
                .store
                .resume_rotation(
                    platform
                        .as_ref()
                        .map(|platform| platform as &dyn DeviceWrappingKey),
                    password
                        .as_ref()
                        .map(|password| match new_password_profile {
                            Some(profile) => {
                                RotationPassword::New(password.bytes(), argon2(profile))
                            }
                            None => RotationPassword::Current(password.bytes()),
                        }),
                )
                .map_err(
                    |error| match platform.as_ref().and_then(PlatformKey::failure) {
                        Some(reason) => AstraError::DeviceKey { reason },
                        None => error.into(),
                    },
                )
        })
    }

    pub fn set_master_password(
        &self,
        credential: Credential,
        password: SecretBytes,
        profile: PasswordProfile,
        may_have_leaked: bool,
        recovery_key: Option<SecretBytes>,
        key: Option<DeviceKey>,
    ) -> Result<(), AstraError> {
        if astra_vault::password_strength(password.bytes()) == astra_vault::PasswordStrength::Weak {
            return Err(AstraError::PasswordTooWeak);
        }
        self.with_released_write(|session| {
            require_hardware(session, &credential)?;
            let entered = recovery_key.as_ref().map(recovery).transpose()?;
            let platform = key.as_ref().map(PlatformKey::new);
            let extra = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let (set, _) = with_credential(credential, |unlock| -> Result<_, VaultError> {
                let (device_key, typed) = match &unlock {
                    Unlock::Device(key) => (Some(*key), None),
                    Unlock::RecoveryKey(recovery_key) => (extra, Some(*recovery_key)),
                    Unlock::Password(_) => (extra, None),
                };
                session.store.reauthenticate(unlock)?;
                if !may_have_leaked {
                    return Ok(session.store.set_master_password(
                        password.bytes(),
                        argon2(profile),
                        device_key,
                    ));
                }
                Ok(session.store.rotate_keys(Rotation {
                    recovery: match typed.or(entered.as_ref()) {
                        Some(recovery_key) => RotationRecovery::Entered(recovery_key),
                        None => RotationRecovery::None,
                    },
                    device_key,
                    password: Some(RotationPassword::New(password.bytes(), argon2(profile))),
                }))
            })?;
            set.map_err(
                |error| match (error, platform.as_ref().and_then(PlatformKey::failure)) {
                    (VaultError::Downgrade, _) => AstraError::NotAllowed,
                    (_, Some(reason)) => AstraError::DeviceKey { reason },
                    (other, None) => other.into(),
                },
            )
        })
    }

    pub fn export_entry_uri_confirmed(
        &self,
        vault_id: String,
        entry_id: String,
        credential: Credential,
    ) -> Result<String, AstraError> {
        let mut uri = self.with_released(|session| {
            session.store.check_current()?;
            reauthenticate(session, credential)?;
            Ok(session
                .store
                .export_entry_uri(vault(&vault_id)?, item(&entry_id)?)?)
        })?;
        Ok(std::mem::take(&mut *uri))
    }

    pub fn vaults(&self) -> Result<Vec<VaultView>, AstraError> {
        self.with_vault_read(|store| {
            let personal = store.personal_vault();
            Ok(store
                .vaults()
                .into_iter()
                .map(|(id, vault)| VaultView {
                    id: hex(&id.0),
                    name: vault.name().to_owned(),
                    personal: id == personal,
                })
                .collect())
        })
    }

    pub fn create_vault(&self, name: String) -> Result<String, AstraError> {
        self.with(|session| Ok(hex(&session.store.create_vault(&name)?.0)))
    }

    pub fn rename_vault(&self, vault_id: String, name: String) -> Result<(), AstraError> {
        self.with(|session| Ok(session.store.rename_vault(vault(&vault_id)?, &name)?))
    }

    pub fn reorder_vault(&self, vault_id: String, index: u32) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .reorder_vault(vault(&vault_id)?, position(index))?)
        })
    }

    pub fn delete_vault(&self, vault_id: String, entries_to_trash: bool) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .delete_vault(vault(&vault_id)?, entries_to_trash)?)
        })
    }

    pub fn folders(&self, vault_id: String) -> Result<Vec<FolderView>, AstraError> {
        self.with_vault_read(|store| {
            Ok(store
                .folders(vault(&vault_id)?)?
                .into_iter()
                .map(|(id, folder)| FolderView {
                    id: hex(&id.0),
                    vault_id: vault_id.clone(),
                    name: folder.name().to_owned(),
                    parent_id: folder.parent().map(|parent| hex(&parent.0)),
                })
                .collect())
        })
    }

    pub fn create_folder(
        &self,
        vault_id: String,
        name: String,
        parent_id: Option<String>,
    ) -> Result<String, AstraError> {
        self.with(|session| {
            let folder = session.store.create_folder(
                vault(&vault_id)?,
                &name,
                parent_id.as_deref().map(item).transpose()?,
            )?;
            Ok(hex(&folder.0))
        })
    }

    pub fn rename_folder(
        &self,
        vault_id: String,
        folder_id: String,
        name: String,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .rename_folder(vault(&vault_id)?, item(&folder_id)?, &name)?)
        })
    }

    pub fn move_folder(
        &self,
        vault_id: String,
        folder_id: String,
        parent_id: Option<String>,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session.store.move_folder(
                vault(&vault_id)?,
                item(&folder_id)?,
                parent_id.as_deref().map(item).transpose()?,
            )?)
        })
    }

    pub fn reorder_folder(
        &self,
        vault_id: String,
        folder_id: String,
        index: u32,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session.store.reorder_folder(
                vault(&vault_id)?,
                item(&folder_id)?,
                position(index),
            )?)
        })
    }

    pub fn delete_folder(&self, vault_id: String, folder_id: String) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .delete_folder(vault(&vault_id)?, item(&folder_id)?)?)
        })
    }

    pub fn entries(&self, vault_id: String) -> Result<Vec<EntryView>, AstraError> {
        self.with_vault_read(|store| {
            let vault = vault(&vault_id)?;
            Ok(store
                .entries(vault)?
                .into_iter()
                .map(|(id, entry)| entry_view(store, vault, id, entry))
                .collect())
        })
    }

    pub fn search(&self, query: String) -> Result<Vec<EntryView>, AstraError> {
        self.with_vault_read(|store| views(store, store.search(&query)))
    }

    pub fn favourites(&self) -> Result<Vec<EntryView>, AstraError> {
        self.with_vault_read(|store| views(store, store.favourites()))
    }

    pub fn trash(&self) -> Result<Vec<EntryView>, AstraError> {
        self.with_vault_read(|store| views(store, store.trash()))
    }

    pub fn current_code(
        &self,
        vault_id: String,
        entry_id: String,
    ) -> Result<CurrentCode, AstraError> {
        self.with_vault_read(|store| {
            let entry = store.entry(vault(&vault_id)?, item(&entry_id)?)?;
            current_code(entry, unix_now())
        })
    }

    pub fn next_code(&self, vault_id: String, entry_id: String) -> Result<CurrentCode, AstraError> {
        self.with(|session| {
            let (vault, item) = (vault(&vault_id)?, item(&entry_id)?);
            let code = session.store.next_counter_code(vault, item)?;
            Ok(CurrentCode {
                code: code.as_str().to_owned(),
                seconds_remaining: None,
            })
        })
    }

    pub fn add_from_uri(
        &self,
        vault_id: String,
        uri: SecretBytes,
        allow_seed_swap: bool,
    ) -> Result<AddResult, AstraError> {
        let otp = OtpUri::parse(uri.text()?)?;
        self.add(&vault_id, otp, allow_seed_swap)
    }

    pub fn add_from_uri_with_names(
        &self,
        vault_id: String,
        uri: SecretBytes,
        issuer: Option<String>,
        label: String,
        allow_seed_swap: bool,
    ) -> Result<AddResult, AstraError> {
        let parsed = OtpUri::parse(uri.text()?).map_err(|_| AstraError::InvalidOtp)?;
        let secret = Secret::from_bytes(parsed.secret().expose().to_vec())?;
        let otp = OtpUri::new(
            parsed.kind(),
            secret,
            parsed.algorithm(),
            parsed.digits(),
            issuer,
            label,
        )?;
        self.add(&vault_id, otp, allow_seed_swap)
    }

    pub fn add_manual(
        &self,
        vault_id: String,
        entry: ManualEntry,
        secret_base32: SecretBytes,
        allow_seed_swap: bool,
    ) -> Result<AddResult, AstraError> {
        let text = secret_base32.text()?;
        let mut compact = Zeroizing::new(String::with_capacity(text.len()));
        compact.extend(text.chars().filter(|symbol| !symbol.is_whitespace()));
        let kind = match entry.kind {
            EntryKind::Totp { period_seconds } => OtpKind::Totp {
                period: Period::new(period_seconds).ok_or(AstraError::InvalidOtp)?,
            },
            EntryKind::Hotp { counter } => OtpKind::Hotp { counter },
        };
        let algorithm = match entry.algorithm {
            OtpAlgorithm::Sha1 => Algorithm::Sha1,
            OtpAlgorithm::Sha256 => Algorithm::Sha256,
            OtpAlgorithm::Sha512 => Algorithm::Sha512,
        };
        let otp = OtpUri::new(
            kind,
            Secret::from_base32(&compact)?,
            algorithm,
            Digits::new(entry.digits).ok_or(AstraError::InvalidOtp)?,
            entry.issuer,
            entry.label,
        )?;
        self.add(&vault_id, otp, allow_seed_swap)
    }

    pub fn edit_entry(
        &self,
        vault_id: String,
        entry_id: String,
        change: EntryChange,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            let vault = vault(&vault_id)?;
            let item = item(&entry_id)?;
            let edit = match change {
                EntryChange::Issuer { issuer } => EntryEdit::Issuer(issuer),
                EntryChange::Label { label } => EntryEdit::Account(label),
                EntryChange::CustomName { name } => EntryEdit::Name(name),
                EntryChange::Website { previous, hostname } => {
                    let entry = session.store.entry(vault, item)?;
                    let mut domains = entry.domains().to_vec();
                    let index = previous
                        .map(|previous| {
                            domains
                                .iter()
                                .position(|value| value == &previous)
                                .ok_or(AstraError::NotFound)
                        })
                        .transpose()?;
                    if let Some(hostname) = hostname {
                        let hostname =
                            website_hostname(&hostname).ok_or(AstraError::InvalidWebsite)?;
                        if domains.iter().enumerate().any(|(offset, value)| {
                            Some(offset) != index
                                && website_hostname(value).as_deref() == Some(&hostname)
                        }) {
                            return Err(AstraError::DuplicateWebsite);
                        }
                        if let Some(index) = index {
                            domains[index] = hostname;
                        } else {
                            if domains.len() == MAX_LIST_LEN {
                                return Err(AstraError::TooManyWebsites);
                            }
                            domains.push(hostname);
                        }
                    } else if let Some(index) = index {
                        domains.remove(index);
                    } else {
                        return Err(AstraError::InvalidInput);
                    }
                    if domains == entry.domains() {
                        return Ok(());
                    }
                    EntryEdit::Domains(domains)
                }
            };
            Ok(session.store.edit_entry(vault, item, edit)?)
        })
    }

    pub fn move_entry_to_folder(
        &self,
        vault_id: String,
        entry_id: String,
        folder_id: Option<String>,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session.store.edit_entry(
                vault(&vault_id)?,
                item(&entry_id)?,
                EntryEdit::Folder(folder_id.as_deref().map(item).transpose()?),
            )?)
        })
    }

    pub fn move_entry_to_vault(
        &self,
        vault_id: String,
        entry_id: String,
        target_vault_id: String,
        target_folder_id: Option<String>,
    ) -> Result<String, AstraError> {
        self.with(|session| {
            let moved = session.store.move_entry_to_vault(
                vault(&vault_id)?,
                item(&entry_id)?,
                vault(&target_vault_id)?,
                target_folder_id.as_deref().map(item).transpose()?,
            )?;
            Ok(hex(&moved.0))
        })
    }

    pub fn reorder_entry(
        &self,
        vault_id: String,
        entry_id: String,
        index: u32,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .reorder_entry(vault(&vault_id)?, item(&entry_id)?, position(index))?)
        })
    }

    pub fn set_favourite(
        &self,
        vault_id: String,
        entry_id: String,
        favourite: bool,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .set_favourite(vault(&vault_id)?, item(&entry_id)?, favourite)?)
        })
    }

    pub fn reorder_favourite(
        &self,
        vault_id: String,
        entry_id: String,
        index: u32,
    ) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session.store.reorder_favourite(
                vault(&vault_id)?,
                item(&entry_id)?,
                position(index),
            )?)
        })
    }

    pub fn trash_entry(&self, vault_id: String, entry_id: String) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .trash_entry(vault(&vault_id)?, item(&entry_id)?)?)
        })
    }

    pub fn restore_entry(&self, vault_id: String, entry_id: String) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .restore_entry(vault(&vault_id)?, item(&entry_id)?)?)
        })
    }

    pub fn delete_forever(&self, vault_id: String, entry_id: String) -> Result<(), AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .delete_forever(vault(&vault_id)?, item(&entry_id)?)?)
        })
    }

    pub fn delete_forever_selection(&self, entries: Vec<EntryRef>) -> Result<(), AstraError> {
        self.with(|session| {
            let selection = entries
                .iter()
                .map(|entry| Ok((vault(&entry.vault_id)?, item(&entry.entry_id)?)))
                .collect::<Result<Vec<_>, AstraError>>()?;
            Ok(session.store.delete_forever_selection(&selection)?)
        })
    }

    pub fn create_backup(
        &self,
        protection: BackupProtection,
        credential: Option<Credential>,
    ) -> Result<Vec<u8>, AstraError> {
        self.with_released(|session| {
            let protection = match &protection {
                BackupProtection::RecoveryKey => astra_vault::BackupProtection::RecoveryKey,
                BackupProtection::Password { password } => {
                    astra_vault::BackupProtection::Password(password.bytes())
                }
                BackupProtection::RecoveryKeyAndPassword { password } => {
                    astra_vault::BackupProtection::RecoveryKeyAndPassword(password.bytes())
                }
            };
            match credential {
                Some(credential) => {
                    require_hardware(session, &credential)?;
                    Ok(with_credential(credential, |unlock| {
                        session.store.create_backup(protection, Some(unlock))
                    })?
                    .0)
                }
                None => Ok(session.store.create_backup(protection, None)?),
            }
        })
    }

    pub fn preview_restore(
        &self,
        file: Vec<u8>,
        credential: BackupCredential,
    ) -> Result<RestorePreview, AstraError> {
        self.with(|session| {
            session.pending_restore = None;
            Ok(())
        })?;
        let backup = BackupFile::from_bytes(&file)?;
        let contents = match credential {
            BackupCredential::RecoveryKey { recovery_key } => {
                backup.open(BackupUnlock::RecoveryKey(&recovery(&recovery_key)?))?
            }
            BackupCredential::Password { password } => {
                backup.open(BackupUnlock::Password(password.bytes()))?
            }
        };
        let ticket = hex(&astra_crypto::random_bytes::<16>()?);
        self.with(|session| {
            let preview = session.store.preview_restore(&contents)?;
            let summary = summary(preview.report());
            session.pending_restore = Some((ticket.clone(), preview));
            Ok(RestorePreview {
                ticket,
                created_unix_seconds: backup.created(),
                summary,
            })
        })
    }

    pub fn apply_restore(&self, ticket: String) -> Result<RestoreSummary, AstraError> {
        self.with(|session| {
            let preview = match session.pending_restore.take() {
                Some((pending, preview)) if pending == ticket => preview,
                other => {
                    session.pending_restore = other;
                    return Err(AstraError::NoPendingRestore);
                }
            };
            if session.store.is_synced() && preview.report().vaults_created > 0 {
                session.pending_restore = Some((ticket, preview));
                return Err(AstraError::NotAllowed);
            }
            Ok(summary(&session.store.apply_restore(preview)?))
        })
    }
}

impl AstraStore {
    fn state(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                self.close(&mut state);
                self.state.clear_poison();
                state
            }
        }
    }

    fn is_cancelled(&self, epoch: u64) -> bool {
        self.is_locked() || self.locks.load(Ordering::SeqCst) != epoch
    }

    fn close(&self, state: &mut State) {
        self.unlocked.store(false, Ordering::SeqCst);
        self.locks.fetch_add(1, Ordering::SeqCst);
        *state = match *state {
            State::Opening(ticket) | State::CancellingOpen(ticket) => State::CancellingOpen(ticket),
            State::Busy(ticket, _) | State::Cancelled(ticket) => State::Cancelled(ticket),
            State::Locked | State::Open(_) => State::Locked,
        };
    }

    fn settle(&self, state: &mut State) {
        self.unlocked.store(false, Ordering::SeqCst);
        self.locks.fetch_add(1, Ordering::SeqCst);
        *state = State::Locked;
    }

    fn ticket(&self) -> u64 {
        self.tickets.fetch_add(1, Ordering::SeqCst)
    }

    fn with<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        let mut state = self.state();
        let result = match &mut *state {
            State::Open(session) => run(session),
            State::Busy(_, _) => return Err(AstraError::Busy),
            State::Locked | State::Opening(_) | State::CancellingOpen(_) | State::Cancelled(_) => {
                return Err(AstraError::Locked);
            }
        };
        if matches!(result, Err(AstraError::Stale)) {
            self.close(&mut state);
        }
        result
    }

    fn with_read<T>(
        &self,
        run_store: impl FnOnce(&VaultStore, Option<ProtectionLevel>) -> Result<T, AstraError>,
        run_snapshot: impl FnOnce(&ReadSnapshot) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        let mut state = self.state();
        let result = match &*state {
            State::Open(session) => run_store(&session.store, session.protection),
            State::Busy(_, Some(snapshot)) => run_snapshot(snapshot),
            State::Busy(_, None) => return Err(AstraError::Busy),
            State::Locked | State::Opening(_) | State::CancellingOpen(_) | State::Cancelled(_) => {
                return Err(AstraError::Locked);
            }
        };
        if matches!(result, Err(AstraError::Stale)) && matches!(*state, State::Open(_)) {
            self.close(&mut state);
        }
        result
    }

    fn with_vault_read<T>(
        &self,
        run: impl FnOnce(&dyn VaultRead) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        let mut state = self.state();
        let result = match &*state {
            State::Open(session) => run(&session.store),
            State::Busy(_, Some(snapshot)) => run(&snapshot.store),
            State::Busy(_, None) => return Err(AstraError::Busy),
            State::Locked | State::Opening(_) | State::CancellingOpen(_) | State::Cancelled(_) => {
                return Err(AstraError::Locked);
            }
        };
        if matches!(result, Err(AstraError::Stale)) && matches!(*state, State::Open(_)) {
            self.close(&mut state);
        }
        result
    }

    fn with_released<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        self.release(false, false, run)
    }

    fn with_released_write<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        self.release(true, false, run)
    }

    fn with_sync<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        self.release(false, true, run)
    }

    fn with_sync_write<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        self.release(true, true, run)
    }

    fn release<T>(
        &self,
        committed: bool,
        snapshot: bool,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        let ticket = self.ticket();
        let _release = Release {
            store: self,
            ticket,
        };
        let mut session = {
            let mut state = self.state();
            match &*state {
                State::Open(session) => {
                    let read_snapshot = if snapshot {
                        Some(Box::new(ReadSnapshot {
                            store: session.store.snapshot()?,
                            protection: session.protection,
                            sync_status: sync::sync_status(&session.store),
                            rotation_status: rotation::rotation_status(&session.store),
                        }))
                    } else {
                        None
                    };
                    let State::Open(session) =
                        std::mem::replace(&mut *state, State::Busy(ticket, read_snapshot))
                    else {
                        unreachable!();
                    };
                    session
                }
                State::Busy(_, _) => return Err(AstraError::Busy),
                State::Locked
                | State::Opening(_)
                | State::CancellingOpen(_)
                | State::Cancelled(_) => return Err(AstraError::Locked),
            }
        };
        let result = run(&mut session);
        let mut state = self.state();
        if !matches!(*state, State::Busy(current, _) if current == ticket) {
            drop(session);
            return if committed {
                result
            } else {
                result.and(Err(AstraError::Locked))
            };
        }
        if matches!(result, Err(AstraError::Stale)) {
            self.settle(&mut state);
        } else {
            *state = State::Open(session);
        }
        result
    }

    fn open_with(
        &self,
        discard_on_cancel: bool,
        open: impl FnOnce() -> Result<Session, AstraError>,
    ) -> Result<(), AstraError> {
        let ticket = self.ticket();
        let _release = Release {
            store: self,
            ticket,
        };
        let epoch = {
            let mut state = self.state();
            match *state {
                State::Locked => {
                    *state = State::Opening(ticket);
                    self.locks.load(Ordering::SeqCst)
                }
                State::Opening(_) | State::CancellingOpen(_) | State::Cancelled(_) => {
                    return Err(AstraError::Busy);
                }
                State::Open(_) | State::Busy(_, _) => return Err(AstraError::AlreadyUnlocked),
            }
        };
        let result = open();
        let mut state = self.state();
        if !matches!(*state, State::Opening(current) if current == ticket) {
            return match result {
                Ok(session) => {
                    if discard_on_cancel {
                        session.store.discard();
                    }
                    Err(AstraError::Locked)
                }
                Err(error) => Err(error),
            };
        }
        match result {
            Ok(mut session) => {
                session.epoch = epoch;
                *state = State::Open(Box::new(session));
                self.unlocked.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(error) => {
                self.settle(&mut state);
                Err(error)
            }
        }
    }

    fn create_with(
        &self,
        protection: NewProtection,
        show_once: bool,
        install: impl FnOnce(&mut VaultStore, &RecoveryKey) -> Result<(), VaultError>,
    ) -> Result<(), AstraError> {
        self.open_with(true, || {
            let (store, protection) = match protection {
                NewProtection::Device { key } => {
                    let platform = PlatformKey::new(&key);
                    let store = self
                        .new_store(Protection::Device(&platform))
                        .map_err(|error| device_error(&platform, error))?;
                    (store, Some(platform.protection_level()))
                }
                NewProtection::Password { password, profile } => {
                    let store =
                        self.new_store(Protection::Password(password.bytes(), argon2(profile)))?;
                    (store, None)
                }
            };
            let mut created = NewStore(Some(store));
            let recovery_key = RecoveryKey::generate()?;
            if let Some(store) = created.0.as_mut() {
                install(store, &recovery_key)?;
            }
            let store = created.0.take().ok_or(AstraError::Internal)?;
            let mut session = Session::new(store, protection);
            if show_once {
                session.new_recovery_key = Some(recovery_key);
            }
            Ok(session)
        })
    }

    fn bound_anchor(&self) -> Option<Arc<dyn astra_vault::FreshnessAnchor>> {
        self.anchor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .map(|anchor| anchor as Arc<dyn astra_vault::FreshnessAnchor>)
    }

    fn open_store(&self, unlock: Unlock<'_>) -> Result<VaultStore, VaultError> {
        match self.bound_anchor() {
            Some(anchor) => VaultStore::unlock_anchored(&self.path, unlock, anchor),
            None => VaultStore::unlock(&self.path, unlock),
        }
    }

    fn new_store(&self, protection: Protection<'_>) -> Result<VaultStore, VaultError> {
        match self.bound_anchor() {
            Some(anchor) => VaultStore::create_anchored(&self.path, protection, anchor),
            None => VaultStore::create(&self.path, protection),
        }
    }

    fn add(
        &self,
        vault_id: &str,
        otp: OtpUri,
        allow_seed_swap: bool,
    ) -> Result<AddResult, AstraError> {
        self.with(|session| {
            Ok(
                match session
                    .store
                    .add_entry(vault(vault_id)?, otp, allow_seed_swap)?
                {
                    AddOutcome::Added(id) => AddResult::Added {
                        entry_id: hex(&id.0),
                    },
                    AddOutcome::Duplicate(found) => AddResult::Duplicate {
                        existing: existing(found),
                    },
                    AddOutcome::PossibleSeedSwap(found) => AddResult::PossibleSeedSwap {
                        existing: found.into_iter().map(existing).collect(),
                    },
                },
            )
        })
    }
}

#[uniffi::export]
pub fn inspect_backup(file: Vec<u8>) -> Result<BackupInfo, AstraError> {
    let backup = BackupFile::from_bytes(&file)?;
    Ok(BackupInfo {
        created_unix_seconds: backup.created(),
        recovery_key: backup.has_recovery_slot(),
        password: backup.has_password_slot(),
    })
}

#[uniffi::export]
pub fn password_strength(password: SecretBytes) -> PasswordStrength {
    match astra_vault::password_strength(password.bytes()) {
        astra_vault::PasswordStrength::Weak => PasswordStrength::Weak,
        astra_vault::PasswordStrength::Fair => PasswordStrength::Fair,
        astra_vault::PasswordStrength::Strong => PasswordStrength::Strong,
        astra_vault::PasswordStrength::VeryStrong => PasswordStrength::VeryStrong,
    }
}

fn argon2(profile: PasswordProfile) -> Argon2Profile {
    match profile {
        PasswordProfile::Standard => Argon2Profile::Standard,
        PasswordProfile::Constrained => Argon2Profile::Constrained,
    }
}

fn existing(found: Existing) -> ExistingEntry {
    ExistingEntry {
        entry_id: hex(&found.item.0),
        in_trash: found.in_trash,
    }
}

fn summary(report: &RestoreReport) -> RestoreSummary {
    RestoreSummary {
        vaults_created: count(report.vaults_created),
        folders_created: count(report.folders_created),
        added: count(report.added),
        duplicates: count(report.duplicates),
        seed_swaps: count(report.seed_swaps),
        items: report
            .items
            .iter()
            .map(|item| RestoreItemView {
                vault_id: hex(&item.vault.0),
                vault_name: item.vault_name.clone(),
                folder_name: item.folder_name.clone(),
                issuer: item.issuer.clone(),
                label: item.account.clone(),
                custom_name: item.name.clone(),
                outcome: match item.outcome {
                    astra_vault::RestoreOutcome::Added => RestoreOutcome::Added,
                    astra_vault::RestoreOutcome::AlreadyHere => RestoreOutcome::AlreadyHere,
                    astra_vault::RestoreOutcome::DifferentKey => RestoreOutcome::DifferentKey,
                },
                matches: item.matches.iter().copied().map(existing).collect(),
            })
            .collect(),
    }
}

fn with_credential<T, E>(
    credential: Credential,
    run: impl FnOnce(Unlock<'_>) -> Result<T, E>,
) -> Result<(T, Option<ProtectionLevel>), AstraError>
where
    AstraError: From<E>,
{
    match credential {
        Credential::Device { key } => {
            let platform = PlatformKey::new(&key);
            let value =
                run(Unlock::Device(&platform)).map_err(|error| match platform.failure() {
                    Some(reason) => AstraError::DeviceKey { reason },
                    None => AstraError::from(error),
                })?;
            Ok((value, Some(platform.protection_level())))
        }
        Credential::RecoveryKey { recovery_key } => {
            Ok((run(Unlock::RecoveryKey(&recovery(&recovery_key)?))?, None))
        }
        Credential::Password { password } => Ok((run(Unlock::Password(password.bytes()))?, None)),
    }
}

fn reauthenticate(session: &Session, credential: Credential) -> Result<(), AstraError> {
    require_hardware(session, &credential)?;
    with_credential(credential, |unlock| session.store.reauthenticate(unlock)).map(|_| ())
}

fn require_hardware(session: &Session, credential: &Credential) -> Result<(), AstraError> {
    if let Credential::Device { key } = credential
        && (!session.protection.is_some_and(ProtectionLevel::is_hardware)
            || !PlatformKey::new(key).protection_level().is_hardware())
    {
        return Err(AstraError::CredentialTooWeak);
    }
    Ok(())
}

fn device_error(platform: &PlatformKey<'_>, error: VaultError) -> AstraError {
    match platform.failure() {
        Some(reason) => AstraError::DeviceKey { reason },
        None => error.into(),
    }
}

fn recovery(text: &SecretBytes) -> Result<RecoveryKey, AstraError> {
    Ok(RecoveryKey::parse(text.text()?)?)
}

fn views(store: &dyn VaultRead, ids: Vec<(VaultId, ItemId)>) -> Result<Vec<EntryView>, AstraError> {
    ids.into_iter()
        .map(|(vault, id)| Ok(entry_view(store, vault, id, store.entry(vault, id)?)))
        .collect()
}

fn entry_view(store: &dyn VaultRead, vault: VaultId, id: ItemId, entry: &Entry) -> EntryView {
    EntryView {
        id: hex(&id.0),
        vault_id: hex(&vault.0),
        vault_name: store
            .vault(vault)
            .map(|vault| vault.name().to_owned())
            .unwrap_or_default(),
        issuer: entry.issuer().map(str::to_owned),
        label: entry.account().to_owned(),
        custom_name: entry.name().map(str::to_owned),
        domains: entry.domains().to_vec(),
        folder_id: entry.folder().map(|folder| hex(&folder.0)),
        favourite: entry.favourite().is_some(),
        kind: match entry.kind() {
            OtpKind::Totp { period } => EntryKind::Totp {
                period_seconds: period.seconds(),
            },
            OtpKind::Hotp { counter } => EntryKind::Hotp { counter },
        },
        digits: entry.digits().get(),
    }
}

fn website_hostname(input: &str) -> Option<String> {
    let input = input.trim();
    let hostname = input.strip_suffix('.').unwrap_or(input);
    let (_, suffix) = hostname.rsplit_once('.')?;
    let numeric_suffix = suffix.bytes().all(|byte| byte.is_ascii_digit())
        || suffix
            .get(..2)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x"))
            && suffix[2..].bytes().all(|byte| byte.is_ascii_hexdigit());
    if hostname.len() > 253 || numeric_suffix {
        return None;
    }
    hostname
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .then(|| hostname.to_ascii_lowercase())
}

pub(crate) fn current_code(entry: &Entry, unix_seconds: u64) -> Result<CurrentCode, AstraError> {
    Ok(CurrentCode {
        code: entry.code(unix_seconds)?,
        seconds_remaining: match entry.kind() {
            OtpKind::Totp { period } => Some(astra_otp::seconds_remaining(unix_seconds, period)),
            OtpKind::Hotp { .. } => None,
        },
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn vault(text: &str) -> Result<VaultId, AstraError> {
    id(text).map(VaultId)
}

fn item(text: &str) -> Result<ItemId, AstraError> {
    id(text).map(ItemId)
}

fn id(text: &str) -> Result<[u8; ID_LEN], AstraError> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AstraError::InvalidInput)
}

fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}

fn position(index: u32) -> usize {
    usize::try_from(index).unwrap_or(usize::MAX)
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

struct NewStore(Option<VaultStore>);

impl Drop for NewStore {
    fn drop(&mut self) {
        if let Some(store) = self.0.take() {
            store.discard();
        }
    }
}

struct Release<'a> {
    store: &'a AstraStore,
    ticket: u64,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        let mut state = self.store.state();
        if matches!(
            *state,
            State::Busy(ticket, _)
                | State::Opening(ticket)
                | State::CancellingOpen(ticket)
                | State::Cancelled(ticket)
                if ticket == self.ticket
        ) {
            self.store.settle(&mut state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_create_leaves_no_session_and_no_store() {
        let directory = std::env::temp_dir().join(format!(
            "astra-ffi-unit-{}",
            HEXLOWER.encode(&astra_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        let store = AstraStore::new(path.to_string_lossy().into_owned());
        let protection = || NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        };
        assert_eq!(
            store
                .create_with(protection(), true, |_, _| Err(VaultError::Storage))
                .err(),
            Some(AstraError::Storage)
        );
        assert!(store.is_locked());
        assert_eq!(store.vaults().err(), Some(AstraError::Locked));
        assert!(!path.exists());
        store.create(protection()).unwrap();
        assert!(!store.is_locked());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_panic_while_opening_leaves_the_store_locked_and_usable() {
        let directory = std::env::temp_dir().join(format!(
            "astra-ffi-unit-{}",
            HEXLOWER.encode(&astra_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        let store = AstraStore::new(path.to_string_lossy().into_owned());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.create_with(
                NewProtection::Password {
                    password: b"correct horse battery".to_vec().into(),
                    profile: PasswordProfile::Constrained,
                },
                true,
                |_, _| panic!("injected"),
            )
        }));
        assert!(panicked.is_err());
        assert!(store.is_locked());
        assert_eq!(store.vaults().err(), Some(AstraError::Locked));
        assert!(!path.exists());
        store.create(password()).unwrap();
        assert!(!store.is_locked());
        assert!(store.vaults().is_ok());
        let _ = std::fs::remove_dir_all(directory);
    }

    fn password() -> NewProtection {
        NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        }
    }

    #[test]
    fn a_panic_under_the_session_lock_fails_closed() {
        let directory = std::env::temp_dir().join(format!(
            "astra-ffi-unit-{}",
            HEXLOWER.encode(&astra_crypto::random_bytes::<8>().unwrap())
        ));
        let store = AstraStore::new(
            directory
                .join("vault.sqlite")
                .to_string_lossy()
                .into_owned(),
        );
        store.create(password()).unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.with(|_| -> Result<(), AstraError> { panic!("injected") })
        }));
        assert!(panicked.is_err());
        assert!(store.is_locked());
        assert_eq!(store.vaults().err(), Some(AstraError::Locked));
        assert!(!store.state.is_poisoned());
        assert!(store.is_locked());
        store
            .unlock(Credential::Password {
                password: b"correct horse battery".to_vec().into(),
            })
            .unwrap();
        assert!(!store.is_locked());
        assert!(store.vaults().is_ok());
        let _ = std::fs::remove_dir_all(directory);
    }
}
