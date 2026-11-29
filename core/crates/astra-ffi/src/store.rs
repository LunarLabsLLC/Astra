use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use astra_crypto::{Argon2Profile, RecoveryKey};
use astra_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use astra_vault::{
    AddOutcome, BackupFile, BackupUnlock, Entry, EntryEdit, ID_LEN, ItemId, Protection, Unlock,
    VaultError, VaultId, VaultStore,
};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::device::PlatformKey;
use crate::{
    AddResult, AstraError, BackupCredential, BackupInfo, BackupProtection, Credential, CurrentCode,
    DeviceKey, EntryChange, EntryKind, EntryView, FolderView, ManualEntry, NewProtection,
    OtpAlgorithm, PasswordProfile, ProtectionLevel, RecoveryKeyDisplay, RestoreSummary,
    UnlockMethods, VaultView,
};

struct Session {
    store: VaultStore,
    protection: Option<ProtectionLevel>,
}

#[derive(uniffi::Object)]
pub struct AstraStore {
    path: PathBuf,
    session: Mutex<Option<Session>>,
}

#[uniffi::export]
impl AstraStore {
    #[uniffi::constructor]
    pub fn new(path: String) -> Arc<Self> {
        Arc::new(Self {
            path: PathBuf::from(path),
            session: Mutex::new(None),
        })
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

    pub fn create(&self, protection: NewProtection) -> Result<RecoveryKeyDisplay, AstraError> {
        let mut guard = self.guard()?;
        if guard.is_some() {
            return Err(AstraError::AlreadyUnlocked);
        }
        let (store, protection) = match protection {
            NewProtection::Device { key } => {
                let platform = PlatformKey::new(key.as_ref());
                let store = VaultStore::create(&self.path, Protection::Device(&platform))
                    .map_err(|error| device_error(&platform, error))?;
                (store, Some(platform.protection_level()))
            }
            NewProtection::Password { password, profile } => {
                let password = Zeroizing::new(password);
                let profile = match profile {
                    PasswordProfile::Standard => Argon2Profile::Standard,
                    PasswordProfile::Constrained => Argon2Profile::Constrained,
                };
                let store =
                    VaultStore::create(&self.path, Protection::Password(&password, profile))?;
                (store, None)
            }
        };
        let session = guard.insert(Session { store, protection });
        display(session.store.create_recovery_key()?)
    }

    pub fn unlock(&self, credential: Credential) -> Result<(), AstraError> {
        let mut guard = self.guard()?;
        if guard.is_some() {
            return Err(AstraError::AlreadyUnlocked);
        }
        let (store, protection) =
            with_credential(credential, |unlock| VaultStore::unlock(&self.path, unlock))?;
        *guard = Some(Session { store, protection });
        Ok(())
    }

    pub fn lock(&self) {
        *self.session.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub fn is_locked(&self) -> bool {
        self.guard().map_or(true, |guard| guard.is_none())
    }

    pub fn needs_device_enrolment(&self) -> Result<bool, AstraError> {
        self.with(|session| Ok(session.store.needs_device_enrolment()))
    }

    pub fn device_protection(&self) -> Result<Option<ProtectionLevel>, AstraError> {
        self.with(|session| Ok(session.protection))
    }

    pub fn enrol_device(&self, key: Arc<dyn DeviceKey>) -> Result<(), AstraError> {
        self.with(|session| {
            let platform = PlatformKey::new(key.as_ref());
            session
                .store
                .set_device_key(&platform)
                .map_err(|error| device_error(&platform, error))?;
            session.protection = Some(platform.protection_level());
            Ok(())
        })
    }

    pub fn replace_recovery_key(
        &self,
        credential: Credential,
    ) -> Result<RecoveryKeyDisplay, AstraError> {
        self.with(|session| {
            reauthenticate(&session.store, credential)?;
            display(session.store.create_recovery_key()?)
        })
    }

    pub fn export_entry_uri_confirmed(
        &self,
        vault_id: String,
        entry_id: String,
        credential: Credential,
    ) -> Result<String, AstraError> {
        self.with(|session| {
            reauthenticate(&session.store, credential)?;
            let mut uri = session
                .store
                .entry(vault(&vault_id)?, item(&entry_id)?)?
                .export_uri();
            Ok(std::mem::take(&mut *uri))
        })
    }

    pub fn vaults(&self) -> Result<Vec<VaultView>, AstraError> {
        self.with(|session| {
            Ok(session
                .store
                .vaults()
                .into_iter()
                .map(|(id, vault)| VaultView {
                    id: hex(&id.0),
                    name: vault.name().to_owned(),
                    personal: id == session.store.personal_vault(),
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
        self.with(|session| {
            Ok(session
                .store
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
        self.with(|session| {
            let vault = vault(&vault_id)?;
            Ok(session
                .store
                .entries(vault)?
                .into_iter()
                .map(|(id, entry)| entry_view(&session.store, vault, id, entry))
                .collect())
        })
    }

    pub fn search(&self, query: String) -> Result<Vec<EntryView>, AstraError> {
        self.with(|session| views(&session.store, session.store.search(&query)))
    }

    pub fn favourites(&self) -> Result<Vec<EntryView>, AstraError> {
        self.with(|session| views(&session.store, session.store.favourites()))
    }

    pub fn trash(&self) -> Result<Vec<EntryView>, AstraError> {
        self.with(|session| views(&session.store, session.store.trash()))
    }

    pub fn current_code(
        &self,
        vault_id: String,
        entry_id: String,
    ) -> Result<CurrentCode, AstraError> {
        self.with(|session| {
            let entry = session.store.entry(vault(&vault_id)?, item(&entry_id)?)?;
            current_code(entry, unix_now())
        })
    }

    pub fn add_from_uri(
        &self,
        vault_id: String,
        uri: Vec<u8>,
        allow_seed_swap: bool,
    ) -> Result<AddResult, AstraError> {
        let otp = OtpUri::parse(&secret_text(uri)?)?;
        self.add(&vault_id, otp, allow_seed_swap)
    }

    pub fn add_manual(
        &self,
        vault_id: String,
        entry: ManualEntry,
        secret_base32: Vec<u8>,
        allow_seed_swap: bool,
    ) -> Result<AddResult, AstraError> {
        let text = secret_text(secret_base32)?;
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
        let edit = match change {
            EntryChange::Issuer { issuer } => EntryEdit::Issuer(issuer),
            EntryChange::Label { label } => EntryEdit::Account(label),
            EntryChange::CustomName { name } => EntryEdit::Name(name),
        };
        self.with(|session| {
            Ok(session
                .store
                .edit_entry(vault(&vault_id)?, item(&entry_id)?, edit)?)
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
    ) -> Result<String, AstraError> {
        self.with(|session| {
            let moved = session.store.move_entry_to_vault(
                vault(&vault_id)?,
                item(&entry_id)?,
                vault(&target_vault_id)?,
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

    pub fn create_backup(&self, protection: BackupProtection) -> Result<Vec<u8>, AstraError> {
        self.with(|session| {
            Ok(match protection {
                BackupProtection::RecoveryKey => session
                    .store
                    .create_backup(astra_vault::BackupProtection::RecoveryKey)?,
                BackupProtection::Password { password } => {
                    let password = Zeroizing::new(password);
                    session
                        .store
                        .create_backup(astra_vault::BackupProtection::Password(&password))?
                }
                BackupProtection::RecoveryKeyAndPassword { password } => {
                    let password = Zeroizing::new(password);
                    session.store.create_backup(
                        astra_vault::BackupProtection::RecoveryKeyAndPassword(&password),
                    )?
                }
            })
        })
    }

    pub fn restore_backup(
        &self,
        file: Vec<u8>,
        credential: BackupCredential,
    ) -> Result<RestoreSummary, AstraError> {
        let backup = BackupFile::from_bytes(&file)?;
        let contents = match credential {
            BackupCredential::RecoveryKey { recovery_key } => {
                backup.open(BackupUnlock::RecoveryKey(&recovery(recovery_key)?))?
            }
            BackupCredential::Password { password } => {
                let password = Zeroizing::new(password);
                backup.open(BackupUnlock::Password(&password))?
            }
        };
        self.with(|session| {
            let report = session.store.restore_backup(&contents)?;
            Ok(RestoreSummary {
                vaults_created: count(report.vaults_created),
                folders_created: count(report.folders_created),
                added: count(report.added),
                duplicates: count(report.duplicates),
                seed_swaps: count(report.seed_swaps),
            })
        })
    }
}

impl AstraStore {
    fn guard(&self) -> Result<std::sync::MutexGuard<'_, Option<Session>>, AstraError> {
        self.session.lock().map_err(|_| AstraError::Internal)
    }

    fn with<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, AstraError>,
    ) -> Result<T, AstraError> {
        let mut guard = self.guard()?;
        let result = run(guard.as_mut().ok_or(AstraError::Locked)?);
        if matches!(result, Err(AstraError::Stale)) {
            *guard = None;
        }
        result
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
                    AddOutcome::Duplicate(id) => AddResult::Duplicate {
                        existing_id: hex(&id.0),
                    },
                    AddOutcome::PossibleSeedSwap(ids) => AddResult::PossibleSeedSwap {
                        existing_ids: ids.iter().map(|id| hex(&id.0)).collect(),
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

fn with_credential<T>(
    credential: Credential,
    run: impl FnOnce(Unlock<'_>) -> Result<T, VaultError>,
) -> Result<(T, Option<ProtectionLevel>), AstraError> {
    match credential {
        Credential::Device { key } => {
            let platform = PlatformKey::new(key.as_ref());
            let value =
                run(Unlock::Device(&platform)).map_err(|error| device_error(&platform, error))?;
            Ok((value, Some(platform.protection_level())))
        }
        Credential::RecoveryKey { recovery_key } => {
            Ok((run(Unlock::RecoveryKey(&recovery(recovery_key)?))?, None))
        }
        Credential::Password { password } => {
            let password = Zeroizing::new(password);
            Ok((run(Unlock::Password(&password))?, None))
        }
    }
}

fn reauthenticate(store: &VaultStore, credential: Credential) -> Result<(), AstraError> {
    with_credential(credential, |unlock| store.reauthenticate(unlock)).map(|_| ())
}

fn device_error(platform: &PlatformKey<'_>, error: VaultError) -> AstraError {
    match platform.failure() {
        Some(reason) => AstraError::DeviceKey { reason },
        None => error.into(),
    }
}

fn recovery(text: Vec<u8>) -> Result<RecoveryKey, AstraError> {
    Ok(RecoveryKey::parse(&secret_text(text)?)?)
}

fn secret_text(bytes: Vec<u8>) -> Result<Zeroizing<String>, AstraError> {
    String::from_utf8(bytes)
        .map(Zeroizing::new)
        .map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            AstraError::InvalidInput
        })
}

fn display(recovery_key: RecoveryKey) -> Result<RecoveryKeyDisplay, AstraError> {
    let mut grouped = recovery_key.encode();
    Ok(RecoveryKeyDisplay {
        grouped: std::mem::take(&mut *grouped),
    })
}

fn views(store: &VaultStore, ids: Vec<(VaultId, ItemId)>) -> Result<Vec<EntryView>, AstraError> {
    ids.into_iter()
        .map(|(vault, id)| Ok(entry_view(store, vault, id, store.entry(vault, id)?)))
        .collect()
}

fn entry_view(store: &VaultStore, vault: VaultId, id: ItemId, entry: &Entry) -> EntryView {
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
