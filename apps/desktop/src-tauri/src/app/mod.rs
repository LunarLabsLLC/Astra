pub mod error;
pub mod keystore;
pub mod settings;
mod sync;
pub use sync::{DeviceView, PairingView, SyncView};
pub mod view;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use astra_crypto::{Argon2Profile, DeviceWrappingKey, RecoveryKey};
use astra_otp::{Algorithm, Digits, OtpKind, OtpUri, Secret};
use astra_vault::{
    AddOutcome, AnchorStamp, Entry, EntryEdit, Existing, FreshnessAnchor, ID_LEN, ItemId,
    PasswordStrength, Protection as Lock, Rotation, RotationPassword, RotationRecovery, StoreId,
    StoreSnapshot, Unlock, VaultError, VaultId, VaultKind, VaultRead, VaultStore,
};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

pub use error::UiError;
pub use keystore::{DeviceKey, Keystore, KeystoreError, decode_anchor, encode_anchor};
pub use settings::{Settings, Theme};
use view::{
    AccountEdit, Addition, Code, Direction, EntryRef, EntryRow, Filter, FolderView, Library,
    NewAccount, Place, Protection, SetupPreview, Status, VaultView,
};

pub trait Clipboard: Send + Sync {
    fn copy_secret(&self, text: Zeroizing<String>, clear_after: u32);

    fn clear_if_holds(&self, text: Zeroizing<String>);

    fn clear_owned(&self);

    fn copy_text(&self, text: &str);
}

pub const QUICK_SEARCH_COMMAND: &str = "astra-desktop --quick-search";

const RECOVERED_FOR: Duration = Duration::from_secs(300);

struct Session {
    store: VaultStore,
    protection: Protection,
    shown: BTreeMap<(VaultId, ItemId), Zeroizing<String>>,
    recovered: Option<Instant>,
    replacement_recovery: Option<Arc<RecoveryKey>>,
}

struct SyncSnapshot {
    store: StoreSnapshot,
    protection: Protection,
    shown: BTreeMap<(VaultId, ItemId), Zeroizing<String>>,
    sync_view: Outcome<SyncView>,
}

#[derive(Default)]
struct SessionSlot {
    open: Option<Session>,
    snapshot: Option<SyncSnapshot>,
    syncing_epoch: Option<u64>,
}

pub struct Desktop {
    vault_path: PathBuf,
    binding_path: PathBuf,
    anchored_path: PathBuf,
    settings_path: PathBuf,
    keystore: Arc<dyn Keystore>,
    clipboard: Box<dyn Clipboard>,
    session: Mutex<SessionSlot>,
    creating: Mutex<()>,
    pairing: Mutex<Option<Arc<sync::Pairing>>>,
    pairing_ids: AtomicU64,
    cloud: Mutex<Option<Arc<AtomicBool>>>,
    syncing: AtomicBool,
    sync_done: Condvar,
    sync_due: AtomicBool,
    sync_stopped: AtomicBool,
    keys_updated: AtomicBool,
    revoked: AtomicBool,
    locks: AtomicU64,
    anchor_latched: AtomicBool,
    settings: Mutex<Settings>,
    activity: Mutex<(Instant, SystemTime)>,
    #[cfg(test)]
    recovery_fault: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    clock_skew: Mutex<Duration>,
}

type Outcome<T> = Result<T, UiError>;

impl Desktop {
    pub fn new(
        data_dir: PathBuf,
        config_dir: PathBuf,
        keystore: Box<dyn Keystore>,
        clipboard: Box<dyn Clipboard>,
    ) -> Self {
        let settings_path = config_dir.join("settings.json");
        Self {
            vault_path: data_dir.join("vault.sqlite"),
            binding_path: data_dir.join("vault.keyring"),
            anchored_path: data_dir.join("vault.anchored"),
            settings: Mutex::new(Settings::load(&settings_path)),
            settings_path,
            keystore: Arc::from(keystore),
            clipboard,
            session: Mutex::new(SessionSlot::default()),
            creating: Mutex::new(()),
            pairing: Mutex::new(None),
            pairing_ids: AtomicU64::new(1),
            cloud: Mutex::new(None),
            syncing: AtomicBool::new(false),
            sync_done: Condvar::new(),
            sync_due: AtomicBool::new(false),
            sync_stopped: AtomicBool::new(false),
            keys_updated: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            locks: AtomicU64::new(0),
            anchor_latched: AtomicBool::new(false),
            activity: Mutex::new((Instant::now(), SystemTime::now())),
            #[cfg(test)]
            recovery_fault: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            clock_skew: Mutex::new(Duration::ZERO),
        }
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        return Instant::now() + *self.clock_skew.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(not(test))]
        Instant::now()
    }

    pub fn status(&self) -> Outcome<Status> {
        let (
            unlocked,
            protection,
            recovery_pending,
            recovery_replacement,
            displayed,
            password_reentry,
            anchor_recreated,
        ) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let recovery_replacement = guard
                .open
                .as_ref()
                .is_some_and(|session| session.replacement_recovery.is_some());
            let active: Option<(&dyn VaultRead, Protection)> =
                if let Some(session) = guard.open.as_ref() {
                    Some((&session.store, session.protection))
                } else if let Some(snapshot) = guard.snapshot.as_ref() {
                    Some((&snapshot.store, snapshot.protection))
                } else {
                    None
                };
            (
                active.is_some(),
                active.map(|(_, protection)| protection),
                active.is_some_and(|(store, _)| store.has_pending_recovery_key())
                    || recovery_replacement,
                recovery_replacement,
                active.map(|(store, _)| store.recovery_key_displayed()),
                active.is_some_and(|(store, _)| store.master_password_needs_reentry()),
                active.is_some_and(|(store, _)| store.anchor_warning().is_some()),
            )
        };
        let exists = self.vault_path.exists();
        let (methods, unsupported) = if exists {
            match VaultStore::unlock_methods(&self.vault_path) {
                Ok(methods) => (Some(methods), false),
                Err(VaultError::UnsupportedVersion | VaultError::UnsupportedSuite) => (None, true),
                Err(error) => return Err(error.into()),
            }
        } else {
            (None, false)
        };
        Ok(Status {
            exists,
            unsupported,
            unlocked: !unsupported && unlocked,
            keyring: match methods {
                Some(methods) => methods.device,
                None => self.keystore.available(),
            },
            password: methods.is_some_and(|methods| methods.password),
            recovery_key: methods.is_some_and(|methods| methods.recovery_key),
            recovery_key_saved: displayed.unwrap_or(false)
                && methods.is_some_and(|methods| methods.recovery_key),
            protection,
            recovery_pending,
            recovery_replacement,
            password_reentry,
            anchor_recreated,
        })
    }

    pub fn reset_unsupported_vault(&self) -> Outcome<()> {
        let _creating = self.creating.lock().unwrap_or_else(|e| e.into_inner());
        if !self.vault_path.exists() {
            return Err(UiError::NoVault);
        }
        match VaultStore::unlock_methods(&self.vault_path) {
            Err(VaultError::UnsupportedVersion | VaultError::UnsupportedSuite) => {}
            Ok(_) => return Err(UiError::Exists),
            Err(error) => return Err(error.into()),
        }
        self.lock();
        if let Ok(binding) = std::fs::read_to_string(&self.binding_path) {
            let trimmed = binding.trim();
            if !trimmed.is_empty() {
                self.keystore.remove(trimmed);
            }
            let _ = std::fs::remove_file(&self.binding_path);
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut file = self.vault_path.as_os_str().to_owned();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
        if self.vault_path.exists() {
            return Err(UiError::Storage);
        }
        Ok(())
    }

    pub fn password_strength(password: &str) -> PasswordStrength {
        astra_vault::password_strength(password.as_bytes())
    }

    pub fn create_vault(&self, password: Option<Zeroizing<String>>) -> Outcome<Protection> {
        let _creating = self.creating.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.locks.load(Ordering::SeqCst);
        if self.vault_path.exists() {
            return Err(UiError::Exists);
        }
        if let Some(password) = &password
            && Self::password_strength(password) == PasswordStrength::Weak
        {
            return Err(UiError::WeakPassword);
        }
        if let Some(parent) = self.vault_path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| UiError::Storage)?;
        }
        let (mut store, protection, binding) = if self.keystore.available() {
            let binding = new_binding()?;
            let key = self
                .keystore
                .create(&binding)
                .map_err(|_| UiError::Keyring)?;
            let mut store = match self.create_store(Lock::Device(&key)) {
                Ok(store) => store,
                Err(VaultError::AlreadyExists) => return Err(UiError::Exists),
                Err(error) => {
                    self.keystore.remove(&binding);
                    return Err(error.into());
                }
            };
            let password_set = match &password {
                Some(password) => store.set_master_password(password.as_bytes(), PROFILE, None),
                None => Ok(()),
            };
            if let Err(error) = password_set
                .map_err(UiError::from)
                .and_then(|()| self.write_binding(&binding))
            {
                store.discard();
                self.keystore.remove(&binding);
                return Err(error);
            }
            (store, Protection::DesktopKeyring, Some(binding))
        } else {
            let password = password.ok_or(UiError::PasswordRequired)?;
            let store = self.create_store(Lock::Password(password.as_bytes(), PROFILE))?;
            (store, Protection::PasswordOnly, None)
        };
        if let Err(error) = self.make_recovery_key(&mut store) {
            store.discard();
            if let Some(binding) = binding {
                self.keystore.remove(&binding);
                let _ = std::fs::remove_file(&self.binding_path);
            }
            return Err(error);
        }
        self.install(store, protection, epoch, false)
    }

    fn make_recovery_key(&self, store: &mut VaultStore) -> Outcome<()> {
        #[cfg(test)]
        if self.recovery_fault.load(Ordering::SeqCst) {
            return Err(UiError::Internal);
        }
        let recovery_key = RecoveryKey::generate().map_err(|_| UiError::Internal)?;
        Ok(store.install_pending_recovery_key(&recovery_key)?)
    }

    pub fn take_recovery_key(&self) -> Outcome<Option<Vec<String>>> {
        self.with(|session| {
            let pending = session.store.pending_recovery_key()?;
            Ok(session
                .replacement_recovery
                .as_deref()
                .or(pending.as_ref())
                .map(|recovery_key| {
                    recovery_key
                        .encode()
                        .split('-')
                        .map(str::to_owned)
                        .collect()
                }))
        })
    }

    pub fn copy_recovery_key(&self) -> Outcome<u32> {
        let clear_after = self.settings().clear_after;
        self.with(|session| {
            let pending = session.store.pending_recovery_key()?;
            let recovery_key = session
                .replacement_recovery
                .as_deref()
                .or(pending.as_ref())
                .ok_or(UiError::NotFound)?;
            self.clipboard
                .copy_secret(recovery_key.encode(), clear_after);
            Ok(clear_after)
        })
    }

    pub fn finish_recovery_key(&self, saved: bool) -> Outcome<()> {
        self.write(|session| {
            if saved {
                session.store.confirm_recovery_key()?;
            } else {
                session.store.discard_pending_recovery_key()?;
            }
            Ok(())
        })
    }

    pub fn unlock(&self, password: Option<Zeroizing<String>>) -> Outcome<Protection> {
        self.not_syncing()?;
        let epoch = self.locks.load(Ordering::SeqCst);
        if !self.vault_path.exists() {
            return Err(UiError::NoVault);
        }
        let methods = VaultStore::unlock_methods(&self.vault_path)?;
        let device_key = if methods.device {
            self.binding()
                .ok_or(KeystoreError::Missing)
                .and_then(|binding| self.keystore.load(&binding))
        } else {
            Err(KeystoreError::Missing)
        };
        let (store, protection) = match device_key {
            Ok(key) => match self.open_store(Unlock::Device(&key)) {
                Ok(mut store) => {
                    if methods.password {
                        let password = password.ok_or(UiError::PasswordRequired)?;
                        store.keep_password_identity(password.as_bytes())?;
                        if let Err(error) = store.resume_rotation(
                            Some(&key),
                            Some(RotationPassword::Current(password.as_bytes())),
                        ) && !store.rotation_pending()?
                        {
                            return Err(error.into());
                        }
                    }
                    (store, Protection::DesktopKeyring)
                }
                Err(_) if methods.password => {
                    let password = password.ok_or(UiError::PasswordRequired)?;
                    let store = self.open_store(Unlock::Password(password.as_bytes()))?;
                    (store, Protection::PasswordOnly)
                }
                Err(error) => return Err(device_failure(error)),
            },
            Err(failure) if methods.password => {
                let password = password.ok_or(UiError::PasswordRequired)?;
                let mut store = self.open_store(Unlock::Password(password.as_bytes()))?;
                let protection = if failure == KeystoreError::Missing && methods.device {
                    self.enrol(&mut store, Unlock::Password(password.as_bytes()))
                } else {
                    Protection::PasswordOnly
                };
                (store, protection)
            }
            Err(KeystoreError::Missing) => return Err(UiError::KeyMissing),
            Err(_) => return Err(UiError::Keyring),
        };
        self.install(store, protection, epoch, false)
    }

    pub fn unlock_with_recovery_key(&self, text: &str) -> Outcome<Protection> {
        self.not_syncing()?;
        let epoch = self.locks.load(Ordering::SeqCst);
        if !self.vault_path.exists() {
            return Err(UiError::NoVault);
        }
        let recovery_key = recovery_key(text)?;
        let mut store = self
            .open_store(Unlock::RecoveryKey(&recovery_key))
            .map_err(wrong_recovery_key)?;
        let methods = VaultStore::unlock_methods(&self.vault_path)?;
        let protection = if methods.device {
            self.enrol(&mut store, Unlock::RecoveryKey(&recovery_key))
        } else {
            Protection::PasswordOnly
        };
        self.install(store, protection, epoch, methods.password)
    }

    pub fn set_master_password(
        &self,
        recovery_key_text: &str,
        password: Zeroizing<String>,
        may_have_leaked: bool,
    ) -> Outcome<()> {
        if Self::password_strength(&password) == PasswordStrength::Weak {
            return Err(UiError::WeakPassword);
        }
        let recovery_key = recovery_key(recovery_key_text)?;
        let device_key = self.sealed_device_key()?;
        self.with_session(|session| {
            session.recovered = None;
            if may_have_leaked && session.store.master_password_needs_reentry() {
                return Err(UiError::Locked);
            }
            session
                .store
                .reauthenticate(Unlock::RecoveryKey(&recovery_key))
                .map_err(wrong_recovery_key)?;
            let device_key = device_key.as_ref().map(|key| key as &dyn DeviceWrappingKey);
            if may_have_leaked {
                session.store.rotate_keys(Rotation {
                    recovery: RotationRecovery::Entered(&recovery_key),
                    device_key,
                    password: Some(RotationPassword::New(password.as_bytes(), PROFILE)),
                })?;
                self.sync_due.store(true, Ordering::SeqCst);
                return Ok(());
            }
            session
                .store
                .set_master_password(password.as_bytes(), PROFILE, device_key)?;
            self.sync_due.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    pub fn replace_master_password(&self, password: Zeroizing<String>) -> Outcome<()> {
        if Self::password_strength(&password) == PasswordStrength::Weak {
            return Err(UiError::WeakPassword);
        }
        let now = self.now();
        let device_key = self.sealed_device_key()?;
        self.with(|session| {
            session
                .recovered
                .take()
                .filter(|since| now.saturating_duration_since(*since) < RECOVERED_FOR)
                .ok_or(UiError::CredentialRequired)?;
            Ok(session.store.set_master_password(
                password.as_bytes(),
                PROFILE,
                device_key.as_ref().map(|key| key as &dyn DeviceWrappingKey),
            )?)
        })
    }

    pub fn end_replacement(&self) {
        if let Some(session) = self.session().open.as_mut() {
            session.recovered = None;
        }
    }

    fn install(
        &self,
        store: VaultStore,
        protection: Protection,
        epoch: u64,
        recovered: bool,
    ) -> Outcome<Protection> {
        let mut guard = self.session();
        if self.locks.load(Ordering::SeqCst) != epoch {
            return Err(UiError::Locked);
        }
        guard.open = Some(Session {
            store,
            protection,
            shown: BTreeMap::new(),
            recovered: recovered.then(|| self.now()),
            replacement_recovery: None,
        });
        drop(guard);
        self.touch();
        self.sync_due.store(true, Ordering::SeqCst);
        Ok(protection)
    }

    fn enrol(&self, store: &mut VaultStore, credential: Unlock<'_>) -> Protection {
        if store.is_read_only() || !self.keystore.available() {
            return Protection::PasswordOnly;
        }
        let Ok(binding) = new_binding() else {
            return Protection::PasswordOnly;
        };
        let Ok(key) = self.keystore.create(&binding) else {
            return Protection::PasswordOnly;
        };
        let previous = self.binding();
        let enrolled = store
            .set_device_key(&key, Some(credential))
            .map_err(UiError::from)
            .and_then(|()| self.write_binding(&binding));
        match enrolled {
            Ok(()) => {
                if let Some(previous) = previous.filter(|previous| *previous != binding) {
                    self.keystore.remove(&previous);
                }
                Protection::DesktopKeyring
            }
            Err(_) => {
                self.keystore.remove(&binding);
                Protection::PasswordOnly
            }
        }
    }

    fn anchor(&self) -> Result<Option<Arc<dyn FreshnessAnchor>>, VaultError> {
        if self.keystore.available() {
            self.anchor_latched.store(true, Ordering::SeqCst);
            let _ = std::fs::write(&self.anchored_path, b"");
            return Ok(Some(Arc::new(KeystoreAnchor(Arc::clone(&self.keystore)))));
        }
        if self.anchor_latched.load(Ordering::SeqCst) {
            return Err(VaultError::Storage);
        }
        Ok(None)
    }

    fn create_store(&self, protection: Lock<'_>) -> Result<VaultStore, VaultError> {
        match self.anchor()? {
            Some(anchor) => VaultStore::create_anchored(&self.vault_path, protection, anchor),
            None => {
                VaultStore::create(&self.vault_path, protection).inspect(|_| self.forget_anchored())
            }
        }
    }

    fn not_syncing(&self) -> Outcome<()> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.syncing_epoch.is_some() {
            return Err(UiError::SyncBusy);
        }
        Ok(())
    }

    fn open_store(&self, unlock: Unlock<'_>) -> Outcome<VaultStore> {
        match self.anchor()? {
            Some(anchor) => Ok(VaultStore::unlock_anchored(
                &self.vault_path,
                unlock,
                anchor,
            )?),
            None if self.anchored_path.exists() => Err(UiError::Keyring),
            None => Ok(VaultStore::unlock(&self.vault_path, unlock)?),
        }
    }

    fn forget_anchored(&self) {
        let _ = std::fs::remove_file(&self.anchored_path);
    }

    fn sealed_device_key(&self) -> Outcome<Option<DeviceKey>> {
        if !VaultStore::unlock_methods(&self.vault_path)?.device {
            return Ok(None);
        }
        let binding = self.binding().ok_or(UiError::KeyMissing)?;
        self.keystore
            .load(&binding)
            .map(Some)
            .map_err(|_| UiError::Keyring)
    }

    fn binding(&self) -> Option<String> {
        std::fs::read_to_string(&self.binding_path)
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|binding| {
                binding.len() == 2 * ID_LEN && HEXLOWER.decode(binding.as_bytes()).is_ok()
            })
    }

    fn write_binding(&self, binding: &str) -> Outcome<()> {
        let temporary = self.binding_path.with_extension("keyring.new");
        std::fs::write(&temporary, binding)
            .and_then(|()| std::fs::rename(&temporary, &self.binding_path))
            .map_err(|_| UiError::Storage)
    }

    pub fn lock(&self) -> bool {
        self.pairing_cancel(None);
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.locks.fetch_add(1, Ordering::SeqCst);
        let was_open = guard.open.take().is_some()
            || guard.snapshot.take().is_some()
            || guard.syncing_epoch == Some(epoch);
        drop(guard);
        self.clipboard.clear_owned();
        was_open
    }

    pub fn copy_quick_search_command(&self) {
        self.clipboard.copy_text(QUICK_SEARCH_COMMAND);
    }

    pub fn is_unlocked(&self) -> bool {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.open.is_some() || guard.snapshot.is_some()
    }

    pub fn take_sync_due(&self) -> bool {
        !self.syncing.load(Ordering::SeqCst)
            && !self.sync_stopped.load(Ordering::SeqCst)
            && self.sync_due.swap(false, Ordering::SeqCst)
    }

    pub fn touch(&self) {
        *self.activity.lock().unwrap_or_else(|e| e.into_inner()) =
            (Instant::now(), SystemTime::now());
    }

    pub fn idle_seconds(&self) -> u64 {
        let (awake, wall) = *self.activity.lock().unwrap_or_else(|e| e.into_inner());
        let asleep_too = wall.elapsed().unwrap_or_default();
        awake.elapsed().max(asleep_too).as_secs()
    }

    pub fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) -> Outcome<Settings> {
        let mut settings = self.settings.lock().unwrap_or_else(|e| e.into_inner());
        let mut updated = settings.clone();
        change(&mut updated);
        if !settings::LOCK_AFTER_CHOICES.contains(&updated.lock_after) {
            return Err(UiError::Internal);
        }
        updated
            .save(&self.settings_path)
            .map_err(|_| UiError::Storage)?;
        *settings = updated.clone();
        Ok(updated)
    }

    pub fn library(&self) -> Outcome<Library> {
        self.read(|store, _| {
            let mut all = 0;
            let mut vaults = Vec::new();
            for (vault_id, vault) in store.vaults() {
                let entries = store.entries(vault_id)?;
                all += entries.len();
                let trashed: Vec<_> = store
                    .trash()
                    .into_iter()
                    .filter(|(vault, _)| *vault == vault_id)
                    .filter_map(|(vault, item)| store.entry(vault, item).ok())
                    .collect();
                let folders = store
                    .folders(vault_id)?
                    .into_iter()
                    .map(|(folder_id, folder)| FolderView {
                        id: hex(&folder_id.0),
                        name: folder.name().to_owned(),
                        parent: folder.parent().map(|parent| hex(&parent.0)),
                        count: entries
                            .iter()
                            .filter(|(_, entry)| entry.folder() == Some(folder_id))
                            .count(),
                        in_trash: trashed
                            .iter()
                            .filter(|entry| entry.folder() == Some(folder_id))
                            .count(),
                    })
                    .collect();
                vaults.push(VaultView {
                    id: hex(&vault_id.0),
                    name: vault.name().to_owned(),
                    personal: vault.kind() == VaultKind::Personal,
                    count: entries.len(),
                    folders,
                });
            }
            Ok(Library {
                vaults,
                all,
                favourites: store.favourites().len(),
                trash: store.trash().len(),
            })
        })
    }

    pub fn entries(&self, filter: &Filter) -> Outcome<Vec<EntryRow>> {
        self.read(|store, _| rows(store, listing(store, filter)?))
    }

    pub fn search(&self, query: &str) -> Outcome<Vec<EntryRow>> {
        self.read(|store, _| rows(store, store.search(query)))
    }

    pub fn codes(&self, refs: &[EntryRef]) -> Outcome<Vec<Option<Code>>> {
        let now = unix_now();
        self.read(|store, shown| {
            refs.iter()
                .map(|entry| {
                    let key = (vault_id(&entry.vault)?, item_id(&entry.id)?);
                    let entry = store.entry(key.0, key.1)?;
                    if entry.trashed().is_some() {
                        return Ok(None);
                    }
                    Ok(match entry.kind() {
                        OtpKind::Totp { period } => Some(Code {
                            code: entry.code(now)?,
                            remaining: astra_otp::seconds_remaining(now, period),
                            period: period.seconds(),
                        }),
                        OtpKind::Hotp { .. } => shown.get(&key).map(|code| Code {
                            code: code.as_str().to_owned(),
                            remaining: 0,
                            period: 0,
                        }),
                    })
                })
                .collect()
        })
    }

    pub fn copy_code(&self, entry: &EntryRef) -> Outcome<u32> {
        let clear_after = self.settings().clear_after;
        let key = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.read(|store, shown| {
            let entry = store.entry(key.0, key.1)?;
            let code = match entry.kind() {
                OtpKind::Totp { .. } => Zeroizing::new(entry.code(unix_now())?),
                OtpKind::Hotp { .. } => shown.get(&key).cloned().ok_or(UiError::CodeHidden)?,
            };
            self.clipboard.copy_secret(code, clear_after);
            Ok(clear_after)
        })
    }

    pub fn next_code(&self, entry: &EntryRef) -> Outcome<u32> {
        let clear_after = self.settings().clear_after;
        let key = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.write(|session| {
            let code = session.store.next_counter_code(key.0, key.1)?;
            session.shown.insert(key, code.clone());
            self.clipboard.copy_secret(code, clear_after);
            Ok(clear_after)
        })
    }

    pub fn inspect_setup(setup: &str) -> Outcome<SetupPreview> {
        let setup = setup.trim();
        if setup.to_ascii_lowercase().starts_with("otpauth:") {
            let otp = OtpUri::parse(setup)?;
            return Ok(SetupPreview {
                link: true,
                issuer: otp.issuer().map(str::to_owned),
                account: Some(otp.account().to_owned()),
            });
        }
        Secret::from_base32(&compact_key(setup))?;
        Ok(SetupPreview {
            link: false,
            issuer: None,
            account: None,
        })
    }

    pub fn add_account(&self, account: NewAccount) -> Outcome<Addition> {
        let setup = Zeroizing::new(account.setup);
        let otp = setup_otp(&setup, account.issuer, account.account)?;
        let vault = vault_id(&account.vault)?;
        let folder = account.folder.as_deref().map(item_id).transpose()?;
        let added = self.write(|session| {
            let store = &mut session.store;
            if let Some(folder) = folder {
                store
                    .folders(vault)?
                    .iter()
                    .find(|(id, _)| *id == folder)
                    .ok_or(UiError::NotFound)?;
            }
            Ok(match store.add_entry(vault, otp, account.second_account)? {
                AddOutcome::Added(item) => {
                    if folder.is_some() {
                        store.edit_entry(vault, item, EntryEdit::Folder(folder))?;
                    }
                    Addition::Added {
                        place: place(store, vault, item, false),
                    }
                }
                AddOutcome::Duplicate(found) => Addition::Duplicate {
                    existing: existing(store, vault, found),
                },
                AddOutcome::PossibleSeedSwap(found) => Addition::DifferentKey {
                    existing: found
                        .into_iter()
                        .map(|found| existing(store, vault, found))
                        .collect(),
                },
            })
        })?;
        if matches!(added, Addition::Added { .. }) {
            self.clipboard.clear_if_holds(setup);
        }
        Ok(added)
    }

    pub fn edit_account(
        &self,
        entry: &EntryRef,
        edit: AccountEdit,
        original: Option<&AccountEdit>,
    ) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        let issuer_touched = original.is_none_or(|before| before.issuer != edit.issuer);
        let account_touched = original.is_none_or(|before| before.account != edit.account);
        let name_touched = original.is_none_or(|before| before.name != edit.name);
        let folder_touched = original.is_none_or(|before| before.folder != edit.folder);
        let folder = edit.folder.as_deref().map(item_id).transpose()?;
        let account = edit.account.trim().to_owned();
        if account.is_empty() {
            return Err(UiError::InvalidAccount);
        }
        self.write(|session| {
            let store = &mut session.store;
            let current = store.entry(vault, item)?;
            let changes = [
                (issuer_touched && current.issuer() != edit.issuer.as_deref())
                    .then(|| EntryEdit::Issuer(trimmed(edit.issuer.clone()))),
                (account_touched && current.account() != account)
                    .then(|| EntryEdit::Account(account.clone())),
                (name_touched && current.name() != edit.name.as_deref())
                    .then(|| EntryEdit::Name(trimmed(edit.name.clone()))),
                (folder_touched && store.entry_folder(vault, item)? != folder)
                    .then_some(EntryEdit::Folder(folder)),
            ];
            for change in changes.into_iter().flatten() {
                store
                    .edit_entry(vault, item, change)
                    .map_err(|error| match error {
                        VaultError::InvalidField => UiError::InvalidAccount,
                        other => other.into(),
                    })?;
            }
            Ok(())
        })
    }

    pub fn set_favourite(&self, entry: &EntryRef, favourite: bool) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.write(|session| Ok(session.store.set_favourite(vault, item, favourite)?))
    }

    pub fn move_to_trash(&self, entry: &EntryRef) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.write(|session| {
            session.store.trash_entry(vault, item)?;
            session.shown.remove(&(vault, item));
            Ok(())
        })
    }

    pub fn restore(&self, entry: &EntryRef) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.write(|session| Ok(session.store.restore_entry(vault, item)?))
    }

    pub fn delete_forever(&self, entries: &[EntryRef]) -> Outcome<()> {
        let selection = entries
            .iter()
            .map(|entry| Ok((vault_id(&entry.vault)?, item_id(&entry.id)?)))
            .collect::<Outcome<Vec<_>>>()?;
        if selection.is_empty() {
            return Err(UiError::NotFound);
        }
        self.write(|session| {
            session
                .store
                .delete_forever_selection(&selection)
                .map_err(|error| match error {
                    VaultError::NotTrashed => UiError::NotFound,
                    other => other.into(),
                })?;
            for key in &selection {
                session.shown.remove(key);
            }
            Ok(())
        })
    }

    pub fn move_entry(
        &self,
        entry: &EntryRef,
        vault: &str,
        folder: Option<&str>,
    ) -> Outcome<Place> {
        let (from, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        let target = vault_id(vault)?;
        let folder = folder.map(item_id).transpose()?;
        self.write(|session| {
            let moved = session
                .store
                .move_entry_to_vault(from, item, target, folder)?;
            if let Some(code) = session.shown.remove(&(from, item)) {
                session.shown.insert((target, moved), code);
            }
            Ok(place(&session.store, target, moved, false))
        })
    }

    pub fn reorder(&self, entry: &EntryRef, filter: &Filter, direction: Direction) -> Outcome<()> {
        let key = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.write(|session| {
            let store = &mut session.store;
            let step = |index: usize| match direction {
                Direction::Up => index.checked_sub(1),
                Direction::Down => index.checked_add(1),
            };
            if let Filter::Favourites = filter {
                let favourites = store.favourites();
                let index = favourites
                    .iter()
                    .position(|id| *id == key)
                    .ok_or(UiError::NotFound)?;
                return match step(index).filter(|to| *to < favourites.len()) {
                    Some(to) => Ok(store.reorder_favourite(key.0, key.1, to)?),
                    None => Ok(()),
                };
            }
            let visible: Vec<_> = listing(&*store, filter)?
                .into_iter()
                .filter(|(vault, _)| *vault == key.0)
                .collect();
            let index = visible
                .iter()
                .position(|id| *id == key)
                .ok_or(UiError::NotFound)?;
            let Some((_, neighbour)) = step(index).and_then(|to| visible.get(to)) else {
                return Ok(());
            };
            let to = store
                .entries(key.0)?
                .iter()
                .position(|(id, _)| id == neighbour)
                .ok_or(UiError::NotFound)?;
            Ok(store.reorder_entry(key.0, key.1, to)?)
        })
    }

    pub fn create_folder(&self, vault: &str, name: &str, parent: Option<&str>) -> Outcome<String> {
        let vault = vault_id(vault)?;
        let parent = parent.map(item_id).transpose()?;
        let name = folder_name_text(name)?;
        self.write(|session| {
            let folder = session
                .store
                .create_folder(vault, &name, parent)
                .map_err(folder_error)?;
            Ok(hex(&folder.0))
        })
    }

    pub fn rename_folder(&self, vault: &str, folder: &str, name: &str) -> Outcome<()> {
        let (vault, folder) = (vault_id(vault)?, item_id(folder)?);
        let name = folder_name_text(name)?;
        self.write(|session| {
            session
                .store
                .rename_folder(vault, folder, &name)
                .map_err(folder_error)
        })
    }

    pub fn delete_folder(&self, vault: &str, folder: &str) -> Outcome<()> {
        let (vault, folder) = (vault_id(vault)?, item_id(folder)?);
        self.write(|session| Ok(session.store.delete_folder(vault, folder)?))
    }

    fn session(&self) -> MutexGuard<'_, SessionSlot> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_done
            .wait_while(guard, |slot| slot.syncing_epoch.is_some())
            .unwrap_or_else(|e| e.into_inner())
    }

    fn read<T>(
        &self,
        run: impl FnOnce(&dyn VaultRead, &BTreeMap<(VaultId, ItemId), Zeroizing<String>>) -> Outcome<T>,
    ) -> Outcome<T> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = guard.open.as_ref() {
            if session.store.master_password_needs_reentry() {
                return Err(UiError::Locked);
            }
            run(&session.store, &session.shown)
        } else if let Some(snapshot) = guard.snapshot.as_ref() {
            if snapshot.store.master_password_needs_reentry() {
                return Err(UiError::Locked);
            }
            run(&snapshot.store, &snapshot.shown)
        } else {
            Err(UiError::Locked)
        }
    }

    fn with_session<T>(&self, run: impl FnOnce(&mut Session) -> Outcome<T>) -> Outcome<T> {
        let mut guard = self.session();
        let session = guard.open.as_mut().ok_or(UiError::Locked)?;
        let result = run(session);
        if matches!(result, Err(UiError::Stale)) {
            guard.open = None;
        }
        result
    }

    fn with<T>(&self, run: impl FnOnce(&mut Session) -> Outcome<T>) -> Outcome<T> {
        self.with_session(|session| {
            if session.store.master_password_needs_reentry() {
                return Err(UiError::Locked);
            }
            run(session)
        })
    }

    fn write<T>(&self, run: impl FnOnce(&mut Session) -> Outcome<T>) -> Outcome<T> {
        self.with(|session| {
            session.recovered = None;
            let result = run(session);
            if result.is_ok() {
                self.sync_due.store(true, Ordering::SeqCst);
            }
            result
        })
    }
}

const PROFILE: Argon2Profile = Argon2Profile::Standard;

struct KeystoreAnchor(Arc<dyn Keystore>);

impl FreshnessAnchor for KeystoreAnchor {
    fn read(&self, store: StoreId) -> Result<Option<AnchorStamp>, VaultError> {
        match self.0.read_anchor(&hex(&store.0)) {
            Ok(Some((generation, digest))) => Ok(Some(AnchorStamp { generation, digest })),
            Ok(None) => Ok(None),
            Err(_) => Err(VaultError::Storage),
        }
    }

    fn write(
        &self,
        store: StoreId,
        generation: u64,
        digest: [u8; astra_crypto::KEY_LEN],
    ) -> Result<(), VaultError> {
        self.0
            .write_anchor(&hex(&store.0), generation, &digest)
            .map_err(|_| VaultError::Storage)
    }
}

fn new_binding() -> Outcome<String> {
    astra_crypto::random_bytes::<ID_LEN>()
        .map(|bytes| hex(&bytes))
        .map_err(|_| UiError::Internal)
}

fn recovery_key(text: &str) -> Outcome<RecoveryKey> {
    RecoveryKey::parse(text).map_err(|_| UiError::RecoveryKeyMistyped)
}

fn wrong_recovery_key(error: impl Into<UiError>) -> UiError {
    match error.into() {
        UiError::WrongPassword => UiError::RecoveryKeyWrong,
        other => other,
    }
}

fn device_failure(error: UiError) -> UiError {
    match error {
        UiError::WrongPassword => UiError::KeyMissing,
        other => other,
    }
}

fn listing(store: &dyn VaultRead, filter: &Filter) -> Outcome<Vec<(VaultId, ItemId)>> {
    Ok(match filter {
        Filter::All => store
            .vaults()
            .into_iter()
            .map(|(vault, _)| listed(store, vault))
            .collect::<Outcome<Vec<_>>>()?
            .concat(),
        Filter::Favourites => store.favourites(),
        Filter::Trash => store.trash(),
        Filter::Vault { vault } => listed(store, vault_id(vault)?)?,
        Filter::Folder { vault, folder } => {
            let (vault, folder) = (vault_id(vault)?, item_id(folder)?);
            listed(store, vault)?
                .into_iter()
                .filter(|(vault, item)| {
                    store.entry_folder(*vault, *item).ok().flatten() == Some(folder)
                })
                .collect()
        }
    })
}

fn folder_name_text(name: &str) -> Outcome<String> {
    Some(name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .ok_or(UiError::InvalidName)
}

fn folder_error(error: VaultError) -> UiError {
    match error {
        VaultError::InvalidField => UiError::InvalidName,
        other => other.into(),
    }
}

fn listed(store: &dyn VaultRead, vault: VaultId) -> Outcome<Vec<(VaultId, ItemId)>> {
    Ok(store
        .entries(vault)?
        .into_iter()
        .map(|(item, _)| (vault, item))
        .collect())
}

fn rows(store: &dyn VaultRead, ids: Vec<(VaultId, ItemId)>) -> Outcome<Vec<EntryRow>> {
    let mut swaps = std::collections::BTreeMap::new();
    ids.into_iter()
        .map(|(vault, item)| {
            let entry = store.entry(vault, item)?;
            if let std::collections::btree_map::Entry::Vacant(slot) = swaps.entry(vault) {
                slot.insert(store.possible_seed_swaps(vault)?);
            }
            Ok(row(
                store,
                vault,
                item,
                entry,
                swaps[&vault].contains(&item),
            ))
        })
        .collect()
}

fn row(
    store: &dyn VaultRead,
    vault: VaultId,
    item: ItemId,
    entry: &Entry,
    different_key: bool,
) -> EntryRow {
    let folder = store.entry_folder(vault, item).ok().flatten();
    EntryRow {
        vault: hex(&vault.0),
        id: hex(&item.0),
        issuer: entry.issuer().map(str::to_owned),
        account: entry.account().to_owned(),
        name: entry.name().map(str::to_owned),
        vault_name: vault_name(store, vault),
        folder: folder.map(|folder| hex(&folder.0)),
        folder_name: folder.and_then(|folder| folder_name(store, vault, folder)),
        favourite: entry.favourite().is_some(),
        period: match entry.kind() {
            OtpKind::Totp { period } => Some(period.seconds()),
            OtpKind::Hotp { .. } => None,
        },
        digits: entry.digits().get(),
        algorithm: algorithm_name(entry.algorithm()),
        trashed: entry.trashed().is_some(),
        trashed_at: entry.trashed(),
        different_key: different_key && entry.trashed().is_none(),
        added: entry.created(),
    }
}

fn algorithm_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Sha1 => "SHA-1",
        Algorithm::Sha256 => "SHA-256",
        Algorithm::Sha512 => "SHA-512",
    }
}

fn vault_name(store: &dyn VaultRead, vault: VaultId) -> String {
    store
        .vault(vault)
        .map(|vault| vault.name().to_owned())
        .unwrap_or_default()
}

fn folder_name(store: &dyn VaultRead, vault: VaultId, folder: ItemId) -> Option<String> {
    store
        .folders(vault)
        .ok()?
        .into_iter()
        .find(|(id, _)| *id == folder)
        .map(|(_, folder)| folder.name().to_owned())
}

fn place(store: &VaultStore, vault: VaultId, item: ItemId, in_trash: bool) -> Place {
    let folder = store
        .entry_folder(vault, item)
        .ok()
        .flatten()
        .and_then(|folder| folder_name(store, vault, folder));
    let vault_text = vault_name(store, vault);
    Place {
        vault: hex(&vault.0),
        id: hex(&item.0),
        in_trash,
        place: match folder {
            Some(folder) => format!("{vault_text} › {folder}"),
            None => vault_text,
        },
    }
}

fn existing(store: &VaultStore, vault: VaultId, found: Existing) -> Place {
    place(store, vault, found.item, found.in_trash)
}

fn setup_otp(setup: &str, issuer: Option<String>, account: String) -> Outcome<OtpUri> {
    let setup = setup.trim();
    let account = account.trim().to_owned();
    let issuer = trimmed(issuer);
    if setup.to_ascii_lowercase().starts_with("otpauth:") {
        let parsed = OtpUri::parse(setup)?;
        let secret = Secret::from_bytes(parsed.secret().expose().to_vec())?;
        return Ok(OtpUri::new(
            parsed.kind(),
            secret,
            parsed.algorithm(),
            parsed.digits(),
            issuer,
            account,
        )?);
    }
    let secret = Secret::from_base32(&compact_key(setup))?;
    Ok(OtpUri::new(
        OtpKind::Totp {
            period: astra_otp::Period::DEFAULT,
        },
        secret,
        Algorithm::Sha1,
        Digits::DEFAULT,
        issuer,
        account,
    )?)
}

fn compact_key(setup: &str) -> Zeroizing<String> {
    let mut compact = Zeroizing::new(String::with_capacity(setup.len()));
    compact.extend(
        setup
            .chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-')
            .map(|symbol| symbol.to_ascii_uppercase()),
    );
    compact
}

fn trimmed(text: Option<String>) -> Option<String> {
    text.map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn vault_id(text: &str) -> Outcome<VaultId> {
    id(text).map(VaultId)
}

fn item_id(text: &str) -> Outcome<ItemId> {
    id(text).map(ItemId)
}

fn id(text: &str) -> Outcome<[u8; ID_LEN]> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(UiError::NotFound)
}

fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}
