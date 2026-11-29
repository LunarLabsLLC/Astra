pub mod error;
pub mod keystore;
pub mod settings;
pub mod view;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use astra_crypto::{Argon2Profile, RecoveryKey};
use astra_otp::{Algorithm, Digits, OtpKind, OtpUri, Secret};
use astra_vault::{
    AddOutcome, Entry, EntryEdit, Existing, ID_LEN, ItemId, PasswordStrength, Protection as Lock,
    Unlock, VaultId, VaultKind, VaultStore,
};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

pub use error::UiError;
pub use keystore::{DeviceKey, Keystore, KeystoreError};
pub use settings::{Settings, Theme};
use view::{
    AccountEdit, Addition, Code, EntryRef, EntryRow, Filter, FolderView, Library, NewAccount,
    Place, Protection, SetupPreview, Status, VaultView,
};

pub trait Clipboard: Send + Sync {
    fn copy_secret(&self, text: Zeroizing<String>, clear_after: u32);

    fn clear_if_holds(&self, text: Zeroizing<String>);
}

struct Session {
    store: VaultStore,
    protection: Protection,
    recovery_key: Option<RecoveryKey>,
}

pub struct Desktop {
    vault_path: PathBuf,
    settings_path: PathBuf,
    keystore: Box<dyn Keystore>,
    clipboard: Box<dyn Clipboard>,
    session: Mutex<Option<Session>>,
    settings: Mutex<Settings>,
    activity: Mutex<Instant>,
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
            settings: Mutex::new(Settings::load(&settings_path)),
            settings_path,
            keystore,
            clipboard,
            session: Mutex::new(None),
            activity: Mutex::new(Instant::now()),
        }
    }

    pub fn status(&self) -> Outcome<Status> {
        let session = self.session();
        let exists = self.vault_path.exists();
        let methods = if exists {
            Some(VaultStore::unlock_methods(&self.vault_path)?)
        } else {
            None
        };
        Ok(Status {
            exists,
            unlocked: session.is_some(),
            keyring: match methods {
                Some(methods) => methods.device,
                None => self.keystore.available(),
            },
            password: methods.is_some_and(|methods| methods.password),
            protection: session.as_ref().map(|session| session.protection),
        })
    }

    pub fn password_strength(password: &str) -> PasswordStrength {
        astra_vault::password_strength(password.as_bytes())
    }

    pub fn create_vault(&self, password: Option<Zeroizing<String>>) -> Outcome<Protection> {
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
        let (mut store, protection) = if self.keystore.available() {
            let key = self.keystore.create().map_err(|_| UiError::Keyring)?;
            let created = VaultStore::create(&self.vault_path, Lock::Device(&key));
            let mut store = created.inspect_err(|_| self.keystore.remove())?;
            if let Some(password) = &password
                && let Err(error) = store.set_master_password(password.as_bytes(), PROFILE)
            {
                store.discard();
                self.keystore.remove();
                return Err(error.into());
            }
            (store, Protection::DesktopKeyring)
        } else {
            let password = password.ok_or(UiError::PasswordRequired)?;
            let store = VaultStore::create(
                &self.vault_path,
                Lock::Password(password.as_bytes(), PROFILE),
            )?;
            (store, Protection::PasswordOnly)
        };
        let recovery_key = RecoveryKey::generate().map_err(|_| UiError::Internal)?;
        store.install_recovery_key(&recovery_key, false)?;
        *self.session() = Some(Session {
            store,
            protection,
            recovery_key: Some(recovery_key),
        });
        self.touch();
        Ok(protection)
    }

    pub fn take_recovery_key(&self) -> Outcome<Option<Vec<String>>> {
        self.with(|session| {
            if session.store.recovery_key_displayed() {
                return Ok(None);
            }
            let Some(recovery_key) = &session.recovery_key else {
                return Ok(None);
            };
            let encoded = recovery_key.encode();
            session.store.mark_recovery_key_displayed()?;
            Ok(Some(encoded.split('-').map(str::to_owned).collect()))
        })
    }

    pub fn copy_recovery_key(&self) -> Outcome<u32> {
        let clear_after = self.settings().clear_after;
        self.with(|session| {
            let recovery_key = session.recovery_key.as_ref().ok_or(UiError::NotFound)?;
            self.clipboard
                .copy_secret(recovery_key.encode(), clear_after);
            Ok(clear_after)
        })
    }

    pub fn finish_recovery_key(&self) -> Outcome<()> {
        self.with(|session| {
            session.recovery_key = None;
            Ok(())
        })
    }

    pub fn unlock(&self, password: Option<Zeroizing<String>>) -> Outcome<Protection> {
        if !self.vault_path.exists() {
            return Err(UiError::NoVault);
        }
        let methods = VaultStore::unlock_methods(&self.vault_path)?;
        let device_key = if methods.device {
            self.keystore.load()
        } else {
            Err(KeystoreError::Missing)
        };
        let (store, protection) = match device_key {
            Ok(key) => match VaultStore::unlock(&self.vault_path, Unlock::Device(&key)) {
                Ok(store) => {
                    if methods.password {
                        let password = password.ok_or(UiError::PasswordRequired)?;
                        store.reauthenticate(Unlock::Password(password.as_bytes()))?;
                    }
                    (store, Protection::DesktopKeyring)
                }
                Err(_) if methods.password => {
                    let password = password.ok_or(UiError::PasswordRequired)?;
                    let store = VaultStore::unlock(
                        &self.vault_path,
                        Unlock::Password(password.as_bytes()),
                    )?;
                    (store, Protection::PasswordOnly)
                }
                Err(error) => return Err(device_failure(error)),
            },
            Err(missing) if methods.password => {
                let password = password.ok_or(UiError::PasswordRequired)?;
                let mut store =
                    VaultStore::unlock(&self.vault_path, Unlock::Password(password.as_bytes()))?;
                let protection = if missing == KeystoreError::Missing
                    && methods.device
                    && self.keystore.available()
                {
                    self.enrol(&mut store, &password)
                } else {
                    Protection::PasswordOnly
                };
                (store, protection)
            }
            Err(_) => return Err(UiError::KeyMissing),
        };
        *self.session() = Some(Session {
            store,
            protection,
            recovery_key: None,
        });
        self.touch();
        Ok(protection)
    }

    fn enrol(&self, store: &mut VaultStore, password: &str) -> Protection {
        let Ok(key) = self.keystore.create() else {
            return Protection::PasswordOnly;
        };
        match store.set_device_key(&key, Some(Unlock::Password(password.as_bytes()))) {
            Ok(()) => Protection::DesktopKeyring,
            Err(_) => {
                self.keystore.remove();
                Protection::PasswordOnly
            }
        }
    }

    pub fn lock(&self) -> bool {
        self.session().take().is_some()
    }

    pub fn is_unlocked(&self) -> bool {
        self.session().is_some()
    }

    pub fn touch(&self) {
        *self.activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    pub fn idle_seconds(&self) -> u64 {
        self.activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
            .as_secs()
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
        self.with(|session| {
            let store = &session.store;
            let mut all = 0;
            let mut vaults = Vec::new();
            for (vault_id, vault) in store.vaults() {
                let entries = store.entries(vault_id)?;
                all += entries.len();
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
        self.with(|session| {
            let store = &session.store;
            let ids = match filter {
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
            };
            rows(store, ids)
        })
    }

    pub fn search(&self, query: &str) -> Outcome<Vec<EntryRow>> {
        self.with(|session| rows(&session.store, session.store.search(query)))
    }

    pub fn codes(&self, refs: &[EntryRef]) -> Outcome<Vec<Option<Code>>> {
        let now = unix_now();
        self.with(|session| {
            refs.iter()
                .map(|entry| {
                    let entry = session
                        .store
                        .entry(vault_id(&entry.vault)?, item_id(&entry.id)?)?;
                    Ok(match entry.kind() {
                        OtpKind::Totp { period } if entry.trashed().is_none() => Some(Code {
                            code: entry.code(now)?,
                            remaining: astra_otp::seconds_remaining(now, period),
                            period: period.seconds(),
                        }),
                        _ => None,
                    })
                })
                .collect()
        })
    }

    pub fn copy_code(&self, entry: &EntryRef) -> Outcome<u32> {
        let clear_after = self.settings().clear_after;
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.with(|session| {
            if matches!(
                session.store.entry(vault, item)?.kind(),
                OtpKind::Hotp { .. }
            ) {
                session.store.advance_counter(vault, item)?;
            }
            let code = session.store.entry(vault, item)?.code(unix_now())?;
            self.clipboard
                .copy_secret(Zeroizing::new(code), clear_after);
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
        let added = self.with(|session| {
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

    pub fn edit_account(&self, entry: &EntryRef, edit: AccountEdit) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        let folder = edit.folder.as_deref().map(item_id).transpose()?;
        let account = edit.account.trim().to_owned();
        if account.is_empty() {
            return Err(UiError::InvalidAccount);
        }
        self.with(|session| {
            let store = &mut session.store;
            let current = store.entry(vault, item)?;
            let changes = [
                (current.issuer() != edit.issuer.as_deref())
                    .then(|| EntryEdit::Issuer(trimmed(edit.issuer.clone()))),
                (current.account() != account).then(|| EntryEdit::Account(account.clone())),
                (current.name() != edit.name.as_deref())
                    .then(|| EntryEdit::Name(trimmed(edit.name.clone()))),
                (store.entry_folder(vault, item)? != folder).then_some(EntryEdit::Folder(folder)),
            ];
            for change in changes.into_iter().flatten() {
                store
                    .edit_entry(vault, item, change)
                    .map_err(|error| match error {
                        astra_vault::VaultError::InvalidField => UiError::InvalidAccount,
                        other => other.into(),
                    })?;
            }
            Ok(())
        })
    }

    pub fn set_favourite(&self, entry: &EntryRef, favourite: bool) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.with(|session| Ok(session.store.set_favourite(vault, item, favourite)?))
    }

    pub fn move_to_trash(&self, entry: &EntryRef) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.with(|session| Ok(session.store.trash_entry(vault, item)?))
    }

    pub fn restore(&self, entry: &EntryRef) -> Outcome<()> {
        let (vault, item) = (vault_id(&entry.vault)?, item_id(&entry.id)?);
        self.with(|session| Ok(session.store.restore_entry(vault, item)?))
    }

    fn session(&self) -> MutexGuard<'_, Option<Session>> {
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with<T>(&self, run: impl FnOnce(&mut Session) -> Outcome<T>) -> Outcome<T> {
        let mut guard = self.session();
        let session = guard.as_mut().ok_or(UiError::Locked)?;
        let result = run(session);
        if matches!(result, Err(UiError::Stale)) {
            *guard = None;
        }
        result
    }
}

const PROFILE: Argon2Profile = Argon2Profile::Standard;

fn device_failure(error: astra_vault::VaultError) -> UiError {
    match UiError::from(error) {
        UiError::WrongPassword => UiError::KeyMissing,
        other => other,
    }
}

fn listed(store: &VaultStore, vault: VaultId) -> Outcome<Vec<(VaultId, ItemId)>> {
    Ok(store
        .entries(vault)?
        .into_iter()
        .map(|(item, _)| (vault, item))
        .collect())
}

fn rows(store: &VaultStore, ids: Vec<(VaultId, ItemId)>) -> Outcome<Vec<EntryRow>> {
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
    store: &VaultStore,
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

fn vault_name(store: &VaultStore, vault: VaultId) -> String {
    store
        .vault(vault)
        .map(|vault| vault.name().to_owned())
        .unwrap_or_default()
}

fn folder_name(store: &VaultStore, vault: VaultId, folder: ItemId) -> Option<String> {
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
