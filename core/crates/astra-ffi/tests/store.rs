use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use astra_crypto::{NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey};
use astra_ffi::{
    AddResult, AgreementKey, AnchorError, AnchorPoint, AnchorWarning, AstraError, AstraStore,
    BackupCredential, BackupProtection, Credential, DeviceKey, DeviceKeyError, EntryChange,
    EntryKind, EntryRef, ExistingEntry, FreshnessAnchor, ManualEntry, NewProtection, OtpAlgorithm,
    PasswordProfile, PasswordStrength, ProtectionLevel, RecoveryKeyDisplay, RestoreItemView,
    RestoreOutcome, SecretBytes, WrappingKey, inspect_backup, password_strength,
};
use data_encoding::BASE32_NOPAD;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;

const SEED: &[u8] = b"astra ffi test seed 0123456789";

struct TestKey {
    key: SubKey,
    level: Result<ProtectionLevel, DeviceKeyError>,
    refuse: Mutex<Option<DeviceKeyError>>,
    refuse_wraps: Mutex<bool>,
    calls: Mutex<(u32, u32)>,
}

impl TestKey {
    fn new(level: Result<ProtectionLevel, DeviceKeyError>) -> Arc<Self> {
        Arc::new(Self {
            key: SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap),
            level,
            refuse: Mutex::new(None),
            refuse_wraps: Mutex::new(false),
            calls: Mutex::new((0, 0)),
        })
    }

    fn refuse_with(&self, error: Option<DeviceKeyError>) {
        *self.refuse.lock().unwrap() = error;
    }

    fn calls(&self) -> (u32, u32) {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn check(&self) -> Result<(), DeviceKeyError> {
        self.refuse.lock().unwrap().map_or(Ok(()), Err)
    }
}

impl WrappingKey for TestKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.calls.lock().unwrap().0 += 1;
        self.check()?;
        if *self.refuse_wraps.lock().unwrap() {
            return Err(DeviceKeyError::Failed);
        }
        let nonce = Nonce::generate().unwrap();
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(astra_crypto::encrypt(&self.key, &nonce, &aad, &key).unwrap());
        Ok(wrapped)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.calls.lock().unwrap().1 += 1;
        self.check()?;
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(DeviceKeyError::Failed)?;
        astra_crypto::decrypt(&self.key, &Nonce::from_bytes(*nonce), &aad, ciphertext)
            .map(|plaintext| plaintext.as_bytes().to_vec().into())
            .map_err(|_| DeviceKeyError::Invalidated)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        self.level
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = BASE32_NOPAD.encode(&astra_crypto::random_bytes::<10>().unwrap());
        let path = std::env::temp_dir().join(format!("astra-ffi-test-{name}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn store(&self, name: &str) -> Arc<AstraStore> {
        AstraStore::new(self.0.join(name).to_string_lossy().into_owned())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed_base32() -> String {
    BASE32_NOPAD.encode(SEED)
}

fn uri(issuer: &str, account: &str) -> SecretBytes {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}",
        seed_base32()
    )
    .into_bytes()
    .into()
}

fn wrapping(key: &Arc<TestKey>) -> DeviceKey {
    DeviceKey::Wrapping { key: key.clone() }
}

fn device(key: &Arc<TestKey>) -> Credential {
    Credential::Device { key: wrapping(key) }
}

fn new_device(key: &Arc<TestKey>) -> NewProtection {
    NewProtection::Device { key: wrapping(key) }
}

fn create(store: &AstraStore, protection: NewProtection) -> Arc<RecoveryKeyDisplay> {
    store.create(protection).unwrap();
    store.take_new_recovery_key().unwrap().unwrap()
}

fn added(result: AddResult) -> String {
    match result {
        AddResult::Added { entry_id } => entry_id,
        other => panic!("not added: {other:?}"),
    }
}

#[test]
fn a_pending_recovery_key_survives_until_it_is_saved_or_skipped() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::SecureEnclave));
    let store = directory.store("vault.sqlite");
    store
        .create_with_pending_recovery_key(new_device(&key))
        .unwrap();
    assert!(store.take_new_recovery_key().unwrap().is_none());
    let shown = store.pending_new_recovery_key().unwrap().unwrap().grouped();
    assert!(!store.recovery_key_displayed().unwrap());
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        shown
    );
    store.finish_new_recovery_key(true).unwrap();
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert!(store.recovery_key_displayed().unwrap());
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: shown.into_bytes().into(),
        })
        .unwrap();

    let skipped = directory.store("skipped.sqlite");
    skipped
        .create_with_pending_recovery_key(new_device(&key))
        .unwrap();
    skipped.finish_new_recovery_key(false).unwrap();
    assert!(skipped.pending_new_recovery_key().unwrap().is_none());
    assert!(!skipped.recovery_key_displayed().unwrap());
}

#[test]
fn create_add_code_lock_and_unlock_end_to_end() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    assert!(!store.exists());
    let recovery_key = create(&store, new_device(&key));
    assert_eq!(recovery_key.grouped().len(), 69);
    assert!(store.take_new_recovery_key().unwrap().is_none());
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let code = store.current_code(personal.clone(), entry.clone()).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(matches!(code.seconds_remaining, Some(1..=30)));

    store.lock();
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(AstraError::Locked));
    assert_eq!(
        store.current_code(personal.clone(), entry.clone()).err(),
        Some(AstraError::Locked)
    );
    assert_eq!(store.device_protection().err(), Some(AstraError::Locked));

    assert_eq!(
        store.take_new_recovery_key().err(),
        Some(AstraError::Locked)
    );
    let methods = store.unlock_methods().unwrap();
    assert!(methods.device_key && methods.recovery_key && !methods.password);
    store.unlock(device(&key)).unwrap();
    assert!(store.take_new_recovery_key().unwrap().is_none());
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(
        store.entries(personal.clone()).unwrap()[0]
            .issuer
            .as_deref(),
        Some("GitHub")
    );
    assert_eq!(
        store.unlock(device(&key)).err(),
        Some(AstraError::AlreadyUnlocked)
    );

    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
    assert!(store.needs_device_enrolment().unwrap());
    assert_eq!(
        store.enrol_device(wrapping(&key), Some(device(&key))).err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert!(store.needs_device_enrolment().unwrap());
    store.enrol_device(wrapping(&key), None).unwrap();
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(
        store.enrol_device(wrapping(&key), None).err(),
        Some(AstraError::CredentialTooWeak)
    );
    store
        .enrol_device(
            wrapping(&key),
            Some(Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            }),
        )
        .unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
}

#[test]
fn a_password_unlock_re_enrols_a_device_store_and_is_otherwise_not_enrolled() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    let recovery = || Credential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    store
        .set_master_password(
            recovery(),
            b"correct horse battery".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
    let replacement = TestKey::new(Ok(ProtectionLevel::Tee));
    assert_eq!(
        store.enrol_device(wrapping(&replacement), None).err(),
        Some(AstraError::CredentialTooWeak)
    );
    store
        .enrol_device(wrapping(&replacement), Some(password_credential()))
        .unwrap();
    store.create_vault("Work".to_owned()).unwrap();
    store.lock();
    store.unlock(recovery()).unwrap();
    let other = TestKey::new(Ok(ProtectionLevel::Tee));
    store.enrol_device(wrapping(&other), None).unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert_eq!(
        store.enrol_device(wrapping(&replacement), None).err(),
        Some(AstraError::NotEnrolled)
    );
    assert_eq!(
        store.create_vault("Other".to_owned()).err(),
        Some(AstraError::NotEnrolled)
    );
}

#[test]
fn protection_is_only_what_the_platform_reported() {
    let directory = TempDir::new();
    let reported = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let store = directory.store("strongbox.sqlite");
    store.create(new_device(&reported)).unwrap();
    assert!(store.unlock_methods().unwrap().recovery_key);
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::StrongBox)
    );

    let silent = TestKey::new(Err(DeviceKeyError::Unavailable));
    let store = directory.store("silent.sqlite");
    store.create(new_device(&silent)).unwrap();
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );

    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
    store.lock();
    store
        .unlock(Credential::Password {
            password: b"correct horse battery".to_vec().into(),
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
}

#[test]
fn keystore_failures_keep_their_reason() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    store.lock();
    for reason in [
        DeviceKeyError::Cancelled,
        DeviceKeyError::Invalidated,
        DeviceKeyError::Unavailable,
    ] {
        key.refuse_with(Some(reason));
        assert_eq!(
            store.unlock(device(&key)).err(),
            Some(AstraError::DeviceKey { reason })
        );
        assert!(store.is_locked());
    }
    key.refuse_with(None);
    assert_eq!(
        store
            .unlock(device(&TestKey::new(Ok(ProtectionLevel::Tee))))
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Invalidated
        })
    );
    store.unlock(device(&key)).unwrap();
}

#[test]
fn website_edits_preserve_entry_fields_and_survive_reopen() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    use astra_vault::{EntryEdit, Unlock, VaultStore};

    let password = b"correct horse battery";
    let credential = || Credential::Password {
        password: password.to_vec().into(),
    };
    create(
        &store,
        NewProtection::Password {
            password: password.to_vec().into(),
            profile: PasswordProfile::Constrained,
        },
    );
    let vault = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(vault.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    store
        .set_favourite(vault.clone(), entry.clone(), true)
        .unwrap();
    let original = store.entries(vault.clone()).unwrap().remove(0);
    assert!(original.domains.is_empty());
    store.lock();

    let legacy = ["Existing.Example.net.", "https://legacy.example.org/login"];
    let path = directory.0.join("vault.sqlite");
    let mut raw = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
    let raw_vault = raw.vaults()[0].0;
    let raw_entry = raw.entries(raw_vault).unwrap()[0].0;
    raw.edit_entry(
        raw_vault,
        raw_entry,
        EntryEdit::Domains(legacy.map(str::to_owned).to_vec()),
    )
    .unwrap();
    raw.edit_entry(
        raw_vault,
        raw_entry,
        EntryEdit::Tags(vec!["work".to_owned()]),
    )
    .unwrap();
    raw.edit_entry(
        raw_vault,
        raw_entry,
        EntryEdit::Icon(Some("existing-icon".to_owned())),
    )
    .unwrap();
    drop(raw);
    store.unlock(credential()).unwrap();
    assert_eq!(store.entries(vault.clone()).unwrap()[0].domains, legacy);

    let edit = |previous: Option<&str>, hostname: Option<&str>| {
        store.edit_entry(
            vault.clone(),
            entry.clone(),
            EntryChange::Website {
                previous: previous.map(str::to_owned),
                hostname: hostname.map(str::to_owned),
            },
        )
    };
    edit(None, Some("  LOGIN.Example.com.  ")).unwrap();
    edit(None, Some("example.org")).unwrap();
    assert_eq!(
        edit(None, Some("existing.example.net")),
        Err(AstraError::DuplicateWebsite)
    );
    assert_eq!(
        edit(None, Some("Login.EXAMPLE.COM")),
        Err(AstraError::DuplicateWebsite)
    );
    for invalid in [
        "",
        "https://example.com",
        "user@example.com",
        "example.com:443",
        "example.com/path",
        "*.example.com",
        "example..com",
        "-example.com",
        "127.0.0.1",
        "127.0.0.0x1",
        "example.com..",
    ] {
        assert_eq!(edit(None, Some(invalid)), Err(AstraError::InvalidWebsite));
    }
    edit(Some("login.example.com"), Some("auth.example.com")).unwrap();
    edit(Some("example.org"), None).unwrap();
    store.lock();

    let reopened = directory.store("vault.sqlite");
    reopened.unlock(credential()).unwrap();
    let mut saved = reopened.entries(vault).unwrap().remove(0);
    assert_eq!(
        std::mem::take(&mut saved.domains),
        [legacy[0], legacy[1], "auth.example.com"]
    );
    assert_eq!(saved, original);
    reopened.lock();

    let raw = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
    let saved = raw.entry(raw_vault, raw_entry).unwrap();
    assert_eq!(saved.tags(), ["work"]);
    assert_eq!(saved.icon(), Some("existing-icon"));
}

#[test]
fn display_models_and_codes_never_carry_the_seed() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    store.create(new_device(&key)).unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let folder = store
        .create_folder(personal.clone(), "Work".to_owned(), None)
        .unwrap();
    let from_uri = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let manual = added(
        store
            .add_manual(
                personal.clone(),
                ManualEntry {
                    issuer: Some("Forge".to_owned()),
                    label: "ops".to_owned(),
                    kind: EntryKind::Hotp { counter: 7 },
                    algorithm: OtpAlgorithm::Sha256,
                    digits: 8,
                },
                seed_base32().to_lowercase().into_bytes().into(),
                true,
            )
            .unwrap(),
    );
    store
        .move_entry_to_folder(personal.clone(), manual.clone(), Some(folder))
        .unwrap();
    store
        .set_favourite(personal.clone(), from_uri.clone(), true)
        .unwrap();
    store
        .edit_entry(
            personal.clone(),
            from_uri.clone(),
            EntryChange::CustomName {
                name: Some("Work GitHub".to_owned()),
            },
        )
        .unwrap();
    let mut rendered = format!(
        "{:?}{:?}{:?}{:?}{:?}{:?}",
        store.vaults().unwrap(),
        store.folders(personal.clone()).unwrap(),
        store.entries(personal.clone()).unwrap(),
        store.search("git".to_owned()).unwrap(),
        store.favourites().unwrap(),
        store
            .current_code(personal.clone(), from_uri.clone())
            .unwrap(),
    );
    rendered.push_str(&format!(
        "{:?}",
        store
            .current_code(personal.clone(), manual.clone())
            .unwrap()
    ));
    store.trash_entry(personal.clone(), manual.clone()).unwrap();
    rendered.push_str(&format!("{:?}", store.trash().unwrap()));
    let encoded = seed_base32();
    assert!(!rendered.contains(&encoded));
    assert!(!rendered.to_lowercase().contains(&encoded.to_lowercase()));
    assert!(!rendered.contains(String::from_utf8_lossy(SEED).as_ref()));
    assert!(!rendered.contains("secret"));
    assert!(rendered.contains("Work GitHub"));
    assert!(rendered.contains("Hotp { counter: 7 }"));
}

#[test]
fn export_requires_a_verified_credential() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let export =
        |credential| store.export_entry_uri_confirmed(personal.clone(), entry.clone(), credential);
    assert_eq!(
        export(Credential::Password {
            password: b"guess".to_vec().into()
        })
        .err(),
        Some(AstraError::NotFound)
    );
    assert!(export(device(&TestKey::new(Ok(ProtectionLevel::Tee)))).is_err());
    let exported = export(Credential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    })
    .unwrap();
    assert!(exported.contains(&seed_base32()));
    assert!(export(device(&key)).unwrap().contains(&seed_base32()));
}

#[test]
fn a_software_keyring_or_keychain_device_key_cannot_confirm_export_or_replacement() {
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        let directory = TempDir::new();
        let store = directory.store("vault.sqlite");
        let key = TestKey::new(Ok(level));
        let recovery_key = create(&store, new_device(&key));
        let personal = store.vaults().unwrap()[0].id.clone();
        let entry = added(
            store
                .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
                .unwrap(),
        );
        assert_eq!(
            store
                .export_entry_uri_confirmed(personal.clone(), entry.clone(), device(&key))
                .err(),
            Some(AstraError::CredentialTooWeak)
        );
        assert_eq!(
            store.replace_recovery_key(device(&key)).err(),
            Some(AstraError::CredentialTooWeak)
        );
        let credential = || Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        };
        assert!(
            store
                .export_entry_uri_confirmed(personal, entry, credential())
                .is_ok()
        );
        assert!(store.replace_recovery_key(credential()).is_ok());
    }
    let directory = TempDir::new();
    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(
        store
            .replace_recovery_key(device(&TestKey::new(Ok(ProtectionLevel::Tee))))
            .err(),
        Some(AstraError::CredentialTooWeak)
    );
}

#[test]
fn a_password_backup_needs_the_same_credential_as_export() {
    let chosen = || BackupProtection::Password {
        password: b"chosen by whoever holds the phone".to_vec().into(),
    };
    let both = || BackupProtection::RecoveryKeyAndPassword {
        password: b"chosen by whoever holds the phone".to_vec().into(),
    };
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        let directory = TempDir::new();
        let store = directory.store("vault.sqlite");
        let key = TestKey::new(Ok(level));
        let recovery_key = create(&store, new_device(&key));
        let personal = store.vaults().unwrap()[0].id.clone();
        let entry = added(
            store
                .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
                .unwrap(),
        );
        assert_eq!(
            store
                .export_entry_uri_confirmed(personal.clone(), entry.clone(), device(&key))
                .err(),
            Some(AstraError::CredentialTooWeak)
        );
        for protection in [chosen, both] {
            assert_eq!(
                store.create_backup(protection(), None).err(),
                Some(AstraError::CredentialTooWeak)
            );
            assert_eq!(
                store.create_backup(protection(), Some(device(&key))).err(),
                Some(AstraError::CredentialTooWeak)
            );
            let backup = store
                .create_backup(
                    protection(),
                    Some(Credential::RecoveryKey {
                        recovery_key: recovery_key.grouped().into_bytes().into(),
                    }),
                )
                .unwrap();
            assert!(inspect_backup(backup).unwrap().password);
        }
        assert!(
            store
                .create_backup(BackupProtection::RecoveryKey, None)
                .is_ok()
        );
    }

    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    assert_eq!(
        store.create_backup(chosen(), None).err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert_eq!(
        store
            .create_backup(
                chosen(),
                Some(device(&TestKey::new(Ok(ProtectionLevel::Tee))))
            )
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Invalidated
        })
    );
    assert!(store.create_backup(chosen(), Some(device(&key))).is_ok());
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
    assert_eq!(
        store.create_backup(both(), Some(device(&key))).err(),
        Some(AstraError::CredentialTooWeak)
    );
    store
        .set_master_password(
            Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            },
            b"the real master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        store.create_backup(chosen(), None).err(),
        Some(AstraError::WrongCredential)
    );
    assert!(
        store
            .create_backup(
                BackupProtection::Password {
                    password: b"the real master password".to_vec().into(),
                },
                None,
            )
            .is_ok()
    );
}

#[test]
fn replacing_the_recovery_key_is_two_phase() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let first = create(&store, new_device(&key));
    assert!(store.recovery_key_displayed().unwrap());
    let unlock_with = |display: &RecoveryKeyDisplay| {
        store.lock();
        store.unlock(Credential::RecoveryKey {
            recovery_key: display.grouped().into_bytes().into(),
        })
    };
    assert!(
        store
            .replace_recovery_key(Credential::RecoveryKey {
                recovery_key: b"not a key".to_vec().into()
            })
            .is_err()
    );
    assert_eq!(
        store.confirm_recovery_key(Some(wrapping(&key)), None).err(),
        Some(AstraError::NoPendingRecoveryKey)
    );
    let abandoned = store.replace_recovery_key(device(&key)).unwrap();
    assert_ne!(first.grouped(), abandoned.grouped());
    assert_eq!(
        unlock_with(&abandoned).err(),
        Some(AstraError::WrongCredential)
    );
    unlock_with(&first).unwrap();
    assert_eq!(
        store.confirm_recovery_key(Some(wrapping(&key)), None).err(),
        Some(AstraError::NoPendingRecoveryKey)
    );
    assert_eq!(
        store.replace_recovery_key(device(&key)).err(),
        Some(AstraError::CredentialTooWeak)
    );
    store.lock();
    store.unlock(device(&key)).unwrap();
    let second = store.replace_recovery_key(device(&key)).unwrap();
    store
        .confirm_recovery_key(Some(wrapping(&key)), None)
        .unwrap();
    assert!(store.recovery_key_displayed().unwrap());
    assert_eq!(unlock_with(&first).err(), Some(AstraError::WrongCredential));
    let mut mistyped = second.grouped().into_bytes();
    mistyped[0] = if mistyped[0] == b'A' { b'B' } else { b'A' };
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::RecoveryKey {
                recovery_key: mistyped.into()
            })
            .err(),
        Some(AstraError::RecoveryKeyMistyped)
    );
    unlock_with(&second).unwrap();
    assert!(store.recovery_key_displayed().unwrap());
}

#[test]
fn a_recovery_key_never_shown_is_reported_as_not_displayed() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    assert!(!store.recovery_key_displayed().unwrap());
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(store.take_new_recovery_key().unwrap().map(|_| ()), None);
    assert!(!store.recovery_key_displayed().unwrap());
    assert!(store.unlock_methods().unwrap().recovery_key);
}

#[test]
fn vaults_folders_moves_and_trash_round_trip() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    store.create(new_device(&key)).unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let work = store.create_vault("Work".to_owned()).unwrap();
    store
        .rename_vault(work.clone(), "Office".to_owned())
        .unwrap();
    store.reorder_vault(work.clone(), 0).unwrap();
    let names: Vec<_> = store
        .vaults()
        .unwrap()
        .into_iter()
        .map(|vault| (vault.name, vault.personal))
        .collect();
    assert_eq!(
        names,
        [("Office".to_owned(), false), ("Personal".to_owned(), true)]
    );
    let first = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let second = added(
        store
            .add_from_uri(personal.clone(), uri("GitLab", "luna"), false)
            .unwrap(),
    );
    assert_eq!(
        store.add_from_uri(personal.clone(), uri("GitHub", "luna"), false),
        Ok(AddResult::Duplicate {
            existing: ExistingEntry {
                entry_id: first.clone(),
                in_trash: false
            }
        })
    );
    store
        .reorder_entry(personal.clone(), second.clone(), 0)
        .unwrap();
    let order: Vec<_> = store
        .entries(personal.clone())
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(order, [second.clone(), first.clone()]);
    let parent = store
        .create_folder(work.clone(), "Infra".to_owned(), None)
        .unwrap();
    let child = store
        .create_folder(work.clone(), "Cloud".to_owned(), Some(parent.clone()))
        .unwrap();
    store
        .rename_folder(work.clone(), child.clone(), "Hosting".to_owned())
        .unwrap();
    store
        .move_folder(work.clone(), child.clone(), None)
        .unwrap();
    store
        .reorder_folder(work.clone(), child.clone(), 0)
        .unwrap();
    assert_eq!(store.folders(work.clone()).unwrap()[0].name, "Hosting");
    let moved = store
        .move_entry_to_vault(
            personal.clone(),
            first.clone(),
            work.clone(),
            Some(child.clone()),
        )
        .unwrap();
    assert_eq!(
        store.entries(work.clone()).unwrap()[0].folder_id,
        Some(child.clone())
    );
    assert_eq!(store.entries(work.clone()).unwrap()[0].vault_name, "Office");
    store.trash_entry(work.clone(), moved.clone()).unwrap();
    assert_eq!(store.trash().unwrap()[0].id, moved);
    assert_eq!(
        store.current_code(work.clone(), moved.clone()).err(),
        Some(AstraError::NotAllowed)
    );
    store.restore_entry(work.clone(), moved.clone()).unwrap();
    store.trash_entry(work.clone(), moved.clone()).unwrap();
    store.delete_forever(work.clone(), moved.clone()).unwrap();
    assert!(store.trash().unwrap().is_empty());
    store.delete_folder(work.clone(), parent).unwrap();
    store.delete_vault(work.clone(), true).unwrap();
    assert_eq!(
        store.delete_vault(personal.clone(), true).err(),
        Some(AstraError::NotAllowed)
    );
    assert_eq!(
        store.entries("zz".to_owned()).err(),
        Some(AstraError::InvalidInput)
    );
    assert_eq!(store.entries(work).err(), Some(AstraError::NotFound));
}

#[test]
fn backups_restore_into_a_new_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    let recovery_key = create(&store, new_device(&key));
    let personal = store.vaults().unwrap()[0].id.clone();
    added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let backup = store
        .create_backup(
            BackupProtection::RecoveryKeyAndPassword {
                password: b"backup password".to_vec().into(),
            },
            Some(Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            }),
        )
        .unwrap();
    let info = inspect_backup(backup.clone()).unwrap();
    assert!(info.recovery_key && info.password);
    assert!(!String::from_utf8_lossy(&backup).contains(&seed_base32()));

    let restored = directory.store("restored.sqlite");
    restored
        .create(new_device(&TestKey::new(Ok(ProtectionLevel::Software))))
        .unwrap();
    let restored_personal = restored.vaults().unwrap()[0].id.clone();
    assert_eq!(
        restored
            .preview_restore(
                backup.clone(),
                BackupCredential::Password {
                    password: b"wrong".to_vec().into()
                }
            )
            .err(),
        Some(AstraError::WrongCredential)
    );
    let by_recovery_key = || BackupCredential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    let preview = restored
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    assert_eq!(preview.created_unix_seconds, info.created_unix_seconds);
    assert_eq!(preview.summary.added, 1);
    assert_eq!(
        preview.summary.items,
        [RestoreItemView {
            vault_id: restored_personal.clone(),
            vault_name: "Personal".to_owned(),
            folder_name: None,
            issuer: Some("GitHub".to_owned()),
            label: "luna".to_owned(),
            custom_name: None,
            outcome: RestoreOutcome::Added,
            matches: Vec::new(),
        }]
    );
    assert!(!format!("{preview:?}").contains(&seed_base32()));
    assert!(
        restored
            .entries(restored_personal.clone())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        restored.apply_restore("not the ticket".to_owned()).err(),
        Some(AstraError::NoPendingRestore)
    );
    let summary = restored.apply_restore(preview.ticket.clone()).unwrap();
    assert_eq!(summary, preview.summary);
    assert_eq!(
        restored.apply_restore(preview.ticket).err(),
        Some(AstraError::NoPendingRestore)
    );
    let again = restored
        .preview_restore(
            backup.clone(),
            BackupCredential::Password {
                password: b"backup password".to_vec().into(),
            },
        )
        .unwrap();
    assert_eq!((again.summary.added, again.summary.duplicates), (0, 1));
    assert_eq!(again.summary.items[0].outcome, RestoreOutcome::AlreadyHere);
    restored.apply_restore(again.ticket).unwrap();

    let outdated = directory.store("outdated.sqlite");
    let outdated_key = TestKey::new(Ok(ProtectionLevel::Software));
    outdated.create(new_device(&outdated_key)).unwrap();
    let first = outdated
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    let second = outdated
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    assert_eq!(
        outdated.apply_restore(first.ticket).err(),
        Some(AstraError::NoPendingRestore)
    );
    outdated.create_vault("Changed".to_owned()).unwrap();
    assert_eq!(
        outdated.apply_restore(second.ticket).err(),
        Some(AstraError::RestoreOutdated)
    );
    let locked = outdated
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    outdated.lock();
    assert_eq!(
        outdated.apply_restore(locked.ticket.clone()).err(),
        Some(AstraError::Locked)
    );
    outdated.unlock(device(&outdated_key)).unwrap();
    assert_eq!(
        outdated.apply_restore(locked.ticket).err(),
        Some(AstraError::NoPendingRestore)
    );
    assert_eq!(outdated.vaults().unwrap().len(), 2);
    assert_eq!(
        inspect_backup(b"not a backup".to_vec()).err(),
        Some(AstraError::InvalidData)
    );
}

struct EnclaveStandIn {
    secret: p256::SecretKey,
    level: ProtectionLevel,
    refuse: Option<DeviceKeyError>,
    agreements: Mutex<u32>,
}

impl EnclaveStandIn {
    fn new(level: ProtectionLevel) -> Arc<Self> {
        Arc::new(Self {
            secret: p256::SecretKey::try_generate().unwrap(),
            level,
            refuse: None,
            agreements: Mutex::new(0),
        })
    }
}

impl AgreementKey for EnclaveStandIn {
    fn public_key(&self) -> Result<Vec<u8>, DeviceKeyError> {
        Ok(self
            .secret
            .public_key()
            .as_affine()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec())
    }

    fn agree(&self, ephemeral_public_key: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        *self.agreements.lock().unwrap() += 1;
        self.refuse.map_or(Ok(()), Err)?;
        let public = p256::PublicKey::from_sec1_bytes(&ephemeral_public_key)
            .map_err(|_| DeviceKeyError::Failed)?;
        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), public.as_affine());
        Ok(shared.raw_secret_bytes().to_vec().into())
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(self.level)
    }
}

fn agreement(key: &Arc<EnclaveStandIn>) -> DeviceKey {
    DeviceKey::Agreement { key: key.clone() }
}

#[test]
fn a_key_agreement_device_creates_locks_and_unlocks_the_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = EnclaveStandIn::new(ProtectionLevel::SecureEnclave);
    create(
        &store,
        NewProtection::Device {
            key: agreement(&key),
        },
    );
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::SecureEnclave)
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let code = store.current_code(personal.clone(), entry.clone()).unwrap();
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::Device {
                key: agreement(&EnclaveStandIn::new(ProtectionLevel::SecureEnclave))
            })
            .err(),
        Some(AstraError::WrongCredential)
    );
    let refusing = Arc::new(EnclaveStandIn {
        secret: key.secret.clone(),
        level: ProtectionLevel::SecureEnclave,
        refuse: Some(DeviceKeyError::Cancelled),
        agreements: Mutex::new(0),
    });
    assert_eq!(
        store
            .unlock(Credential::Device {
                key: agreement(&refusing)
            })
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Cancelled
        })
    );
    assert!(store.is_locked());
    store
        .unlock(Credential::Device {
            key: agreement(&key),
        })
        .unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(
        store
            .current_code(personal.clone(), entry.clone())
            .unwrap()
            .code
            .len(),
        code.code.len()
    );
    assert!(
        store
            .export_entry_uri_confirmed(
                personal,
                entry,
                Credential::Device {
                    key: agreement(&key)
                }
            )
            .unwrap()
            .contains(&seed_base32())
    );
}

#[test]
fn every_device_unlock_is_one_platform_call_for_both_key_kinds() {
    let directory = TempDir::new();
    let wrapped = directory.store("wrapped.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let recovery_key = create(&wrapped, new_device(&key));
    assert_eq!(key.calls(), (1, 1));
    let personal = wrapped.vaults().unwrap()[0].id.clone();
    let entry = added(
        wrapped
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    wrapped.lock();
    wrapped.unlock(device(&key)).unwrap();
    assert_eq!(key.calls(), (0, 1));
    wrapped
        .export_entry_uri_confirmed(personal, entry, device(&key))
        .unwrap();
    assert_eq!(key.calls(), (0, 1));
    wrapped.lock();
    wrapped
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
    wrapped
        .enrol_device(
            wrapping(&key),
            Some(Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            }),
        )
        .unwrap();
    assert_eq!(key.calls(), (1, 1));

    let agreed = directory.store("agreed.sqlite");
    let enclave = EnclaveStandIn::new(ProtectionLevel::SecureEnclave);
    create(
        &agreed,
        NewProtection::Device {
            key: agreement(&enclave),
        },
    );
    assert_eq!(std::mem::take(&mut *enclave.agreements.lock().unwrap()), 1);
    agreed.lock();
    agreed
        .unlock(Credential::Device {
            key: agreement(&enclave),
        })
        .unwrap();
    assert_eq!(std::mem::take(&mut *enclave.agreements.lock().unwrap()), 1);
    agreed
        .replace_recovery_key(Credential::Device {
            key: agreement(&enclave),
        })
        .unwrap();
    assert_eq!(std::mem::take(&mut *enclave.agreements.lock().unwrap()), 1);
}

#[test]
fn an_agreement_key_is_reported_only_as_the_platform_reported_it() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    create(
        &store,
        NewProtection::Device {
            key: agreement(&EnclaveStandIn::new(ProtectionLevel::Software)),
        },
    );
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );
}

struct MismatchedEnclave {
    reported: EnclaveStandIn,
    agreeing: EnclaveStandIn,
    public_key_calls: Mutex<u32>,
}

impl AgreementKey for MismatchedEnclave {
    fn public_key(&self) -> Result<Vec<u8>, DeviceKeyError> {
        *self.public_key_calls.lock().unwrap() += 1;
        self.reported.public_key()
    }

    fn agree(&self, ephemeral_public_key: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.agreeing.agree(ephemeral_public_key)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::SecureEnclave)
    }
}

fn stand_in() -> EnclaveStandIn {
    EnclaveStandIn {
        secret: p256::SecretKey::try_generate().unwrap(),
        level: ProtectionLevel::SecureEnclave,
        refuse: None,
        agreements: Mutex::new(0),
    }
}

struct UnwrapFails(Arc<TestKey>);

impl WrappingKey for UnwrapFails {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, _: Vec<u8>, _: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        Err(DeviceKeyError::Failed)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

#[test]
fn a_device_key_that_does_not_round_trip_is_never_enrolled() {
    let directory = TempDir::new();
    let mismatched = Arc::new(MismatchedEnclave {
        reported: stand_in(),
        agreeing: stand_in(),
        public_key_calls: Mutex::new(0),
    });
    let store = directory.store("agreement.sqlite");
    assert_eq!(
        store
            .create(NewProtection::Device {
                key: DeviceKey::Agreement {
                    key: mismatched.clone()
                }
            })
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Failed
        })
    );
    assert_eq!(*mismatched.public_key_calls.lock().unwrap(), 1);
    assert!(!store.exists());
    assert!(store.is_locked());

    let unwrap_fails = Arc::new(UnwrapFails(TestKey::new(Ok(ProtectionLevel::Tee))));
    let store = directory.store("wrapping.sqlite");
    assert!(
        store
            .create(NewProtection::Device {
                key: DeviceKey::Wrapping {
                    key: unwrap_fails.clone()
                }
            })
            .is_err()
    );
    assert!(!store.exists());
    assert!(store.is_locked());

    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(
        store
            .enrol_device(
                DeviceKey::Wrapping {
                    key: unwrap_fails.clone()
                },
                None
            )
            .err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert!(
        store
            .enrol_device(
                DeviceKey::Wrapping {
                    key: unwrap_fails.clone()
                },
                Some(password_credential())
            )
            .is_err()
    );
    assert!(
        store
            .enrol_device(
                DeviceKey::Agreement { key: mismatched },
                Some(password_credential())
            )
            .is_err()
    );
    assert!(!store.unlock_methods().unwrap().device_key);
    assert!(!store.needs_device_enrolment().unwrap());
    assert!(!store.is_locked());
}

struct ProbingKey {
    inner: Arc<TestKey>,
    store: std::sync::OnceLock<Arc<AstraStore>>,
    seen: Mutex<Vec<(bool, Option<AstraError>)>>,
    lock_during_call: bool,
    unlocks_after_lock: Mutex<Vec<Option<AstraError>>>,
}

impl ProbingKey {
    fn probe(&self) {
        let Some(store) = self.store.get().cloned() else {
            return;
        };
        let lock = self.lock_during_call;
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let seen = (store.is_locked(), store.vaults().err());
            let unlocked = lock.then(|| {
                store.lock();
                store.unlock(password_credential()).err()
            });
            let _ = sender.send((seen, unlocked));
        });
        let (seen, unlocked) = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the store blocked while a platform callback ran");
        self.seen.lock().unwrap().push(seen);
        self.unlocks_after_lock.lock().unwrap().extend(unlocked);
    }
}

impl WrappingKey for ProbingKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.inner.wrap(aad, key)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.probe();
        self.inner.unwrap(aad, wrapped)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

fn probing(lock_during_call: bool) -> Arc<ProbingKey> {
    Arc::new(ProbingKey {
        inner: TestKey::new(Ok(ProtectionLevel::Tee)),
        store: std::sync::OnceLock::new(),
        seen: Mutex::new(Vec::new()),
        lock_during_call,
        unlocks_after_lock: Mutex::new(Vec::new()),
    })
}

fn password_credential() -> Credential {
    Credential::Password {
        password: b"correct horse battery".to_vec().into(),
    }
}

#[test]
fn platform_callbacks_never_block_other_calls_into_the_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = probing(false);
    let credential = || Credential::Device {
        key: DeviceKey::Wrapping { key: key.clone() },
    };
    key.store.set(store.clone()).ok().unwrap();
    store
        .create(NewProtection::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        })
        .unwrap();
    assert!(!key.seen.lock().unwrap().is_empty());
    assert!(
        key.seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| *seen == (true, Some(AstraError::Locked)))
    );
    key.seen.lock().unwrap().clear();
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    store
        .export_entry_uri_confirmed(personal.clone(), entry.clone(), credential())
        .unwrap();
    assert!(
        key.seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| *seen == (false, Some(AstraError::Busy)))
    );
    assert!(!key.seen.lock().unwrap().is_empty());
    key.seen.lock().unwrap().clear();
    store.lock();
    store.unlock(credential()).unwrap();
    assert!(
        key.seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| *seen == (true, Some(AstraError::Locked)))
    );
    assert!(!key.seen.lock().unwrap().is_empty());
    assert_eq!(store.vaults().unwrap()[0].id, personal);
}

#[test]
fn locking_during_a_platform_callback_wins() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = probing(true);
    let credential = || Credential::Device {
        key: DeviceKey::Wrapping { key: key.clone() },
    };
    store
        .create(NewProtection::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        })
        .unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    key.store.set(store.clone()).ok().unwrap();
    assert_eq!(
        store
            .export_entry_uri_confirmed(personal, entry, credential())
            .err(),
        Some(AstraError::Locked)
    );
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(AstraError::Locked));
    assert_eq!(store.unlock(credential()).err(), Some(AstraError::Locked));
    assert!(store.is_locked());

    let inner = Credential::Device {
        key: DeviceKey::Wrapping {
            key: key.inner.clone(),
        },
    };
    let other = TestKey::new(Ok(ProtectionLevel::Tee));
    store.unlock(inner).unwrap();
    let enrolling = Arc::new(ProbingKey {
        inner: other.clone(),
        store: std::sync::OnceLock::new(),
        seen: Mutex::new(Vec::new()),
        lock_during_call: true,
        unlocks_after_lock: Mutex::new(Vec::new()),
    });
    enrolling.store.set(store.clone()).ok().unwrap();
    store
        .enrol_device(
            DeviceKey::Wrapping {
                key: enrolling.clone(),
            },
            Some(Credential::Device {
                key: DeviceKey::Wrapping {
                    key: key.inner.clone(),
                },
            }),
        )
        .unwrap();
    assert!(!enrolling.seen.lock().unwrap().is_empty());
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(AstraError::Locked));
    store.unlock(device(&other)).unwrap();
    assert!(!store.needs_device_enrolment().unwrap());

    let confirming = Arc::new(ProbingKey {
        inner: other.clone(),
        store: std::sync::OnceLock::new(),
        seen: Mutex::new(Vec::new()),
        lock_during_call: true,
        unlocks_after_lock: Mutex::new(Vec::new()),
    });
    confirming.store.set(store.clone()).ok().unwrap();
    store
        .set_master_password(
            Credential::Device {
                key: DeviceKey::Wrapping { key: confirming },
            },
            b"long master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    assert!(store.is_locked());
    store
        .unlock(Credential::Password {
            password: b"long master password".to_vec().into(),
        })
        .unwrap();
}

#[test]
fn locking_during_a_create_removes_the_new_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = probing(true);
    key.store.set(store.clone()).ok().unwrap();
    assert_eq!(
        store
            .create(NewProtection::Device {
                key: DeviceKey::Wrapping { key: key.clone() },
            })
            .err(),
        Some(AstraError::Locked)
    );
    assert!(!store.exists());
    assert!(store.is_locked());
    let unlocks = key.unlocks_after_lock.lock().unwrap().clone();
    assert!(!unlocks.is_empty());
    assert!(unlocks.iter().all(|error| *error == Some(AstraError::Busy)));
    assert_ne!(
        store.unlock(password_credential()).err(),
        Some(AstraError::Busy)
    );
    create(&store, new_device(&TestKey::new(Ok(ProtectionLevel::Tee))));
    assert!(store.exists());
    assert!(!store.is_locked());
}

struct ReportsAs(Arc<TestKey>, ProtectionLevel);

impl WrappingKey for ReportsAs {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.0.unwrap(aad, wrapped)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(self.1)
    }
}

#[test]
fn a_credential_key_reporting_software_is_too_weak_even_in_a_hardware_session() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    create(&store, new_device(&key));
    let reporting = |level| Credential::Device {
        key: DeviceKey::Wrapping {
            key: Arc::new(ReportsAs(key.clone(), level)),
        },
    };
    assert_eq!(
        store
            .replace_recovery_key(reporting(ProtectionLevel::Software))
            .err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert_eq!(
        store
            .replace_recovery_key(reporting(ProtectionLevel::Keyring))
            .err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert!(
        store
            .replace_recovery_key(reporting(ProtectionLevel::Tee))
            .is_ok()
    );
}

struct PanickingKey(Arc<TestKey>, std::sync::atomic::AtomicBool);

impl WrappingKey for PanickingKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            panic!("injected");
        }
        self.0.unwrap(aad, wrapped)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

#[test]
fn a_panic_in_a_platform_callback_leaves_the_store_locked_and_usable() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = Arc::new(PanickingKey(
        TestKey::new(Ok(ProtectionLevel::Tee)),
        std::sync::atomic::AtomicBool::new(false),
    ));
    let credential = || Credential::Device {
        key: DeviceKey::Wrapping { key: key.clone() },
    };
    store
        .create(NewProtection::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        })
        .unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    key.1.store(true, std::sync::atomic::Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.export_entry_uri_confirmed(personal.clone(), entry.clone(), credential())
    }));
    assert!(panicked.is_err());
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(AstraError::Locked));
    key.1.store(false, std::sync::atomic::Ordering::SeqCst);
    store.unlock(credential()).unwrap();
    assert_eq!(store.vaults().unwrap()[0].id, personal);
}

#[test]
fn weak_passwords_are_refused_and_rated_without_leaving_the_core() {
    assert_eq!(
        password_strength(b"7 chars".to_vec().into()),
        PasswordStrength::Weak
    );
    assert_eq!(
        password_strength(b"8 letter".to_vec().into()),
        PasswordStrength::Fair
    );
    assert_eq!(
        password_strength(b"backup password".to_vec().into()),
        PasswordStrength::Fair
    );
    assert_eq!(
        password_strength(b"correct horse battery staple again".to_vec().into()),
        PasswordStrength::VeryStrong
    );
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    assert_eq!(
        store
            .create(NewProtection::Password {
                password: b"7 chars".to_vec().into(),
                profile: PasswordProfile::Constrained,
            })
            .err(),
        Some(AstraError::PasswordTooWeak)
    );
    assert!(!store.exists());
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    assert_eq!(
        store
            .create_backup(
                BackupProtection::Password {
                    password: b"short".to_vec().into(),
                },
                Some(device(&key)),
            )
            .err(),
        Some(AstraError::PasswordTooWeak)
    );
}

#[test]
fn setting_a_master_password_needs_a_verified_credential() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    let password = || -> SecretBytes { b"long master password".to_vec().into() };
    assert_eq!(
        store
            .set_master_password(
                device(&TestKey::new(Ok(ProtectionLevel::Tee))),
                password(),
                PasswordProfile::Constrained,
                false,
                None,
                None
            )
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Invalidated
        })
    );
    assert_eq!(
        store
            .set_master_password(
                device(&key),
                b"7 chars".to_vec().into(),
                PasswordProfile::Constrained,
                false,
                None,
                None
            )
            .err(),
        Some(AstraError::PasswordTooWeak)
    );
    assert!(!store.unlock_methods().unwrap().password);
    store
        .set_master_password(
            device(&key),
            password(),
            PasswordProfile::Standard,
            false,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        store
            .set_master_password(
                Credential::RecoveryKey {
                    recovery_key: recovery_key.grouped().into_bytes().into(),
                },
                password(),
                PasswordProfile::Constrained,
                false,
                None,
                None
            )
            .err(),
        Some(AstraError::NotAllowed)
    );
    assert_eq!(
        store
            .create_backup(
                BackupProtection::Password {
                    password: b"another strong password".to_vec().into(),
                },
                None,
            )
            .err(),
        Some(AstraError::WrongCredential)
    );
    store
        .create_backup(
            BackupProtection::Password {
                password: password(),
            },
            None,
        )
        .unwrap();
    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    assert!(!store.needs_device_enrolment().unwrap());

    let software = directory.store("software.sqlite");
    let weak_key = TestKey::new(Ok(ProtectionLevel::Keychain));
    software.create(new_device(&weak_key)).unwrap();
    assert_eq!(
        software
            .set_master_password(
                device(&weak_key),
                password(),
                PasswordProfile::Constrained,
                false,
                None,
                None
            )
            .err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert_eq!(
        software.device_protection().unwrap(),
        Some(ProtectionLevel::Keychain)
    );
}

#[test]
fn a_second_handle_on_the_same_file_never_repeats_a_counter_code() {
    let directory = TempDir::new();
    let first = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    first.create(new_device(&key)).unwrap();
    let personal = first.vaults().unwrap()[0].id.clone();
    let counter = added(
        first
            .add_manual(
                personal.clone(),
                ManualEntry {
                    issuer: Some("Bank".to_owned()),
                    label: "luna".to_owned(),
                    kind: EntryKind::Hotp { counter: 0 },
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                },
                BASE32_NOPAD
                    .encode(b"12345678901234567890")
                    .into_bytes()
                    .into(),
                false,
            )
            .unwrap(),
    );
    let second = directory.store("vault.sqlite");
    second.unlock(device(&key)).unwrap();
    assert_eq!(
        first
            .next_code(personal.clone(), counter.clone())
            .unwrap()
            .code,
        "755224"
    );
    assert_eq!(
        second.next_code(personal.clone(), counter.clone()).err(),
        Some(AstraError::Stale)
    );
    assert!(second.is_locked());
    second.unlock(device(&key)).unwrap();
    assert_eq!(second.next_code(personal, counter).unwrap().code, "287082");
}

#[test]
fn a_stale_handle_cannot_export_or_back_up() {
    let directory = TempDir::new();
    let first = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&first, new_device(&key));
    let personal = first.vaults().unwrap()[0].id.clone();
    let entry = added(
        first
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let second = directory.store("vault.sqlite");
    second.unlock(device(&key)).unwrap();
    first.trash_entry(personal.clone(), entry.clone()).unwrap();
    key.calls();
    assert_eq!(
        second
            .export_entry_uri_confirmed(personal.clone(), entry.clone(), device(&key))
            .err(),
        Some(AstraError::Stale)
    );
    assert_eq!(key.calls(), (0, 0));
    assert!(second.is_locked());
    second.unlock(device(&key)).unwrap();
    first.restore_entry(personal, entry).unwrap();
    assert_eq!(
        second
            .create_backup(
                BackupProtection::Password {
                    password: b"chosen by whoever holds the phone".to_vec().into(),
                },
                Some(Credential::RecoveryKey {
                    recovery_key: recovery_key.grouped().into_bytes().into(),
                }),
            )
            .err(),
        Some(AstraError::Stale)
    );
    assert!(second.is_locked());
}

#[test]
fn counters_selections_and_trash_matches_cross_the_boundary() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    store.create(new_device(&key)).unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let counter = added(
        store
            .add_manual(
                personal.clone(),
                ManualEntry {
                    issuer: Some("Bank".to_owned()),
                    label: "luna".to_owned(),
                    kind: EntryKind::Hotp { counter: 0 },
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                },
                BASE32_NOPAD
                    .encode(b"12345678901234567890")
                    .into_bytes()
                    .into(),
                false,
            )
            .unwrap(),
    );
    assert_eq!(
        store
            .current_code(personal.clone(), counter.clone())
            .unwrap()
            .code,
        "755224"
    );
    let next = store.next_code(personal.clone(), counter.clone()).unwrap();
    assert_eq!(
        (next.code.as_str(), next.seconds_remaining),
        ("755224", None)
    );
    assert_eq!(
        store
            .next_code(personal.clone(), counter.clone())
            .unwrap()
            .code,
        "287082"
    );
    assert_eq!(
        store.entries(personal.clone()).unwrap()[0].kind,
        EntryKind::Hotp { counter: 2 }
    );
    let timed = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    assert_eq!(
        store.next_code(personal.clone(), timed.clone()).err(),
        Some(AstraError::NotAllowed)
    );
    store.trash_entry(personal.clone(), timed.clone()).unwrap();
    assert_eq!(
        store.add_from_uri(personal.clone(), uri("GitHub", "luna"), false),
        Ok(AddResult::Duplicate {
            existing: ExistingEntry {
                entry_id: timed.clone(),
                in_trash: true
            }
        })
    );
    let selection = |ids: &[&String]| -> Vec<EntryRef> {
        ids.iter()
            .map(|id| EntryRef {
                vault_id: personal.clone(),
                entry_id: (*id).clone(),
            })
            .collect()
    };
    assert_eq!(
        store
            .delete_forever_selection(selection(&[&timed, &counter]))
            .err(),
        Some(AstraError::NotAllowed)
    );
    assert_eq!(store.trash().unwrap().len(), 1);
    store
        .trash_entry(personal.clone(), counter.clone())
        .unwrap();
    store
        .delete_forever_selection(selection(&[&timed, &counter]))
        .unwrap();
    assert!(store.trash().unwrap().is_empty());
    assert!(store.entries(personal).unwrap().is_empty());
}

#[test]
fn a_damaged_backup_is_reported_apart_from_a_wrong_key() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let recovery_key = create(
        &store,
        new_device(&TestKey::new(Ok(ProtectionLevel::Software))),
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    added(
        store
            .add_from_uri(personal, uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let backup = store
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let right = || BackupCredential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    let other = create(
        &directory.store("other.sqlite"),
        new_device(&TestKey::new(Ok(ProtectionLevel::Software))),
    );
    let wrong = || BackupCredential::RecoveryKey {
        recovery_key: other.grouped().into_bytes().into(),
    };
    let damaged = (0..backup.len())
        .map(|index| {
            let mut damaged = backup.clone();
            damaged[index] ^= 1;
            damaged
        })
        .find(|damaged| {
            store.preview_restore(damaged.clone(), right()).err() == Some(AstraError::Damaged)
        })
        .unwrap();
    assert_eq!(
        store.preview_restore(damaged, wrong()).err(),
        Some(AstraError::WrongCredential)
    );
    assert_eq!(
        store.preview_restore(backup, wrong()).err(),
        Some(AstraError::WrongCredential)
    );
}

#[test]
fn a_weak_master_password_is_refused_before_any_prompt() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    key.refuse_with(Some(DeviceKeyError::Cancelled));
    assert_eq!(
        store
            .set_master_password(
                device(&key),
                b"7 chars".to_vec().into(),
                PasswordProfile::Constrained,
                false,
                None,
                None
            )
            .err(),
        Some(AstraError::PasswordTooWeak)
    );
    assert_eq!(
        store
            .set_master_password(
                device(&key),
                b"long master password".to_vec().into(),
                PasswordProfile::Constrained,
                false,
                None,
                None
            )
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Cancelled
        })
    );
}

#[test]
fn a_failed_preview_clears_the_pending_ticket() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let recovery_key = create(
        &store,
        new_device(&TestKey::new(Ok(ProtectionLevel::Software))),
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    added(
        store
            .add_from_uri(personal, uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let backup = store
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let preview = store
        .preview_restore(
            backup.clone(),
            BackupCredential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            },
        )
        .unwrap();
    assert_eq!(
        store
            .preview_restore(
                backup,
                BackupCredential::Password {
                    password: b"no password slot here".to_vec().into(),
                },
            )
            .err(),
        Some(AstraError::NotFound)
    );
    assert_eq!(
        store.apply_restore(preview.ticket).err(),
        Some(AstraError::NoPendingRestore)
    );
}

#[test]
fn confirming_a_replacement_recovery_key_rotates_every_key() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let first = create(&store, new_device(&key));
    let password = || -> SecretBytes { b"long master password".to_vec().into() };
    store
        .set_master_password(
            device(&key),
            password(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    store
        .add_from_uri(personal, uri("GitHub", "luna"), false)
        .unwrap();
    let second = store.replace_recovery_key(device(&key)).unwrap();
    assert_eq!(
        store.confirm_recovery_key(None, Some(password())).err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert!(!store.rotation_pending().unwrap());
    store
        .confirm_recovery_key(Some(wrapping(&key)), Some(password()))
        .unwrap();
    assert!(!store.rotation_pending().unwrap());
    assert!(store.recovery_key_displayed().unwrap());
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::RecoveryKey {
                recovery_key: first.grouped().into_bytes().into(),
            })
            .err(),
        Some(AstraError::WrongCredential)
    );
    for credential in [
        Credential::RecoveryKey {
            recovery_key: second.grouped().into_bytes().into(),
        },
        Credential::Password {
            password: password(),
        },
        device(&key),
    ] {
        store.lock();
        store.unlock(credential).unwrap();
        assert_eq!(store.search("GitHub".to_owned()).unwrap().len(), 1);
    }
    store.resume_rotation(None, None, None).unwrap();
}

#[test]
fn a_master_password_that_may_have_leaked_rotates_with_the_recovery_key() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let recovery_key = create(&store, new_device(&key));
    let old = || -> SecretBytes { b"long master password".to_vec().into() };
    let new = || -> SecretBytes { b"another long master password".to_vec().into() };
    store
        .set_master_password(
            device(&key),
            old(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    let fresh = || -> SecretBytes { b"a third long master password".to_vec().into() };
    let leaked = |password: SecretBytes, recovery: Option<SecretBytes>| {
        store.set_master_password(
            device(&key),
            password,
            PasswordProfile::Constrained,
            true,
            recovery,
            None,
        )
    };
    leaked(new(), None).unwrap();
    let other =
        RecoveryKeyDisplay::grouped(&create(&directory.store("other.sqlite"), new_device(&key)));
    assert_eq!(
        leaked(fresh(), Some(other.into_bytes().into())).err(),
        Some(AstraError::WrongCredential)
    );
    assert!(!store.rotation_pending().unwrap());
    assert_eq!(
        leaked(new(), Some(recovery_key.grouped().into_bytes().into())).err(),
        Some(AstraError::NewPasswordRequired)
    );
    assert!(!store.rotation_pending().unwrap());
    leaked(fresh(), Some(recovery_key.grouped().into_bytes().into())).unwrap();
    store.lock();
    assert_eq!(
        store.unlock(Credential::Password { password: new() }).err(),
        Some(AstraError::WrongCredential)
    );
    store
        .unlock(Credential::Password { password: fresh() })
        .unwrap();
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
}

#[test]
fn a_keyring_store_changes_its_master_password_with_the_device_key_passed_separately() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Keyring));
    let recovery_key = create(&store, new_device(&key));
    let typed = || Credential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    let old = || -> SecretBytes { b"long master password".to_vec().into() };
    let new = || -> SecretBytes { b"another long master password".to_vec().into() };
    store
        .set_master_password(
            typed(),
            old(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    let change = |may_have_leaked: bool, key: Option<DeviceKey>| {
        store.set_master_password(
            Credential::Password { password: old() },
            new(),
            PasswordProfile::Constrained,
            may_have_leaked,
            Some(recovery_key.grouped().into_bytes().into()),
            key,
        )
    };
    assert_eq!(
        change(false, None).err(),
        Some(AstraError::CredentialTooWeak)
    );
    assert_eq!(
        change(true, None).err(),
        Some(AstraError::CredentialTooWeak)
    );
    change(true, Some(wrapping(&key))).unwrap();
    store.lock();
    store.unlock(device(&key)).unwrap();
    store.lock();
    store
        .unlock(Credential::Password { password: new() })
        .unwrap();
}

#[test]
fn a_replacement_recovery_key_confirms_only_with_the_master_password_and_after_a_failure() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    create(&store, new_device(&key));
    let password = || -> SecretBytes { b"long master password".to_vec().into() };
    store
        .set_master_password(
            device(&key),
            password(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    let second = store.replace_recovery_key(device(&key)).unwrap();
    assert_eq!(
        store
            .confirm_recovery_key(
                Some(wrapping(&key)),
                Some(b"not the master password".to_vec().into())
            )
            .err(),
        Some(AstraError::WrongCredential)
    );
    *key.refuse_wraps.lock().unwrap() = true;
    assert_eq!(
        store
            .confirm_recovery_key(Some(wrapping(&key)), Some(password()))
            .err(),
        Some(AstraError::DeviceKey {
            reason: DeviceKeyError::Failed
        })
    );
    assert!(store.rotation_pending().unwrap());
    *key.refuse_wraps.lock().unwrap() = false;
    assert_eq!(
        store
            .resume_rotation(
                Some(wrapping(&key)),
                Some(b"not the master password".to_vec().into()),
                None
            )
            .err(),
        Some(AstraError::WrongCredential)
    );
    store
        .confirm_recovery_key(Some(wrapping(&key)), Some(password()))
        .unwrap();
    assert!(!store.rotation_pending().unwrap());
    assert!(!store.master_password_needs_reentry().unwrap());
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: second.grouped().into_bytes().into(),
        })
        .unwrap();
    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
}

#[test]
fn a_rotation_that_drops_the_master_password_reports_it() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    create(&store, new_device(&key));
    store
        .set_master_password(
            device(&key),
            b"long master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    store.replace_recovery_key(device(&key)).unwrap();
    store
        .confirm_recovery_key(Some(wrapping(&key)), None)
        .unwrap();
    assert!(store.master_password_needs_reentry().unwrap());
    assert!(!store.unlock_methods().unwrap().password);
}

#[test]
fn revoking_a_device_refuses_a_weak_or_unreported_credential() {
    let unknown = "00".repeat(16);
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        let directory = TempDir::new();
        let store = directory.store("vault.sqlite");
        let key = TestKey::new(Ok(ProtectionLevel::Tee));
        create(&store, new_device(&key));
        let weak = TestKey::new(Ok(level));
        assert_eq!(
            store
                .revoke_device(unknown.clone(), device(&weak), None, None, None)
                .err(),
            Some(AstraError::CredentialTooWeak)
        );
    }
    let directory = TempDir::new();
    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(store.sync_ready().err(), None);
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
        ProtectionLevel::Tee,
    ] {
        assert_eq!(
            store
                .revoke_device(
                    unknown.clone(),
                    device(&TestKey::new(Ok(level))),
                    None,
                    None,
                    None,
                )
                .err(),
            Some(AstraError::CredentialTooWeak)
        );
    }
    assert_eq!(
        store
            .revoke_device(
                unknown.clone(),
                Credential::Password {
                    password: b"correct horse battery".to_vec().into(),
                },
                None,
                Some(b"correct horse battery".to_vec().into()),
                None,
            )
            .err(),
        Some(AstraError::NotFound)
    );
    let directory = TempDir::new();
    let store = directory.store("hardware.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    assert_eq!(
        store
            .revoke_device(
                unknown.clone(),
                device(&key),
                Some(wrapping(&key)),
                None,
                None
            )
            .err(),
        Some(AstraError::NotFound)
    );
    assert_eq!(
        store
            .revoke_device(
                unknown,
                Credential::RecoveryKey {
                    recovery_key: recovery_key.grouped().into_bytes().into(),
                },
                Some(wrapping(&key)),
                None,
                Some(recovery_key.grouped().into_bytes().into()),
            )
            .err(),
        Some(AstraError::NotFound)
    );
}

struct MemoryAnchor {
    stamps: Mutex<std::collections::BTreeMap<String, (u64, Vec<u8>)>>,
}

impl FreshnessAnchor for MemoryAnchor {
    fn anchor_read(&self, store: String) -> Result<Option<AnchorPoint>, AnchorError> {
        Ok(self
            .stamps
            .lock()
            .unwrap()
            .get(&store)
            .map(|(generation, digest)| AnchorPoint {
                generation: *generation,
                digest: digest.clone(),
            }))
    }

    fn anchor_write(
        &self,
        store: String,
        generation: u64,
        digest: Vec<u8>,
    ) -> Result<(), AnchorError> {
        self.stamps
            .lock()
            .unwrap()
            .insert(store, (generation, digest));
        Ok(())
    }
}

#[test]
fn a_missing_anchor_is_recreated_and_reported_when_sync_is_off() {
    let directory = TempDir::new();
    let anchor = Arc::new(MemoryAnchor {
        stamps: Mutex::new(std::collections::BTreeMap::new()),
    });
    let store = directory.store("vault.sqlite");
    store.bind_anchor(anchor.clone()).unwrap();
    let key = TestKey::new(Ok(ProtectionLevel::Keyring));
    create(&store, new_device(&key));
    assert_eq!(store.anchor_warning().unwrap(), None);
    store.lock();
    anchor.stamps.lock().unwrap().clear();
    store.unlock(device(&key)).unwrap();
    assert_eq!(
        store.anchor_warning().unwrap(),
        Some(AnchorWarning::Recreated)
    );
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(store.anchor_warning().unwrap(), None);
    assert_eq!(anchor.stamps.lock().unwrap().len(), 1);
}

const SYNC_SERVER: &str = "https://sync.example/astra";

struct SyncCallback<F>(F);

impl<F> astra_ffi::SyncTransport for SyncCallback<F>
where
    F: Fn(astra_ffi::SyncRequest) -> Result<astra_ffi::SyncResponse, astra_ffi::SyncTransportError>
        + Send
        + Sync,
{
    fn send(
        &self,
        request: astra_ffi::SyncRequest,
    ) -> Result<astra_ffi::SyncResponse, astra_ffi::SyncTransportError> {
        (self.0)(request)
    }
}

#[test]
fn sync_pins_once_and_rejects_unsigned_registration() {
    use astra_ffi::{SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError};
    use astra_sync::{AccountCreateRequest, ServerInfo, ServerLimits, SignupMode};

    let dir = TempDir::new();
    let store = dir.store("sync.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    create(&store, new_device(&key));
    let status = store.sync_status().unwrap();
    assert_eq!(status.server_url, None);
    assert!(!status.registered);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    let receipt_key = astra_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        assert!(request.proof.is_none());
        assert!(request.mailbox_read_secret.is_none());
        seen.lock().unwrap().push(request.url.clone());
        match request.method {
            SyncMethod::Get => {
                assert_eq!(request.url, format!("{SYNC_SERVER}/v1/info"));
                assert!(request.body.is_empty());
                Ok(SyncResponse {
                    status: 200,
                    body: ServerInfo {
                        pairing_commit_reveal: false,
                        account_delete: false,
                        versions: vec![1],
                        signup_mode: SignupMode::Invite,
                        connect_url: None,
                        receipt_key,
                        limits: ServerLimits::default(),
                    }
                    .to_cbor()
                    .unwrap(),
                })
            }
            SyncMethod::Post => {
                assert_eq!(request.url, format!("{SYNC_SERVER}/v1/accounts"));
                let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
                assert_eq!(account.invite, Some(vec![42]));
                assert!(!account.entries.is_empty());
                Ok::<_, SyncTransportError>(SyncResponse {
                    status: 201,
                    body: vec![0],
                })
            }
            SyncMethod::Delete => unreachable!(),
        }
    }));
    for _ in 0..2 {
        assert_eq!(
            store.turn_on_sync(
                SYNC_SERVER.to_owned(),
                Some(vec![42].into()),
                transport.clone()
            ),
            Err(AstraError::InvalidData)
        );
    }
    let status = store.sync_status().unwrap();
    assert_eq!(status.server_url, None);
    assert!(!status.registered);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    assert_eq!(
        &*requests.lock().unwrap(),
        &[
            format!("{SYNC_SERVER}/v1/info"),
            format!("{SYNC_SERVER}/v1/accounts"),
            format!("{SYNC_SERVER}/v1/info"),
            format!("{SYNC_SERVER}/v1/accounts"),
        ]
    );
}

#[test]
fn sync_verification_failures_map_to_sync_integrity_and_keep_wrong_credential_distinct() {
    use astra_crypto::{CryptoError, SigningKey, SymmetricKey, sha256};
    use astra_ffi::{SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError};
    use astra_sync::{
        AccountCreateRequest, AccountCreateResponse, ServerInfo, ServerLimits, ServerReceipt,
        SignupMode, SyncError, WIRE_VERSION,
    };
    use astra_vault::{EnvelopeError, Unlock, VaultError, VaultStore};

    for error in [
        SyncError::Vault(VaultError::Tampered),
        SyncError::Vault(VaultError::UnknownSigner),
        SyncError::Vault(VaultError::Downgrade),
        SyncError::Vault(VaultError::RetirementBelowPin),
        SyncError::Vault(VaultError::InvalidField),
        SyncError::Vault(VaultError::Crypto(CryptoError::Decrypt)),
        SyncError::Vault(VaultError::Crypto(CryptoError::Signature)),
        SyncError::Vault(VaultError::Envelope(EnvelopeError::Crypto(
            CryptoError::Decrypt,
        ))),
        SyncError::Crypto(CryptoError::Decrypt),
        SyncError::Crypto(CryptoError::Signature),
    ] {
        assert_eq!(AstraError::from(error), AstraError::SyncIntegrity);
    }
    assert_eq!(
        AstraError::from(SyncError::WrongCredential),
        AstraError::WrongCredential
    );
    assert_eq!(
        AstraError::from(SyncError::InvalidField),
        AstraError::InvalidInput
    );

    let dir = TempDir::new();
    let store = dir.store("forged-receipt.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let raw = VaultStore::unlock(
        &dir.0.join("forged-receipt.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let local = raw.sync_state().unwrap();
    let account_id = local.account();
    let device_id = local.device();
    drop(raw);

    let advertised = SigningKey::from_seed(SymmetricKey::from_bytes([0x61; 32]));
    let forged = SigningKey::from_seed(SymmetricKey::from_bytes([0x62; 32]));
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        match request.method {
            SyncMethod::Get => Ok::<_, SyncTransportError>(SyncResponse {
                status: 200,
                body: ServerInfo {
                    pairing_commit_reveal: false,
                    account_delete: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Invite,
                    connect_url: None,
                    receipt_key: advertised.verifying_key(),
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            }),
            SyncMethod::Post => {
                let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
                let head = (
                    (account.entries.len() - 1) as u64,
                    sha256(account.entries.last().unwrap()),
                );
                let receipt = ServerReceipt::sign(
                    &forged,
                    SYNC_SERVER,
                    account_id,
                    device_id,
                    [0x11; 16],
                    1_700_000_000_000,
                    head,
                    Vec::new(),
                )
                .unwrap();
                Ok(SyncResponse {
                    status: 201,
                    body: AccountCreateResponse {
                        receipt: receipt.to_cbor(),
                    }
                    .to_cbor()
                    .unwrap(),
                })
            }
            SyncMethod::Delete => unreachable!(),
        }
    }));
    assert_eq!(
        store.turn_on_sync(SYNC_SERVER.to_owned(), Some(vec![7].into()), transport),
        Err(AstraError::SyncIntegrity)
    );
    let status = store.sync_status().unwrap();
    assert_eq!(status.server_url, None);
    assert!(!status.registered);
}

#[test]
fn oversized_sync_uploads_stage_atomically_and_restart_after_reopen() {
    use astra_crypto::{Argon2Profile, SigningKey};
    use astra_otp::{MAX_TEXT_LEN, OtpUri};
    use astra_sync::{
        AccountCreateResponse, Client, CommitWriteRequest, CommitWriteResponse,
        MAX_COMMIT_REQUEST_LEN, PushOutcome, RequestProof, RequestStamp, ServerReceipt, SyncError,
        UploadChunkRequest, UploadCreateResponse,
    };
    use astra_vault::{Protection, ReceiptVault, Unlock, VaultStore};

    let dir = TempDir::new();
    let password = b"correct horse battery";
    let server = SigningKey::generate().unwrap();
    let stamp = |id| RequestStamp {
        now_secs: 100,
        jti: [id; 16],
    };

    for first_upload in [true, false] {
        let path = dir.0.join(format!("oversized-{first_upload}.sqlite"));
        let mut store = VaultStore::create(
            &path,
            Protection::Password(password, Argon2Profile::Constrained),
        )
        .unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let vault = store.personal_vault();
        store.create_folder(vault, "Local", None).unwrap();
        let mut client =
            Client::turn_on_sync(&mut store, SYNC_SERVER, server.verifying_key()).unwrap();
        let receipt = |client: &Client, jti, vaults| {
            ServerReceipt::sign(
                &server,
                SYNC_SERVER,
                client.state().account(),
                client.state().device(),
                jti,
                100_000,
                client.state().registry_head(),
                vaults,
            )
            .unwrap()
            .to_cbor()
        };
        let register = client.register(None, stamp(1)).unwrap();
        let registration = AccountCreateResponse {
            receipt: receipt(&client, [1; 16], Vec::new()),
        };
        client
            .accept_registration(&mut store, &register, &registration.to_cbor().unwrap())
            .unwrap();

        let push = client
            .push_vault(
                &store.sync_signer().unwrap(),
                &store.sync_state().unwrap(),
                vault,
                stamp(2),
            )
            .unwrap();
        let inline = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
        assert!(!inline.history.is_empty());
        assert_eq!(inline.records.len(), 1);
        if !first_upload {
            let (seq, hash, counter) = client.state().vault_head(vault).unwrap();
            let proof =
                RequestProof::from_header(push.request().unwrap().proof().unwrap()).unwrap();
            let response = CommitWriteResponse {
                receipt: receipt(
                    &client,
                    *proof.jti(),
                    vec![ReceiptVault {
                        vault,
                        seq,
                        hash,
                        counter,
                    }],
                ),
            };
            assert_eq!(
                client.accept_push(&mut store, push, 201, &response.to_cbor().unwrap()),
                Ok(PushOutcome::Accepted)
            );
        }

        let before = store.sync_state().unwrap().vault_head(vault).unwrap();
        let last_synced = client.last_synced(vault);
        let issuer = "i".repeat(MAX_TEXT_LEN);
        let secret = "JBSWY3DPEHPK3PXP".repeat(12);
        let entries = (0..3_000)
            .map(|index| {
                let account = format!("{index:04}{}", "a".repeat(MAX_TEXT_LEN - 4));
                OtpUri::parse(&format!(
                    "otpauth://totp/{issuer}:{account}?secret={secret}"
                ))
                .unwrap()
            })
            .collect();
        assert_eq!(
            store
                .import_entries(vault, entries, None, &mut |_, _| {})
                .unwrap()
                .len(),
            3_000
        );
        let local_head = store.sync_state().unwrap().vault_head(vault).unwrap();
        assert_eq!(local_head.0, before.0 + 1);

        let upload_id = |attempt: u8| UploadCreateResponse {
            id: [attempt; 16],
            expires_at: Some(3_700_000),
        };
        for attempt in 3..=5u8 {
            if attempt == 5 {
                drop(store);
                store = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
                client = Client::open(&store).unwrap();
            }
            let state = store.sync_state().unwrap();
            let signer = store.sync_signer().unwrap();
            let mut push = client
                .push_vault(&signer, &state, vault, stamp(attempt))
                .unwrap();
            assert!(push.chunk_count() > 1);
            assert!(push.request().is_none());
            let start = client
                .next_upload(&signer, &mut push, stamp(attempt))
                .unwrap()
                .unwrap();
            assert!(start.starts_upload() && start.body().is_empty());
            assert!(start.url().ends_with("/uploads"));
            let created = upload_id(attempt).to_cbor();
            client.accept_upload(&mut push, &start, &created).unwrap();
            let mut history = Vec::new();
            let mut records = Vec::new();
            while let Some(chunk) = client
                .next_upload(&signer, &mut push, stamp(attempt))
                .unwrap()
            {
                assert!(chunk.body().len() <= MAX_COMMIT_REQUEST_LEN);
                assert!(
                    chunk
                        .url()
                        .ends_with(&data_encoding::HEXLOWER.encode(&[attempt; 16]))
                );
                assert_eq!(
                    client.accept_upload(&mut push, &chunk, &upload_id(0xee).to_cbor()),
                    Err(SyncError::StaleResponse)
                );
                let staged = UploadChunkRequest::from_cbor(chunk.body()).unwrap();
                history.extend(staged.history);
                records.extend(staged.records);
                if attempt == 3 {
                    break;
                }
                client.accept_upload(&mut push, &chunk, &created).unwrap();
            }
            assert_eq!(state.vault_head(vault), Some(local_head));
            assert_eq!(client.last_synced(vault), last_synced);
            assert_eq!(store.entries(vault).unwrap().len(), 3_000);
            if attempt == 3 {
                continue;
            }
            let commit = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
            assert_eq!(commit.upload, Some([attempt; 16]));
            assert!(commit.records.is_empty() && commit.history.is_empty());
            let (head, full) = state.vault_snapshot(vault).unwrap();
            assert_eq!(commit.commit, head);
            assert_eq!(history.is_empty(), !first_upload);
            if first_upload {
                assert_eq!(history, signer.first_upload_history(vault, &head).unwrap());
                assert_eq!(records, full);
            } else {
                assert_eq!(records.len(), 3_000);
            }
            if attempt == 4 {
                continue;
            }
            let proof =
                RequestProof::from_header(push.request().unwrap().proof().unwrap()).unwrap();
            let (seq, hash, counter) = local_head;
            let response = CommitWriteResponse {
                receipt: receipt(
                    &client,
                    *proof.jti(),
                    vec![ReceiptVault {
                        vault,
                        seq,
                        hash,
                        counter,
                    }],
                ),
            };
            assert_eq!(
                client.accept_push(&mut store, push, 200, &response.to_cbor().unwrap()),
                Ok(PushOutcome::Accepted)
            );
            assert_eq!(client.last_synced(vault), Some(100_000));
            assert_eq!(client.state().vault_head(vault), Some(local_head));
        }
        drop(store);
        let store = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
        assert_eq!(
            Client::open(&store).unwrap().last_synced(vault),
            Some(100_000)
        );
        drop(store);
        let recovered = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        assert_eq!(recovered.entries(vault).unwrap().len(), 3_000);
    }
}

#[test]
fn sync_retries_after_http_413_and_pairing_preserves_scan_after_wrong_credential() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError, pairing_offer,
    };
    use astra_sync::{
        AccountCreateRequest, AccountCreateResponse, CommitWriteResponse, HeadsResponse,
        RequestProof, ServerInfo, ServerLimits, ServerReceipt, SignupMode, WIRE_VERSION,
    };
    use astra_vault::{Unlock, VaultStore};

    let dir = TempDir::new();
    let store = dir.store("pairing-retry.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x63; 32]));
    let raw = VaultStore::unlock(
        &dir.0.join("pairing-retry.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let device_id = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let rejected = Mutex::new(false);
    let pushed = Arc::new(Mutex::new(false));
    let pushed_cb = pushed.clone();
    let seen_registry_append = Arc::new(Mutex::new(0usize));
    let seen_cb = seen_registry_append.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            return Ok::<_, SyncTransportError>(SyncResponse {
                status: 200,
                body: ServerInfo {
                    pairing_commit_reveal: false,
                    account_delete: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") {
            let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
            assert_eq!(account.entries.len() as u64, head.0 + 1);
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                [0x21; 16],
                1_700_000_000_000,
                head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let current_vaults = || {
            if *pushed_cb.lock().unwrap() {
                vec![astra_vault::ReceiptVault {
                    vault: vault_id,
                    seq: vault_seq,
                    hash: vault_hash,
                    counter: vault_counter,
                }]
            } else {
                Vec::new()
            }
        };
        if request.url.ends_with("/v1/heads") {
            let vaults = current_vaults();
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                1_700_000_001_000,
                head,
                vaults.clone(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: astra_sync::HeadRef {
                        seq: head.0,
                        hash: head.1,
                    },
                    vaults: vaults
                        .into_iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/vaults/") && request.url.ends_with("/commits") {
            if !std::mem::replace(&mut *rejected.lock().unwrap(), true) {
                return Ok(SyncResponse {
                    status: 413,
                    body: Vec::new(),
                });
            }
            *pushed_cb.lock().unwrap() = true;
            let vaults = current_vaults();
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                1_700_000_000_500,
                head,
                vaults,
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: CommitWriteResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            *seen_cb.lock().unwrap() += 1;
            return Err(SyncTransportError::Failed);
        }
        panic!("unexpected request: {}", request.url);
    }));
    assert_eq!(
        store.turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone()),
        Err(AstraError::SyncHttp { status: 413 })
    );
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    assert!(!*pushed.lock().unwrap());
    store.sync_now(transport.clone()).unwrap();
    assert!(store.sync_status().unwrap().registered);

    let pairing = pairing_transport(204);
    let offer = pairing_offer(SYNC_SERVER.to_owned(), pairing.clone()).unwrap();
    let scan = store
        .pairing_scan(offer.qr().unwrap(), pairing.clone())
        .unwrap();
    let code = offer.pairing_code(pairing.clone()).unwrap().unwrap();
    assert_eq!(
        store
            .pairing_scan_code(scan.clone(), pairing)
            .unwrap()
            .as_deref(),
        Some(code.as_str())
    );
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        assert_eq!(
            store.pairing_confirm(
                scan.clone(),
                code.clone(),
                device(&TestKey::new(Ok(level))),
                transport.clone(),
            ),
            Err(AstraError::CredentialTooWeak)
        );
    }
    assert_eq!(*seen_registry_append.lock().unwrap(), 0);
    assert_eq!(
        store.pairing_confirm(
            scan.clone(),
            code.clone(),
            Credential::Password {
                password: SecretBytes::from(b"wrong password guess!!".to_vec()),
            },
            transport.clone(),
        ),
        Err(AstraError::WrongCredential)
    );
    assert_eq!(*seen_registry_append.lock().unwrap(), 0);
    assert_eq!(
        store.pairing_confirm(
            scan,
            code,
            Credential::Password {
                password: SecretBytes::from(b"correct horse battery".to_vec()),
            },
            transport,
        ),
        Err(AstraError::PairingIncomplete)
    );
    assert_eq!(*seen_registry_append.lock().unwrap(), 1);
}

fn pairing_transport(reveal_status: u16) -> Arc<dyn astra_ffi::SyncTransport> {
    use astra_ffi::{SyncMethod, SyncRequest, SyncResponse};
    use astra_sync::{
        MailboxCreateRequest, MailboxCreateResponse, MailboxKind, MailboxReadResponse, ServerInfo,
        SignupMode,
    };

    let challenge = Mutex::new(None);
    let reveal = Mutex::new(None);
    Arc::new(SyncCallback(move |request: SyncRequest| {
        let (status, body) = if request.url.ends_with("/v1/info") {
            let info = ServerInfo {
                pairing_commit_reveal: true,
                account_delete: false,
                versions: vec![1],
                signup_mode: SignupMode::Invite,
                connect_url: None,
                receipt_key: astra_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key(),
                limits: Default::default(),
            };
            (200, info.to_cbor().unwrap())
        } else if request.url.ends_with("/v1/mailboxes") {
            assert!(request.proof.is_some());
            let mailbox = MailboxCreateRequest::from_cbor(&request.body).unwrap();
            let MailboxKind::PairingChallenge { id, .. } = mailbox.kind else {
                panic!("expected pairing challenge");
            };
            *challenge.lock().unwrap() = Some(mailbox.blob);
            let expires_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 600_000;
            (
                201,
                MailboxCreateResponse {
                    id,
                    expires_at: Some(expires_at),
                }
                .to_cbor(),
            )
        } else if request.url.contains("/v1/mailboxes/") {
            assert!(request.mailbox_read_secret.is_some());
            let blob = challenge
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(stand_in_challenge);
            (200, MailboxReadResponse { blob }.to_cbor().unwrap())
        } else {
            assert!(request.url.contains("/v1/pairing/reveals/"));
            match request.method {
                SyncMethod::Post => {
                    assert!(request.mailbox_read_secret.is_some());
                    *reveal.lock().unwrap() = Some(request.body);
                    (reveal_status, Vec::new())
                }
                SyncMethod::Get => {
                    assert!(request.proof.is_some());
                    (200, reveal.lock().unwrap().take().unwrap())
                }
                SyncMethod::Delete => unreachable!(),
            }
        };
        Ok(SyncResponse { status, body })
    }))
}

fn stand_in_challenge() -> Vec<u8> {
    let approver = astra_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key()
        .to_bytes();
    [[7; 32], approver].concat()
}

#[test]
fn pairing_reveal_conflict_ends_the_offer() {
    let transport = pairing_transport(409);
    let offer = astra_ffi::pairing_offer(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
    assert_eq!(
        offer.pairing_code(transport.clone()),
        Err(AstraError::PairingUsed)
    );
    assert_eq!(offer.pairing_code(transport), Err(AstraError::PairingUsed));
}

#[test]
fn pairing_retries_transient_reveal_without_rereading_challenge() {
    use astra_ffi::{SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError};
    use astra_sync::{MailboxReadResponse, ServerInfo, SignupMode};

    let challenge_reads = Arc::new(Mutex::new(0usize));
    let reveal_posts = Arc::new(Mutex::new(0usize));
    let reads = challenge_reads.clone();
    let posts = reveal_posts.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            let info = ServerInfo {
                pairing_commit_reveal: true,
                account_delete: false,
                versions: vec![1],
                signup_mode: SignupMode::Invite,
                connect_url: None,
                receipt_key: astra_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key(),
                limits: Default::default(),
            };
            return Ok(SyncResponse {
                status: 200,
                body: info.to_cbor().unwrap(),
            });
        }
        if request.url.contains("/v1/mailboxes/") {
            let mut count = reads.lock().unwrap();
            *count += 1;
            if *count == 1 {
                return Ok(SyncResponse {
                    status: 200,
                    body: MailboxReadResponse {
                        blob: stand_in_challenge(),
                    }
                    .to_cbor()
                    .unwrap(),
                });
            }
            return Ok(SyncResponse {
                status: 404,
                body: Vec::new(),
            });
        }
        assert!(request.url.contains("/v1/pairing/reveals/"));
        assert!(matches!(request.method, SyncMethod::Post));
        let mut count = posts.lock().unwrap();
        *count += 1;
        if *count == 1 {
            return Err(SyncTransportError::Failed);
        }
        Ok(SyncResponse {
            status: 204,
            body: Vec::new(),
        })
    }));
    let offer = astra_ffi::pairing_offer(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
    assert_eq!(
        offer.pairing_code(transport.clone()),
        Err(AstraError::SyncTransport)
    );
    let code = offer.pairing_code(transport).unwrap().unwrap();
    assert_eq!(code.len(), 7);
    assert_eq!(*challenge_reads.lock().unwrap(), 1);
    assert_eq!(*reveal_posts.lock().unwrap(), 2);
}

#[test]
fn pairing_refuses_missing_capability_and_wrong_reveal() {
    use astra_ffi::{SyncMethod, SyncRequest, SyncResponse, SyncTransport};
    use astra_sync::{
        AccountCreateRequest, AccountCreateResponse, MailboxCreateRequest, MailboxCreateResponse,
        MailboxKind, PairingRevealRequest, ServerInfo, ServerReceipt, SignupMode,
    };
    use astra_vault::{Unlock, VaultStore};

    let missing_info: Arc<dyn SyncTransport> =
        Arc::new(SyncCallback(move |request: SyncRequest| {
            assert!(request.url.ends_with("/v1/info"));
            let info = ServerInfo {
                pairing_commit_reveal: false,
                account_delete: false,
                versions: vec![1],
                signup_mode: SignupMode::Open,
                connect_url: None,
                receipt_key: astra_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key(),
                limits: Default::default(),
            };
            Ok(SyncResponse {
                status: 200,
                body: info.to_cbor().unwrap(),
            })
        }));
    assert_eq!(
        astra_ffi::pairing_offer(SYNC_SERVER.to_owned(), missing_info.clone()).err(),
        Some(AstraError::Unsupported)
    );

    let directory = TempDir::new();
    let store = directory.store("approver.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let receipt_key = astra_crypto::SigningKey::generate().unwrap();
    let raw = VaultStore::unlock(
        &directory.0.join("approver.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, receipt_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let device_id = staged.device();
    let head = staged.registry_head();
    drop(raw);

    let register_key = receipt_key.verifying_key();
    let register_transport: Arc<dyn SyncTransport> =
        Arc::new(SyncCallback(move |request: SyncRequest| {
            if request.url.ends_with("/v1/info") {
                let info = ServerInfo {
                    pairing_commit_reveal: true,
                    account_delete: false,
                    versions: vec![1],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: register_key,
                    limits: Default::default(),
                };
                return Ok(SyncResponse {
                    status: 200,
                    body: info.to_cbor().unwrap(),
                });
            }
            if request.url.ends_with("/v1/accounts") {
                let created = AccountCreateRequest::from_cbor(&request.body).unwrap();
                assert_eq!(created.entries.len() as u64, head.0 + 1);
                let receipt = ServerReceipt::sign(
                    &receipt_key,
                    SYNC_SERVER,
                    account_id,
                    device_id,
                    [0x11; 16],
                    1_700_000_000_000,
                    head,
                    Vec::new(),
                )
                .unwrap();
                return Ok(SyncResponse {
                    status: 201,
                    body: AccountCreateResponse {
                        receipt: receipt.to_cbor(),
                    }
                    .to_cbor()
                    .unwrap(),
                });
            }
            Ok(SyncResponse {
                status: 413,
                body: Vec::new(),
            })
        }));
    let _ = store.turn_on_sync(SYNC_SERVER.to_owned(), None, register_transport);

    let good_transport = pairing_transport(204);
    let offer = astra_ffi::pairing_offer(SYNC_SERVER.to_owned(), good_transport).unwrap();
    assert_eq!(
        store.pairing_scan(offer.qr().unwrap(), missing_info).err(),
        Some(AstraError::Unsupported)
    );

    let bad_reveal: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            let info = ServerInfo {
                pairing_commit_reveal: true,
                account_delete: false,
                versions: vec![1],
                signup_mode: SignupMode::Open,
                connect_url: None,
                receipt_key: astra_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key(),
                limits: Default::default(),
            };
            return Ok(SyncResponse {
                status: 200,
                body: info.to_cbor().unwrap(),
            });
        }
        if request.url.ends_with("/v1/mailboxes") {
            let mailbox = MailboxCreateRequest::from_cbor(&request.body).unwrap();
            let MailboxKind::PairingChallenge { id, .. } = mailbox.kind else {
                panic!("expected pairing challenge");
            };
            return Ok(SyncResponse {
                status: 201,
                body: MailboxCreateResponse {
                    id,
                    expires_at: Some(9_999_999_999_999),
                }
                .to_cbor(),
            });
        }
        assert!(request.url.contains("/v1/pairing/reveals/"));
        assert!(matches!(request.method, SyncMethod::Get));
        Ok(SyncResponse {
            status: 200,
            body: PairingRevealRequest {
                nonce: [0x55; 32],
                dek_pub: None,
            }
            .to_cbor(),
        })
    }));
    let scan = store
        .pairing_scan(offer.qr().unwrap(), bad_reveal.clone())
        .unwrap();
    assert_eq!(
        store.pairing_scan_code(scan.clone(), bad_reveal.clone()),
        Err(AstraError::SyncIntegrity)
    );
    assert_eq!(
        store.pairing_scan_code(scan, bad_reveal),
        Err(AstraError::PairingUsed)
    );
}

#[test]
fn pairing_checks_confirmation_before_sending_the_mailbox_secret() {
    use astra_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, pairing_accept, pairing_offer,
    };

    let pairing = pairing_transport(204);
    let offer = pairing_offer(SYNC_SERVER.to_owned(), pairing.clone()).unwrap();
    let code = offer.pairing_code(pairing).unwrap().unwrap();
    let calls = Arc::new(Mutex::new(0));
    let seen = calls.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let mut calls = seen.lock().unwrap();
        *calls += 1;
        assert!(matches!(request.method, SyncMethod::Get));
        assert!(
            request
                .url
                .starts_with(&format!("{SYNC_SERVER}/v1/mailboxes/"))
        );
        assert!(request.body.is_empty());
        assert!(request.proof.is_none());
        assert!(request.mailbox_read_secret.is_some());
        if *calls < 3 {
            Ok(SyncResponse {
                status: 404,
                body: Vec::new(),
            })
        } else {
            Ok(SyncResponse {
                status: 200,
                body: vec![0],
            })
        }
    }));
    let directory = TempDir::new();
    let destination = directory.store("paired.sqlite");
    let accept = |offer, code, transport| {
        pairing_accept(
            offer,
            code,
            transport,
            destination.clone(),
            NewProtection::Password {
                password: SecretBytes::from(b"correct horse battery".to_vec()),
                profile: PasswordProfile::Constrained,
            },
        )
    };
    assert_eq!(
        accept(offer.clone(), String::new(), transport.clone()),
        Err(AstraError::SyncIntegrity)
    );
    assert_eq!(*calls.lock().unwrap(), 0);
    for _ in 0..2 {
        assert_eq!(
            accept(offer.clone(), code.clone(), transport.clone()),
            Err(AstraError::SyncHttp { status: 404 })
        );
    }
    assert_eq!(*calls.lock().unwrap(), 2);
    assert!(offer.qr().is_ok());
    assert_eq!(
        accept(offer.clone(), code.clone(), transport.clone()),
        Err(AstraError::InvalidData)
    );
    assert!(matches!(offer.qr(), Err(AstraError::PairingUsed)));
    assert_eq!(accept(offer, code, transport), Err(AstraError::PairingUsed));
    assert_eq!(*calls.lock().unwrap(), 3);
}

fn scala_cloud(
    server: &'static str,
) -> impl Fn(astra_ffi::SyncRequest) -> Result<astra_ffi::SyncResponse, astra_ffi::SyncTransportError>
+ Send
+ Sync {
    use astra_ffi::{SyncMethod, SyncResponse};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let endpoint = std::env::var("ASTRA_TEST_SYNC_ENDPOINT").unwrap();
    assert!(endpoint.starts_with("http://127.0.0.1:"));
    move |request: astra_ffi::SyncRequest| {
        let path = request.url.strip_prefix(server).unwrap();
        let mut curl = Command::new("curl");
        curl.args([
            "--silent",
            "--max-time",
            "10",
            "--write-out",
            "%{http_code}",
        ]);
        if let Some(proof) = request.proof {
            curl.args(["--header", &format!("Astra-Proof: {proof}")]);
        }
        if let Some(secret) = request.mailbox_read_secret {
            let buffer = <SecretBytes as uniffi::Lower<astra_ffi::UniFfiTag>>::lower(secret);
            let bytes = zeroize::Zeroizing::new(
                <Vec<u8> as uniffi::Lift<astra_ffi::UniFfiTag>>::try_lift(buffer).unwrap(),
            );
            let secret = data_encoding::BASE64URL_NOPAD.encode(&bytes);
            curl.args(["--header", &format!("Authorization: Bearer {secret}")]);
        }
        if matches!(request.method, SyncMethod::Post) {
            curl.args([
                "--header",
                "Content-Type: application/cbor",
                "--data-binary",
                "@-",
            ]);
        }
        let mut process = curl
            .arg(format!("{endpoint}/astra{path}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        process
            .stdin
            .take()
            .unwrap()
            .write_all(&request.body)
            .unwrap();
        let output = process.wait_with_output().unwrap();
        assert!(output.status.success());
        let mut body = output.stdout;
        let status = body.split_off(body.len() - 3);
        let status = std::str::from_utf8(&status).unwrap().parse().unwrap();
        Ok(SyncResponse { status, body })
    }
}

#[test]
#[ignore = "run through the Scala Cloud PostgreSQL integration suite"]
fn revokes_devices_and_rotates_keys_through_scala_cloud() {
    use astra_ffi::{RotationStatus, SyncMethod, SyncTransport, pairing_accept, pairing_offer};
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = "https://sync.example.test/astra";
    let forward = Arc::new(scala_cloud(server));
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let forward = forward.clone();
        move |request| forward(request)
    }));
    let drop_registry_response = Arc::new(AtomicBool::new(false));
    let proxy_registry_response = Arc::new(AtomicBool::new(false));
    let lossy: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let forward = forward.clone();
        let drop_registry_response = drop_registry_response.clone();
        let proxy_registry_response = proxy_registry_response.clone();
        move |request: astra_ffi::SyncRequest| {
            let registry =
                matches!(request.method, SyncMethod::Post) && request.url.contains("/v1/registry");
            let response = forward(request)?;
            if registry && drop_registry_response.swap(false, Ordering::SeqCst) {
                return Err(astra_ffi::SyncTransportError::Failed);
            }
            if registry && proxy_registry_response.swap(false, Ordering::SeqCst) {
                return Ok(astra_ffi::SyncResponse {
                    status: 403,
                    body: b"<html>blocked</html>".to_vec(),
                });
            }
            Ok(response)
        }
    }));

    let directory = TempDir::new();
    let first = directory.store("first.sqlite");
    let second = directory.store("second.sqlite");
    let third = directory.store("third.sqlite");
    let protection = || NewProtection::Password {
        password: SecretBytes::from(b"correct horse battery".to_vec()),
        profile: PasswordProfile::Constrained,
    };
    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    let recovery = create(&first, protection());
    let recovery_text = || Some(SecretBytes::from(recovery.grouped().into_bytes()));
    let vault = first.vaults().unwrap()[0].id.clone();
    let entry = added(
        first
            .add_from_uri(
                vault.clone(),
                b"otpauth://hotp/Rotated?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"
                    .to_vec()
                    .into(),
                false,
            )
            .unwrap(),
    );
    first
        .turn_on_sync(server.to_owned(), None, transport.clone())
        .unwrap();
    for paired in [&second, &third] {
        let offer = pairing_offer(server.to_owned(), transport.clone()).unwrap();
        let scan = first
            .pairing_scan(offer.qr().unwrap(), transport.clone())
            .unwrap();
        let code = offer.pairing_code(transport.clone()).unwrap().unwrap();
        assert_eq!(
            first
                .pairing_scan_code(scan.clone(), transport.clone())
                .unwrap()
                .as_deref(),
            Some(code.as_str())
        );
        first
            .pairing_confirm(scan, code.clone(), password_credential(), transport.clone())
            .unwrap();
        pairing_accept(
            offer,
            code,
            transport.clone(),
            (*paired).clone(),
            protection(),
        )
        .unwrap();
        paired.lock();
        paired.unlock(password_credential()).unwrap();
        paired.sync_now(transport.clone()).unwrap();
    }
    first.sync_now(transport.clone()).unwrap();

    let devices = first.synced_devices(transport.clone()).unwrap();
    assert_eq!(devices.len(), 3);
    assert_eq!(
        devices.iter().filter(|device| device.this_device).count(),
        1
    );
    assert!(devices.iter().all(|device| device.enrolled_ms.is_some()));
    let this = |store: &AstraStore| {
        store
            .synced_devices(transport.clone())
            .unwrap()
            .into_iter()
            .find(|device| device.this_device)
            .unwrap()
            .device_id
    };
    let first_id = this(&first);
    let second_id = this(&second);
    let third_id = this(&third);
    assert_eq!(
        first
            .revoke_synced_device(
                first_id.clone(),
                password_credential(),
                None,
                password(),
                recovery_text(),
                transport.clone(),
            )
            .err(),
        Some(AstraError::NotFound)
    );
    assert_eq!(
        first
            .revoke_device(
                third_id.clone(),
                password_credential(),
                None,
                password(),
                recovery_text(),
            )
            .err(),
        Some(AstraError::NotAllowed)
    );

    let pre_revoke_backup = first
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    second
        .rename_vault(vault.clone(), "Edited before the key update".to_owned())
        .unwrap();
    first
        .revoke_synced_device(
            third_id.clone(),
            password_credential(),
            None,
            password(),
            None,
            transport.clone(),
        )
        .unwrap();
    let replacement = first.pending_new_recovery_key().unwrap().unwrap();
    assert!(
        first
            .preview_restore(
                pre_revoke_backup,
                BackupCredential::RecoveryKey {
                    recovery_key: replacement.grouped().into_bytes().into(),
                },
            )
            .is_err()
    );
    let post_revoke_backup = first
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    assert!(
        first
            .preview_restore(
                post_revoke_backup,
                BackupCredential::RecoveryKey {
                    recovery_key: replacement.grouped().into_bytes().into(),
                },
            )
            .is_ok()
    );
    first.finish_new_recovery_key(true).unwrap();
    assert_eq!(first.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(first.synced_devices(transport.clone()).unwrap().len(), 2);
    assert_eq!(
        third.sync_now(transport.clone()),
        Err(AstraError::DeviceRevoked)
    );
    assert_eq!(
        third.synced_devices(transport.clone()),
        Err(AstraError::DeviceRevoked)
    );
    assert_eq!(
        second.sync_now(transport.clone()),
        Err(AstraError::KeyUpdateRequired)
    );
    second
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    assert_eq!(second.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(
        second
            .current_code(vault.clone(), entry.clone())
            .unwrap()
            .code,
        "755224"
    );
    second.lock();
    second.unlock(password_credential()).unwrap();
    first.sync_now(transport.clone()).unwrap();
    assert_eq!(
        first.vaults().unwrap()[0].name,
        "Edited before the key update"
    );
    assert_eq!(
        first
            .current_code(vault.clone(), entry.clone())
            .unwrap()
            .code,
        "755224"
    );

    proxy_registry_response.store(true, Ordering::SeqCst);
    assert_eq!(
        first
            .revoke_synced_device(
                second_id.clone(),
                password_credential(),
                None,
                password(),
                Some(replacement.grouped().into_bytes().into()),
                lossy.clone(),
            )
            .err(),
        Some(AstraError::SyncHttp { status: 403 })
    );
    assert_eq!(
        first.rotation_status().unwrap(),
        RotationStatus::Unconfirmed {
            revoking_device_id: Some(second_id.clone())
        }
    );
    drop_registry_response.store(true, Ordering::SeqCst);
    assert_eq!(
        first.continue_rotation(None, password(), None, lossy.clone()),
        Err(AstraError::SyncTransport)
    );
    assert_eq!(
        first.rotation_status().unwrap(),
        RotationStatus::Unconfirmed {
            revoking_device_id: Some(second_id.clone())
        }
    );
    first.lock();
    first.unlock(password_credential()).unwrap();
    assert!(matches!(
        first.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));
    assert_eq!(
        first.sync_now(transport.clone()),
        Err(AstraError::RotationRequired)
    );
    first
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    assert_eq!(first.rotation_status().unwrap(), RotationStatus::Idle);
    assert!(first.pending_new_recovery_key().unwrap().is_some());
    first.finish_new_recovery_key(true).unwrap();
    let remaining = first.synced_devices(transport.clone()).unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].this_device);
    assert_ne!(remaining[0].device_id, first_id);
    assert_eq!(
        second.sync_now(transport.clone()),
        Err(AstraError::DeviceRevoked)
    );
    first.lock();
    first.unlock(password_credential()).unwrap();
    assert_eq!(first.current_code(vault, entry).unwrap().code, "755224");
    first.sync_now(transport).unwrap();
}

#[test]
#[ignore = "run through the Scala Cloud PostgreSQL integration suite"]
fn retries_a_revocation_after_another_device_pushes_through_scala_cloud() {
    use astra_ffi::{RotationStatus, SyncMethod, SyncTransport, pairing_accept, pairing_offer};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server = "https://sync.example.test/astra";
    let forward = Arc::new(scala_cloud(server));
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let forward = forward.clone();
        move |request| forward(request)
    }));
    let directory = TempDir::new();
    let first = directory.store("first.sqlite");
    let second = directory.store("second.sqlite");
    let third = directory.store("third.sqlite");
    let protection = || NewProtection::Password {
        password: SecretBytes::from(b"correct horse battery".to_vec()),
        profile: PasswordProfile::Constrained,
    };
    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    create(&first, protection());
    let vault = first.vaults().unwrap()[0].id.clone();
    first
        .turn_on_sync(server.to_owned(), None, transport.clone())
        .unwrap();
    for paired in [&second, &third] {
        let offer = pairing_offer(server.to_owned(), transport.clone()).unwrap();
        let scan = first
            .pairing_scan(offer.qr().unwrap(), transport.clone())
            .unwrap();
        let code = offer.pairing_code(transport.clone()).unwrap().unwrap();
        first
            .pairing_scan_code(scan.clone(), transport.clone())
            .unwrap();
        first
            .pairing_confirm(scan, code.clone(), password_credential(), transport.clone())
            .unwrap();
        pairing_accept(
            offer,
            code,
            transport.clone(),
            (*paired).clone(),
            protection(),
        )
        .unwrap();
        paired.lock();
        paired.unlock(password_credential()).unwrap();
        paired.sync_now(transport.clone()).unwrap();
    }
    first.sync_now(transport.clone()).unwrap();
    let this = |store: &AstraStore| {
        store
            .synced_devices(transport.clone())
            .unwrap()
            .into_iter()
            .find(|device| device.this_device)
            .unwrap()
            .device_id
    };
    let third_id = this(&third);

    let pusher = Arc::new(Mutex::new(third.clone()));
    let pushes = Arc::new(AtomicUsize::new(usize::MAX));
    let appends = Arc::new(AtomicUsize::new(0));
    let racing: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let (pusher, pushes, appends) = (pusher.clone(), pushes.clone(), appends.clone());
        let (transport, vault) = (transport.clone(), vault.clone());
        move |request: astra_ffi::SyncRequest| {
            if matches!(request.method, SyncMethod::Post) && request.url.contains("/v1/registry") {
                let pushed = appends.fetch_add(1, Ordering::SeqCst);
                if pushes.load(Ordering::SeqCst) > 0 {
                    pushes.fetch_sub(1, Ordering::SeqCst);
                    let pusher = pusher.lock().unwrap().clone();
                    pusher
                        .add_from_uri(vault.clone(), uri("Race", &pushed.to_string()), false)
                        .unwrap();
                    pusher.sync_now(transport.clone()).unwrap();
                }
            }
            forward(request)
        }
    }));

    assert_eq!(
        first.revoke_synced_device(
            third_id.clone(),
            password_credential(),
            None,
            password(),
            None,
            racing.clone(),
        ),
        Err(AstraError::SyncHeadMoved)
    );
    assert_eq!(appends.load(Ordering::SeqCst), 3);
    assert_eq!(first.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(first.synced_devices(transport.clone()).unwrap().len(), 3);
    third.sync_now(transport.clone()).unwrap();

    *pusher.lock().unwrap() = second.clone();
    pushes.store(1, Ordering::SeqCst);
    first
        .revoke_synced_device(
            third_id,
            password_credential(),
            None,
            password(),
            None,
            racing,
        )
        .unwrap();
    assert_eq!(appends.load(Ordering::SeqCst), 5);
    first.finish_new_recovery_key(true).unwrap();
    assert_eq!(first.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(first.synced_devices(transport.clone()).unwrap().len(), 2);
    assert_eq!(first.entries(vault.clone()).unwrap().len(), 4);
    assert_eq!(
        third.sync_now(transport.clone()),
        Err(AstraError::DeviceRevoked)
    );
    assert_eq!(
        second.sync_now(transport.clone()),
        Err(AstraError::KeyUpdateRequired)
    );
    second
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    second.sync_now(transport.clone()).unwrap();
    first.sync_now(transport).unwrap();
    assert_eq!(second.entries(vault).unwrap().len(), 4);
}

#[test]
#[ignore = "run through the Scala Cloud PostgreSQL integration suite"]
fn labels_devices_and_rotates_without_forks_through_scala_cloud() {
    use astra_ffi::{DeviceLabel, SyncMethod, SyncTransport, pairing_accept, pairing_offer};
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = "https://sync.example.test/astra";
    let forward = Arc::new(scala_cloud(server));
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let forward = forward.clone();
        move |request| forward(request)
    }));
    let swap_labels = Arc::new(AtomicBool::new(false));
    let swapping: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let forward = forward.clone();
        let swap_labels = swap_labels.clone();
        move |request: astra_ffi::SyncRequest| {
            let listing = matches!(request.method, SyncMethod::Get)
                && request.url.ends_with("/v1/devices?labels");
            let mut response = forward(request)?;
            if listing && swap_labels.load(Ordering::SeqCst) {
                let mut listed = astra_sync::DevicesResponse::from_cbor(&response.body).unwrap();
                let first = listed.devices[0].label.take();
                listed.devices[0].label = listed.devices[1].label.take();
                listed.devices[1].label = first;
                response.body = listed.to_cbor().unwrap();
            }
            Ok(response)
        }
    }));
    let label = |name: &str, platform: &str| DeviceLabel {
        name: name.to_owned(),
        platform: platform.to_owned(),
    };
    let names = |store: &AstraStore| {
        let mut names: Vec<(bool, Option<String>)> = store
            .synced_devices(transport.clone())
            .unwrap()
            .into_iter()
            .map(|device| (device.this_device, device.label.map(|label| label.name)))
            .collect();
        names.sort();
        names
    };

    let directory = TempDir::new();
    let first = directory.store("first.sqlite");
    let second = directory.store("second.sqlite");
    let third = directory.store("third.sqlite");
    let protection = || NewProtection::Password {
        password: SecretBytes::from(b"correct horse battery".to_vec()),
        profile: PasswordProfile::Constrained,
    };
    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    let original = create(&first, protection());
    let vault = first.vaults().unwrap()[0].id.clone();
    let entry = added(
        first
            .add_from_uri(
                vault.clone(),
                b"otpauth://hotp/Labelled?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"
                    .to_vec()
                    .into(),
                false,
            )
            .unwrap(),
    );
    assert_eq!(
        first.set_device_label(label("Test Laptop", "Linux"), transport.clone()),
        Err(AstraError::NotAllowed)
    );
    first
        .turn_on_sync(server.to_owned(), None, transport.clone())
        .unwrap();
    for paired in [&second, &third] {
        let offer = pairing_offer(server.to_owned(), transport.clone()).unwrap();
        let scan = first
            .pairing_scan(offer.qr().unwrap(), transport.clone())
            .unwrap();
        let code = offer.pairing_code(transport.clone()).unwrap().unwrap();
        assert_eq!(
            first
                .pairing_scan_code(scan.clone(), transport.clone())
                .unwrap()
                .as_deref(),
            Some(code.as_str())
        );
        first
            .pairing_confirm(scan, code.clone(), password_credential(), transport.clone())
            .unwrap();
        pairing_accept(
            offer,
            code,
            transport.clone(),
            (*paired).clone(),
            protection(),
        )
        .unwrap();
        paired.lock();
        paired.unlock(password_credential()).unwrap();
        paired.sync_now(transport.clone()).unwrap();
    }
    first.sync_now(transport.clone()).unwrap();

    assert_eq!(
        first.set_device_label(label("", "Linux"), transport.clone()),
        Err(AstraError::InvalidInput)
    );
    first
        .set_device_label(label("Test Laptop", "Linux"), transport.clone())
        .unwrap();
    second
        .set_device_label(label("Test Phone", "iOS"), transport.clone())
        .unwrap();
    third
        .set_device_label(label("Test Tablet", "iPadOS"), transport.clone())
        .unwrap();
    second
        .set_device_label(label("Renamed Phone", "iOS"), transport.clone())
        .unwrap();
    let listed = first.synced_devices(transport.clone()).unwrap();
    assert!(
        listed.iter().any(
            |device| device.label == Some(label("Renamed Phone", "iOS")) && !device.this_device
        )
    );
    assert_eq!(
        names(&first),
        vec![
            (false, Some("Renamed Phone".to_owned())),
            (false, Some("Test Tablet".to_owned())),
            (true, Some("Test Laptop".to_owned())),
        ]
    );

    swap_labels.store(true, Ordering::SeqCst);
    let swapped = first.synced_devices(swapping.clone()).unwrap();
    assert_eq!(
        swapped
            .iter()
            .filter(|device| device.label.is_none())
            .count(),
        2
    );
    swap_labels.store(false, Ordering::SeqCst);

    let third_id = third
        .synced_devices(transport.clone())
        .unwrap()
        .into_iter()
        .find(|device| device.this_device)
        .unwrap()
        .device_id;
    first
        .revoke_synced_device(
            third_id,
            password_credential(),
            None,
            password(),
            None,
            transport.clone(),
        )
        .unwrap();
    assert_eq!(
        names(&first),
        vec![
            (false, Some("Renamed Phone".to_owned())),
            (true, Some("Test Laptop".to_owned())),
        ]
    );
    assert_eq!(
        second.sync_now(transport.clone()),
        Err(AstraError::KeyUpdateRequired)
    );
    second
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    assert_eq!(
        names(&second),
        vec![
            (false, Some("Test Laptop".to_owned())),
            (true, Some("Renamed Phone".to_owned())),
        ]
    );

    first.finish_new_recovery_key(true).unwrap();
    let replacement = first.replace_recovery_key(password_credential()).unwrap();
    assert_eq!(
        first.confirm_recovery_key(None, password()),
        Err(AstraError::NotAllowed)
    );
    first
        .confirm_recovery_key_synced(None, password(), transport.clone())
        .unwrap();
    assert_eq!(
        second.sync_now(transport.clone()),
        Err(AstraError::KeyUpdateRequired)
    );
    second
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    second
        .rename_vault(
            vault.clone(),
            "Edited after the new Recovery Key".to_owned(),
        )
        .unwrap();
    second.sync_now(transport.clone()).unwrap();
    first.sync_now(transport.clone()).unwrap();
    assert_eq!(
        first.vaults().unwrap()[0].name,
        "Edited after the new Recovery Key"
    );
    assert_eq!(
        names(&first),
        vec![
            (false, Some("Renamed Phone".to_owned())),
            (true, Some("Test Laptop".to_owned())),
        ]
    );

    let leaked = || SecretBytes::from(b"an entirely new passphrase here".to_vec());
    assert_eq!(
        first.set_master_password(
            password_credential(),
            leaked(),
            PasswordProfile::Constrained,
            true,
            None,
            None,
        ),
        Err(AstraError::NotAllowed)
    );
    first
        .set_master_password_synced(
            password_credential(),
            leaked(),
            PasswordProfile::Constrained,
            true,
            None,
            None,
            transport.clone(),
        )
        .unwrap();
    second
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    second.sync_now(transport.clone()).unwrap();
    first.lock();
    assert!(first.unlock(password_credential()).is_err());
    first
        .unlock(Credential::Password {
            password: b"an entirely new passphrase here".to_vec().into(),
        })
        .unwrap();
    let recovery = |display: &RecoveryKeyDisplay| Credential::RecoveryKey {
        recovery_key: SecretBytes::from(display.grouped().into_bytes()),
    };
    assert!(first.replace_recovery_key(recovery(&original)).is_err());
    first.replace_recovery_key(recovery(&replacement)).unwrap();
    first.sync_now(transport.clone()).unwrap();
    assert_eq!(first.current_code(vault, entry).unwrap().code, "755224");
    assert_eq!(names(&first).len(), 2);
    assert!(names(&first).iter().all(|(_, name)| name.is_some()));
}

#[test]
#[ignore = "run through the Scala Cloud PostgreSQL integration suite"]
fn pairs_edited_vault_through_scala_cloud() {
    use astra_ffi::{SyncTransport, pairing_accept, pairing_offer};

    let server = "https://sync.example.test/astra";
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(scala_cloud(server)));

    let directory = TempDir::new();
    let sender = directory.store("sender.sqlite");
    let receiver = directory.store("receiver.sqlite");
    let protection = || NewProtection::Password {
        password: SecretBytes::from(b"correct horse battery".to_vec()),
        profile: PasswordProfile::Constrained,
    };
    let recovery = create(&sender, protection());
    let vault = sender.vaults().unwrap()[0].id.clone();
    let AddResult::Added { entry_id } = sender
        .add_from_uri(
            vault.clone(),
            b"otpauth://hotp/Moved?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"
                .to_vec()
                .into(),
            false,
        )
        .unwrap()
    else {
        panic!("synthetic entry was not added");
    };
    sender
        .rename_vault(vault.clone(), "Initially uploaded".to_owned())
        .unwrap();
    let new_password = || SecretBytes::from(b"replacement horse battery".to_vec());
    sender
        .set_master_password(
            password_credential(),
            new_password(),
            PasswordProfile::Constrained,
            true,
            Some(recovery.grouped().into_bytes().into()),
            None,
        )
        .unwrap();
    let sender_credential = || Credential::Password {
        password: new_password(),
    };
    sender
        .turn_on_sync(server.to_owned(), None, transport.clone())
        .unwrap();

    let offer = pairing_offer(server.to_owned(), transport.clone()).unwrap();
    let scan = sender
        .pairing_scan(offer.qr().unwrap(), transport.clone())
        .unwrap();
    let code = offer.pairing_code(transport.clone()).unwrap().unwrap();
    assert_eq!(
        sender
            .pairing_scan_code(scan.clone(), transport.clone())
            .unwrap()
            .as_deref(),
        Some(code.as_str())
    );
    sender
        .pairing_confirm(scan, code.clone(), sender_credential(), transport.clone())
        .unwrap();
    sender
        .rename_vault(vault.clone(), "Advanced after pairing".to_owned())
        .unwrap();
    sender.sync_now(transport.clone()).unwrap();
    let another = pairing_offer(server.to_owned(), transport.clone()).unwrap();
    let scan = sender
        .pairing_scan(another.qr().unwrap(), transport.clone())
        .unwrap();
    let another_code = another.pairing_code(transport.clone()).unwrap().unwrap();
    assert_eq!(
        sender
            .pairing_scan_code(scan.clone(), transport.clone())
            .unwrap()
            .as_deref(),
        Some(another_code.as_str())
    );
    sender
        .pairing_confirm(
            scan,
            another_code.clone(),
            sender_credential(),
            transport.clone(),
        )
        .unwrap();

    pairing_accept(
        offer,
        code,
        transport.clone(),
        receiver.clone(),
        protection(),
    )
    .unwrap();
    receiver.lock();
    receiver.unlock(password_credential()).unwrap();
    assert_eq!(receiver.vaults().unwrap()[0].name, "Advanced after pairing");
    assert_eq!(receiver.entries(vault.clone()).unwrap()[0].id, entry_id);
    assert_eq!(
        receiver.current_code(vault, entry_id).unwrap().code,
        "755224"
    );
    assert!(receiver.sync_status().unwrap().registered);
    receiver.sync_now(transport.clone()).unwrap();

    struct UnwritableAnchor;

    impl FreshnessAnchor for UnwritableAnchor {
        fn anchor_read(&self, _: String) -> Result<Option<AnchorPoint>, AnchorError> {
            Ok(None)
        }

        fn anchor_write(&self, _: String, _: u64, _: Vec<u8>) -> Result<(), AnchorError> {
            Err(AnchorError::Failed)
        }
    }

    let failed = directory.store("failed.sqlite");
    failed.bind_anchor(Arc::new(UnwritableAnchor)).unwrap();
    assert_eq!(
        pairing_accept(
            another,
            another_code,
            transport,
            failed.clone(),
            protection()
        ),
        Err(AstraError::Storage),
    );
    assert!(!failed.exists());
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 2);
}

#[test]
fn sync_server_info_and_existing_vault_link_enforce_binding_and_preserve_entries() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        AccountLinkResult, SyncMethod, SyncRequest, SyncResponse, SyncSignupMode, SyncTransport,
        SyncTransportError, sync_server_info,
    };
    use astra_sync::{
        AccountCreateResponse, AccountLinkOutcome, AccountLinkRequest, AccountLinkResponse,
        AccountLinkStatusResponse, CommitWriteResponse, HeadsResponse, RequestProof, ServerInfo,
        ServerLimits, ServerReceipt, SignupMode, SyncErrorBody, SyncErrorCode, WIRE_VERSION,
    };

    let dir = TempDir::new();
    let store = dir.store("link-existing.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let vault = store.vaults().unwrap()[0].id.clone();
    let added = store
        .add_from_uri(
            vault.clone(),
            SecretBytes::from(
                b"otpauth://totp/GitHub:mira?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".to_vec(),
            ),
            false,
        )
        .unwrap();
    let entry_id = match added {
        AddResult::Added { entry_id } => entry_id,
        _ => panic!("expected added"),
    };

    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x64; 32]));
    let connect_url = "https://portal.scala.gg/connect/astra".to_owned();
    let raw = astra_vault::VaultStore::unlock(
        &dir.0.join("link-existing.sqlite"),
        astra_vault::Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let codes_at = |store: &astra_vault::VaultStore| {
        let (local_vault, _) = store.vaults()[0];
        store
            .entries(local_vault)
            .unwrap()
            .into_iter()
            .map(|(item, entry)| (item, entry.code(1_700_000_000).unwrap()))
            .collect::<Vec<_>>()
    };
    let codes_before = codes_at(&raw);
    assert_eq!(codes_before.len(), 1);
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let device_id = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let mode = Arc::new(Mutex::new("unlinked"));
    let mode_cb = mode.clone();
    let pushed = Arc::new(Mutex::new(false));
    let pushed_cb = pushed.clone();
    let link_calls = Arc::new(Mutex::new(0usize));
    let link_calls_cb = link_calls.clone();
    let clock = Arc::new(Mutex::new(1_700_000_000_000u64));
    let clock_cb = clock.clone();
    let connect_cb = connect_url.clone();

    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            return Ok::<_, SyncTransportError>(SyncResponse {
                status: 200,
                body: ServerInfo {
                    pairing_commit_reveal: false,
                    account_delete: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Invite,
                    connect_url: Some(connect_cb.clone()),
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") {
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                [0x21; 16],
                1_700_000_000_000,
                head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let current_vaults = || {
            if *pushed_cb.lock().unwrap() {
                vec![astra_vault::ReceiptVault {
                    vault: vault_id,
                    seq: vault_seq,
                    hash: vault_hash,
                    counter: vault_counter,
                }]
            } else {
                Vec::new()
            }
        };
        let next_time = || {
            let mut now = clock_cb.lock().unwrap();
            *now += 1_000;
            *now
        };
        if request.url.ends_with("/v1/heads") {
            let vaults = current_vaults();
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                next_time(),
                head,
                vaults.clone(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: astra_sync::HeadRef {
                        seq: head.0,
                        hash: head.1,
                    },
                    vaults: vaults
                        .iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/vaults/") && request.url.ends_with("/commits") {
            *pushed_cb.lock().unwrap() = true;
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                next_time(),
                head,
                current_vaults(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: CommitWriteResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/account/link") {
            let current_mode = *mode_cb.lock().unwrap();
            if matches!(request.method, SyncMethod::Get) {
                if current_mode == "unsupported" {
                    return Ok(SyncResponse {
                        status: 403,
                        body: SyncErrorBody {
                            error: SyncErrorCode::Unsupported,
                            head: None,
                            retry_after: None,
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                let receipt = ServerReceipt::sign(
                    &server_key,
                    SYNC_SERVER,
                    account_id,
                    device_id,
                    *proof.jti(),
                    next_time(),
                    head,
                    current_vaults(),
                )
                .unwrap();
                return Ok(SyncResponse {
                    status: 200,
                    body: AccountLinkStatusResponse {
                        linked: current_mode == "linked",
                        receipt: receipt.to_cbor(),
                    }
                    .to_cbor()
                    .unwrap(),
                });
            }
            *link_calls_cb.lock().unwrap() += 1;
            let parsed = AccountLinkRequest::from_cbor(&request.body).unwrap();
            assert_eq!(parsed.token, b"link.token.ascii");
            match current_mode {
                "invalid-token" => {
                    return Ok(SyncResponse {
                        status: 403,
                        body: SyncErrorBody {
                            error: SyncErrorCode::LinkTokenInvalid,
                            head: None,
                            retry_after: None,
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                "already-linked-other" => {
                    return Ok(SyncResponse {
                        status: 409,
                        body: SyncErrorBody {
                            error: SyncErrorCode::AlreadyLinked,
                            head: None,
                            retry_after: None,
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                "unlinked" => {
                    *mode_cb.lock().unwrap() = "linked";
                    let receipt = ServerReceipt::sign(
                        &server_key,
                        SYNC_SERVER,
                        account_id,
                        device_id,
                        *proof.jti(),
                        next_time(),
                        head,
                        current_vaults(),
                    )
                    .unwrap();
                    return Ok(SyncResponse {
                        status: 200,
                        body: AccountLinkResponse {
                            linked: true,
                            status: AccountLinkOutcome::Linked,
                            receipt: receipt.to_cbor(),
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                "linked" => {
                    let receipt = ServerReceipt::sign(
                        &server_key,
                        SYNC_SERVER,
                        account_id,
                        device_id,
                        *proof.jti(),
                        next_time(),
                        head,
                        current_vaults(),
                    )
                    .unwrap();
                    return Ok(SyncResponse {
                        status: 200,
                        body: AccountLinkResponse {
                            linked: true,
                            status: AccountLinkOutcome::AlreadyLinked,
                            receipt: receipt.to_cbor(),
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                _ => unreachable!(),
            }
        }
        panic!("unexpected request {}", request.url);
    }));

    let info = sync_server_info(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
    assert_eq!(info.signup_mode, SyncSignupMode::Invite);
    assert_eq!(info.connect_url, Some(connect_url));

    store
        .turn_on_sync(
            SYNC_SERVER.to_owned(),
            Some(SecretBytes::from(b"invite-token".to_vec())),
            transport.clone(),
        )
        .unwrap();
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.account_id.len(), 32);

    assert!(!store.account_link_status(transport.clone()).unwrap());

    assert_eq!(
        store.link_account(
            "https://other.example/astra".to_owned(),
            status.account_id.clone(),
            SecretBytes::from(b"link.token.ascii".to_vec()),
            transport.clone(),
        ),
        Err(AstraError::NotAllowed)
    );
    assert_eq!(
        store.link_account(
            SYNC_SERVER.to_owned(),
            "00000000000000000000000000000000".to_owned(),
            SecretBytes::from(b"link.token.ascii".to_vec()),
            transport.clone(),
        ),
        Err(AstraError::NotAllowed)
    );
    assert_eq!(*link_calls.lock().unwrap(), 0);

    *mode.lock().unwrap() = "invalid-token";
    assert_eq!(
        store.link_account(
            SYNC_SERVER.to_owned(),
            status.account_id.clone(),
            SecretBytes::from(b"link.token.ascii".to_vec()),
            transport.clone(),
        ),
        Err(AstraError::LinkTokenInvalid)
    );

    *mode.lock().unwrap() = "already-linked-other";
    assert_eq!(
        store.link_account(
            SYNC_SERVER.to_owned(),
            status.account_id.clone(),
            SecretBytes::from(b"link.token.ascii".to_vec()),
            transport.clone(),
        ),
        Err(AstraError::AccountAlreadyLinked)
    );

    *mode.lock().unwrap() = "unsupported";
    assert_eq!(
        store.account_link_status(transport.clone()),
        Err(AstraError::Unsupported)
    );

    *mode.lock().unwrap() = "unlinked";
    assert_eq!(
        store
            .link_account(
                SYNC_SERVER.to_owned(),
                status.account_id.clone(),
                SecretBytes::from(b"link.token.ascii".to_vec()),
                transport.clone(),
            )
            .unwrap(),
        AccountLinkResult::Linked
    );
    assert!(store.account_link_status(transport.clone()).unwrap());
    assert_eq!(
        store
            .link_account(
                SYNC_SERVER.to_owned(),
                status.account_id,
                SecretBytes::from(b"link.token.ascii".to_vec()),
                transport.clone(),
            )
            .unwrap(),
        AccountLinkResult::AlreadyLinked
    );
    store.sync_now(transport).unwrap();
    assert!(*pushed.lock().unwrap());
    let entries = store.entries(vault).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, entry_id);
    let reopened = astra_vault::VaultStore::unlock(
        &dir.0.join("link-existing.sqlite"),
        astra_vault::Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    assert_eq!(codes_at(&reopened), codes_before);
}

#[test]
#[ignore = "run through the Scala Cloud PostgreSQL integration suite"]
fn syncs_large_imports_through_scala_cloud() {
    use astra_ffi::{
        SyncRequest, SyncTransport, SyncTransportError, pairing_accept, pairing_offer,
    };
    use astra_otp::{MAX_TEXT_LEN, OtpUri};
    use astra_vault::{Unlock, VaultStore};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let server = "https://sync.example.test/astra";
    let send = scala_cloud(server);
    let chunks_until_failure = Arc::new(AtomicUsize::new(usize::MAX));
    let snapshot_reads = Arc::new(AtomicUsize::new(0));
    let legacy_server = Arc::new(AtomicBool::new(false));
    let (failure, snapshots, legacy) = (
        chunks_until_failure.clone(),
        snapshot_reads.clone(),
        legacy_server.clone(),
    );
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/uploads") && legacy.load(Ordering::SeqCst) {
            return Ok(astra_ffi::SyncResponse {
                status: 404,
                body: Vec::new(),
            });
        }
        if request.url.contains("/uploads/")
            && failure
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_err()
        {
            failure.store(usize::MAX, Ordering::SeqCst);
            return Err(SyncTransportError::Failed);
        }
        if request.url.contains("/snapshot") {
            snapshots.fetch_add(1, Ordering::SeqCst);
        }
        send(request)
    }));

    let directory = TempDir::new();
    let sender = directory.store("sender.sqlite");
    let receiver = directory.store("receiver.sqlite");
    let protection = || NewProtection::Password {
        password: SecretBytes::from(b"correct horse battery".to_vec()),
        profile: PasswordProfile::Constrained,
    };
    create(&sender, protection());
    let vault = sender.vaults().unwrap()[0].id.clone();
    let import = |issuer: char| {
        sender.lock();
        let mut raw = VaultStore::unlock(
            &directory.0.join("sender.sqlite"),
            Unlock::Password(b"correct horse battery"),
        )
        .unwrap();
        let issuer = issuer.to_string().repeat(MAX_TEXT_LEN);
        let secret = "JBSWY3DPEHPK3PXP".repeat(12);
        let entries = (0..3_000)
            .map(|index| {
                let account = format!("{index:04}{}", "a".repeat(MAX_TEXT_LEN - 4));
                OtpUri::parse(&format!(
                    "otpauth://totp/{issuer}:{account}?secret={secret}"
                ))
                .unwrap()
            })
            .collect();
        let personal = raw.personal_vault();
        raw.import_entries(personal, entries, None, &mut |_, _| {})
            .unwrap();
        drop(raw);
        sender.unlock(password_credential()).unwrap();
    };

    import('i');
    sender
        .turn_on_sync(server.to_owned(), None, transport.clone())
        .unwrap();

    let offer = pairing_offer(server.to_owned(), transport.clone()).unwrap();
    let scan = sender
        .pairing_scan(offer.qr().unwrap(), transport.clone())
        .unwrap();
    let code = offer.pairing_code(transport.clone()).unwrap().unwrap();
    assert_eq!(
        sender
            .pairing_scan_code(scan.clone(), transport.clone())
            .unwrap()
            .as_deref(),
        Some(code.as_str())
    );
    sender
        .pairing_confirm(scan, code.clone(), password_credential(), transport.clone())
        .unwrap();
    pairing_accept(
        offer,
        code,
        transport.clone(),
        receiver.clone(),
        protection(),
    )
    .unwrap();
    receiver.lock();
    receiver.unlock(password_credential()).unwrap();
    assert_eq!(receiver.entries(vault.clone()).unwrap().len(), 3_000);
    receiver.sync_now(transport.clone()).unwrap();

    import('j');
    legacy_server.store(true, Ordering::SeqCst);
    assert_eq!(
        sender.sync_now(transport.clone()),
        Err(AstraError::SyncUploadTooLarge)
    );
    legacy_server.store(false, Ordering::SeqCst);
    chunks_until_failure.store(1, Ordering::SeqCst);
    assert_eq!(
        sender.sync_now(transport.clone()),
        Err(AstraError::SyncTransport)
    );
    receiver.sync_now(transport.clone()).unwrap();
    assert_eq!(receiver.entries(vault.clone()).unwrap().len(), 3_000);

    sender.lock();
    sender.unlock(password_credential()).unwrap();
    sender.sync_now(transport.clone()).unwrap();
    snapshot_reads.store(0, Ordering::SeqCst);
    receiver.sync_now(transport.clone()).unwrap();
    assert!(snapshot_reads.load(Ordering::SeqCst) > 1);
    assert_eq!(receiver.entries(vault.clone()).unwrap().len(), 6_000);
    receiver.lock();
    receiver.unlock(password_credential()).unwrap();
    assert_eq!(receiver.entries(vault).unwrap().len(), 6_000);
    assert!(
        sender.sync_status().unwrap().vaults[0]
            .last_synced_ms
            .is_some()
    );
}

#[test]
fn an_error_answer_to_a_rotation_append_never_discards_the_new_device_key() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        RotationStatus, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    };
    use astra_sync::{
        AccountCreateResponse, CommitWriteResponse, HeadsResponse, RequestProof, ServerInfo,
        ServerLimits, ServerReceipt, SignupMode, SyncErrorBody, SyncErrorCode, WIRE_VERSION,
    };
    use astra_vault::{Unlock, VaultStore};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Clone, Copy)]
    enum Fresh {
        Unavailable,
        Unknown,
        Landed((u64, [u8; 32])),
    }

    let dir = TempDir::new();
    let path = dir.0.join("rotation-answer.sqlite");
    let store = dir.store("rotation-answer.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x64; 32]));
    let raw = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let old_device = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let fresh = Arc::new(Mutex::new(Fresh::Unavailable));
    let old_head = Arc::new(Mutex::new(head));
    let appended = Arc::new(Mutex::new(None));
    let forged = Arc::new(Mutex::new(Vec::new()));
    let pages = Arc::new(Mutex::new(0usize));
    let (forged_cb, pages_cb) = (forged.clone(), pages.clone());
    let mailboxes = Arc::new(Mutex::new(Vec::new()));
    let (appended_cb, mailboxes_cb) = (appended.clone(), mailboxes.clone());
    let appends = Arc::new(Mutex::new(0usize));
    let pushed = Arc::new(Mutex::new(false));
    let clock = AtomicU64::new(1_700_000_001_000);
    let (fresh_cb, old_head_cb, appends_cb, pushed_cb) = (
        fresh.clone(),
        old_head.clone(),
        appends.clone(),
        pushed.clone(),
    );
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let unavailable = Ok::<_, SyncTransportError>(SyncResponse {
            status: 503,
            body: Vec::new(),
        });
        let time = clock.fetch_add(1, Ordering::SeqCst);
        let vaults = || {
            if *pushed_cb.lock().unwrap() {
                vec![astra_vault::ReceiptVault {
                    vault: vault_id,
                    seq: vault_seq,
                    hash: vault_hash,
                    counter: vault_counter,
                }]
            } else {
                Vec::new()
            }
        };
        if request.url.ends_with("/v1/info") {
            return Ok(SyncResponse {
                status: 200,
                body: ServerInfo {
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                    pairing_commit_reveal: false,
                    account_delete: false,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") {
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                old_device,
                [0x21; 16],
                time,
                head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let Some(proof) = request.proof.as_deref() else {
            return unavailable;
        };
        let proof = RequestProof::from_header(proof).unwrap();
        let heads = |registry: (u64, [u8; 32]), vaults: Vec<astra_vault::ReceiptVault>| {
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                registry,
                vaults.clone(),
            )
            .unwrap();
            Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: astra_sync::HeadRef {
                        seq: registry.0,
                        hash: registry.1,
                    },
                    vaults: vaults
                        .into_iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            })
        };
        let refused = |status: u16, error: SyncErrorCode| {
            Ok(SyncResponse {
                status,
                body: SyncErrorBody {
                    error,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap(),
            })
        };
        if request.url.ends_with("/v1/heads") {
            if proof.device() == old_device {
                return heads(*old_head_cb.lock().unwrap(), vaults());
            }
            return match *fresh_cb.lock().unwrap() {
                Fresh::Unavailable => unavailable,
                Fresh::Unknown => refused(401, SyncErrorCode::DeviceRevoked),
                Fresh::Landed(landed) => heads(
                    landed,
                    vaults()
                        .into_iter()
                        .map(|head| astra_vault::ReceiptVault { counter: 0, ..head })
                        .collect(),
                ),
            };
        }
        if request.url.contains("/v1/vaults/")
            && request.url.ends_with("/commits")
            && matches!(request.method, SyncMethod::Post)
        {
            *pushed_cb.lock().unwrap() = true;
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                head,
                vaults(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: CommitWriteResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            *appends_cb.lock().unwrap() += 1;
            let entries = astra_sync::RegistryAppendRequest::from_cbor(&request.body)
                .unwrap()
                .entries;
            let last: ciborium::Value =
                ciborium::from_reader(entries.last().unwrap().as_slice()).unwrap();
            let body = last
                .as_map()
                .unwrap()
                .iter()
                .find(|(key, _)| key.as_text() == Some("body"))
                .and_then(|(_, value)| value.as_bytes())
                .unwrap()
                .clone();
            *appended_cb.lock().unwrap() =
                Some((head.0 + entries.len() as u64, astra_crypto::sha256(&body)));
            *forged_cb.lock().unwrap() = entries.last().unwrap().clone();
            return refused(409, SyncErrorCode::HeadMoved);
        }
        if request.url.contains("/v1/registry?after=") && proof.device() != old_device {
            *pages_cb.lock().unwrap() += 1;
            return Ok(SyncResponse {
                status: 200,
                body: astra_sync::RegistryResponse {
                    entries: vec![forged_cb.lock().unwrap().clone(); 256],
                    receipt: None,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/mailboxes") {
            mailboxes_cb.lock().unwrap().push(proof.device());
        }
        unavailable
    }));
    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
        .unwrap();
    store.replace_recovery_key(password_credential()).unwrap();
    store.cancel_recovery_key_replacement().unwrap();
    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), transport.clone()),
        Err(AstraError::NoPendingRecoveryKey)
    );
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(*appends.lock().unwrap(), 0);

    let offline: Arc<dyn SyncTransport> = Arc::new(SyncCallback(|_: SyncRequest| {
        Ok(SyncResponse {
            status: 503,
            body: Vec::new(),
        })
    }));
    store.replace_recovery_key(password_credential()).unwrap();
    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), offline),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(*appends.lock().unwrap(), 0);
    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert_eq!(*appends.lock().unwrap(), 1);
    assert!(matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));
    let personal = store.vaults().unwrap()[0].id.clone();
    assert_eq!(
        store
            .add_from_uri(personal.clone(), uri("Late", "luna"), false)
            .err(),
        Some(AstraError::RotationRequired)
    );

    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), transport.clone()),
        Err(AstraError::NoPendingRecoveryKey)
    );

    assert_eq!(
        store.continue_rotation(None, None, None, transport.clone()),
        Err(AstraError::CredentialTooWeak)
    );
    assert_eq!(*appends.lock().unwrap(), 1);

    *fresh.lock().unwrap() = Fresh::Unknown;
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncHeadMoved)
    );
    assert_eq!(*appends.lock().unwrap(), 2);
    assert!(matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));

    *old_head.lock().unwrap() = (head.0 - 1, [0x99; 32]);
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncIntegrity)
    );
    assert!(matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));

    *old_head.lock().unwrap() = (head.0 + 1, [0x77; 32]);
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert!(matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));

    *old_head.lock().unwrap() = head;
    *fresh.lock().unwrap() = Fresh::Unavailable;
    let landed = appended.lock().unwrap().unwrap();
    assert!(mailboxes.lock().unwrap().is_empty());

    *fresh.lock().unwrap() = Fresh::Landed((landed.0 + 1_000_000, [0x55; 32]));
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncIntegrity)
    );
    assert_eq!(*pages.lock().unwrap(), 1);
    assert!(matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));

    *fresh.lock().unwrap() = Fresh::Landed(landed);
    let landed_result = store.continue_rotation(None, password(), None, transport.clone());
    assert_eq!(landed_result, Err(AstraError::SyncHttp { status: 503 }));
    assert!(!matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));
    let mailboxes = mailboxes.lock().unwrap();
    assert!(!mailboxes.is_empty());
    assert!(mailboxes.iter().all(|device| *device != old_device));
}

#[test]
fn a_rotation_refused_after_a_peer_push_is_dropped_only_when_signed_heads_prove_it_never_landed() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        RotationStatus, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    };
    use astra_sync::{
        AccountCreateResponse, CommitWriteResponse, HeadsResponse, RequestProof, ServerInfo,
        ServerLimits, ServerReceipt, SignupMode, SyncErrorBody, SyncErrorCode, VaultPin,
        WIRE_VERSION, append_vault_heads_digest,
    };
    use astra_vault::{ReceiptVault, Unlock, VaultStore};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    let dir = TempDir::new();
    let path = dir.0.join("rotation-race.sqlite");
    let store = dir.store("rotation-race.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x65; 32]));
    let raw = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let old_device = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let pushed = Arc::new(AtomicBool::new(false));
    let peer_pushed = Arc::new(AtomicBool::new(false));
    let fresh_known = Arc::new(AtomicBool::new(false));
    let appends = Arc::new(AtomicUsize::new(0));
    let append_url = Arc::new(Mutex::new(String::new()));
    let clock = AtomicU64::new(1_700_000_001_000);
    let (pushed_cb, peer_cb, fresh_cb, appends_cb, url_cb) = (
        pushed.clone(),
        peer_pushed.clone(),
        fresh_known.clone(),
        appends.clone(),
        append_url.clone(),
    );
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let time = clock.fetch_add(1, Ordering::SeqCst);
        let unavailable = Ok::<_, SyncTransportError>(SyncResponse {
            status: 503,
            body: Vec::new(),
        });
        let vaults = || match (
            pushed_cb.load(Ordering::SeqCst),
            peer_cb.load(Ordering::SeqCst),
        ) {
            (false, _) => Vec::new(),
            (true, false) => vec![ReceiptVault {
                vault: vault_id,
                seq: vault_seq,
                hash: vault_hash,
                counter: vault_counter,
            }],
            (true, true) => vec![ReceiptVault {
                vault: vault_id,
                seq: vault_seq + 1,
                hash: [0x55; 32],
                counter: vault_counter,
            }],
        };
        if request.url.ends_with("/v1/info") {
            return Ok(SyncResponse {
                status: 200,
                body: ServerInfo {
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                    pairing_commit_reveal: false,
                    account_delete: false,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let receipt = |device, jti, vaults| {
            ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device,
                jti,
                time,
                head,
                vaults,
            )
            .unwrap()
            .to_cbor()
        };
        if request.url.ends_with("/v1/accounts") {
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt(old_device, [0x21; 16], Vec::new()),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let Some(proof) = request.proof.as_deref() else {
            return unavailable;
        };
        let proof = RequestProof::from_header(proof).unwrap();
        if request.url.ends_with("/v1/heads") {
            if proof.device() != old_device && !fresh_cb.load(Ordering::SeqCst) {
                return unavailable;
            }
            if proof.device() != old_device {
                return Ok(SyncResponse {
                    status: 401,
                    body: SyncErrorBody {
                        error: SyncErrorCode::DeviceRevoked,
                        head: None,
                        retry_after: None,
                    }
                    .to_cbor()
                    .unwrap(),
                });
            }
            let served = vaults();
            return Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: astra_sync::HeadRef {
                        seq: head.0,
                        hash: head.1,
                    },
                    vaults: served
                        .iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt(proof.device(), *proof.jti(), served.clone()),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/vaults/")
            && request.url.ends_with("/commits")
            && matches!(request.method, SyncMethod::Post)
        {
            pushed_cb.store(true, Ordering::SeqCst);
            return Ok(SyncResponse {
                status: 200,
                body: CommitWriteResponse {
                    receipt: receipt(proof.device(), *proof.jti(), vaults()),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            appends_cb.fetch_add(1, Ordering::SeqCst);
            *url_cb.lock().unwrap() = request.url.clone();
            return Ok(SyncResponse {
                status: 409,
                body: SyncErrorBody {
                    error: SyncErrorCode::HeadMoved,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        unavailable
    }));
    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
        .unwrap();
    assert!(pushed.load(Ordering::SeqCst));
    store.replace_recovery_key(password_credential()).unwrap();
    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    let pinned = append_vault_heads_digest(
        account_id,
        &[VaultPin {
            vault: vault_id,
            seq: vault_seq,
            hash: vault_hash,
        }],
    );
    assert_eq!(
        *append_url.lock().unwrap(),
        format!(
            "{SYNC_SERVER}/v1/registry?vaults={}",
            data_encoding::HEXLOWER.encode(&pinned)
        )
    );
    let unconfirmed = || {
        matches!(
            store.rotation_status().unwrap(),
            RotationStatus::Unconfirmed { .. }
        )
    };
    assert!(unconfirmed());

    fresh_known.store(true, Ordering::SeqCst);
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncHeadMoved)
    );
    assert!(unconfirmed());

    peer_pushed.store(true, Ordering::SeqCst);
    fresh_known.store(false, Ordering::SeqCst);
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert!(unconfirmed());

    fresh_known.store(true, Ordering::SeqCst);
    assert_eq!(
        store.continue_rotation(None, password(), None, transport.clone()),
        Err(AstraError::SyncHeadMoved)
    );
    assert_eq!(appends.load(Ordering::SeqCst), 4);
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Idle);
}

#[test]
fn a_lost_answer_to_the_pairing_append_resumes_on_the_next_confirm() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError, pairing_offer,
    };
    use astra_sync::{
        AccountCreateResponse, CommitWriteResponse, HeadsResponse, MailboxCreateRequest,
        MailboxCreateResponse, MailboxKind, MailboxReadResponse, RegistryAppendResponse,
        RequestProof, ServerInfo, ServerLimits, ServerReceipt, SignupMode, WIRE_VERSION,
    };
    use astra_vault::{Unlock, VaultStore};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let dir = TempDir::new();
    let path = dir.0.join("pairing-answer.sqlite");
    let store = dir.store("pairing-answer.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x64; 32]));
    let raw = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let device = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let registry = Arc::new(Mutex::new(head));
    let appends = Arc::new(Mutex::new(0usize));
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let lose_answer = Arc::new(AtomicBool::new(true));
    let (registry_cb, appends_cb, delivered_cb, lose_cb) = (
        registry.clone(),
        appends.clone(),
        delivered.clone(),
        lose_answer.clone(),
    );
    let pushed = Mutex::new(false);
    let challenge = Mutex::new(None);
    let reveal = Mutex::new(None);
    let clock = AtomicU64::new(1_700_000_001_000);
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let time = clock.fetch_add(1, Ordering::SeqCst);
        let ok =
            |status: u16, body: Vec<u8>| Ok::<_, SyncTransportError>(SyncResponse { status, body });
        if request.url.ends_with("/v1/info") {
            return ok(
                200,
                ServerInfo {
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                    pairing_commit_reveal: true,
                    account_delete: false,
                }
                .to_cbor()
                .unwrap(),
            );
        }
        if request.url.contains("/v1/pairing/reveals/") {
            return match request.method {
                SyncMethod::Post => {
                    *reveal.lock().unwrap() = Some(request.body);
                    ok(204, Vec::new())
                }
                _ => ok(200, reveal.lock().unwrap().clone().unwrap()),
            };
        }
        if request.url.contains("/v1/mailboxes/") {
            let blob = challenge.lock().unwrap().clone().unwrap();
            return ok(200, MailboxReadResponse { blob }.to_cbor().unwrap());
        }
        if request.url.ends_with("/v1/accounts") {
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device,
                [0x21; 16],
                time,
                head,
                Vec::new(),
            )
            .unwrap();
            return ok(
                201,
                AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            );
        }
        let vaults = || {
            if *pushed.lock().unwrap() {
                vec![astra_vault::ReceiptVault {
                    vault: vault_id,
                    seq: vault_seq,
                    hash: vault_hash,
                    counter: vault_counter,
                }]
            } else {
                Vec::new()
            }
        };
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let receipt = |vaults: Vec<astra_vault::ReceiptVault>| {
            ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                *registry_cb.lock().unwrap(),
                vaults,
            )
            .unwrap()
            .to_cbor()
        };
        if request.url.ends_with("/commits") && matches!(request.method, SyncMethod::Post) {
            *pushed.lock().unwrap() = true;
            return ok(
                200,
                CommitWriteResponse {
                    receipt: receipt(vaults()),
                }
                .to_cbor()
                .unwrap(),
            );
        }
        if request.url.ends_with("/v1/heads") {
            let (seq, hash) = *registry_cb.lock().unwrap();
            return ok(
                200,
                HeadsResponse {
                    registry: astra_sync::HeadRef { seq, hash },
                    vaults: vaults()
                        .into_iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt(vaults()),
                }
                .to_cbor()
                .unwrap(),
            );
        }
        if request.url.ends_with("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            *appends_cb.lock().unwrap() += 1;
            let entries = astra_sync::RegistryAppendRequest::from_cbor(&request.body)
                .unwrap()
                .entries;
            let last: ciborium::Value =
                ciborium::from_reader(entries.last().unwrap().as_slice()).unwrap();
            let body = last
                .as_map()
                .unwrap()
                .iter()
                .find(|(key, _)| key.as_text() == Some("body"))
                .and_then(|(_, value)| value.as_bytes())
                .unwrap()
                .clone();
            let mut registry = registry_cb.lock().unwrap();
            *registry = (registry.0 + 1, astra_crypto::sha256(&body));
            drop(registry);
            if lose_cb.swap(false, Ordering::SeqCst) {
                return Err(SyncTransportError::Failed);
            }
            return ok(
                201,
                RegistryAppendResponse {
                    receipt: receipt(vaults()),
                }
                .to_cbor()
                .unwrap(),
            );
        }
        if request.url.ends_with("/v1/mailboxes") {
            let mailbox = MailboxCreateRequest::from_cbor(&request.body).unwrap();
            let id = match mailbox.kind {
                MailboxKind::PairingChallenge { id, .. } => {
                    *challenge.lock().unwrap() = Some(mailbox.blob);
                    id
                }
                MailboxKind::Pairing { id, .. } => {
                    delivered_cb.lock().unwrap().push(id);
                    id
                }
                _ => panic!("unexpected mailbox"),
            };
            let expires_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 300_000;
            return ok(
                201,
                MailboxCreateResponse {
                    id,
                    expires_at: Some(expires_at),
                }
                .to_cbor(),
            );
        }
        ok(503, Vec::new())
    }));

    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
        .unwrap();
    let offer = pairing_offer(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
    let scan = store
        .pairing_scan(offer.qr().unwrap(), transport.clone())
        .unwrap();
    let code = offer.pairing_code(transport.clone()).unwrap().unwrap();
    assert_eq!(
        store
            .pairing_scan_code(scan.clone(), transport.clone())
            .unwrap()
            .as_deref(),
        Some(code.as_str())
    );
    assert_eq!(
        store.pairing_confirm(
            scan.clone(),
            code.clone(),
            password_credential(),
            transport.clone()
        ),
        Err(AstraError::PairingIncomplete)
    );
    assert_eq!(*appends.lock().unwrap(), 1);
    assert_eq!(registry.lock().unwrap().0, head.0 + 1);
    assert!(delivered.lock().unwrap().is_empty());

    store
        .pairing_confirm(scan, code, password_credential(), transport.clone())
        .unwrap();
    assert_eq!(*appends.lock().unwrap(), 1);
    assert_eq!(registry.lock().unwrap().0, head.0 + 1);
    assert_eq!(delivered.lock().unwrap().len(), 1);
    store.sync_now(transport).unwrap();
}

#[test]
fn a_landed_rotation_confirms_when_the_registry_head_moves_past_it() {
    use astra_crypto::{SealingKey, SigningKey, SymmetricKey};
    use astra_ffi::{
        RotationStatus, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    };
    use astra_sync::{
        AccountCreateResponse, CommitWriteRequest, CommitWriteResponse, HeadsResponse,
        RegistryAppendRequest, RegistryResponse, RequestProof, ServerInfo, ServerLimits,
        ServerReceipt, SignupMode, SyncErrorBody, SyncErrorCode, WIRE_VERSION,
    };
    use astra_vault::{DeviceId, RotationPassword, Unlock, VaultStore};
    use std::sync::atomic::{AtomicU64, Ordering};

    let dir = TempDir::new();
    let path = dir.0.join("rotation-moved.sqlite");
    let store = dir.store("rotation-moved.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x65; 32]));
    let raw = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let old_device = staged.device();
    let base_entries = staged.registry_entries().to_vec();
    let vault_id = staged.vault_ids().next().unwrap();
    let (init_vault_seq, init_vault_hash, _) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let entry_head = |entries: &[Vec<u8>]| -> (u64, [u8; 32]) {
        let last: ciborium::Value =
            ciborium::from_reader(entries.last().unwrap().as_slice()).unwrap();
        let body = last
            .as_map()
            .unwrap()
            .iter()
            .find(|(key, _)| key.as_text() == Some("body"))
            .and_then(|(_, value)| value.as_bytes())
            .unwrap()
            .clone();
        ((entries.len() - 1) as u64, astra_crypto::sha256(&body))
    };

    struct ServerState {
        entries: Vec<Vec<u8>>,
        vault_head: Option<(u64, [u8; 32], u64)>,
        old_revoked: bool,
        block_fresh_heads: bool,
        mailboxes: Vec<DeviceId>,
    }

    let state = Arc::new(Mutex::new(ServerState {
        entries: base_entries,
        vault_head: None,
        old_revoked: false,
        block_fresh_heads: true,
        mailboxes: Vec::new(),
    }));
    let clock = Arc::new(AtomicU64::new(1_700_000_002_000));
    let clock_cb = clock.clone();
    let state_cb = state.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let time = clock_cb.fetch_add(1, Ordering::SeqCst);
        let refused = |status: u16, error: SyncErrorCode| {
            Ok::<_, SyncTransportError>(SyncResponse {
                status,
                body: SyncErrorBody {
                    error,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap(),
            })
        };
        if request.url.ends_with("/v1/info") {
            return Ok(SyncResponse {
                status: 200,
                body: ServerInfo {
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                    pairing_commit_reveal: false,
                    account_delete: false,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") {
            let guard = state_cb.lock().unwrap();
            let head = entry_head(&guard.entries);
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                old_device,
                [0x22; 16],
                time,
                head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let mut guard = state_cb.lock().unwrap();
        if guard.old_revoked && proof.device() == old_device {
            return refused(401, SyncErrorCode::DeviceRevoked);
        }
        let head = entry_head(&guard.entries);
        let vaults = |vault_head: Option<(u64, [u8; 32], u64)>, device: DeviceId| {
            vault_head
                .map(|(seq, hash, counter)| {
                    vec![astra_vault::ReceiptVault {
                        vault: vault_id,
                        seq,
                        hash,
                        counter: if device == old_device || seq > init_vault_seq {
                            counter
                        } else {
                            0
                        },
                    }]
                })
                .unwrap_or_default()
        };
        if request.url.ends_with("/v1/heads") {
            if proof.device() != old_device && guard.block_fresh_heads {
                return Ok(SyncResponse {
                    status: 503,
                    body: Vec::new(),
                });
            }
            let vault_list = vaults(guard.vault_head, proof.device());
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                head,
                vault_list.clone(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: astra_sync::HeadRef {
                        seq: head.0,
                        hash: head.1,
                    },
                    vaults: vault_list
                        .into_iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry?after=") && matches!(request.method, SyncMethod::Get)
        {
            let after: usize = request.url.split("after=").nth(1).unwrap().parse().unwrap();
            let entries = guard.entries.get(after + 1..).unwrap_or(&[]).to_vec();
            let vault_list = vaults(guard.vault_head, proof.device());
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                head,
                vault_list,
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: RegistryResponse {
                    entries,
                    receipt: Some(receipt.to_cbor()),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            let appended = RegistryAppendRequest::from_cbor(&request.body)
                .unwrap()
                .entries;
            guard.entries.extend(appended);
            guard.old_revoked = true;
            return refused(409, SyncErrorCode::HeadMoved);
        }
        if request.url.contains("/v1/vaults/")
            && request.url.ends_with("/commits")
            && matches!(request.method, SyncMethod::Post)
        {
            let write = CommitWriteRequest::from_cbor(&request.body).unwrap();
            let raw_commit = &write.commit;
            let commit_val: ciborium::Value = ciborium::from_reader(raw_commit.as_slice()).unwrap();
            let body_bytes = commit_val
                .as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("body"))
                .and_then(|(_, v)| v.as_bytes())
                .unwrap()
                .clone();
            let hash = astra_crypto::sha256(&body_bytes);
            let body_val: ciborium::Value = ciborium::from_reader(body_bytes.as_slice()).unwrap();
            let body_map = body_val.as_map().unwrap();
            let field_u64 = |name: &str| {
                body_map
                    .iter()
                    .find(|(k, _)| k.as_text() == Some(name))
                    .and_then(|(_, v)| v.as_integer())
                    .map(|i| u64::try_from(i128::from(i)).unwrap())
                    .unwrap()
            };
            let seq = field_u64("seq");
            let counter = field_u64("counter");
            guard.vault_head = Some((seq, hash, counter));
            let vault_list = vaults(guard.vault_head, proof.device());
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                head,
                vault_list,
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: CommitWriteResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/mailboxes") && matches!(request.method, SyncMethod::Post) {
            guard.mailboxes.push(proof.device());
            return Ok(SyncResponse {
                status: 201,
                body: Vec::new(),
            });
        }
        Ok(SyncResponse {
            status: 503,
            body: Vec::new(),
        })
    }));

    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
        .unwrap();
    store.replace_recovery_key(password_credential()).unwrap();
    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert!(matches!(
        store.rotation_status().unwrap(),
        RotationStatus::Unconfirmed { .. }
    ));

    let peer_path = dir.0.join("peer.sqlite");
    std::fs::copy(&path, &peer_path).unwrap();
    let mut peer =
        VaultStore::unlock(&peer_path, Unlock::Password(b"correct horse battery")).unwrap();
    let outgoing = peer.outgoing_rotation().unwrap().unwrap();
    let fresh_device = peer.outgoing_signer().unwrap().device();
    let peer_server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x65; 32]));
    let peer_receipt = ServerReceipt::sign(
        &peer_server_key,
        SYNC_SERVER,
        account_id,
        fresh_device,
        [0x33; 16],
        clock.fetch_add(1, Ordering::SeqCst),
        outgoing.head,
        vec![astra_vault::ReceiptVault {
            vault: vault_id,
            seq: init_vault_seq,
            hash: init_vault_hash,
            counter: 0,
        }],
    )
    .unwrap();
    peer.install_outgoing(
        None,
        Some(RotationPassword::Current(b"correct horse battery")),
        &peer_receipt.to_cbor(),
    )
    .unwrap();
    let mut peer_state = peer.sync_checkpoint().unwrap();
    let third_device = DeviceId([0x77; 16]);
    let third_signing = SigningKey::generate().unwrap();
    let third_sealing = SealingKey::from_seed(&SymmetricKey::from_bytes([0x88; 32])).unwrap();
    peer.prepare_pairing(
        &mut peer_state,
        third_device,
        third_signing.verifying_key(),
        third_sealing.public_key(),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let moved_entry = peer_state.registry_entries().last().unwrap().clone();
    drop(peer);

    {
        let mut guard = state.lock().unwrap();
        guard.entries.push(moved_entry);
        guard.block_fresh_heads = false;
    }

    store
        .continue_rotation(None, password(), None, transport.clone())
        .unwrap();
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Idle);
    let mailboxes = state.lock().unwrap().mailboxes.clone();
    assert!(!mailboxes.is_empty());
    assert!(mailboxes.iter().all(|device| *device == fresh_device));

    store.lock();
    let reopened = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    assert_eq!(reopened.device_id(), fresh_device);
    assert!(reopened.registry_devices().contains(&third_device));
}

#[test]
fn an_installed_rotation_holds_vault_changes_until_its_rekey_commit_is_pushed() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        RotationStatus, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    };
    use astra_sync::{
        AccountCreateResponse, CommitWriteRequest, CommitWriteResponse, HeadsResponse,
        RegistryAppendRequest, RegistryResponse, RequestProof, ServerInfo, ServerLimits,
        ServerReceipt, SignupMode, SyncErrorBody, SyncErrorCode, WIRE_VERSION,
    };
    use astra_vault::{DeviceId, Unlock, VaultStore};
    use std::sync::atomic::{AtomicU64, Ordering};

    let dir = TempDir::new();
    let path = dir.0.join("rotation-rekey.sqlite");
    let store = dir.store("rotation-rekey.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    let hotp = added(
        store
            .add_from_uri(
                personal.clone(),
                SecretBytes::from(
                    b"otpauth://hotp/Bank:luna?secret=JBSWY3DPEHPK3PXP&counter=0&issuer=Bank"
                        .to_vec(),
                ),
                false,
            )
            .unwrap(),
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x66; 32]));
    let raw = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let old_device = staged.device();
    let base_entries = staged.registry_entries().to_vec();
    let vault_id = staged.vault_ids().next().unwrap();
    let (init_vault_seq, _, _) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let entry_head = |entries: &[Vec<u8>]| -> (u64, [u8; 32]) {
        let last: ciborium::Value =
            ciborium::from_reader(entries.last().unwrap().as_slice()).unwrap();
        let body = last
            .as_map()
            .unwrap()
            .iter()
            .find(|(key, _)| key.as_text() == Some("body"))
            .and_then(|(_, value)| value.as_bytes())
            .unwrap()
            .clone();
        ((entries.len() - 1) as u64, astra_crypto::sha256(&body))
    };

    struct ServerState {
        entries: Vec<Vec<u8>>,
        vault_head: Option<(u64, [u8; 32], u64)>,
        old_revoked: bool,
        mailbox_down: bool,
        commits_down: bool,
        mailboxes: Vec<DeviceId>,
    }

    let state = Arc::new(Mutex::new(ServerState {
        entries: base_entries,
        vault_head: None,
        old_revoked: false,
        mailbox_down: true,
        commits_down: false,
        mailboxes: Vec::new(),
    }));
    let clock = AtomicU64::new(1_700_000_003_000);
    let state_cb = state.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let time = clock.fetch_add(1, Ordering::SeqCst);
        let unavailable = Ok::<_, SyncTransportError>(SyncResponse {
            status: 503,
            body: Vec::new(),
        });
        if request.url.ends_with("/v1/info") {
            return Ok(SyncResponse {
                status: 200,
                body: ServerInfo {
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                    pairing_commit_reveal: false,
                    account_delete: false,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let mut guard = state_cb.lock().unwrap();
        let head = entry_head(&guard.entries);
        if request.url.ends_with("/v1/accounts") {
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                old_device,
                [0x23; 16],
                time,
                head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        if guard.old_revoked && proof.device() == old_device {
            return Ok(SyncResponse {
                status: 401,
                body: SyncErrorBody {
                    error: SyncErrorCode::DeviceRevoked,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let vault_list = |vault_head: Option<(u64, [u8; 32], u64)>| {
            vault_head
                .map(|(seq, hash, counter)| {
                    vec![astra_vault::ReceiptVault {
                        vault: vault_id,
                        seq,
                        hash,
                        counter: if proof.device() == old_device || seq > init_vault_seq {
                            counter
                        } else {
                            0
                        },
                    }]
                })
                .unwrap_or_default()
        };
        let signed = |vaults: Vec<astra_vault::ReceiptVault>| {
            ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                proof.device(),
                *proof.jti(),
                time,
                head,
                vaults,
            )
            .unwrap()
            .to_cbor()
        };
        if request.url.ends_with("/v1/heads") {
            let vaults = vault_list(guard.vault_head);
            return Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: astra_sync::HeadRef {
                        seq: head.0,
                        hash: head.1,
                    },
                    vaults: vaults
                        .iter()
                        .map(|v| astra_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: signed(vaults),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry?after=") && matches!(request.method, SyncMethod::Get)
        {
            let after: usize = request.url.split("after=").nth(1).unwrap().parse().unwrap();
            let entries = guard.entries.get(after + 1..).unwrap_or(&[]).to_vec();
            return Ok(SyncResponse {
                status: 200,
                body: RegistryResponse {
                    entries,
                    receipt: Some(signed(vault_list(guard.vault_head))),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            let appended = RegistryAppendRequest::from_cbor(&request.body)
                .unwrap()
                .entries;
            guard.entries.extend(appended);
            guard.old_revoked = true;
            return Ok(SyncResponse {
                status: 409,
                body: SyncErrorBody {
                    error: SyncErrorCode::HeadMoved,
                    head: None,
                    retry_after: None,
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/vaults/")
            && request.url.ends_with("/commits")
            && matches!(request.method, SyncMethod::Post)
        {
            if guard.commits_down {
                return unavailable;
            }
            let write = CommitWriteRequest::from_cbor(&request.body).unwrap();
            let commit: ciborium::Value = ciborium::from_reader(write.commit.as_slice()).unwrap();
            let body_bytes = commit
                .as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("body"))
                .and_then(|(_, v)| v.as_bytes())
                .unwrap()
                .clone();
            let body: ciborium::Value = ciborium::from_reader(body_bytes.as_slice()).unwrap();
            let field = |name: &str| {
                body.as_map()
                    .unwrap()
                    .iter()
                    .find(|(k, _)| k.as_text() == Some(name))
                    .and_then(|(_, v)| v.as_integer())
                    .map(|i| u64::try_from(i128::from(i)).unwrap())
                    .unwrap()
            };
            guard.vault_head = Some((
                field("seq"),
                astra_crypto::sha256(&body_bytes),
                field("counter"),
            ));
            return Ok(SyncResponse {
                status: 200,
                body: CommitWriteResponse {
                    receipt: signed(vault_list(guard.vault_head)),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/mailboxes")
            && matches!(request.method, SyncMethod::Post)
            && !guard.mailbox_down
        {
            guard.mailboxes.push(proof.device());
            return Ok(SyncResponse {
                status: 201,
                body: Vec::new(),
            });
        }
        unavailable
    }));

    let password = || Some(SecretBytes::from(b"correct horse battery".to_vec()));
    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
        .unwrap();
    let acknowledged = state.lock().unwrap().vault_head.unwrap().0;
    store.replace_recovery_key(password_credential()).unwrap();
    assert_eq!(
        store.confirm_recovery_key_synced(None, password(), transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Delivering);
    assert_eq!(
        store
            .add_from_uri(personal.clone(), uri("Late", "luna"), false)
            .err(),
        Some(AstraError::RotationRequired)
    );
    assert_eq!(
        store.next_code(personal.clone(), hotp.clone()).err(),
        Some(AstraError::RotationRequired)
    );

    store.lock();
    store.unlock(password_credential()).unwrap();
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Delivering);
    assert_eq!(
        store
            .add_from_uri(personal.clone(), uri("Late", "luna"), false)
            .err(),
        Some(AstraError::RotationRequired)
    );

    {
        let mut guard = state.lock().unwrap();
        guard.mailbox_down = false;
        guard.commits_down = true;
    }
    assert_eq!(
        store.continue_rotation(None, None, None, transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert!(!state.lock().unwrap().mailboxes.is_empty());
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Delivering);
    assert_eq!(
        store
            .add_from_uri(personal.clone(), uri("Late", "luna"), false)
            .err(),
        Some(AstraError::RotationRequired)
    );

    state.lock().unwrap().commits_down = false;
    store
        .continue_rotation(None, None, None, transport.clone())
        .unwrap();
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Idle);
    assert_eq!(
        state.lock().unwrap().vault_head.unwrap().0,
        acknowledged + 1
    );
    added(
        store
            .add_from_uri(personal.clone(), uri("Late", "luna"), false)
            .unwrap(),
    );
    store.next_code(personal, hotp).unwrap();
    store.sync_now(transport).unwrap();
    assert_eq!(
        state.lock().unwrap().vault_head.unwrap().0,
        acknowledged + 2
    );
}

#[test]
fn reads_and_reunlock_succeed_while_sync_is_in_flight() {
    use astra_crypto::SigningKey;
    use astra_ffi::{
        RotationStatus, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    };
    use astra_sync::{AccountCreateResponse, ServerInfo, ServerLimits, ServerReceipt, SignupMode};
    use astra_vault::{Unlock, VaultStore};
    use std::sync::mpsc;

    let dir = TempDir::new();
    let path = dir.0.join("sync_reads.sqlite");
    let store = dir.store("sync_reads.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    let folder = store
        .create_folder(personal.clone(), "Work".to_owned(), None)
        .unwrap();
    let totp = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let hotp = added(
        store
            .add_from_uri(
                personal.clone(),
                SecretBytes::from(
                    b"otpauth://hotp/Bank:luna?secret=JBSWY3DPEHPK3PXP&counter=0&issuer=Bank"
                        .to_vec(),
                ),
                false,
            )
            .unwrap(),
    );

    let server_key = SigningKey::generate().unwrap();
    let receipt_key = server_key.verifying_key();
    let raw = VaultStore::unlock(&path, Unlock::Password(b"correct horse battery")).unwrap();
    let staged = raw.prepare_server_pin(SYNC_SERVER, receipt_key).unwrap();
    let account_id = staged.account();
    let device_id = staged.device();
    let registry_head = staged.registry_head();
    drop(raw);

    type Gate = Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>;
    let gate: Arc<Mutex<Gate>> = Arc::new(Mutex::new(None));
    let gate_cb = gate.clone();

    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            return Ok(SyncResponse {
                status: 200,
                body: ServerInfo {
                    pairing_commit_reveal: false,
                    account_delete: false,
                    versions: vec![1],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key,
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") && matches!(request.method, SyncMethod::Post) {
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                [0u8; 16],
                1_700_000_000_000,
                registry_head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if let Some((entered, release)) = gate_cb.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv().unwrap();
            return Err(SyncTransportError::Failed);
        }
        Ok(SyncResponse {
            status: 503,
            body: Vec::new(),
        })
    }));

    assert_eq!(
        store.turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone()),
        Err(AstraError::SyncHttp { status: 503 })
    );
    assert!(store.sync_status().unwrap().registered);

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *gate.lock().unwrap() = Some((entered_tx, release_rx));

    let syncing_store = store.clone();
    let syncing_transport = transport.clone();
    let sync_handle = std::thread::spawn(move || syncing_store.sync_now(syncing_transport));
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();

    assert!(!store.is_locked());
    assert_eq!(store.vaults().unwrap().len(), 1);
    assert_eq!(store.folders(personal.clone()).unwrap().len(), 1);
    assert_eq!(store.folders(personal.clone()).unwrap()[0].id, folder);
    assert_eq!(store.entries(personal.clone()).unwrap().len(), 2);
    assert_eq!(store.search("GitHub".to_owned()).unwrap().len(), 1);
    assert!(store.favourites().unwrap().is_empty());
    assert!(store.trash().unwrap().is_empty());
    assert_eq!(
        store
            .current_code(personal.clone(), totp.clone())
            .unwrap()
            .code
            .len(),
        6
    );
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.server_url.as_deref(), Some(SYNC_SERVER));
    assert_eq!(store.rotation_status().unwrap(), RotationStatus::Idle);
    assert!(store.recovery_key_displayed().unwrap());
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(store.device_protection().unwrap(), None);
    assert!(!store.rotation_pending().unwrap());
    assert!(!store.master_password_needs_reentry().unwrap());
    assert_eq!(store.anchor_warning().unwrap(), None);
    store.sync_ready().unwrap();

    assert_eq!(
        store.next_code(personal.clone(), hotp.clone()).err(),
        Some(AstraError::Busy)
    );
    assert_eq!(
        store
            .create_folder(personal.clone(), "Blocked".to_owned(), None)
            .err(),
        Some(AstraError::Busy)
    );

    store.lock();
    assert!(store.is_locked());
    assert_eq!(
        store.current_code(personal.clone(), totp.clone()).err(),
        Some(AstraError::Locked)
    );
    assert_eq!(store.vaults().err(), Some(AstraError::Locked));

    assert_eq!(
        store.unlock(password_credential()).err(),
        Some(AstraError::Busy)
    );
    assert!(store.is_locked());

    release_tx.send(()).unwrap();
    assert_eq!(sync_handle.join().unwrap(), Err(AstraError::Locked));

    store.unlock(password_credential()).unwrap();
    assert_eq!(
        store
            .current_code(personal.clone(), totp.clone())
            .unwrap()
            .code
            .len(),
        6
    );
    store
        .create_folder(personal.clone(), "AfterSync".to_owned(), None)
        .unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert_eq!(store.folders(personal).unwrap().len(), 2);
}

#[test]
fn add_from_uri_with_names_rejects_invalid_text_without_writing_and_allows_retry() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let personal = store.vaults().unwrap()[0].id.clone();

    assert_eq!(
        store.add_from_uri_with_names(
            personal.clone(),
            uri("GitHub", "mira"),
            Some("Acme: prod".to_owned()),
            "mira".to_owned(),
            false,
        ),
        Err(AstraError::InvalidInput)
    );
    assert!(store.entries(personal.clone()).unwrap().is_empty());

    assert_eq!(
        store.add_from_uri_with_names(
            personal.clone(),
            SecretBytes::from(b"https://example.com".to_vec()),
            Some("Acme".to_owned()),
            "mira".to_owned(),
            false,
        ),
        Err(AstraError::InvalidOtp)
    );
    assert!(store.entries(personal.clone()).unwrap().is_empty());

    let added = store
        .add_from_uri_with_names(
            personal.clone(),
            uri("GitHub", "mira"),
            Some("Acme prod".to_owned()),
            "mira@acme.test".to_owned(),
            false,
        )
        .unwrap();
    assert!(matches!(added, AddResult::Added { .. }));
    let entries = store.entries(personal).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].issuer.as_deref(), Some("Acme prod"));
    assert_eq!(entries[0].label, "mira@acme.test");
}

#[test]
fn add_manual_distinguishes_invalid_account_text_from_invalid_secret() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let personal = store.vaults().unwrap()[0].id.clone();

    assert_eq!(
        store.add_manual(
            personal.clone(),
            ManualEntry {
                issuer: Some("Acme: prod".to_owned()),
                label: "mira".to_owned(),
                kind: EntryKind::Totp { period_seconds: 30 },
                algorithm: OtpAlgorithm::Sha1,
                digits: 6,
            },
            SecretBytes::from(b"JBSWY3DPEHPK3PXP".to_vec()),
            false,
        ),
        Err(AstraError::InvalidInput)
    );
    assert!(store.entries(personal.clone()).unwrap().is_empty());

    assert_eq!(
        store.add_manual(
            personal.clone(),
            ManualEntry {
                issuer: Some("Acme".to_owned()),
                label: "mira".to_owned(),
                kind: EntryKind::Totp { period_seconds: 30 },
                algorithm: OtpAlgorithm::Sha1,
                digits: 6,
            },
            SecretBytes::from(b"0189".to_vec()),
            false,
        ),
        Err(AstraError::InvalidOtp)
    );
    assert!(store.entries(personal).unwrap().is_empty());
}

#[test]
fn delete_sync_account_enforces_capability_maps_errors_and_returns_to_local_only() {
    use astra_crypto::{SigningKey, SymmetricKey};
    use astra_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError, sync_server_info,
    };
    use astra_sync::{
        AccountCreateResponse, CommitWriteResponse, HeadsResponse, HttpMethod, RequestProof,
        ServerInfo, ServerLimits, SignupMode, SyncErrorBody, SyncErrorCode, WIRE_VERSION,
    };
    use astra_vault::{Receipt as ServerReceipt, Unlock, VaultStore};

    const SYNC_SERVER: &str = "https://sync.example/astra";

    for finish_with_gone in [false, true] {
        let directory = TempDir::new();
        let path = directory.0.join("vault.sqlite");
        let store = directory.store("vault.sqlite");
        let password = b"correct horse battery";
        create(
            &store,
            NewProtection::Password {
                password: SecretBytes::from(password.to_vec()),
                profile: PasswordProfile::Constrained,
            },
        );
        let personal = store.vaults().unwrap()[0].id.clone();
        let folder = store
            .create_folder(personal.clone(), "Work".to_owned(), None)
            .unwrap();
        let AddResult::Added { entry_id } = store
            .add_from_uri(
                personal.clone(),
                SecretBytes::from(b"otpauth://totp/GitHub:luna?secret=JBSWY3DPEHPK3PXP".to_vec()),
                false,
            )
            .unwrap()
        else {
            panic!("expected added entry");
        };
        store
            .move_entry_to_folder(personal.clone(), entry_id.clone(), Some(folder.clone()))
            .unwrap();

        let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x71; 32]));
        let (
            account_id,
            device_id,
            device_verifying,
            head,
            vault_id,
            vault_seq,
            vault_hash,
            vault_counter,
        ) = {
            let mut raw = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
            raw.pin_server(SYNC_SERVER, server_key.verifying_key())
                .unwrap();
            let state = raw.sync_state().unwrap();
            let vault_id = raw.personal_vault();
            let (vault_seq, vault_hash, vault_counter) = state.vault_head(vault_id).unwrap();
            let device_verifying = raw.sync_signer().unwrap().verifying_key();
            (
                state.account(),
                state.device(),
                device_verifying,
                state.registry_head(),
                vault_id,
                vault_seq,
                vault_hash,
                vault_counter,
            )
        };
        store.lock();
        store
            .unlock(Credential::Password {
                password: SecretBytes::from(password.to_vec()),
            })
            .unwrap();

        let advertise_delete = Arc::new(Mutex::new(false));
        let delete_mode = Arc::new(Mutex::new("ok"));
        let delete_calls = Arc::new(Mutex::new(0usize));
        let pushed = Arc::new(Mutex::new(false));
        let clock = Arc::new(Mutex::new(1_700_000_000_000u64));

        let advertise_cb = advertise_delete.clone();
        let mode_cb = delete_mode.clone();
        let calls_cb = delete_calls.clone();
        let pushed_cb = pushed.clone();
        let clock_cb = clock.clone();

        let transport: Arc<dyn SyncTransport> =
            Arc::new(SyncCallback(move |request: SyncRequest| {
                if request.url.ends_with("/v1/info") {
                    return Ok::<_, SyncTransportError>(SyncResponse {
                        status: 200,
                        body: ServerInfo {
                            pairing_commit_reveal: false,
                            account_delete: *advertise_cb.lock().unwrap(),
                            versions: vec![WIRE_VERSION],
                            signup_mode: SignupMode::Open,
                            connect_url: None,
                            receipt_key: server_key.verifying_key(),
                            limits: ServerLimits::default(),
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                if request.url.ends_with("/v1/accounts") {
                    let receipt = ServerReceipt::sign(
                        &server_key,
                        SYNC_SERVER,
                        account_id,
                        device_id,
                        [0x21; 16],
                        1_700_000_000_000,
                        head,
                        Vec::new(),
                    )
                    .unwrap();
                    return Ok(SyncResponse {
                        status: 201,
                        body: AccountCreateResponse {
                            receipt: receipt.to_cbor(),
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
                let current_vaults = || {
                    if *pushed_cb.lock().unwrap() {
                        vec![astra_vault::ReceiptVault {
                            vault: vault_id,
                            seq: vault_seq,
                            hash: vault_hash,
                            counter: vault_counter,
                        }]
                    } else {
                        Vec::new()
                    }
                };
                let next_time = || {
                    let mut now = clock_cb.lock().unwrap();
                    *now += 1_000;
                    *now
                };
                if request.url.ends_with("/v1/heads") {
                    let vaults = current_vaults();
                    let receipt = ServerReceipt::sign(
                        &server_key,
                        SYNC_SERVER,
                        account_id,
                        device_id,
                        *proof.jti(),
                        next_time(),
                        head,
                        vaults.clone(),
                    )
                    .unwrap();
                    return Ok(SyncResponse {
                        status: 200,
                        body: HeadsResponse {
                            registry: astra_sync::HeadRef {
                                seq: head.0,
                                hash: head.1,
                            },
                            vaults: vaults
                                .iter()
                                .map(|v| astra_sync::VaultHead {
                                    vault: v.vault,
                                    seq: v.seq,
                                    hash: v.hash,
                                    counter: v.counter,
                                })
                                .collect(),
                            receipt: receipt.to_cbor(),
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                if request.url.contains("/v1/vaults/") && request.url.ends_with("/commits") {
                    *pushed_cb.lock().unwrap() = true;
                    let receipt = ServerReceipt::sign(
                        &server_key,
                        SYNC_SERVER,
                        account_id,
                        device_id,
                        *proof.jti(),
                        next_time(),
                        head,
                        current_vaults(),
                    )
                    .unwrap();
                    return Ok(SyncResponse {
                        status: 201,
                        body: CommitWriteResponse {
                            receipt: receipt.to_cbor(),
                        }
                        .to_cbor()
                        .unwrap(),
                    });
                }
                if request.url.ends_with("/v1/account") {
                    assert!(matches!(request.method, SyncMethod::Delete));
                    assert_eq!(request.url, format!("{SYNC_SERVER}/v1/account"));
                    assert!(request.body.is_empty());
                    assert_eq!(proof.account(), account_id);
                    assert_eq!(proof.device(), device_id);
                    assert_eq!(proof.htm(), HttpMethod::Delete);
                    assert_eq!(proof.htu(), format!("{SYNC_SERVER}/v1/account"));
                    proof
                        .verify(
                            &device_verifying,
                            HttpMethod::Delete,
                            &request.url,
                            &[],
                            account_id,
                            device_id,
                            proof.iat(),
                        )
                        .unwrap();
                    *calls_cb.lock().unwrap() += 1;
                    let mode = *mode_cb.lock().unwrap();
                    return Ok(match mode {
                        "revoked" => SyncResponse {
                            status: 401,
                            body: SyncErrorBody {
                                error: SyncErrorCode::DeviceRevoked,
                                head: None,
                                retry_after: None,
                            }
                            .to_cbor()
                            .unwrap(),
                        },
                        "conflict" => SyncResponse {
                            status: 409,
                            body: SyncErrorBody {
                                error: SyncErrorCode::Conflict,
                                head: None,
                                retry_after: None,
                            }
                            .to_cbor()
                            .unwrap(),
                        },
                        "internal" => SyncResponse {
                            status: 500,
                            body: SyncErrorBody {
                                error: SyncErrorCode::Internal,
                                head: None,
                                retry_after: None,
                            }
                            .to_cbor()
                            .unwrap(),
                        },
                        "gone" => SyncResponse {
                            status: 404,
                            body: SyncErrorBody {
                                error: SyncErrorCode::AccountGone,
                                head: None,
                                retry_after: None,
                            }
                            .to_cbor()
                            .unwrap(),
                        },
                        _ => SyncResponse {
                            status: 204,
                            body: Vec::new(),
                        },
                    });
                }
                unreachable!("unexpected request {}", request.url)
            }));

        store
            .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
            .unwrap();
        let before = store.sync_status().unwrap();
        assert!(before.registered);
        assert_eq!(before.server_url.as_deref(), Some(SYNC_SERVER));
        assert_eq!(before.account_id.len(), 32);

        let info_false = sync_server_info(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
        assert!(!info_false.account_delete);
        assert_eq!(
            store.delete_sync_account(transport.clone()),
            Err(AstraError::Unsupported)
        );
        assert_eq!(*delete_calls.lock().unwrap(), 0);
        assert!(store.sync_status().unwrap().registered);

        *advertise_delete.lock().unwrap() = true;
        let info_true = sync_server_info(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
        assert!(info_true.account_delete);

        *delete_mode.lock().unwrap() = "revoked";
        assert_eq!(
            store.delete_sync_account(transport.clone()),
            Err(AstraError::DeviceRevoked)
        );
        assert!(store.sync_status().unwrap().registered);

        *delete_mode.lock().unwrap() = "conflict";
        assert_eq!(
            store.delete_sync_account(transport.clone()),
            Err(AstraError::SyncHttp { status: 409 })
        );
        assert!(store.sync_status().unwrap().registered);

        *delete_mode.lock().unwrap() = "internal";
        assert_eq!(
            store.delete_sync_account(transport.clone()),
            Err(AstraError::SyncHttp { status: 500 })
        );
        assert!(store.sync_status().unwrap().registered);

        *delete_mode.lock().unwrap() = if finish_with_gone { "gone" } else { "ok" };
        store.delete_sync_account(transport.clone()).unwrap();

        assert!(!store.sync_status().unwrap().registered);
        assert!(store.pending_new_recovery_key().unwrap().is_some());
        store.finish_new_recovery_key(true).unwrap();
        let after = store.sync_status().unwrap();
        assert!(!after.registered);
        assert_eq!(after.server_url, None);
        assert_ne!(after.account_id, before.account_id);
        assert_eq!(store.folders(personal.clone()).unwrap().len(), 1);
        let kept_entries = store.entries(personal.clone()).unwrap();
        assert_eq!(kept_entries.len(), 1);
        assert_eq!(kept_entries[0].id, entry_id);
        assert_eq!(kept_entries[0].folder_id.as_deref(), Some(folder.as_str()));
        assert_eq!(
            store.delete_sync_account(transport),
            Err(AstraError::NotAllowed)
        );

        store.lock();
        store
            .unlock(Credential::Password {
                password: SecretBytes::from(password.to_vec()),
            })
            .unwrap();
        assert!(!store.sync_status().unwrap().registered);
        assert_eq!(store.entries(personal).unwrap().len(), 1);
    }
}

#[test]
fn device_listing_retries_without_labels_only_after_bad_request() {
    use astra_crypto::SigningKey;
    use astra_ffi::{SyncLink, SyncRequest, SyncResponse};
    use astra_sync::{DeviceSeen, DevicesResponse, RequestProof, ServerReceipt};
    use astra_vault::{SyncScope, Unlock, VaultStore};

    let dir = TempDir::new();
    let path = dir.0.join("legacy-device-list.sqlite");
    let store = dir.store("legacy-device-list.sqlite");
    let password = b"correct horse battery";
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(password.to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    store.lock();
    let mut store = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
    let server_key = SigningKey::generate().unwrap();
    store
        .pin_server(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let mut state = store.sync_checkpoint().unwrap();
    let device = state.device();
    let receipt = ServerReceipt::sign(
        &server_key,
        SYNC_SERVER,
        state.account(),
        device,
        [0; 16],
        1_700_000_000_000,
        state.registry_head(),
        Vec::new(),
    )
    .unwrap();
    store
        .persist_sync(&mut state, &receipt.to_cbor(), SyncScope::Registration)
        .unwrap();
    let device_key = store.sync_signer().unwrap().verifying_key();

    for status in [400, 503] {
        let proofs = Arc::new(Mutex::new(Vec::new()));
        let observed = proofs.clone();
        let transport = SyncCallback(move |request: SyncRequest| {
            let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
            proof.verify_signature(&device_key).unwrap();
            assert_eq!(proof.htu(), request.url);
            observed
                .lock()
                .unwrap()
                .push((request.url.clone(), *proof.jti()));
            if request.url.ends_with("/v1/devices?labels") {
                return Ok(SyncResponse {
                    status,
                    body: Vec::new(),
                });
            }
            assert!(request.url.ends_with("/v1/devices"));
            Ok(SyncResponse {
                status: 200,
                body: DevicesResponse {
                    devices: vec![DeviceSeen {
                        device,
                        added: Some(10),
                        last_seen: Some(20),
                        label: None,
                    }],
                }
                .to_cbor()
                .unwrap(),
            })
        });
        let result = SyncLink::new(&transport, &|| false).devices(&store);
        let proofs = proofs.lock().unwrap();
        assert!(proofs[0].0.ends_with("/v1/devices?labels"));
        if status == 400 {
            assert_eq!(proofs.len(), 2);
            assert_ne!(proofs[0].1, proofs[1].1);
            let listed = result.unwrap();
            assert_eq!(listed.len(), 1);
            assert!(listed[0].this_device);
            assert_eq!(listed[0].enrolled_ms, Some(10));
            assert_eq!(listed[0].last_seen_ms, Some(20));
            assert!(listed[0].label.is_none());
        } else {
            assert_eq!(proofs.len(), 1);
            assert_eq!(result, Err(AstraError::SyncHttp { status }));
        }
    }
}

#[test]
fn scala_cloud_is_reached_at_its_new_address_under_its_signed_name() {
    use astra_ffi::{SyncRequest, SyncResponse, SyncTransport, pairing_offer};
    use astra_sync::{
        PairingQr, SCALA_CLOUD_SYNC_ADDRESS, SCALA_CLOUD_SYNC_URL, ServerInfo, ServerLimits,
        SignupMode, WIRE_VERSION,
    };

    let info = ServerInfo {
        versions: vec![WIRE_VERSION],
        account_delete: false,
        pairing_commit_reveal: true,
        signup_mode: SignupMode::Open,
        connect_url: None,
        receipt_key: astra_crypto::SigningKey::generate()
            .unwrap()
            .verifying_key(),
        limits: ServerLimits::default(),
    }
    .to_cbor()
    .unwrap();
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback({
        let dialed = dialed.clone();
        move |request: SyncRequest| {
            dialed.lock().unwrap().push(request.url);
            Ok(SyncResponse {
                status: 200,
                body: info.clone(),
            })
        }
    }));
    for server in [SCALA_CLOUD_SYNC_ADDRESS, SCALA_CLOUD_SYNC_URL] {
        let offer = pairing_offer(server.to_owned(), transport.clone()).unwrap();
        let qr =
            <SecretBytes as uniffi::CustomType<astra_ffi::UniFfiTag>>::lower(offer.qr().unwrap());
        assert_eq!(
            PairingQr::from_cbor(&qr).unwrap().server(),
            SCALA_CLOUD_SYNC_URL
        );
    }
    assert_eq!(
        *dialed.lock().unwrap(),
        [(); 2].map(|()| format!("{SCALA_CLOUD_SYNC_ADDRESS}/v1/info"))
    );
}
