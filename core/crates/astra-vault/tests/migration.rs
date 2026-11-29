mod support;

use astra_crypto::{RecoveryKey, SymmetricKey};
use astra_vault::{Protection, Unlock, VaultError, VaultStore};
use support::{MemoryDeviceKey, TempDir};

const PASSWORD: &[u8] = b"legacy master password";

fn fixture(directory: &TempDir, name: &str) -> std::path::PathBuf {
    let path = directory.path("vault.sqlite");
    std::fs::copy(
        format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR")),
        &path,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn recovery_key() -> RecoveryKey {
    RecoveryKey::from_key(SymmetricKey::from_bytes([5; 32]))
}

fn user_version(path: &std::path::Path) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

fn schema(path: &std::path::Path) -> Vec<(String, String, Option<String>)> {
    rusqlite::Connection::open(path)
        .unwrap()
        .prepare("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn check_contents(store: &VaultStore) {
    let names: Vec<&str> = store
        .vaults()
        .iter()
        .map(|(_, vault)| vault.name())
        .collect();
    assert_eq!(names, ["Personal", "Work"]);
    let personal = store.personal_vault();
    let issuers: Vec<&str> = store
        .entries(personal)
        .unwrap()
        .iter()
        .filter_map(|(_, entry)| entry.issuer())
        .collect();
    assert_eq!(issuers, ["GitHub", "Bank"]);
    let folders = store.folders(personal).unwrap();
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].1.name(), "Clients");
    let (github, _) = store.entries(personal).unwrap()[0];
    assert_eq!(
        store.entry_folder(personal, github).unwrap(),
        Some(folders[0].0)
    );
    let trash = store.trash();
    assert_eq!(trash.len(), 1);
    assert_eq!(
        store.entry(trash[0].0, trash[0].1).unwrap().issuer(),
        Some("Old")
    );
    let (work, _) = store.vaults()[1];
    assert_eq!(store.entries(work).unwrap()[0].1.issuer(), Some("Cloud"));
    assert!(store.recovery_key_displayed());
}

#[test]
fn every_legacy_store_migrates_on_unlock_with_every_method() {
    let device_key = MemoryDeviceKey::fixed(7);
    let recovery_key = recovery_key();
    let methods = |name: &str| -> Vec<Unlock<'_>> {
        let mut methods = vec![Unlock::RecoveryKey(&recovery_key)];
        if name != "v1-two-slot.sqlite" {
            methods.push(Unlock::Password(PASSWORD));
        }
        if name != "v1-password.sqlite" {
            methods.push(Unlock::Device(&device_key));
        }
        methods
    };
    let fresh_directory = TempDir::new();
    let fresh = fresh_directory.path("fresh.sqlite");
    drop(VaultStore::create(&fresh, Protection::Device(&MemoryDeviceKey::new())).unwrap());
    for name in [
        "v1-password.sqlite",
        "v1-device.sqlite",
        "v1-two-slot.sqlite",
    ] {
        for index in 0..methods(name).len() {
            let directory = TempDir::new();
            let path = fixture(&directory, name);
            assert_eq!(user_version(&path), 1);
            let mut store = VaultStore::unlock(&path, methods(name).remove(index)).unwrap();
            check_contents(&store);
            assert_eq!(user_version(&path), 2);
            assert_eq!(schema(&path), schema(&fresh), "{name}");
            store
                .rename_vault(store.personal_vault(), "Personal")
                .unwrap();
            drop(store);
            for again in methods(name) {
                let store = VaultStore::unlock(&path, again).unwrap();
                check_contents(&store);
            }
            if name != "v1-password.sqlite" {
                assert!(
                    !VaultStore::unlock(&path, Unlock::Device(&device_key))
                        .unwrap()
                        .needs_device_enrolment(),
                    "{name} {index}"
                );
            }
        }
    }
}

#[test]
fn a_migrated_store_registers_a_new_recovery_key() {
    let directory = TempDir::new();
    let path = fixture(&directory, "v1-device.sqlite");
    let device_key = MemoryDeviceKey::fixed(7);
    drop(VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap());
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key())).unwrap();
    check_contents(&store);
    assert_eq!(
        store
            .rename_vault(store.personal_vault(), "Written in recovery")
            .err(),
        Some(VaultError::NotEnrolled)
    );
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    store.install_recovery_key(&recovery_key(), true).unwrap();
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key())).unwrap();
    store
        .rename_vault(store.personal_vault(), "Written in recovery")
        .unwrap();
    drop(store);
    check_name(&path, &device_key, "Written in recovery");
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let replacement = RecoveryKey::generate().unwrap();
    store.install_recovery_key(&replacement, true).unwrap();
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key())).is_err());
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&replacement)).unwrap();
    store
        .rename_vault(store.personal_vault(), "Recovered")
        .unwrap();
    check_name(&path, &device_key, "Recovered");
}

fn check_name(path: &std::path::Path, device_key: &MemoryDeviceKey, name: &str) {
    let store = VaultStore::unlock(path, Unlock::Device(device_key)).unwrap();
    assert_eq!(store.vault(store.personal_vault()).unwrap().name(), name);
}

#[cfg(unix)]
#[test]
fn a_read_only_legacy_store_is_left_unchanged() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let path = fixture(&directory, "v1-device.sqlite");
    let before = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&MemoryDeviceKey::fixed(7))).err(),
        Some(VaultError::Storage)
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(VaultStore::unlock(&path, Unlock::Device(&MemoryDeviceKey::fixed(7))).is_ok());
}

#[test]
fn a_migration_that_fails_part_way_leaves_the_legacy_store_intact() {
    let directory = TempDir::new();
    let path = fixture(&directory, "v1-password.sqlite");
    let connection = rusqlite::Connection::open(&path).unwrap();
    let envelope: Vec<u8> = connection
        .query_row("SELECT envelope FROM records LIMIT 1", [], |row| row.get(0))
        .unwrap();
    let mut damaged = envelope.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    connection
        .execute(
            "UPDATE records SET envelope = ?1 WHERE envelope = ?2",
            rusqlite::params![damaged, envelope],
        )
        .unwrap();
    drop(connection);
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(PASSWORD)).err(),
        Some(VaultError::Damaged)
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(user_version(&path), 1);
}

#[test]
fn a_legacy_store_with_a_rolled_back_manifest_is_not_migrated() {
    let directory = TempDir::new();
    let path = fixture(&directory, "v1-password.sqlite");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE manifest_counters SET counter = counter - 1", [])
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(PASSWORD)).err(),
        Some(VaultError::Rollback)
    );
    assert_eq!(user_version(&path), 1);
}
