mod support;

use astra_crypto::Argon2Profile;
use astra_vault::{
    AddOutcome, EntryEdit, Protection, Unlock, UnlockMethods, VaultError, VaultStore,
};
use support::{MemoryDeviceKey, TempDir, otp};

const SECRET: &[u8] = b"12345678901234567890";

fn added(outcome: AddOutcome) -> astra_vault::ItemId {
    match outcome {
        AddOutcome::Added(id) => id,
        other => panic!("not added: {other:?}"),
    }
}

#[test]
fn each_unlock_method_opens_the_store_on_its_own() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", SECRET), false)
            .unwrap(),
    );
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(b"correct horse battery", Argon2Profile::Constrained)
        .unwrap();
    let code = store.entry(personal, item).unwrap().code(59).unwrap();
    drop(store);
    assert_eq!(
        VaultStore::unlock_methods(&path).unwrap(),
        UnlockMethods {
            device: true,
            recovery_key: true,
            password: true
        }
    );
    for unlock in [
        Unlock::Device(&device_key),
        Unlock::RecoveryKey(&recovery_key),
        Unlock::Password(b"correct horse battery"),
    ] {
        let store = VaultStore::unlock(&path, unlock).unwrap();
        assert_eq!(store.personal_vault(), personal);
        assert_eq!(store.entry(personal, item).unwrap().code(59).unwrap(), code);
    }
    assert!(VaultStore::unlock(&path, Unlock::Password(b"wrong")).is_err());
    assert!(VaultStore::unlock(&path, Unlock::Device(&MemoryDeviceKey::new())).is_err());
    let other_key = astra_crypto::RecoveryKey::generate().unwrap();
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&other_key)).is_err());
}

#[test]
fn a_store_without_a_keystore_unlocks_with_the_master_password_only() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    drop(
        VaultStore::create(
            &path,
            Protection::Password(b"long master password", Argon2Profile::Constrained),
        )
        .unwrap(),
    );
    let methods = VaultStore::unlock_methods(&path).unwrap();
    assert!(methods.password && !methods.device && !methods.recovery_key);
    assert!(VaultStore::unlock(&path, Unlock::Password(b"long master password")).is_ok());
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&MemoryDeviceKey::new())).err(),
        Some(VaultError::NotFound)
    );
    assert_eq!(
        VaultStore::create(
            &path,
            Protection::Password(b"x", Argon2Profile::Constrained)
        )
        .err(),
        Some(VaultError::AlreadyExists)
    );
}

#[test]
fn a_device_key_can_be_enrolled_after_recovery() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let lost_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&lost_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let new_key = MemoryDeviceKey::new();
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    store.set_device_key(&new_key).unwrap();
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Device(&new_key)).is_ok());
    assert!(VaultStore::unlock(&path, Unlock::Device(&lost_key)).is_err());
}

#[test]
fn a_weaker_master_password_profile_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(b"standard password", Argon2Profile::Standard)
        .unwrap();
    assert_eq!(
        store
            .set_master_password(b"constrained password", Argon2Profile::Constrained)
            .err(),
        Some(VaultError::Downgrade)
    );
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Password(b"standard password")).is_ok());
}

#[test]
fn a_rolled_back_password_slot_with_a_weaker_profile_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(b"old constrained password", Argon2Profile::Constrained)
        .unwrap();
    let slot = || -> Vec<u8> {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT data FROM slots WHERE name = 'password'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    let old = slot();
    store
        .set_master_password(b"new standard password", Argon2Profile::Standard)
        .unwrap();
    assert_ne!(slot(), old);
    drop(store);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE slots SET data = ?1 WHERE name = 'password'", [old])
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"old constrained password")).err(),
        Some(VaultError::Downgrade)
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Downgrade)
    );
}

#[test]
fn an_empty_password_is_refused() {
    let directory = TempDir::new();
    assert_eq!(
        VaultStore::create(
            &directory.path("vault.sqlite"),
            Protection::Password(b"", Argon2Profile::Constrained)
        )
        .err(),
        Some(VaultError::InvalidField)
    );
}

#[test]
fn vaults_folders_favourites_and_order_survive_a_restart() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let client = store.create_vault("Calder Works").unwrap();
    store.reorder_vault(client, 0).unwrap();
    let clients = store.create_folder(personal, "Clients", None).unwrap();
    let nested = store
        .create_folder(personal, "Calder", Some(clients))
        .unwrap();
    assert_eq!(
        store
            .create_folder(personal, "Too deep", Some(nested))
            .err(),
        Some(VaultError::FolderDepth)
    );
    let other = store.create_folder(personal, "Other", None).unwrap();
    store.reorder_folder(personal, other, 0).unwrap();
    let first = added(
        store
            .add_entry(personal, otp("GitHub", "personal", SECRET), false)
            .unwrap(),
    );
    let second = added(
        store
            .add_entry(
                personal,
                otp("GitHub", "work", b"another secret seed"),
                false,
            )
            .unwrap(),
    );
    let third = added(
        store
            .add_entry(
                client,
                otp("Fastmail", "billing", b"third secret seed!"),
                false,
            )
            .unwrap(),
    );
    store.reorder_entry(personal, second, 0).unwrap();
    store
        .edit_entry(personal, second, EntryEdit::Folder(Some(nested)))
        .unwrap();
    store
        .edit_entry(
            personal,
            second,
            EntryEdit::Name(Some("Work GitHub".to_owned())),
        )
        .unwrap();
    store
        .edit_entry(personal, first, EntryEdit::Tags(vec!["home".to_owned()]))
        .unwrap();
    store.set_favourite(personal, first, true).unwrap();
    store.set_favourite(client, third, true).unwrap();
    store.reorder_favourite(client, third, 0).unwrap();
    assert_eq!(
        store
            .edit_entry(
                personal,
                first,
                EntryEdit::Folder(Some(astra_vault::ItemId([0; 16])))
            )
            .err(),
        Some(VaultError::NotFound)
    );
    drop(store);

    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let vaults: Vec<_> = store
        .vaults()
        .into_iter()
        .map(|(id, vault)| (id, vault.name().to_owned()))
        .collect();
    assert_eq!(
        vaults,
        [
            (client, "Calder Works".to_owned()),
            (personal, "Personal".to_owned())
        ]
    );
    let folders = store.folders(personal).unwrap();
    let top: Vec<_> = folders
        .iter()
        .filter(|(_, folder)| folder.parent().is_none())
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(top, [other, clients]);
    let children: Vec<_> = folders
        .iter()
        .filter(|(_, folder)| folder.parent() == Some(clients))
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(children, [nested]);
    let entries: Vec<_> = store
        .entries(personal)
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(entries, [second, first]);
    assert_eq!(store.entry_folder(personal, second).unwrap(), Some(nested));
    assert_eq!(
        store.entry(personal, second).unwrap().name(),
        Some("Work GitHub")
    );
    assert_eq!(store.entry(personal, first).unwrap().tags(), ["home"]);
    assert_eq!(store.favourites(), [(client, third), (personal, first)]);
}

#[test]
fn trash_restores_and_deletes_forever() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", SECRET), false)
            .unwrap(),
    );
    let kept = added(
        store
            .add_entry(personal, otp("GitLab", "luna", SECRET), false)
            .unwrap(),
    );
    assert_eq!(
        store.delete_forever(personal, item).err(),
        Some(VaultError::NotTrashed)
    );
    store.trash_entry(personal, item).unwrap();
    assert_eq!(store.trash(), [(personal, item)]);
    assert_eq!(store.entries(personal).unwrap().len(), 1);
    assert_eq!(
        store.entry(personal, item).unwrap().code(59).err(),
        Some(VaultError::Trashed)
    );
    assert_eq!(
        store
            .edit_entry(personal, item, EntryEdit::Name(Some("x".to_owned())))
            .err(),
        Some(VaultError::Trashed)
    );
    assert_eq!(
        store.trash_entry(personal, item).err(),
        Some(VaultError::Trashed)
    );
    assert!(store.search("github").is_empty());
    store.restore_entry(personal, item).unwrap();
    assert!(store.trash().is_empty());
    assert_eq!(
        store.restore_entry(personal, item).err(),
        Some(VaultError::NotTrashed)
    );
    store.trash_entry(personal, item).unwrap();
    drop(store);

    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.trash(), [(personal, item)]);
    store.delete_forever(personal, item).unwrap();
    drop(store);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(
        store.entry(personal, item).err(),
        Some(VaultError::NotFound)
    );
    assert!(store.trash().is_empty());
    assert!(store.entry(personal, kept).is_ok());
}

#[test]
fn duplicates_are_skipped_and_seed_swaps_need_an_explicit_choice() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(
        &directory.path("vault.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = store.personal_vault();
    let first = added(
        store
            .add_entry(personal, otp("GitHub", "luna", SECRET), false)
            .unwrap(),
    );
    assert_eq!(
        store
            .add_entry(personal, otp("github", "LUNA", SECRET), false)
            .unwrap(),
        AddOutcome::Duplicate(first)
    );
    assert_eq!(
        store
            .add_entry(personal, otp("GitHub", "luna", b"a different seed"), false)
            .unwrap(),
        AddOutcome::PossibleSeedSwap(vec![first])
    );
    assert_eq!(store.entries(personal).unwrap().len(), 1);
    let swapped = added(
        store
            .add_entry(personal, otp("GitHub", "luna", b"a different seed"), true)
            .unwrap(),
    );
    assert_eq!(
        store
            .possible_seed_swaps(personal)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>()
            .len(),
        2
    );
    store
        .edit_entry(personal, swapped, EntryEdit::Account("luna-old".to_owned()))
        .unwrap();
    assert!(store.possible_seed_swaps(personal).unwrap().is_empty());
    for account in ["work", "bot"] {
        added(
            store
                .add_entry(personal, otp("GitHub", account, SECRET), false)
                .unwrap(),
        );
    }
    assert_eq!(store.entries(personal).unwrap().len(), 4);
    assert!(store.possible_seed_swaps(personal).unwrap().is_empty());
    assert_eq!(store.search("github").len(), 4);
}

#[test]
fn deleting_folders_and_vaults_keeps_their_entries() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(
        &directory.path("vault.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = store.personal_vault();
    assert_eq!(
        store.delete_vault(personal, false).err(),
        Some(VaultError::PersonalVault)
    );
    let folder = store.create_folder(personal, "Work", None).unwrap();
    let child = store
        .create_folder(personal, "Clients", Some(folder))
        .unwrap();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", SECRET), false)
            .unwrap(),
    );
    store
        .edit_entry(personal, item, EntryEdit::Folder(Some(folder)))
        .unwrap();
    store.delete_folder(personal, folder).unwrap();
    assert_eq!(store.entry_folder(personal, item).unwrap(), None);
    assert_eq!(store.folders(personal).unwrap()[0].1.parent(), None);
    assert_eq!(store.folders(personal).unwrap()[0].0, child);

    let client = store.create_vault("Calder Works").unwrap();
    let kept = added(
        store
            .add_entry(client, otp("Fastmail", "billing", SECRET), false)
            .unwrap(),
    );
    let trashed = added(
        store
            .add_entry(client, otp("Linear", "billing", SECRET), false)
            .unwrap(),
    );
    store.trash_entry(client, trashed).unwrap();
    store.delete_vault(client, false).unwrap();
    assert!(store.vault(client).is_none());
    assert!(store.entry(personal, kept).unwrap().trashed().is_none());
    assert!(store.entry(personal, trashed).unwrap().trashed().is_some());

    let other = store.create_vault("Old client").unwrap();
    let moved = added(
        store
            .add_entry(other, otp("Slack", "old", SECRET), false)
            .unwrap(),
    );
    store.delete_vault(other, true).unwrap();
    assert!(store.entry(personal, moved).unwrap().trashed().is_some());

    let target = store.create_vault("Target").unwrap();
    store.move_entry_to_vault(personal, item, target).unwrap();
    assert_eq!(
        store.entry(personal, item).err(),
        Some(VaultError::NotFound)
    );
    assert_eq!(store.entry(target, item).unwrap().account(), "luna");
}

#[test]
fn storage_holds_no_plaintext_and_only_opaque_columns() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let vault = store.create_vault("MarkerVaultName").unwrap();
    let folder = store
        .create_folder(vault, "MarkerFolderName", None)
        .unwrap();
    let secret = b"MarkerSecretSeed0123";
    let item = added(
        store
            .add_entry(
                vault,
                otp("MarkerIssuer", "marker-account@example.com", secret),
                false,
            )
            .unwrap(),
    );
    store
        .edit_entry(vault, item, EntryEdit::Folder(Some(folder)))
        .unwrap();
    store
        .edit_entry(
            vault,
            item,
            EntryEdit::Name(Some("MarkerCustomName".to_owned())),
        )
        .unwrap();
    store
        .edit_entry(vault, item, EntryEdit::Tags(vec!["MarkerTag".to_owned()]))
        .unwrap();
    store.trash_entry(vault, item).unwrap();
    store.restore_entry(vault, item).unwrap();
    store.create_recovery_key().unwrap();
    drop(store);

    let bytes = std::fs::read(&path).unwrap();
    let base32 = data_encoding::BASE32_NOPAD.encode(secret);
    for marker in [
        "MarkerVaultName",
        "MarkerFolderName",
        "MarkerIssuer",
        "marker-account",
        "MarkerCustomName",
        "MarkerTag",
        "MarkerSecretSeed",
        "Personal",
        base32.as_str(),
    ] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "{marker} found in the vault file"
        );
    }
    let connection = rusqlite::Connection::open(&path).unwrap();
    let mut columns: Vec<String> = connection
        .prepare(
            "SELECT m.name || '.' || p.name || ':' || p.type FROM sqlite_master m, pragma_table_info(m.name) p
             WHERE m.type = 'table' ORDER BY m.name, p.cid",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    columns.sort();
    assert_eq!(
        columns,
        [
            "manifest_counters.body:BLOB",
            "manifest_counters.counter:INTEGER",
            "manifest_counters.device_id:BLOB",
            "manifest_counters.vault_id:BLOB",
            "manifest_floors.argon2:TEXT",
            "manifest_floors.device_id:BLOB",
            "manifest_floors.min_suite:INTEGER",
            "manifest_floors.vault_id:BLOB",
            "records.envelope:BLOB",
            "records.item_id:BLOB",
            "records.vault_id:BLOB",
            "records.version:INTEGER",
            "records.wrapped_key:BLOB",
            "slots.data:BLOB",
            "slots.name:TEXT",
            "vaults.manifest:BLOB",
            "vaults.vault_id:BLOB",
            "vaults.wrapped_key:BLOB",
        ]
    );
    let slots: Vec<String> = connection
        .prepare("SELECT name FROM slots ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        slots,
        [
            "device",
            "identity",
            "recovery",
            "recovery-public",
            "signers",
            "store"
        ]
    );
}

#[test]
fn a_rolled_back_manifest_or_floor_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let vault = store.create_vault("Calder Works").unwrap();
    drop(store);
    let connection = rusqlite::Connection::open(&path).unwrap();
    let read = |connection: &rusqlite::Connection| -> Vec<u8> {
        connection
            .query_row(
                "SELECT manifest FROM vaults WHERE vault_id = ?1",
                [vault.0],
                |row| row.get(0),
            )
            .unwrap()
    };
    let old = read(&connection);
    drop(connection);
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    store.rename_vault(vault, "Calder Works Ltd").unwrap();
    drop(store);

    let connection = rusqlite::Connection::open(&path).unwrap();
    let current = read(&connection);
    connection
        .execute(
            "UPDATE vaults SET manifest = ?1 WHERE vault_id = ?2",
            rusqlite::params![old, vault.0],
        )
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Rollback)
    );
    connection
        .execute(
            "UPDATE vaults SET manifest = ?1 WHERE vault_id = ?2",
            rusqlite::params![current, vault.0],
        )
        .unwrap();
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
    connection
        .execute(
            "UPDATE manifest_floors SET min_suite = 2 WHERE vault_id = ?1",
            [vault.0],
        )
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Downgrade)
    );
}

#[cfg(unix)]
#[test]
fn the_directory_file_and_journal_are_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let folder = directory.path("nested").join("astra");
    let path = folder.join("vault.sqlite");
    drop(VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).unwrap());
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&folder), 0o700);
    assert_eq!(mode(&path), 0o600);
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch("BEGIN IMMEDIATE; DELETE FROM slots;")
        .unwrap();
    let journal = folder.join("vault.sqlite-journal");
    assert_eq!(mode(&journal), 0o600);
    connection.execute_batch("ROLLBACK;").unwrap();
    assert!(!journal.exists());
    assert_eq!(
        VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).err(),
        Some(VaultError::AlreadyExists)
    );
}

fn manifest_of(path: &std::path::Path, vault: astra_vault::VaultId) -> astra_vault::SignedManifest {
    let bytes: Vec<u8> = rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT manifest FROM vaults WHERE vault_id = ?1",
            [vault.0],
            |row| row.get(0),
        )
        .unwrap();
    astra_vault::SignedManifest::from_cbor(&bytes).unwrap()
}

#[test]
fn a_copied_file_opened_with_the_recovery_key_becomes_a_new_device() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let copy = directory.path("copy.sqlite");
    let first_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&first_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let vault = store.create_vault("Shared").unwrap();
    let first_device = store.device_id();
    drop(store);
    std::fs::copy(&path, &copy).unwrap();

    let mut second = VaultStore::unlock(&copy, Unlock::RecoveryKey(&recovery_key)).unwrap();
    let recovered_device = second.device_id();
    assert_ne!(recovered_device, first_device);
    assert!(!VaultStore::unlock_methods(&copy).unwrap().device);
    let second_key = MemoryDeviceKey::new();
    second.set_device_key(&second_key).unwrap();
    let second_device = second.device_id();
    assert!(second_device != first_device && second_device != recovered_device);
    second.rename_vault(vault, "Renamed on B").unwrap();
    drop(second);

    let mut first = VaultStore::unlock(&path, Unlock::Device(&first_key)).unwrap();
    assert_eq!(first.device_id(), first_device);
    first.rename_vault(vault, "Renamed on A").unwrap();
    drop(first);

    let on_a = *manifest_of(&path, vault).unverified_header();
    let on_b = *manifest_of(&copy, vault).unverified_header();
    assert_eq!((on_a.device, on_b.device), (first_device, second_device));
    assert_eq!(
        VaultStore::unlock(&copy, Unlock::Device(&first_key)).err(),
        Some(VaultError::Crypto(astra_crypto::CryptoError::Decrypt))
    );
    assert_eq!(
        VaultStore::unlock(&copy, Unlock::Device(&second_key))
            .unwrap()
            .vault(vault)
            .unwrap()
            .name(),
        "Renamed on B"
    );
}

#[test]
fn a_manifest_from_an_unknown_or_superseded_signer_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let copy = directory.path("copy.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let vault = store.create_vault("Shared").unwrap();
    drop(store);
    std::fs::copy(&path, &copy).unwrap();
    drop(VaultStore::unlock(&copy, Unlock::RecoveryKey(&recovery_key)).unwrap());
    let read = |path: &std::path::Path| -> Vec<u8> {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT manifest FROM vaults WHERE vault_id = ?1",
                [vault.0],
                |row| row.get(0),
            )
            .unwrap()
    };
    let write = |path: &std::path::Path, manifest: &[u8]| {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute(
                "UPDATE vaults SET manifest = ?1 WHERE vault_id = ?2",
                rusqlite::params![manifest, vault.0],
            )
            .unwrap();
    };
    let original = read(&path);
    write(&path, &read(&copy));
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::UnknownSigner)
    );
    write(&path, &original);
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    store.set_device_key(&device_key).unwrap();
    drop(store);
    write(&path, &original);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::UnknownSigner)
    );
}

#[test]
fn lowering_a_manifest_floor_row_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(b"old constrained password", Argon2Profile::Constrained)
        .unwrap();
    let old: Vec<u8> = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT data FROM slots WHERE name = 'password'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    store
        .set_master_password(b"new standard password", Argon2Profile::Standard)
        .unwrap();
    let personal = store.personal_vault();
    drop(store);
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("UPDATE slots SET data = ?1 WHERE name = 'password'", [old])
        .unwrap();
    connection
        .execute("UPDATE manifest_floors SET argon2 = 'constrained'", [])
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"old constrained password")).err(),
        Some(VaultError::Downgrade)
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Downgrade)
    );
    connection
        .execute(
            "UPDATE manifest_floors SET argon2 = 'standard', min_suite = 0",
            [],
        )
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Downgrade)
    );
    connection
        .execute("UPDATE manifest_floors SET min_suite = 1", [])
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"old constrained password")).err(),
        Some(VaultError::Downgrade)
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Downgrade)
    );
    assert_eq!(
        manifest_of(&path, personal).unverified_header().argon2,
        Argon2Profile::Standard
    );
}

#[test]
fn copies_made_after_a_recovery_unlock_still_become_separate_devices() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let copy = directory.path("copy.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let recovered = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key))
        .unwrap()
        .device_id();
    std::fs::copy(&path, &copy).unwrap();
    let first = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    let second = VaultStore::unlock(&copy, Unlock::RecoveryKey(&recovery_key)).unwrap();
    assert!(first.device_id() != second.device_id());
    assert!(first.device_id() != recovered && second.device_id() != recovered);
    let personal = first.personal_vault();
    assert!(
        manifest_of(&path, personal).unverified_header().device
            != manifest_of(&copy, personal).unverified_header().device
    );
}

#[test]
fn a_password_only_store_is_a_new_device_on_every_unlock() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let created = VaultStore::create(
        &path,
        Protection::Password(b"long master password", Argon2Profile::Constrained),
    )
    .unwrap()
    .device_id();
    let first = VaultStore::unlock(&path, Unlock::Password(b"long master password"))
        .unwrap()
        .device_id();
    let second = VaultStore::unlock(&path, Unlock::Password(b"long master password"))
        .unwrap()
        .device_id();
    assert!(created != first && first != second);
}
