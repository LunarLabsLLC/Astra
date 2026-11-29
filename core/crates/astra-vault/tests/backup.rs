mod support;

use astra_crypto::Argon2Profile;
use astra_vault::{
    AddOutcome, BackupFile, BackupProtection, BackupUnlock, EntryEdit, Protection, RestoreReport,
    VaultError, VaultStore,
};
use support::{MemoryDeviceKey, TempDir, otp};

const SECRET: &[u8] = b"12345678901234567890";

fn added(outcome: AddOutcome) -> astra_vault::ItemId {
    match outcome {
        AddOutcome::Added(id) => id,
        other => panic!("not added: {other:?}"),
    }
}

fn populated(directory: &TempDir, device_key: &MemoryDeviceKey) -> VaultStore {
    let mut store = VaultStore::create(
        &directory.path("source.sqlite"),
        Protection::Device(device_key),
    )
    .unwrap();
    let personal = store.personal_vault();
    let client = store.create_vault("Calder Works").unwrap();
    let folder = store.create_folder(personal, "Work", None).unwrap();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", SECRET), false)
            .unwrap(),
    );
    store
        .edit_entry(personal, item, EntryEdit::Folder(Some(folder)))
        .unwrap();
    added(
        store
            .add_entry(
                client,
                otp("Fastmail", "billing", b"client secret seed"),
                false,
            )
            .unwrap(),
    );
    let trashed = added(
        store
            .add_entry(personal, otp("Old", "gone", b"trashed secret seed"), false)
            .unwrap(),
    );
    store.trash_entry(personal, trashed).unwrap();
    store
}

#[test]
fn a_wrong_password_restores_nothing() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let source = populated(&directory, &device_key);
    let bytes = source
        .create_backup(BackupProtection::Password(b"backup password"))
        .unwrap();
    let backup = BackupFile::from_bytes(&bytes).unwrap();
    assert!(backup.has_password_slot() && !backup.has_recovery_slot());
    assert!(
        backup
            .open(BackupUnlock::Password(b"backup passwore"))
            .is_err()
    );
    let target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    assert_eq!(target.vaults().len(), 1);
    assert!(target.entries(target.personal_vault()).unwrap().is_empty());
}

#[test]
fn restoring_twice_adds_nothing_the_second_time() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    let bytes = source.create_backup(BackupProtection::RecoveryKey).unwrap();
    let contents = BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(BackupUnlock::RecoveryKey(&recovery_key))
        .unwrap();
    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    assert_eq!(
        target.restore_backup(&contents).unwrap(),
        RestoreReport {
            vaults_created: 1,
            folders_created: 1,
            added: 2,
            duplicates: 0,
            seed_swaps: 0
        }
    );
    assert_eq!(
        target.restore_backup(&contents).unwrap(),
        RestoreReport {
            duplicates: 2,
            ..RestoreReport::default()
        }
    );
    assert!(target.trash().is_empty());
}

#[test]
fn a_seed_swap_in_a_backup_is_flagged_and_not_added() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let source = populated(&directory, &device_key);
    let bytes = source
        .create_backup(BackupProtection::Password(b"backup password"))
        .unwrap();
    let contents = BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(BackupUnlock::Password(b"backup password"))
        .unwrap();
    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = target.personal_vault();
    let mine = added(
        target
            .add_entry(personal, otp("GitHub", "luna", b"a different seed"), false)
            .unwrap(),
    );
    let report = target.restore_backup(&contents).unwrap();
    assert_eq!((report.added, report.seed_swaps), (1, 1));
    assert_eq!(target.entries(personal).unwrap().len(), 1);
    assert_eq!(target.entries(personal).unwrap()[0].0, mine);
}

#[test]
fn recovery_protection_needs_a_recovery_key_and_backups_hold_no_plaintext() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    assert_eq!(
        source.create_backup(BackupProtection::RecoveryKey).err(),
        Some(VaultError::NoRecoveryKey)
    );
    source.create_recovery_key().unwrap();
    let bytes = source
        .create_backup(BackupProtection::RecoveryKeyAndPassword(b"backup password"))
        .unwrap();
    let backup = BackupFile::from_bytes(&bytes).unwrap();
    assert!(backup.has_password_slot() && backup.has_recovery_slot());
    for marker in [
        "GitHub",
        "Calder Works",
        "Fastmail",
        "Work",
        "Personal",
        "luna",
    ] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "{marker} found in the backup"
        );
    }
    assert!(!bytes.windows(SECRET.len()).any(|window| window == SECRET));
    let master = VaultStore::create(
        &directory.path("master.sqlite"),
        Protection::Password(b"master password", Argon2Profile::Constrained),
    )
    .unwrap();
    assert!(
        master
            .create_backup(BackupProtection::Password(b"backup only password"))
            .is_ok()
    );
}
