use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use astra_crypto::KEY_LEN;
use zeroize::Zeroizing;

use super::view::{AccountEdit, Addition, Direction, EntryRef, Filter, NewAccount, Protection};
use super::{Clipboard, Desktop, DeviceKey, Keystore, KeystoreError, Theme, UiError};

const PASSWORD: &str = "correct horse battery staple twice";
const SECRET: &str = "JBSWY3DPEHPK3PXP";

struct MemoryKeystore {
    present: AtomicBool,
    failing: AtomicBool,
    created: AtomicU64,
    items: Mutex<BTreeMap<String, Vec<u8>>>,
    anchors: Mutex<BTreeMap<String, (u64, [u8; KEY_LEN])>>,
    gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    fail_reads: AtomicBool,
    anchor_writes: AtomicU64,
}

impl Default for MemoryKeystore {
    fn default() -> Self {
        Self {
            present: AtomicBool::new(false),
            failing: AtomicBool::new(false),
            created: AtomicU64::new(0),
            items: Mutex::new(BTreeMap::new()),
            anchors: Mutex::new(BTreeMap::new()),
            gate: Mutex::new(None),
            fail_reads: AtomicBool::new(false),
            anchor_writes: AtomicU64::new(u64::MAX),
        }
    }
}

impl MemoryKeystore {
    fn count(&self) -> usize {
        self.items.lock().unwrap().len()
    }

    fn forget_all(&self) {
        self.items.lock().unwrap().clear();
    }
}

impl Keystore for Arc<MemoryKeystore> {
    fn available(&self) -> bool {
        self.present.load(Ordering::SeqCst)
    }

    fn create(&self, binding: &str) -> Result<DeviceKey, KeystoreError> {
        let mut items = self.items.lock().unwrap();
        if items.contains_key(binding) {
            return Err(KeystoreError::Exists);
        }
        let secret = DeviceKey::generate_secret()?;
        self.created.fetch_add(1, Ordering::SeqCst);
        items.insert(binding.to_owned(), secret.to_vec());
        DeviceKey::from_secret(secret.as_slice())
    }

    fn load(&self, binding: &str) -> Result<DeviceKey, KeystoreError> {
        if let Some((started, go)) = self.gate.lock().unwrap().take() {
            started.send(()).unwrap();
            go.recv().unwrap();
        }
        if !self.present.load(Ordering::SeqCst) {
            return Err(KeystoreError::Unavailable);
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(KeystoreError::Failed);
        }
        let items = self.items.lock().unwrap();
        DeviceKey::from_secret(items.get(binding).ok_or(KeystoreError::Missing)?)
    }

    fn remove(&self, binding: &str) {
        self.items.lock().unwrap().remove(binding);
    }

    fn read_anchor(&self, store: &str) -> Result<Option<(u64, [u8; KEY_LEN])>, KeystoreError> {
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(KeystoreError::Failed);
        }
        Ok(self.anchors.lock().unwrap().get(store).copied())
    }

    fn write_anchor(
        &self,
        store: &str,
        generation: u64,
        digest: &[u8; KEY_LEN],
    ) -> Result<(), KeystoreError> {
        let left = self.anchor_writes.load(Ordering::SeqCst);
        if left == 0 {
            return Err(KeystoreError::Failed);
        }
        if left != u64::MAX {
            self.anchor_writes.fetch_sub(1, Ordering::SeqCst);
        }
        self.anchors
            .lock()
            .unwrap()
            .insert(store.to_owned(), (generation, *digest));
        Ok(())
    }
}

#[derive(Default)]
struct RecordingClipboard {
    copied: Mutex<Vec<(String, u32)>>,
    cleared: Mutex<Vec<String>>,
    owned_clears: AtomicU64,
    text: Mutex<Vec<String>>,
    events: Mutex<Vec<&'static str>>,
    copy_gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

impl Clipboard for Arc<RecordingClipboard> {
    fn copy_secret(&self, text: Zeroizing<String>, clear_after: u32) {
        if let Some((started, go)) = self.copy_gate.lock().unwrap().take() {
            started.send(()).unwrap();
            go.recv().unwrap();
        }
        self.events.lock().unwrap().push("copy");
        self.copied
            .lock()
            .unwrap()
            .push((text.as_str().to_owned(), clear_after));
    }

    fn clear_if_holds(&self, text: Zeroizing<String>) {
        self.cleared.lock().unwrap().push(text.as_str().to_owned());
    }

    fn clear_owned(&self) {
        self.events.lock().unwrap().push("clear");
        self.owned_clears.fetch_add(1, Ordering::SeqCst);
    }

    fn copy_text(&self, text: &str) {
        self.text.lock().unwrap().push(text.to_owned());
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    desktop: Arc<Desktop>,
    keystore: Arc<MemoryKeystore>,
    clipboard: Arc<RecordingClipboard>,
}

fn fixture(keyring: bool) -> Fixture {
    let keystore = Arc::new(MemoryKeystore {
        present: AtomicBool::new(keyring),
        ..MemoryKeystore::default()
    });
    fixture_with(keystore)
}

fn fixture_with(keystore: Arc<MemoryKeystore>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let clipboard = Arc::new(RecordingClipboard::default());
    let desktop = Arc::new(Desktop::new(
        dir.path().join("data"),
        dir.path().join("config"),
        Box::new(keystore.clone()),
        Box::new(clipboard.clone()),
    ));
    Fixture {
        _dir: dir,
        desktop,
        keystore,
        clipboard,
    }
}

fn password() -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(PASSWORD.to_owned()))
}

fn personal(desktop: &Desktop) -> String {
    desktop.library().unwrap().vaults[0].id.clone()
}

fn add(desktop: &Desktop, setup: &str, issuer: &str, account: &str) -> Addition {
    desktop
        .add_account(NewAccount {
            setup: setup.to_owned(),
            issuer: Some(issuer.to_owned()),
            account: account.to_owned(),
            vault: personal(desktop),
            folder: None,
            second_account: false,
        })
        .unwrap()
}

fn added_ref(added: &Addition) -> (String, String) {
    match added {
        Addition::Added { place } => (place.vault.clone(), place.id.clone()),
        other => panic!("not added: {other:?}"),
    }
}

fn entry(pair: &(String, String)) -> EntryRef {
    EntryRef {
        vault: pair.0.clone(),
        id: pair.1.clone(),
    }
}

#[test]
fn a_rolled_back_vault_file_is_refused() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    fixture.desktop.lock();
    let path = fixture._dir.path().join("data/vault.sqlite");
    let rolled = fixture._dir.path().join("data/rolled.sqlite");
    std::fs::copy(&path, &rolled).unwrap();
    fixture.desktop.unlock(password()).unwrap();
    fixture
        .desktop
        .create_folder(&personal(&fixture.desktop), "Work", None)
        .unwrap();
    fixture.desktop.lock();
    std::fs::copy(&rolled, &path).unwrap();
    assert_eq!(fixture.desktop.unlock(password()), Err(UiError::Rollback));
    assert!(!fixture.desktop.is_unlocked());
}

#[test]
fn a_keyring_that_answered_does_not_open_without_the_anchor() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    fixture.desktop.lock();
    fixture.keystore.present.store(false, Ordering::SeqCst);
    assert_eq!(fixture.desktop.unlock(password()), Err(UiError::Storage));
    assert!(!fixture.desktop.is_unlocked());
    fixture.keystore.present.store(true, Ordering::SeqCst);
    fixture.keystore.fail_reads.store(true, Ordering::SeqCst);
    assert_eq!(fixture.desktop.unlock(password()), Err(UiError::Storage));
    assert!(!fixture.desktop.is_unlocked());
}

#[test]
fn a_fresh_session_without_the_keyring_does_not_leave_an_anchored_vault_ahead() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    let pair = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    fixture.desktop.lock();
    let restart = |keystore: Arc<MemoryKeystore>| {
        Desktop::new(
            fixture._dir.path().join("data"),
            fixture._dir.path().join("config"),
            Box::new(keystore),
            Box::new(fixture.clipboard.clone()),
        )
    };
    let without_keyring = restart(Arc::new(MemoryKeystore::default()));
    let refused = without_keyring.unlock(password());
    if refused.is_ok() {
        without_keyring.set_favourite(&entry(&pair), true).unwrap();
        without_keyring.lock();
    }
    let with_keyring = restart(fixture.keystore.clone());
    assert_eq!(
        with_keyring.unlock(password()),
        Ok(Protection::DesktopKeyring)
    );
    assert_eq!(refused, Err(UiError::Keyring));
    assert!(!without_keyring.is_unlocked());
}

#[test]
fn a_failed_anchor_write_on_resume_is_not_a_successful_unlock() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(true).unwrap();
    let status = fixture.desktop.status().unwrap();
    assert!(status.keyring && status.password);
    let recovery_key = astra_crypto::RecoveryKey::parse(&groups.join("-")).unwrap();
    let binding = std::fs::read_to_string(&fixture.desktop.binding_path).unwrap();
    let device_key = fixture.keystore.load(binding.trim()).unwrap();
    fixture.keystore.anchor_writes.store(1, Ordering::SeqCst);
    assert_eq!(
        fixture.desktop.with(|session| {
            session.store.rotate_keys(astra_vault::Rotation {
                recovery: astra_vault::RotationRecovery::Entered(&recovery_key),
                device_key: Some(&device_key),
                password: Some(astra_vault::RotationPassword::Current(PASSWORD.as_bytes())),
            })?;
            Ok(())
        }),
        Err(UiError::Storage)
    );
    assert!(
        fixture
            .desktop
            .with(|session| Ok(session.store.rotation_pending()?))
            .unwrap()
    );
    fixture.keystore.anchor_writes.store(2, Ordering::SeqCst);
    fixture.desktop.lock();
    assert_eq!(fixture.desktop.unlock(password()), Err(UiError::Storage));
    assert!(!fixture.desktop.is_unlocked());
    fixture
        .keystore
        .anchor_writes
        .store(u64::MAX, Ordering::SeqCst);
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_missing_anchor_is_reported_without_the_stamp() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    assert!(!fixture.desktop.status().unwrap().anchor_recreated);
    fixture.desktop.lock();
    fixture.keystore.anchors.lock().unwrap().clear();
    fixture.desktop.unlock(password()).unwrap();
    assert!(fixture.desktop.status().unwrap().anchor_recreated);
    fixture.desktop.lock();
    fixture.desktop.unlock(password()).unwrap();
    assert!(!fixture.desktop.status().unwrap().anchor_recreated);
}

#[test]
fn a_keyring_vault_unlocks_with_the_keyring_alone() {
    let fixture = fixture(true);
    let status = fixture.desktop.status().unwrap();
    assert!(!status.exists && status.keyring);
    assert_eq!(
        fixture.desktop.create_vault(None).unwrap(),
        Protection::DesktopKeyring
    );
    assert!(fixture.desktop.lock());
    let status = fixture.desktop.status().unwrap();
    assert!(status.exists && status.keyring && !status.password && !status.unlocked);
    assert_eq!(
        fixture.desktop.unlock(None).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn without_a_keyring_a_master_password_is_required() {
    let fixture = fixture(false);
    assert_eq!(
        fixture.desktop.create_vault(None),
        Err(UiError::PasswordRequired)
    );
    assert_eq!(
        fixture
            .desktop
            .create_vault(Some(Zeroizing::new("short".to_owned()))),
        Err(UiError::WeakPassword)
    );
    assert_eq!(
        fixture.desktop.create_vault(password()).unwrap(),
        Protection::PasswordOnly
    );
    fixture.desktop.lock();
    assert_eq!(
        fixture.desktop.unlock(Some(Zeroizing::new(
            "the wrong master password here".to_owned()
        ))),
        Err(UiError::WrongPassword)
    );
    assert!(!fixture.desktop.is_unlocked());
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::PasswordOnly
    );
}

#[test]
fn a_keyring_vault_with_a_master_password_still_asks_for_it() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    fixture.desktop.lock();
    assert!(fixture.desktop.status().unwrap().password);
    assert_eq!(fixture.desktop.unlock(None), Err(UiError::PasswordRequired));
    assert_eq!(
        fixture.desktop.unlock(Some(Zeroizing::new(
            "the wrong master password here".to_owned()
        ))),
        Err(UiError::WrongPassword)
    );
    assert!(!fixture.desktop.is_unlocked());
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_lost_keyring_item_is_replaced_after_a_master_password_unlock() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    fixture.desktop.lock();
    fixture.keystore.forget_all();
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
    assert_eq!(fixture.keystore.count(), 1);
    fixture
        .desktop
        .create_folder(&personal(&fixture.desktop), "Work", None)
        .unwrap();
    fixture.desktop.lock();
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_password_that_cannot_enrol_makes_no_keyring_item_until_a_keyring_unlock_seals_it() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(true).unwrap();
    fixture.desktop.lock();
    fixture.keystore.forget_all();
    assert_eq!(
        fixture
            .desktop
            .unlock_with_recovery_key(&groups.join(" "))
            .unwrap(),
        Protection::DesktopKeyring
    );
    fixture.desktop.lock();
    let binding = fixture.keystore.items.lock().unwrap().clone();
    fixture.keystore.forget_all();
    let created = fixture.keystore.created.load(Ordering::SeqCst);
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::PasswordOnly
    );
    assert_eq!(fixture.keystore.created.load(Ordering::SeqCst), created);
    assert_eq!(fixture.keystore.count(), 0);
    assert_eq!(
        fixture
            .desktop
            .create_folder(&personal(&fixture.desktop), "Refused", None)
            .err(),
        Some(UiError::Internal)
    );
    fixture.desktop.lock();
    *fixture.keystore.items.lock().unwrap() = binding;
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
    fixture.desktop.lock();
    fixture.keystore.forget_all();
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
    fixture
        .desktop
        .create_folder(&personal(&fixture.desktop), "Work", None)
        .unwrap();
}

#[test]
fn a_keyring_only_vault_without_its_key_reports_the_key_missing() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();
    fixture.keystore.forget_all();
    assert_eq!(fixture.desktop.unlock(None), Err(UiError::KeyMissing));
}

#[test]
fn a_failed_create_leaves_no_keyring_item_and_no_file() {
    let fixture = fixture(true);
    assert_eq!(
        fixture
            .desktop
            .create_vault(Some(Zeroizing::new("aaaaaaaaaaaaaaaaaaaa".to_owned()))),
        Err(UiError::WeakPassword)
    );
    assert_eq!(fixture.keystore.count(), 0);
    assert!(!fixture.desktop.status().unwrap().exists);
}

#[test]
fn the_recovery_key_waits_sealed_in_the_store_until_the_person_confirms_saving_it() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    assert_eq!(groups.len(), 14);
    assert!(groups.iter().all(|group| group.len() == 4));
    assert_eq!(fixture.desktop.copy_recovery_key().unwrap(), 30);
    assert_eq!(
        fixture.clipboard.copied.lock().unwrap()[0].0,
        groups.join("-")
    );
    fixture.desktop.lock();
    assert!(!fixture.desktop.is_unlocked());
    assert!(!fixture.desktop.status().unwrap().recovery_pending);
    assert_eq!(fixture.desktop.take_recovery_key(), Err(UiError::Locked));
    let restarted = Desktop::new(
        fixture._dir.path().join("data"),
        fixture._dir.path().join("config"),
        Box::new(fixture.keystore.clone()),
        Box::new(fixture.clipboard.clone()),
    );
    restarted.unlock(None).unwrap();
    assert!(restarted.status().unwrap().recovery_pending);
    assert_eq!(restarted.take_recovery_key().unwrap(), Some(groups.clone()));
    restarted.lock();
    fixture.desktop.unlock(None).unwrap();
    assert!(fixture.desktop.status().unwrap().recovery_pending);
    assert_eq!(fixture.desktop.take_recovery_key().unwrap(), Some(groups));
    fixture.desktop.finish_recovery_key(true).unwrap();
    assert_eq!(fixture.desktop.take_recovery_key().unwrap(), None);
    assert_eq!(fixture.desktop.copy_recovery_key(), Err(UiError::NotFound));
    fixture.desktop.lock();
    fixture.desktop.unlock(None).unwrap();
    assert!(!fixture.desktop.status().unwrap().recovery_pending);
    assert_eq!(fixture.desktop.take_recovery_key().unwrap(), None);
}

#[test]
fn a_recovery_key_left_in_the_store_is_confirmed_without_a_session_replacement() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let status = fixture.desktop.status().unwrap();
    assert!(status.recovery_pending);
    assert!(!status.recovery_replacement);
    assert_eq!(
        fixture.desktop.finish_recovery_replacement(true, None),
        Err(UiError::NotFound)
    );
    fixture
        .desktop
        .finish_recovery_replacement(false, None)
        .unwrap();
    assert!(fixture.desktop.status().unwrap().recovery_pending);
    fixture.desktop.finish_recovery_key(true).unwrap();
    let status = fixture.desktop.status().unwrap();
    assert!(!status.recovery_pending);
    assert!(status.recovery_key_saved);
}

#[test]
fn a_replacement_key_held_by_the_session_is_reported_as_a_replacement() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    saved_recovery_key(&fixture.desktop);
    assert!(!fixture.desktop.status().unwrap().recovery_replacement);
    fixture
        .desktop
        .with(|session| {
            session.replacement_recovery =
                Some(Arc::new(astra_crypto::RecoveryKey::generate().unwrap()));
            Ok(())
        })
        .unwrap();
    let status = fixture.desktop.status().unwrap();
    assert!(status.recovery_pending);
    assert!(status.recovery_replacement);
    fixture
        .desktop
        .finish_recovery_replacement(false, None)
        .unwrap();
    let status = fixture.desktop.status().unwrap();
    assert!(!status.recovery_pending);
    assert!(!status.recovery_replacement);
}

#[test]
fn a_skipped_recovery_key_is_dropped_and_never_marked_as_saved() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(false).unwrap();
    assert_eq!(fixture.desktop.take_recovery_key().unwrap(), None);
    let displayed = fixture
        .desktop
        .with(|session| Ok(session.store.recovery_key_displayed()))
        .unwrap();
    assert!(!displayed);
}

#[test]
fn two_creates_at_once_make_one_vault_and_one_keyring_item() {
    let fixture = fixture(true);
    let runs: Vec<_> = (0..4)
        .map(|_| {
            let desktop = fixture.desktop.clone();
            std::thread::spawn(move || desktop.create_vault(None))
        })
        .collect();
    let results: Vec<_> = runs.into_iter().map(|run| run.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .filter(|result| result.is_err())
            .all(|result| *result == Err(UiError::Exists))
    );
    assert_eq!(fixture.keystore.count(), 1);
    fixture.desktop.lock();
    assert_eq!(
        fixture.desktop.unlock(None).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn each_vault_has_its_own_keyring_item() {
    let keystore = Arc::new(MemoryKeystore {
        present: AtomicBool::new(true),
        ..MemoryKeystore::default()
    });
    let first = fixture_with(keystore.clone());
    let second = fixture_with(keystore.clone());
    first.desktop.create_vault(None).unwrap();
    second.desktop.create_vault(None).unwrap();
    assert_eq!(keystore.count(), 2);
    for desktop in [&first.desktop, &second.desktop] {
        desktop.lock();
        assert_eq!(desktop.unlock(None).unwrap(), Protection::DesktopKeyring);
    }
}

#[test]
fn a_refused_keyring_prompt_is_a_keyring_error_not_a_missing_key() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();
    fixture.keystore.failing.store(true, Ordering::SeqCst);
    assert_eq!(fixture.desktop.unlock(None), Err(UiError::Keyring));
    fixture.keystore.failing.store(false, Ordering::SeqCst);
    assert_eq!(
        fixture.desktop.unlock(None).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_keyring_failure_with_a_master_password_unlocks_without_replacing_the_key() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(password()).unwrap();
    fixture.desktop.lock();
    fixture.keystore.failing.store(true, Ordering::SeqCst);
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::PasswordOnly
    );
    assert_eq!(fixture.keystore.count(), 1);
}

#[test]
fn a_lock_during_unlock_discards_the_unlocked_store() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();
    let (started_tx, started_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel();
    *fixture.keystore.gate.lock().unwrap() = Some((started_tx, go_rx));
    let desktop = fixture.desktop.clone();
    let unlocking = std::thread::spawn(move || desktop.unlock(None));
    started_rx.recv().unwrap();
    fixture.desktop.lock();
    go_tx.send(()).unwrap();
    assert_eq!(unlocking.join().unwrap(), Err(UiError::Locked));
    assert!(!fixture.desktop.is_unlocked());
}

#[test]
fn a_lock_clears_what_astra_put_on_the_clipboard() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();
    assert_eq!(fixture.clipboard.owned_clears.load(Ordering::SeqCst), 1);
}

#[test]
fn the_recovery_key_opens_a_vault_whose_keyring_item_is_gone_and_re_enrols() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(true).unwrap();
    fixture.desktop.lock();
    fixture.keystore.forget_all();
    assert_eq!(fixture.desktop.unlock(None), Err(UiError::KeyMissing));
    assert_eq!(
        fixture.desktop.unlock_with_recovery_key("AAAA-BBBB"),
        Err(UiError::RecoveryKeyMistyped)
    );
    let other = astra_crypto::RecoveryKey::generate().unwrap().encode();
    assert_eq!(
        fixture.desktop.unlock_with_recovery_key(&other),
        Err(UiError::RecoveryKeyWrong)
    );
    assert_eq!(
        fixture
            .desktop
            .unlock_with_recovery_key(&groups.join(" ").to_lowercase())
            .unwrap(),
        Protection::DesktopKeyring
    );
    assert_eq!(fixture.keystore.count(), 1);
    fixture.desktop.lock();
    assert_eq!(
        fixture.desktop.unlock(None).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_master_password_is_set_with_the_recovery_key_and_then_asked_for() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(true).unwrap();
    let recovery_key = groups.join("-");
    assert_eq!(
        fixture.desktop.set_master_password(
            &recovery_key,
            Zeroizing::new("short".to_owned()),
            false
        ),
        Err(UiError::WeakPassword)
    );
    let other = astra_crypto::RecoveryKey::generate().unwrap().encode();
    assert_eq!(
        fixture
            .desktop
            .set_master_password(&other, password().unwrap(), false),
        Err(UiError::RecoveryKeyWrong)
    );
    fixture
        .desktop
        .set_master_password(&recovery_key, password().unwrap(), false)
        .unwrap();
    fixture.desktop.lock();
    assert!(fixture.desktop.status().unwrap().password);
    assert_eq!(fixture.desktop.unlock(None), Err(UiError::PasswordRequired));
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn password_reentry_blocks_codes_until_resealed_across_relock_and_restart() {
    let fixture = fixture(true);
    let desktop = &fixture.desktop;
    desktop.create_vault(Some(password().unwrap())).unwrap();
    let recovery = desktop.take_recovery_key().unwrap().unwrap().join("-");
    desktop.finish_recovery_key(true).unwrap();
    let device_key = desktop.sealed_device_key().unwrap().unwrap();
    let entered = astra_crypto::RecoveryKey::parse(&recovery).unwrap();
    desktop
        .write(|session| {
            session.store.rotate_keys(astra_vault::Rotation {
                recovery: astra_vault::RotationRecovery::Entered(&entered),
                device_key: Some(&device_key),
                password: None,
            })?;
            Ok(())
        })
        .unwrap();
    desktop.lock();
    assert!(!desktop.status().unwrap().password_reentry);
    desktop.unlock(None).unwrap();
    assert!(desktop.status().unwrap().password_reentry);
    assert!(matches!(desktop.library(), Err(UiError::Locked)));
    desktop.lock();

    let restarted = Desktop::new(
        fixture._dir.path().join("data"),
        fixture._dir.path().join("config"),
        Box::new(fixture.keystore.clone()),
        Box::new(fixture.clipboard.clone()),
    );
    assert!(!restarted.status().unwrap().password_reentry);
    restarted.unlock(None).unwrap();
    assert!(restarted.status().unwrap().password_reentry);
    assert!(matches!(restarted.library(), Err(UiError::Locked)));
    let wrong = astra_crypto::RecoveryKey::generate().unwrap().encode();
    assert_eq!(
        restarted.set_master_password(&wrong, password().unwrap(), false),
        Err(UiError::RecoveryKeyWrong)
    );
    restarted
        .set_master_password(&recovery, password().unwrap(), false)
        .unwrap();
    assert!(!restarted.status().unwrap().password_reentry);
    assert!(restarted.library().is_ok());
    restarted.lock();
    restarted.unlock(password()).unwrap();
    assert!(!restarted.status().unwrap().password_reentry);
}

#[test]
fn a_master_password_that_may_have_leaked_rotates_every_key() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(true).unwrap();
    let recovery_key = groups.join("-");
    fixture
        .desktop
        .set_master_password(&recovery_key, password().unwrap(), false)
        .unwrap();
    let replacement = || Some(Zeroizing::new("an entirely new master password".to_owned()));
    let other = astra_crypto::RecoveryKey::generate().unwrap().encode();
    assert_eq!(
        fixture
            .desktop
            .set_master_password(&other, replacement().unwrap(), true),
        Err(UiError::RecoveryKeyWrong)
    );
    fixture
        .desktop
        .set_master_password(&recovery_key, replacement().unwrap(), true)
        .unwrap();
    fixture.desktop.lock();
    assert!(fixture.desktop.unlock(password()).is_err());
    assert_eq!(
        fixture.desktop.unlock(replacement()).unwrap(),
        Protection::DesktopKeyring
    );
    assert!(!fixture.desktop.status().unwrap().password_reentry);
    fixture.desktop.lock();
    assert!(
        fixture
            .desktop
            .unlock_with_recovery_key(&recovery_key)
            .is_ok()
    );
}

#[test]
fn a_counter_code_is_made_only_by_next_code_and_kept_until_lock() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let added = fixture
        .desktop
        .add_account(NewAccount {
            setup: format!("otpauth://hotp/Bank:mira?secret={SECRET}&counter=0&issuer=Bank"),
            issuer: Some("Bank".to_owned()),
            account: "mira".to_owned(),
            vault: personal(&fixture.desktop),
            folder: None,
            second_account: false,
        })
        .unwrap();
    let pair = added_ref(&added);
    assert_eq!(fixture.desktop.codes(&[entry(&pair)]).unwrap(), vec![None]);
    assert_eq!(
        fixture.desktop.copy_code(&entry(&pair)),
        Err(UiError::CodeHidden)
    );
    fixture.desktop.next_code(&entry(&pair)).unwrap();
    let first = fixture.desktop.codes(&[entry(&pair)]).unwrap()[0]
        .clone()
        .unwrap()
        .code;
    fixture.desktop.copy_code(&entry(&pair)).unwrap();
    fixture.desktop.copy_code(&entry(&pair)).unwrap();
    let copied: Vec<String> = fixture
        .clipboard
        .copied
        .lock()
        .unwrap()
        .iter()
        .map(|(text, _)| text.clone())
        .collect();
    assert_eq!(
        copied[copied.len() - 3..],
        [first.clone(), first.clone(), first.clone()]
    );
    fixture.desktop.next_code(&entry(&pair)).unwrap();
    let second = fixture.desktop.codes(&[entry(&pair)]).unwrap()[0]
        .clone()
        .unwrap()
        .code;
    assert_ne!(first, second);
    fixture.desktop.lock();
    fixture.desktop.unlock(None).unwrap();
    assert_eq!(fixture.desktop.codes(&[entry(&pair)]).unwrap(), vec![None]);
}

#[test]
fn the_quick_search_command_is_copied_as_plain_text() {
    let fixture = fixture(true);
    fixture.desktop.copy_quick_search_command();
    assert_eq!(
        fixture.clipboard.text.lock().unwrap()[0],
        "astra-desktop --quick-search"
    );
}

#[test]
fn a_locked_desktop_refuses_every_vault_call() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();
    assert_eq!(fixture.desktop.library(), Err(UiError::Locked));
    assert_eq!(fixture.desktop.entries(&Filter::All), Err(UiError::Locked));
    assert_eq!(fixture.desktop.search("git"), Err(UiError::Locked));
    assert_eq!(fixture.desktop.take_recovery_key(), Err(UiError::Locked));
}

#[test]
fn an_added_key_makes_the_standard_code_and_copies_it() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let added = add(
        &fixture.desktop,
        "jbsw y3dp ehpk 3pxp",
        "GitHub",
        "mira-okafor",
    );
    let pair = added_ref(&added);
    let rows = fixture.desktop.entries(&Filter::All).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].issuer.as_deref(), Some("GitHub"));
    assert_eq!(rows[0].vault_name, "Personal");
    assert_eq!(rows[0].period, Some(30));
    let codes = fixture.desktop.codes(&[entry(&pair)]).unwrap();
    let code = codes[0].as_ref().unwrap();
    assert_eq!(code.code.len(), 6);
    assert!((1..=30).contains(&code.remaining));
    fixture.desktop.copy_code(&entry(&pair)).unwrap();
    let copied = fixture.clipboard.copied.lock().unwrap();
    assert_eq!(copied[0].1, 30);
    assert_eq!(copied[0].0.len(), 6);
    assert_eq!(
        fixture.clipboard.cleared.lock().unwrap()[0],
        "jbsw y3dp ehpk 3pxp"
    );
}

#[test]
fn a_pasted_link_fills_the_fields_and_never_returns_the_key() {
    let link = format!("otpauth://totp/GitHub:mira%40scala.gg?secret={SECRET}&issuer=GitHub");
    let preview = Desktop::inspect_setup(&link).unwrap();
    assert!(preview.link);
    assert_eq!(preview.issuer.as_deref(), Some("GitHub"));
    assert_eq!(preview.account.as_deref(), Some("mira@scala.gg"));
    let shown = serde_json::to_string(&preview).unwrap();
    assert!(!shown.contains(SECRET));
    assert_eq!(
        Desktop::inspect_setup("JBSW Y3DP EHPK 3PX8"),
        Err(UiError::InvalidKey)
    );
    assert_eq!(
        Desktop::inspect_setup("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"),
        Err(UiError::NotSetupLink)
    );
}

#[test]
fn rows_and_codes_never_carry_the_setup_key() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let pair = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    let rows = serde_json::to_string(&fixture.desktop.entries(&Filter::All).unwrap()).unwrap();
    let codes = serde_json::to_string(&fixture.desktop.codes(&[entry(&pair)]).unwrap()).unwrap();
    let library = serde_json::to_string(&fixture.desktop.library().unwrap()).unwrap();
    for text in [rows, codes, library] {
        assert!(!text.contains(SECRET));
        assert!(!text.to_lowercase().contains("secret"));
    }
}

#[test]
fn the_same_account_with_a_new_key_asks_before_a_second_row() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    add(&fixture.desktop, SECRET, "GitHub", "mira");
    assert!(matches!(
        add(&fixture.desktop, SECRET, "GitHub", "mira"),
        Addition::Duplicate { .. }
    ));
    let different = add(
        &fixture.desktop,
        "GEZDGNBVGY3TQOJQGEZDGNBV",
        "GitHub",
        "mira",
    );
    let Addition::DifferentKey { existing } = different else {
        panic!("expected a different key");
    };
    assert_eq!(existing[0].place, "Personal");
    let second = fixture
        .desktop
        .add_account(NewAccount {
            setup: "GEZDGNBVGY3TQOJQGEZDGNBV".to_owned(),
            issuer: Some("GitHub".to_owned()),
            account: "mira".to_owned(),
            vault: personal(&fixture.desktop),
            folder: None,
            second_account: true,
        })
        .unwrap();
    assert!(matches!(second, Addition::Added { .. }));
    let rows = fixture.desktop.entries(&Filter::All).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.different_key));
}

#[test]
fn an_edit_writes_only_the_fields_the_user_changed() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let pair = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    let opened = AccountEdit {
        issuer: Some("GitHub".to_owned()),
        account: "mira".to_owned(),
        name: None,
        folder: None,
    };
    fixture
        .desktop
        .edit_account(
            &entry(&pair),
            AccountEdit {
                account: "mira@scala.gg".to_owned(),
                ..opened.clone()
            },
            None,
        )
        .unwrap();
    fixture
        .desktop
        .edit_account(
            &entry(&pair),
            AccountEdit {
                name: Some("Work GitHub".to_owned()),
                ..opened.clone()
            },
            Some(&opened),
        )
        .unwrap();
    let rows = fixture.desktop.search("work").unwrap();
    assert_eq!(rows[0].name.as_deref(), Some("Work GitHub"));
    assert_eq!(rows[0].account, "mira@scala.gg");
}

#[test]
fn edit_favourite_trash_and_restore_change_what_is_listed() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let pair = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    fixture
        .desktop
        .edit_account(
            &entry(&pair),
            AccountEdit {
                issuer: Some("GitHub".to_owned()),
                account: "mira@scala.gg".to_owned(),
                name: Some("Work GitHub".to_owned()),
                folder: None,
            },
            None,
        )
        .unwrap();
    let rows = fixture.desktop.search("work").unwrap();
    assert_eq!(rows[0].name.as_deref(), Some("Work GitHub"));
    assert_eq!(rows[0].account, "mira@scala.gg");
    fixture.desktop.set_favourite(&entry(&pair), true).unwrap();
    assert_eq!(fixture.desktop.library().unwrap().favourites, 1);
    assert_eq!(
        fixture.desktop.entries(&Filter::Favourites).unwrap().len(),
        1
    );
    fixture.desktop.move_to_trash(&entry(&pair)).unwrap();
    assert!(fixture.desktop.entries(&Filter::All).unwrap().is_empty());
    let trash = fixture.desktop.entries(&Filter::Trash).unwrap();
    assert!(trash[0].trashed);
    assert_eq!(fixture.desktop.codes(&[entry(&pair)]).unwrap(), vec![None]);
    assert_eq!(
        fixture.desktop.copy_code(&entry(&pair)),
        Err(UiError::Trashed)
    );
    fixture.desktop.restore(&entry(&pair)).unwrap();
    assert_eq!(fixture.desktop.entries(&Filter::All).unwrap().len(), 1);
}

#[test]
fn settings_keep_only_the_allowed_lock_delays() {
    let fixture = fixture(true);
    assert_eq!(fixture.desktop.settings().lock_after, 300);
    assert_eq!(fixture.desktop.settings().theme, Theme::System);
    assert_eq!(
        fixture.desktop.update_settings(|s| s.lock_after = 7),
        Err(UiError::Internal)
    );
    fixture
        .desktop
        .update_settings(|s| {
            s.lock_after = 60;
            s.theme = Theme::Dark;
        })
        .unwrap();
    let reloaded = super::Settings::load(&fixture._dir.path().join("config/settings.json"));
    assert_eq!(reloaded.lock_after, 60);
    assert_eq!(reloaded.theme, Theme::Dark);
}

#[test]
fn folders_filter_rows_take_new_accounts_and_count_in_the_library() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let vault = personal(&fixture.desktop);
    let (folder, child) = fixture
        .desktop
        .with(|session| {
            let id = super::vault_id(&vault)?;
            let folder = session.store.create_folder(id, "Dev tools", None)?;
            let child = session.store.create_folder(id, "CI", Some(folder))?;
            Ok((super::hex(&folder.0), super::hex(&child.0)))
        })
        .unwrap();
    let added = fixture
        .desktop
        .add_account(NewAccount {
            setup: SECRET.to_owned(),
            issuer: Some("GitHub".to_owned()),
            account: "mira".to_owned(),
            vault: vault.clone(),
            folder: Some(child.clone()),
            second_account: false,
        })
        .unwrap();
    let Addition::Added { place } = &added else {
        panic!("not added: {added:?}");
    };
    assert_eq!(place.place, "Personal › CI");
    add(&fixture.desktop, "GEZDGNBVGY3TQOJQ", "GitLab", "mira");
    let in_child = Filter::Folder {
        vault: vault.clone(),
        folder: child.clone(),
    };
    let rows = fixture.desktop.entries(&in_child).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].folder_name.as_deref(), Some("CI"));
    let library = fixture.desktop.library().unwrap();
    let folders = &library.vaults[0].folders;
    assert_eq!(folders.len(), 2);
    assert_eq!(folders.iter().find(|f| f.id == child).unwrap().count, 1);
    assert_eq!(
        folders.iter().find(|f| f.id == child).unwrap().parent,
        Some(folder.clone())
    );
    let pair = added_ref(&added);
    fixture
        .desktop
        .edit_account(
            &entry(&pair),
            AccountEdit {
                issuer: Some("GitHub".to_owned()),
                account: "mira".to_owned(),
                name: None,
                folder: Some(folder.clone()),
            },
            None,
        )
        .unwrap();
    assert!(fixture.desktop.entries(&in_child).unwrap().is_empty());
    let in_parent = Filter::Folder {
        vault: vault.clone(),
        folder,
    };
    assert_eq!(fixture.desktop.entries(&in_parent).unwrap().len(), 1);
    assert_eq!(
        fixture.desktop.add_account(NewAccount {
            setup: "GEZDGNBVGY3TQOJQGEZA".to_owned(),
            issuer: None,
            account: "x".to_owned(),
            vault,
            folder: Some("00".repeat(16)),
            second_account: false,
        }),
        Err(UiError::NotFound)
    );
}

#[test]
fn a_lock_clears_the_clipboard_only_after_an_in_flight_copy() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let pair = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    let (started_tx, started_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel();
    *fixture.clipboard.copy_gate.lock().unwrap() = Some((started_tx, go_rx));
    let desktop = fixture.desktop.clone();
    let copying = std::thread::spawn(move || desktop.copy_code(&entry(&pair)));
    started_rx.recv().unwrap();
    let desktop = fixture.desktop.clone();
    let locking = std::thread::spawn(move || desktop.lock());
    std::thread::sleep(std::time::Duration::from_millis(100));
    go_tx.send(()).unwrap();
    copying.join().unwrap().unwrap();
    assert!(locking.join().unwrap());
    let events = fixture.clipboard.events.lock().unwrap().clone();
    assert_eq!(events[events.len() - 2..], ["copy", "clear"]);
}

#[test]
fn a_counter_code_follows_rfc_4226_from_the_stored_counter() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let pair = added_ref(
        &fixture
            .desktop
            .add_account(NewAccount {
                setup: "otpauth://hotp/Bank:mira?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank".to_owned(),
                issuer: Some("Bank".to_owned()),
                account: "mira".to_owned(),
                vault: personal(&fixture.desktop),
                folder: None,
                second_account: false,
            })
            .unwrap(),
    );
    fixture.desktop.next_code(&entry(&pair)).unwrap();
    fixture.desktop.copy_code(&entry(&pair)).unwrap();
    fixture.desktop.next_code(&entry(&pair)).unwrap();
    let copied: Vec<String> = fixture
        .clipboard
        .copied
        .lock()
        .unwrap()
        .iter()
        .map(|(text, _)| text.clone())
        .collect();
    assert_eq!(copied, ["755224", "755224", "287082"]);
}

#[test]
fn a_skipped_recovery_key_is_not_reported_as_saved() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    assert!(!fixture.desktop.status().unwrap().recovery_key_saved);
    fixture.desktop.finish_recovery_key(false).unwrap();
    assert_eq!(
        fixture.desktop.finish_recovery_key(true),
        Err(UiError::NotFound)
    );
    fixture.desktop.lock();
    let status = fixture.desktop.status().unwrap();
    assert!(status.recovery_key && !status.recovery_key_saved);
    let saved = fixture_with(Arc::new(MemoryKeystore {
        present: AtomicBool::new(true),
        ..MemoryKeystore::default()
    }));
    saved.desktop.create_vault(None).unwrap();
    saved.desktop.finish_recovery_key(true).unwrap();
    assert!(saved.desktop.status().unwrap().recovery_key_saved);
}

#[test]
fn a_recovery_key_unlock_replaces_the_old_keyring_item() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    fixture.desktop.finish_recovery_key(true).unwrap();
    fixture.desktop.lock();
    let before: Vec<String> = fixture
        .keystore
        .items
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    fixture
        .desktop
        .unlock_with_recovery_key(&groups.join("-"))
        .unwrap();
    let after: Vec<String> = fixture
        .keystore
        .items
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(after.len(), 1);
    assert_ne!(before, after);
    fixture.desktop.lock();
    assert_eq!(
        fixture.desktop.unlock(None).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_failed_recovery_key_leaves_no_vault_and_no_keyring_item() {
    for keyring in [true, false] {
        let fixture = fixture(keyring);
        fixture.desktop.recovery_fault.store(true, Ordering::SeqCst);
        assert_eq!(
            fixture.desktop.create_vault(password()),
            Err(UiError::Internal)
        );
        assert!(!fixture.desktop.status().unwrap().exists);
        assert!(!fixture.desktop.is_unlocked());
        assert_eq!(fixture.keystore.count(), 0);
        assert!(!fixture._dir.path().join("data/vault.keyring").exists());
        fixture
            .desktop
            .recovery_fault
            .store(false, Ordering::SeqCst);
        fixture.desktop.create_vault(password()).unwrap();
        assert!(fixture.desktop.status().unwrap().recovery_pending);
    }
}

const NEW_PASSWORD: &str = "amber orchard signal gently 77";

fn saved_recovery_key(desktop: &Desktop) -> String {
    let groups = desktop.take_recovery_key().unwrap().unwrap();
    desktop.finish_recovery_key(true).unwrap();
    groups.join("-")
}

fn titles(desktop: &Desktop, filter: &Filter) -> Vec<String> {
    desktop
        .entries(filter)
        .unwrap()
        .into_iter()
        .map(|row| row.issuer.unwrap_or(row.account))
        .collect()
}

#[test]
fn a_forgotten_master_password_is_replaced_after_a_recovery_key_unlock() {
    for keyring in [true, false] {
        let fixture = fixture(keyring);
        fixture.desktop.create_vault(password()).unwrap();
        let recovery_key = saved_recovery_key(&fixture.desktop);
        assert_eq!(
            fixture
                .desktop
                .replace_master_password(Zeroizing::new(NEW_PASSWORD.to_owned())),
            Err(UiError::CredentialRequired)
        );
        fixture.desktop.lock();
        fixture
            .desktop
            .unlock_with_recovery_key(&recovery_key)
            .unwrap();
        assert_eq!(
            fixture
                .desktop
                .replace_master_password(Zeroizing::new("short".to_owned())),
            Err(UiError::WeakPassword)
        );
        fixture
            .desktop
            .replace_master_password(Zeroizing::new(NEW_PASSWORD.to_owned()))
            .unwrap();
        assert_eq!(
            fixture
                .desktop
                .replace_master_password(Zeroizing::new(NEW_PASSWORD.to_owned())),
            Err(UiError::CredentialRequired)
        );
        fixture.desktop.lock();
        assert_eq!(
            fixture.desktop.unlock(password()),
            Err(UiError::WrongPassword)
        );
        let protection = fixture
            .desktop
            .unlock(Some(Zeroizing::new(NEW_PASSWORD.to_owned())))
            .unwrap();
        assert_eq!(protection == Protection::DesktopKeyring, keyring);
    }
}

#[test]
fn the_recovery_unlock_allowance_ends_at_the_first_other_write_and_at_lock() {
    let fixture = fixture(false);
    fixture.desktop.create_vault(password()).unwrap();
    let recovery_key = saved_recovery_key(&fixture.desktop);
    fixture.desktop.lock();
    fixture
        .desktop
        .unlock_with_recovery_key(&recovery_key)
        .unwrap();
    add(&fixture.desktop, SECRET, "GitHub", "mira");
    assert_eq!(
        fixture
            .desktop
            .replace_master_password(Zeroizing::new(NEW_PASSWORD.to_owned())),
        Err(UiError::CredentialRequired)
    );
    fixture.desktop.lock();
    fixture.desktop.unlock(password()).unwrap();
    assert_eq!(
        fixture
            .desktop
            .replace_master_password(Zeroizing::new(NEW_PASSWORD.to_owned())),
        Err(UiError::CredentialRequired)
    );
}

#[test]
fn while_unlocked_the_saved_flag_comes_from_the_store_not_the_file() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    assert!(!fixture.desktop.status().unwrap().recovery_key_saved);
    saved_recovery_key(&fixture.desktop);
    assert!(fixture.desktop.status().unwrap().recovery_key_saved);
    let skipped = fixture_with(fixture.keystore.clone());
    skipped.desktop.create_vault(None).unwrap();
    skipped.desktop.finish_recovery_key(false).unwrap();
    assert!(!skipped.desktop.status().unwrap().recovery_key_saved);
}

#[test]
fn delete_forever_takes_only_accounts_in_trash_and_all_of_them_together() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let github = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    let gitlab = added_ref(&add(&fixture.desktop, "GEZDGNBVGY3TQOJQ", "GitLab", "mira"));
    fixture.desktop.move_to_trash(&entry(&github)).unwrap();
    let trash = fixture.desktop.entries(&Filter::Trash).unwrap();
    assert!(trash[0].trashed_at.is_some());
    assert!(
        fixture.desktop.entries(&Filter::All).unwrap()[0]
            .trashed_at
            .is_none()
    );
    assert_eq!(
        fixture
            .desktop
            .delete_forever(&[entry(&github), entry(&gitlab)]),
        Err(UiError::NotFound)
    );
    assert_eq!(fixture.desktop.library().unwrap().trash, 1);
    assert_eq!(fixture.desktop.delete_forever(&[]), Err(UiError::NotFound));
    fixture.desktop.delete_forever(&[entry(&github)]).unwrap();
    let library = fixture.desktop.library().unwrap();
    assert_eq!((library.trash, library.all), (0, 1));
    assert_eq!(
        fixture.desktop.restore(&entry(&github)),
        Err(UiError::NotFound)
    );
}

#[test]
fn an_account_moves_to_a_folder_or_another_vault_and_keeps_its_shown_counter_code() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let vault = personal(&fixture.desktop);
    let folder = fixture
        .desktop
        .create_folder(&vault, "  Dev tools ", None)
        .unwrap();
    let other = fixture
        .desktop
        .with(|session| Ok(super::hex(&session.store.create_vault("Calder Works")?.0)))
        .unwrap();
    let bank = added_ref(&add(
        &fixture.desktop,
        "otpauth://hotp/Bank:mira?secret=GEZDGNBVGY3TQOJQGEZA&counter=0&issuer=Bank",
        "Bank",
        "mira",
    ));
    let moved = fixture
        .desktop
        .move_entry(&entry(&bank), &vault, Some(&folder))
        .unwrap();
    assert_eq!(moved.place, "Personal › Dev tools");
    assert_eq!((moved.vault.clone(), moved.id.clone()), bank);
    fixture.desktop.next_code(&entry(&bank)).unwrap();
    let shown = fixture.desktop.codes(&[entry(&bank)]).unwrap()[0].clone();
    let moved = fixture
        .desktop
        .move_entry(&entry(&bank), &other, None)
        .unwrap();
    assert_eq!(moved.place, "Calder Works");
    let moved = (moved.vault, moved.id);
    assert_eq!(fixture.desktop.codes(&[entry(&moved)]).unwrap()[0], shown);
    assert_eq!(
        fixture.desktop.codes(&[entry(&bank)]),
        Err(UiError::NotFound)
    );
    assert_eq!(
        fixture
            .desktop
            .move_entry(&entry(&moved), &vault, Some(&"00".repeat(16))),
        Err(UiError::NotFound)
    );
}

#[test]
fn move_up_and_down_follow_the_visible_list_and_stop_at_its_ends() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let a = added_ref(&add(&fixture.desktop, SECRET, "Alpha", "mira"));
    let b = added_ref(&add(&fixture.desktop, "GEZDGNBVGY3TQOJQ", "Bravo", "mira"));
    let c = added_ref(&add(
        &fixture.desktop,
        "GEZDGNBVGY3TQOJQGEZA",
        "Charlie",
        "mira",
    ));
    let order = |filter: &Filter| titles(&fixture.desktop, filter);
    fixture
        .desktop
        .reorder(&entry(&c), &Filter::All, Direction::Up)
        .unwrap();
    assert_eq!(order(&Filter::All), ["Alpha", "Charlie", "Bravo"]);
    fixture
        .desktop
        .reorder(&entry(&a), &Filter::All, Direction::Up)
        .unwrap();
    fixture
        .desktop
        .reorder(&entry(&b), &Filter::All, Direction::Down)
        .unwrap();
    assert_eq!(order(&Filter::All), ["Alpha", "Charlie", "Bravo"]);
    fixture
        .desktop
        .reorder(&entry(&a), &Filter::All, Direction::Down)
        .unwrap();
    assert_eq!(order(&Filter::All), ["Charlie", "Alpha", "Bravo"]);
    let vault = personal(&fixture.desktop);
    let folder = fixture.desktop.create_folder(&vault, "Dev", None).unwrap();
    for pair in [&a, &c] {
        fixture
            .desktop
            .move_entry(&entry(pair), &vault, Some(&folder))
            .unwrap();
    }
    let in_folder = Filter::Folder {
        vault: vault.clone(),
        folder,
    };
    assert_eq!(order(&in_folder), ["Charlie", "Alpha"]);
    fixture
        .desktop
        .reorder(&entry(&a), &in_folder, Direction::Up)
        .unwrap();
    assert_eq!(order(&in_folder), ["Alpha", "Charlie"]);
    for pair in [&a, &b] {
        fixture.desktop.set_favourite(&entry(pair), true).unwrap();
    }
    fixture
        .desktop
        .reorder(&entry(&b), &Filter::Favourites, Direction::Up)
        .unwrap();
    assert_eq!(order(&Filter::Favourites), ["Bravo", "Alpha"]);
    assert_eq!(
        fixture
            .desktop
            .reorder(&entry(&c), &Filter::Favourites, Direction::Up),
        Err(UiError::NotFound)
    );
}

#[test]
fn folders_are_made_renamed_and_deleted_without_losing_an_account() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let vault = personal(&fixture.desktop);
    assert_eq!(
        fixture.desktop.create_folder(&vault, "   ", None),
        Err(UiError::InvalidName)
    );
    assert_eq!(
        fixture.desktop.create_folder(&vault, "a\u{202e}b", None),
        Err(UiError::InvalidName)
    );
    let folder = fixture
        .desktop
        .create_folder(&vault, "Engineering", None)
        .unwrap();
    let child = fixture
        .desktop
        .create_folder(&vault, "CI", Some(&folder))
        .unwrap();
    assert!(
        fixture
            .desktop
            .create_folder(&vault, "Deeper", Some(&child))
            .is_err()
    );
    fixture
        .desktop
        .rename_folder(&vault, &folder, "Engineers")
        .unwrap();
    let github = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    fixture
        .desktop
        .move_entry(&entry(&github), &vault, Some(&folder))
        .unwrap();
    let folders = fixture.desktop.library().unwrap().vaults[0].folders.clone();
    let renamed = folders.iter().find(|view| view.id == folder).unwrap();
    assert_eq!((renamed.name.as_str(), renamed.count), ("Engineers", 1));
    fixture.desktop.delete_folder(&vault, &folder).unwrap();
    let library = fixture.desktop.library().unwrap();
    assert_eq!(library.all, 1);
    assert_eq!(library.trash, 0);
    let folders = &library.vaults[0].folders;
    assert_eq!(folders.len(), 1);
    assert_eq!(
        (folders[0].id.clone(), folders[0].parent.clone()),
        (child, None)
    );
    let rows = fixture.desktop.entries(&Filter::All).unwrap();
    assert_eq!(
        (rows[0].folder.clone(), rows[0].folder_name.clone()),
        (None, None)
    );
    assert_eq!(
        fixture.desktop.delete_folder(&vault, &folder),
        Err(UiError::NotFound)
    );
}

fn recovered(keyring: bool, with_password: bool) -> Fixture {
    let fixture = fixture(keyring);
    fixture
        .desktop
        .create_vault(with_password.then(|| password().unwrap()))
        .unwrap();
    let recovery_key = saved_recovery_key(&fixture.desktop);
    fixture.desktop.lock();
    fixture
        .desktop
        .unlock_with_recovery_key(&recovery_key)
        .unwrap();
    fixture
}

fn replace(desktop: &Desktop) -> Result<(), UiError> {
    desktop.replace_master_password(Zeroizing::new(NEW_PASSWORD.to_owned()))
}

#[test]
fn a_recovery_unlock_of_a_vault_with_no_password_grants_no_replacement() {
    let fixture = recovered(true, false);
    assert_eq!(replace(&fixture.desktop), Err(UiError::CredentialRequired));
    assert!(!fixture.desktop.status().unwrap().password);
}

#[test]
fn the_replacement_allowance_ends_after_five_minutes() {
    let fixture = recovered(false, true);
    *fixture.desktop.clock_skew.lock().unwrap() = std::time::Duration::from_secs(299);
    replace(&fixture.desktop).unwrap();
    let fixture = recovered(false, true);
    *fixture.desktop.clock_skew.lock().unwrap() = std::time::Duration::from_secs(300);
    assert_eq!(replace(&fixture.desktop), Err(UiError::CredentialRequired));
}

#[test]
fn cancelling_the_new_password_ends_the_replacement_allowance() {
    let fixture = recovered(true, true);
    fixture.desktop.end_replacement();
    assert_eq!(replace(&fixture.desktop), Err(UiError::CredentialRequired));
    fixture.desktop.lock();
    fixture.desktop.unlock(password()).unwrap();
}

#[test]
fn before_unlock_the_saved_flag_from_the_file_is_never_reported() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    saved_recovery_key(&fixture.desktop);
    assert!(fixture.desktop.status().unwrap().recovery_key_saved);
    fixture.desktop.lock();
    let status = fixture.desktop.status().unwrap();
    assert!(status.recovery_key && !status.recovery_key_saved);
}

#[test]
fn a_folder_counts_its_accounts_in_trash_apart() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let vault = personal(&fixture.desktop);
    let folder = fixture.desktop.create_folder(&vault, "Dev", None).unwrap();
    for (secret, issuer) in [(SECRET, "GitHub"), ("GEZDGNBVGY3TQOJQ", "GitLab")] {
        let pair = added_ref(&add(&fixture.desktop, secret, issuer, "mira"));
        fixture
            .desktop
            .move_entry(&entry(&pair), &vault, Some(&folder))
            .unwrap();
        if issuer == "GitLab" {
            fixture.desktop.move_to_trash(&entry(&pair)).unwrap();
        }
    }
    let view = fixture.desktop.library().unwrap().vaults[0].folders[0].clone();
    assert_eq!((view.count, view.in_trash), (1, 1));
}

#[test]
fn unsupported_vault_reports_status_and_only_resets_when_unsupported() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();

    let compatible = fixture.desktop.status().unwrap();
    assert!(compatible.exists && !compatible.unsupported);
    assert_eq!(
        fixture.desktop.reset_unsupported_vault(),
        Err(UiError::Exists)
    );
    assert!(fixture.desktop.vault_path.exists());

    // SQLite header offset 60..64 holds the big-endian u32 user_version.
    let mut bytes = std::fs::read(&fixture.desktop.vault_path).unwrap();
    assert_eq!(&bytes[60..64], &4u32.to_be_bytes());
    bytes[60..64].copy_from_slice(&2u32.to_be_bytes());
    std::fs::write(&fixture.desktop.vault_path, bytes).unwrap();

    let unsupported = fixture.desktop.status().unwrap();
    assert!(unsupported.exists && unsupported.unsupported && !unsupported.unlocked);

    fixture.desktop.reset_unsupported_vault().unwrap();
    let after = fixture.desktop.status().unwrap();
    assert!(!after.exists && !after.unsupported);
    assert!(!fixture.desktop.binding_path.exists());
}

fn callback(requests: &'static [&'static [u8]]) -> (Result<String, UiError>, Vec<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let connect = astra_sync::ConnectSession::loopback(
        astra_sync::ConnectFlow::Enrol,
        Some(astra_sync::SCALA_CLOUD_CONNECT_URL),
        port,
    )
    .unwrap();
    let browser = std::thread::spawn(move || {
        requests
            .iter()
            .map(|request| {
                let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
                stream.write_all(request).unwrap();
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                let mut reply = String::new();
                let _ = stream.read_to_string(&mut reply);
                reply
            })
            .collect::<Vec<_>>()
    });
    let result = super::sync::cloud::await_callback(
        &listener,
        &connect,
        &|| true,
        Instant::now() + Duration::from_secs(20),
    )
    .map(|code| code.to_string());
    (result, browser.join().unwrap())
}

#[test]
fn the_browser_return_hands_back_one_code_and_ignores_other_requests() {
    let (code, replies) = callback(&[
        b"",
        b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"POST /?code=abc HTTP/1.1\r\n\r\n",
        b"GET /?code=one-time%2Bcode HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ]);
    assert_eq!(code.unwrap(), "one-time+code");
    assert_eq!(replies[0], "");
    assert!(replies[1].starts_with("HTTP/1.1 404"));
    assert!(replies[2].starts_with("HTTP/1.1 404"));
    assert!(replies[3].starts_with("HTTP/1.1 200 OK"));
    assert!(replies[3].contains("Cache-Control: no-store"));
    assert!(replies[3].contains("Return to Astra"));
    assert!(!replies[3].contains("one-time"));
}

#[test]
fn a_cancelled_or_forged_browser_return_ends_the_attempt() {
    let (cancelled, replies) = callback(&[b"GET /?error=access_denied HTTP/1.1\r\n\r\n"]);
    assert_eq!(cancelled, Err(UiError::CloudCancelled));
    assert!(replies[0].contains("Sign-in cancelled"));
    const FORGED: [&[&[u8]]; 3] = [
        &[b"GET /?code=a&code=b HTTP/1.1\r\n\r\n"],
        &[b"GET /?error=server_error HTTP/1.1\r\n\r\n"],
        &[b"GET /?state=x HTTP/1.1\r\n\r\n"],
    ];
    for forged in FORGED {
        assert_eq!(callback(forged).0, Err(UiError::CloudFailed));
    }
}

#[test]
fn the_browser_wait_stops_on_cancel_lock_or_timeout() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let connect = astra_sync::ConnectSession::loopback(
        astra_sync::ConnectFlow::Enrol,
        Some(astra_sync::SCALA_CLOUD_CONNECT_URL),
        listener.local_addr().unwrap().port(),
    )
    .unwrap();
    let later = Instant::now() + Duration::from_secs(20);
    assert_eq!(
        super::sync::cloud::await_callback(&listener, &connect, &|| false, later).err(),
        Some(UiError::Locked)
    );
    assert_eq!(
        super::sync::cloud::await_callback(&listener, &connect, &|| true, Instant::now()).err(),
        Some(UiError::CloudTimeout)
    );
}

#[test]
fn a_slow_browser_request_cannot_hold_the_wait_open() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let connect = astra_sync::ConnectSession::loopback(
        astra_sync::ConnectFlow::Enrol,
        Some(astra_sync::SCALA_CLOUD_CONNECT_URL),
        port,
    )
    .unwrap();
    let trickle = std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        for _ in 0..20 {
            if stream.write_all(b"G").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    let started = Instant::now();
    assert_eq!(
        super::sync::cloud::await_callback(
            &listener,
            &connect,
            &|| true,
            Instant::now() + Duration::from_secs(3)
        )
        .err(),
        Some(UiError::CloudTimeout)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    trickle.join().unwrap();
}

#[test]
fn scala_cloud_needs_an_open_vault_and_one_attempt_at_a_time() {
    let fixture = fixture(false);
    assert_eq!(fixture.desktop.cloud_status(), Err(UiError::Locked));
    assert_eq!(
        fixture.desktop.cloud_connect(|_| unreachable!()),
        Err(UiError::Locked)
    );
    fixture.desktop.create_vault(password()).unwrap();
    assert_eq!(fixture.desktop.cloud_status(), Ok(None));
    let running = Arc::new(AtomicBool::new(false));
    *fixture.desktop.cloud.lock().unwrap() = Some(running.clone());
    assert_eq!(
        fixture.desktop.cloud_connect(|_| unreachable!()),
        Err(UiError::SyncBusy)
    );
    fixture.desktop.cloud_cancel();
    assert!(running.load(Ordering::SeqCst));
}

#[test]
fn gateway_refusals_map_to_their_own_messages() {
    use astra_sync::ConnectError;
    for (error, expected) in [
        (ConnectError::InvalidGrant, UiError::CloudExpired),
        (ConnectError::AccountLimit, UiError::CloudLimit),
        (ConnectError::RateLimited, UiError::SyncRateLimited),
        (ConnectError::Gateway(502), UiError::CloudFailed),
        (ConnectError::Cancelled, UiError::CloudCancelled),
    ] {
        assert_eq!(super::sync::cloud::cloud_error(error), expected);
    }
}

#[test]
fn a_revoke_checks_the_credential_on_this_computer_before_any_request() {
    let fixture = fixture(false);
    fixture.desktop.create_vault(password()).unwrap();
    let recovery_key = saved_recovery_key(&fixture.desktop);
    let device = "ab".repeat(astra_vault::ID_LEN);
    let revoke = |device: &str, password: Option<&str>, recovery_key: Option<&str>| {
        fixture.desktop.revoke_device(
            device,
            password.map(|text| Zeroizing::new(text.to_owned())),
            recovery_key.map(|text| Zeroizing::new(text.to_owned())),
        )
    };
    assert_eq!(
        revoke("not hex", Some(PASSWORD), None),
        Err(UiError::NotFound)
    );
    assert_eq!(
        revoke(&device, None, None),
        Err(UiError::CredentialRequired)
    );
    assert_eq!(
        revoke(&device, Some("wrong password"), None),
        Err(UiError::WrongPassword)
    );
    assert_eq!(
        revoke(&device, None, Some("not a recovery key")),
        Err(UiError::RecoveryKeyMistyped)
    );
    let other = astra_crypto::RecoveryKey::generate().unwrap().encode();
    assert_eq!(
        revoke(&device, None, Some(&other)),
        Err(UiError::RecoveryKeyWrong)
    );
    assert_eq!(
        revoke(&device, Some(PASSWORD), None),
        Err(UiError::SyncNotReady)
    );
    assert_eq!(
        revoke(&device, None, Some(&recovery_key)),
        Err(UiError::SyncNotReady)
    );
    fixture.desktop.lock();
    assert_eq!(revoke(&device, Some(PASSWORD), None), Err(UiError::Locked));
}

#[test]
fn an_unsynced_vault_has_no_devices_and_no_key_update_to_finish() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let recovery = saved_recovery_key(&fixture.desktop);
    assert_eq!(fixture.desktop.devices(), Err(UiError::SyncNotReady));
    assert_eq!(fixture.desktop.continue_rotation(None, false), Ok(()));
    assert_eq!(
        fixture.desktop.continue_rotation(None, true),
        Err(UiError::SyncNotReady)
    );
    assert_eq!(
        fixture.desktop.begin_recovery_replacement(&recovery),
        Err(UiError::SyncNotReady)
    );
    assert_eq!(fixture.desktop.take_recovery_key(), Ok(None));
    assert_eq!(
        fixture.desktop.finish_recovery_replacement(true, None),
        Err(UiError::NotFound)
    );
    let view = serde_json::to_value(fixture.desktop.sync_status().unwrap()).unwrap();
    assert_eq!(view["rotation"], serde_json::json!({ "kind": "idle" }));
    assert_eq!(view["revoked"], false);
    assert_eq!(view["keysUpdated"], false);
}

#[test]
fn finishing_a_key_update_checks_the_password_before_any_request() {
    let fixture = fixture(false);
    fixture.desktop.create_vault(password()).unwrap();
    saved_recovery_key(&fixture.desktop);
    assert_eq!(
        fixture
            .desktop
            .continue_rotation(Some(Zeroizing::new("wrong password".to_owned())), false),
        Err(UiError::WrongPassword)
    );
    assert_eq!(
        fixture
            .desktop
            .continue_rotation(Some(Zeroizing::new(PASSWORD.to_owned())), false),
        Ok(())
    );
}

#[test]
fn reads_and_reunlock_do_not_block_while_sync_is_in_flight() {
    let fixture = fixture(false);
    fixture.desktop.create_vault(password()).unwrap();
    saved_recovery_key(&fixture.desktop);
    let vault = personal(&fixture.desktop);
    fixture.desktop.create_folder(&vault, "Work", None).unwrap();
    let totp = added_ref(&add(&fixture.desktop, SECRET, "GitHub", "mira"));
    let hotp = added_ref(
        &fixture
            .desktop
            .add_account(NewAccount {
                setup: format!("otpauth://hotp/Bank:mira?secret={SECRET}&counter=0&issuer=Bank"),
                issuer: Some("Bank".to_owned()),
                account: "mira".to_owned(),
                vault: vault.clone(),
                folder: None,
                second_account: false,
            })
            .unwrap(),
    );
    fixture.desktop.next_code(&entry(&hotp)).unwrap();
    let expected_hotp = fixture.desktop.codes(&[entry(&hotp)]).unwrap()[0]
        .clone()
        .unwrap()
        .code;

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let desktop = fixture.desktop.clone();
    let syncing = std::thread::spawn(move || {
        desktop.online(
            |_| Ok(true),
            move |store, _| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                store
                    .rename_vault(store.personal_vault(), "Synced")
                    .unwrap();
                Ok(())
            },
        )
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    assert!(fixture.desktop.is_unlocked());
    let status = fixture.desktop.status().unwrap();
    assert!(status.unlocked);
    assert_eq!(status.protection, Some(Protection::PasswordOnly));
    let library = fixture.desktop.library().unwrap();
    assert_eq!(library.all, 2);
    assert_eq!(fixture.desktop.entries(&Filter::All).unwrap().len(), 2);
    assert_eq!(fixture.desktop.search("GitHub").unwrap().len(), 1);
    let codes = fixture
        .desktop
        .codes(&[entry(&totp), entry(&hotp)])
        .unwrap();
    assert_eq!(codes[0].as_ref().unwrap().code.len(), 6);
    assert_eq!(codes[1].as_ref().unwrap().code, expected_hotp);
    assert_eq!(fixture.desktop.copy_code(&entry(&totp)).unwrap(), 30);
    assert!(!fixture.desktop.sync_status().unwrap().registered);

    assert!(fixture.desktop.lock());
    assert!(!fixture.desktop.is_unlocked());
    assert!(!fixture.desktop.status().unwrap().unlocked);
    assert_eq!(fixture.desktop.codes(&[entry(&totp)]), Err(UiError::Locked));
    assert_eq!(fixture.desktop.library(), Err(UiError::Locked));
    assert_eq!(fixture.desktop.sync_status().err(), Some(UiError::Locked));

    assert_eq!(fixture.desktop.unlock(password()), Err(UiError::SyncBusy));

    release_tx.send(()).unwrap();
    assert_eq!(syncing.join().unwrap(), Err(UiError::Locked));

    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::PasswordOnly
    );
    assert!(fixture.desktop.codes(&[entry(&totp)]).unwrap()[0].is_some());
    fixture
        .desktop
        .create_folder(&vault, "AfterSync", None)
        .unwrap();
    assert_eq!(
        fixture.desktop.library().unwrap().vaults[0].folders.len(),
        2
    );
    assert!(fixture.desktop.lock());
    fixture.desktop.unlock(password()).unwrap();
    assert_eq!(fixture.desktop.library().unwrap().vaults[0].name, "Synced");
}

#[test]
fn sync_account_id_can_be_copied_and_delete_requires_synced_store() {
    let fixture = fixture(false);
    assert_eq!(fixture.desktop.copy_sync_account_id(), Err(UiError::Locked));
    assert_eq!(fixture.desktop.delete_sync_account(), Err(UiError::Locked));
    fixture.desktop.create_vault(password()).unwrap();
    saved_recovery_key(&fixture.desktop);
    let status = fixture.desktop.sync_status().unwrap();
    let account_id = status.account_id.expect("expected sync account id");
    assert_eq!(account_id.len(), 32);
    assert!(account_id.bytes().all(|b| b.is_ascii_hexdigit()));
    fixture.desktop.copy_sync_account_id().unwrap();
    let copied = fixture.clipboard.text.lock().unwrap();
    assert_eq!(copied.last().map(String::as_str), Some(account_id.as_str()));
    drop(copied);
    assert_eq!(
        fixture.desktop.delete_sync_account(),
        Err(UiError::SyncNotReady)
    );
}

#[test]
fn a_change_held_by_a_key_update_has_its_own_error() {
    let held = UiError::from(astra_vault::VaultError::RotationRequired);
    assert_eq!(held, UiError::KeyUpdatePending);
    assert_eq!(
        serde_json::to_string(&held).unwrap(),
        "\"keyUpdatePending\""
    );
}
