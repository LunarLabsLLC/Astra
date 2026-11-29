use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::view::{AccountEdit, Addition, EntryRef, Filter, NewAccount, Protection};
use super::{Clipboard, Desktop, DeviceKey, Keystore, KeystoreError, Theme, UiError};

const PASSWORD: &str = "correct horse battery staple twice";
const SECRET: &str = "JBSWY3DPEHPK3PXP";

#[derive(Default)]
struct MemoryKeystore {
    present: bool,
    secret: Mutex<Option<Vec<u8>>>,
}

impl Keystore for Arc<MemoryKeystore> {
    fn available(&self) -> bool {
        self.present
    }

    fn create(&self) -> Result<DeviceKey, KeystoreError> {
        let secret = DeviceKey::generate_secret()?;
        *self.secret.lock().unwrap() = Some(secret.to_vec());
        DeviceKey::from_secret(secret.as_slice())
    }

    fn load(&self) -> Result<DeviceKey, KeystoreError> {
        if !self.present {
            return Err(KeystoreError::Unavailable);
        }
        let secret = self.secret.lock().unwrap();
        DeviceKey::from_secret(secret.as_deref().ok_or(KeystoreError::Missing)?)
    }

    fn remove(&self) {
        *self.secret.lock().unwrap() = None;
    }
}

#[derive(Default)]
struct RecordingClipboard {
    copied: Mutex<Vec<(String, u32)>>,
    cleared: Mutex<Vec<String>>,
}

impl Clipboard for Arc<RecordingClipboard> {
    fn copy_secret(&self, text: Zeroizing<String>, clear_after: u32) {
        self.copied
            .lock()
            .unwrap()
            .push((text.as_str().to_owned(), clear_after));
    }

    fn clear_if_holds(&self, text: Zeroizing<String>) {
        self.cleared.lock().unwrap().push(text.as_str().to_owned());
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    desktop: Desktop,
    keystore: Arc<MemoryKeystore>,
    clipboard: Arc<RecordingClipboard>,
}

fn fixture(keyring: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Arc::new(MemoryKeystore {
        present: keyring,
        ..MemoryKeystore::default()
    });
    let clipboard = Arc::new(RecordingClipboard::default());
    let desktop = Desktop::new(
        dir.path().join("data"),
        dir.path().join("config"),
        Box::new(keystore.clone()),
        Box::new(clipboard.clone()),
    );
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
    fixture.keystore.remove();
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
    assert!(fixture.keystore.secret.lock().unwrap().is_some());
    fixture.desktop.lock();
    assert_eq!(
        fixture.desktop.unlock(password()).unwrap(),
        Protection::DesktopKeyring
    );
}

#[test]
fn a_keyring_only_vault_without_its_key_reports_the_key_missing() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    fixture.desktop.lock();
    fixture.keystore.remove();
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
    assert!(fixture.keystore.secret.lock().unwrap().is_none());
    assert!(!fixture.desktop.status().unwrap().exists);
}

#[test]
fn the_recovery_key_is_handed_out_once_and_copied_from_rust() {
    let fixture = fixture(true);
    fixture.desktop.create_vault(None).unwrap();
    let groups = fixture.desktop.take_recovery_key().unwrap().unwrap();
    assert_eq!(groups.len(), 14);
    assert!(groups.iter().all(|group| group.len() == 4));
    assert_eq!(fixture.desktop.take_recovery_key().unwrap(), None);
    assert_eq!(fixture.desktop.copy_recovery_key().unwrap(), 30);
    assert_eq!(
        fixture.clipboard.copied.lock().unwrap()[0].0,
        groups.join("-")
    );
    fixture.desktop.finish_recovery_key().unwrap();
    assert_eq!(fixture.desktop.copy_recovery_key(), Err(UiError::NotFound));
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
