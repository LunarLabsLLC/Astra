use astra_crypto::SigningKey;

use super::tests::fixture;
use super::*;
use crate::Receipt;

const PASSWORD: &[u8] = b"correct horse battery";
const URL: &str = "https://example.test";
const HOUR: u64 = 60 * 60 * 1000;

struct Synced {
    store: VaultStore,
    remote: VaultStore,
    key: SigningKey,
    now: u64,
}

struct Setup {
    id: VaultId,
    entry: ItemId,
    second: ItemId,
    hotp: ItemId,
    work: ItemId,
    play: ItemId,
    solo: ItemId,
}

fn receipt(key: &SigningKey, state: &SyncState, time: u64, vaults: &[VaultId]) -> Vec<u8> {
    Receipt::sign(
        key,
        URL,
        state.account(),
        state.device(),
        [0; crate::JTI_LEN],
        time,
        state.registry_head(),
        vaults
            .iter()
            .map(|id| {
                let (seq, hash, counter) = state.vault_head(*id).unwrap();
                crate::ReceiptVault {
                    vault: *id,
                    seq,
                    hash,
                    counter,
                }
            })
            .collect(),
    )
    .unwrap()
    .to_cbor()
}

fn synced(path: &std::path::Path) -> (Synced, Setup) {
    let mut store = VaultStore::create(
        path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let id = store.personal_vault();
    let otp = OtpUri::parse("otpauth://totp/One?secret=JBSWY3DPEHPK3PXP").unwrap();
    let AddOutcome::Added(entry) = store.add_entry(id, otp, false).unwrap() else {
        panic!("expected entry");
    };
    let second_otp = OtpUri::parse("otpauth://totp/Two?secret=JBSWY3DPEHPK3PXP").unwrap();
    let AddOutcome::Added(second) = store.add_entry(id, second_otp, false).unwrap() else {
        panic!("expected second entry");
    };
    let hotp = OtpUri::parse("otpauth://hotp/Counter?secret=JBSWY3DPEHPK3PXP&counter=0").unwrap();
    let AddOutcome::Added(hotp) = store.add_entry(id, hotp, false).unwrap() else {
        panic!("expected hotp entry");
    };
    let work = store.create_folder(id, "Work", None).unwrap();
    let play = store.create_folder(id, "Play", None).unwrap();
    let solo = store.create_folder(id, "Solo", None).unwrap();
    let (peer, peer_key) = super::tests::paired_device(&mut store);
    let key = SigningKey::generate().unwrap();
    store.pin_server(URL, key.verifying_key()).unwrap();
    let mut state = store.sync_checkpoint().unwrap();
    let now = unix_now_ms().unwrap();
    let registered = receipt(&key, &state, now, &[]);
    store
        .persist_sync(&mut state, &registered, SyncScope::Registration)
        .unwrap();
    let uploaded = receipt(&key, &state, now + 1, &[id]);
    store
        .persist_sync(&mut state, &uploaded, SyncScope::Push(id))
        .unwrap();
    let peer_path = path.with_file_name("peer.sqlite");
    std::fs::copy(path, &peer_path).unwrap();
    let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(PASSWORD)).unwrap();
    remote.device = peer;
    remote.signer = peer_key;
    (
        Synced {
            store,
            remote,
            key,
            now: now + 10,
        },
        Setup {
            id,
            entry,
            second,
            hotp,
            work,
            play,
            solo,
        },
    )
}

fn suffix(from: &VaultStore, id: VaultId, after: u64) -> (Vec<Vec<u8>>, Vec<SyncRecord>) {
    let view = from.sync_state().unwrap();
    let (_, records) = view.vault_snapshot(id).unwrap();
    let commits = db::commits(&from.connection, id)
        .unwrap()
        .into_iter()
        .skip((after + 1) as usize)
        .collect::<Vec<_>>();
    let changed: BTreeSet<ItemId> = commits
        .iter()
        .flat_map(|bytes| {
            Commit::from_cbor(bytes)
                .unwrap()
                .header()
                .changes
                .iter()
                .map(|change| change.item)
                .collect::<Vec<_>>()
        })
        .collect();
    (
        commits,
        records
            .into_iter()
            .filter(|record| changed.contains(&record.item))
            .collect(),
    )
}

fn pull(synced: &mut Synced, id: VaultId, bump: u64) -> Result<(), VaultError> {
    let mut candidate = synced.store.sync_checkpoint()?;
    let after = candidate.vault_head(id).unwrap().0;
    let (commits, records) = suffix(&synced.remote, id, after);
    if !commits.is_empty() {
        candidate.receive_vault(id, &commits, records)?;
    }
    let pulled = receipt(&synced.key, &candidate, synced.now + bump, &[id]);
    synced
        .store
        .persist_sync(&mut candidate, &pulled, SyncScope::Pull)
}

fn reopen(synced: &mut Synced, path: &std::path::Path) {
    let reopened = VaultStore::unlock(path, Unlock::Password(PASSWORD)).unwrap();
    drop(std::mem::replace(&mut synced.store, reopened));
}

fn pause() {
    std::thread::sleep(std::time::Duration::from_millis(3));
}

fn folder_name(store: &VaultStore, id: VaultId, folder: ItemId) -> String {
    store.folder(id, folder).unwrap().name().to_owned()
}

fn assert_two_level_tree(store: &VaultStore, id: VaultId) {
    let folders = store.folders(id).unwrap();
    for (_, folder) in &folders {
        if let Some(parent) = folder.parent() {
            let (_, parent) = folders
                .iter()
                .find(|(item, _)| *item == parent)
                .expect("a folder parent must exist");
            assert!(
                parent.parent().is_none(),
                "a folder sits below a nested one"
            );
        }
    }
}

fn assert_backup_restores(store: &VaultStore) {
    let bytes = store
        .create_backup(crate::BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = crate::BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap();
    let other = fixture();
    let mut fresh = VaultStore::create(
        &other.path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    fresh.restore_backup(&contents).unwrap();
}

fn merged_tree_case(
    local: impl FnOnce(&mut VaultStore, &Setup),
    remote: impl FnOnce(&mut VaultStore, &Setup),
) {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    local(&mut synced.store, &ctx);
    pause();
    remote(&mut synced.remote, &ctx);
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert_two_level_tree(&synced.store, id);
    reopen(&mut synced, &fixture.path);
    assert_two_level_tree(&synced.store, id);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert_backup_restores(&synced.store);
}

#[test]
fn a_peer_counter_advance_does_not_revive_an_entry_deleted_offline() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.trash_entry(id, ctx.hotp).unwrap();
    synced.store.delete_forever(id, ctx.hotp).unwrap();
    synced.remote.advance_counter(id, ctx.hotp).unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert!(synced.store.entry(id, ctx.hotp).is_err());
    reopen(&mut synced, &fixture.path);
    assert!(synced.store.entry(id, ctx.hotp).is_err());
}

#[test]
fn an_offline_trash_survives_a_later_peer_rename_of_the_entry() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.trash_entry(id, ctx.entry).unwrap();
    pause();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Name(Some("Peer label".into())))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let entry = synced.store.entry(id, ctx.entry).unwrap();
    assert_eq!(entry.name(), Some("Peer label"));
    assert!(entry.trashed().is_some());
}

#[test]
fn an_offline_folder_move_and_favourite_survive_a_later_peer_tag_edit() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced
        .store
        .edit_entry(id, ctx.entry, EntryEdit::Folder(Some(ctx.work)))
        .unwrap();
    synced.store.set_favourite(id, ctx.entry, true).unwrap();
    pause();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Tags(vec!["peer".into()]))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let entry = synced.store.entry(id, ctx.entry).unwrap();
    assert_eq!(entry.tags(), &["peer"]);
    assert_eq!(entry.folder(), Some(ctx.work));
    assert!(entry.favourite().is_some());
}

#[test]
fn an_offline_entry_reorder_survives_a_later_peer_rename() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.reorder_entry(id, ctx.entry, 2).unwrap();
    let moved_order = synced.store.entry(id, ctx.entry).unwrap().order();
    pause();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Name(Some("Peer label".into())))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let entry = synced.store.entry(id, ctx.entry).unwrap();
    assert_eq!(entry.name(), Some("Peer label"));
    assert_eq!(entry.order(), moved_order);
}

#[test]
fn concurrent_renames_of_one_folder_keep_the_later_one_and_keep_syncing() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    pause();
    synced.remote.rename_folder(id, ctx.work, "Remote").unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert_eq!(folder_name(&synced.store, id, ctx.work), "Remote");
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert_eq!(folder_name(&synced.store, id, ctx.work), "Remote");
    let legacy = synced.store.folder(id, ctx.work).unwrap();
    assert!(legacy.clocks().is_none());
    assert_eq!(
        legacy.to_cbor(),
        synced.remote.folder(id, ctx.work).unwrap().to_cbor()
    );
}

#[test]
fn a_later_reorder_does_not_override_a_newer_peer_rename() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let (id, item) = (ctx.id, ctx.work);
    assert!(synced.store.folder(id, item).unwrap().clocks().is_none());
    TEST_WRITE_FOLDER_FIELD_CLOCKS.set(true);

    let a = synced.store.device;
    let b = synced.remote.device;
    let start = synced.now + HOUR;
    synced.store.clock.set(Some(Hlc::at(start + 10, a)));
    synced.store.rename_folder(id, item, "Personal").unwrap();
    assert_eq!(
        synced.store.folder(id, item).unwrap().clocks().unwrap()[0].ms(),
        start + 10
    );
    synced.remote.clock.set(Some(Hlc::at(start + 20, b)));
    synced.remote.rename_folder(id, item, "Projects").unwrap();
    synced.store.clock.set(Some(Hlc::at(start + 30, a)));
    synced.store.reorder_folder(id, item, 2).unwrap();
    let reordered = synced.store.folder(id, item).unwrap().order();
    let order_clock = synced.store.folder(id, item).unwrap().clocks().unwrap()[2];
    let peer_name_clock = synced.remote.folder(id, item).unwrap().clocks().unwrap()[0];
    assert_eq!(order_clock.ms(), start + 30);
    assert_eq!(peer_name_clock.ms(), start + 20);
    synced.now = start + 50;

    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let folder = synced.store.folder(id, item).unwrap();
    assert_eq!(folder.name(), "Projects");
    assert_eq!(folder.order(), reordered);
    let clocks = folder.clocks().unwrap();
    assert_eq!(clocks[0], peer_name_clock);
    assert_eq!(clocks[2], order_clock);

    reopen(&mut synced, &fixture.path);
    assert_eq!(
        synced.store.folder(id, item).unwrap().clocks(),
        Some(clocks)
    );
    synced.remote.clock.set(Some(Hlc::at(start + 40, b)));
    synced.remote.rename_folder(id, item, "Shared").unwrap();
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    reopen(&mut synced, &fixture.path);
    let folder = synced.store.folder(id, item).unwrap();
    assert_eq!(folder.name(), "Shared");
    assert_eq!(folder.order(), reordered);
    assert_eq!(folder.clocks().unwrap()[2], order_clock);
    TEST_WRITE_FOLDER_FIELD_CLOCKS.set(false);
}

#[test]
fn a_clocked_peer_and_legacy_writer_merge_using_the_record_clocks() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let (id, item) = (ctx.id, ctx.work);
    let start = synced.now + HOUR;

    TEST_WRITE_FOLDER_FIELD_CLOCKS.set(true);
    let b = synced.remote.device;
    synced.remote.clock.set(Some(Hlc::at(start + 10, b)));
    synced.remote.rename_folder(id, item, "Peer").unwrap();
    TEST_WRITE_FOLDER_FIELD_CLOCKS.set(false);

    let a = synced.store.device;
    synced.store.clock.set(Some(Hlc::at(start + 20, a)));
    synced.store.rename_folder(id, item, "Local").unwrap();
    TEST_WRITE_FOLDER_FIELD_CLOCKS.set(true);
    synced.remote.clock.set(Some(Hlc::at(start + 30, b)));
    synced.remote.reorder_folder(id, item, 2).unwrap();
    TEST_WRITE_FOLDER_FIELD_CLOCKS.set(false);
    let reordered = synced.remote.folder(id, item).unwrap().order();

    synced.now = start + 50;
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    reopen(&mut synced, &fixture.path);
    let folder = synced.store.folder(id, item).unwrap();
    assert_eq!(folder.name(), "Peer");
    assert_eq!(folder.order(), reordered);
    assert!(folder.clocks().is_some());
    synced.store.rename_folder(id, item, "Local edit").unwrap();
    reopen(&mut synced, &fixture.path);
    assert!(synced.store.folder(id, item).unwrap().clocks().is_none());
}

#[test]
fn a_later_local_rename_wins_over_an_earlier_remote_rename() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.remote.rename_folder(id, ctx.work, "Remote").unwrap();
    pause();
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert_eq!(folder_name(&synced.store, id, ctx.work), "Local");
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert_eq!(folder_name(&synced.store, id, ctx.work), "Local");
}

#[test]
fn a_local_folder_rename_survives_a_later_peer_reorder() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    let original = synced.store.folder(id, ctx.work).unwrap().order();
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    pause();
    synced.remote.reorder_folder(id, ctx.work, 2).unwrap();
    let reordered = synced.remote.folder(id, ctx.work).unwrap().order();
    assert_ne!(original, reordered);
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    let folder = synced.store.folder(id, ctx.work).unwrap();
    assert_eq!(folder.name(), "Local");
    assert_eq!(folder.order(), reordered);
}

#[test]
fn a_remote_folder_delete_wins_over_a_local_rename_of_the_same_folder() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.remote.delete_folder(id, ctx.work).unwrap();
    pause();
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert!(synced.store.folder(id, ctx.work).is_err());
}

#[test]
fn a_local_rename_then_delete_converges_with_a_remote_delete_of_the_same_folder() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.remote.delete_folder(id, ctx.work).unwrap();
    pause();
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    synced.store.delete_folder(id, ctx.work).unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert!(synced.store.folder(id, ctx.work).is_err());
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert!(synced.store.folder(id, ctx.work).is_err());
    assert!(synced.remote.folder(id, ctx.work).is_err());
}

#[test]
fn a_folder_created_under_a_folder_deleted_remotely_moves_to_the_top_level() {
    merged_tree_case(
        |store, ctx| {
            store.create_folder(ctx.id, "Kid", Some(ctx.play)).unwrap();
        },
        |remote, ctx| remote.delete_folder(ctx.id, ctx.play).unwrap(),
    );
}

#[test]
fn a_folder_moved_under_a_folder_deleted_remotely_moves_to_the_top_level() {
    merged_tree_case(
        |store, ctx| store.move_folder(ctx.id, ctx.solo, Some(ctx.play)).unwrap(),
        |remote, ctx| remote.delete_folder(ctx.id, ctx.play).unwrap(),
    );
}

#[test]
fn folders_moved_into_each_other_on_two_devices_do_not_form_a_loop() {
    merged_tree_case(
        |store, ctx| store.move_folder(ctx.id, ctx.solo, Some(ctx.play)).unwrap(),
        |remote, ctx| {
            remote
                .move_folder(ctx.id, ctx.play, Some(ctx.solo))
                .unwrap()
        },
    );
}

#[test]
fn a_folder_created_under_a_folder_nested_remotely_does_not_become_a_third_level() {
    merged_tree_case(
        |store, ctx| {
            store.create_folder(ctx.id, "Kid", Some(ctx.play)).unwrap();
        },
        |remote, ctx| {
            remote
                .move_folder(ctx.id, ctx.play, Some(ctx.solo))
                .unwrap()
        },
    );
}

#[test]
fn a_fast_clock_peer_does_not_drop_later_local_vault_and_entry_changes() {
    for ahead in [2 * HOUR, 23 * HOUR, 48 * HOUR, 365 * 24 * HOUR, u64::MAX] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let id = ctx.id;
        let peer_device = synced.remote.device;
        let skewed = if ahead == u64::MAX {
            u64::MAX
        } else {
            unix_now_ms().unwrap().saturating_add(ahead)
        };
        synced
            .remote
            .clock
            .set(Some(crate::hlc::Hlc::at(skewed, peer_device)));
        synced.remote.rename_vault(id, "FastName").unwrap();
        synced.remote.set_favourite(id, ctx.entry, true).unwrap();
        synced
            .remote
            .edit_entry(id, ctx.second, EntryEdit::Name(Some("FastLabel".into())))
            .unwrap();
        assert_eq!(pull(&mut synced, id, 0), Ok(()));
        assert_eq!(synced.store.vaults[&id].vault.name(), "FastName");
        pause();
        synced.store.rename_vault(id, "SlowName").unwrap();
        synced.store.set_favourite(id, ctx.entry, false).unwrap();
        synced
            .store
            .edit_entry(id, ctx.entry, EntryEdit::Folder(Some(ctx.play)))
            .unwrap();
        synced
            .store
            .edit_entry(id, ctx.second, EntryEdit::Name(Some("SlowLabel".into())))
            .unwrap();
        synced.store.trash_entry(id, ctx.second).unwrap();
        pause();
        synced.remote.advance_counter(id, ctx.hotp).unwrap();
        assert_eq!(pull(&mut synced, id, 1), Ok(()));
        assert_eq!(synced.store.vaults[&id].vault.name(), "SlowName");
        let one = synced.store.entry(id, ctx.entry).unwrap();
        assert_eq!(one.favourite(), None);
        assert_eq!(one.folder(), Some(ctx.play));
        let two = synced.store.entry(id, ctx.second).unwrap();
        assert_eq!(two.name(), Some("SlowLabel"));
        assert!(two.trashed().is_some());
        reopen(&mut synced, &fixture.path);
        assert_eq!(synced.store.vaults[&id].vault.name(), "SlowName");
    }
}

#[test]
fn a_peer_revert_after_a_rebase_without_a_push_is_not_undone_by_the_next_pull() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Name(Some("Typo".into())))
        .unwrap();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Tags(vec!["x".into()]))
        .unwrap();
    pause();
    synced.store.set_favourite(id, ctx.entry, true).unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let entry = synced.store.entry(id, ctx.entry).unwrap();
    assert_eq!(entry.name(), Some("Typo"));
    assert_eq!(entry.tags(), &["x"]);
    assert!(entry.favourite().is_some());
    pause();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Name(None))
        .unwrap();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Tags(Vec::new()))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    let entry = synced.store.entry(id, ctx.entry).unwrap();
    assert_eq!(entry.name(), None);
    assert!(entry.tags().is_empty());
    assert!(entry.favourite().is_some());
    assert!(entry.conflicts().is_empty());
}
