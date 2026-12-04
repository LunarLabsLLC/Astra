use astra_crypto::SigningKey;

use super::tests::fixture;
use super::*;
use crate::Receipt;

const PASSWORD: &[u8] = b"correct horse battery";
const URL: &str = "https://example.test";

struct Synced {
    store: VaultStore,
    remote: VaultStore,
    key: SigningKey,
    now: u64,
}

struct Folders {
    id: VaultId,
    entry: ItemId,
    work: ItemId,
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

fn synced(path: &std::path::Path) -> (Synced, Folders) {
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
    let work = store.create_folder(id, "Work", None).unwrap();
    store.create_folder(id, "Play", None).unwrap();
    store.create_folder(id, "Solo", None).unwrap();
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
        Folders { id, entry, work },
    )
}

fn pull(synced: &mut Synced, id: VaultId, bump: u64) -> Result<(), VaultError> {
    let mut candidate = synced.store.sync_checkpoint()?;
    let after = candidate.vault_head(id).unwrap().0;
    let view = synced.remote.sync_state().unwrap();
    let (_, records) = view.vault_snapshot(id).unwrap();
    let commits = db::commits(&synced.remote.connection, id)
        .unwrap()
        .into_iter()
        .skip((after + 1) as usize)
        .collect::<Vec<_>>();
    if !commits.is_empty() {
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
        let records = records
            .into_iter()
            .filter(|record| changed.contains(&record.item))
            .collect();
        candidate.receive_vault(id, &commits, records)?;
    }
    let pulled = receipt(&synced.key, &candidate, synced.now + bump, &[id]);
    synced
        .store
        .persist_sync(&mut candidate, &pulled, SyncScope::Pull)
}

fn reopen(synced: &mut Synced, path: &std::path::Path) {
    synced.store = VaultStore::unlock(path, Unlock::Password(PASSWORD)).unwrap();
}

fn folder_names(store: &VaultStore, id: VaultId) -> BTreeSet<String> {
    store
        .folders(id)
        .unwrap()
        .into_iter()
        .map(|(_, folder)| folder.name().to_owned())
        .collect()
}

#[test]
fn an_offline_folder_delete_rebases_onto_a_peer_entry_edit() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.delete_folder(id, ctx.work).unwrap();
    synced
        .remote
        .edit_entry(id, ctx.entry, EntryEdit::Name(Some("Peer label".into())))
        .unwrap();
    for attempt in 0..3 {
        assert_eq!(pull(&mut synced, id, attempt), Ok(()));
        reopen(&mut synced, &fixture.path);
    }
    assert!(synced.store.folder(id, ctx.work).is_err());
    assert_eq!(
        synced.store.entry(id, ctx.entry).unwrap().name(),
        Some("Peer label")
    );
    assert_eq!(
        folder_names(&synced.store, id),
        BTreeSet::from(["Play".to_owned(), "Solo".to_owned()])
    );
}

#[test]
fn an_offline_folder_delete_with_a_second_local_edit_survives_a_pull_without_remote_changes() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.delete_folder(id, ctx.work).unwrap();
    synced
        .store
        .edit_entry(id, ctx.entry, EntryEdit::Tags(vec!["offline".into()]))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert!(synced.store.folder(id, ctx.work).is_err());
    assert_eq!(
        synced.store.entry(id, ctx.entry).unwrap().tags(),
        &["offline"]
    );
}
