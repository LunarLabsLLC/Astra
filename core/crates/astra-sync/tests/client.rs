use astra_crypto::{Argon2Profile, SigningKey, SymmetricKey, random_bytes};
use astra_sync::{
    AccountCreateRequest, AccountCreateResponse, AccountLinkOutcome, AccountLinkRequest,
    AccountLinkResponse, AccountLinkStatusResponse, Client, CommitWriteRequest,
    CommitWriteResponse, CommitsReadResponse, CounterDrift, HeadRef, HeadsResponse, HttpMethod,
    PushOutcome, ReceiptVault, RegistryAppendResponse, RegistryResponse, RequestProof,
    RequestStamp, ServerReceipt, SnapshotPageResponse, SyncError, SyncErrorBody, VaultHead,
    VaultPin, WireRecordState, append_vault_heads_digest,
};
use astra_vault::{
    Protection, Rotation, RotationPassword, RotationRecovery, Unlock, VaultError, VaultId,
    VaultStore,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

const SERVER: &str = "https://sync.scala.gg/astra";

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Server {
    key: SigningKey,
    next: u8,
}

impl Server {
    fn stamp(&mut self) -> RequestStamp {
        self.next += 1;
        RequestStamp {
            now_secs: 100,
            jti: [self.next; 16],
        }
    }

    fn receipt(
        &self,
        client: &Client,
        registry: (u64, astra_sync::Hash),
        vaults: Vec<ReceiptVault>,
    ) -> ServerReceipt {
        ServerReceipt::sign(
            &self.key,
            SERVER,
            client.state().account(),
            client.state().device(),
            [self.next; 16],
            100_000 + u64::from(self.next),
            registry,
            vaults,
        )
        .unwrap()
    }

    fn heads(
        &self,
        client: &Client,
        registry: (u64, astra_sync::Hash),
        vaults: Vec<ReceiptVault>,
    ) -> Vec<u8> {
        let receipt = self.receipt(client, registry, vaults);
        HeadsResponse {
            registry: HeadRef {
                seq: registry.0,
                hash: registry.1,
            },
            vaults: receipt
                .vaults
                .iter()
                .map(|head| VaultHead {
                    vault: head.vault,
                    seq: head.seq,
                    hash: head.hash,
                    counter: head.counter,
                })
                .collect(),
            receipt: receipt.to_cbor(),
        }
        .to_cbor()
        .unwrap()
    }
}

fn head(client: &Client, vault: VaultId) -> ReceiptVault {
    let (seq, hash, counter) = client.state().vault_head(vault).unwrap();
    ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    }
}

fn fixture() -> (Fixture, VaultStore, Client, Server, VaultId) {
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "astra-client-{}",
        hex::encode(random_bytes::<16>().unwrap()),
    )));
    let mut store = VaultStore::create(
        &fixture.0.join("vault.sqlite"),
        Protection::Password(b"correct horse battery", Argon2Profile::Constrained),
    )
    .unwrap();
    let vault = store.personal_vault();
    store.create_folder(vault, "Local", None).unwrap();
    let mut server = Server {
        key: SigningKey::from_seed(SymmetricKey::from_bytes([0x72; 32])),
        next: 0,
    };
    let mut client = Client::turn_on_sync(&mut store, SERVER, server.key.verifying_key()).unwrap();
    let registry = client.state().registry_head();
    let request = client.register(Some(vec![42]), server.stamp()).unwrap();
    assert_eq!(request.url(), format!("{SERVER}/v1/accounts"));
    assert_eq!(request.method(), HttpMethod::Post);
    assert!(request.proof().is_none());
    let upload = AccountCreateRequest::from_cbor(request.body()).unwrap();
    assert_eq!(upload.entries, client.state().registry_entries());
    assert_eq!(upload.invite, Some(vec![42]));
    let response = AccountCreateResponse {
        receipt: server.receipt(&client, registry, vec![]).to_cbor(),
    };
    client
        .accept_registration(&mut store, &request, &response.to_cbor().unwrap())
        .unwrap();
    let push = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let proof = RequestProof::from_header(push.request().unwrap().proof().unwrap()).unwrap();
    assert_eq!(proof.htu(), push.request().unwrap().url());
    assert_eq!(
        proof.ath(),
        &astra_crypto::sha256(push.request().unwrap().body())
    );
    assert_eq!(
        CommitWriteRequest::from_cbor(push.request().unwrap().body())
            .unwrap()
            .records
            .len(),
        1
    );
    let response = CommitWriteResponse {
        receipt: server
            .receipt(&client, registry, vec![head(&client, vault)])
            .to_cbor(),
    };
    assert_eq!(
        client.accept_push(&mut store, push, 201, &response.to_cbor().unwrap()),
        Ok(PushOutcome::Accepted)
    );
    (fixture, store, client, server, vault)
}

#[test]
fn rollback_fork_hidden_vault_and_counter_drift_preserve_accepted_state() {
    let (_dir, store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let time = client.last_synced(vault);
    for (heads, error) in [
        (
            vec![ReceiptVault {
                seq: previous.seq - 1,
                ..previous
            }],
            SyncError::Vault(VaultError::Rollback),
        ),
        (
            vec![ReceiptVault {
                hash: [0x81; 32],
                ..previous
            }],
            SyncError::Fork,
        ),
        (vec![], SyncError::MissingVault),
        (
            vec![ReceiptVault {
                counter: previous.counter - 1,
                ..previous
            }],
            SyncError::Counter(CounterDrift::Disputed),
        ),
        (
            vec![ReceiptVault {
                counter: previous.counter + 1,
                ..previous
            }],
            SyncError::Counter(CounterDrift::RolledBack),
        ),
    ] {
        let request = client
            .heads(&store.sync_signer().unwrap(), server.stamp())
            .unwrap();
        let response = server.heads(&client, registry, heads);
        assert_eq!(
            client.begin_pull(&store, &request, &response).err(),
            Some(error)
        );
        assert_eq!(head(&client, vault), previous);
        assert_eq!(client.last_synced(vault), time);
    }
}

#[test]
fn a_receipt_replay_fails_and_unchanged_heads_keep_last_synced() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = client.last_synced(vault);
    let registry = client.state().registry_head();
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(&client, registry, vec![head(&client, vault)]);
    client
        .begin_pull(&store, &request, &response)
        .unwrap()
        .finish(&mut store)
        .unwrap();
    assert_eq!(client.last_synced(vault), previous);
    assert_eq!(
        store.authenticated_time(),
        Some(100_000 + u64::from(server.next))
    );
    let next = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    assert_eq!(
        client.begin_pull(&store, &next, &response).err(),
        Some(SyncError::Tampered)
    );
}

#[test]
fn a_conflict_does_not_adopt_the_server_hint_and_a_verified_retry_advances() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    store.create_folder(vault, "Offline edit", None).unwrap();
    let local = store.sync_state().unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let push = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let response = SyncErrorBody::head_moved(HeadRef { seq, hash })
        .to_cbor()
        .unwrap();
    assert_eq!(
        client.accept_push(&mut store, push, 409, &response),
        Ok(PushOutcome::HeadMoved)
    );
    assert_eq!(head(&client, vault), previous);
    assert!(
        client
            .push_vault(&store.sync_signer().unwrap(), &local, vault, server.stamp(),)
            .is_err()
    );
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let heads = server.heads(&client, registry, vec![previous]);
    client
        .begin_pull(&store, &request, &heads)
        .unwrap()
        .finish(&mut store)
        .unwrap();
    let retry = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let response = CommitWriteResponse {
        receipt: server
            .receipt(
                &client,
                registry,
                vec![ReceiptVault {
                    vault,
                    seq,
                    hash,
                    counter,
                }],
            )
            .to_cbor(),
    };
    assert_eq!(
        client.accept_push(&mut store, retry, 200, &response.to_cbor().unwrap()),
        Ok(PushOutcome::Accepted)
    );
    assert_eq!(head(&client, vault).hash, hash);
}

#[test]
fn unauthenticated_records_never_enter_the_verified_snapshot() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let folder = store.folders(vault).unwrap()[0].0;
    store.rename_folder(vault, folder, "Edited").unwrap();
    let local = store.sync_state().unwrap();
    let (commit, records) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, _) = local.vault_head(vault).unwrap();
    let mut older = client.state().vault_snapshot(vault).unwrap().1;
    let mut invented = records.clone();
    invented[0].state = WireRecordState::Live {
        envelope: vec![42],
        wrapped_key: vec![43],
    };
    let mut wrong_state = records.clone();
    wrong_state[0].state = WireRecordState::Deleted;
    for invalid in [vec![], std::mem::take(&mut older), invented, wrong_state] {
        let request = client
            .heads(&store.sync_signer().unwrap(), server.stamp())
            .unwrap();
        let response = server.heads(
            &client,
            registry,
            vec![ReceiptVault {
                seq,
                hash,
                ..previous
            }],
        );
        let mut pull = client.begin_pull(&store, &request, &response).unwrap();
        let read = pull
            .vault(&store.sync_signer().unwrap(), vault, server.stamp())
            .unwrap()
            .unwrap();
        let response = CommitsReadResponse {
            commits: vec![commit.clone()],
            records: invalid,
            receipt: None,
        };
        assert_eq!(
            pull.accept_vault(&read, &response.to_cbor().unwrap()),
            Err(SyncError::Vault(VaultError::Tampered))
        );
        assert!(pull.finish(&mut store).is_err());
        assert_eq!(head(&client, vault), previous);
    }
}

#[test]
fn an_invalid_registry_suffix_cannot_change_the_pin() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = client.state().registry_head();
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(
        &client,
        (previous.0 + 1, [0x11; 32]),
        vec![head(&client, vault)],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let registry = pull
        .registry(&store.sync_signer().unwrap(), server.stamp())
        .unwrap()
        .unwrap();
    let response = RegistryResponse {
        entries: vec![vec![0xf6]],
        receipt: None,
    };
    assert!(
        pull.accept_registry(&registry, &response.to_cbor().unwrap())
            .is_err()
    );
    assert!(pull.finish(&mut store).is_err());
    assert_eq!(client.state().registry_head(), previous);
}

#[test]
fn a_live_record_cannot_replace_a_signed_tombstone() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let (_, live) = client.state().vault_snapshot(vault).unwrap();
    store.delete_folder(vault, live[0].item).unwrap();
    let local = store.sync_state().unwrap();
    let (commit, tombstones) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, _) = local.vault_head(vault).unwrap();
    let mut resurrection = live;
    resurrection[0].version = tombstones[0].version;
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            seq,
            hash,
            ..previous
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let read = pull
        .vault(&store.sync_signer().unwrap(), vault, server.stamp())
        .unwrap()
        .unwrap();
    let response = CommitsReadResponse {
        commits: vec![commit],
        records: resurrection,
        receipt: None,
    };
    assert_eq!(
        pull.accept_vault(&read, &response.to_cbor().unwrap()),
        Err(SyncError::Vault(VaultError::Tampered))
    );
    assert!(pull.finish(&mut store).is_err());
    assert_eq!(head(&client, vault), previous);
}

#[test]
fn a_lost_push_response_is_acknowledged_only_after_verifying_the_signed_head_and_commit() {
    let (dir, mut store, client, mut server, vault) = fixture();
    store.create_folder(vault, "Pending", None).unwrap();
    let local = store.sync_state().unwrap();
    let push = client
        .push_vault(&store.sync_signer().unwrap(), &local, vault, server.stamp())
        .unwrap();
    let payload = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let registry = local.registry_head();

    drop(client);
    drop(store);
    let mut store = VaultStore::unlock(
        &dir.0.join("vault.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let mut client = Client::open(&store).unwrap();
    assert!(head(&client, vault).seq < seq);
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            vault,
            seq,
            hash,
            counter,
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let read = pull
        .vault(&store.sync_signer().unwrap(), vault, server.stamp())
        .unwrap()
        .unwrap();
    let response = CommitsReadResponse {
        commits: vec![payload.commit],
        records: payload.records,
        receipt: None,
    }
    .to_cbor()
    .unwrap();
    pull.accept_vault(&read, &response).unwrap();
    pull.finish(&mut store).unwrap();
    assert_eq!(head(&Client::open(&store).unwrap(), vault).hash, hash);
}

#[test]
fn pairing_uses_confirmed_mailbox_and_verified_bootstrap_pins() {
    exercise_pairing(false);
}

#[test]
fn pairing_detects_a_conflicting_signed_registry_branch() {
    exercise_pairing(true);
}

fn pairing_info() -> astra_sync::ServerInfo {
    astra_sync::ServerInfo {
        versions: vec![1],
        account_delete: false,
        pairing_commit_reveal: true,
        signup_mode: astra_sync::SignupMode::Invite,
        connect_url: None,
        receipt_key: SigningKey::generate().unwrap().verifying_key(),
        limits: astra_sync::ServerLimits::default(),
    }
}

fn exchange_pairing_nonces(
    offer: &mut astra_sync::PairingOffer,
    client: &Client,
    store: &VaultStore,
    now: u64,
    stamp: RequestStamp,
) -> astra_sync::PairingScan {
    use astra_sync::{MailboxCreateRequest, MailboxReadResponse, PairingScan};
    let qr = offer.qr().to_cbor().unwrap();
    let mut scan = PairingScan::new(client, &qr, now, &pairing_info()).unwrap();
    assert!(scan.code().is_err());
    assert!(offer.code().is_err());
    let request = scan.challenge(client, store, stamp).unwrap();
    let challenge = MailboxCreateRequest::from_cbor(request.body()).unwrap();
    let body = MailboxReadResponse {
        blob: challenge.blob,
    }
    .to_cbor()
    .unwrap();
    let (_, reveal, code) = offer.reveal(&body, now).unwrap();
    scan.accept_reveal(&reveal, now).unwrap();
    offer.accept_reveal(204, code).unwrap();
    assert_eq!(scan.code().unwrap(), offer.code().unwrap());
    scan
}

#[test]
fn pairing_rejects_missing_capability_and_invalid_or_repeated_reveals() {
    use astra_sync::{MailboxCreateRequest, MailboxReadResponse, PairingOffer, PairingScan};
    let (_dir, store, client, mut server, _) = fixture();
    let now = 101_000;
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let qr = offer.qr().to_cbor().unwrap();
    let mut info = pairing_info();
    info.pairing_commit_reveal = false;
    let info = astra_sync::ServerInfo::from_cbor(&info.to_cbor().unwrap()).unwrap();
    assert!(matches!(
        PairingOffer::new(SERVER.to_owned(), now, &info),
        Err(SyncError::UnsupportedVersion)
    ));
    assert!(matches!(
        PairingScan::new(&client, &qr, now, &info),
        Err(SyncError::UnsupportedVersion)
    ));

    let mut scan = PairingScan::new(&client, &qr, now, &pairing_info()).unwrap();
    let challenge = scan.challenge(&client, &store, server.stamp()).unwrap();
    let challenge = MailboxCreateRequest::from_cbor(challenge.body()).unwrap();
    let body = MailboxReadResponse {
        blob: challenge.blob,
    }
    .to_cbor()
    .unwrap();
    let (_, reveal, code) = offer.reveal(&body, now).unwrap();
    let mut wrong = reveal.clone();
    *wrong.last_mut().unwrap() ^= 1;
    assert_eq!(scan.accept_reveal(&wrong, now), Err(SyncError::Tampered));
    assert!(scan.code().is_err());
    assert!(offer.accept_reveal(409, code).is_err());
    assert!(offer.code().is_err());
    scan.accept_reveal(&reveal, now).unwrap();
    assert!(scan.accept_reveal(&reveal, now).is_err());
    offer.accept_reveal(204, code).unwrap();
    assert!(offer.accept_reveal(204, code).is_err());
}

fn exercise_pairing(forked: bool) {
    use astra_sync::{
        MailboxCreateRequest, MailboxCreateResponse, MailboxKind, MailboxReadResponse,
        PAIRING_TTL_MS, PairingOffer, PairingScan, RegistryAppendRequest, RegistryAppendResponse,
    };
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct SignedEntry {
        body: serde_bytes::ByteBuf,
    }

    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let now = 101_000;
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let qr = offer.qr().to_cbor().unwrap();
    let id = *offer.qr().pairing_id();
    assert!(matches!(
        PairingScan::new(&client, &qr, now + PAIRING_TTL_MS, &pairing_info()),
        Err(SyncError::Expired)
    ));
    let scan = exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let code = offer.code().unwrap();
    let (alternative, other_scan) = loop {
        let mut other = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
        let scan = exchange_pairing_nonces(&mut other, &client, &store, now, server.stamp());
        if other.code().unwrap() != code {
            break (other, scan);
        }
    };
    let Err((confirmed, SyncError::Tampered)) = Box::new(scan).try_confirm(
        &client,
        &store,
        Unlock::Password(b"correct horse battery"),
        alternative.code().unwrap(),
        now,
        server.stamp(),
    ) else {
        panic!("wrong code accepted")
    };
    let append = |scan: PairingScan, code, stamp| {
        scan.confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            code,
            now,
            stamp,
        )
        .unwrap()
    };
    let fork = append(other_scan, alternative.code().unwrap(), server.stamp());
    let pairing = append(*confirmed, code, server.stamp());
    let mut fork_entries = client.state().registry_entries().to_vec();
    fork_entries.extend(
        RegistryAppendRequest::from_cbor(fork.request().body())
            .unwrap()
            .entries,
    );

    let mut entries = client.state().registry_entries().to_vec();
    let appended = RegistryAppendRequest::from_cbor(pairing.request().body())
        .unwrap()
        .entries;
    let body: SignedEntry = ciborium::from_reader(appended[0].as_slice()).unwrap();
    let pin = (
        client.state().registry_head().0 + 1,
        astra_crypto::sha256(&body.body),
    );
    entries.extend(appended);
    let receipt = RegistryAppendResponse {
        receipt: server.receipt(&client, pin, vec![]).to_cbor(),
    };
    let mut mailbox = Box::new(pairing)
        .accept(
            &mut client,
            &mut store,
            &receipt.to_cbor().unwrap(),
            now,
            server.stamp(),
        )
        .map_err(|(_, error)| error)
        .unwrap();
    assert_eq!(Client::open(&store).unwrap().state().registry_head(), pin);
    assert!(
        PairingScan::new(&client, &qr, now, &pairing_info())
            .unwrap()
            .confirm(
                &client,
                &store,
                Unlock::Password(b"correct horse battery"),
                code,
                now,
                server.stamp(),
            )
            .is_err()
    );
    let original_body = mailbox.request(now).unwrap().body().to_vec();
    let original_proof = mailbox.request(now).unwrap().proof().unwrap().to_owned();
    mailbox
        .refresh_request(&client, &store, now, server.stamp())
        .unwrap();
    let request = mailbox.request(now).unwrap();
    assert_eq!(request.body(), original_body);
    assert_ne!(request.proof().unwrap(), original_proof);
    let proof = RequestProof::from_header(request.proof().unwrap()).unwrap();
    assert_eq!(proof.htu(), request.url());
    assert_eq!(proof.ath(), &astra_crypto::sha256(&original_body));

    assert_eq!(request.url(), format!("{SERVER}/v1/mailboxes"));
    let create = MailboxCreateRequest::from_cbor(request.body()).unwrap();
    let read = offer.read(code, now).unwrap();
    assert_eq!(
        read.url,
        format!("{SERVER}/v1/mailboxes/{}", hex::encode(id))
    );
    assert_eq!(
        create.kind,
        MailboxKind::Pairing {
            id,
            read_secret_hash: astra_crypto::sha256(read.secret)
        }
    );
    mailbox
        .accept(
            &MailboxCreateResponse {
                id,
                expires_at: Some(now + PAIRING_TTL_MS),
            }
            .to_cbor(),
            now,
        )
        .unwrap();
    let response = MailboxReadResponse { blob: create.blob }.to_cbor().unwrap();

    let pending = offer.accept(code, &response, now).unwrap();
    let proof = pending.registry_request(None, now, server.stamp()).unwrap();
    assert_eq!(proof.htu(), format!("{SERVER}/v1/registry"));

    if forked {
        assert!(matches!(
            pending.verify_registry(fork_entries, now),
            Err(SyncError::Fork)
        ));
        return;
    }
    let mut bootstrap = pending.verify_registry(entries, now).unwrap();
    let proof = bootstrap
        .snapshot_request(vault, None, now, server.stamp())
        .unwrap();
    let page = format!("{}.{}", "a".repeat(64), "b".repeat(32));
    let next = bootstrap
        .snapshot_request(vault, Some(&page), now, server.stamp())
        .unwrap();
    assert_eq!(next.htu(), format!("{}?page={page}", proof.htu()));
    let reserved = bootstrap
        .snapshot_request(vault, Some("a&b=+/%"), now, server.stamp())
        .unwrap();
    assert_eq!(
        reserved.htu(),
        format!("{}?page=a%26b%3D%2B%2F%25", proof.htu())
    );
    let (seq, hash, _) = client.state().vault_head(vault).unwrap();
    let sign_receipt = |jti, hash, counter| {
        ServerReceipt::sign(
            &server.key,
            SERVER,
            proof.account(),
            proof.device(),
            jti,
            now,
            pin,
            vec![ReceiptVault {
                vault,
                seq,
                hash,
                counter,
            }],
        )
        .unwrap()
    };
    let mut wrong_hash = hash;
    wrong_hash[0] ^= 1;
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &sign_receipt([0; 16], hash, 0)),
        Err(SyncError::Tampered)
    ));
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &sign_receipt(*proof.jti(), wrong_hash, 0)),
        Err(SyncError::Fork)
    ));
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &sign_receipt(*proof.jti(), hash, 1)),
        Err(SyncError::Counter(_))
    ));
    let receipt = sign_receipt(*proof.jti(), hash, 0);
    bootstrap.verify_snapshot_receipt(&proof, &receipt).unwrap();
    let (head, records) = client.state().vault_snapshot(vault).unwrap();
    let mut history = store
        .sync_signer()
        .unwrap()
        .first_upload_history(vault, &head)
        .unwrap();
    history.push(head);
    assert!(history.len() > 1);
    assert!(matches!(
        bootstrap.receive_snapshot(vault, &history[1..], records.clone(), receipt.clone()),
        Err(SyncError::Vault(VaultError::Rollback))
    ));
    let mut altered = history.clone();
    altered[0] = history[1].clone();
    assert!(
        bootstrap
            .receive_snapshot(vault, &altered, records.clone(), receipt.clone())
            .is_err()
    );
    assert!(!records.is_empty());
    assert!(matches!(
        bootstrap.receive_snapshot(vault, &history, Vec::new(), receipt.clone()),
        Err(SyncError::Vault(VaultError::Tampered))
    ));
    bootstrap
        .receive_snapshot(vault, &history, records, receipt)
        .unwrap();
    let state = bootstrap.finish(now).unwrap().state;
    assert_eq!(state.registry_head(), pin);
    assert_eq!(state.device().0, id);
    assert_eq!(state.vault_head(vault).unwrap().2, 0);

    let wrong_code = alternative.code().unwrap();
    assert!(matches!(
        alternative.accept(wrong_code, &response, now),
        Err(SyncError::InvalidField)
    ));
}

#[test]
fn pairing_rejects_ciphertext_for_a_substituted_dek_even_with_the_same_mailbox_id() {
    use astra_crypto::SealingKey;
    use astra_sync::{
        MailboxReadResponse, PairingOffer, PairingPayload, PairingQr, SealedPairingPayload,
    };
    use astra_vault::AccountId;
    use zeroize::Zeroizing;

    let now = 101_000;
    let (_dir, store, client, mut server, _) = fixture();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let code = offer.code().unwrap();
    let alternate = SealingKey::from_seed(&SymmetricKey::from_bytes([0x81; 32])).unwrap();
    let qr = offer.qr();
    let substituted = PairingQr::new(
        *qr.pairing_id(),
        Zeroizing::new(*qr.read_secret()),
        alternate.public_key(),
        qr.dsk_pub(),
        qr.server().to_owned(),
        qr.expiry(),
        [0; 32],
    )
    .unwrap();
    let payload = PairingPayload::new(
        Zeroizing::new([0x82; 32]),
        0,
        AccountId([0x83; 16]),
        HeadRef {
            seq: 1,
            hash: [0x84; 32],
        },
        vec![],
        vec![],
    )
    .unwrap();
    let blob = SealedPairingPayload::seal(&substituted, &payload)
        .unwrap()
        .to_cbor();
    let response = MailboxReadResponse { blob }.to_cbor().unwrap();
    assert!(matches!(
        offer.accept(code, &response, now),
        Err(SyncError::Tampered)
    ));
}

#[test]
fn pairing_refuses_a_payload_from_an_account_other_than_the_verified_approver() {
    use astra_sync::{MailboxReadResponse, PairingOffer, PairingPayload, SealedPairingPayload};
    use astra_vault::DeviceId;

    let now = 101_000;
    let (_dir, store, client, mut server, _) = fixture();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let scan = exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let code = offer.code().unwrap();
    assert_eq!(scan.code().unwrap(), code);

    let (_other_dir, other_store, other_client, _, _) = fixture();
    assert_ne!(other_client.state().account(), client.state().account());
    let qr = offer.qr();
    let mut candidate = other_client.state().clone();
    let mut receipts = vec![candidate.registry_receipt().unwrap().to_cbor()];
    let mut vaults = Vec::new();
    for vault in candidate.vault_ids() {
        let (seq, hash, _) = candidate.vault_head(vault).unwrap();
        let receipt = candidate.receipt(vault).unwrap().to_cbor();
        if !receipts.contains(&receipt) {
            receipts.push(receipt);
        }
        vaults.push(astra_sync::VaultPin { vault, seq, hash });
    }
    let key = other_store
        .prepare_pairing(
            &mut candidate,
            DeviceId(*qr.pairing_id()),
            qr.dsk_pub(),
            qr.dek_pub().unwrap().clone(),
            Unlock::Password(b"correct horse battery"),
        )
        .unwrap();
    let (seq, hash) = candidate.registry_head();
    let payload = PairingPayload::new(
        key.into_zeroizing(),
        candidate.epoch(),
        candidate.account(),
        HeadRef { seq, hash },
        vaults,
        receipts,
    )
    .unwrap();
    let blob = SealedPairingPayload::seal(qr, &payload).unwrap().to_cbor();
    let response = MailboxReadResponse { blob }.to_cbor().unwrap();

    let pending = offer.accept(code, &response, now).unwrap();
    assert_eq!(
        pending
            .verify_registry(candidate.registry_entries().to_vec(), now)
            .err(),
        Some(SyncError::Vault(VaultError::Tampered))
    );
}

#[test]
fn a_pull_can_restart_on_authenticated_registry_movement_without_dropping_the_observation() {
    use astra_sync::{PairingOffer, RegistryAppendRequest};

    #[derive(serde::Deserialize)]
    struct SignedEntry {
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    }

    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let now = 100_000;
    let previous = client.state().registry_head();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let append = exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp())
        .confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            offer.code().unwrap(),
            now,
            server.stamp(),
        )
        .unwrap();
    let entries = RegistryAppendRequest::from_cbor(append.request().body())
        .unwrap()
        .entries;
    let body: SignedEntry = ciborium::from_reader(entries[0].as_slice()).unwrap();
    let advanced = (previous.0 + 1, astra_crypto::sha256(&body.body));
    store.create_folder(vault, "Pending", None).unwrap();
    let local = store.sync_state().unwrap();
    let push = client
        .push_vault(&store.sync_signer().unwrap(), &local, vault, server.stamp())
        .unwrap();
    let payload = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let remote = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, previous, vec![remote.clone()]);
    let stamp = server.stamp();
    let response = CommitsReadResponse {
        commits: vec![payload.commit],
        records: payload.records,
        receipt: Some(
            server
                .receipt(&client, advanced, vec![remote.clone()])
                .to_cbor(),
        ),
    }
    .to_cbor()
    .unwrap();
    {
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let wrong_read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&wrong_read, &response),
            Err(SyncError::Tampered)
        );
        let read = pull.vault(&signer, vault, stamp).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&read, &response),
            Err(SyncError::HeadAdvanced)
        );
    }
    assert_eq!(client.state().registry_head(), previous);
    for (pin, expected) in [
        (previous, SyncError::Vault(VaultError::Rollback)),
        ((advanced.0, [0x55; 32]), SyncError::Fork),
    ] {
        let request = client.heads(&signer, server.stamp()).unwrap();
        let heads = server.heads(&client, pin, vec![remote.clone()]);
        assert_eq!(
            client.begin_pull(&store, &request, &heads).err(),
            Some(expected)
        );
    }
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, advanced, vec![remote.clone()]);
    let registry_stamp = server.stamp();
    let vault_stamp = server.stamp();
    let response = CommitsReadResponse {
        receipt: Some(server.receipt(&client, advanced, vec![remote]).to_cbor()),
        ..CommitsReadResponse::from_cbor(&response).unwrap()
    }
    .to_cbor()
    .unwrap();
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.registry(&signer, registry_stamp).unwrap().unwrap();
    pull.accept_registry(
        &read,
        &RegistryResponse {
            entries,
            receipt: None,
        }
        .to_cbor()
        .unwrap(),
    )
    .unwrap();
    let read = pull.vault(&signer, vault, vault_stamp).unwrap().unwrap();
    pull.accept_vault(&read, &response).unwrap();
    pull.finish(&mut store).unwrap();
    assert_eq!(client.state().registry_head(), advanced);
    assert_eq!(head(&client, vault).hash, hash);
}

#[test]
fn a_refreshed_pull_checks_vault_pins_inside_the_returned_chain() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let mut commits = Vec::new();
    let mut records = BTreeMap::new();
    let original = client.state().vault_snapshot(vault).unwrap().1;
    for name in ["First", "Second", "Third"] {
        store.create_folder(vault, name, None).unwrap();
        let (commit, snapshot) = store.sync_state().unwrap().vault_snapshot(vault).unwrap();
        commits.push(commit);
        for record in snapshot {
            if !original.contains(&record) {
                records.insert(record.item, record);
            }
        }
    }
    let (seq, hash, counter) = store.sync_state().unwrap().vault_head(vault).unwrap();
    let latest = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    let first_observation = ReceiptVault {
        seq: previous.seq + 1,
        hash: [0x11; 32],
        ..previous
    };
    let next_observation = ReceiptVault {
        seq: previous.seq + 2,
        hash: [0x22; 32],
        ..previous
    };
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, registry, vec![first_observation]);
    let read_stamp = server.stamp();
    let records: Vec<_> = records.into_values().collect();
    let response = CommitsReadResponse {
        commits: commits[..2].to_vec(),
        records: records.clone(),
        receipt: Some(
            server
                .receipt(&client, registry, vec![next_observation])
                .to_cbor(),
        ),
    }
    .to_cbor()
    .unwrap();
    {
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, read_stamp).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&read, &response),
            Err(SyncError::HeadAdvanced)
        );
    }

    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, registry, vec![latest.clone()]);
    let read_stamp = server.stamp();
    let response = CommitsReadResponse {
        commits,
        records,
        receipt: Some(server.receipt(&client, registry, vec![latest]).to_cbor()),
    }
    .to_cbor()
    .unwrap();
    {
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, read_stamp).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&read, &response),
            Err(SyncError::Vault(VaultError::Fork))
        );
    }
    assert_eq!(head(&client, vault), previous);
}

#[test]
fn account_link_status_and_claim_verify_proof_and_receipt() {
    let (_fixture, store, client, mut server, vault) = fixture();
    let signer = store.sync_signer().unwrap();
    let registry = client.state().registry_head();
    let vault_head = head(&client, vault);

    let status_stamp = server.stamp();
    let status_request = client.account_link_status(&signer, status_stamp).unwrap();
    assert_eq!(status_request.method(), HttpMethod::Get);
    assert_eq!(status_request.url(), format!("{SERVER}/v1/account/link"));
    assert!(status_request.body().is_empty());
    let proof = RequestProof::from_header(status_request.proof().unwrap()).unwrap();
    assert_eq!(proof.htm(), HttpMethod::Get);
    assert_eq!(proof.htu(), status_request.url());
    assert_eq!(*proof.jti(), status_stamp.jti);
    assert_eq!(proof.account(), client.state().account());
    assert_eq!(proof.device(), client.state().device());

    let status_response = AccountLinkStatusResponse {
        linked: false,
        receipt: server
            .receipt(&client, registry, vec![vault_head.clone()])
            .to_cbor(),
    }
    .to_cbor()
    .unwrap();
    assert!(
        !client
            .accept_account_link_status(&status_request, &status_response)
            .unwrap()
    );

    let wrong_key = SigningKey::from_seed(SymmetricKey::from_bytes([0xee; 32]));
    let bad_receipt = ServerReceipt::sign(
        &wrong_key,
        SERVER,
        client.state().account(),
        client.state().device(),
        status_stamp.jti,
        100_100,
        registry,
        vec![vault_head.clone()],
    )
    .unwrap()
    .to_cbor();
    let bad_status = AccountLinkStatusResponse {
        linked: true,
        receipt: bad_receipt,
    }
    .to_cbor()
    .unwrap();
    assert_eq!(
        client.accept_account_link_status(&status_request, &bad_status),
        Err(SyncError::Vault(VaultError::Tampered))
    );

    let link_stamp = server.stamp();
    let link_token = b"eyJ2IjoxfQ.link-token-value".to_vec();
    let link_request = client
        .link_account(&signer, link_token.clone(), link_stamp)
        .unwrap();
    assert_eq!(link_request.method(), HttpMethod::Post);
    assert_eq!(link_request.url(), format!("{SERVER}/v1/account/link"));
    assert_eq!(
        AccountLinkRequest::from_cbor(link_request.body())
            .unwrap()
            .token,
        link_token
    );
    let link_proof = RequestProof::from_header(link_request.proof().unwrap()).unwrap();
    assert_eq!(link_proof.htm(), HttpMethod::Post);
    assert_eq!(link_proof.htu(), link_request.url());
    assert_eq!(*link_proof.jti(), link_stamp.jti);

    let link_response = AccountLinkResponse {
        linked: true,
        status: AccountLinkOutcome::Linked,
        receipt: server
            .receipt(&client, registry, vec![vault_head.clone()])
            .to_cbor(),
    }
    .to_cbor()
    .unwrap();
    assert_eq!(
        client
            .accept_account_link(&link_request, &link_response)
            .unwrap(),
        AccountLinkOutcome::Linked
    );

    let replay_response = AccountLinkResponse {
        linked: true,
        status: AccountLinkOutcome::AlreadyLinked,
        receipt: ServerReceipt::sign(
            &server.key,
            SERVER,
            client.state().account(),
            client.state().device(),
            [0xfe; 16],
            100_200,
            registry,
            vec![vault_head],
        )
        .unwrap()
        .to_cbor(),
    }
    .to_cbor()
    .unwrap();
    assert_eq!(
        client.accept_account_link(&link_request, &replay_response),
        Err(SyncError::Tampered)
    );
}

#[test]
fn paged_history_is_verified_page_by_page() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    store.create_folder(vault, "Paged", None).unwrap();
    let local = store.sync_state().unwrap();
    let (commit, _) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, _) = local.vault_head(vault).unwrap();
    let signer = store.sync_signer().unwrap();

    let request = client.heads(&signer, server.stamp()).unwrap();
    let response = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            seq: 1 << 40,
            hash: [7; 32],
            ..previous
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    assert!(pull.page_vault(&read).unwrap());
    let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    let garbage = CommitsReadResponse {
        commits: vec![vec![0]; 1000],
        records: Vec::new(),
        receipt: None,
    };
    assert!(
        pull.accept_vault(&history, &garbage.to_cbor().unwrap())
            .is_err()
    );
    let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    let forged = CommitsReadResponse {
        commits: vec![commit.clone()[..commit.len() - 1].to_vec()],
        records: Vec::new(),
        receipt: None,
    };
    assert!(
        pull.accept_vault(&history, &forged.to_cbor().unwrap())
            .is_err()
    );
    drop(pull);

    let request = client.heads(&signer, server.stamp()).unwrap();
    let response = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            seq,
            hash,
            ..previous
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    assert!(pull.page_vault(&read).unwrap());
    let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    let genuine = CommitsReadResponse {
        commits: vec![commit],
        records: Vec::new(),
        receipt: None,
    };
    pull.accept_vault(&history, &genuine.to_cbor().unwrap())
        .unwrap();
}

#[test]
fn a_paged_pull_percent_encodes_the_snapshot_page_token() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    store.create_folder(vault, "Next", None).unwrap();
    let local = store.sync_state().unwrap();
    let (commit, records) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let target = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    assert_eq!(seq, previous.seq + 1);
    let cases = [
        ("a&b=+/%", "a%26b%3D%2B%2F%25"),
        ("a#b", "a%23b"),
        ("caf\u{e9}", "caf%C3%A9"),
    ];
    for (token, encoded) in cases {
        let signer = store.sync_signer().unwrap();
        let request = client.heads(&signer, server.stamp()).unwrap();
        let heads = server.heads(&client, registry, vec![target.clone()]);
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert!(pull.page_vault(&read).unwrap());
        let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        let response = CommitsReadResponse {
            commits: vec![commit.clone()],
            records: Vec::new(),
            receipt: None,
        }
        .to_cbor()
        .unwrap();
        pull.accept_vault(&history, &response).unwrap();
        let stamp = server.stamp();
        let snapshot = pull.vault(&signer, vault, stamp).unwrap().unwrap();
        let response = SnapshotPageResponse {
            commit: commit.clone(),
            records: records[..1].to_vec(),
            next_page: Some(token.to_owned()),
            receipt: ServerReceipt::sign(
                &server.key,
                SERVER,
                local.account(),
                local.device(),
                stamp.jti,
                200_000,
                registry,
                vec![target.clone()],
            )
            .unwrap()
            .to_cbor(),
        }
        .to_cbor()
        .unwrap();
        pull.accept_vault(&snapshot, &response).unwrap();
        let next = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert!(
            next.url().ends_with(&format!("/snapshot?page={encoded}")),
            "{}",
            next.url()
        );
    }
}

const PASSWORD: &[u8] = b"correct horse battery";

fn push_vault(store: &mut VaultStore, client: &mut Client, server: &mut Server, vault: VaultId) {
    let push = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let (seq, hash, counter) = store.sync_state().unwrap().vault_head(vault).unwrap();
    let response = CommitWriteResponse {
        receipt: server
            .receipt(
                client,
                client.state().registry_head(),
                vec![ReceiptVault {
                    vault,
                    seq,
                    hash,
                    counter,
                }],
            )
            .to_cbor(),
    };
    assert_eq!(
        client.accept_push(store, push, 201, &response.to_cbor().unwrap()),
        Ok(PushOutcome::Accepted)
    );
}

fn rotate_keys(store: &mut VaultStore, client: &Client, server: &mut Server, vault: VaultId) {
    let outgoing = store
        .rotate_keys_synced(Rotation {
            recovery: RotationRecovery::None,
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    let request = client
        .append_rotation(&store.sync_signer().unwrap(), &outgoing, server.stamp())
        .unwrap();
    let response = RegistryAppendResponse {
        receipt: server
            .receipt(client, outgoing.head, vec![head(client, vault)])
            .to_cbor(),
    };
    let receipt = client
        .accept_rotation_append(&request, &response.to_cbor().unwrap())
        .unwrap();
    store
        .install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &receipt)
        .unwrap();
}

#[test]
fn a_rotation_append_pins_exactly_the_vault_heads_its_install_accepts() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    store.create_folder(vault, "Kept", None).unwrap();
    push_vault(&mut store, &mut client, &mut server, vault);
    let outgoing = store
        .rotate_keys_synced(Rotation {
            recovery: RotationRecovery::None,
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    let request = client
        .append_rotation(&store.sync_signer().unwrap(), &outgoing, server.stamp())
        .unwrap();
    let account = client.state().account();
    let pin = |head: &ReceiptVault| VaultPin {
        vault: head.vault,
        seq: head.seq,
        hash: head.hash,
    };
    let prepared = head(&client, vault);
    let pinned = hex::encode(append_vault_heads_digest(account, &[pin(&prepared)]));
    assert_eq!(
        request.url(),
        format!("{SERVER}/v1/registry?vaults={pinned}")
    );
    let proof = RequestProof::from_header(request.proof().unwrap()).unwrap();
    assert_eq!(proof.htu(), request.url());

    let pushed_by_peer = ReceiptVault {
        seq: prepared.seq + 1,
        hash: [0x55; 32],
        ..prepared
    };
    assert_ne!(
        hex::encode(append_vault_heads_digest(account, &[pin(&pushed_by_peer)])),
        pinned
    );
    let raced = RegistryAppendResponse {
        receipt: server
            .receipt(&client, outgoing.head, vec![pushed_by_peer])
            .to_cbor(),
    };
    let raced = client
        .accept_rotation_append(&request, &raced.to_cbor().unwrap())
        .unwrap();
    assert_eq!(
        store.install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &raced),
        Err(VaultError::Rollback)
    );

    let landed = RegistryAppendResponse {
        receipt: server
            .receipt(&client, outgoing.head, vec![prepared])
            .to_cbor(),
    };
    let landed = client
        .accept_rotation_append(&request, &landed.to_cbor().unwrap())
        .unwrap();
    store
        .install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &landed)
        .unwrap();
}

fn pull_rekey(with_tombstone: bool, paged: bool) -> Result<(), SyncError> {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    store.create_folder(vault, "Kept", None).unwrap();
    push_vault(&mut store, &mut client, &mut server, vault);
    if with_tombstone {
        let (_, live) = client.state().vault_snapshot(vault).unwrap();
        store.delete_folder(vault, live[0].item).unwrap();
        push_vault(&mut store, &mut client, &mut server, vault);
    }
    rotate_keys(&mut store, &client, &mut server, vault);
    drop(client);
    let mut client = Client::open(&store).unwrap();
    let local = store.sync_state().unwrap();
    assert!(local.is_rekey_head(vault));
    let (commit, records) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let target = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    let registry = local.registry_head();
    assert_eq!(client.state().registry_head(), registry);
    assert_eq!(client.state().vault_head(vault).unwrap().0 + 1, seq);
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, registry, vec![target.clone()]);
    let mut pull = client.begin_pull(&store, &request, &heads)?;
    let read = pull.vault(&signer, vault, server.stamp())?.unwrap();
    if !paged {
        let response = CommitsReadResponse {
            commits: vec![commit],
            records,
            receipt: None,
        }
        .to_cbor()
        .unwrap();
        pull.accept_vault(&read, &response)?;
        return pull.finish(&mut store);
    }
    assert!(pull.page_vault(&read)?);
    let history = pull.vault(&signer, vault, server.stamp())?.unwrap();
    assert!(history.url().contains("?history="));
    let response = CommitsReadResponse {
        commits: vec![commit.clone()],
        records: Vec::new(),
        receipt: None,
    }
    .to_cbor()
    .unwrap();
    pull.accept_vault(&history, &response)?;
    let stamp = server.stamp();
    let snapshot = pull.vault(&signer, vault, stamp)?.unwrap();
    assert!(snapshot.url().ends_with("/snapshot"));
    let response = SnapshotPageResponse {
        commit,
        records,
        next_page: None,
        receipt: ServerReceipt::sign(
            &server.key,
            SERVER,
            local.account(),
            local.device(),
            stamp.jti,
            200_000,
            registry,
            vec![target],
        )
        .unwrap()
        .to_cbor(),
    }
    .to_cbor()
    .unwrap();
    pull.accept_vault(&snapshot, &response)?;
    pull.finish(&mut store)
}

#[test]
fn an_inline_pull_of_a_rekey_with_a_tombstone_is_accepted() {
    assert_eq!(pull_rekey(true, false), Ok(()));
}

#[test]
fn a_paged_pull_of_a_rekey_without_tombstones_is_accepted() {
    assert_eq!(pull_rekey(false, true), Ok(()));
}

#[test]
fn a_paged_pull_of_a_rekey_with_a_tombstone_is_accepted() {
    assert_eq!(pull_rekey(true, true), Ok(()));
}

#[test]
fn delete_account_requires_server_advertisement_and_binds_empty_delete_proof() {
    let (_fixture, store, client, mut server, _) = fixture();
    let mut info = pairing_info();
    info.receipt_key = server.key.verifying_key();
    let signer = store.sync_signer().unwrap();

    assert_eq!(
        client.delete_account(&signer, &info, server.stamp()).err(),
        Some(SyncError::UnsupportedVersion)
    );

    info.account_delete = true;
    let stamp = server.stamp();
    let request = client.delete_account(&signer, &info, stamp).unwrap();
    assert_eq!(request.method(), HttpMethod::Delete);
    assert_eq!(request.url(), format!("{SERVER}/v1/account"));
    assert!(request.body().is_empty());

    let proof = RequestProof::from_header(request.proof().unwrap()).unwrap();
    assert_eq!(proof.htm(), HttpMethod::Delete);
    assert_eq!(proof.htu(), format!("{SERVER}/v1/account"));
    assert_eq!(proof.account(), client.state().account());
    assert_eq!(proof.device(), client.state().device());
    assert_eq!(proof.iat(), stamp.now_secs);
    assert_eq!(*proof.jti(), stamp.jti);
    assert_eq!(*proof.ath(), astra_crypto::sha256(b""));
    let device_key = signer.verifying_key();
    proof
        .verify(
            &device_key,
            HttpMethod::Delete,
            request.url(),
            b"",
            client.state().account(),
            client.state().device(),
            stamp.now_secs,
        )
        .unwrap();
    assert!(
        proof
            .verify(
                &device_key,
                HttpMethod::Post,
                request.url(),
                b"",
                client.state().account(),
                client.state().device(),
                stamp.now_secs,
            )
            .is_err()
    );
    assert!(
        proof
            .verify(
                &device_key,
                HttpMethod::Delete,
                request.url(),
                b"x",
                client.state().account(),
                client.state().device(),
                stamp.now_secs,
            )
            .is_err()
    );
}

#[test]
fn delete_account_maps_all_status_codes_and_error_bodies() {
    use astra_sync::{DeleteAccountError, DeleteAccountOutcome, SyncErrorCode};

    let (_fixture, store, client, mut server, _) = fixture();
    let mut info = pairing_info();
    info.receipt_key = server.key.verifying_key();
    info.account_delete = true;
    let signer = store.sync_signer().unwrap();
    let request = client
        .delete_account(&signer, &info, server.stamp())
        .unwrap();

    let cbor = |code: SyncErrorCode| {
        SyncErrorBody {
            error: code,
            head: None,
            retry_after: None,
        }
        .to_cbor()
        .unwrap()
    };

    assert_eq!(
        client.accept_delete_account(&request, 204, b""),
        Ok(DeleteAccountOutcome::Deleted)
    );
    assert_eq!(
        client.accept_delete_account(&request, 204, b"extra"),
        Err(DeleteAccountError::MalformedResponse)
    );
    assert_eq!(
        client.accept_delete_account(&request, 404, &cbor(SyncErrorCode::AccountGone)),
        Ok(DeleteAccountOutcome::AlreadyDeleted)
    );
    assert_eq!(
        client.accept_delete_account(&request, 404, &cbor(SyncErrorCode::NotFound)),
        Err(DeleteAccountError::UnexpectedStatus {
            status: 404,
            code: Some(SyncErrorCode::NotFound),
        })
    );
    assert_eq!(
        client.accept_delete_account(&request, 404, b""),
        Err(DeleteAccountError::UnexpectedStatus {
            status: 404,
            code: None,
        })
    );
    assert_eq!(
        client.accept_delete_account(&request, 400, &cbor(SyncErrorCode::InvalidRequest)),
        Err(DeleteAccountError::InvalidRequest)
    );
    assert_eq!(
        client.accept_delete_account(&request, 413, &cbor(SyncErrorCode::TooLarge)),
        Err(DeleteAccountError::TooLarge)
    );
    assert_eq!(
        client.accept_delete_account(&request, 401, &cbor(SyncErrorCode::Proof)),
        Err(DeleteAccountError::Proof)
    );
    assert_eq!(
        client.accept_delete_account(&request, 401, &cbor(SyncErrorCode::DeviceRevoked)),
        Err(DeleteAccountError::DeviceRevoked)
    );
    assert_eq!(
        client.accept_delete_account(&request, 409, &cbor(SyncErrorCode::Conflict)),
        Err(DeleteAccountError::Conflict)
    );
    assert_eq!(
        client.accept_delete_account(&request, 500, &cbor(SyncErrorCode::Internal)),
        Err(DeleteAccountError::Internal)
    );
    assert_eq!(
        client.accept_delete_account(&request, 503, b"unavailable"),
        Err(DeleteAccountError::UnexpectedStatus {
            status: 503,
            code: None,
        })
    );
}
