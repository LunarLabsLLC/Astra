use astra_crypto::{
    Argon2Profile, CryptoError, DeviceKeyKind, DeviceWrappingKey, SigningKey, random_bytes,
};
use astra_sync::{
    AccountCreateRequest, AccountCreateResponse, Client, ClientRequest, CommitWriteRequest,
    CommitWriteResponse, CommitsReadResponse, CounterDrift, Hash, HeadRef, HeadsResponse,
    MailboxCreateRequest, MailboxCreateResponse, MailboxReadResponse, PairingOffer, PairingScan,
    PushOutcome, ReceiptVault, RegistryAppendRequest, RegistryAppendResponse, RegistryResponse,
    RequestProof, RequestStamp, ServerReceipt, SyncError, SyncErrorBody, VaultHead, WireRecord,
};
use astra_vault::{DeviceId, Protection, Unlock, VaultError, VaultId, VaultStore};
use std::collections::BTreeMap;
use std::path::PathBuf;
use zeroize::Zeroizing;

const SERVER: &str = "https://sync.scala.gg/astra";
const PASSWORD: &[u8] = b"correct horse battery";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "astra-lost-{}",
            hex::encode(random_bytes::<16>().unwrap())
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn store(&self) -> PathBuf {
        self.0.join("vault.sqlite")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Device {
    store: VaultStore,
    client: Client,
    vault: VaultId,
    _dir: Fixture,
}

type ShownHead = Box<dyn Fn(ReceiptVault) -> ReceiptVault>;
type CommitTamper = Box<dyn Fn(&mut Vec<Vec<u8>>)>;

struct Cloud {
    key: SigningKey,
    time: u64,
    jti: u64,
    entries: Vec<Vec<u8>>,
    registry: (u64, Hash),
    vault: Option<VaultId>,
    head: (u64, Hash),
    commits: Vec<Vec<u8>>,
    records: Vec<(u64, WireRecord)>,
    counters: BTreeMap<DeviceId, u64>,
    shown: Option<ShownHead>,
    tamper: Option<CommitTamper>,
}

impl Cloud {
    fn new() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Self {
            key: SigningKey::generate().unwrap(),
            time: now,
            jti: 0,
            entries: Vec::new(),
            registry: (0, [0; 32]),
            vault: None,
            head: (0, [0; 32]),
            commits: Vec::new(),
            records: Vec::new(),
            counters: BTreeMap::new(),
            shown: None,
            tamper: None,
        }
    }

    fn now(&mut self) -> u64 {
        self.time += 1;
        self.time
    }

    fn stamp(&mut self) -> RequestStamp {
        self.jti += 1;
        let mut jti = [0; 16];
        jti[..8].copy_from_slice(&self.jti.to_le_bytes());
        RequestStamp {
            now_secs: self.time / 1000,
            jti,
        }
    }

    fn heads_of(&self, device: DeviceId) -> Vec<ReceiptVault> {
        self.vault
            .iter()
            .map(|vault| ReceiptVault {
                vault: *vault,
                seq: self.head.0,
                hash: self.head.1,
                counter: self.counters.get(&device).copied().unwrap_or(0),
            })
            .collect()
    }

    fn sign(&mut self, request: &ClientRequest, vaults: Vec<ReceiptVault>) -> ServerReceipt {
        let proof = RequestProof::from_header(request.proof().unwrap()).unwrap();
        let time = self.now();
        ServerReceipt::sign(
            &self.key,
            SERVER,
            proof.account(),
            proof.device(),
            *proof.jti(),
            time,
            self.registry,
            vaults,
        )
        .unwrap()
    }

    fn heads(&mut self, request: &ClientRequest) -> Vec<u8> {
        let device = RequestProof::from_header(request.proof().unwrap())
            .unwrap()
            .device();
        let mut vaults = self.heads_of(device);
        if let Some(shown) = &self.shown {
            vaults = vaults.into_iter().map(shown).collect();
        }
        let receipt = self.sign(request, vaults.clone());
        HeadsResponse {
            registry: HeadRef {
                seq: self.registry.0,
                hash: self.registry.1,
            },
            vaults: vaults
                .into_iter()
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

    fn registry_after(&self, request: &ClientRequest) -> Vec<u8> {
        let after: usize = request
            .url()
            .split_once("?after=")
            .unwrap()
            .1
            .parse()
            .unwrap();
        RegistryResponse {
            entries: self.entries[after + 1..].to_vec(),
            receipt: None,
        }
        .to_cbor()
        .unwrap()
    }

    fn commits_after(&self, request: &ClientRequest) -> Vec<u8> {
        let after: u64 = request
            .url()
            .split_once("?after=")
            .unwrap()
            .1
            .parse()
            .unwrap();
        let mut commits = self.commits[after as usize + 1..].to_vec();
        if let Some(tamper) = &self.tamper {
            tamper(&mut commits);
        }
        let mut records: Vec<_> = self
            .records
            .iter()
            .filter(|(seq, _)| *seq > after)
            .map(|(_, record)| record.clone())
            .collect();
        records.sort_by_key(|record| record.item.0);
        CommitsReadResponse {
            commits,
            records,
            receipt: None,
        }
        .to_cbor()
        .unwrap()
    }

    fn write(&mut self, request: &ClientRequest, device: &Device) -> (u16, Vec<u8>) {
        let local = device.store.sync_state().unwrap();
        let (seq, hash, counter) = local.vault_head(device.vault).unwrap();
        let pushed = CommitWriteRequest::from_cbor(request.body()).unwrap();
        if !pushed.history.is_empty() {
            self.commits = pushed.history.clone();
        } else if seq != self.head.0 + 1 {
            let moved = HeadRef {
                seq: self.head.0,
                hash: self.head.1,
            };
            return (409, SyncErrorBody::head_moved(moved).to_cbor().unwrap());
        }
        if self.commits.last() != Some(&pushed.commit) {
            self.commits.push(pushed.commit);
        }
        for record in pushed.records {
            self.records.retain(|(_, known)| known.item != record.item);
            self.records.push((seq, record));
        }
        self.vault = Some(device.vault);
        self.head = (seq, hash);
        self.counters.insert(local.device(), counter);
        let vaults = self.heads_of(local.device());
        let receipt = self.sign(request, vaults);
        (
            201,
            CommitWriteResponse {
                receipt: receipt.to_cbor(),
            }
            .to_cbor()
            .unwrap(),
        )
    }
}

fn pull(cloud: &mut Cloud, device: &mut Device) -> Result<(), SyncError> {
    let signer = device.store.sync_signer()?;
    let request = device.client.heads(&signer, cloud.stamp())?;
    let response = cloud.heads(&request);
    let mut pull = device
        .client
        .begin_pull(&device.store, &request, &response)?;
    while let Some(read) = pull.registry(&signer, cloud.stamp())? {
        pull.accept_registry(&read, &cloud.registry_after(&read))?;
    }
    while let Some(read) = pull.vault(&signer, device.vault, cloud.stamp())? {
        pull.accept_vault(&read, &cloud.commits_after(&read))?;
    }
    pull.finish(&mut device.store)
}

fn push(cloud: &mut Cloud, device: &mut Device, reply: bool) -> Result<PushOutcome, SyncError> {
    let local = device.store.sync_state()?;
    let push = device.client.push_vault(
        &device.store.sync_signer()?,
        &local,
        device.vault,
        cloud.stamp(),
    )?;
    let (status, body) = cloud.write(push.request().unwrap(), device);
    if !reply {
        device.client = Client::open(&device.store)?;
        return Err(SyncError::StaleResponse);
    }
    device
        .client
        .accept_push(&mut device.store, push, status, &body)
}

fn sync(cloud: &mut Cloud, device: &mut Device) -> Result<(), SyncError> {
    for _ in 0..2 {
        pull(cloud, device)?;
        let local = device.store.sync_state()?;
        if local.vault_head(device.vault) == device.client.state().vault_head(device.vault)
            || push(cloud, device, true)? == PushOutcome::Accepted
        {
            return Ok(());
        }
    }
    Err(SyncError::HeadAdvanced)
}

fn push_without_reply(cloud: &mut Cloud, device: &mut Device) {
    assert_eq!(
        push(cloud, device, false).err(),
        Some(SyncError::StaleResponse)
    );
    assert_eq!(cloud.head.0, local_head(device).0);
}

struct MemoryKey;

impl DeviceWrappingKey for MemoryKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, _: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(key.iter().map(|byte| byte ^ 0x5a).collect())
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.wrap(aad, wrapped).map(Zeroizing::new)
    }
}

fn first_device(cloud: &mut Cloud, protection: Protection<'_>) -> Device {
    let dir = Fixture::new();
    let mut store = VaultStore::create(&dir.store(), protection).unwrap();
    let vault = store.personal_vault();
    store.create_folder(vault, "Local", None).unwrap();
    let mut client = Client::turn_on_sync(&mut store, SERVER, cloud.key.verifying_key()).unwrap();
    let request = client.register(Some(vec![42]), cloud.stamp()).unwrap();
    cloud.entries = AccountCreateRequest::from_cbor(request.body())
        .unwrap()
        .entries;
    cloud.registry = client.state().registry_head();
    let time = cloud.now();
    let receipt = ServerReceipt::sign(
        &cloud.key,
        SERVER,
        client.state().account(),
        client.state().device(),
        [0; 16],
        time,
        cloud.registry,
        Vec::new(),
    )
    .unwrap();
    client
        .accept_registration(
            &mut store,
            &request,
            &AccountCreateResponse {
                receipt: receipt.to_cbor(),
            }
            .to_cbor()
            .unwrap(),
        )
        .unwrap();
    let mut device = Device {
        store,
        client,
        vault,
        _dir: dir,
    };
    assert_eq!(push(cloud, &mut device, true), Ok(PushOutcome::Accepted));
    device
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

fn paired_device(
    cloud: &mut Cloud,
    first: &mut Device,
    unlock: Unlock<'_>,
    protection: Protection<'_>,
) -> Device {
    let now = cloud.now();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let qr = offer.qr().to_cbor().unwrap();
    let id = *offer.qr().pairing_id();
    let mut scan = PairingScan::new(&first.client, &qr, now, &pairing_info()).unwrap();
    let challenge = scan
        .challenge(&first.client, &first.store, cloud.stamp())
        .unwrap();
    let body = MailboxReadResponse {
        blob: MailboxCreateRequest::from_cbor(challenge.body())
            .unwrap()
            .blob,
    }
    .to_cbor()
    .unwrap();
    let (_, reveal, code) = offer.reveal(&body, now).unwrap();
    scan.accept_reveal(&reveal, now).unwrap();
    offer.accept_reveal(204, code).unwrap();
    let code = offer.code().unwrap();
    let append = scan
        .confirm(
            &first.client,
            &first.store,
            unlock,
            code,
            now,
            cloud.stamp(),
        )
        .unwrap();
    let appended = RegistryAppendRequest::from_cbor(append.request().body())
        .unwrap()
        .entries;
    let mut advanced = first.client.state().clone();
    advanced.receive_registry(&appended).unwrap();
    cloud.entries.extend(appended);
    cloud.registry = advanced.registry_head();
    let receipt = cloud.sign(append.request(), Vec::new());
    let mailbox = Box::new(append)
        .accept(
            &mut first.client,
            &mut first.store,
            &RegistryAppendResponse {
                receipt: receipt.to_cbor(),
            }
            .to_cbor()
            .unwrap(),
            now,
            cloud.stamp(),
        )
        .map_err(|(_, error)| error)
        .unwrap();
    let create = MailboxCreateRequest::from_cbor(mailbox.request(now).unwrap().body()).unwrap();
    mailbox
        .accept(
            &MailboxCreateResponse {
                id,
                expires_at: Some(now + astra_sync::PAIRING_TTL_MS),
            }
            .to_cbor(),
            now,
        )
        .unwrap();
    let pending = offer
        .accept(
            code,
            &MailboxReadResponse { blob: create.blob }.to_cbor().unwrap(),
            now,
        )
        .unwrap();
    let mut bootstrap = pending.verify_registry(cloud.entries.clone(), now).unwrap();
    let vault = first.vault;
    let proof = bootstrap
        .snapshot_request(vault, None, now, cloud.stamp())
        .unwrap();
    let receipt = ServerReceipt::sign(
        &cloud.key,
        SERVER,
        proof.account(),
        proof.device(),
        *proof.jti(),
        now,
        cloud.registry,
        vec![ReceiptVault {
            vault,
            seq: cloud.head.0,
            hash: cloud.head.1,
            counter: 0,
        }],
    )
    .unwrap();
    bootstrap.verify_snapshot_receipt(&proof, &receipt).unwrap();
    let (head, records) = first.client.state().vault_snapshot(vault).unwrap();
    let mut history = first
        .store
        .sync_signer()
        .unwrap()
        .first_upload_history(vault, &head)
        .unwrap();
    history.push(head);
    bootstrap
        .receive_snapshot(vault, &history, records, receipt)
        .unwrap();
    let dir = Fixture::new();
    let store = bootstrap
        .finish(now)
        .unwrap()
        .install(&dir.store(), protection, None)
        .unwrap();
    Device {
        client: Client::open(&store).unwrap(),
        store,
        vault,
        _dir: dir,
    }
}

fn synced_pair() -> (Cloud, Device, Device, u64) {
    let mut cloud = Cloud::new();
    let password = || Protection::Password(PASSWORD, Argon2Profile::Constrained);
    let mut a = first_device(&mut cloud, password());
    let mut b = paired_device(&mut cloud, &mut a, Unlock::Password(PASSWORD), password());
    sync(&mut cloud, &mut a).unwrap();
    sync(&mut cloud, &mut b).unwrap();
    let start = local_head(&a).0;
    assert_eq!(local_head(&b).0, start);
    assert_eq!(cloud.head.0, start);
    (cloud, a, b, start)
}

fn local_head(device: &Device) -> (u64, Hash, u64) {
    device
        .store
        .sync_state()
        .unwrap()
        .vault_head(device.vault)
        .unwrap()
}

fn add(device: &mut Device, name: &str) {
    device
        .store
        .create_folder(device.vault, name, None)
        .unwrap();
}

fn names(device: &Device) -> Vec<String> {
    let mut names: Vec<_> = device
        .store
        .folders(device.vault)
        .unwrap()
        .into_iter()
        .map(|(_, folder)| folder.name().to_owned())
        .collect();
    names.sort();
    names
}

fn named(device: &Device, name: &str) -> usize {
    names(device).iter().filter(|known| *known == name).count()
}

fn assert_sent(device: &Device) {
    assert_eq!(
        Some(local_head(device)),
        device.client.state().vault_head(device.vault)
    );
    assert_eq!(
        Client::open(&device.store)
            .unwrap()
            .state()
            .vault_head(device.vault),
        Some(local_head(device))
    );
}

fn assert_converged(cloud: &Cloud, a: &Device, b: &Device, seq: u64, added: &[&str]) {
    assert_eq!(names(a), names(b));
    assert_eq!(local_head(a).0, seq);
    assert_eq!(
        (local_head(a).0, local_head(a).1),
        (local_head(b).0, local_head(b).1)
    );
    assert_eq!(cloud.head, (local_head(a).0, local_head(a).1));
    for name in added {
        assert_eq!(named(a, name), 1, "{name}");
    }
}

#[test]
fn a_landed_push_without_reply_survives_a_peer_commit_on_top() {
    let (mut cloud, mut a, mut b, start) = synced_pair();
    add(&mut a, "Landed");
    push_without_reply(&mut cloud, &mut a);
    sync(&mut cloud, &mut b).unwrap();
    assert_eq!(named(&b, "Landed"), 1);
    add(&mut b, "Peer");
    sync(&mut cloud, &mut b).unwrap();

    sync(&mut cloud, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut cloud, &mut b).unwrap();
    assert_converged(&cloud, &a, &b, start + 2, &["Landed", "Peer"]);
}

#[test]
fn a_landed_push_without_reply_then_a_local_change_lands_both_once() {
    let (mut cloud, mut a, mut b, start) = synced_pair();
    add(&mut a, "Landed");
    push_without_reply(&mut cloud, &mut a);
    add(&mut a, "Later");

    sync(&mut cloud, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut cloud, &mut b).unwrap();
    assert_converged(&cloud, &a, &b, start + 2, &["Landed", "Later"]);
}

#[test]
fn a_landed_push_without_reply_then_a_local_change_and_a_peer_commit_merge() {
    let (mut cloud, mut a, mut b, start) = synced_pair();
    add(&mut a, "Landed");
    push_without_reply(&mut cloud, &mut a);
    add(&mut a, "Later");
    sync(&mut cloud, &mut b).unwrap();
    add(&mut b, "Peer");
    sync(&mut cloud, &mut b).unwrap();

    sync(&mut cloud, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut cloud, &mut b).unwrap();
    assert_converged(&cloud, &a, &b, start + 3, &["Landed", "Later", "Peer"]);
}

#[test]
fn a_push_that_never_reached_the_server_is_rebased_onto_a_peer_commit() {
    let (mut cloud, mut a, mut b, start) = synced_pair();
    add(&mut a, "Unsent");
    let local = a.store.sync_state().unwrap();
    drop(
        a.client
            .push_vault(
                &a.store.sync_signer().unwrap(),
                &local,
                a.vault,
                cloud.stamp(),
            )
            .unwrap(),
    );
    add(&mut b, "Peer");
    sync(&mut cloud, &mut b).unwrap();

    sync(&mut cloud, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut cloud, &mut b).unwrap();
    assert_converged(&cloud, &a, &b, start + 2, &["Unsent", "Peer"]);
}

#[test]
fn an_older_head_with_the_landed_counter_is_still_refused() {
    let (mut cloud, mut a, mut b, _) = synced_pair();
    let old = local_head(&a);
    add(&mut a, "Landed");
    push_without_reply(&mut cloud, &mut a);
    add(&mut b, "Peer");
    sync(&mut cloud, &mut b).unwrap();

    cloud.shown = Some(Box::new(move |honest| ReceiptVault {
        seq: old.0,
        hash: old.1,
        ..honest
    }));
    assert_eq!(
        sync(&mut cloud, &mut a),
        Err(SyncError::Counter(CounterDrift::RolledBack))
    );
    assert_eq!(a.client.state().vault_head(a.vault), Some(old));
    cloud.shown = None;
    sync(&mut cloud, &mut a).unwrap();
    sync(&mut cloud, &mut b).unwrap();
    assert_eq!(names(&a), names(&b));
}

#[test]
fn a_chain_that_omits_the_landed_commit_is_refused() {
    let (mut cloud, mut a, mut b, _) = synced_pair();
    let old = local_head(&a);
    add(&mut a, "Landed");
    push_without_reply(&mut cloud, &mut a);
    add(&mut b, "Peer");
    sync(&mut cloud, &mut b).unwrap();

    cloud.tamper = Some(Box::new(|commits| {
        assert_eq!(commits.len(), 2);
        commits.remove(0);
    }));
    assert!(matches!(
        sync(&mut cloud, &mut a),
        Err(SyncError::Vault(VaultError::Tampered))
    ));
    assert_eq!(a.client.state().vault_head(a.vault), Some(old));
    cloud.tamper = None;
    sync(&mut cloud, &mut a).unwrap();
    assert_sent(&a);
}

#[test]
fn another_commit_signed_with_the_landed_counter_is_refused_as_a_fork() {
    let (mut cloud, mut a, mut b, _) = synced_pair();
    let copy = Fixture::new();
    for file in std::fs::read_dir(&a._dir.0).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), copy.0.join(file.file_name())).unwrap();
    }
    add(&mut a, "Landed");
    push_without_reply(&mut cloud, &mut a);
    add(&mut b, "Peer");
    sync(&mut cloud, &mut b).unwrap();

    let store = VaultStore::unlock(&copy.store(), Unlock::Password(PASSWORD)).unwrap();
    let mut clone = Device {
        client: Client::open(&store).unwrap(),
        vault: a.vault,
        store,
        _dir: copy,
    };
    let old = clone.client.state().vault_head(clone.vault);
    add(&mut clone, "Equivocated");
    assert_eq!(
        sync(&mut cloud, &mut clone),
        Err(SyncError::Vault(VaultError::Fork))
    );
    assert_eq!(clone.client.state().vault_head(clone.vault), old);
}

#[test]
fn a_device_without_a_password_joins_a_vault_with_a_strong_password() {
    let mut cloud = Cloud::new();
    let mut a = first_device(
        &mut cloud,
        Protection::Password(PASSWORD, Argon2Profile::Standard),
    );
    let mut b = paired_device(
        &mut cloud,
        &mut a,
        Unlock::Password(PASSWORD),
        Protection::Device(&MemoryKey),
    );
    add(&mut b, "Paired");
    sync(&mut cloud, &mut b).unwrap();
    sync(&mut cloud, &mut a).unwrap();
    assert_eq!(names(&a), names(&b));
    b.store = VaultStore::unlock(&b._dir.store(), Unlock::Device(&MemoryKey)).unwrap();
    b.store
        .set_master_password(PASSWORD, Argon2Profile::Standard, None)
        .unwrap();
    VaultStore::unlock(&b._dir.store(), Unlock::Password(PASSWORD)).unwrap();
}

#[test]
fn a_device_without_a_password_keeps_syncing_after_a_peer_sets_one() {
    let mut cloud = Cloud::new();
    let mut a = first_device(&mut cloud, Protection::Device(&MemoryKey));
    let mut b = paired_device(
        &mut cloud,
        &mut a,
        Unlock::Device(&MemoryKey),
        Protection::Device(&MemoryKey),
    );
    a.store
        .set_master_password(PASSWORD, Argon2Profile::Standard, None)
        .unwrap();
    sync(&mut cloud, &mut a).unwrap();
    add(&mut b, "Offline");
    sync(&mut cloud, &mut b).unwrap();
    add(&mut b, "Later");
    sync(&mut cloud, &mut b).unwrap();
    sync(&mut cloud, &mut a).unwrap();
    assert_eq!(names(&a), names(&b));
    b.store = VaultStore::unlock(&b._dir.store(), Unlock::Device(&MemoryKey)).unwrap();
    assert_eq!(names(&a), names(&b));
}
