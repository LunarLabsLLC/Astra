use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use astra_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, NONCE_LEN, Nonce, Purpose, SigningKey, SubKey,
    SymmetricKey,
};
use astra_ffi::{
    AddResult, AstraError, AstraStore, BackupCredential, BackupProtection, Credential, DeviceKey,
    DeviceKeyError, NewProtection, PasswordProfile, ProtectionLevel, RecoveryKeyDisplay,
    SecretBytes, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
    WrappingKey,
};
use astra_sync::{
    AccountCreateRequest, AccountCreateResponse, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, Hash, HeadRef, HeadsResponse, ReceiptVault, RequestProof, ServerInfo,
    ServerLimits, ServerReceipt, SignupMode, VaultHead,
};
use astra_vault::{AccountId, DeviceId, Unlock, VaultId, VaultStore};
use data_encoding::{BASE32_NOPAD, HEXLOWER};

const SERVER: &str = "https://sync.example/astra";
const PASSWORD: &[u8] = b"correct horse battery";
const NEW_PASSWORD: &[u8] = b"another horse battery staple";
const HOTP: &[u8] = b"otpauth://hotp/Synced?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";
const TOTP: &[u8] = b"otpauth://totp/Work:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJR&issuer=Work";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = BASE32_NOPAD.encode(&astra_crypto::random_bytes::<10>().unwrap());
        let path = std::env::temp_dir().join(format!("astra-ffi-synced-{name}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct SoftwareKey(SubKey);

impl SoftwareKey {
    fn new() -> Arc<Self> {
        Arc::new(Self(
            SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap),
        ))
    }
}

impl WrappingKey for SoftwareKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        let nonce = Nonce::generate().unwrap();
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(astra_crypto::encrypt(&self.0, &nonce, &aad, &key).unwrap());
        Ok(wrapped)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(DeviceKeyError::Failed)?;
        astra_crypto::decrypt(&self.0, &Nonce::from_bytes(*nonce), &aad, ciphertext)
            .map(|plaintext| plaintext.as_bytes().to_vec().into())
            .map_err(|_| DeviceKeyError::Invalidated)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Software)
    }
}

struct ShadowKey(Arc<SoftwareKey>);

impl DeviceWrappingKey for ShadowKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.0
            .wrap(aad.to_vec(), key.to_vec())
            .map_err(|_| CryptoError::Encrypt)
    }

    fn unwrap(
        &self,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::Decrypt)?;
        astra_crypto::decrypt(&(self.0).0, &Nonce::from_bytes(*nonce), aad, ciphertext)
            .map(|plaintext| zeroize::Zeroizing::new(plaintext.as_bytes().to_vec()))
            .map_err(|_| CryptoError::Decrypt)
    }
}

fn device_key(key: &Arc<SoftwareKey>) -> DeviceKey {
    DeviceKey::Wrapping { key: key.clone() }
}

struct Cloud {
    key: SigningKey,
    path: PathBuf,
    device: Option<Arc<SoftwareKey>>,
    registry: Option<(u64, Hash)>,
    vaults: BTreeMap<VaultId, (u64, Hash, u64)>,
    counters: BTreeMap<(DeviceId, VaultId), u64>,
    commits: BTreeMap<VaultId, Vec<Vec<u8>>>,
    records: BTreeMap<VaultId, Vec<(u64, astra_sync::WireRecord)>>,
    time: u64,
}

impl Cloud {
    fn shadow(&self) -> VaultStore {
        match &self.device {
            Some(key) => VaultStore::unlock(&self.path, Unlock::Device(&ShadowKey(key.clone()))),
            None => VaultStore::unlock(&self.path, Unlock::Password(PASSWORD)),
        }
        .unwrap()
    }

    fn receipt(&mut self, account: AccountId, device: DeviceId, jti: [u8; 16]) -> Vec<u8> {
        self.time += 1;
        ServerReceipt::sign(
            &self.key,
            SERVER,
            account,
            device,
            jti,
            1_800_000_000_000 + self.time,
            self.registry.unwrap(),
            self.vaults
                .iter()
                .map(|(vault, head)| ReceiptVault {
                    vault: *vault,
                    seq: head.0,
                    hash: head.1,
                    counter: self.counters.get(&(device, *vault)).copied().unwrap_or(0),
                })
                .collect(),
        )
        .unwrap()
        .to_cbor()
    }

    fn vault_id(path: &str, prefix: &str, suffix: &str) -> VaultId {
        let hex = path
            .strip_prefix(prefix)
            .unwrap()
            .strip_suffix(suffix)
            .unwrap();
        VaultId(HEXLOWER.decode(hex.as_bytes()).unwrap().try_into().unwrap())
    }

    fn handle(&mut self, request: &SyncRequest) -> SyncResponse {
        let path = request.url.strip_prefix(SERVER).unwrap().to_owned();
        let post = matches!(request.method, SyncMethod::Post);
        if path == "/v1/info" {
            return SyncResponse {
                status: 200,
                body: ServerInfo {
                    versions: vec![1],
                    signup_mode: SignupMode::Open,
                    connect_url: None,
                    receipt_key: self.key.verifying_key(),
                    limits: ServerLimits::default(),
                    pairing_commit_reveal: true,
                    account_delete: true,
                }
                .to_cbor()
                .unwrap(),
            };
        }
        let local = self.shadow().sync_state().unwrap();
        if path == "/v1/accounts" {
            let entries = AccountCreateRequest::from_cbor(&request.body)
                .unwrap()
                .entries;
            self.registry = Some((
                entries.len() as u64 - 1,
                astra_crypto::sha256(entry_body(entries.last().unwrap())),
            ));
            let receipt = self.receipt(local.account(), local.device(), [0; 16]);
            return SyncResponse {
                status: 201,
                body: AccountCreateResponse { receipt }.to_cbor().unwrap(),
            };
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let (account, device, jti) = (proof.account(), proof.device(), *proof.jti());
        match (post, path.as_str()) {
            (false, "/v1/heads") => {
                let registry = self.registry.unwrap();
                let receipt = self.receipt(account, device, jti);
                SyncResponse {
                    status: 200,
                    body: HeadsResponse {
                        registry: HeadRef {
                            seq: registry.0,
                            hash: registry.1,
                        },
                        vaults: self
                            .vaults
                            .iter()
                            .map(|(vault, head)| VaultHead {
                                vault: *vault,
                                seq: head.0,
                                hash: head.1,
                                counter: self.counters.get(&(device, *vault)).copied().unwrap_or(0),
                            })
                            .collect(),
                        receipt,
                    }
                    .to_cbor()
                    .unwrap(),
                }
            }
            (true, commits) if commits.ends_with("/commits") => {
                let vault = Self::vault_id(commits, "/v1/vaults/", "/commits");
                let head = local.vault_head(vault).unwrap();
                self.vaults.insert(vault, head);
                self.counters.insert((device, vault), head.2);
                let pushed = CommitWriteRequest::from_cbor(&request.body).unwrap();
                let list = self.commits.entry(vault).or_default();
                if !pushed.history.is_empty() {
                    *list = pushed.history.clone();
                }
                if list.last() != Some(&pushed.commit) {
                    list.push(pushed.commit.clone());
                }
                let records = self.records.entry(vault).or_default();
                for record in pushed.records {
                    records.retain(|(_, known)| known.item != record.item);
                    records.push((head.0, record));
                }
                let receipt = self.receipt(account, device, jti);
                SyncResponse {
                    status: 201,
                    body: CommitWriteResponse { receipt }.to_cbor().unwrap(),
                }
            }
            (false, read) if read.contains("/commits?after=") => {
                let (prefix, after) = read.split_once("/commits?after=").unwrap();
                let vault = Self::vault_id(prefix, "/v1/vaults/", "");
                let after: u64 = after.parse().unwrap();
                let mut records: Vec<_> = self.records[&vault]
                    .iter()
                    .filter(|(seq, _)| *seq > after)
                    .map(|(_, record)| record.clone())
                    .collect();
                records.sort_by_key(|left| left.item.0);
                SyncResponse {
                    status: 200,
                    body: CommitsReadResponse {
                        commits: self.commits[&vault][after as usize + 1..].to_vec(),
                        records,
                        receipt: None,
                    }
                    .to_cbor()
                    .unwrap(),
                }
            }
            other => panic!("unhandled route {other:?}"),
        }
    }
}

fn entry_body(entry: &[u8]) -> &[u8] {
    assert_eq!(&entry[..6], b"\xa2\x64body");
    match entry[6] {
        0x58 => &entry[8..8 + entry[7] as usize],
        0x59 => &entry[9..9 + u16::from_be_bytes([entry[7], entry[8]]) as usize],
        short => &entry[7..7 + (short - 0x40) as usize],
    }
}

struct Transport(Arc<Mutex<Cloud>>);

impl SyncTransport for Transport {
    fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
        Ok(self.0.lock().unwrap().handle(&request))
    }
}

fn cloud(path: PathBuf, device: Option<Arc<SoftwareKey>>) -> Arc<dyn SyncTransport> {
    Arc::new(Transport(Arc::new(Mutex::new(Cloud {
        key: SigningKey::from_seed(SymmetricKey::from_bytes([0x72; 32])),
        path,
        device,
        registry: None,
        vaults: BTreeMap::new(),
        counters: BTreeMap::new(),
        commits: BTreeMap::new(),
        records: BTreeMap::new(),
        time: 0,
    }))))
}

#[derive(Clone, Copy, PartialEq)]
enum Protection {
    Password,
    Device,
}

struct Rig {
    _directory: TempDir,
    store: Arc<AstraStore>,
    transport: Arc<dyn SyncTransport>,
    recovery: Arc<RecoveryKeyDisplay>,
    key: Arc<SoftwareKey>,
    protection: Protection,
    personal: String,
    work: String,
}

impl Rig {
    fn new(protection: Protection, synced: bool) -> Self {
        let directory = TempDir::new();
        let path = directory.0.join("vault.sqlite");
        let store = AstraStore::new(path.to_string_lossy().into_owned());
        let key = SoftwareKey::new();
        store
            .create(match protection {
                Protection::Password => NewProtection::Password {
                    password: PASSWORD.to_vec().into(),
                    profile: PasswordProfile::Constrained,
                },
                Protection::Device => NewProtection::Device {
                    key: device_key(&key),
                },
            })
            .unwrap();
        let recovery = store.take_new_recovery_key().unwrap().unwrap();
        let personal = store.vaults().unwrap()[0].id.clone();
        let work = store.create_vault("Work".to_owned()).unwrap();
        for vault in [&personal, &work] {
            store
                .add_from_uri(
                    vault.clone(),
                    match vault == &personal {
                        true => HOTP,
                        false => TOTP,
                    }
                    .to_vec()
                    .into(),
                    false,
                )
                .unwrap();
        }
        let transport = cloud(
            path,
            match protection {
                Protection::Password => None,
                Protection::Device => Some(key.clone()),
            },
        );
        if synced {
            store
                .turn_on_sync(SERVER.to_owned(), None, transport.clone())
                .unwrap();
        }
        Self {
            _directory: directory,
            store,
            transport,
            recovery,
            key,
            protection,
            personal,
            work,
        }
    }

    fn synced(protection: Protection) -> Self {
        Self::new(protection, true)
    }

    fn unsynced(protection: Protection) -> Self {
        Self::new(protection, false)
    }

    fn credential(&self) -> Credential {
        match self.protection {
            Protection::Password => Credential::Password {
                password: PASSWORD.to_vec().into(),
            },
            Protection::Device => Credential::RecoveryKey {
                recovery_key: self.recovery.grouped().into_bytes().into(),
            },
        }
    }

    fn sync(&self) -> Result<(), AstraError> {
        self.store.sync_now(self.transport.clone())
    }

    fn assert_sync_still_works(&self) {
        for _ in 0..2 {
            assert_eq!(self.sync(), Ok(()));
            assert!(!self.store.is_locked());
        }
    }

    fn backup_with_another_vault(&self) -> (Vec<u8>, BackupCredential) {
        let other = Rig::unsynced(Protection::Password);
        let file = other
            .store
            .create_backup(BackupProtection::RecoveryKey, Some(other.credential()))
            .unwrap();
        (
            file,
            BackupCredential::RecoveryKey {
                recovery_key: other.recovery.grouped().into_bytes().into(),
            },
        )
    }

    fn change_master_password(&self, may_have_leaked: bool) -> Result<(), AstraError> {
        self.store.set_master_password(
            self.credential(),
            NEW_PASSWORD.to_vec().into(),
            PasswordProfile::Constrained,
            may_have_leaked,
            None,
            match self.protection {
                Protection::Password => None,
                Protection::Device => Some(device_key(&self.key)),
            },
        )
    }

    fn enrol_again(&self) -> Result<(), AstraError> {
        let replacement = SoftwareKey::new();
        self.store
            .enrol_device(device_key(&replacement), Some(self.credential()))
    }
}

#[test]
fn a_skipped_recovery_key_reports_sync_off_and_turns_on_after_a_new_key() {
    let directory = TempDir::new();
    let path = directory.0.join("vault.sqlite");
    let store = AstraStore::new(path.to_string_lossy().into_owned());
    store
        .create_with_pending_recovery_key(NewProtection::Password {
            password: PASSWORD.to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    store.finish_new_recovery_key(false).unwrap();
    assert!(!store.recovery_key_displayed().unwrap());
    let status = store.sync_status().unwrap();
    assert!(!status.registered);
    assert_eq!(status.server_url, None);
    assert_eq!(status.vaults.len(), 1);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    let transport = cloud(path, None);
    assert_eq!(
        store.turn_on_sync(SERVER.to_owned(), None, transport.clone()),
        Err(AstraError::RecoveryKeyUnconfirmed)
    );
    store
        .replace_recovery_key(Credential::Password {
            password: PASSWORD.to_vec().into(),
        })
        .unwrap();
    store
        .confirm_recovery_key(None, Some(PASSWORD.to_vec().into()))
        .unwrap();
    assert!(store.recovery_key_displayed().unwrap());
    store
        .turn_on_sync(SERVER.to_owned(), None, transport)
        .unwrap();
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.server_url.as_deref(), Some(SERVER));
}

#[test]
fn a_synced_store_refuses_create_vault_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Password);
    let before = rig.store.vaults().unwrap().len();
    assert_eq!(
        rig.store.create_vault("Other".to_owned()),
        Err(AstraError::NotAllowed)
    );
    assert_eq!(rig.store.vaults().unwrap().len(), before);
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_refuses_delete_vault_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Password);
    let before = rig.store.vaults().unwrap().len();
    assert_eq!(
        rig.store.delete_vault(rig.work.clone(), true),
        Err(AstraError::NotAllowed)
    );
    assert_eq!(rig.store.vaults().unwrap().len(), before);
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_refuses_changing_the_master_password_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Password);
    assert_eq!(
        rig.change_master_password(false),
        Err(AstraError::NotAllowed)
    );
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_refuses_changing_the_master_password_through_the_synced_call() {
    let rig = Rig::synced(Protection::Password);
    assert_eq!(
        rig.store.set_master_password_synced(
            rig.credential(),
            NEW_PASSWORD.to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            rig.transport.clone(),
        ),
        Err(AstraError::NotAllowed)
    );
    rig.assert_sync_still_works();
}

#[test]
fn a_forgotten_password_on_a_synced_store_needs_the_device_key_and_the_synced_replacement() {
    let rig = Rig::synced(Protection::Device);
    rig.change_master_password(false).unwrap();
    rig.sync().unwrap();
    let recovery = || Credential::RecoveryKey {
        recovery_key: rig.recovery.grouped().into_bytes().into(),
    };
    let replace = |synced: bool| {
        let password: SecretBytes = b"a third horse battery staple".to_vec().into();
        let key = Some(device_key(&rig.key));
        if synced {
            rig.store.set_master_password_synced(
                recovery(),
                password,
                PasswordProfile::Constrained,
                true,
                None,
                key,
                rig.transport.clone(),
            )
        } else {
            rig.store.set_master_password(
                recovery(),
                password,
                PasswordProfile::Constrained,
                false,
                None,
                key,
            )
        }
    };
    rig.store.lock();
    rig.store.unlock(recovery()).unwrap();
    assert!(rig.store.needs_device_enrolment().unwrap());
    assert_eq!(replace(true), Err(AstraError::NotEnrolled));
    rig.store.lock();
    rig.store
        .unlock(Credential::Device {
            key: device_key(&rig.key),
        })
        .unwrap();
    assert_eq!(replace(false), Err(AstraError::NotAllowed));
    rig.store.lock();
    rig.store
        .unlock(Credential::Password {
            password: NEW_PASSWORD.to_vec().into(),
        })
        .unwrap();
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_refuses_enrolling_an_already_enrolled_device_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Password);
    assert!(!rig.store.needs_device_enrolment().unwrap());
    assert_eq!(rig.enrol_again(), Err(AstraError::NotAllowed));
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_refuses_a_restore_that_creates_a_vault_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Password);
    let (file, credential) = rig.backup_with_another_vault();
    let preview = rig.store.preview_restore(file, credential).unwrap();
    assert_eq!(preview.summary.vaults_created, 1);
    let before = rig.store.vaults().unwrap().len();
    assert_eq!(
        rig.store.apply_restore(preview.ticket.clone()),
        Err(AstraError::NotAllowed)
    );
    assert_eq!(
        rig.store.apply_restore(preview.ticket),
        Err(AstraError::NotAllowed)
    );
    assert_eq!(rig.store.vaults().unwrap().len(), before);
    rig.assert_sync_still_works();
}

#[test]
fn an_unsynced_store_still_creates_and_deletes_vaults() {
    let rig = Rig::unsynced(Protection::Password);
    let created = rig.store.create_vault("Other".to_owned()).unwrap();
    assert_eq!(rig.store.vaults().unwrap().len(), 3);
    rig.store.delete_vault(created, true).unwrap();
    rig.store.delete_vault(rig.work.clone(), true).unwrap();
    assert_eq!(rig.store.vaults().unwrap().len(), 1);
}

#[test]
fn an_unsynced_store_still_changes_the_master_password_both_ways() {
    let rig = Rig::unsynced(Protection::Password);
    rig.change_master_password(false).unwrap();
    assert!(!rig.store.is_locked());
    let rig = Rig::unsynced(Protection::Password);
    rig.store
        .set_master_password_synced(
            rig.credential(),
            NEW_PASSWORD.to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            rig.transport.clone(),
        )
        .unwrap();
}

#[test]
fn an_unsynced_store_still_enrols_an_already_enrolled_device() {
    let rig = Rig::unsynced(Protection::Password);
    assert!(!rig.store.needs_device_enrolment().unwrap());
    rig.enrol_again().unwrap();
}

#[test]
fn an_unsynced_store_still_restores_a_backup_that_creates_a_vault() {
    let rig = Rig::unsynced(Protection::Password);
    let (file, credential) = rig.backup_with_another_vault();
    let preview = rig.store.preview_restore(file, credential).unwrap();
    let summary = rig.store.apply_restore(preview.ticket).unwrap();
    assert_eq!(summary.vaults_created, 1);
    assert_eq!(rig.store.vaults().unwrap().len(), 3);
}

#[test]
fn a_synced_store_still_sets_its_first_master_password_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Device);
    rig.change_master_password(false).unwrap();
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_still_restores_entries_into_existing_vaults_and_keeps_syncing() {
    let rig = Rig::synced(Protection::Password);
    let file = rig
        .store
        .create_backup(BackupProtection::RecoveryKey, Some(rig.credential()))
        .unwrap();
    let entry = match &rig.store.entries(rig.personal.clone()).unwrap()[..] {
        [only] => only.id.clone(),
        other => panic!("{other:?}"),
    };
    rig.store
        .trash_entry(rig.personal.clone(), entry.clone())
        .unwrap();
    rig.store
        .delete_forever(rig.personal.clone(), entry)
        .unwrap();
    let preview = rig
        .store
        .preview_restore(
            file,
            BackupCredential::RecoveryKey {
                recovery_key: rig.recovery.grouped().into_bytes().into(),
            },
        )
        .unwrap();
    let summary = rig.store.apply_restore(preview.ticket).unwrap();
    assert_eq!(summary.vaults_created, 0);
    assert!(summary.added >= 1);
    rig.assert_sync_still_works();
}

#[test]
fn a_synced_store_still_creates_a_backup_and_imports_entries() {
    let rig = Rig::synced(Protection::Password);
    rig.store
        .create_backup(BackupProtection::RecoveryKey, Some(rig.credential()))
        .unwrap();
    let added = rig
        .store
        .add_from_uri(rig.personal.clone(), TOTP.to_vec().into(), false)
        .unwrap();
    assert!(matches!(added, AddResult::Added { .. }));
    rig.assert_sync_still_works();
}
