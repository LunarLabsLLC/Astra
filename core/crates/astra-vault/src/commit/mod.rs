use std::collections::BTreeMap;

use astra_crypto::{
    Argon2Profile, KEY_LEN, NONCE_LEN, Nonce, Purpose, SIGNATURE_LEN, Signature, SigningKey, Suite,
    SymmetricKey, TAG_LEN, VerifyingKey, sha256,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::registry::Hash;
use crate::{
    DeviceId, FORMAT_VERSION, ID_LEN, ItemId, Vault, VaultError, VaultId, VaultKind, WrappedKey,
};

pub(crate) const COMMIT_SIGNATURE_LABEL: &[u8] = b"astra/v1/vault-commit";
pub(crate) const RECORD_SET_LABEL: &str = "astra/v1/record-set";
pub(crate) const META_LABEL: &str = "astra/v1/vault-manifest";
pub(crate) const COMMIT_VERSION: u64 = 2;
pub(crate) const MAX_COMMIT_LEN: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordChange {
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) base: u64,
    pub(crate) put: Option<(Hash, Hash)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leaf {
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) live: Option<(Hash, Hash)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitHeader {
    pub(crate) vault: VaultId,
    pub(crate) kind: VaultKind,
    pub(crate) epoch: u64,
    pub(crate) seq: u64,
    pub(crate) prev: Hash,
    pub(crate) device: DeviceId,
    pub(crate) counter: u64,
    pub(crate) counters: BTreeMap<DeviceId, u64>,
    pub(crate) registry: (u64, Hash),
    pub(crate) vault_key: Option<WrappedKey>,
    pub(crate) changes: Vec<RecordChange>,
    pub(crate) records: (u64, Hash),
    pub(crate) min_suite: u64,
    pub(crate) argon2: Argon2Profile,
}

impl CommitHeader {
    pub(crate) fn after(
        previous: Option<&Commit>,
        vault: VaultId,
        kind: VaultKind,
        device: DeviceId,
    ) -> Result<Self, VaultError> {
        let (seq, prev, mut counters, registry, min_suite, argon2) = match previous {
            Some(previous) => {
                let header = &previous.header;
                (
                    header.seq.checked_add(1).ok_or(VaultError::InvalidField)?,
                    previous.hash(),
                    header.counters.clone(),
                    header.registry,
                    header.min_suite,
                    header.argon2,
                )
            }
            None => (
                0,
                [0; KEY_LEN],
                BTreeMap::new(),
                (0, [0; KEY_LEN]),
                Suite::One.id(),
                Argon2Profile::Constrained,
            ),
        };
        let counter = counters
            .get(&device)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(VaultError::InvalidField)?;
        counters.insert(device, counter);
        Ok(Self {
            vault,
            kind,
            epoch: previous.map_or(0, |previous| previous.header.epoch),
            seq,
            prev,
            device,
            counter,
            counters,
            registry,
            vault_key: None,
            changes: Vec::new(),
            records: (0, [0; KEY_LEN]),
            min_suite,
            argon2,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Commit {
    header: CommitHeader,
    nonce: Nonce,
    ciphertext: Vec<u8>,
    body: Vec<u8>,
    signature: Signature,
}

impl Commit {
    pub(crate) fn seal(
        signer: &SigningKey,
        header: CommitHeader,
        vault_key: &SymmetricKey,
        vault: &Vault,
    ) -> Result<Self, VaultError> {
        Self::seal_with_nonce(signer, header, vault_key, vault, Nonce::generate()?)
    }

    pub(crate) fn seal_with_nonce(
        signer: &SigningKey,
        header: CommitHeader,
        vault_key: &SymmetricKey,
        vault: &Vault,
        nonce: Nonce,
    ) -> Result<Self, VaultError> {
        let ciphertext = astra_crypto::encrypt(
            &vault_key.derive(Purpose::VaultManifest),
            &nonce,
            &meta_aad(header.vault, header.kind),
            &vault.meta_to_cbor(),
        )?;
        let body = encode(&WireBody::from_header(&header, &nonce, &ciphertext));
        if body.len() > MAX_COMMIT_LEN {
            return Err(VaultError::TooLarge);
        }
        let signature = signer.sign(&signed_message(&body));
        Ok(Self {
            header,
            nonce,
            ciphertext,
            body,
            signature,
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireCommit = decode_canonical(bytes, MAX_COMMIT_LEN + 128)?;
        let wire: WireBody = decode_canonical(&signed.body, MAX_COMMIT_LEN)?;
        let (header, nonce, ciphertext) = wire.into_header()?;
        Ok(Self {
            header,
            nonce,
            ciphertext,
            body: signed.body.into_vec(),
            signature: Signature::from_bytes(signed.sig.into_array()),
        })
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireCommit {
            sig: ByteArray::new(self.signature.to_bytes()),
            body: ByteBuf::from(self.body.clone()),
        })
    }

    pub(crate) fn header(&self) -> &CommitHeader {
        &self.header
    }

    pub(crate) fn hash(&self) -> Hash {
        sha256(&self.body)
    }

    pub(crate) fn verify(&self, signer: &VerifyingKey) -> Result<(), VaultError> {
        Ok(signer.verify(&signed_message(&self.body), &self.signature)?)
    }

    pub(crate) fn open_meta(&self, vault_key: &SymmetricKey) -> Result<Vault, VaultError> {
        let meta = astra_crypto::decrypt(
            &vault_key.derive(Purpose::VaultManifest),
            &self.nonce,
            &meta_aad(self.header.vault, self.header.kind),
            &self.ciphertext,
        )?;
        Vault::from_meta_cbor(self.header.kind, meta.as_bytes())
    }

    pub(crate) fn check_genesis(&self) -> Result<(), VaultError> {
        let header = &self.header;
        let first = BTreeMap::from([(header.device, 1)]);
        if header.seq != 0
            || header.prev != [0; KEY_LEN]
            || header.counter != 1
            || header.counters != first
            || header.vault_key.is_none()
        {
            return Err(VaultError::InvalidField);
        }
        Ok(())
    }

    pub(crate) fn check_follows(&self, previous: &Self) -> Result<(), VaultError> {
        let (header, before) = (&self.header, &previous.header);
        if header.vault != before.vault || header.kind != before.kind || header.vault_key.is_some()
        {
            return Err(VaultError::InvalidField);
        }
        if Some(header.seq) != before.seq.checked_add(1) || header.prev != previous.hash() {
            return Err(VaultError::Tampered);
        }
        if header.epoch != before.epoch {
            return Err(VaultError::UnsupportedVersion);
        }
        if header.min_suite < before.min_suite || header.argon2.is_weaker_than(before.argon2) {
            return Err(VaultError::Downgrade);
        }
        let mut counters = before.counters.clone();
        let counter = counters
            .get(&header.device)
            .copied()
            .unwrap_or(0)
            .checked_add(1);
        counters.insert(header.device, counter.ok_or(VaultError::InvalidField)?);
        if header.registry.0 < before.registry.0
            || Some(header.counter) != counter
            || header.counters != counters
        {
            return Err(VaultError::Rollback);
        }
        Ok(())
    }
}

pub(crate) fn record_set_digest(vault: VaultId, epoch: u64, leaves: &[Leaf]) -> Hash {
    let leaves: Vec<WireLeaf> = leaves
        .iter()
        .map(|leaf| WireLeaf {
            env: leaf.live.map(|(envelope, _)| ByteArray::new(envelope)),
            key: leaf.live.map(|(_, key)| ByteArray::new(key)),
            item: ByteArray::new(leaf.item.0),
            live: leaf.live.is_some(),
            version: leaf.version,
        })
        .collect();
    sha256(&encode(&(
        RECORD_SET_LABEL,
        ByteArray::new(vault.0),
        epoch,
        leaves,
    )))
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [COMMIT_SIGNATURE_LABEL, body].concat()
}

fn meta_aad(vault: VaultId, kind: VaultKind) -> Vec<u8> {
    encode(&(
        META_LABEL,
        FORMAT_VERSION,
        ByteArray::new(vault.0),
        kind.name(),
    ))
}

fn strictly_sorted<T: Ord>(keys: impl Iterator<Item = T>) -> bool {
    let keys: Vec<T> = keys.collect();
    keys.windows(2).all(|pair| pair[0] < pair[1])
}

#[derive(Serialize, Deserialize)]
struct WireCommit {
    sig: ByteArray<SIGNATURE_LEN>,
    body: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    v: u64,
    seq: u64,
    kind: String,
    meta: WireMeta,
    prev: ByteArray<KEY_LEN>,
    epoch: u64,
    rekey: bool,
    vault: ByteArray<ID_LEN>,
    argon2: String,
    device: ByteArray<ID_LEN>,
    changes: Vec<WireChange>,
    counter: u64,
    records: WireRecords,
    counters: Vec<WireCounter>,
    registry: WireRegistry,
    min_suite: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault_key: Option<ByteBuf>,
}

impl WireBody {
    fn from_header(header: &CommitHeader, nonce: &Nonce, ciphertext: &[u8]) -> Self {
        Self {
            v: COMMIT_VERSION,
            seq: header.seq,
            kind: header.kind.name().to_owned(),
            meta: WireMeta {
                ct: ByteBuf::from(ciphertext.to_vec()),
                nonce: ByteArray::new(*nonce.as_bytes()),
            },
            prev: ByteArray::new(header.prev),
            epoch: header.epoch,
            rekey: false,
            vault: ByteArray::new(header.vault.0),
            argon2: header.argon2.name().to_owned(),
            device: ByteArray::new(header.device.0),
            changes: header
                .changes
                .iter()
                .map(|change| WireChange {
                    op: if change.put.is_some() {
                        "put"
                    } else {
                        "delete"
                    }
                    .to_owned(),
                    env: change.put.map(|(envelope, _)| ByteArray::new(envelope)),
                    key: change.put.map(|(_, key)| ByteArray::new(key)),
                    base: change.base,
                    item: ByteArray::new(change.item.0),
                    version: change.version,
                })
                .collect(),
            counter: header.counter,
            records: WireRecords {
                count: header.records.0,
                digest: ByteArray::new(header.records.1),
            },
            counters: header
                .counters
                .iter()
                .map(|(device, counter)| WireCounter {
                    device: ByteArray::new(device.0),
                    counter: *counter,
                })
                .collect(),
            registry: WireRegistry {
                seq: header.registry.0,
                hash: ByteArray::new(header.registry.1),
            },
            min_suite: header.min_suite,
            vault_key: header
                .vault_key
                .as_ref()
                .map(|wrapped| ByteBuf::from(wrapped.to_cbor())),
        }
    }

    fn into_header(self) -> Result<(CommitHeader, Nonce, Vec<u8>), VaultError> {
        if self.v != COMMIT_VERSION || self.rekey {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(self.min_suite).ok_or(VaultError::UnsupportedSuite)?;
        if self.meta.ct.len() < TAG_LEN {
            return Err(VaultError::Malformed);
        }
        if !strictly_sorted(
            self.counters
                .iter()
                .map(|counter| counter.device.into_array()),
        ) || !strictly_sorted(self.changes.iter().map(|change| change.item.into_array()))
        {
            return Err(VaultError::NonCanonical);
        }
        let changes = self
            .changes
            .iter()
            .map(|change| {
                let put = match (change.op.as_str(), change.env, change.key) {
                    ("put", Some(envelope), Some(key)) => {
                        Some((envelope.into_array(), key.into_array()))
                    }
                    ("delete", None, None) => None,
                    _ => return Err(VaultError::InvalidField),
                };
                Ok(RecordChange {
                    item: ItemId(change.item.into_array()),
                    version: change.version,
                    base: change.base,
                    put,
                })
            })
            .collect::<Result<_, VaultError>>()?;
        let counters: BTreeMap<DeviceId, u64> = self
            .counters
            .iter()
            .map(|counter| (DeviceId(counter.device.into_array()), counter.counter))
            .collect();
        let device = DeviceId(self.device.into_array());
        if counters.get(&device) != Some(&self.counter) {
            return Err(VaultError::InvalidField);
        }
        let header = CommitHeader {
            vault: VaultId(self.vault.into_array()),
            kind: VaultKind::from_name(&self.kind).ok_or(VaultError::InvalidField)?,
            epoch: self.epoch,
            seq: self.seq,
            prev: self.prev.into_array(),
            device,
            counter: self.counter,
            counters,
            registry: (self.registry.seq, self.registry.hash.into_array()),
            vault_key: self
                .vault_key
                .as_deref()
                .map(|bytes| WrappedKey::from_cbor(bytes))
                .transpose()?,
            changes,
            records: (self.records.count, self.records.digest.into_array()),
            min_suite: self.min_suite,
            argon2: Argon2Profile::from_name(&self.argon2).ok_or(VaultError::InvalidField)?,
        };
        Ok((
            header,
            Nonce::from_bytes(self.meta.nonce.into_array()),
            self.meta.ct.into_vec(),
        ))
    }
}

#[derive(Serialize, Deserialize)]
struct WireMeta {
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireChange {
    op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    env: Option<ByteArray<KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<ByteArray<KEY_LEN>>,
    base: u64,
    item: ByteArray<ID_LEN>,
    version: u64,
}

#[derive(Serialize, Deserialize)]
struct WireRecords {
    count: u64,
    digest: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireCounter {
    device: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize, Deserialize)]
struct WireRegistry {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize)]
struct WireLeaf {
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<ByteArray<KEY_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<ByteArray<KEY_LEN>>,
    item: ByteArray<ID_LEN>,
    live: bool,
    version: u64,
}
