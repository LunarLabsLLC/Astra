use std::collections::{BTreeMap, BTreeSet};

use astra_crypto::{
    KEY_LEN, NONCE_LEN, Nonce, PUBLIC_KEY_LEN, SIGNATURE_LEN, Signature, SigningKey, TAG_LEN,
    VerifyingKey, sha256,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::{AccountId, DeviceId, ID_LEN, VaultError, VaultId, VaultKind};

pub(crate) const ENTRY_SIGNATURE_LABEL: &[u8] = b"astra/v1/registry-entry";
pub(crate) const REGISTRY_VERSION: u64 = 1;
pub(crate) const MAX_ENTRY_LEN: usize = 16 * 1024;
pub(crate) const MAX_ACTIVE_DEVICES: usize = 50;
pub(crate) const MAX_VAULTS: usize = 100;
const LOCAL_SERVER: &str = "local";

pub(crate) type Hash = [u8; KEY_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    Recovery,
    PasswordCredential,
    DeviceCredential,
}

impl Via {
    const fn name(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
            Self::PasswordCredential => "password-credential",
            Self::DeviceCredential => "device-credential",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            Self::Recovery,
            Self::PasswordCredential,
            Self::DeviceCredential,
        ]
        .into_iter()
        .find(|via| via.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signer {
    Device(DeviceId),
    Recovery(Hash),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoveryInfo {
    pub(crate) id: Hash,
    pub(crate) sign: VerifyingKey,
    pub(crate) blob: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedKeyring {
    pub(crate) nonce: Nonce,
    pub(crate) ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Genesis {
        device: DeviceId,
        key: VerifyingKey,
        personal: VaultId,
        recovery: Option<Box<RecoveryInfo>>,
    },
    AddDevice {
        device: DeviceId,
        key: VerifyingKey,
        via: Via,
    },
    RevokeDevice {
        device: DeviceId,
        last: BTreeMap<VaultId, u64>,
    },
    ReplaceDevice {
        old: DeviceId,
        new: DeviceId,
    },
    SetRecovery {
        recovery: Option<Box<RecoveryInfo>>,
    },
    Keyring {
        keyring: SealedKeyring,
    },
    VaultAdd {
        vault: VaultId,
        kind: VaultKind,
    },
    VaultDelete {
        vault: VaultId,
    },
}

impl EntryKind {
    const fn name(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "genesis",
            Self::AddDevice { .. } => "add-device",
            Self::RevokeDevice { .. } => "revoke-device",
            Self::ReplaceDevice { .. } => "replace-device",
            Self::SetRecovery { .. } => "set-recovery",
            Self::Keyring { .. } => "keyring",
            Self::VaultAdd { .. } => "vault-add",
            Self::VaultDelete { .. } => "vault-delete",
        }
    }

    fn to_wire(&self) -> WireFields {
        let mut wire = WireFields::default();
        match self {
            Self::Genesis {
                device,
                key,
                personal,
                recovery,
            } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.dsk_pub = Some(ByteArray::new(key.to_bytes()));
                wire.personal = Some(ByteArray::new(personal.0));
                wire.server = Some(LOCAL_SERVER.to_owned());
                wire.recovery = recovery.as_deref().map(WireRecovery::from_info);
            }
            Self::AddDevice { device, key, via } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.dsk_pub = Some(ByteArray::new(key.to_bytes()));
                wire.via = Some(via.name().to_owned());
            }
            Self::RevokeDevice { device, last } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.last = Some(
                    last.iter()
                        .map(|(vault, counter)| WireLast {
                            vault: ByteArray::new(vault.0),
                            counter: *counter,
                        })
                        .collect(),
                );
            }
            Self::ReplaceDevice { old, new } => {
                wire.old = Some(ByteArray::new(old.0));
                wire.new = Some(ByteArray::new(new.0));
            }
            Self::SetRecovery { recovery } => {
                wire.recovery = recovery.as_deref().map(WireRecovery::from_info);
            }
            Self::Keyring { keyring } => {
                wire.keyring = Some(WireSealed {
                    ct: ByteBuf::from(keyring.ciphertext.clone()),
                    nonce: ByteArray::new(*keyring.nonce.as_bytes()),
                });
            }
            Self::VaultAdd { vault, kind } => {
                wire.vault = Some(ByteArray::new(vault.0));
                wire.kind = Some(kind.name().to_owned());
            }
            Self::VaultDelete { vault } => wire.vault = Some(ByteArray::new(vault.0)),
        }
        wire
    }

    fn from_wire(name: &str, wire: &WireFields) -> Result<Self, VaultError> {
        let id = |field: &Option<ByteArray<ID_LEN>>| {
            field
                .as_ref()
                .map(|bytes| bytes.into_array())
                .ok_or(VaultError::Malformed)
        };
        let key = || {
            VerifyingKey::from_bytes(&wire.dsk_pub.ok_or(VaultError::Malformed)?.into_array())
                .map_err(VaultError::from)
        };
        let recovery = || {
            wire.recovery
                .as_ref()
                .map(|recovery| recovery.to_info().map(Box::new))
                .transpose()
        };
        let kind = match name {
            "genesis" => {
                if wire.server.as_deref() != Some(LOCAL_SERVER) {
                    return Err(VaultError::UnsupportedVersion);
                }
                Self::Genesis {
                    device: DeviceId(id(&wire.device)?),
                    key: key()?,
                    personal: VaultId(id(&wire.personal)?),
                    recovery: recovery()?,
                }
            }
            "add-device" => Self::AddDevice {
                device: DeviceId(id(&wire.device)?),
                key: key()?,
                via: Via::from_name(wire.via.as_deref().ok_or(VaultError::Malformed)?)
                    .ok_or(VaultError::InvalidField)?,
            },
            "revoke-device" => {
                let list = wire.last.as_ref().ok_or(VaultError::Malformed)?;
                let last: BTreeMap<VaultId, u64> = list
                    .iter()
                    .map(|item| (VaultId(item.vault.into_array()), item.counter))
                    .collect();
                if !list
                    .windows(2)
                    .all(|pair| pair[0].vault.into_array() < pair[1].vault.into_array())
                {
                    return Err(VaultError::NonCanonical);
                }
                Self::RevokeDevice {
                    device: DeviceId(id(&wire.device)?),
                    last,
                }
            }
            "replace-device" => Self::ReplaceDevice {
                old: DeviceId(id(&wire.old)?),
                new: DeviceId(id(&wire.new)?),
            },
            "set-recovery" => Self::SetRecovery {
                recovery: recovery()?,
            },
            "keyring" => {
                let sealed = wire.keyring.as_ref().ok_or(VaultError::Malformed)?;
                if sealed.ct.len() < TAG_LEN {
                    return Err(VaultError::Malformed);
                }
                Self::Keyring {
                    keyring: SealedKeyring {
                        nonce: Nonce::from_bytes(sealed.nonce.into_array()),
                        ciphertext: sealed.ct.to_vec(),
                    },
                }
            }
            "vault-add" => Self::VaultAdd {
                vault: VaultId(id(&wire.vault)?),
                kind: VaultKind::from_name(wire.kind.as_deref().ok_or(VaultError::Malformed)?)
                    .ok_or(VaultError::InvalidField)?,
            },
            "vault-delete" => Self::VaultDelete {
                vault: VaultId(id(&wire.vault)?),
            },
            _ => return Err(VaultError::UnsupportedVersion),
        };
        if kind.to_wire() != *wire {
            return Err(VaultError::Malformed);
        }
        Ok(kind)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) account: AccountId,
    pub(crate) seq: u64,
    pub(crate) prev: Hash,
    pub(crate) epoch: u64,
    pub(crate) kind: EntryKind,
    pub(crate) signer: Signer,
    body: Vec<u8>,
    signatures: Vec<Signature>,
}

impl Entry {
    fn sign(
        account: AccountId,
        seq: u64,
        prev: Hash,
        epoch: u64,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Self {
        let body = encode(&WireBody {
            v: REGISTRY_VERSION,
            seq,
            body: kind.to_wire(),
            prev: ByteArray::new(prev),
            kind: kind.name().to_owned(),
            epoch,
            signer: WireSigner::from_signer(signer),
            account: ByteArray::new(account.0),
        });
        let signatures = keys
            .iter()
            .map(|key| key.sign(&signed_message(&body)))
            .collect();
        Self {
            account,
            seq,
            prev,
            epoch,
            kind,
            signer,
            body,
            signatures,
        }
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireEntry = decode_canonical(bytes, MAX_ENTRY_LEN)?;
        let wire: WireBody = decode_canonical(&signed.body, MAX_ENTRY_LEN)?;
        if wire.v != REGISTRY_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        if signed.sigs.is_empty() || signed.sigs.len() > 2 {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            account: AccountId(wire.account.into_array()),
            seq: wire.seq,
            prev: wire.prev.into_array(),
            epoch: wire.epoch,
            kind: EntryKind::from_wire(&wire.kind, &wire.body)?,
            signer: wire.signer.to_signer()?,
            body: signed.body.into_vec(),
            signatures: signed
                .sigs
                .into_iter()
                .map(|signature| Signature::from_bytes(signature.into_array()))
                .collect(),
        })
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireEntry {
            body: ByteBuf::from(self.body.clone()),
            sigs: self
                .signatures
                .iter()
                .map(|signature| ByteArray::new(signature.to_bytes()))
                .collect(),
        })
    }

    pub(crate) fn hash(&self) -> Hash {
        sha256(&self.body)
    }

    fn verify(&self, keys: &[VerifyingKey]) -> Result<(), VaultError> {
        if keys.len() != self.signatures.len() {
            return Err(VaultError::UnknownSigner);
        }
        let message = signed_message(&self.body);
        for (key, signature) in keys.iter().zip(&self.signatures) {
            key.verify(&message, signature)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceRecord {
    key: VerifyingKey,
    added: u64,
    removed: Option<u64>,
    last: BTreeMap<VaultId, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registry {
    account: AccountId,
    epoch: u64,
    personal: VaultId,
    hashes: Vec<Hash>,
    devices: BTreeMap<DeviceId, DeviceRecord>,
    recovery: Option<RecoveryInfo>,
    vaults: BTreeMap<VaultId, VaultKind>,
    retired_vaults: BTreeSet<VaultId>,
    keyring: Option<SealedKeyring>,
}

impl Registry {
    pub(crate) fn genesis(
        account: AccountId,
        kind: EntryKind,
        keys: &[&SigningKey],
    ) -> Result<(Self, Vec<u8>), VaultError> {
        let signer = match &kind {
            EntryKind::Genesis { device, .. } => Signer::Device(*device),
            _ => return Err(VaultError::InvalidField),
        };
        let entry = Entry::sign(account, 0, [0; KEY_LEN], 0, kind, signer, keys);
        let bytes = entry.to_cbor();
        Ok((Self::from_genesis(&entry)?, bytes))
    }

    pub(crate) fn from_entries<'a>(
        mut entries: impl Iterator<Item = &'a [u8]>,
    ) -> Result<Self, VaultError> {
        let first = entries.next().ok_or(VaultError::NotFound)?;
        let mut registry = Self::from_genesis(&Entry::from_cbor(first)?)?;
        for bytes in entries {
            registry.accept(&Entry::from_cbor(bytes)?)?;
        }
        Ok(registry)
    }

    fn from_genesis(entry: &Entry) -> Result<Self, VaultError> {
        let EntryKind::Genesis {
            device,
            key,
            personal,
            recovery,
        } = &entry.kind
        else {
            return Err(VaultError::InvalidField);
        };
        if entry.seq != 0
            || entry.prev != [0; KEY_LEN]
            || entry.epoch != 0
            || entry.signer != Signer::Device(*device)
        {
            return Err(VaultError::InvalidField);
        }
        let mut keys = vec![*key];
        keys.extend(recovery.as_deref().map(|recovery| recovery.sign));
        entry.verify(&keys)?;
        Ok(Self {
            account: entry.account,
            epoch: 0,
            personal: *personal,
            hashes: vec![entry.hash()],
            devices: BTreeMap::from([(
                *device,
                DeviceRecord {
                    key: *key,
                    added: 0,
                    removed: None,
                    last: BTreeMap::new(),
                },
            )]),
            recovery: recovery.as_deref().copied(),
            vaults: BTreeMap::from([(*personal, VaultKind::Personal)]),
            retired_vaults: BTreeSet::new(),
            keyring: None,
        })
    }

    pub(crate) fn append(
        &mut self,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Result<Vec<u8>, VaultError> {
        let (seq, prev) = self.head();
        let entry = Entry::sign(
            self.account,
            seq.checked_add(1).ok_or(VaultError::InvalidField)?,
            prev,
            self.epoch,
            kind,
            signer,
            keys,
        );
        self.accept(&entry)?;
        Ok(entry.to_cbor())
    }

    pub(crate) fn accept(&mut self, entry: &Entry) -> Result<(), VaultError> {
        let (seq, prev) = self.head();
        if entry.account != self.account {
            return Err(VaultError::InvalidField);
        }
        if entry.seq != seq + 1 || entry.prev != prev {
            return Err(VaultError::Tampered);
        }
        if entry.epoch != self.epoch {
            return Err(VaultError::UnsupportedVersion);
        }
        let signer = match entry.signer {
            Signer::Device(device) => match &entry.kind {
                EntryKind::AddDevice {
                    device: new,
                    key,
                    via,
                } if device == *new && self.accepts_self_enrolment(*via) => *key,
                _ => self.active(device).ok_or(VaultError::UnknownSigner)?,
            },
            Signer::Recovery(id) => match (&entry.kind, self.recovery) {
                (
                    EntryKind::AddDevice {
                        via: Via::Recovery, ..
                    }
                    | EntryKind::RevokeDevice { .. },
                    Some(recovery),
                ) if recovery.id == id => recovery.sign,
                _ => return Err(VaultError::UnknownSigner),
            },
        };
        let mut keys = vec![signer];
        if let EntryKind::SetRecovery {
            recovery: Some(recovery),
        } = &entry.kind
        {
            if !matches!(entry.signer, Signer::Device(_)) {
                return Err(VaultError::UnknownSigner);
            }
            keys.push(recovery.sign);
        }
        entry.verify(&keys)?;
        self.apply(entry)?;
        self.hashes.push(entry.hash());
        Ok(())
    }

    fn accepts_self_enrolment(&self, via: Via) -> bool {
        match via {
            Via::PasswordCredential => true,
            Via::Recovery => self.recovery.is_none(),
            Via::DeviceCredential => false,
        }
    }

    fn apply(&mut self, entry: &Entry) -> Result<(), VaultError> {
        match &entry.kind {
            EntryKind::Genesis { .. } => return Err(VaultError::InvalidField),
            EntryKind::AddDevice { device, key, .. } => {
                if self.devices.contains_key(device) {
                    return Err(VaultError::InvalidField);
                }
                if self.active_devices().count() >= MAX_ACTIVE_DEVICES {
                    return Err(VaultError::TooLarge);
                }
                self.devices.insert(
                    *device,
                    DeviceRecord {
                        key: *key,
                        added: entry.seq,
                        removed: None,
                        last: BTreeMap::new(),
                    },
                );
            }
            EntryKind::RevokeDevice { device, last } => {
                self.retire(*device, entry.seq, last.clone())?;
            }
            EntryKind::ReplaceDevice { old, new } => {
                if old == new || entry.signer != Signer::Device(*new) || self.active(*new).is_none()
                {
                    return Err(VaultError::InvalidField);
                }
                self.retire(*old, entry.seq, BTreeMap::new())?;
            }
            EntryKind::SetRecovery { recovery } => self.recovery = recovery.as_deref().copied(),
            EntryKind::Keyring { keyring } => self.keyring = Some(keyring.clone()),
            EntryKind::VaultAdd { vault, kind } => {
                if self.vaults.contains_key(vault) || self.retired_vaults.contains(vault) {
                    return Err(VaultError::InvalidField);
                }
                if self.vaults.len() >= MAX_VAULTS {
                    return Err(VaultError::TooLarge);
                }
                self.vaults.insert(*vault, *kind);
            }
            EntryKind::VaultDelete { vault } => {
                if *vault == self.personal || self.vaults.remove(vault).is_none() {
                    return Err(VaultError::InvalidField);
                }
                self.retired_vaults.insert(*vault);
            }
        }
        Ok(())
    }

    fn retire(
        &mut self,
        device: DeviceId,
        seq: u64,
        last: BTreeMap<VaultId, u64>,
    ) -> Result<(), VaultError> {
        let record = self
            .devices
            .get_mut(&device)
            .filter(|record| record.removed.is_none())
            .ok_or(VaultError::InvalidField)?;
        record.removed = Some(seq);
        record.last = last;
        Ok(())
    }

    pub(crate) fn head(&self) -> (u64, Hash) {
        let seq = self.hashes.len() as u64 - 1;
        (seq, self.hashes[self.hashes.len() - 1])
    }

    pub(crate) fn account(&self) -> AccountId {
        self.account
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn personal(&self) -> VaultId {
        self.personal
    }

    pub(crate) fn recovery(&self) -> Option<RecoveryInfo> {
        self.recovery
    }

    pub(crate) fn keyring(&self) -> Option<&SealedKeyring> {
        self.keyring.as_ref()
    }

    pub(crate) fn vaults(&self) -> &BTreeMap<VaultId, VaultKind> {
        &self.vaults
    }

    pub(crate) fn active(&self, device: DeviceId) -> Option<VerifyingKey> {
        self.devices
            .get(&device)
            .filter(|record| record.removed.is_none())
            .map(|record| record.key)
    }

    pub(crate) fn active_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices
            .iter()
            .filter(|(_, record)| record.removed.is_none())
            .map(|(device, _)| *device)
    }

    pub(crate) fn commit_signer(
        &self,
        device: DeviceId,
        at: (u64, Hash),
        vault: VaultId,
        counter: u64,
    ) -> Result<VerifyingKey, VaultError> {
        let seq = usize::try_from(at.0).map_err(|_| VaultError::InvalidField)?;
        if self.hashes.get(seq) != Some(&at.1) {
            return Err(VaultError::Tampered);
        }
        let record = self.devices.get(&device).ok_or(VaultError::UnknownSigner)?;
        let active_then =
            record.added <= at.0 && record.removed.is_none_or(|removed| removed > at.0);
        let within_last = record.last.get(&vault).is_none_or(|last| counter <= *last);
        if !active_then || !within_last {
            return Err(VaultError::UnknownSigner);
        }
        Ok(record.key)
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [ENTRY_SIGNATURE_LABEL, body].concat()
}

#[derive(Serialize, Deserialize)]
struct WireEntry {
    body: ByteBuf,
    sigs: Vec<ByteArray<SIGNATURE_LEN>>,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    v: u64,
    seq: u64,
    body: WireFields,
    prev: ByteArray<KEY_LEN>,
    #[serde(rename = "type")]
    kind: String,
    epoch: u64,
    signer: WireSigner,
    account: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireSigner {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<ByteArray<KEY_LEN>>,
}

impl WireSigner {
    fn from_signer(signer: Signer) -> Self {
        match signer {
            Signer::Device(device) => Self {
                device: Some(ByteArray::new(device.0)),
                recovery: None,
            },
            Signer::Recovery(id) => Self {
                device: None,
                recovery: Some(ByteArray::new(id)),
            },
        }
    }

    fn to_signer(&self) -> Result<Signer, VaultError> {
        match (self.device, self.recovery) {
            (Some(device), None) => Ok(Signer::Device(DeviceId(device.into_array()))),
            (None, Some(id)) => Ok(Signer::Recovery(id.into_array())),
            _ => Err(VaultError::Malformed),
        }
    }
}

#[derive(Serialize, Deserialize, Default, PartialEq, Eq)]
struct WireFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "final")]
    last: Option<Vec<WireLast>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dsk_pub: Option<ByteArray<PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keyring: Option<WireSealed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    personal: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<WireRecovery>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireLast {
    vault: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireSealed {
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireRecovery {
    id: ByteArray<KEY_LEN>,
    sign_pub: ByteArray<PUBLIC_KEY_LEN>,
    blob_hash: ByteArray<KEY_LEN>,
}

impl WireRecovery {
    fn from_info(info: &RecoveryInfo) -> Self {
        Self {
            id: ByteArray::new(info.id),
            sign_pub: ByteArray::new(info.sign.to_bytes()),
            blob_hash: ByteArray::new(info.blob),
        }
    }

    fn to_info(&self) -> Result<RecoveryInfo, VaultError> {
        Ok(RecoveryInfo {
            id: self.id.into_array(),
            sign: VerifyingKey::from_bytes(&self.sign_pub.into_array())?,
            blob: self.blob_hash.into_array(),
        })
    }
}
