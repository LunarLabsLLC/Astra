use std::collections::{BTreeMap, BTreeSet};

use astra_crypto::{
    KEY_LEN, NONCE_LEN, Nonce, PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SIGNATURE_LEN,
    SealingPublicKey, Signature, SigningKey, TAG_LEN, VerifyingKey, sha256,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::{AccountId, DeviceId, ID_LEN, VaultError, VaultId, VaultKind};

pub(crate) const ENTRY_SIGNATURE_LABEL: &[u8] = b"astra/v1/registry-entry";
pub(crate) const REGISTRY_VERSION: u64 = 2;
pub(crate) const LEGACY_REGISTRY_VERSION: u64 = 1;
pub(crate) const MAX_ENTRY_LEN: usize = 16 * 1024;
pub(crate) const MAX_ACTIVE_DEVICES: usize = 50;
pub(crate) const MAX_VAULTS: usize = 100;
pub(crate) const LOCAL_SERVER: &str = "local";

pub(crate) type Hash = [u8; KEY_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    Pairing,
    Recovery,
    PasswordCredential,
    DeviceCredential,
}

impl Via {
    const fn name(self) -> &'static str {
        match self {
            Self::Pairing => "pairing",
            Self::Recovery => "recovery",
            Self::PasswordCredential => "password-credential",
            Self::DeviceCredential => "device-credential",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            Self::Pairing,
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
        encryption: Option<SealingPublicKey>,
        personal: VaultId,
        server: String,
        recovery: Option<Box<RecoveryInfo>>,
    },
    AddDevice {
        device: DeviceId,
        key: VerifyingKey,
        encryption: Option<SealingPublicKey>,
        via: Via,
    },
    RevokeDevice {
        device: DeviceId,
        last: BTreeMap<VaultId, u64>,
    },
    ReplaceDevice {
        old: DeviceId,
        new: DeviceId,
        last: BTreeMap<VaultId, u64>,
    },
    SetRecovery {
        recovery: Option<Box<RecoveryInfo>>,
    },
    Keyring {
        keyring: SealedKeyring,
    },
    Epoch {
        user_key: Hash,
        keyring: SealedKeyring,
        recovery_blob: Option<Hash>,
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
            Self::Epoch { .. } => "epoch",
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
                encryption,
                personal,
                server,
                recovery,
            } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.dsk_pub = Some(ByteArray::new(key.to_bytes()));
                wire.dek_pub = encryption.map(|key| ByteArray::new(key.to_bytes()));
                wire.personal = Some(ByteArray::new(personal.0));
                wire.server = Some(server.clone());
                wire.recovery = recovery.as_deref().map(WireRecovery::from_info);
            }
            Self::AddDevice {
                device,
                key,
                encryption,
                via,
            } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.dsk_pub = Some(ByteArray::new(key.to_bytes()));
                wire.dek_pub = encryption.map(|key| ByteArray::new(key.to_bytes()));
                wire.via = Some(via.name().to_owned());
            }
            Self::RevokeDevice { device, last } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.last = Some(last_to_wire(last));
            }
            Self::ReplaceDevice { old, new, last } => {
                wire.old = Some(ByteArray::new(old.0));
                wire.new = Some(ByteArray::new(new.0));
                wire.last = Some(last_to_wire(last));
            }
            Self::SetRecovery { recovery } => {
                wire.recovery = recovery.as_deref().map(WireRecovery::from_info);
            }
            Self::Keyring { keyring } => wire.keyring = Some(WireSealed::from_keyring(keyring)),
            Self::Epoch {
                user_key,
                keyring,
                recovery_blob,
            } => {
                wire.uk_id = Some(ByteArray::new(*user_key));
                wire.keyring = Some(WireSealed::from_keyring(keyring));
                wire.recovery_blob_hash = recovery_blob.map(ByteArray::new);
            }
            Self::VaultAdd { vault, kind } => {
                wire.vault = Some(ByteArray::new(vault.0));
                wire.kind = Some(kind.name().to_owned());
            }
            Self::VaultDelete { vault } => wire.vault = Some(ByteArray::new(vault.0)),
        }
        wire
    }

    fn from_wire(version: u64, name: &str, wire: &WireFields) -> Result<Self, VaultError> {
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
        let encryption = || {
            if version == LEGACY_REGISTRY_VERSION {
                return Ok(None);
            }
            let key = wire.dek_pub.ok_or(VaultError::Malformed)?.into_array();
            Ok::<_, VaultError>(Some(SealingPublicKey::from_bytes(key)?))
        };
        let recovery = || {
            wire.recovery
                .as_ref()
                .map(|recovery| recovery.to_info().map(Box::new))
                .transpose()
        };
        let kind = match name {
            "genesis" => {
                if version == LEGACY_REGISTRY_VERSION
                    && wire.server.as_deref() != Some(LOCAL_SERVER)
                {
                    return Err(VaultError::UnsupportedVersion);
                }
                Self::Genesis {
                    device: DeviceId(id(&wire.device)?),
                    key: key()?,
                    encryption: encryption()?,
                    personal: VaultId(id(&wire.personal)?),
                    server: wire.server.clone().ok_or(VaultError::Malformed)?,
                    recovery: recovery()?,
                }
            }
            "add-device" => Self::AddDevice {
                device: DeviceId(id(&wire.device)?),
                key: key()?,
                encryption: encryption()?,
                via: Via::from_name(wire.via.as_deref().ok_or(VaultError::Malformed)?)
                    .ok_or(VaultError::InvalidField)?,
            },
            "revoke-device" => Self::RevokeDevice {
                device: DeviceId(id(&wire.device)?),
                last: last_from_wire(wire)?,
            },
            "replace-device" => Self::ReplaceDevice {
                old: DeviceId(id(&wire.old)?),
                new: DeviceId(id(&wire.new)?),
                last: last_from_wire(wire)?,
            },
            "set-recovery" => Self::SetRecovery {
                recovery: recovery()?,
            },
            "keyring" => Self::Keyring {
                keyring: sealed_keyring(wire)?,
            },
            "epoch" if version != LEGACY_REGISTRY_VERSION => Self::Epoch {
                user_key: wire.uk_id.ok_or(VaultError::Malformed)?.into_array(),
                keyring: sealed_keyring(wire)?,
                recovery_blob: wire.recovery_blob_hash.map(ByteArray::into_array),
            },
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
    pub(crate) version: u64,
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
    #[allow(clippy::too_many_arguments)]
    fn sign(
        version: u64,
        account: AccountId,
        seq: u64,
        prev: Hash,
        epoch: u64,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Self {
        let body = encode(&WireBody {
            v: version,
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
            version,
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
        if ![LEGACY_REGISTRY_VERSION, REGISTRY_VERSION].contains(&wire.v) {
            return Err(VaultError::UnsupportedVersion);
        }
        if signed.sigs.is_empty() || signed.sigs.len() > 2 {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            version: wire.v,
            account: AccountId(wire.account.into_array()),
            seq: wire.seq,
            prev: wire.prev.into_array(),
            epoch: wire.epoch,
            kind: EntryKind::from_wire(wire.v, &wire.kind, &wire.body)?,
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
            key.verify(&message, signature)
                .map_err(|_| VaultError::Tampered)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceRecord {
    key: VerifyingKey,
    encryption: Option<SealingPublicKey>,
    legacy: bool,
    added: u64,
    removed: Option<u64>,
    last: BTreeMap<VaultId, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registry {
    version: u64,
    over_cap: bool,
    account: AccountId,
    server: String,
    epoch: u64,
    personal: VaultId,
    hashes: Vec<Hash>,
    devices: BTreeMap<DeviceId, DeviceRecord>,
    recovery: Option<RecoveryInfo>,
    vaults: BTreeMap<VaultId, VaultKind>,
    retired: BTreeSet<VaultId>,
    superseded: BTreeMap<DeviceId, u64>,
    keyring: Option<SealedKeyring>,
    user_key: Option<Hash>,
}

impl Registry {
    pub(crate) fn genesis(
        version: u64,
        account: AccountId,
        kind: EntryKind,
        keys: &[&SigningKey],
    ) -> Result<(Self, Vec<u8>), VaultError> {
        let signer = match &kind {
            EntryKind::Genesis { device, .. } => Signer::Device(*device),
            _ => return Err(VaultError::InvalidField),
        };
        let entry = Entry::sign(version, account, 0, [0; KEY_LEN], 0, kind, signer, keys);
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
        if registry.over_cap {
            return Err(VaultError::TooLarge);
        }
        Ok(registry)
    }

    fn from_genesis(entry: &Entry) -> Result<Self, VaultError> {
        let EntryKind::Genesis {
            device,
            key,
            encryption,
            personal,
            server,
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
            version: entry.version,
            over_cap: false,
            account: entry.account,
            server: server.clone(),
            epoch: 0,
            personal: *personal,
            hashes: vec![entry.hash()],
            devices: BTreeMap::from([(
                *device,
                DeviceRecord {
                    key: *key,
                    encryption: *encryption,
                    legacy: entry.version == LEGACY_REGISTRY_VERSION,
                    added: 0,
                    removed: None,
                    last: BTreeMap::new(),
                },
            )]),
            recovery: recovery.as_deref().copied(),
            vaults: BTreeMap::from([(*personal, VaultKind::Personal)]),
            retired: BTreeSet::new(),
            superseded: BTreeMap::new(),
            keyring: None,
            user_key: None,
        })
    }

    pub(crate) fn append(
        &mut self,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Result<Vec<u8>, VaultError> {
        self.append_versioned(REGISTRY_VERSION, kind, signer, keys)
    }

    pub(crate) fn append_versioned(
        &mut self,
        version: u64,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Result<Vec<u8>, VaultError> {
        let (seq, prev) = self.head();
        let epoch = self.epoch_after(&kind)?;
        let entry = Entry::sign(
            version,
            self.account,
            seq.checked_add(1).ok_or(VaultError::InvalidField)?,
            prev,
            epoch,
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
        if entry.epoch != self.epoch_after(&entry.kind)? {
            return Err(VaultError::UnsupportedVersion);
        }
        if entry.version < self.version {
            return Err(VaultError::Downgrade);
        }
        if self.over_cap
            && !matches!(
                entry.kind,
                EntryKind::ReplaceDevice { .. } | EntryKind::RevokeDevice { .. }
            )
        {
            return Err(VaultError::TooLarge);
        }
        if entry.version != LEGACY_REGISTRY_VERSION
            && matches!(
                (&entry.kind, entry.signer),
                (
                    EntryKind::AddDevice {
                        via: Via::Recovery,
                        ..
                    },
                    Signer::Device(_)
                )
            )
        {
            return Err(VaultError::InvalidField);
        }
        let signer = match entry.signer {
            Signer::Device(device) => match &entry.kind {
                EntryKind::AddDevice {
                    device: new,
                    key,
                    via,
                    ..
                } if entry.version == LEGACY_REGISTRY_VERSION
                    && device == *new
                    && self.accepts_legacy_self_enrolment(*via) =>
                {
                    *key
                }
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
        match &entry.kind {
            EntryKind::SetRecovery {
                recovery: Some(recovery),
            } => {
                if !matches!(entry.signer, Signer::Device(_)) {
                    return Err(VaultError::UnknownSigner);
                }
                keys.push(recovery.sign);
            }
            EntryKind::ReplaceDevice { old, .. } if entry.signatures.len() == 2 => {
                keys.push(self.active(*old).ok_or(VaultError::UnknownSigner)?);
            }
            _ => {}
        }
        entry.verify(&keys)?;
        self.apply(entry)?;
        self.hashes.push(entry.hash());
        self.version = entry.version;
        Ok(())
    }

    fn epoch_after(&self, kind: &EntryKind) -> Result<u64, VaultError> {
        match kind {
            EntryKind::Epoch { .. } => self.epoch.checked_add(1).ok_or(VaultError::InvalidField),
            _ => Ok(self.epoch),
        }
    }

    fn accepts_legacy_self_enrolment(&self, via: Via) -> bool {
        match via {
            Via::PasswordCredential => true,
            Via::Recovery => self.recovery.is_none(),
            Via::Pairing | Via::DeviceCredential => false,
        }
    }

    fn apply(&mut self, entry: &Entry) -> Result<(), VaultError> {
        match &entry.kind {
            EntryKind::Genesis { .. } => return Err(VaultError::InvalidField),
            EntryKind::AddDevice {
                device,
                key,
                encryption,
                ..
            } => {
                if self.devices.contains_key(device) {
                    return Err(VaultError::InvalidField);
                }
                if self.over_cap {
                    return Err(VaultError::TooLarge);
                }
                self.over_cap = self.active_devices().count() >= MAX_ACTIVE_DEVICES;
                self.devices.insert(
                    *device,
                    DeviceRecord {
                        key: *key,
                        encryption: *encryption,
                        legacy: entry.version == LEGACY_REGISTRY_VERSION,
                        added: entry.seq,
                        removed: None,
                        last: BTreeMap::new(),
                    },
                );
            }
            EntryKind::RevokeDevice { device, last } => {
                self.retire(*device, entry.seq, last.clone())?;
            }
            EntryKind::ReplaceDevice { old, new, last } => {
                let added = self
                    .devices
                    .get(new)
                    .filter(|record| record.removed.is_none())
                    .map(|record| record.added);
                if old == new || entry.signer != Signer::Device(*new) || added.is_none() {
                    return Err(VaultError::InvalidField);
                }
                self.retire(*old, entry.seq, last.clone())?;
                if entry.signatures.len() == 1 && !self.is_legacy_device(*old) {
                    self.superseded.insert(*old, added.unwrap_or_default());
                }
            }
            EntryKind::SetRecovery { recovery } => self.recovery = recovery.as_deref().copied(),
            EntryKind::Keyring { keyring } => self.keyring = Some(keyring.clone()),
            EntryKind::Epoch {
                user_key,
                keyring,
                recovery_blob,
            } => {
                match (&mut self.recovery, recovery_blob) {
                    (Some(recovery), Some(blob)) => recovery.blob = *blob,
                    (None, None) => {}
                    _ => return Err(VaultError::InvalidField),
                }
                self.keyring = Some(keyring.clone());
                self.user_key = Some(*user_key);
                self.epoch = entry.epoch;
            }
            EntryKind::VaultAdd { vault, kind } => {
                if self.vaults.contains_key(vault) || self.retired.contains(vault) {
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
                self.retired.insert(*vault);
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
        self.over_cap = false;
        Ok(())
    }

    pub(crate) fn within_cap(&self) -> bool {
        !self.over_cap
    }

    pub(crate) fn head(&self) -> (u64, Hash) {
        let seq = self.hashes.len() as u64 - 1;
        (seq, self.hashes[self.hashes.len() - 1])
    }

    pub(crate) fn account(&self) -> AccountId {
        self.account
    }

    pub(crate) fn is_legacy(&self) -> bool {
        self.version == LEGACY_REGISTRY_VERSION
    }

    pub(crate) fn is_local(&self) -> bool {
        self.server == LOCAL_SERVER
    }

    pub(crate) fn encryption_key(&self, device: DeviceId) -> Option<SealingPublicKey> {
        self.devices
            .get(&device)
            .filter(|record| record.removed.is_none())
            .and_then(|record| record.encryption)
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

    pub(crate) fn user_key_id(&self) -> Option<Hash> {
        self.user_key
    }

    pub(crate) fn vaults(&self) -> &BTreeMap<VaultId, VaultKind> {
        &self.vaults
    }

    pub(crate) fn retired(&self, vault: VaultId) -> bool {
        self.retired.contains(&vault)
    }

    pub(crate) fn added(&self, device: DeviceId) -> Option<u64> {
        self.devices.get(&device).map(|record| record.added)
    }

    pub(crate) fn is_legacy_device(&self, device: DeviceId) -> bool {
        self.devices
            .get(&device)
            .is_some_and(|record| record.legacy)
    }

    pub(crate) fn superseded(&self) -> &BTreeMap<DeviceId, u64> {
        &self.superseded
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
        let within_last = record.removed.is_none()
            || record.last.get(&vault).is_some_and(|last| counter <= *last);
        if !active_then || !within_last {
            return Err(VaultError::UnknownSigner);
        }
        Ok(record.key)
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [ENTRY_SIGNATURE_LABEL, body].concat()
}

fn sealed_keyring(wire: &WireFields) -> Result<SealedKeyring, VaultError> {
    let sealed = wire.keyring.as_ref().ok_or(VaultError::Malformed)?;
    if sealed.ct.len() < TAG_LEN {
        return Err(VaultError::Malformed);
    }
    Ok(SealedKeyring {
        nonce: Nonce::from_bytes(sealed.nonce.into_array()),
        ciphertext: sealed.ct.to_vec(),
    })
}

fn last_to_wire(last: &BTreeMap<VaultId, u64>) -> Vec<WireLast> {
    last.iter()
        .map(|(vault, counter)| WireLast {
            vault: ByteArray::new(vault.0),
            counter: *counter,
        })
        .collect()
}

fn last_from_wire(wire: &WireFields) -> Result<BTreeMap<VaultId, u64>, VaultError> {
    let list = wire.last.as_ref().ok_or(VaultError::Malformed)?;
    if !list
        .windows(2)
        .all(|pair| pair[0].vault.into_array() < pair[1].vault.into_array())
    {
        return Err(VaultError::NonCanonical);
    }
    Ok(list
        .iter()
        .map(|item| (VaultId(item.vault.into_array()), item.counter))
        .collect())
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
    uk_id: Option<ByteArray<KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dek_pub: Option<ByteArray<SEALING_PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dsk_pub: Option<ByteArray<PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keyring: Option<WireSealed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    personal: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<WireRecovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_blob_hash: Option<ByteArray<KEY_LEN>>,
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

impl WireSealed {
    fn from_keyring(keyring: &SealedKeyring) -> Self {
        Self {
            ct: ByteBuf::from(keyring.ciphertext.clone()),
            nonce: ByteArray::new(*keyring.nonce.as_bytes()),
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::error_name;
    use astra_crypto::{RecoveryKey, SealingKey, SymmetricKey};
    use serde_json::{Value, json};

    const ACCOUNT: AccountId = AccountId([0x0a; ID_LEN]);
    const FIRST: DeviceId = DeviceId([0x11; ID_LEN]);
    const SECOND: DeviceId = DeviceId([0x22; ID_LEN]);
    const THIRD: DeviceId = DeviceId([0x33; ID_LEN]);
    const FOURTH: DeviceId = DeviceId([0x44; ID_LEN]);
    const PERSONAL: VaultId = VaultId([0xa0; ID_LEN]);
    const WORK: VaultId = VaultId([0xa1; ID_LEN]);

    struct Keys {
        first: SigningKey,
        second: SigningKey,
        third: SigningKey,
        fourth: SigningKey,
        recovery: SigningKey,
        recovery_id: Hash,
    }

    fn keys() -> Keys {
        let recovery = RecoveryKey::from_key(SymmetricKey::from_bytes([5; KEY_LEN]));
        Keys {
            first: SigningKey::from_seed(SymmetricKey::from_bytes([1; KEY_LEN])),
            second: SigningKey::from_seed(SymmetricKey::from_bytes([2; KEY_LEN])),
            third: SigningKey::from_seed(SymmetricKey::from_bytes([3; KEY_LEN])),
            fourth: SigningKey::from_seed(SymmetricKey::from_bytes([4; KEY_LEN])),
            recovery: recovery.signing_key(),
            recovery_id: *recovery.recovery_id().as_bytes(),
        }
    }

    fn dek(byte: u8) -> SealingPublicKey {
        SealingKey::from_seed(&SymmetricKey::from_bytes([byte; KEY_LEN]))
            .unwrap()
            .public_key()
    }

    fn recovery_info(keys: &Keys) -> RecoveryInfo {
        RecoveryInfo {
            id: keys.recovery_id,
            sign: keys.recovery.verifying_key(),
            blob: [0xbb; KEY_LEN],
        }
    }

    type Push<'a> = dyn FnMut(&'static str, u64, EntryKind, Signer, &[&SigningKey]) + 'a;

    fn build(version: u64, rows: impl FnOnce(&mut Push<'_>)) -> Vec<(&'static str, Entry)> {
        let mut entries: Vec<(&'static str, Entry)> = Vec::new();
        let mut push = |name, entry_version: u64, kind, signer, signing: &[&SigningKey]| {
            let prev = entries
                .last()
                .map_or([0; KEY_LEN], |(_, entry)| entry.hash());
            let seq = entries.len() as u64;
            let epoch = entries.last().map_or(0, |(_, entry)| entry.epoch)
                + u64::from(matches!(kind, EntryKind::Epoch { .. }));
            entries.push((
                name,
                Entry::sign(
                    entry_version.max(version),
                    ACCOUNT,
                    seq,
                    prev,
                    epoch,
                    kind,
                    signer,
                    signing,
                ),
            ));
        };
        rows(&mut push);
        entries
    }

    fn chain(keys: &Keys) -> Vec<(&'static str, Entry)> {
        build(REGISTRY_VERSION, |push| {
            push(
                "genesis with a recovery key",
                REGISTRY_VERSION,
                EntryKind::Genesis {
                    device: FIRST,
                    key: keys.first.verifying_key(),
                    encryption: Some(dek(0x41)),
                    personal: PERSONAL,
                    server: LOCAL_SERVER.to_owned(),
                    recovery: Some(Box::new(recovery_info(keys))),
                },
                Signer::Device(FIRST),
                &[&keys.first, &keys.recovery],
            );
            push(
                "keyring",
                REGISTRY_VERSION,
                EntryKind::Keyring {
                    keyring: SealedKeyring {
                        nonce: Nonce::from_bytes([0x24; NONCE_LEN]),
                        ciphertext: vec![0xcc; 48],
                    },
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
            push(
                "vault-add",
                REGISTRY_VERSION,
                EntryKind::VaultAdd {
                    vault: WORK,
                    kind: VaultKind::Personal,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
            push(
                "add-device signed by the recovery key",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via: Via::Recovery,
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
            );
            push(
                "replace-device",
                REGISTRY_VERSION,
                EntryKind::ReplaceDevice {
                    old: FIRST,
                    new: SECOND,
                    last: BTreeMap::from([(PERSONAL, 9)]),
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "add-device by pairing",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: THIRD,
                    key: keys.third.verifying_key(),
                    encryption: Some(dek(0x43)),
                    via: Via::Pairing,
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "revoke-device with last counters",
                REGISTRY_VERSION,
                EntryKind::RevokeDevice {
                    device: THIRD,
                    last: BTreeMap::from([(PERSONAL, 3), (WORK, 7)]),
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
            );
            push(
                "vault-delete",
                REGISTRY_VERSION,
                EntryKind::VaultDelete { vault: WORK },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "set-recovery to none",
                REGISTRY_VERSION,
                EntryKind::SetRecovery { recovery: None },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "add-device for a rotated identity",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: FOURTH,
                    key: keys.fourth.verifying_key(),
                    encryption: Some(dek(0x44)),
                    via: Via::PasswordCredential,
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "replace-device co-signed by the old device",
                REGISTRY_VERSION,
                EntryKind::ReplaceDevice {
                    old: SECOND,
                    new: FOURTH,
                    last: BTreeMap::from([(PERSONAL, 2)]),
                },
                Signer::Device(FOURTH),
                &[&keys.fourth, &keys.second],
            );
            push(
                "epoch",
                REGISTRY_VERSION,
                EntryKind::Epoch {
                    user_key: [0x66; KEY_LEN],
                    keyring: next_keyring(),
                    recovery_blob: None,
                },
                Signer::Device(FOURTH),
                &[&keys.fourth],
            );
            push(
                "vault-add at epoch 1",
                REGISTRY_VERSION,
                EntryKind::VaultAdd {
                    vault: VaultId([0xa3; ID_LEN]),
                    kind: VaultKind::Personal,
                },
                Signer::Device(FOURTH),
                &[&keys.fourth],
            );
        })
    }

    fn next_keyring() -> SealedKeyring {
        SealedKeyring {
            nonce: Nonce::from_bytes([0x25; NONCE_LEN]),
            ciphertext: vec![0xcd; 48],
        }
    }

    fn legacy_chain(keys: &Keys) -> Vec<(&'static str, Entry)> {
        build(LEGACY_REGISTRY_VERSION, |push| {
            push(
                "version 1 genesis without an encryption key",
                LEGACY_REGISTRY_VERSION,
                EntryKind::Genesis {
                    device: FIRST,
                    key: keys.first.verifying_key(),
                    encryption: None,
                    personal: PERSONAL,
                    server: LOCAL_SERVER.to_owned(),
                    recovery: None,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
            push(
                "version 1 keyring",
                LEGACY_REGISTRY_VERSION,
                EntryKind::Keyring {
                    keyring: SealedKeyring {
                        nonce: Nonce::from_bytes([0x24; NONCE_LEN]),
                        ciphertext: vec![0xcc; 48],
                    },
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
            push(
                "version 1 self-signed password-credential enrolment",
                LEGACY_REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: None,
                    via: Via::PasswordCredential,
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "version 2 add-device with an encryption key",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: THIRD,
                    key: keys.third.verifying_key(),
                    encryption: Some(dek(0x43)),
                    via: Via::PasswordCredential,
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "version 2 replace-device retires the version 1 devices",
                REGISTRY_VERSION,
                EntryKind::ReplaceDevice {
                    old: SECOND,
                    new: THIRD,
                    last: BTreeMap::new(),
                },
                Signer::Device(THIRD),
                &[&keys.third],
            );
            push(
                "version 2 replace-device of the genesis device",
                REGISTRY_VERSION,
                EntryKind::ReplaceDevice {
                    old: FIRST,
                    new: THIRD,
                    last: BTreeMap::new(),
                },
                Signer::Device(THIRD),
                &[&keys.third],
            );
        })
    }

    fn after(
        entries: &[(&str, Entry)],
        prefix: usize,
        version: u64,
        kind: EntryKind,
        signer: Signer,
        signing: &[&SigningKey],
    ) -> Entry {
        let previous = &entries[prefix - 1].1;
        let epoch = previous.epoch + u64::from(matches!(kind, EntryKind::Epoch { .. }));
        Entry::sign(
            version,
            ACCOUNT,
            prefix as u64,
            previous.hash(),
            epoch,
            kind,
            signer,
            signing,
        )
    }

    fn raw_entry(
        version: u64,
        seq: u64,
        prev: Hash,
        kind: &str,
        body: WireFields,
        signer: Signer,
        key: &SigningKey,
    ) -> Vec<u8> {
        let body = encode(&WireBody {
            v: version,
            seq,
            body,
            prev: ByteArray::new(prev),
            kind: kind.to_owned(),
            epoch: 0,
            signer: WireSigner::from_signer(signer),
            account: ByteArray::new(ACCOUNT.0),
        });
        encode(&WireEntry {
            sigs: vec![ByteArray::new(key.sign(&signed_message(&body)).to_bytes())],
            body: ByteBuf::from(body),
        })
    }

    type Failure = (&'static str, &'static str, usize, Vec<u8>, &'static str);

    fn failures(keys: &Keys, entries: &[(&str, Entry)], legacy: &[(&str, Entry)]) -> Vec<Failure> {
        let vault_add = |vault: VaultId| EntryKind::VaultAdd {
            vault,
            kind: VaultKind::Personal,
        };
        let add = |device: DeviceId, key: &SigningKey, via: Via| EntryKind::AddDevice {
            device,
            key: key.verifying_key(),
            encryption: Some(dek(0x44)),
            via,
        };
        let current = |name, prefix, kind, signer, signing: &[&SigningKey], error| {
            (
                name,
                "current",
                prefix,
                after(entries, prefix, REGISTRY_VERSION, kind, signer, signing).to_cbor(),
                error,
            )
        };
        let mut forged = after(
            entries,
            5,
            REGISTRY_VERSION,
            vault_add(VaultId([0xa2; ID_LEN])),
            Signer::Device(SECOND),
            &[&keys.second],
        );
        forged.signatures[0] = Signature::from_bytes([7; SIGNATURE_LEN]);
        let other = |account, seq, prev, epoch| {
            Entry::sign(
                REGISTRY_VERSION,
                account,
                seq,
                prev,
                epoch,
                vault_add(VaultId([0xa2; ID_LEN])),
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .to_cbor()
        };
        let mut rows = vec![
            (
                "a wrong prev",
                "current",
                3,
                other(ACCOUNT, 3, [0; KEY_LEN], 0),
                "tampered",
            ),
            (
                "a replayed seq",
                "current",
                3,
                entries[2].1.to_cbor(),
                "tampered",
            ),
            (
                "another account",
                "current",
                3,
                other(AccountId([0x0b; ID_LEN]), 3, entries[2].1.hash(), 0),
                "invalid_field",
            ),
            (
                "a later epoch",
                "current",
                3,
                other(ACCOUNT, 3, entries[2].1.hash(), 1),
                "unsupported_version",
            ),
            current(
                "a replaced device signs",
                5,
                vault_add(VaultId([0xa2; ID_LEN])),
                Signer::Device(FIRST),
                &[&keys.first],
                "unknown_signer",
            ),
            (
                "a forged signature",
                "current",
                5,
                forged.to_cbor(),
                "tampered",
            ),
        ];
        for (name, via, error) in [
            (
                "a self-signed password-credential enrolment",
                Via::PasswordCredential,
                "unknown_signer",
            ),
            (
                "a self-signed device-credential enrolment",
                Via::DeviceCredential,
                "unknown_signer",
            ),
            (
                "a self-signed pairing enrolment",
                Via::Pairing,
                "unknown_signer",
            ),
            (
                "a self-signed recovery enrolment while a recovery key is set",
                Via::Recovery,
                "invalid_field",
            ),
        ] {
            rows.push(current(
                name,
                5,
                add(DeviceId([0x44; ID_LEN]), &keys.third, via),
                Signer::Device(DeviceId([0x44; ID_LEN])),
                &[&keys.third],
                error,
            ));
        }
        rows.extend([
            current(
                "a self-signed recovery enrolment without a recovery key",
                9,
                add(DeviceId([0x44; ID_LEN]), &keys.third, Via::Recovery),
                Signer::Device(DeviceId([0x44; ID_LEN])),
                &[&keys.third],
                "invalid_field",
            ),
            current(
                "a recovery enrolment signed by an active device",
                5,
                add(DeviceId([0x44; ID_LEN]), &keys.third, Via::Recovery),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "a pairing enrolment signed by the recovery key",
                5,
                add(DeviceId([0x44; ID_LEN]), &keys.third, Via::Pairing),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "set-recovery without the new recovery key",
                5,
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(recovery_info(keys))),
                },
                Signer::Device(SECOND),
                &[&keys.second],
                "unknown_signer",
            ),
            current(
                "the recovery key adds a vault",
                5,
                vault_add(VaultId([0xa2; ID_LEN])),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "a device id used twice",
                5,
                add(FIRST, &keys.third, Via::Pairing),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "the personal vault deleted",
                5,
                EntryKind::VaultDelete { vault: PERSONAL },
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "a deleted vault id added again",
                8,
                vault_add(WORK),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            (
                "a version 1 entry after a version 2 entry",
                "current",
                5,
                after(
                    entries,
                    5,
                    LEGACY_REGISTRY_VERSION,
                    vault_add(VaultId([0xa2; ID_LEN])),
                    Signer::Device(SECOND),
                    &[&keys.second],
                )
                .to_cbor(),
                "downgrade",
            ),
        ]);
        let genesis = &entries[0].1;
        let mut extra = genesis.to_cbor();
        let fields = encode(&WireFields {
            via: Some("recovery".to_owned()),
            ..genesis.kind.to_wire()
        });
        let body = genesis.body.clone();
        let at = body
            .windows(5)
            .position(|window| window == b"\x64body")
            .unwrap()
            + 5;
        let original = encode(&genesis.kind.to_wire());
        assert_eq!(&body[at..at + original.len()], original);
        let mut changed = body[..at].to_vec();
        changed.extend(&fields);
        changed.extend(&body[at + original.len()..]);
        extra = encode(&WireEntry {
            body: ByteBuf::from(changed),
            sigs: decode_canonical::<WireEntry>(&extra, MAX_ENTRY_LEN)
                .unwrap()
                .sigs,
        });
        rows.push(("an extra field", "current", 0, extra, "malformed"));
        let epoch = |recovery_blob| EntryKind::Epoch {
            user_key: [0x66; KEY_LEN],
            keyring: next_keyring(),
            recovery_blob,
        };
        rows.extend([
            (
                "an epoch entry that keeps the epoch",
                "current",
                11,
                Entry::sign(
                    REGISTRY_VERSION,
                    ACCOUNT,
                    11,
                    entries[10].1.hash(),
                    0,
                    epoch(None),
                    Signer::Device(FOURTH),
                    &[&keys.fourth],
                )
                .to_cbor(),
                "unsupported_version",
            ),
            (
                "an entry at the old epoch after an epoch entry",
                "current",
                12,
                Entry::sign(
                    REGISTRY_VERSION,
                    ACCOUNT,
                    12,
                    entries[11].1.hash(),
                    0,
                    vault_add(VaultId([0xa2; ID_LEN])),
                    Signer::Device(FOURTH),
                    &[&keys.fourth],
                )
                .to_cbor(),
                "unsupported_version",
            ),
            current(
                "an epoch entry signed by the recovery key",
                5,
                epoch(Some([0xbc; KEY_LEN])),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "an epoch entry without a recovery blob while a recovery key is set",
                5,
                epoch(None),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "an epoch entry with a recovery blob while no recovery key is set",
                11,
                epoch(Some([0xbc; KEY_LEN])),
                Signer::Device(FOURTH),
                &[&keys.fourth],
                "invalid_field",
            ),
            (
                "a version 1 epoch entry",
                "legacy",
                2,
                after(
                    legacy,
                    2,
                    LEGACY_REGISTRY_VERSION,
                    epoch(None),
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .to_cbor(),
                "unsupported_version",
            ),
        ]);
        rows.push(current(
            "a replace-device co-signed by a key other than the old device",
            10,
            EntryKind::ReplaceDevice {
                old: SECOND,
                new: FOURTH,
                last: BTreeMap::new(),
            },
            Signer::Device(FOURTH),
            &[&keys.fourth, &keys.third],
            "tampered",
        ));
        rows.push((
            "a replace-device without final counters",
            "current",
            5,
            raw_entry(
                REGISTRY_VERSION,
                5,
                entries[4].1.hash(),
                "replace-device",
                WireFields {
                    old: Some(ByteArray::new(THIRD.0)),
                    new: Some(ByteArray::new(SECOND.0)),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "malformed",
        ));
        rows.push((
            "a version 2 add-device without dek_pub",
            "current",
            5,
            raw_entry(
                REGISTRY_VERSION,
                5,
                entries[4].1.hash(),
                "add-device",
                WireFields {
                    device: Some(ByteArray::new([0x44; ID_LEN])),
                    dsk_pub: Some(ByteArray::new(keys.third.verifying_key().to_bytes())),
                    via: Some("pairing".to_owned()),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "malformed",
        ));
        rows.push((
            "an unknown entry version",
            "current",
            5,
            raw_entry(
                REGISTRY_VERSION + 1,
                5,
                entries[4].1.hash(),
                "vault-delete",
                WireFields {
                    vault: Some(ByteArray::new(WORK.0)),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "unsupported_version",
        ));
        rows.push((
            "trailing bytes",
            "current",
            0,
            [genesis.to_cbor(), vec![0]].concat(),
            "non_canonical",
        ));
        rows.push((
            "a version 1 add-device with dek_pub",
            "legacy",
            2,
            raw_entry(
                LEGACY_REGISTRY_VERSION,
                2,
                legacy[1].1.hash(),
                "add-device",
                WireFields {
                    device: Some(ByteArray::new(SECOND.0)),
                    dek_pub: Some(ByteArray::new(dek(0x42).to_bytes())),
                    dsk_pub: Some(ByteArray::new(keys.second.verifying_key().to_bytes())),
                    via: Some("password-credential".to_owned()),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "malformed",
        ));
        rows.push((
            "a version 1 genesis that names a server",
            "legacy",
            0,
            raw_entry(
                LEGACY_REGISTRY_VERSION,
                0,
                [0; KEY_LEN],
                "genesis",
                WireFields {
                    server: Some("https://sync.scala.gg".to_owned()),
                    ..legacy[0].1.kind.to_wire()
                },
                Signer::Device(FIRST),
                &keys.first,
            ),
            "unsupported_version",
        ));
        rows.push((
            "a version 1 self-signed enrolment after a version 2 entry",
            "legacy",
            4,
            after(
                legacy,
                4,
                LEGACY_REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: DeviceId([0x44; ID_LEN]),
                    key: keys.first.verifying_key(),
                    encryption: None,
                    via: Via::PasswordCredential,
                },
                Signer::Device(DeviceId([0x44; ID_LEN])),
                &[&keys.first],
            )
            .to_cbor(),
            "downgrade",
        ));
        rows
    }

    fn render(keys: &Keys) -> Value {
        let entries = chain(keys);
        let legacy = legacy_chain(keys);
        let key = |key: &SigningKey| hex::encode(key.verifying_key().to_bytes());
        let listed = |entries: &[(&str, Entry)]| {
            entries
                .iter()
                .map(|(name, entry)| {
                    json!({
                        "name": name,
                        "v": entry.version,
                        "entry_hex": hex::encode(entry.to_cbor()),
                        "body_hex": hex::encode(&entry.body),
                        "hash_hex": hex::encode(entry.hash()),
                        "signatures_hex": entry.signatures.iter().map(|signature| hex::encode(signature.to_bytes())).collect::<Vec<_>>(),
                    })
                })
                .collect::<Vec<_>>()
        };
        json!({
            "description": "Account registry entries: deterministic CBOR {body: bstr(entry_body), sigs: [ed25519]}; entry_body is {v, seq, body, prev, type, epoch, signer, account}; prev is SHA-256 of the previous entry_body; each signature covers \"astra/v1/registry-entry\" || entry_body. Version 2 entries carry dek_pub (X25519) on genesis and add-device and are never self-signed; version 1 entries have no dek_pub, are read only to verify stores made before version 2, and are refused after the first version 2 entry",
            "confirmed_by": "SHA-256 of each body, every Ed25519 signature and every Ed25519 and X25519 public key from its seed checked with the Python cryptography package; every body and entry rebuilt from field values by the standard-library CBOR encoder in spec/tools/check_vectors.py, which takes the public keys, the recovery id and the signatures from this file",
            "keys": {
                "first": {"seed_hex": hex::encode([1u8; KEY_LEN]), "public_hex": key(&keys.first), "dek_seed_hex": hex::encode([0x41u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x41).to_bytes())},
                "second": {"seed_hex": hex::encode([2u8; KEY_LEN]), "public_hex": key(&keys.second), "dek_seed_hex": hex::encode([0x42u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x42).to_bytes())},
                "third": {"seed_hex": hex::encode([3u8; KEY_LEN]), "public_hex": key(&keys.third), "dek_seed_hex": hex::encode([0x43u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x43).to_bytes())},
                "fourth": {"seed_hex": hex::encode([4u8; KEY_LEN]), "public_hex": key(&keys.fourth), "dek_seed_hex": hex::encode([0x44u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x44).to_bytes())},
                "recovery": {"recovery_key_hex": hex::encode([5u8; KEY_LEN]), "public_hex": key(&keys.recovery), "recovery_id_hex": hex::encode(keys.recovery_id)},
            },
            "entries": listed(&entries),
            "legacy_entries": listed(&legacy),
            "failures": failures(keys, &entries, &legacy).into_iter().map(|(name, chain, prefix, entry, error)| json!({
                "name": name,
                "chain": chain,
                "prefix": prefix,
                "entry_hex": hex::encode(entry),
                "error": error,
            })).collect::<Vec<_>>(),
        })
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/registry.json"
        ))
        .unwrap()
    }

    fn decoded(text: &Value) -> Vec<u8> {
        hex::decode(text.as_str().unwrap()).unwrap()
    }

    fn stored(vectors: &Value, chain: &str) -> Vec<Vec<u8>> {
        vectors[chain]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| decoded(&entry["entry_hex"]))
            .collect()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!(
            "{}",
            serde_json::to_string_pretty(&render(&keys())).unwrap()
        );
    }

    #[test]
    fn entries_match_the_shared_vectors() {
        assert_eq!(render(&keys()), vectors());
    }

    #[test]
    fn the_shared_chain_verifies_and_ends_in_the_expected_state() {
        let vectors = vectors();
        let entries = stored(&vectors, "entries");
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice)).unwrap();
        let keys = keys();
        assert_eq!(registry.head().0, 12);
        assert_eq!(registry.epoch(), 1);
        assert_eq!(registry.user_key_id(), Some([0x66; KEY_LEN]));
        assert_eq!(registry.keyring(), Some(&next_keyring()));
        assert_eq!(registry.active_devices().collect::<Vec<_>>(), [FOURTH]);
        assert_eq!(registry.encryption_key(FOURTH), Some(dek(0x44)));
        assert_eq!(registry.encryption_key(SECOND), None);
        assert_eq!(
            registry.superseded().keys().copied().collect::<Vec<_>>(),
            [FIRST]
        );
        assert_eq!(registry.encryption_key(THIRD), None);
        assert!(!registry.is_legacy());
        assert_eq!(registry.recovery(), None);
        assert_eq!(
            registry.vaults().keys().copied().collect::<Vec<_>>(),
            [PERSONAL, VaultId([0xa3; ID_LEN])]
        );
        let at = |seq: usize| (seq as u64, Entry::from_cbor(&entries[seq]).unwrap().hash());
        assert_eq!(
            registry.commit_signer(FIRST, at(3), PERSONAL, 9),
            Ok(keys.first.verifying_key())
        );
        assert_eq!(
            registry.commit_signer(FIRST, at(4), PERSONAL, 9).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry.commit_signer(FIRST, at(3), PERSONAL, 10).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry.commit_signer(FIRST, at(3), WORK, 1).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry.commit_signer(THIRD, at(5), WORK, 7),
            Ok(keys.third.verifying_key())
        );
        assert_eq!(
            registry.commit_signer(THIRD, at(5), WORK, 8).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry
                .commit_signer(THIRD, at(5), VaultId([0xa2; ID_LEN]), 1)
                .err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry
                .commit_signer(SECOND, (5, [0; KEY_LEN]), WORK, 1)
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            registry
                .commit_signer(SECOND, (13, at(12).1), WORK, 1)
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            registry.commit_signer(SECOND, at(9), PERSONAL, 2),
            Ok(keys.second.verifying_key())
        );
        for entry in entries.iter().chain(&stored(&vectors, "legacy_entries")) {
            assert_eq!(Entry::from_cbor(entry).unwrap().to_cbor(), *entry);
        }
    }

    #[test]
    fn a_version_1_prefix_verifies_and_ends_in_version_2() {
        let vectors = vectors();
        let entries = stored(&vectors, "legacy_entries");
        let prefix = Registry::from_entries(entries[..3].iter().map(Vec::as_slice)).unwrap();
        assert!(prefix.is_legacy());
        assert_eq!(prefix.active_devices().count(), 2);
        assert_eq!(prefix.encryption_key(SECOND), None);
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice)).unwrap();
        assert!(!registry.is_legacy());
        assert_eq!(registry.active_devices().collect::<Vec<_>>(), [THIRD]);
        assert_eq!(registry.encryption_key(THIRD), Some(dek(0x43)));
    }

    #[test]
    fn invalid_entries_are_refused_with_the_shared_errors() {
        let vectors = vectors();
        for failure in vectors["failures"].as_array().unwrap() {
            let entries = stored(
                &vectors,
                match failure["chain"].as_str().unwrap() {
                    "current" => "entries",
                    _ => "legacy_entries",
                },
            );
            let prefix = failure["prefix"].as_u64().unwrap() as usize;
            let candidate = decoded(&failure["entry_hex"]);
            let result = Entry::from_cbor(&candidate).and_then(|entry| {
                let mut registry = match prefix {
                    0 => return Registry::from_genesis(&entry).map(|_| ()),
                    _ => Registry::from_entries(entries[..prefix].iter().map(Vec::as_slice))?,
                };
                registry.accept(&entry)
            });
            assert_eq!(
                result.err().map(error_name),
                failure["error"].as_str(),
                "{}",
                failure["name"]
            );
        }
    }

    fn genesis(keys: &Keys, server: &str) -> (Registry, Vec<u8>) {
        Registry::genesis(
            REGISTRY_VERSION,
            ACCOUNT,
            EntryKind::Genesis {
                device: FIRST,
                key: keys.first.verifying_key(),
                encryption: Some(dek(0x41)),
                personal: PERSONAL,
                server: server.to_owned(),
                recovery: None,
            },
            &[&keys.first],
        )
        .unwrap()
    }

    #[test]
    fn a_decoded_genesis_keeps_the_server_it_names() {
        let keys = keys();
        for server in [LOCAL_SERVER, "https://sync.scala.gg"] {
            let (_, bytes) = genesis(&keys, server);
            let decoded = Entry::from_cbor(&bytes).unwrap();
            assert!(matches!(
                &decoded.kind,
                EntryKind::Genesis { server: named, .. } if named == server
            ));
            assert_eq!(decoded.to_cbor(), bytes);
            let registry = Registry::from_entries([bytes.as_slice()].into_iter()).unwrap();
            assert_eq!(registry.server, server);
            assert_eq!(registry.is_local(), server == LOCAL_SERVER);
        }
    }

    #[test]
    fn no_version_2_registry_accepts_a_self_signed_enrolment() {
        let keys = keys();
        for server in [LOCAL_SERVER, "https://sync.scala.gg"] {
            let (registry, _) = genesis(&keys, server);
            for via in [
                Via::Pairing,
                Via::Recovery,
                Via::PasswordCredential,
                Via::DeviceCredential,
            ] {
                let mut registry = registry.clone();
                let kind = EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via,
                };
                let refused = if via == Via::Recovery {
                    VaultError::InvalidField
                } else {
                    VaultError::UnknownSigner
                };
                assert_eq!(
                    registry
                        .clone()
                        .append(kind.clone(), Signer::Device(SECOND), &[&keys.second])
                        .err(),
                    Some(refused)
                );
                assert_eq!(
                    registry
                        .clone()
                        .append_versioned(
                            LEGACY_REGISTRY_VERSION,
                            kind.clone(),
                            Signer::Device(SECOND),
                            &[&keys.second]
                        )
                        .err(),
                    Some(VaultError::Downgrade)
                );
                assert_eq!(
                    registry
                        .append(kind, Signer::Device(FIRST), &[&keys.first])
                        .is_ok(),
                    via != Via::Recovery
                );
            }
        }
    }

    #[test]
    fn appending_uses_the_same_rules_as_verifying() {
        let keys = keys();
        let (mut registry, genesis) = genesis(&keys, LOCAL_SERVER);
        let mut stored = vec![genesis];
        let add = |registry: &mut Registry, byte: u8| {
            let mut id = [0xd0; ID_LEN];
            id[0] = byte;
            let key = SigningKey::from_seed(SymmetricKey::from_bytes([byte; KEY_LEN]));
            registry.append(
                EntryKind::AddDevice {
                    device: DeviceId(id),
                    key: key.verifying_key(),
                    encryption: Some(dek(byte)),
                    via: Via::Pairing,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
        };
        for index in 0..MAX_ACTIVE_DEVICES - 1 {
            stored.push(add(&mut registry, index as u8).unwrap());
        }
        let full = registry.clone();
        assert_eq!(
            Registry::from_entries(stored.iter().map(Vec::as_slice)).unwrap(),
            full
        );
        let over = add(&mut registry, 0xee).unwrap();
        assert!(!registry.within_cap());
        assert_eq!(
            add(&mut registry.clone(), 0xef).err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(
            registry
                .clone()
                .append(
                    EntryKind::VaultAdd {
                        vault: WORK,
                        kind: VaultKind::Personal,
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .err(),
            Some(VaultError::TooLarge)
        );
        let mut ended_over = stored.clone();
        ended_over.push(over.clone());
        assert_eq!(
            Registry::from_entries(ended_over.iter().map(Vec::as_slice)).err(),
            Some(VaultError::TooLarge)
        );
        let mut id = [0xd0; ID_LEN];
        id[0] = 0xee;
        let replaced = registry
            .append(
                EntryKind::ReplaceDevice {
                    old: FIRST,
                    new: DeviceId(id),
                    last: BTreeMap::new(),
                },
                Signer::Device(DeviceId(id)),
                &[&SigningKey::from_seed(SymmetricKey::from_bytes(
                    [0xee; KEY_LEN],
                ))],
            )
            .unwrap();
        assert!(registry.within_cap());
        assert_eq!(registry.active_devices().count(), MAX_ACTIVE_DEVICES);
        stored.extend([over, replaced]);
        assert_eq!(
            Registry::from_entries(stored.iter().map(Vec::as_slice)).unwrap(),
            registry
        );
    }
}
