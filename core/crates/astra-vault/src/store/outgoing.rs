use astra_crypto::{
    DeviceWrappingKey, NONCE_LEN, Nonce, Purpose, RecoveryKey, SigningKey, SymmetricKey,
    decrypt_keys, encrypt_keys, sha256,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use super::RegistryEntry;
use super::account::Keyring;
use super::identity::Identity;
use super::rotation::{EpochPlan, Plan, Reason, Rotation, RotationPassword, RotationRecovery};
use super::{
    Change, OUTGOING_EPOCH_SLOT, PASSWORD_SLOT, PENDING_EPOCH_SLOT, PENDING_REVOKE_SLOT,
    RECOVERY_SLOT, ROTATION_BLOBS_SLOT, Unlock, VaultStore, check_account_keys, db,
    pinned_counters,
};
use crate::cbor::{decode_canonical, encode};
use crate::registry::{EntryKind, Hash, RegistryTail};
use crate::{DeviceId, FORMAT_VERSION, ID_LEN, VaultError, WrapContext};

const MAX_OUTGOING_LEN: usize = 512 * 1024;
const OUTGOING_KEYS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub device: Option<DeviceId>,
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingRotation {
    pub base: (u64, Hash),
    pub head: (u64, Hash),
    pub entries: Vec<Vec<u8>>,
    pub revoking: Option<DeviceId>,
}

pub struct OutgoingSigner(Identity);

impl OutgoingSigner {
    pub fn device(&self) -> DeviceId {
        self.0.device
    }

    pub fn signer<'a>(&'a self, store: &'a VaultStore) -> super::SyncSigner<'a> {
        store.signer_for(self.0.device, &self.0.signer)
    }
}

#[derive(Serialize, Deserialize)]
struct WireOutgoing {
    v: u64,
    ct: ByteBuf,
    base: ByteArray<32>,
    blobs: Vec<WireOutgoingBlob>,
    epoch: u64,
    nonce: ByteArray<NONCE_LEN>,
    device: ByteArray<ID_LEN>,
    entries: Vec<ByteBuf>,
    base_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_recovery: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
struct WireOutgoingBlob {
    blob: ByteBuf,
    device: ByteArray<ID_LEN>,
}

impl VaultStore {
    pub fn is_synced(&self) -> bool {
        !self.registry.is_local() && self.account.slots.contains_key(super::SYNC_SLOT)
    }

    pub fn revoke_device_synced(
        &mut self,
        device: DeviceId,
        credential: Unlock<'_>,
        rotation: Rotation<'_>,
    ) -> Result<(OutgoingRotation, RecoveryKey), VaultError> {
        let signer = match &credential {
            Unlock::RecoveryKey(key) => Some(*key),
            Unlock::Device(_) | Unlock::Password(_) => None,
        };
        let replacement = self.revoke_recovery_key(device, credential, &rotation)?;
        let outgoing = self.prepare_outgoing(
            &Rotation {
                recovery: RotationRecovery::Replace(&replacement),
                ..rotation
            },
            Some(device),
            signer,
        )?;
        Ok((outgoing, replacement))
    }

    pub fn rotate_keys_synced(
        &mut self,
        rotation: Rotation<'_>,
    ) -> Result<OutgoingRotation, VaultError> {
        self.prepare_outgoing(&rotation, None, None)
    }

    pub fn registry_devices(&self) -> Vec<DeviceId> {
        self.registry.active_devices().collect()
    }

    pub fn rotation_deliveries(&self) -> Result<Vec<Delivery>, VaultError> {
        let Some(bytes) = db::slot(&self.connection, ROTATION_BLOBS_SLOT)? else {
            return Ok(Vec::new());
        };
        let listed: Vec<ByteBuf> = decode_canonical(&bytes, MAX_OUTGOING_LEN)?;
        let sealed = db::registry(&self.connection)?
            .iter()
            .rev()
            .map(|entry| RegistryEntry::from_cbor(entry))
            .find_map(|entry| match entry {
                Ok(RegistryEntry {
                    kind: EntryKind::Epoch { sealed, .. },
                    ..
                }) => Some(Ok(sealed)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .transpose()?
            .unwrap_or_default();
        let mut deliveries = listed
            .into_iter()
            .map(|blob| {
                let hash = sha256(&blob);
                sealed
                    .iter()
                    .find(|(_, expected)| **expected == hash)
                    .map(|(device, _)| Delivery {
                        device: Some(*device),
                        blob: blob.into_vec(),
                    })
                    .ok_or(VaultError::Tampered)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(blob) = db::slot(&self.connection, RECOVERY_SLOT)? {
            deliveries.push(Delivery { device: None, blob });
        }
        Ok(deliveries)
    }

    pub fn clear_rotation_deliveries(&mut self) -> Result<(), VaultError> {
        self.apply(vec![Change::DeleteSlot(ROTATION_BLOBS_SLOT)])
    }

    pub(super) fn hold_synced_rotation(&mut self) -> Result<bool, VaultError> {
        if !self.is_synced() {
            return Ok(false);
        }
        if db::slot(&self.connection, OUTGOING_EPOCH_SLOT)?.is_some() {
            return Ok(true);
        }
        if self.rotation_pending()? {
            self.apply(vec![
                Change::DeleteSlot(PENDING_REVOKE_SLOT),
                Change::DeleteSlot(PENDING_EPOCH_SLOT),
            ])?;
        }
        Ok(false)
    }

    pub fn outgoing_rotation(&self) -> Result<Option<OutgoingRotation>, VaultError> {
        db::slot(&self.connection, OUTGOING_EPOCH_SLOT)?
            .map(|bytes| {
                let wire: WireOutgoing = decode_canonical(&bytes, MAX_OUTGOING_LEN)?;
                outgoing_view(&wire, self.pending_revoke()?)
            })
            .transpose()
    }

    pub fn cancel_rotation(&mut self) -> Result<(), VaultError> {
        if !self.is_synced() {
            return Err(VaultError::InvalidField);
        }
        self.apply(vec![
            Change::DeleteSlot(OUTGOING_EPOCH_SLOT),
            Change::DeleteSlot(PENDING_REVOKE_SLOT),
            Change::DeleteSlot(PENDING_EPOCH_SLOT),
        ])
    }

    pub fn cancel_superseded_rotation(
        &mut self,
        head: (u64, Hash),
        tail: &[Vec<u8>],
    ) -> Result<(), VaultError> {
        let fresh = self.outgoing_signer()?.0.device;
        let received = tail
            .iter()
            .map(|bytes| RegistryEntry::from_cbor(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        if received.iter().any(
            |entry| matches!(&entry.kind, EntryKind::AddDevice { device, .. } if *device == fresh),
        ) {
            return Err(VaultError::Tampered);
        }
        let mut registry = self.registry.clone();
        registry.receive(&received, &pinned_counters(&self.vaults))?;
        if registry.head() != head || registry.active(fresh).is_some() {
            return Err(VaultError::Tampered);
        }
        self.cancel_rotation()
    }

    pub fn outgoing_signer(&self) -> Result<OutgoingSigner, VaultError> {
        let bytes = db::slot(&self.connection, OUTGOING_EPOCH_SLOT)?.ok_or(VaultError::NotFound)?;
        let wire: WireOutgoing = decode_canonical(&bytes, MAX_OUTGOING_LEN)?;
        let (_, fresh) = self.open_outgoing(&wire)?;
        Ok(OutgoingSigner(fresh))
    }

    pub fn install_outgoing(
        &mut self,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
        receipt: &[u8],
    ) -> Result<(), VaultError> {
        self.install_outgoing_at(device_key, password, receipt, &[])
    }

    pub fn recovery_rotation_needs_password(&self) -> Result<bool, VaultError> {
        let Some(plan) = db::slot(&self.connection, PENDING_EPOCH_SLOT)? else {
            return Ok(false);
        };
        let plan = Plan::from_cbor(&plan)?;
        Ok(plan.reason == Reason::ReplaceRecoveryKey && self.has_master_password()?)
    }

    pub fn base_tail(&self) -> RegistryTail {
        RegistryTail(self.registry.clone())
    }

    pub fn outgoing_tail(&self) -> Result<RegistryTail, VaultError> {
        let wire = self.current_outgoing()?;
        let entries: Vec<Vec<u8>> = wire.entries.iter().map(|entry| entry.to_vec()).collect();
        Ok(RegistryTail(
            self.received_registry(&self.connection, &entries)?,
        ))
    }

    fn current_outgoing(&self) -> Result<WireOutgoing, VaultError> {
        let bytes = db::slot(&self.connection, OUTGOING_EPOCH_SLOT)?.ok_or(VaultError::NotFound)?;
        let wire: WireOutgoing = decode_canonical(&bytes, MAX_OUTGOING_LEN)?;
        if wire.v != FORMAT_VERSION
            || (wire.base_seq, wire.base.into_array()) != self.registry.head()
        {
            return Err(VaultError::Stale);
        }
        Ok(wire)
    }

    pub fn install_outgoing_at(
        &mut self,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
        receipt: &[u8],
        tail: &[Vec<u8>],
    ) -> Result<(), VaultError> {
        let wire = self.current_outgoing()?;
        let plan = Plan::from_cbor(
            &db::slot(&self.connection, PENDING_EPOCH_SLOT)?.ok_or(VaultError::NotFound)?,
        )?;
        if plan.epoch != wire.epoch {
            return Err(VaultError::Tampered);
        }
        if plan.new_password {
            let Some(RotationPassword::New(_, profile)) = password else {
                return Err(VaultError::PasswordChangeRequired);
            };
            if plan
                .password_profile
                .is_some_and(|expected| expected != profile)
            {
                return Err(VaultError::Downgrade);
            }
        }
        if self.recovery_rotation_needs_password()?
            && !matches!(password, Some(RotationPassword::Current(_)))
        {
            return Err(VaultError::CredentialRequired);
        }
        let seals = self.rotation_seals(&Rotation {
            recovery: RotationRecovery::None,
            device_key,
            password,
        })?;
        let (next, fresh) = self.open_outgoing(&wire)?;
        let entries: Vec<Vec<u8>> = wire.entries.iter().map(|entry| entry.to_vec()).collect();
        let registry = self.received_registry(&self.connection, &entries)?;
        if registry.epoch() != wire.epoch
            || registry.user_key_id() != Some(next.user_key_id())
            || registry.active(fresh.device) != Some(fresh.signer.verifying_key())
        {
            return Err(VaultError::Tampered);
        }
        let mut full_registry = registry.clone();
        if !tail.is_empty() {
            let received = tail
                .iter()
                .map(|bytes| RegistryEntry::from_cbor(bytes))
                .collect::<Result<Vec<_>, _>>()?;
            full_registry.receive(&received, &pinned_counters(&self.vaults))?;
            if full_registry.active(fresh.device) != Some(fresh.signer.verifying_key()) {
                return Err(VaultError::Tampered);
            }
        }
        let keyring = Keyring::open(
            &next,
            registry.account(),
            registry.epoch(),
            registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|_| VaultError::Tampered)?;
        check_account_keys(&registry, &keyring)?;
        let checkpoint = self
            .read_sync_checkpoint(self.sync_snapshot()?)?
            .adopt_registry_receipt(
                receipt,
                registry.head(),
                &full_registry,
                [self.device, fresh.device],
            )?;
        let password_reentry = seals.password_missing()
            && (self.account.password_reentry
                || db::slot(&self.connection, PASSWORD_SLOT)?.is_some());
        let recovery_public = keyring
            .recovery
            .as_ref()
            .map(|recovery| recovery.seal.clone());
        let recovery_displayed = self.recovery_displayed || recovery_public != self.recovery_public;
        let plan = EpochPlan {
            pending_recovery: wire.pending_recovery.map(ByteBuf::into_vec),
            next,
            fresh,
            registry,
            entries,
            keyring,
            blobs: wire
                .blobs
                .iter()
                .map(|blob| (DeviceId(blob.device.into_array()), blob.blob.to_vec()))
                .collect(),
            recovery_blob: wire.recovery.map(ByteBuf::into_vec),
            recovery_public,
            recovery_displayed,
            password_reentry,
            deliver: true,
        };
        self.finish_plan(&seals, plan, &checkpoint)
    }

    fn prepare_outgoing(
        &mut self,
        rotation: &Rotation<'_>,
        revoke: Option<DeviceId>,
        recovery_signer: Option<&RecoveryKey>,
    ) -> Result<OutgoingRotation, VaultError> {
        if !self.is_synced() || !self.pending.is_empty() {
            return Err(VaultError::InvalidField);
        }
        let replacement = match rotation.recovery {
            RotationRecovery::Replace(key) => Some(key),
            RotationRecovery::Entered(_) | RotationRecovery::None => None,
        };
        if self.rotation_pending()? || db::slot(&self.connection, OUTGOING_EPOCH_SLOT)?.is_some() {
            return Err(VaultError::RotationRequired);
        }
        let local = self.sync_snapshot()?;
        let synced = self.read_sync_checkpoint(local.clone())?;
        if synced
            .registry_receipt()
            .is_none_or(|receipt| receipt.registry != synced.registry_head())
            || synced.registry_head() != local.registry_head()
            || local
                .vault_ids()
                .any(|vault| synced.vault_head(vault) != local.vault_head(vault))
        {
            return Err(VaultError::Stale);
        }
        let seals = self.rotation_seals(rotation)?;
        let base = self.registry.head();
        self.prepare_rotation(
            &rotation.recovery,
            revoke,
            recovery_signer.is_some(),
            seals.new_password_profile(),
        )?;
        let built = self
            .build_epoch(&seals, recovery_signer, replacement)
            .and_then(|plan| {
                let slot = self.seal_outgoing(base, &plan)?;
                self.apply(vec![Change::Slot(OUTGOING_EPOCH_SLOT, slot)])
            });
        if let Err(error) = built {
            self.apply(vec![
                Change::DeleteSlot(PENDING_REVOKE_SLOT),
                Change::DeleteSlot(PENDING_EPOCH_SLOT),
            ])?;
            return Err(error);
        }
        self.outgoing_rotation()?.ok_or(VaultError::NotFound)
    }

    fn seal_outgoing(&self, base: (u64, Hash), plan: &EpochPlan) -> Result<Vec<u8>, VaultError> {
        let nonce = Nonce::generate()?;
        let epoch = plan.registry.epoch();
        let ct = encrypt_keys(
            &self.user_key.derive(Purpose::KeyWrap),
            &nonce,
            &self.outgoing_aad(epoch, plan.fresh.device),
            &[&plan.next, plan.fresh.signer.seed(), &plan.fresh.encryption],
        )?;
        Ok(encode(&WireOutgoing {
            v: FORMAT_VERSION,
            ct: ByteBuf::from(ct),
            base: ByteArray::new(base.1),
            blobs: plan
                .blobs
                .iter()
                .map(|(device, blob)| WireOutgoingBlob {
                    blob: ByteBuf::from(blob.clone()),
                    device: ByteArray::new(device.0),
                })
                .collect(),
            epoch,
            nonce: ByteArray::new(*nonce.as_bytes()),
            device: ByteArray::new(plan.fresh.device.0),
            entries: plan.entries.iter().cloned().map(ByteBuf::from).collect(),
            base_seq: base.0,
            recovery: plan.recovery_blob.clone().map(ByteBuf::from),
            pending_recovery: plan.pending_recovery.clone().map(ByteBuf::from),
        }))
    }

    fn open_outgoing(&self, wire: &WireOutgoing) -> Result<(SymmetricKey, Identity), VaultError> {
        let device = DeviceId(wire.device.into_array());
        let mut keys = decrypt_keys(
            &self.user_key.derive(Purpose::KeyWrap),
            &Nonce::from_bytes(wire.nonce.into_array()),
            &self.outgoing_aad(wire.epoch, device),
            &wire.ct,
            OUTGOING_KEYS,
        )?
        .into_iter();
        let (Some(next), Some(seed), Some(encryption)) = (keys.next(), keys.next(), keys.next())
        else {
            return Err(VaultError::InvalidField);
        };
        Ok((
            next,
            Identity {
                device,
                signer: SigningKey::from_seed(seed),
                encryption,
            },
        ))
    }

    fn outgoing_aad(&self, epoch: u64, device: DeviceId) -> Vec<u8> {
        WrapContext::OutgoingEpoch {
            store: self.store,
            account: self.registry.account(),
            epoch,
            device,
        }
        .aad()
    }
}

fn outgoing_view(
    wire: &WireOutgoing,
    revoking: Option<DeviceId>,
) -> Result<OutgoingRotation, VaultError> {
    if wire.v != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    let entries: Vec<Vec<u8>> = wire.entries.iter().map(|entry| entry.to_vec()).collect();
    let last = RegistryEntry::from_cbor(entries.last().ok_or(VaultError::InvalidField)?)?;
    let head = (last.seq, last.hash());
    if !matches!(last.kind, EntryKind::Epoch { .. }) || last.epoch != wire.epoch {
        return Err(VaultError::InvalidField);
    }
    Ok(OutgoingRotation {
        base: (wire.base_seq, wire.base.into_array()),
        head,
        entries,
        revoking,
    })
}
