use super::sync::stamp;
use super::*;
use std::collections::BTreeMap;

use astra_sync::{
    Client, DeviceSeen, MailboxKind, SyncErrorCode, VaultPin, append_vault_heads_digest,
};
use astra_vault::{DeviceId, EpochKeys, device_label_epoch};

const ROTATION_ATTEMPTS: usize = 3;

type Prepare<'a> = &'a mut dyn FnMut(&mut VaultStore) -> Result<(), AstraError>;
type Landed = (Vec<u8>, Vec<Vec<u8>>);

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceLabel {
    pub name: String,
    pub platform: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncedDevice {
    pub device_id: String,
    pub this_device: bool,
    pub enrolled_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub label: Option<DeviceLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RotationStatus {
    Idle,
    Local,
    Unconfirmed { revoking_device_id: Option<String> },
    Delivering,
    ReplacingPassword { profile: PasswordProfile },
}

#[uniffi::export]
impl AstraStore {
    pub fn synced_devices(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Vec<SyncedDevice>, AstraError> {
        self.with_sync(|session| {
            let epoch = session.epoch;
            SyncLink::new(transport.as_ref(), &|| self.is_cancelled(epoch)).devices(&session.store)
        })
    }

    pub fn set_device_label(
        &self,
        label: DeviceLabel,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        let label = astra_vault::DeviceLabel::new(&label.name, &label.platform)?;
        self.with_sync(|session| {
            let epoch = session.epoch;
            SyncLink::new(transport.as_ref(), &|| self.is_cancelled(epoch))
                .set_label(&session.store, &label)
        })
    }

    pub fn rotation_status(&self) -> Result<RotationStatus, AstraError> {
        self.with_read(
            |store, _| rotation_status(store),
            |snapshot| snapshot.rotation_status.clone(),
        )
    }

    pub fn revoke_synced_device(
        &self,
        device_id: String,
        credential: Credential,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        recovery_key: Option<SecretBytes>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        let device = id(&device_id).map(DeviceId)?;
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            if !session.store.is_synced() {
                return Err(AstraError::NotAllowed);
            }
            require_hardware(session, &credential)?;
            let entered = recovery_key.as_ref().map(recovery).transpose()?;
            let platform = key.as_ref().map(PlatformKey::new);
            let extra = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let password = password
                .as_ref()
                .map(|password| RotationPassword::Current(password.bytes()));
            let store = &mut session.store;
            let locked = || self.is_cancelled(epoch);
            let link = SyncLink::new(transport.as_ref(), &locked);
            with_credential(credential, |unlock| {
                let (device_key, typed) = match &unlock {
                    Unlock::Device(key) => (Some(*key), None),
                    Unlock::RecoveryKey(recovery_key) => (extra, Some(*recovery_key)),
                    Unlock::Password(_) => (extra, None),
                };
                let recovery = match typed.or(entered.as_ref()) {
                    Some(recovery_key) => RotationRecovery::Entered(recovery_key),
                    None => RotationRecovery::None,
                };
                link.revoke(
                    store,
                    device,
                    unlock,
                    Rotation {
                        recovery,
                        device_key,
                        password,
                    },
                )
            })
            .map(|_| ())
            .map_err(
                |error| match platform.as_ref().and_then(PlatformKey::failure) {
                    Some(reason) => AstraError::DeviceKey { reason },
                    None => error,
                },
            )
        })
    }

    pub fn cancel_recovery_key_replacement(&self) -> Result<(), AstraError> {
        self.with(|session| {
            session.pending_recovery_key = None;
            Ok(())
        })
    }

    pub fn confirm_recovery_key_synced(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            if !session.store.is_synced() {
                return Err(AstraError::NotAllowed);
            }
            if session.store.has_master_password()? && password.is_none() {
                return Err(AstraError::CredentialTooWeak);
            }
            let recovery_key = session
                .pending_recovery_key
                .take()
                .ok_or(AstraError::NoPendingRecoveryKey)?;
            let platform = key.as_ref().map(PlatformKey::new);
            let device_key = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let password = password
                .as_ref()
                .map(|password| RotationPassword::Current(password.bytes()));
            let store = &mut session.store;
            let locked = || self.is_cancelled(epoch);
            let link = SyncLink::new(transport.as_ref(), &locked);
            let prepared = link.stage_credential_rotation(
                store,
                Rotation {
                    recovery: RotationRecovery::Replace(&recovery_key),
                    device_key,
                    password,
                },
            );
            if let Err(error) = prepared {
                session.pending_recovery_key = Some(recovery_key);
                return Err(device_failure(platform.as_ref(), error));
            }
            session.new_recovery_key = None;
            let mut prepare = |store: &mut VaultStore| {
                store.rotate_keys_synced(Rotation {
                    recovery: RotationRecovery::Replace(&recovery_key),
                    device_key,
                    password,
                })?;
                Ok(())
            };
            link.complete_rotation(store, device_key, password, Some(&mut prepare))
                .map(|_| ())
                .map_err(|error| device_failure(platform.as_ref(), error))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_master_password_synced(
        &self,
        credential: Credential,
        password: SecretBytes,
        profile: PasswordProfile,
        may_have_leaked: bool,
        recovery_key: Option<SecretBytes>,
        key: Option<DeviceKey>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        if !may_have_leaked {
            return self.set_master_password(
                credential,
                password,
                profile,
                false,
                recovery_key,
                key,
            );
        }
        if astra_vault::password_strength(password.bytes()) == astra_vault::PasswordStrength::Weak {
            return Err(AstraError::PasswordTooWeak);
        }
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            if !session.store.is_synced() {
                return Err(AstraError::NotAllowed);
            }
            require_hardware(session, &credential)?;
            let entered = recovery_key.as_ref().map(recovery).transpose()?;
            let platform = key.as_ref().map(PlatformKey::new);
            let extra = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let new_password = RotationPassword::New(password.bytes(), argon2(profile));
            let store = &mut session.store;
            let locked = || self.is_cancelled(epoch);
            let link = SyncLink::new(transport.as_ref(), &locked);
            let mut client = Client::open(store)?;
            link.run_sync(store, &mut client, None)?;
            with_credential(credential, |unlock| {
                let (device_key, typed) = match &unlock {
                    Unlock::Device(key) => (Some(*key), None),
                    Unlock::RecoveryKey(recovery_key) => (extra, Some(*recovery_key)),
                    Unlock::Password(_) => (extra, None),
                };
                store.reauthenticate(unlock)?;
                let rotation = Rotation {
                    recovery: match typed.or(entered.as_ref()) {
                        Some(recovery_key) => RotationRecovery::Entered(recovery_key),
                        None => RotationRecovery::None,
                    },
                    device_key,
                    password: Some(new_password),
                };
                store.rotate_keys_synced(rotation)?;
                let mut prepare = |store: &mut VaultStore| {
                    store.rotate_keys_synced(rotation)?;
                    Ok(())
                };
                link.complete_rotation(store, device_key, Some(new_password), Some(&mut prepare))
            })
            .map(|_| ())
            .map_err(|error| match error {
                AstraError::DeviceKey { .. } => error,
                error => device_failure(platform.as_ref(), error),
            })
        })
    }

    pub fn continue_rotation(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        new_password_profile: Option<PasswordProfile>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            if !session.store.is_synced() {
                return Err(AstraError::NotAllowed);
            }
            if new_password_profile.is_some()
                && session.store.rotation_password_profile()?.is_none()
            {
                return Err(AstraError::NotAllowed);
            }
            let platform = key.as_ref().map(PlatformKey::new);
            let device_key = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let password = password
                .as_ref()
                .map(|password| match new_password_profile {
                    Some(profile) => RotationPassword::New(password.bytes(), argon2(profile)),
                    None => RotationPassword::Current(password.bytes()),
                });
            SyncLink::new(transport.as_ref(), &|| self.is_cancelled(epoch))
                .complete_rotation(&mut session.store, device_key, password, None)
                .map(|_| ())
                .map_err(
                    |error| match platform.as_ref().and_then(PlatformKey::failure) {
                        Some(reason) => AstraError::DeviceKey { reason },
                        None => error,
                    },
                )
        })
    }
}

pub fn rotation_status(store: &VaultStore) -> Result<RotationStatus, AstraError> {
    if let Some(outgoing) = store.outgoing_rotation()? {
        if let Some(profile) = store.rotation_password_profile()? {
            return Ok(RotationStatus::ReplacingPassword {
                profile: match profile {
                    Argon2Profile::Standard => PasswordProfile::Standard,
                    Argon2Profile::Constrained => PasswordProfile::Constrained,
                },
            });
        }
        return Ok(RotationStatus::Unconfirmed {
            revoking_device_id: outgoing.revoking.map(|device| hex(&device.0)),
        });
    }
    if !store.rotation_deliveries()?.is_empty() || store.rekey_unsent()? {
        return Ok(RotationStatus::Delivering);
    }
    if store.rotation_pending()? {
        return Ok(RotationStatus::Local);
    }
    Ok(RotationStatus::Idle)
}

impl SyncLink<'_> {
    pub fn devices(&self, store: &VaultStore) -> Result<Vec<SyncedDevice>, AstraError> {
        if !store.is_synced() {
            return Err(AstraError::NotAllowed);
        }
        let seen = self.seen_devices(store)?;
        let this = store.device_id();
        Ok(store
            .registry_devices()
            .into_iter()
            .map(|device| {
                let seen = seen.iter().find(|seen| seen.device == device);
                SyncedDevice {
                    device_id: hex(&device.0),
                    this_device: device == this,
                    enrolled_ms: seen.and_then(|seen| seen.added),
                    last_seen_ms: seen.and_then(|seen| seen.last_seen),
                    label: seen
                        .and_then(|seen| seen.label.as_deref())
                        .and_then(|blob| store.open_device_label(device, blob).ok())
                        .map(|label| DeviceLabel {
                            name: label.name,
                            platform: label.platform,
                        }),
                }
            })
            .collect())
    }

    pub fn revoke(
        &self,
        store: &mut VaultStore,
        device: DeviceId,
        unlock: Unlock<'_>,
        rotation: Rotation<'_>,
    ) -> Result<(), AstraError> {
        if !store.is_synced() {
            return Err(AstraError::NotAllowed);
        }
        let mut client = Client::open(store)?;
        self.run_sync(store, &mut client, None)?;
        let (device_key, password) = (rotation.device_key, rotation.password);
        let again = || match &unlock {
            Unlock::Device(key) => Unlock::Device(*key),
            Unlock::RecoveryKey(key) => Unlock::RecoveryKey(key),
            Unlock::Password(bytes) => Unlock::Password(bytes),
        };
        store.revoke_device_synced(device, again(), rotation)?;
        self.complete_rotation(
            store,
            device_key,
            password,
            Some(&mut |store: &mut VaultStore| {
                store.revoke_device_synced(device, again(), rotation)?;
                Ok(())
            }),
        )?;
        Ok(())
    }

    pub fn set_label(
        &self,
        store: &VaultStore,
        label: &astra_vault::DeviceLabel,
    ) -> Result<(), AstraError> {
        if !store.is_synced() {
            return Err(AstraError::NotAllowed);
        }
        self.upload_label(store, store.device_id(), label)
    }

    pub fn stage_credential_rotation(
        &self,
        store: &mut VaultStore,
        rotation: Rotation<'_>,
    ) -> Result<(), AstraError> {
        let mut client = Client::open(store)?;
        self.run_sync(store, &mut client, None)?;
        store.rotate_keys_synced(rotation)?;
        Ok(())
    }

    pub fn complete_rotation(
        &self,
        store: &mut VaultStore,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
        prepare: Option<Prepare<'_>>,
    ) -> Result<bool, AstraError> {
        let before = (store.device_id(), store.epoch());
        let labels = self.readable_labels(store).unwrap_or_default();
        let adopted = self.rotate_through_server(store, device_key, password, prepare)?;
        if before != (store.device_id(), store.epoch()) {
            let _ = self.carry_labels(store, before.0, &labels);
        }
        Ok(adopted)
    }

    fn rotate_through_server(
        &self,
        store: &mut VaultStore,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
        mut prepare: Option<Prepare<'_>>,
    ) -> Result<bool, AstraError> {
        if store.outgoing_rotation()?.is_some() {
            if let Some(expected) = store.rotation_password_profile()? {
                let Some(RotationPassword::New(bytes, profile)) = password else {
                    return Err(AstraError::NewPasswordRequired);
                };
                if profile != expected {
                    return Err(AstraError::NotAllowed);
                }
                store.validate_new_rotation_password(bytes)?;
            }
            if store.recovery_rotation_needs_password()?
                && !matches!(password, Some(RotationPassword::Current(_)))
            {
                return Err(AstraError::CredentialTooWeak);
            }
            let mut attempts = 1;
            while !self.install_outgoing(store, device_key, password)? {
                let Some(prepare) = prepare.as_deref_mut() else {
                    return Err(AstraError::SyncHeadMoved);
                };
                if attempts == ROTATION_ATTEMPTS {
                    return Err(AstraError::SyncHeadMoved);
                }
                attempts += 1;
                let mut client = Client::open(store)?;
                self.run_sync(store, &mut client, None)?;
                prepare(store)?;
            }
        }
        self.deliver_rotation(store)?;
        let mut client = Client::open(store)?;
        match self.run_sync(store, &mut client, None) {
            Err(AstraError::KeyUpdateRequired) => {
                let blob = self
                    .read_mailbox(store, &client, false)?
                    .ok_or(AstraError::RekeyPending)?;
                let recovery_blob = self.read_mailbox(store, &client, true)?;
                let keys = EpochKeys {
                    blob: &blob,
                    recovery_blob: recovery_blob.as_deref(),
                    device_key,
                    password,
                };
                let mut client = Client::open(store)?;
                self.run_sync(store, &mut client, Some(&keys))
                    .map(|()| true)
            }
            result => result.map(|()| false),
        }
    }

    fn install_outgoing(
        &self,
        store: &mut VaultStore,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
    ) -> Result<bool, AstraError> {
        let outgoing = store.outgoing_rotation()?.ok_or(AstraError::NotFound)?;
        let client = Client::open(store)?;
        let request = client.append_rotation(&store.sync_signer()?, &outgoing, stamp()?)?;
        let response = self.send((&request).into())?;
        let (receipt, tail) = match (response.status, response.error_code()) {
            (200 | 201, _) => (
                client.accept_rotation_append(&request, response.body_for(&[200, 201])?)?,
                Vec::new(),
            ),
            (401, Some(SyncErrorCode::DeviceRevoked)) => self
                .landed_rotation(store, &client, &outgoing, AstraError::DeviceRevoked, false)?
                .ok_or(AstraError::DeviceRevoked)?,
            (408 | 429 | 500..=599, _) => {
                return Err(AstraError::SyncHttp {
                    status: response.status,
                });
            }
            (
                400..=499,
                Some(
                    code @ (SyncErrorCode::HeadMoved
                    | SyncErrorCode::RekeyPending
                    | SyncErrorCode::Conflict
                    | SyncErrorCode::InvalidRequest),
                ),
            ) => {
                let refused = match code {
                    SyncErrorCode::RekeyPending => AstraError::RekeyPending,
                    _ => AstraError::SyncHeadMoved,
                };
                let moved = code == SyncErrorCode::HeadMoved;
                match self.landed_rotation(store, &client, &outgoing, refused, moved)? {
                    Some(landed) => landed,
                    None => return Ok(false),
                }
            }
            (status, _) => return Err(AstraError::SyncHttp { status }),
        };
        store.install_outgoing_at(device_key, password, &receipt, &tail)?;
        Ok(true)
    }

    fn landed_rotation(
        &self,
        store: &mut VaultStore,
        client: &Client,
        outgoing: &astra_vault::OutgoingRotation,
        refused: AstraError,
        moved: bool,
    ) -> Result<Option<Landed>, AstraError> {
        let fresh = store.outgoing_signer()?;
        let request = client.rotation_heads(&fresh.signer(store), fresh.device(), stamp()?)?;
        let response = self.send((&request).into())?;
        if response.status != 401 {
            let receipt = client.accept_rotation_heads(
                &request,
                fresh.device(),
                response.body_for(&[200])?,
            )?;
            if receipt.registry.0 < outgoing.head.0
                || (receipt.registry.0 == outgoing.head.0 && receipt.registry.1 != outgoing.head.1)
            {
                return Err(AstraError::SyncIntegrity);
            }
            let tail = self.registry_tail(
                client,
                &fresh.signer(store),
                fresh.device(),
                &receipt,
                (outgoing.head.0, store.outgoing_tail()?),
            )?;
            return Ok(Some((receipt.to_cbor(), tail)));
        }
        let device = store.device_id();
        let request = client.rotation_heads(&store.sync_signer()?, device, stamp()?)?;
        let response = self.send((&request).into())?;
        if response.status == 401 {
            return Err(AstraError::DeviceRevoked);
        }
        let receipt = client.accept_rotation_heads(&request, device, response.body_for(&[200])?)?;
        if receipt.registry == outgoing.head
            || receipt.registry.0 < outgoing.base.0
            || (receipt.registry.0 == outgoing.base.0 && receipt.registry.1 != outgoing.base.1)
        {
            return Err(AstraError::SyncIntegrity);
        }
        if receipt.registry.0 > outgoing.base.0 {
            let tail = self.registry_tail(
                client,
                &store.sync_signer()?,
                device,
                &receipt,
                (outgoing.base.0, store.base_tail()),
            )?;
            store
                .cancel_superseded_rotation(receipt.registry, &tail)
                .map_err(|_| AstraError::SyncIntegrity)?;
        } else if moved {
            let account = client.state().account();
            let served: Vec<VaultPin> = receipt
                .vaults
                .iter()
                .map(|head| VaultPin {
                    vault: head.vault,
                    seq: head.seq,
                    hash: head.hash,
                })
                .collect();
            if append_vault_heads_digest(account, &served)
                != append_vault_heads_digest(account, &client.vault_pins())
            {
                store.cancel_rotation()?;
                return Ok(None);
            }
        }
        Err(refused)
    }

    fn registry_tail(
        &self,
        client: &Client,
        signer: &astra_vault::SyncSigner<'_>,
        device: astra_vault::DeviceId,
        receipt: &astra_sync::ServerReceipt,
        (from, mut verified): (u64, astra_vault::RegistryTail),
    ) -> Result<Vec<Vec<u8>>, AstraError> {
        let mut tail = Vec::new();
        let mut after = from;
        while after < receipt.registry.0 {
            let request = client.rotation_registry(signer, device, after, stamp()?)?;
            let response = self.send((&request).into())?;
            let entries = client.accept_rotation_registry(
                &request,
                device,
                receipt,
                response.body_for(&[200])?,
            )?;
            let remaining = usize::try_from(receipt.registry.0 - after).unwrap_or(usize::MAX);
            let take = entries.len().min(remaining);
            if take == 0 {
                return Err(AstraError::SyncIntegrity);
            }
            let page = &entries[..take];
            verified
                .receive(page)
                .map_err(|_| AstraError::SyncIntegrity)?;
            tail.extend_from_slice(page);
            after += take as u64;
        }
        Ok(tail)
    }

    fn deliver_rotation(&self, store: &mut VaultStore) -> Result<(), AstraError> {
        let deliveries = store.rotation_deliveries()?;
        if deliveries.is_empty() {
            return Ok(());
        }
        {
            let client = Client::open(store)?;
            let signer = store.sync_signer()?;
            for delivery in deliveries {
                let kind = match delivery.device {
                    Some(device) => MailboxKind::Rotation { device },
                    None => MailboxKind::Recovery,
                };
                let request = client.rotation_mailbox(&signer, kind, delivery.blob, stamp()?)?;
                let response = self.send((&request).into())?;
                if response.status != 409 {
                    response.body_for(&[200, 201, 204])?;
                }
            }
        }
        Ok(store.clear_rotation_deliveries()?)
    }

    fn read_mailbox(
        &self,
        store: &VaultStore,
        client: &Client,
        recovery: bool,
    ) -> Result<Option<Vec<u8>>, AstraError> {
        let request = client.read_rotation_mailbox(&store.sync_signer()?, recovery, stamp()?)?;
        let response = self.send((&request).into())?;
        if response.status == 404 {
            return Ok(None);
        }
        Ok(Some(client.accept_mailbox_read(
            &request,
            response.body_for(&[200])?,
        )?))
    }

    fn seen_devices(&self, store: &VaultStore) -> Result<Vec<DeviceSeen>, AstraError> {
        let client = Client::open(store)?;
        let signer = store.sync_signer()?;
        let mut request = client.devices(&signer, stamp()?)?;
        let mut response = self.send((&request).into())?;
        if response.status == 400 {
            response.body_for(&[400])?;
            request = client.devices_without_labels(&signer, stamp()?)?;
            response = self.send((&request).into())?;
        }
        Ok(client
            .accept_devices(&request, response.body_for(&[200])?)?
            .devices)
    }

    fn upload_label(
        &self,
        store: &VaultStore,
        device: DeviceId,
        label: &astra_vault::DeviceLabel,
    ) -> Result<(), AstraError> {
        let (epoch, blob) = store.seal_device_label(device, label)?;
        let client = Client::open(store)?;
        let request =
            client.set_device_label(&store.sync_signer()?, device, epoch, blob, stamp()?)?;
        let response = self.send((&request).into())?;
        if response.status == 409 && response.error_code() == Some(SyncErrorCode::Conflict) {
            return Err(AstraError::KeyUpdateRequired);
        }
        response.body_for(&[200, 204])?;
        Ok(())
    }

    fn readable_labels(
        &self,
        store: &VaultStore,
    ) -> Result<BTreeMap<DeviceId, astra_vault::DeviceLabel>, AstraError> {
        Ok(self
            .seen_devices(store)?
            .into_iter()
            .filter_map(|seen| {
                let label = store.open_device_label(seen.device, seen.label.as_deref()?);
                Some((seen.device, label.ok()?))
            })
            .collect())
    }

    fn carry_labels(
        &self,
        store: &VaultStore,
        previous: DeviceId,
        labels: &BTreeMap<DeviceId, astra_vault::DeviceLabel>,
    ) -> Result<(), AstraError> {
        let this = store.device_id();
        let epoch = store.epoch();
        for seen in self.seen_devices(store)? {
            let current = seen
                .label
                .as_deref()
                .and_then(|blob| device_label_epoch(blob).ok())
                .is_some_and(|labelled| labelled >= epoch);
            let source = if seen.device == this {
                previous
            } else {
                seen.device
            };
            if let (false, Some(label)) = (current, labels.get(&source)) {
                self.upload_label(store, seen.device, label)?;
            }
        }
        Ok(())
    }
}

fn device_failure(platform: Option<&PlatformKey>, error: AstraError) -> AstraError {
    match platform.and_then(PlatformKey::failure) {
        Some(reason) => AstraError::DeviceKey { reason },
        None => error,
    }
}
