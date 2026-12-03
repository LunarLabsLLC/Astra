use super::sync::stamp;
use super::*;
use astra_sync::{Client, MailboxKind, SyncErrorCode};
use astra_vault::{DeviceId, EpochKeys};

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncedDevice {
    pub device_id: String,
    pub this_device: bool,
    pub enrolled_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RotationStatus {
    Idle,
    Local,
    Unconfirmed { revoking_device_id: Option<String> },
    Delivering,
}

#[uniffi::export]
impl AstraStore {
    pub fn synced_devices(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Vec<SyncedDevice>, AstraError> {
        self.with_released(|session| {
            SyncLink::new(transport.as_ref(), &|| self.is_locked()).devices(&session.store)
        })
    }

    pub fn rotation_status(&self) -> Result<RotationStatus, AstraError> {
        self.with(|session| rotation_status(&session.store))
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
        self.with_released_write(|session| {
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
            let locked = || self.is_locked();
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

    pub fn continue_rotation(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        self.with_released_write(|session| {
            if !session.store.is_synced() {
                return Err(AstraError::NotAllowed);
            }
            let platform = key.as_ref().map(PlatformKey::new);
            let device_key = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let password = password
                .as_ref()
                .map(|password| RotationPassword::Current(password.bytes()));
            SyncLink::new(transport.as_ref(), &|| self.is_locked())
                .complete_rotation(&mut session.store, device_key, password)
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
        return Ok(RotationStatus::Unconfirmed {
            revoking_device_id: outgoing.revoking.map(|device| hex(&device.0)),
        });
    }
    if !store.rotation_deliveries()?.is_empty() {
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
        let client = Client::open(store)?;
        let request = client.devices(&store.sync_signer()?, stamp()?)?;
        let response = self.send((&request).into())?;
        let seen = client.accept_devices(&request, response.body_for(&[200])?)?;
        let this = store.device_id();
        Ok(store
            .registry_devices()
            .into_iter()
            .map(|device| {
                let seen = seen.devices.iter().find(|seen| seen.device == device);
                SyncedDevice {
                    device_id: hex(&device.0),
                    this_device: device == this,
                    enrolled_ms: seen.and_then(|seen| seen.added),
                    last_seen_ms: seen.and_then(|seen| seen.last_seen),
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
        store.revoke_device_synced(device, unlock, rotation)?;
        self.complete_rotation(store, device_key, password)
            .map(|_| ())
    }

    pub fn complete_rotation(
        &self,
        store: &mut VaultStore,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
    ) -> Result<bool, AstraError> {
        if store.outgoing_rotation()?.is_some() {
            self.install_outgoing(store, device_key, password)?;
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
    ) -> Result<(), AstraError> {
        let outgoing = store.outgoing_rotation()?.ok_or(AstraError::NotFound)?;
        let client = Client::open(store)?;
        let request = client.append_rotation(&store.sync_signer()?, &outgoing, stamp()?)?;
        let response = self.send((&request).into())?;
        let receipt = match (response.status, response.error_code()) {
            (200 | 201, _) => {
                client.accept_rotation_append(&request, response.body_for(&[200, 201])?)?
            }
            (401, Some(SyncErrorCode::DeviceRevoked)) => {
                let fresh = store.outgoing_signer()?;
                let request =
                    client.rotation_heads(&fresh.signer(store), fresh.device(), stamp()?)?;
                let response = self.send((&request).into())?;
                if response.status == 401 {
                    store.cancel_rotation()?;
                    return Err(AstraError::DeviceRevoked);
                }
                let receipt = client.accept_rotation_heads(
                    &request,
                    fresh.device(),
                    response.body_for(&[200])?,
                )?;
                if receipt.registry != outgoing.head {
                    return Err(AstraError::SyncHeadMoved);
                }
                receipt.to_cbor()
            }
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
                store.cancel_rotation()?;
                return Err(match code {
                    SyncErrorCode::RekeyPending => AstraError::RekeyPending,
                    _ => AstraError::SyncHeadMoved,
                });
            }
            (status, _) => return Err(AstraError::SyncHttp { status }),
        };
        Ok(store.install_outgoing(device_key, password, &receipt)?)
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
}
