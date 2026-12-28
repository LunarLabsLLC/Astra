use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use astra_ffi::{
    AnchorError, AnchorPoint, AstraError, AstraStore, DeviceKeyError, NewProtection, PairingOffer,
    PasswordProfile, ProtectionLevel, RotationStatus, SecretBytes, SyncLink, SyncMethod,
    SyncRequest, SyncResponse, SyncTransport, SyncTransportError, SyncedDevice, WrappingKey,
    pairing_accept, pairing_offer, rotation_status,
};
use astra_sync::{
    Client, MAX_COMMIT_REQUEST_LEN, MAX_INVITE_LEN, PairingQr, RequestStamp, ServerInfo, SyncError,
    SyncErrorBody, SyncErrorCode, WIRE_VERSION, sync_address, sync_identity, validate_htu,
    validate_server_url,
};
use astra_vault::DeviceId;
use data_encoding::BASE64URL_NOPAD;
use qrcode::{Color, EcLevel, QrCode};
use serde::Serialize;

use super::*;

pub(super) mod cloud;

pub(super) struct Transport<'a> {
    client: reqwest::blocking::Client,
    valid: Box<dyn Fn() -> bool + Send + Sync + 'a>,
    received: Box<dyn Fn() + Send + Sync + 'a>,
}

impl<'a> Transport<'a> {
    fn new(
        valid: impl Fn() -> bool + Send + Sync + 'a,
        received: impl Fn() + Send + Sync + 'a,
    ) -> Outcome<Self> {
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| UiError::SyncOffline)?;
        Ok(Self {
            client,
            valid: Box::new(valid),
            received: Box::new(received),
        })
    }

    fn request(&self, mut request: SyncRequest) -> Outcome<SyncResponse> {
        request.url = sync_address(request.url);
        if !(self.valid)() {
            return Err(UiError::Locked);
        }
        let response = self.send(request).map_err(|_| UiError::SyncOffline)?;
        if !(self.valid)() {
            return Err(UiError::Locked);
        }
        Ok(response)
    }

    fn link<T>(&self, run: impl FnOnce(&SyncLink<'_>) -> T) -> T {
        let locked = || !(self.valid)();
        run(&SyncLink::new(self, &locked))
    }
}

impl SyncTransport for Transport<'_> {
    fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
        let failed = SyncTransportError::Failed;
        if !(self.valid)() {
            return Err(failed);
        }
        validate_htu(&request.url).map_err(|_| failed)?;
        let url = reqwest::Url::parse(&request.url).map_err(|_| failed)?;
        let path = request.url[8..]
            .split_once('/')
            .map(|(_, rest)| rest)
            .ok_or(failed)?;
        if url.path().strip_prefix('/') != Some(path.split('?').next().ok_or(failed)?)
            || url.query() != path.split_once('?').map(|(_, query)| query)
        {
            return Err(failed);
        }
        let mut builder = match request.method {
            SyncMethod::Get => self.client.get(url),
            SyncMethod::Post => self
                .client
                .post(url)
                .header("Content-Type", "application/cbor")
                .body(request.body),
            SyncMethod::Delete => self.client.delete(url),
        };
        builder = builder.header("Accept", "application/cbor");
        if let Some(proof) = request.proof {
            let mut value = reqwest::header::HeaderValue::from_str(&proof).map_err(|_| failed)?;
            value.set_sensitive(true);
            builder = builder.header("Astra-Proof", value);
        }
        let mailbox = request.mailbox_read_secret.is_some();
        if let Some(secret) = request.mailbox_read_secret {
            let secret = lower_secret(secret);
            let mut authorization = Zeroizing::new(String::from("Bearer "));
            authorization.push_str(&Zeroizing::new(BASE64URL_NOPAD.encode(&secret)));
            let mut value =
                reqwest::header::HeaderValue::from_str(&authorization).map_err(|_| failed)?;
            value.set_sensitive(true);
            builder = builder.header(reqwest::header::AUTHORIZATION, value);
        }
        let response = builder.send().map_err(|_| failed)?;
        let status = response.status().as_u16();
        if mailbox && status == 200 && (self.valid)() {
            (self.received)();
        }
        let mut body = Vec::new();
        response
            .take((MAX_COMMIT_REQUEST_LEN + 1) as u64)
            .read_to_end(&mut body)
            .map_err(|_| failed)?;
        if body.len() > MAX_COMMIT_REQUEST_LEN || !(self.valid)() {
            return Err(failed);
        }
        Ok(SyncResponse { status, body })
    }
}

fn lower_secret(secret: SecretBytes) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(<SecretBytes as uniffi::CustomType<astra_ffi::UniFfiTag>>::lower(secret))
}

pub(super) struct Pairing {
    id: u64,
    offer: Arc<PairingOffer>,
    destination: OnceLock<Arc<AstraStore>>,
    cancelled: AtomicBool,
    expires: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingView {
    id: u64,
    width: usize,
    modules: Vec<bool>,
    expires_ms: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncView {
    pub account_id: Option<String>,
    server: Option<String>,
    pub registered: bool,
    ready: bool,
    blocked: Option<UiError>,
    pub stopped: bool,
    vaults: Vec<SyncVault>,
    rotation: RotationView,
    revoked: bool,
    keys_updated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
enum RotationView {
    Idle,
    Pending {
        revoking: Option<String>,
    },
    ReplacingPassword {
        #[serde(skip)]
        profile: astra_crypto::Argon2Profile,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    id: String,
    this_device: bool,
    enrolled_ms: Option<u64>,
    last_seen_ms: Option<u64>,
    name: Option<String>,
    platform: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncVault {
    name: String,
    last_synced_ms: Option<u64>,
}

impl Desktop {
    pub fn pairing_start(&self, server: String) -> Outcome<PairingView> {
        validate_server_url(&server).map_err(|_| UiError::SyncAddress)?;
        {
            let active = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
            if self.vault_path.exists() {
                return Err(UiError::Exists);
            }
            if active.is_some() {
                return Err(UiError::SyncBusy);
            }
        }
        let offer =
            pairing_offer(server, Arc::new(Transport::new(|| true, || {})?)).map_err(sync_error)?;
        let bytes = lower_secret(offer.qr().map_err(sync_error)?);
        let expires = PairingQr::from_cbor(&bytes)
            .map_err(|_| UiError::Internal)?
            .expiry();
        let payload = Zeroizing::new(BASE64URL_NOPAD.encode(&bytes));
        let qr = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M)
            .map_err(|_| UiError::SyncAddress)?;
        let mut active = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
        if self.vault_path.exists() {
            return Err(UiError::Exists);
        }
        if active.is_some() {
            return Err(UiError::SyncBusy);
        }
        let id = self.pairing_ids.fetch_add(1, Ordering::SeqCst);
        let view = PairingView {
            id,
            width: qr.width(),
            modules: qr
                .into_colors()
                .into_iter()
                .map(|color| color == Color::Dark)
                .collect(),
            expires_ms: expires,
        };
        *active = Some(Arc::new(Pairing {
            id,
            offer,
            destination: OnceLock::new(),
            cancelled: AtomicBool::new(false),
            expires,
        }));
        Ok(view)
    }

    pub fn pairing_code(&self, id: u64) -> Outcome<Option<String>> {
        let pairing = self
            .pairing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|pairing| pairing.id == id)
            .cloned()
            .ok_or(UiError::Locked)?;
        if pairing.cancelled.load(Ordering::SeqCst) {
            return Err(UiError::Locked);
        }
        let offer = pairing.offer.clone();
        let transport = Arc::new(Transport::new(
            move || !pairing.cancelled.load(Ordering::SeqCst),
            || {},
        )?);
        offer.pairing_code(transport).map_err(sync_error)
    }

    pub fn pairing_cancel(&self, id: Option<u64>) {
        let mut active = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
        if active
            .as_ref()
            .is_some_and(|pairing| id.is_none_or(|id| id == pairing.id))
            && let Some(pairing) = active.take()
        {
            pairing.cancelled.store(true, Ordering::SeqCst);
            if let Some(destination) = pairing.destination.get() {
                destination.lock();
            }
        }
    }

    pub fn pairing_receive(
        &self,
        id: u64,
        code: String,
        password: Option<Zeroizing<String>>,
        progress: impl Fn(&'static str) + Send + Sync + Clone + 'static,
    ) -> Outcome<Protection> {
        let _creating = self.creating.try_lock().map_err(|_| UiError::SyncBusy)?;
        let pairing = self
            .pairing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|pairing| pairing.id == id)
            .cloned()
            .ok_or(UiError::PairingExpired)?;
        let epoch = self.locks.load(Ordering::SeqCst);
        if self.vault_path.exists() {
            return Err(UiError::Exists);
        }
        if password
            .as_ref()
            .is_some_and(|password| Self::password_strength(password) == PasswordStrength::Weak)
        {
            return Err(UiError::WeakPassword);
        }
        let anchor = self.anchor()?;
        if anchor.is_none() && password.is_none() {
            return Err(UiError::PasswordRequired);
        }
        let parent = self.vault_path.parent().ok_or(UiError::Storage)?;
        create_private_dir(parent)?;
        let stage = tempfile::Builder::new()
            .prefix(".astra-pairing-")
            .tempdir_in(parent)
            .map_err(|_| UiError::Storage)?;
        let staged_path = stage.path().join("vault.sqlite");
        let destination = AstraStore::new(staged_path.to_str().ok_or(UiError::Storage)?.to_owned());
        if anchor.is_some() {
            destination
                .bind_anchor(Arc::new(KeystoreAnchor(self.keystore.clone())))
                .map_err(sync_error)?;
        }
        pairing
            .destination
            .set(destination.clone())
            .map_err(|_| UiError::SyncBusy)?;
        let received = Arc::new(AtomicBool::new(false));
        let transport = Arc::new(Transport::new(
            {
                let pairing = pairing.clone();
                move || !pairing.cancelled.load(Ordering::SeqCst)
            },
            {
                let received = received.clone();
                let progress = progress.clone();
                move || {
                    received.store(true, Ordering::SeqCst);
                    progress("receiving");
                }
            },
        )?);
        let binding = if anchor.is_some() {
            Some(new_binding()?)
        } else {
            None
        };
        let key = binding.as_ref().map(|binding| {
            Arc::new(PairingKey {
                keystore: self.keystore.clone(),
                binding: binding.clone(),
                key: Mutex::new(None),
            })
        });
        let result = (|| {
            let mut head_retries = 0u8;
            loop {
                if pairing.cancelled.load(Ordering::SeqCst) {
                    return Err(UiError::Locked);
                }
                if unix_now().saturating_mul(1000) >= pairing.expires {
                    return Err(UiError::PairingExpired);
                }
                let protection = match (&key, &password) {
                    (Some(key), _) => NewProtection::Device {
                        key: astra_ffi::DeviceKey::Wrapping { key: key.clone() },
                    },
                    (None, Some(password)) => NewProtection::Password {
                        password: password.as_bytes().to_vec().into(),
                        profile: PasswordProfile::Standard,
                    },
                    _ => return Err(UiError::PasswordRequired),
                };
                match pairing_accept(
                    pairing.offer.clone(),
                    code.clone(),
                    transport.clone(),
                    destination.clone(),
                    protection,
                ) {
                    Ok(()) => {
                        if let Some(label) = device_label() {
                            let _ = destination.set_device_label(
                                astra_ffi::DeviceLabel {
                                    name: label.name,
                                    platform: label.platform,
                                },
                                transport.clone(),
                            );
                        }
                        break;
                    }
                    Err(AstraError::SyncHttp { status: 404 })
                        if !received.load(Ordering::SeqCst) =>
                    {
                        progress("waiting")
                    }
                    Err(AstraError::SyncHeadMoved) if head_retries < 5 => {
                        head_retries += 1;
                        progress("waiting");
                    }
                    Err(
                        AstraError::SyncTransport
                        | AstraError::SyncHttp {
                            status: 408 | 500..=599,
                        },
                    ) => progress("offline"),
                    Err(error) => return Err(sync_error(error)),
                }
                for _ in 0..24 {
                    if pairing.cancelled.load(Ordering::SeqCst) {
                        return Err(UiError::Locked);
                    }
                    std::thread::sleep(Duration::from_millis(125));
                }
            }
            destination.lock();
            let device = key
                .as_ref()
                .map(|key| key.key.lock().map_err(|_| UiError::Keyring))
                .transpose()?;
            let device = device.as_ref().and_then(|key| key.as_ref());
            let unlock = || match (device, &password) {
                (Some(key), _) => Ok((Unlock::Device(key), Protection::DesktopKeyring)),
                (None, Some(password)) => Ok((
                    Unlock::Password(password.as_bytes()),
                    Protection::PasswordOnly,
                )),
                _ => Err(UiError::Keyring),
            };
            let open = |path: &Path| {
                let (credential, protection) = unlock()?;
                let store = match &anchor {
                    Some(anchor) => VaultStore::unlock_anchored(path, credential, anchor.clone()),
                    None => VaultStore::unlock(path, credential),
                }?;
                Ok::<_, UiError>((store, protection))
            };
            if device.is_some()
                && let Some(password) = &password
            {
                let (mut store, _) = open(&staged_path)?;
                store.set_master_password(password.as_bytes(), PROFILE, None)?;
            }
            if pairing.cancelled.load(Ordering::SeqCst) {
                return Err(UiError::Locked);
            }
            if let Some(binding) = &binding {
                self.write_binding(binding)?;
            }
            std::fs::hard_link(&staged_path, &self.vault_path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    UiError::Exists
                } else {
                    UiError::Storage
                }
            })?;
            if anchor.is_none() {
                self.forget_anchored();
            }
            let published = open(&self.vault_path).and_then(|(store, protection)| {
                let active = self.pairing.lock().unwrap_or_else(|e| e.into_inner());
                if active
                    .as_ref()
                    .is_none_or(|current| !Arc::ptr_eq(current, &pairing))
                {
                    return Err(UiError::Locked);
                }
                self.install(store, protection, epoch, false)
            });
            if published.is_err() {
                let _ = std::fs::remove_file(&self.vault_path);
            }
            published
        })();
        if result.is_err()
            && let Some(binding) = &binding
        {
            if key
                .as_ref()
                .is_some_and(|key| key.key.lock().is_ok_and(|key| key.is_some()))
            {
                self.keystore.remove(binding);
            }
            if self.binding().as_ref() == Some(binding) {
                let _ = std::fs::remove_file(&self.binding_path);
            }
        }
        self.pairing_cancel(Some(id));
        result
    }

    pub fn sync_status(&self) -> Outcome<SyncView> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = guard.open.as_ref() {
            self.sync_view(&session.store)
        } else if let Some(snapshot) = guard.snapshot.as_ref() {
            snapshot.sync_view.clone().map(|mut view| {
                view.stopped = self.sync_stopped.load(Ordering::SeqCst);
                if view.ready {
                    view.revoked = self.revoked.load(Ordering::SeqCst);
                    view.keys_updated = self.keys_updated.load(Ordering::SeqCst);
                }
                view
            })
        } else {
            Err(UiError::Locked)
        }
    }

    fn sync_view(&self, store: &VaultStore) -> Outcome<SyncView> {
        let state = match store.sync_checkpoint() {
            Ok(state) => state,
            Err(error @ (VaultError::RotationRequired | VaultError::RecoveryKeyUnconfirmed)) => {
                return Ok(SyncView {
                    account_id: None,
                    server: None,
                    registered: false,
                    ready: false,
                    blocked: Some(if error == VaultError::RecoveryKeyUnconfirmed {
                        UiError::SyncRecovery
                    } else {
                        UiError::SyncNotReady
                    }),
                    stopped: self.sync_stopped.load(Ordering::SeqCst),
                    vaults: Vec::new(),
                    rotation: RotationView::Idle,
                    revoked: false,
                    keys_updated: false,
                });
            }
            Err(error) => return Err(error.into()),
        };
        Ok(SyncView {
            account_id: Some(HEXLOWER.encode(&state.account().0)),
            server: state
                .server_pin()
                .map(|(server, _)| sync_address(server.to_owned())),
            registered: state.registry_receipt().is_some(),
            ready: true,
            blocked: None,
            stopped: self.sync_stopped.load(Ordering::SeqCst),
            vaults: state
                .vault_ids()
                .map(|vault| SyncVault {
                    name: vault_name(store, vault),
                    last_synced_ms: state.receipt(vault).map(|receipt| receipt.time),
                })
                .collect(),
            rotation: rotation(store)?,
            revoked: self.revoked.load(Ordering::SeqCst),
            keys_updated: self.keys_updated.load(Ordering::SeqCst),
        })
    }

    pub fn copy_sync_account_id(&self) -> Outcome<()> {
        let status = self.sync_status()?;
        let account_id = status.account_id.ok_or(UiError::SyncNotReady)?;
        self.clipboard.copy_text(&account_id);
        Ok(())
    }

    pub fn delete_sync_account(&self) -> Outcome<()> {
        let registered = |session: &mut Session| Ok(registered(&session.store));
        let deleted = self.online(registered, |store, transport| {
            transport
                .link(|link| link.delete_account(store))
                .map_err(sync_error)
        })?;
        deleted.ok_or(UiError::SyncNotReady)?;
        self.sync_stopped.store(false, Ordering::SeqCst);
        self.revoked.store(false, Ordering::SeqCst);
        self.keys_updated.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub fn sync(&self, setup: Option<(String, Option<Zeroizing<String>>)>) -> Outcome<()> {
        self.finish_sync(setup, None, None)
    }

    pub fn continue_rotation(
        &self,
        password: Option<Zeroizing<String>>,
        new_password: bool,
    ) -> Outcome<()> {
        let profile = if new_password {
            match self.sync_status()?.rotation {
                RotationView::ReplacingPassword { profile } => Some(profile),
                _ => return Err(UiError::SyncNotReady),
            }
        } else {
            None
        };
        self.finish_sync(None, password, profile)
    }

    fn finish_sync(
        &self,
        setup: Option<(String, Option<Zeroizing<String>>)>,
        password: Option<Zeroizing<String>>,
        new_password: Option<astra_crypto::Argon2Profile>,
    ) -> Outcome<()> {
        let setting_up = setup.is_some();
        let start = |session: &mut Session| {
            if let Some(profile) = new_password
                && session.store.rotation_password_profile()? != Some(profile)
            {
                return Err(UiError::SyncNotReady);
            }
            if let Some(password) = &password
                && new_password.is_none()
            {
                session
                    .store
                    .reauthenticate(Unlock::Password(password.as_bytes()))?;
            }
            let state = session.store.sync_checkpoint()?;
            session.recovered = None;
            Ok(setting_up || state.registry_receipt().is_some())
        };
        let device_key = self.sealed_device_key().ok().flatten();
        let updated = self.online(start, |store, transport| {
            run_sync(
                store,
                setup,
                transport,
                device_key.as_ref().map(|key| key as &dyn DeviceWrappingKey),
                password.as_ref().map(|password| {
                    if let Some(profile) = new_password {
                        RotationPassword::New(password.as_bytes(), profile)
                    } else {
                        RotationPassword::Current(password.as_bytes())
                    }
                }),
            )
        })?;
        if updated == Some(true) {
            self.keys_updated.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    pub fn replace_leaked_password(&self, recovery: &str, password: &str) -> Outcome<()> {
        if Self::password_strength(password) == astra_vault::PasswordStrength::Weak {
            return Err(UiError::WeakPassword);
        }
        let recovery = recovery_key(recovery)?;
        let key = self.sealed_device_key()?;
        let result = self.online(
            |session| {
                if session.store.is_read_only()
                    && let Some(key) = &key
                {
                    session.store = self.open_store(Unlock::Device(key))?;
                    session.protection = Protection::DesktopKeyring;
                }
                Ok(registered(&session.store))
            },
            |store, transport| {
                store
                    .reauthenticate(Unlock::RecoveryKey(&recovery))
                    .map_err(wrong_recovery_key)?;
                let rotation = Rotation {
                    recovery: RotationRecovery::Entered(&recovery),
                    device_key: key.as_ref().map(|key| key as &dyn DeviceWrappingKey),
                    password: Some(RotationPassword::New(password.as_bytes(), super::PROFILE)),
                };
                let (device_key, password) = (rotation.device_key, rotation.password);
                transport
                    .link(|link| link.stage_credential_rotation(store, rotation))
                    .map_err(sync_error)?;
                transport
                    .link(|link| {
                        let mut prepare = |store: &mut VaultStore| {
                            store.rotate_keys_synced(rotation)?;
                            Ok(())
                        };
                        link.complete_rotation(store, device_key, password, Some(&mut prepare))
                    })
                    .map_err(sync_error)?;
                Ok(())
            },
        )?;
        result.ok_or(UiError::SyncNotReady)
    }

    pub fn begin_recovery_replacement(&self, recovery: &str) -> Outcome<()> {
        let recovery = recovery_key(recovery)?;
        self.with(|session| {
            if !registered(&session.store) || session.store.rotation_pending()? {
                return Err(UiError::SyncNotReady);
            }
            session
                .store
                .reauthenticate(Unlock::RecoveryKey(&recovery))
                .map_err(wrong_recovery_key)?;
            session.replacement_recovery = Some(std::sync::Arc::new(
                astra_crypto::RecoveryKey::generate().map_err(|_| UiError::Internal)?,
            ));
            Ok(())
        })
    }

    pub fn finish_recovery_replacement(
        &self,
        saved: bool,
        password: Option<Zeroizing<String>>,
    ) -> Outcome<()> {
        if !saved {
            return self.with(|session| {
                session.replacement_recovery = None;
                Ok(())
            });
        }
        let device_key = self.sealed_device_key()?;
        let recovery = self.with(|session| {
            session
                .replacement_recovery
                .clone()
                .ok_or(UiError::NotFound)
        })?;
        let staged = std::cell::Cell::new(false);
        let result = self.online(
            |session| {
                if !registered(&session.store)
                    || !session
                        .replacement_recovery
                        .as_ref()
                        .is_some_and(|pending| std::sync::Arc::ptr_eq(pending, &recovery))
                {
                    return Err(UiError::SyncNotReady);
                }
                if session.store.has_master_password()? {
                    let password = password.as_ref().ok_or(UiError::PasswordRequired)?;
                    session
                        .store
                        .reauthenticate(Unlock::Password(password.as_bytes()))?;
                }
                Ok(true)
            },
            |store, transport| {
                let rotation = Rotation {
                    recovery: RotationRecovery::Replace(&recovery),
                    device_key: device_key.as_ref().map(|key| key as &dyn DeviceWrappingKey),
                    password: password
                        .as_ref()
                        .map(|password| RotationPassword::Current(password.as_bytes())),
                };
                let (device_key, password) = (rotation.device_key, rotation.password);
                transport
                    .link(|link| link.stage_credential_rotation(store, rotation))
                    .map_err(sync_error)?;
                staged.set(true);
                transport
                    .link(|link| {
                        let mut prepare = |store: &mut VaultStore| {
                            store.rotate_keys_synced(rotation)?;
                            Ok(())
                        };
                        link.complete_rotation(store, device_key, password, Some(&mut prepare))
                    })
                    .map_err(sync_error)?;
                Ok(())
            },
        );
        if staged.get() {
            let _ = self.with(|session| {
                if session
                    .replacement_recovery
                    .as_ref()
                    .is_some_and(|pending| std::sync::Arc::ptr_eq(pending, &recovery))
                {
                    session.replacement_recovery = None;
                }
                Ok(())
            });
        }
        result?.ok_or(UiError::NotFound)
    }

    pub fn dismiss_key_update(&self) {
        self.keys_updated.store(false, Ordering::SeqCst);
    }

    pub fn devices(&self) -> Outcome<Vec<DeviceView>> {
        let registered = |session: &mut Session| Ok(registered(&session.store));
        let devices = self.online(registered, |store, transport| {
            transport
                .link(|link| link.devices(store))
                .map_err(sync_error)
        })?;
        Ok(device_views(devices.ok_or(UiError::SyncNotReady)?))
    }

    pub fn revoke_device(
        &self,
        device: &str,
        password: Option<Zeroizing<String>>,
        recovery_key_text: Option<Zeroizing<String>>,
    ) -> Outcome<()> {
        let device = HEXLOWER
            .decode(device.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(DeviceId)
            .ok_or(UiError::NotFound)?;
        let recovery_key = recovery_key_text
            .as_deref()
            .map(|text| recovery_key(text))
            .transpose()?;
        let unlock = match (&password, &recovery_key) {
            (Some(password), _) => Unlock::Password(password.as_bytes()),
            (None, Some(recovery_key)) => Unlock::RecoveryKey(recovery_key),
            (None, None) => return Err(UiError::CredentialRequired),
        };
        let device_key = self.sealed_device_key()?;
        let registered = |session: &mut Session| {
            match &recovery_key {
                Some(recovery_key) if password.is_none() => session
                    .store
                    .reauthenticate(Unlock::RecoveryKey(recovery_key))
                    .map_err(wrong_recovery_key)?,
                _ => session
                    .store
                    .reauthenticate(Unlock::Password(
                        password
                            .as_ref()
                            .ok_or(UiError::CredentialRequired)?
                            .as_bytes(),
                    ))
                    .map_err(UiError::from)?,
            }
            session.recovered = None;
            Ok(registered(&session.store))
        };
        let revoked = self.online(registered, |store, transport| {
            let rotation = Rotation {
                recovery: match &recovery_key {
                    Some(recovery_key) => RotationRecovery::Entered(recovery_key),
                    None => RotationRecovery::None,
                },
                device_key: device_key.as_ref().map(|key| key as &dyn DeviceWrappingKey),
                password: password
                    .as_ref()
                    .map(|password| RotationPassword::Current(password.as_bytes())),
            };
            let listed = store.registry_devices().contains(&device);
            match transport
                .link(|link| link.revoke(store, device, unlock, rotation))
                .map_err(sync_error)
            {
                Err(
                    UiError::SyncOffline
                    | UiError::SyncRateLimited
                    | UiError::SyncMoved
                    | UiError::SyncFailed,
                ) if listed
                    && !store.registry_devices().contains(&device)
                    && matches!(rotation_status(store), Ok(RotationStatus::Idle)) =>
                {
                    Ok(())
                }
                result => result,
            }
        })?;
        revoked.ok_or(UiError::SyncNotReady)
    }

    pub(super) fn online<T>(
        &self,
        start: impl FnOnce(&mut Session) -> Outcome<bool>,
        work: impl FnOnce(&mut VaultStore, &Transport<'_>) -> Outcome<T>,
    ) -> Outcome<Option<T>> {
        let (mut session, epoch) = {
            let mut guard = self.session();
            let session = guard.open.as_mut().ok_or(UiError::Locked)?;
            if session.store.master_password_needs_reentry() {
                return Err(UiError::Locked);
            }
            if !start(session)? {
                return Ok(None);
            }
            if self.sync_stopped.load(Ordering::SeqCst) {
                return Err(UiError::SyncIntegrity);
            }
            let snapshot = SyncSnapshot {
                store: session.store.snapshot()?,
                protection: session.protection,
                shown: session.shown.clone(),
                sync_view: self.sync_view(&session.store),
            };
            let epoch = self.locks.load(Ordering::SeqCst);
            guard.snapshot = Some(snapshot);
            guard.syncing_epoch = Some(epoch);
            self.syncing.store(true, Ordering::SeqCst);
            (guard.open.take().ok_or(UiError::Locked)?, epoch)
        };
        struct Cleanup<'a> {
            desktop: &'a Desktop,
            epoch: u64,
            armed: bool,
        }
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let mut guard = self
                    .desktop
                    .session
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.syncing_epoch == Some(self.epoch) {
                    guard.snapshot = None;
                    guard.syncing_epoch = None;
                    self.desktop.syncing.store(false, Ordering::SeqCst);
                    self.desktop.sync_done.notify_all();
                }
            }
        }
        let mut cleanup = Cleanup {
            desktop: self,
            epoch,
            armed: true,
        };
        let valid = || self.locks.load(Ordering::SeqCst) == epoch;
        let result = Transport::new(valid, || {})
            .and_then(|transport| work(&mut session.store, &transport))
            .map(Some);
        cleanup.armed = false;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if !valid() {
            if guard.syncing_epoch == Some(epoch) {
                guard.snapshot = None;
                guard.syncing_epoch = None;
                self.syncing.store(false, Ordering::SeqCst);
                self.sync_done.notify_all();
            }
            return Err(UiError::Locked);
        }
        if matches!(result, Err(UiError::SyncIntegrity)) {
            self.sync_stopped.store(true, Ordering::SeqCst);
        }
        match result {
            Err(UiError::DeviceRevoked) => self.revoked.store(true, Ordering::SeqCst),
            Ok(Some(_)) => self.revoked.store(false, Ordering::SeqCst),
            _ => {}
        }
        if !matches!(result, Err(UiError::Stale)) {
            guard.open = Some(session);
        }
        guard.snapshot = None;
        guard.syncing_epoch = None;
        self.syncing.store(false, Ordering::SeqCst);
        self.sync_done.notify_all();
        result
    }
}

impl astra_ffi::FreshnessAnchor for KeystoreAnchor {
    fn anchor_read(&self, store: String) -> Result<Option<AnchorPoint>, AnchorError> {
        self.0
            .read_anchor(&store)
            .map(|point| {
                point.map(|(generation, digest)| AnchorPoint {
                    generation,
                    digest: digest.to_vec(),
                })
            })
            .map_err(|_| AnchorError::Failed)
    }

    fn anchor_write(
        &self,
        store: String,
        generation: u64,
        digest: Vec<u8>,
    ) -> Result<(), AnchorError> {
        self.0
            .write_anchor(
                &store,
                generation,
                &digest.try_into().map_err(|_| AnchorError::Failed)?,
            )
            .map_err(|_| AnchorError::Failed)
    }
}

struct PairingKey {
    keystore: Arc<dyn Keystore>,
    binding: String,
    key: Mutex<Option<DeviceKey>>,
}

impl WrappingKey for PairingKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        let key = Zeroizing::new(key);
        let mut device = self.key.lock().map_err(|_| DeviceKeyError::Failed)?;
        if device.is_none() {
            *device = Some(
                self.keystore
                    .create(&self.binding)
                    .map_err(|_| DeviceKeyError::Failed)?,
            );
        }
        device
            .as_ref()
            .ok_or(DeviceKeyError::Failed)?
            .wrap(&aad, &key)
            .map_err(|_| DeviceKeyError::Failed)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        let device = self.key.lock().map_err(|_| DeviceKeyError::Failed)?;
        device
            .as_ref()
            .ok_or(DeviceKeyError::Failed)?
            .unwrap(&aad, &wrapped)
            .map(|bytes| bytes.to_vec().into())
            .map_err(|_| DeviceKeyError::Failed)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Keyring)
    }
}

fn run_sync(
    store: &mut VaultStore,
    setup: Option<(String, Option<Zeroizing<String>>)>,
    transport: &Transport<'_>,
    device_key: Option<&dyn DeviceWrappingKey>,
    password: Option<RotationPassword<'_>>,
) -> Outcome<bool> {
    if let Some((server, invite)) = setup {
        let server = sync_identity(server);
        validate_server_url(&server).map_err(|_| UiError::SyncAddress)?;
        if invite
            .as_ref()
            .is_some_and(|token| token.len() > MAX_INVITE_LEN)
        {
            return Err(UiError::SyncInvite);
        }
        let mut client = match store.sync_checkpoint()?.server_pin() {
            Some((pinned, _)) if pinned == server => Client::open(store).map_err(from_sync)?,
            Some(_) => return Err(UiError::SyncAddress),
            None => {
                store
                    .sync_ready()
                    .map_err(|error| sync_error(error.into()))?;
                let response = transport.request(SyncRequest {
                    method: SyncMethod::Get,
                    url: format!("{}/v1/info", server.trim_end_matches('/')),
                    body: Vec::new(),
                    proof: None,
                    mailbox_read_secret: None,
                })?;
                let info = ServerInfo::from_cbor(body(&response, &[200])?).map_err(from_sync)?;
                if !info.versions.contains(&WIRE_VERSION) {
                    return Err(UiError::SyncUnsupported);
                }
                Client::turn_on_sync(store, &server, info.receipt_key).map_err(from_sync)?
            }
        };
        if client.state().registry_receipt().is_none() {
            let request = client
                .register(invite.map(|invite| invite.as_bytes().to_vec()), stamp()?)
                .map_err(from_sync)?;
            let response = transport.request((&request).into())?;
            if matches!(response.status, 401 | 403) {
                return Err(UiError::SyncInvite);
            }
            client
                .accept_registration(store, &request, body(&response, &[200, 201])?)
                .map_err(from_sync)?;
            if let Some(label) = device_label() {
                let _ = transport.link(|link| link.set_label(store, &label));
            }
        }
    }
    transport
        .link(|link| link.complete_rotation(store, device_key, password, None))
        .map_err(sync_error)
}

fn device_label() -> Option<astra_vault::DeviceLabel> {
    astra_vault::DeviceLabel::new(
        &crate::platform::host::name()?,
        crate::platform::host::PLATFORM,
    )
    .ok()
}

fn registered(store: &VaultStore) -> bool {
    store
        .sync_checkpoint()
        .is_ok_and(|state| state.registry_receipt().is_some())
}

fn rotation(store: &VaultStore) -> Outcome<RotationView> {
    Ok(match rotation_status(store).map_err(sync_error)? {
        RotationStatus::Unconfirmed { revoking_device_id } => RotationView::Pending {
            revoking: revoking_device_id,
        },
        RotationStatus::ReplacingPassword { profile } => RotationView::ReplacingPassword {
            profile: match profile {
                astra_ffi::PasswordProfile::Standard => astra_crypto::Argon2Profile::Standard,
                astra_ffi::PasswordProfile::Constrained => astra_crypto::Argon2Profile::Constrained,
            },
        },
        RotationStatus::Delivering => RotationView::Pending { revoking: None },
        RotationStatus::Idle | RotationStatus::Local => RotationView::Idle,
    })
}

fn device_views(devices: Vec<SyncedDevice>) -> Vec<DeviceView> {
    let mut views: Vec<_> = devices
        .into_iter()
        .map(|device| DeviceView {
            id: device.device_id,
            this_device: device.this_device,
            enrolled_ms: device.enrolled_ms,
            last_seen_ms: device.last_seen_ms,
            name: device.label.as_ref().map(|label| label.name.clone()),
            platform: device.label.map(|label| label.platform),
        })
        .collect();
    views.sort_by(|a, b| {
        b.this_device
            .cmp(&a.this_device)
            .then(b.last_seen_ms.is_some().cmp(&a.last_seen_ms.is_some()))
            .then(b.last_seen_ms.cmp(&a.last_seen_ms))
            .then(a.enrolled_ms.cmp(&b.enrolled_ms))
    });
    views
}

fn stamp() -> Outcome<RequestStamp> {
    Ok(RequestStamp {
        now_secs: unix_now(),
        jti: astra_crypto::random_bytes().map_err(|_| UiError::Internal)?,
    })
}

fn body<'a>(response: &'a SyncResponse, statuses: &[u16]) -> Outcome<&'a [u8]> {
    if statuses.contains(&response.status) {
        Ok(&response.body)
    } else {
        Err(sync_error(AstraError::SyncHttp {
            status: response.status,
        }))
    }
}

fn from_sync(error: SyncError) -> UiError {
    sync_error(error.into())
}

fn sync_error(error: AstraError) -> UiError {
    match error {
        AstraError::SyncTransport => UiError::SyncOffline,
        AstraError::SyncHttp { status: 429 } => UiError::SyncRateLimited,
        AstraError::SyncUploadTooLarge | AstraError::SyncHttp { status: 413 } => {
            UiError::SyncTooLarge
        }
        AstraError::SyncHttp {
            status: 408 | 500..=599,
        } => UiError::SyncOffline,
        AstraError::SyncHttp { .. } => UiError::SyncFailed,
        AstraError::InvalidData
        | AstraError::Tampered
        | AstraError::SyncFork
        | AstraError::SyncIntegrity
        | AstraError::SyncRollback
        | AstraError::SyncCounterDispute => UiError::SyncIntegrity,
        AstraError::SyncHeadMoved => UiError::SyncMoved,
        AstraError::PairingExpired | AstraError::PairingUsed => UiError::PairingExpired,
        AstraError::RotationRequired => UiError::SyncNotReady,
        AstraError::Unsupported => UiError::SyncUnsupported,
        AstraError::Locked => UiError::Locked,
        AstraError::Stale => UiError::Stale,
        AstraError::AlreadyExists => UiError::Exists,
        AstraError::DeviceKey { .. } => UiError::Keyring,
        AstraError::DeviceRevoked => UiError::DeviceRevoked,
        AstraError::KeyUpdateRequired => UiError::KeyUpdateRequired,
        AstraError::RekeyPending => UiError::RekeyPending,
        AstraError::PasswordTooWeak => UiError::WeakPassword,
        AstraError::NewPasswordRequired => UiError::NewPasswordRequired,
        AstraError::CredentialTooWeak => UiError::CredentialTooWeak,
        AstraError::Storage => UiError::Storage,
        _ => UiError::SyncFailed,
    }
}

fn create_private_dir(path: &std::path::Path) -> Outcome<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if !path.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|_| UiError::Storage)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path).map_err(|_| UiError::Storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str, this_device: bool, enrolled: u64, seen: Option<u64>) -> SyncedDevice {
        SyncedDevice {
            device_id: id.to_owned(),
            this_device,
            enrolled_ms: Some(enrolled),
            last_seen_ms: seen,
            label: None,
        }
    }

    #[test]
    fn this_device_comes_first_then_the_most_recently_seen_then_never_seen_by_age() {
        let views = device_views(vec![
            device("never-new", false, 40, None),
            device("seen-old", false, 10, Some(100)),
            device("this", true, 50, Some(1)),
            device("never-old", false, 20, None),
            device("seen-new", false, 30, Some(300)),
        ]);
        let order: Vec<_> = views.iter().map(|view| view.id.as_str()).collect();
        assert_eq!(
            order,
            ["this", "seen-new", "seen-old", "never-old", "never-new"]
        );
    }

    #[test]
    fn a_device_label_names_its_row() {
        let mut labelled = device("aa", false, 1, None);
        labelled.label = Some(astra_ffi::DeviceLabel {
            name: "Test Laptop".to_owned(),
            platform: "Linux".to_owned(),
        });
        let views = device_views(vec![labelled, device("bb", true, 2, None)]);
        assert_eq!(views[1].name.as_deref(), Some("Test Laptop"));
        assert_eq!(views[1].platform.as_deref(), Some("Linux"));
        assert_eq!(views[0].name, None);
    }

    #[test]
    fn an_interrupted_rotation_names_the_device_it_revokes() {
        let pending = RotationView::Pending {
            revoking: Some("ab12".to_owned()),
        };
        assert_eq!(
            serde_json::to_value(pending).unwrap(),
            serde_json::json!({ "kind": "pending", "revoking": "ab12" })
        );
    }

    #[test]
    fn revocation_errors_keep_their_own_codes() {
        for (error, expected) in [
            (AstraError::DeviceRevoked, UiError::DeviceRevoked),
            (AstraError::KeyUpdateRequired, UiError::KeyUpdateRequired),
            (AstraError::RekeyPending, UiError::RekeyPending),
            (AstraError::CredentialTooWeak, UiError::CredentialTooWeak),
            (
                AstraError::SyncHttp { status: 429 },
                UiError::SyncRateLimited,
            ),
        ] {
            assert_eq!(sync_error(error), expected);
        }
    }
}
