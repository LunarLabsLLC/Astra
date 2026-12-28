use std::collections::BTreeSet;

use super::*;
use astra_sync::{
    AccountLinkOutcome, Client, ClientRequest, CommitsReadResponse, DeleteAccountError, HttpMethod,
    MAX_COMMIT_REQUEST_LEN, MAX_INVITE_LEN, MAX_RECORDS_PER_VAULT, PairingBootstrap,
    PendingPairing, PushOutcome, RegistryResponse, RequestProof, RequestStamp, ServerInfo,
    SignupMode, SnapshotPageResponse, SyncErrorBody, SyncErrorCode, VerifiedPairing, WIRE_VERSION,
    sync_address, sync_identity, validate_server_url,
};

#[derive(uniffi::Enum)]
pub enum SyncMethod {
    Get,
    Post,
    Delete,
}

#[derive(uniffi::Record)]
pub struct SyncRequest {
    pub method: SyncMethod,
    pub url: String,
    pub body: Vec<u8>,
    pub proof: Option<String>,
    pub mailbox_read_secret: Option<SecretBytes>,
}

impl From<&ClientRequest> for SyncRequest {
    fn from(request: &ClientRequest) -> Self {
        Self {
            method: match request.method() {
                HttpMethod::Post => SyncMethod::Post,
                HttpMethod::Delete => SyncMethod::Delete,
                HttpMethod::Get | HttpMethod::Put => SyncMethod::Get,
            },
            url: request.url().to_owned(),
            body: request.body().to_vec(),
            proof: request.proof().map(str::to_owned),
            mailbox_read_secret: None,
        }
    }
}

impl From<&RequestProof> for SyncRequest {
    fn from(proof: &RequestProof) -> Self {
        Self {
            method: SyncMethod::Get,
            url: proof.htu().to_owned(),
            body: Vec::new(),
            proof: Some(proof.to_header()),
            mailbox_read_secret: None,
        }
    }
}

#[derive(uniffi::Record)]
pub struct SyncResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl SyncResponse {
    fn head_moved(&self) -> bool {
        self.status == 409
            && SyncErrorBody::from_cbor(&self.body)
                .is_ok_and(|body| body.error == SyncErrorCode::HeadMoved)
    }

    pub(super) fn error_code(&self) -> Option<SyncErrorCode> {
        SyncErrorBody::from_cbor(&self.body)
            .ok()
            .map(|body| body.error)
    }

    pub(super) fn body_for(&self, statuses: &[u16]) -> Result<&[u8], AstraError> {
        if self.body.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(AstraError::InvalidData);
        }
        if !statuses.contains(&self.status) {
            match (self.status, self.error_code()) {
                (401, Some(SyncErrorCode::DeviceRevoked)) => return Err(AstraError::DeviceRevoked),
                (409, Some(SyncErrorCode::RekeyPending)) => return Err(AstraError::RekeyPending),
                _ => {}
            }
            return Err(AstraError::SyncHttp {
                status: self.status,
            });
        }
        Ok(&self.body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum SyncTransportError {
    #[error("the sync request failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SyncTransportError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

#[uniffi::export(with_foreign)]
pub trait SyncTransport: Send + Sync {
    fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSignupMode {
    Invite,
    Open,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncServerInfo {
    pub signup_mode: SyncSignupMode,
    pub connect_url: Option<String>,
    pub account_delete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AccountLinkResult {
    Linked,
    AlreadyLinked,
}

#[derive(Clone, uniffi::Record)]
pub struct SyncStatus {
    pub account_id: String,
    pub server_url: Option<String>,
    pub registered: bool,
    pub vaults: Vec<VaultSyncStatus>,
}

#[derive(Clone, uniffi::Record)]
pub struct VaultSyncStatus {
    pub vault_id: String,
    pub last_synced_ms: Option<u64>,
}

#[derive(uniffi::Object)]
pub struct PairingOffer {
    state: Mutex<Option<ReceiverPairing>>,
}

enum ReceiverPairing {
    Offered(astra_sync::PairingOffer),
    Revealing(
        astra_sync::PairingOffer,
        Vec<u8>,
        astra_sync::VerificationCode,
    ),
    Pending(Box<PendingPairing>, String),
}

#[uniffi::export]
impl PairingOffer {
    pub fn qr(&self) -> Result<SecretBytes, AstraError> {
        let state = self.state.lock().map_err(|_| AstraError::Internal)?;
        let offer = match state.as_ref() {
            Some(ReceiverPairing::Offered(offer) | ReceiverPairing::Revealing(offer, _, _)) => {
                offer
            }
            _ => return Err(AstraError::PairingUsed),
        };
        let qr = offer.qr();
        Ok(SecretBytes::from(qr.to_cbor()?.to_vec()))
    }

    pub fn pairing_code(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Option<String>, AstraError> {
        let mut state = self.state.lock().map_err(|_| AstraError::Internal)?;
        let (mut offer, body, code) = match state.as_ref() {
            Some(ReceiverPairing::Offered(offer)) => {
                if let Ok(code) = offer.code() {
                    return Ok(Some(code.formatted()));
                }
                let read = offer.challenge_read(now_ms()?)?;
                let response = send(
                    transport.as_ref(),
                    pairing_bearer(read, SyncMethod::Get, Vec::new()),
                )?;
                if response.status == 404 {
                    return Ok(None);
                }
                let challenge = response.body_for(&[200])?;
                let Some(ReceiverPairing::Offered(mut offer)) = state.take() else {
                    return Err(AstraError::Internal);
                };
                let (_, body, code) = offer.reveal(challenge, now_ms()?)?;
                (offer, body, code)
            }
            Some(ReceiverPairing::Revealing(_, _, _)) => {
                let Some(ReceiverPairing::Revealing(offer, body, code)) = state.take() else {
                    return Err(AstraError::Internal);
                };
                (offer, body, code)
            }
            _ => return Err(AstraError::PairingUsed),
        };
        let reveal = offer.reveal_target(now_ms()?)?;
        let response = match send(
            transport.as_ref(),
            pairing_bearer(reveal, SyncMethod::Post, body.clone()),
        ) {
            Ok(response) => response,
            Err(error) => {
                if transient_sync(error) {
                    *state = Some(ReceiverPairing::Revealing(offer, body, code));
                }
                return Err(error);
            }
        };
        if response.status == 409 {
            return Err(AstraError::PairingUsed);
        }
        if let Err(error) = response.body_for(&[204]) {
            if transient_sync(error) {
                *state = Some(ReceiverPairing::Revealing(offer, body, code));
            }
            return Err(error);
        }
        offer.accept_reveal(response.status, code)?;
        *state = Some(ReceiverPairing::Offered(offer));
        Ok(Some(code.formatted()))
    }
}

#[derive(uniffi::Object)]
pub struct PairingScan {
    state: Mutex<Option<SenderPairing>>,
}

enum SenderPairing {
    Scanned(Box<astra_sync::PairingScan>),
    Appending(Box<astra_sync::PairingAppend>, String),
    Confirmed(Box<astra_sync::PairingMailbox>, String),
}

#[uniffi::export]
pub fn sync_server_info(
    server_url: String,
    transport: Arc<dyn SyncTransport>,
) -> Result<SyncServerInfo, AstraError> {
    let server_url = sync_identity(server_url);
    validate_server_url(&server_url)?;
    let info = fetch_server_info(&server_url, |request| send(transport.as_ref(), request))?;
    Ok(SyncServerInfo {
        signup_mode: match info.signup_mode {
            SignupMode::Invite => SyncSignupMode::Invite,
            SignupMode::Open => SyncSignupMode::Open,
            SignupMode::Closed => SyncSignupMode::Closed,
        },
        connect_url: info.connect_url,
        account_delete: info.account_delete,
    })
}

#[uniffi::export]
pub fn pairing_offer(
    server_url: String,
    transport: Arc<dyn SyncTransport>,
) -> Result<Arc<PairingOffer>, AstraError> {
    let server_url = sync_identity(server_url);
    validate_server_url(&server_url)?;
    let info = fetch_server_info(&server_url, |request| send(transport.as_ref(), request))?;
    let offer = astra_sync::PairingOffer::new(server_url, now_ms()?, &info)?;
    Ok(Arc::new(PairingOffer {
        state: Mutex::new(Some(ReceiverPairing::Offered(offer))),
    }))
}

#[uniffi::export]
pub fn pairing_accept(
    offer: Arc<PairingOffer>,
    confirmed_code: String,
    transport: Arc<dyn SyncTransport>,
    destination: Arc<AstraStore>,
    protection: NewProtection,
) -> Result<(), AstraError> {
    destination.open_with(true, || {
        if destination.exists() {
            return Err(VaultError::AlreadyExists.into());
        }
        let pairing = verify_pairing(&offer, &confirmed_code, transport.as_ref())?;
        let anchor = destination.bound_anchor();
        let (store, level) = match protection {
            NewProtection::Device { key } => {
                let platform = PlatformKey::new(&key);
                let store = pairing
                    .install(&destination.path, Protection::Device(&platform), anchor)
                    .map_err(|error| device_error(&platform, error))?;
                (store, Some(platform.protection_level()))
            }
            NewProtection::Password { password, profile } => {
                let store = pairing.install(
                    &destination.path,
                    Protection::Password(password.bytes(), argon2(profile)),
                    anchor,
                )?;
                (store, None)
            }
        };
        Ok(Session::new(store, level))
    })
}

fn verify_pairing(
    offer: &PairingOffer,
    confirmed_code: &str,
    transport: &dyn SyncTransport,
) -> Result<VerifiedPairing, AstraError> {
    let state = {
        let mut state = offer.state.lock().map_err(|_| AstraError::Internal)?;
        let expected = match state.as_ref().ok_or(AstraError::PairingUsed)? {
            ReceiverPairing::Offered(offer) => offer.code()?.formatted(),
            ReceiverPairing::Revealing(_, _, _) => return Err(AstraError::InvalidInput),
            ReceiverPairing::Pending(_, code) => code.clone(),
        };
        check_code(confirmed_code, &expected)?;
        state.take().ok_or(AstraError::PairingUsed)?
    };
    let pending = match state {
        ReceiverPairing::Pending(pending, _) => *pending,
        ReceiverPairing::Revealing(_, _, _) => return Err(AstraError::InvalidInput),
        ReceiverPairing::Offered(session) => {
            let code = session.code()?;
            let read = session.read(code, now_ms()?)?;
            let response = send(transport, pairing_bearer(read, SyncMethod::Get, Vec::new()));
            match response
                .as_ref()
                .map_err(|error| *error)
                .and_then(|response| response.body_for(&[200]))
            {
                Ok(body) => session.accept(code, body, now_ms()?)?,
                Err(error) => {
                    if transient_sync(error) || error == (AstraError::SyncHttp { status: 404 }) {
                        *offer.state.lock().map_err(|_| AstraError::Internal)? =
                            Some(ReceiverPairing::Offered(session));
                    }
                    return Err(error);
                }
            }
        }
    };
    let entries = match pairing_registry(&pending, transport) {
        Ok(entries) => entries,
        Err(error) => {
            if transient_sync(error) {
                *offer.state.lock().map_err(|_| AstraError::Internal)? = Some(
                    ReceiverPairing::Pending(Box::new(pending), confirmed_code.to_owned()),
                );
            }
            return Err(error);
        }
    };
    let mut bootstrap = pending.verify_registry(entries, now_ms()?)?;
    if let Err(error) = pairing_snapshots(&mut bootstrap, transport) {
        if transient_sync(error) || error == AstraError::SyncHeadMoved {
            *offer.state.lock().map_err(|_| AstraError::Internal)? =
                Some(ReceiverPairing::Pending(
                    Box::new(bootstrap.into_pending()),
                    confirmed_code.to_owned(),
                ));
        }
        return Err(error);
    }
    Ok(bootstrap.finish(now_ms()?)?)
}

fn pairing_registry(
    pending: &PendingPairing,
    transport: &dyn SyncTransport,
) -> Result<Vec<Vec<u8>>, AstraError> {
    pairing_registry_range(None, pending.registry().seq, None, transport, |after| {
        Ok(pending.registry_request(after, now_ms()?, stamp()?)?)
    })
}

fn pairing_registry_range(
    mut after: Option<u64>,
    last_seq: u64,
    mut verified: Option<astra_vault::RegistryTail>,
    transport: &dyn SyncTransport,
    request: impl Fn(Option<u64>) -> Result<RequestProof, AstraError>,
) -> Result<Vec<Vec<u8>>, AstraError> {
    let mut entries = Vec::new();
    loop {
        let proof = request(after)?;
        let response = send(transport, (&proof).into())?;
        let batch = RegistryResponse::from_cbor(response.body_for(&[200])?)?;
        if batch.entries.is_empty() {
            return Err(AstraError::SyncRollback);
        }
        let first = after.map_or(0, |seq| seq + 1);
        let remaining = last_seq - first;
        let take = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
            .min(batch.entries.len());
        let page = &batch.entries[..take];
        if let Some(verified) = verified.as_mut() {
            verified
                .receive(page)
                .map_err(|_| AstraError::SyncIntegrity)?;
        }
        entries.extend_from_slice(page);
        if remaining < batch.entries.len() as u64 {
            return Ok(entries);
        }
        after = Some(first + batch.entries.len() as u64 - 1);
    }
}

fn pairing_snapshots(
    bootstrap: &mut PairingBootstrap,
    transport: &dyn SyncTransport,
) -> Result<(), AstraError> {
    for pin in bootstrap.vault_pins().to_vec() {
        let mut page = None;
        let mut tokens = BTreeSet::new();
        let mut snapshot = None;
        let mut records = Vec::new();
        loop {
            let proof =
                bootstrap.snapshot_request(pin.vault, page.as_deref(), now_ms()?, stamp()?)?;
            let response = send(transport, (&proof).into())?;
            if response.status == 409 {
                return Err(AstraError::SyncHeadMoved);
            }
            let batch = SnapshotPageResponse::from_cbor(response.body_for(&[200])?)?;
            let receipt = batch.parsed_receipt()?;
            if let Some(after) = bootstrap.snapshot_registry(&proof, &receipt)? {
                let entries = pairing_registry_range(
                    Some(after),
                    receipt.registry.0,
                    Some(bootstrap.registry_tail()),
                    transport,
                    |after| {
                        Ok(bootstrap.registry_request(
                            after.ok_or(AstraError::Internal)?,
                            now_ms()?,
                            stamp()?,
                        )?)
                    },
                )?;
                bootstrap.advance_registry(&entries, receipt.registry)?;
            }
            bootstrap.verify_snapshot_receipt(&proof, &receipt)?;
            if snapshot.get_or_insert_with(|| batch.commit.clone()) != &batch.commit {
                return Err(AstraError::SyncHeadMoved);
            }
            records.extend(batch.records);
            if records.len() > MAX_RECORDS_PER_VAULT {
                return Err(AstraError::InvalidData);
            }
            let Some(next) = batch.next_page else {
                let seq = receipt
                    .vaults
                    .iter()
                    .find(|head| head.vault == pin.vault)
                    .ok_or(AstraError::InvalidData)?
                    .seq;
                let mut history = Vec::new();
                while (history.len() as u64) <= seq {
                    let after = (history.len() as u64).checked_sub(1);
                    let proof = bootstrap.history_request(pin.vault, after, now_ms()?, stamp()?)?;
                    let response = send(transport, (&proof).into())?;
                    let batch = CommitsReadResponse::from_cbor(response.body_for(&[200])?)?;
                    if batch.commits.is_empty() || !batch.records.is_empty() {
                        return Err(AstraError::SyncRollback);
                    }
                    let remaining = seq - history.len() as u64;
                    let page: Vec<Vec<u8>> = batch
                        .commits
                        .into_iter()
                        .take(usize::try_from(remaining.saturating_add(1)).unwrap_or(usize::MAX))
                        .collect();
                    bootstrap.check_history(pin.vault, &history, &page)?;
                    history.extend(page);
                }
                if history.last() != Some(&batch.commit) {
                    return Err(AstraError::SyncFork);
                }
                bootstrap.receive_snapshot(pin.vault, &history, records, receipt)?;
                break;
            };
            if tokens.len() >= MAX_RECORDS_PER_VAULT || !tokens.insert(next.clone()) {
                return Err(AstraError::InvalidData);
            }
            page = Some(next);
        }
    }
    Ok(())
}

pub(super) fn sync_status(store: &VaultStore) -> Result<SyncStatus, AstraError> {
    let state = match store.sync_checkpoint() {
        Err(VaultError::RecoveryKeyUnconfirmed) if !store.is_synced() => {
            return Ok(SyncStatus {
                account_id: hex(&store.account_id().0),
                server_url: None,
                registered: false,
                vaults: store
                    .vaults()
                    .into_iter()
                    .map(|(vault, _)| VaultSyncStatus {
                        vault_id: hex(&vault.0),
                        last_synced_ms: None,
                    })
                    .collect(),
            });
        }
        result => result?,
    };
    Ok(SyncStatus {
        account_id: hex(&state.account().0),
        server_url: state
            .server_pin()
            .map(|(server, _)| sync_address(server.to_owned())),
        registered: state.registry_receipt().is_some(),
        vaults: state
            .vault_ids()
            .map(|vault| VaultSyncStatus {
                vault_id: hex(&vault.0),
                last_synced_ms: state.receipt(vault).map(|receipt| receipt.time),
            })
            .collect(),
    })
}

#[uniffi::export]
impl AstraStore {
    pub fn sync_status(&self) -> Result<SyncStatus, AstraError> {
        self.with_read(
            |store, _| sync_status(store),
            |snapshot| snapshot.sync_status.clone(),
        )
    }

    pub fn account_link_status(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<bool, AstraError> {
        self.with_sync(|session| {
            let epoch = session.epoch;
            let client = Client::open(&session.store)?;
            if client.state().registry_receipt().is_none() {
                return Err(AstraError::NotAllowed);
            }
            let request = client.account_link_status(&session.store.sync_signer()?, stamp()?)?;
            let response = self.send_sync(epoch, transport.as_ref(), (&request).into())?;
            let body = link_response_body(&response)?;
            Ok(client.accept_account_link_status(&request, body)?)
        })
    }

    pub fn link_account(
        &self,
        expected_server_url: String,
        expected_account_id: String,
        token: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<AccountLinkResult, AstraError> {
        let expected_server_url = sync_identity(expected_server_url);
        validate_server_url(&expected_server_url)?;
        if !is_hex_account_id(&expected_account_id)
            || token.bytes().is_empty()
            || token.bytes().len() > MAX_INVITE_LEN
            || !token
                .bytes()
                .iter()
                .all(|byte| (0x21..=0x7e).contains(byte))
        {
            return Err(AstraError::InvalidInput);
        }
        self.with_sync(|session| {
            let epoch = session.epoch;
            let client = Client::open(&session.store)?;
            if client.state().registry_receipt().is_none()
                || client.state().server_pin().map(|(server, _)| server)
                    != Some(expected_server_url.as_str())
                || hex(&client.state().account().0) != expected_account_id
            {
                return Err(AstraError::NotAllowed);
            }
            let request = client.link_account(
                &session.store.sync_signer()?,
                token.bytes().to_vec(),
                stamp()?,
            )?;
            let response = self.send_sync(epoch, transport.as_ref(), (&request).into())?;
            let body = link_response_body(&response)?;
            Ok(match client.accept_account_link(&request, body)? {
                AccountLinkOutcome::Linked => AccountLinkResult::Linked,
                AccountLinkOutcome::AlreadyLinked => AccountLinkResult::AlreadyLinked,
            })
        })
    }

    pub fn turn_on_sync(
        &self,
        server_url: String,
        invite: Option<SecretBytes>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        let server_url = sync_identity(server_url);
        validate_server_url(&server_url)?;
        if invite.as_ref().is_some_and(|invite| {
            invite.bytes().is_empty() || invite.bytes().len() > MAX_INVITE_LEN
        }) {
            return Err(AstraError::InvalidInput);
        }
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            let store = &mut session.store;
            let mut client = match store.sync_state()?.server_pin() {
                Some((server, _)) if server == server_url => Client::open(store)?,
                Some(_) => return Err(AstraError::NotAllowed),
                None => {
                    let info = fetch_server_info(&server_url, |request| {
                        self.send_sync(epoch, transport.as_ref(), request)
                    })?;
                    Client::turn_on_sync(store, &server_url, info.receipt_key)?
                }
            };
            if client.state().registry_receipt().is_none() {
                let request =
                    client.register(invite.map(|invite| invite.bytes().to_vec()), stamp()?)?;
                let response = self.send_sync(epoch, transport.as_ref(), (&request).into())?;
                client.accept_registration(store, &request, response.body_for(&[200, 201])?)?;
            }
            self.run_sync(epoch, store, &mut client, transport.as_ref(), None)
        })
    }

    pub fn sync_now(&self, transport: Arc<dyn SyncTransport>) -> Result<(), AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            let mut client = Client::open(&session.store)?;
            self.run_sync(
                epoch,
                &mut session.store,
                &mut client,
                transport.as_ref(),
                None,
            )
        })
    }

    pub fn delete_sync_account(&self, transport: Arc<dyn SyncTransport>) -> Result<(), AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            SyncLink::new(transport.as_ref(), &|| self.is_cancelled(epoch))
                .delete_account(&mut session.store)
        })
    }

    pub fn pairing_scan(
        &self,
        qr: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Arc<PairingScan>, AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            let client = Client::open(&session.store)?;
            let (server, _) = client.state().server_pin().ok_or(AstraError::NotAllowed)?;
            let info = fetch_server_info(server, |request| {
                self.send_sync(epoch, transport.as_ref(), request)
            })?;
            let mut scan = astra_sync::PairingScan::new(&client, qr.bytes(), now_ms()?, &info)?;
            let request = scan.challenge(&client, &session.store, stamp()?)?;
            let response = self.send_sync(epoch, transport.as_ref(), (&request).into())?;
            scan.accept_challenge(response.body_for(&[201])?, now_ms()?)?;
            Ok(Arc::new(PairingScan {
                state: Mutex::new(Some(SenderPairing::Scanned(Box::new(scan)))),
            }))
        })
    }

    pub fn pairing_scan_code(
        &self,
        scan: Arc<PairingScan>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Option<String>, AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            let client = Client::open(&session.store)?;
            let mut state = scan.state.lock().map_err(|_| AstraError::Internal)?;
            let Some(SenderPairing::Scanned(scanned)) = state.as_mut() else {
                return Err(AstraError::PairingUsed);
            };
            if let Ok(code) = scanned.code() {
                return Ok(Some(code.formatted()));
            }
            let request = scanned.reveal_read(&client, &session.store, now_ms()?, stamp()?)?;
            let response = self.send_sync(epoch, transport.as_ref(), (&request).into())?;
            if response.status == 404 {
                return Ok(None);
            }
            let body = response.body_for(&[200])?;
            if let Err(error) = scanned.accept_reveal(body, now_ms()?) {
                *state = None;
                return Err(error.into());
            }
            Ok(Some(scanned.code()?.formatted()))
        })
    }

    pub fn pairing_confirm(
        &self,
        scan: Arc<PairingScan>,
        confirmed_code: String,
        credential: Credential,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), AstraError> {
        self.with_sync_write(|session| {
            let epoch = session.epoch;
            require_hardware(session, &credential)?;
            let store = &mut session.store;
            let mut client = Client::open(store)?;
            let state = {
                let mut state = scan.state.lock().map_err(|_| AstraError::Internal)?;
                let expected = match state.as_ref().ok_or(AstraError::PairingUsed)? {
                    SenderPairing::Scanned(scan) => scan.code()?.formatted(),
                    SenderPairing::Appending(_, code) | SenderPairing::Confirmed(_, code) => {
                        code.clone()
                    }
                };
                check_code(&confirmed_code, &expected)?;
                state.take().ok_or(AstraError::PairingUsed)?
            };
            let keep = |append| -> Result<(), AstraError> {
                *scan.state.lock().map_err(|_| AstraError::Internal)? =
                    Some(SenderPairing::Appending(append, confirmed_code.clone()));
                Ok(())
            };
            let mailbox = match state {
                SenderPairing::Appending(append, _) => self.resume_append(
                    epoch,
                    &mut client,
                    store,
                    append,
                    &keep,
                    transport.as_ref(),
                )?,
                SenderPairing::Confirmed(mut mailbox, _) => {
                    if let Err(error) = mailbox.refresh_request(&client, store, now_ms()?, stamp()?)
                    {
                        if error != astra_sync::SyncError::Expired {
                            *scan.state.lock().map_err(|_| AstraError::Internal)? =
                                Some(SenderPairing::Confirmed(mailbox, confirmed_code.clone()));
                        }
                        return Err(AstraError::from(error));
                    }
                    mailbox
                }
                SenderPairing::Scanned(scanned) => {
                    let code = match scanned.code() {
                        Ok(code) => code,
                        Err(error) => {
                            if error != astra_sync::SyncError::Expired {
                                *scan.state.lock().map_err(|_| AstraError::Internal)? =
                                    Some(SenderPairing::Scanned(scanned));
                            }
                            return Err(error.into());
                        }
                    };
                    let mut pending = Some(scanned);
                    let result = with_credential(credential, |unlock| {
                        let current = pending.take().ok_or(AstraError::Internal)?;
                        match current.try_confirm(&client, store, unlock, code, now_ms()?, stamp()?)
                        {
                            Ok(append) => Ok::<_, AstraError>(append),
                            Err((returned, error)) => {
                                pending = Some(returned);
                                Err(error.into())
                            }
                        }
                    });
                    let (append, _) = match result {
                        Ok(confirmed) => confirmed,
                        Err(error) => {
                            if error != AstraError::PairingExpired
                                && let Some(returned) = pending
                            {
                                *scan.state.lock().map_err(|_| AstraError::Internal)? =
                                    Some(SenderPairing::Scanned(returned));
                            }
                            return Err(error);
                        }
                    };
                    if self.is_cancelled(epoch) {
                        return Err(AstraError::Locked);
                    }
                    self.send_append(
                        epoch,
                        &mut client,
                        store,
                        Box::new(append),
                        &keep,
                        transport.as_ref(),
                    )?
                }
            };
            let request = mailbox.request(now_ms()?)?;
            let response = self.send_sync(epoch, transport.as_ref(), request.into());
            match response
                .as_ref()
                .map_err(|error| *error)
                .and_then(|response| response.body_for(&[200, 201]))
            {
                Ok(body) => mailbox
                    .accept(body, now_ms()?)
                    .map_err(|_| AstraError::PairingIncomplete),
                Err(error) => {
                    if transient_sync(error) || error == AstraError::Locked {
                        *scan.state.lock().map_err(|_| AstraError::Internal)? =
                            Some(SenderPairing::Confirmed(mailbox, confirmed_code.clone()));
                    }
                    Err(AstraError::PairingIncomplete)
                }
            }
        })
    }
}

type KeepAppend<'a> = &'a dyn Fn(Box<astra_sync::PairingAppend>) -> Result<(), AstraError>;

fn settle_append(
    result: Result<
        astra_sync::PairingMailbox,
        (Box<astra_sync::PairingAppend>, astra_sync::SyncError),
    >,
    keep: KeepAppend<'_>,
) -> Result<Box<astra_sync::PairingMailbox>, AstraError> {
    match result {
        Ok(mailbox) => Ok(Box::new(mailbox)),
        Err((append, error)) => {
            if error != astra_sync::SyncError::Expired {
                keep(append)?;
            }
            Err(error.into())
        }
    }
}

impl AstraStore {
    fn send_append(
        &self,
        epoch: u64,
        client: &mut Client,
        store: &mut VaultStore,
        append: Box<astra_sync::PairingAppend>,
        keep: KeepAppend<'_>,
        transport: &dyn SyncTransport,
    ) -> Result<Box<astra_sync::PairingMailbox>, AstraError> {
        let response = match self.send_sync(epoch, transport, append.request().into()) {
            Ok(response) if !matches!(response.status, 408 | 429 | 500..=599) => response,
            _ => {
                keep(append)?;
                return Err(AstraError::PairingIncomplete);
            }
        };
        let body = match response.body_for(&[200, 201]) {
            Ok(body) => body,
            Err(error) => {
                keep(append)?;
                return Err(error);
            }
        };
        settle_append(
            append.accept(client, store, body, now_ms()?, stamp()?),
            keep,
        )
    }

    fn resume_append(
        &self,
        epoch: u64,
        client: &mut Client,
        store: &mut VaultStore,
        mut append: Box<astra_sync::PairingAppend>,
        keep: KeepAppend<'_>,
        transport: &dyn SyncTransport,
    ) -> Result<Box<astra_sync::PairingMailbox>, AstraError> {
        let (seq, hash) = append.head();
        if let Some(found) = client.state().registry_entry_hash(seq) {
            if found != hash {
                return Err(AstraError::PairingIncomplete);
            }
            return settle_append(
                append.deliver_landed(client, store, now_ms()?, stamp()?),
                keep,
            );
        }
        if let Err(error) = append.rebase(client) {
            keep(append)?;
            return Err(error.into());
        }
        let device = store.device_id();
        let heads = (|| {
            let request = client.rotation_heads(&store.sync_signer()?, device, stamp()?)?;
            let response = self.send_sync(epoch, transport, (&request).into())?;
            Ok::<_, AstraError>(client.accept_rotation_heads(
                &request,
                device,
                response.body_for(&[200])?,
            )?)
        })();
        let receipt = match heads {
            Ok(receipt) => receipt,
            Err(error) => {
                keep(append)?;
                return Err(error);
            }
        };
        if receipt.registry == append.head() {
            return settle_append(
                append.accept_landed(client, store, receipt, now_ms()?, stamp()?),
                keep,
            );
        }
        if receipt.registry != client.state().registry_head() {
            keep(append)?;
            return Err(AstraError::SyncHeadMoved);
        }
        if let Err(error) = append.refresh_request(client, store, now_ms()?, stamp()?) {
            if error != astra_sync::SyncError::Expired {
                keep(append)?;
            }
            return Err(error.into());
        }
        self.send_append(epoch, client, store, append, keep, transport)
    }

    pub(super) fn send_sync(
        &self,
        epoch: u64,
        transport: &dyn SyncTransport,
        request: SyncRequest,
    ) -> Result<SyncResponse, AstraError> {
        SyncLink::new(transport, &|| self.is_cancelled(epoch)).send(request)
    }

    pub(super) fn run_sync(
        &self,
        epoch: u64,
        store: &mut VaultStore,
        client: &mut Client,
        transport: &dyn SyncTransport,
        keys: Option<&astra_vault::EpochKeys<'_>>,
    ) -> Result<(), AstraError> {
        SyncLink::new(transport, &|| self.is_cancelled(epoch)).run_sync(store, client, keys)
    }
}

pub struct SyncLink<'a> {
    transport: &'a dyn SyncTransport,
    locked: &'a dyn Fn() -> bool,
}

impl<'a> SyncLink<'a> {
    pub fn new(transport: &'a dyn SyncTransport, locked: &'a dyn Fn() -> bool) -> Self {
        Self { transport, locked }
    }

    pub(super) fn send(&self, request: SyncRequest) -> Result<SyncResponse, AstraError> {
        if (self.locked)() {
            return Err(AstraError::Locked);
        }
        let response = match send(self.transport, request) {
            Ok(response) => response,
            Err(error) => {
                return Err(if (self.locked)() {
                    AstraError::Locked
                } else {
                    error
                });
            }
        };
        if (self.locked)() {
            return Err(AstraError::Locked);
        }
        Ok(response)
    }

    pub(super) fn run_sync(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        keys: Option<&astra_vault::EpochKeys<'_>>,
    ) -> Result<(), AstraError> {
        if client.state().registry_receipt().is_none() {
            return Err(AstraError::NotAllowed);
        }
        if store.rotation_pending()? {
            return Err(AstraError::RotationRequired);
        }
        store.sync_ready()?;
        let first_uploads: Vec<_> = client
            .state()
            .vault_ids()
            .filter(|vault| client.latest_receipt(*vault).is_none())
            .collect();
        for vault in first_uploads {
            if self.push_sync(store, client, vault)? == PushOutcome::HeadMoved {
                break;
            }
        }
        for _ in 0..2 {
            self.pull_sync(store, client, keys)?;
            let local = store.sync_state()?;
            let mut needs_pull = false;
            for vault in local.vault_ids() {
                if local.vault_head(vault) != client.state().vault_head(vault)
                    && self.push_sync(store, client, vault)? == PushOutcome::HeadMoved
                {
                    needs_pull = true;
                    break;
                }
            }
            if !needs_pull {
                return Ok(());
            }
        }
        Err(AstraError::SyncHeadMoved)
    }

    fn push_sync(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        vault: VaultId,
    ) -> Result<PushOutcome, AstraError> {
        let push = {
            let signer = store.sync_signer()?;
            let mut push = client.push_vault(&signer, &store.sync_state()?, vault, stamp()?)?;
            while let Some(request) = client.next_upload(&signer, &mut push, stamp()?)? {
                let response = self.send((&request).into())?;
                if request.starts_upload() && matches!(response.status, 404 | 405) {
                    return Err(AstraError::SyncUploadTooLarge);
                }
                client.accept_upload(&mut push, &request, response.body_for(&[200, 201])?)?;
            }
            push
        };
        let request = push.request().ok_or(AstraError::Internal)?;
        let response = self.send(request.into())?;
        let statuses: &[_] = if response.head_moved() {
            &[409]
        } else {
            &[200, 201]
        };
        Ok(client.accept_push(store, push, response.status, response.body_for(statuses)?)?)
    }

    fn pull_sync(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        keys: Option<&astra_vault::EpochKeys<'_>>,
    ) -> Result<(), AstraError> {
        'retry: for _ in 0..2 {
            let signer = store.sync_signer()?;
            let request = client.heads(&signer, stamp()?)?;
            let response = self.send((&request).into())?;
            let mut pull = client.begin_pull(store, &request, response.body_for(&[200])?)?;
            while let Some(request) = pull.registry(&signer, stamp()?)? {
                let response = self.send((&request).into())?;
                match pull.accept_registry(&request, response.body_for(&[200])?) {
                    Err(astra_sync::SyncError::HeadAdvanced) => continue 'retry,
                    result => result?,
                }
            }
            for vault in pull.vault_ids().collect::<Vec<_>>() {
                while let Some(request) = pull.vault(&signer, vault, stamp()?)? {
                    let response = self.send((&request).into())?;
                    if response.status == 413 && pull.page_vault(&request)? {
                        continue;
                    }
                    if response.head_moved() {
                        continue 'retry;
                    }
                    match pull.accept_vault(&request, response.body_for(&[200])?) {
                        Err(astra_sync::SyncError::HeadAdvanced) => continue 'retry,
                        result => result?,
                    }
                }
            }
            match keys {
                Some(keys) if pull.needs_key_update() => pull.finish_key_update(store, keys)?,
                _ => pull.finish(store)?,
            }
            return Ok(());
        }
        Err(AstraError::SyncHeadMoved)
    }

    pub fn delete_account(&self, store: &mut VaultStore) -> Result<(), AstraError> {
        let state = store.sync_checkpoint()?;
        if state.registry_receipt().is_none() || state.server_pin().is_none() {
            return Err(AstraError::NotAllowed);
        }
        let client = Client::open(store)?;
        let (server, _) = client.state().server_pin().ok_or(AstraError::NotAllowed)?;
        let info = fetch_server_info(server, |request| self.send(request))?;
        let request = client.delete_account(&store.sync_signer()?, &info, stamp()?)?;
        let response = self.send((&request).into())?;
        if response.body.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(AstraError::InvalidData);
        }
        match client.accept_delete_account(&request, response.status, &response.body) {
            Ok(_) => {
                store.return_to_local_only()?;
                Ok(())
            }
            Err(DeleteAccountError::DeviceRevoked) => Err(AstraError::DeviceRevoked),
            Err(DeleteAccountError::MalformedResponse) if response.status == 204 => {
                Err(AstraError::InvalidData)
            }
            Err(_) => Err(AstraError::SyncHttp {
                status: response.status,
            }),
        }
    }
}

fn transient_sync(error: AstraError) -> bool {
    matches!(
        error,
        AstraError::SyncTransport
            | AstraError::SyncHttp {
                status: 408 | 429 | 500..=599
            }
    )
}

fn fetch_server_info(
    server_url: &str,
    send_request: impl FnOnce(SyncRequest) -> Result<SyncResponse, AstraError>,
) -> Result<ServerInfo, AstraError> {
    let response = send_request(SyncRequest {
        method: SyncMethod::Get,
        url: format!("{}/v1/info", server_url.trim_end_matches('/')),
        body: Vec::new(),
        proof: None,
        mailbox_read_secret: None,
    })?;
    let info = ServerInfo::from_cbor(response.body_for(&[200])?)?;
    if !info.versions.contains(&WIRE_VERSION) {
        return Err(AstraError::Unsupported);
    }
    Ok(info)
}

fn link_response_body(response: &SyncResponse) -> Result<&[u8], AstraError> {
    if response.status == 200 {
        return response.body_for(&[200]);
    }
    if response.body.len() <= MAX_COMMIT_REQUEST_LEN
        && let Ok(error) = SyncErrorBody::from_cbor(&response.body)
    {
        match (response.status, error.error) {
            (403, SyncErrorCode::Unsupported) => return Err(AstraError::Unsupported),
            (403, SyncErrorCode::LinkTokenInvalid) => return Err(AstraError::LinkTokenInvalid),
            (409, SyncErrorCode::AlreadyLinked) => return Err(AstraError::AccountAlreadyLinked),
            _ => {}
        }
    }
    response.body_for(&[200])
}

fn is_hex_account_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn pairing_bearer(
    read: astra_sync::PairingRead<'_>,
    method: SyncMethod,
    body: Vec<u8>,
) -> SyncRequest {
    SyncRequest {
        method,
        url: read.url,
        body,
        proof: None,
        mailbox_read_secret: Some(SecretBytes::from(read.secret.to_vec())),
    }
}

fn send(
    transport: &dyn SyncTransport,
    mut request: SyncRequest,
) -> Result<SyncResponse, AstraError> {
    request.url = sync_address(request.url);
    transport
        .send(request)
        .map_err(|_| AstraError::SyncTransport)
}

fn check_code(input: &str, expected: &str) -> Result<(), AstraError> {
    if input == expected {
        Ok(())
    } else {
        Err(AstraError::SyncIntegrity)
    }
}

fn now_ms() -> Result<u64, AstraError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AstraError::Internal)?
        .as_millis()
        .try_into()
        .map_err(|_| AstraError::Internal)
}

pub(super) fn stamp() -> Result<RequestStamp, AstraError> {
    Ok(RequestStamp {
        now_secs: now_ms()? / 1000,
        jti: astra_crypto::random_bytes()?,
    })
}

#[test]
fn pairing_retries_registry_without_consuming_the_mailbox_again() {
    use astra_sync::{
        HeadRef, MailboxReadResponse, PairingPayload, PairingQr, RequestProof, SealedPairingPayload,
    };
    use zeroize::Zeroizing;

    struct RegistryTransport<F>(F);

    impl<F> SyncTransport for RegistryTransport<F>
    where
        F: Fn(SyncRequest) -> Result<SyncResponse, SyncTransportError> + Send + Sync,
    {
        fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
            (self.0)(request)
        }
    }

    const SYNC_SERVER: &str = "https://sync.example/astra";
    let server_info = ServerInfo {
        pairing_commit_reveal: true,
        account_delete: false,
        versions: vec![WIRE_VERSION],
        signup_mode: SignupMode::Invite,
        connect_url: None,
        receipt_key: astra_crypto::SigningKey::generate()
            .unwrap()
            .verifying_key(),
        limits: Default::default(),
    };
    let now = now_ms().unwrap();
    let mut session =
        astra_sync::PairingOffer::new(SYNC_SERVER.to_owned(), now, &server_info).unwrap();
    let approver = astra_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key()
        .to_bytes();
    let challenge = MailboxReadResponse {
        blob: [[7; 32], approver].concat(),
    }
    .to_cbor()
    .unwrap();
    let (_, _, code) = session.reveal(&challenge, now).unwrap();
    session.accept_reveal(204, code).unwrap();
    let dek_pub = session.qr().dek_pub().unwrap().clone();
    let offer = PairingOffer {
        state: Mutex::new(Some(ReceiverPairing::Offered(session))),
    };
    let code = code.formatted();
    let mut qr = PairingQr::from_cbor(offer.qr().unwrap().bytes()).unwrap();
    qr.set_revealed_dek_pub(dek_pub.as_bytes()).unwrap();
    let payload = PairingPayload::new(
        Zeroizing::new([0x44; 32]),
        0,
        astra_vault::AccountId([0x22; 16]),
        HeadRef {
            seq: 0,
            hash: [0x33; 32],
        },
        vec![],
        vec![],
    )
    .unwrap();
    let mailbox = MailboxReadResponse {
        blob: SealedPairingPayload::seal(&qr, &payload).unwrap().to_cbor(),
    }
    .to_cbor()
    .unwrap();
    let proofs = Arc::new(Mutex::new(Vec::new()));
    let seen = proofs.clone();
    let transport: Arc<dyn SyncTransport> =
        Arc::new(RegistryTransport(move |request: SyncRequest| {
            let mut seen = seen.lock().unwrap();
            if request.mailbox_read_secret.is_some() {
                assert!(seen.is_empty());
                seen.push(None);
                return Ok(SyncResponse {
                    status: 200,
                    body: mailbox.clone(),
                });
            }
            assert_eq!(request.url, format!("{SYNC_SERVER}/v1/registry"));
            let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
            assert_eq!(proof.device().0, *qr.pairing_id());
            seen.push(Some(*proof.jti()));
            if seen.len() == 2 {
                return Err(SyncTransportError::Failed);
            }
            Ok(SyncResponse {
                status: 503,
                body: vec![],
            })
        }));
    assert_eq!(
        verify_pairing(&offer, &code, transport.as_ref()).err(),
        Some(AstraError::SyncTransport)
    );
    assert_eq!(
        verify_pairing(&offer, &code, transport.as_ref()).err(),
        Some(AstraError::SyncHttp { status: 503 })
    );
    let proofs = proofs.lock().unwrap();
    assert_eq!(proofs.len(), 3);
    assert_ne!(proofs[1], proofs[2]);
}

#[test]
fn a_forged_registry_page_ends_the_pairing_catch_up_at_the_first_request() {
    use std::sync::atomic::AtomicUsize;

    struct RegistryTransport<F>(F);

    impl<F> SyncTransport for RegistryTransport<F>
    where
        F: Fn(SyncRequest) -> Result<SyncResponse, SyncTransportError> + Send + Sync,
    {
        fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
            (self.0)(request)
        }
    }

    let directory = std::env::temp_dir().join(format!(
        "astra-ffi-unit-{}",
        HEXLOWER.encode(&astra_crypto::random_bytes::<8>().unwrap())
    ));
    let store = AstraStore::new(
        directory
            .join("vault.sqlite")
            .to_string_lossy()
            .into_owned(),
    );
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    let verified = store.with(|session| Ok(session.store.base_tail())).unwrap();
    let pages = Arc::new(AtomicUsize::new(0));
    let seen = pages.clone();
    let transport = RegistryTransport(move |_: SyncRequest| {
        seen.fetch_add(1, Ordering::SeqCst);
        Ok(SyncResponse {
            status: 200,
            body: RegistryResponse {
                entries: vec![vec![0xa0]; 256],
                receipt: None,
            }
            .to_cbor()
            .unwrap(),
        })
    });
    let key = astra_crypto::SigningKey::generate().unwrap();
    let result = pairing_registry_range(Some(0), 1_000_000, Some(verified), &transport, |after| {
        Ok(RequestProof::sign(
            &key,
            HttpMethod::Get,
            &format!(
                "https://sync.example/astra/v1/registry?after={}",
                after.unwrap()
            ),
            0,
            [0; 16],
            &[],
            astra_vault::AccountId([0x22; 16]),
            astra_vault::DeviceId([0x11; 16]),
        )?)
    });
    assert_eq!(result.err(), Some(AstraError::SyncIntegrity));
    assert_eq!(pages.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_dir_all(directory);
}
