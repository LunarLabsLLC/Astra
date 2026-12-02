use std::collections::BTreeMap;

use astra_vault::{SyncScope, SyncSigner, SyncState, VaultId, VaultStore};

use crate::{
    AccountCreateRequest, AccountCreateResponse, AccountLinkOutcome, AccountLinkRequest,
    AccountLinkResponse, AccountLinkStatusResponse, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, CounterDrift, HeadRef, HeadsResponse, HttpMethod, JTI_LEN,
    RegistryResponse, RequestProof, ServerReceipt, SyncError, SyncErrorBody, SyncErrorCode,
    counter_drift, validate_server_url,
};

pub struct Client {
    pub(crate) state: SyncState,
    pub(crate) needs_pull: bool,
    moving_heads: Option<[ServerReceipt; 2]>,
}

#[derive(Clone, Copy)]
pub struct RequestStamp {
    pub now_secs: u64,
    pub jti: [u8; JTI_LEN],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    PairingAppend,
    PairingMailbox,
    Register,
    AccountLinkStatus,
    AccountLink,
    Heads,
    Registry(HeadRef),
    ReadVault(VaultId, Option<HeadRef>),
    WriteVault(VaultId),
}

pub struct ClientRequest {
    method: HttpMethod,
    url: String,
    body: Vec<u8>,
    proof: Option<String>,
    stamp: RequestStamp,
    operation: Operation,
}

impl ClientRequest {
    pub fn method(&self) -> HttpMethod {
        self.method
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn proof(&self) -> Option<&str> {
        self.proof.as_deref()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Accepted,
    HeadMoved,
}

pub struct VaultPush {
    request: ClientRequest,
    first_upload: bool,
    base: Option<(u64, crate::Hash, u64)>,
    registry: (u64, crate::Hash),
}

impl VaultPush {
    pub fn request(&self) -> &ClientRequest {
        &self.request
    }
}

pub struct Pull<'a> {
    client: &'a mut Client,
    candidate: SyncState,
    receipt: ServerReceipt,
}

impl Client {
    pub fn open(store: &VaultStore) -> Result<Self, SyncError> {
        let state = store.sync_checkpoint()?;
        let (server, _) = state.server_pin().ok_or(SyncError::InvalidField)?;
        validate_server_url(server)?;
        Ok(Self {
            state,
            needs_pull: false,
            moving_heads: None,
        })
    }

    pub fn state(&self) -> &SyncState {
        &self.state
    }

    pub fn turn_on_sync(
        store: &mut VaultStore,
        server: &str,
        receipt_key: astra_crypto::VerifyingKey,
    ) -> Result<Self, SyncError> {
        validate_server_url(server)?;
        let state = store.prepare_server_pin(server, receipt_key)?;
        Ok(Self {
            state,
            needs_pull: false,
            moving_heads: None,
        })
    }

    pub fn latest_receipt(&self, vault: VaultId) -> Option<&ServerReceipt> {
        self.state.receipt(vault)
    }

    pub fn last_synced(&self, vault: VaultId) -> Option<u64> {
        self.latest_receipt(vault).map(|receipt| receipt.time)
    }

    pub fn register(
        &self,
        invite: Option<Vec<u8>>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_some() {
            return Err(SyncError::InvalidField);
        }
        let body = AccountCreateRequest {
            entries: self.state.registry_entries().to_vec(),
            invite,
        }
        .to_cbor()?;
        self.request(None, Operation::Register, "/accounts", stamp, body)
    }

    pub fn accept_registration(
        &mut self,
        store: &mut VaultStore,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        if self.state.registry_receipt().is_some() || request.operation != Operation::Register {
            return Err(SyncError::InvalidField);
        }
        let receipt = AccountCreateResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(request, &receipt)?;
        exact_head(self.state.registry_head(), receipt.registry)?;
        if !receipt.vaults.is_empty() {
            return Err(SyncError::InvalidField);
        }
        store.persist_sync(&mut self.state, &receipt.to_cbor(), SyncScope::Registration)?;
        Ok(())
    }

    pub fn account_link_status(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_none() {
            return Err(SyncError::InvalidField);
        }
        self.request(
            Some(signer),
            Operation::AccountLinkStatus,
            "/account/link",
            stamp,
            Vec::new(),
        )
    }

    pub fn accept_account_link_status(
        &self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<bool, SyncError> {
        if self.state.registry_receipt().is_none()
            || request.operation != Operation::AccountLinkStatus
        {
            return Err(SyncError::InvalidField);
        }
        let response = AccountLinkStatusResponse::from_cbor(bytes)?;
        let receipt = response.parsed_receipt()?;
        self.verify_link_receipt(request, &receipt)?;
        Ok(response.linked)
    }

    pub fn link_account(
        &self,
        signer: &SyncSigner<'_>,
        token: Vec<u8>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_none() {
            return Err(SyncError::InvalidField);
        }
        let body = AccountLinkRequest { token }.to_cbor()?;
        self.request(
            Some(signer),
            Operation::AccountLink,
            "/account/link",
            stamp,
            body,
        )
    }

    pub fn accept_account_link(
        &self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<AccountLinkOutcome, SyncError> {
        if self.state.registry_receipt().is_none() || request.operation != Operation::AccountLink {
            return Err(SyncError::InvalidField);
        }
        let response = AccountLinkResponse::from_cbor(bytes)?;
        let receipt = response.parsed_receipt()?;
        self.verify_link_receipt(request, &receipt)?;
        Ok(response.status)
    }

    pub fn push_vault(
        &self,
        signer: &SyncSigner<'_>,
        local: &SyncState,
        vault: VaultId,
        stamp: RequestStamp,
    ) -> Result<VaultPush, SyncError> {
        if self.state.registry_receipt().is_none() || self.needs_pull {
            return Err(SyncError::InvalidField);
        }
        if local.account() != self.state.account() || local.device() != self.state.device() {
            return Err(SyncError::InvalidField);
        }
        let registry = self.state.registry_head();
        exact_head(registry, local.registry_head())?;
        let (commit, mut records) = local.vault_snapshot(vault).ok_or(SyncError::InvalidField)?;
        let base = self.state.vault_head(vault);
        let first_upload = self.state.receipt(vault).is_none();
        let mut candidate = self.state.clone();
        if !first_upload {
            let local_head = local.vault_head(vault).ok_or(SyncError::MissingVault)?;
            let base_head = base.ok_or(SyncError::MissingVault)?;
            if base_head.0.checked_add(1) != Some(local_head.0) {
                return Err(SyncError::StaleResponse);
            }
            let (_, baseline) = self
                .state
                .vault_snapshot(vault)
                .ok_or(SyncError::MissingVault)?;
            let baseline: BTreeMap<_, _> = baseline
                .into_iter()
                .map(|record| (record.item, record))
                .collect();
            records.retain(|record| baseline.get(&record.item) != Some(record));
            candidate.receive_vault(vault, std::slice::from_ref(&commit), records.clone())?;
        }
        let body = CommitWriteRequest {
            history: if first_upload {
                signer.first_upload_history(vault, &commit)?
            } else {
                Vec::new()
            },
            commit,
            records,
            upload: None,
        }
        .to_cbor()
        .map_err(|error| match error {
            SyncError::TooLarge => SyncError::UploadTooLarge,
            error => error,
        })?;
        let request = self.request(
            Some(signer),
            Operation::WriteVault(vault),
            &format!("/vaults/{}/commits", vault_path(vault)),
            stamp,
            body,
        )?;
        Ok(VaultPush {
            request,
            first_upload,
            base,
            registry,
        })
    }

    pub fn accept_push(
        &mut self,
        store: &mut VaultStore,
        push: VaultPush,
        status: u16,
        bytes: &[u8],
    ) -> Result<PushOutcome, SyncError> {
        let Operation::WriteVault(vault) = push.request.operation else {
            return Err(SyncError::InvalidField);
        };
        if self.state.registry_receipt().is_none()
            || push.first_upload == self.state.receipt(vault).is_some()
            || push.base != self.state.vault_head(vault)
            || push.registry != self.state.registry_head()
        {
            return Err(SyncError::StaleResponse);
        }
        if status == 409 && SyncErrorBody::from_cbor(bytes)?.error == SyncErrorCode::HeadMoved {
            self.needs_pull = true;
            return Ok(PushOutcome::HeadMoved);
        }
        if !matches!(status, 200 | 201) {
            return Err(SyncError::InvalidField);
        }
        let receipt = CommitWriteResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(&push.request, &receipt)?;
        exact_head(push.registry, receipt.registry)?;
        let mut candidate = self.state.clone();
        let payload = CommitWriteRequest::from_cbor(push.request.body())?;
        if push.first_upload {
            let local = store.sync_state()?;
            if local.vault_snapshot(vault) != Some((payload.commit, payload.records)) {
                return Err(SyncError::StaleResponse);
            }
            candidate.stage_first_upload(&local, vault)?;
        } else {
            candidate.receive_vault(vault, &[payload.commit], payload.records)?;
        }
        if !receipt.vaults.iter().any(|head| head.vault == vault) {
            return Err(SyncError::MissingVault);
        }
        for head in &receipt.vaults {
            if head.vault != vault && self.state.receipt(head.vault).is_none() {
                return Err(SyncError::MissingVault);
            }
            let expected = candidate
                .vault_head(head.vault)
                .ok_or(SyncError::MissingVault)?;
            exact_head(head_only(expected), (head.seq, head.hash))?;
            check_counter(expected.2, head.counter)?;
        }
        if self
            .latest_receipt(vault)
            .is_some_and(|previous| receipt.time < previous.time)
        {
            return Err(SyncError::StaleResponse);
        }
        store.persist_sync(&mut candidate, &receipt.to_cbor(), SyncScope::Push(vault))?;
        self.state = candidate;
        Ok(PushOutcome::Accepted)
    }

    pub fn heads(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_none() {
            return Err(SyncError::InvalidField);
        }
        self.request(Some(signer), Operation::Heads, "/heads", stamp, Vec::new())
    }

    pub fn begin_pull(
        &mut self,
        store: &VaultStore,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<Pull<'_>, SyncError> {
        if self.state.registry_receipt().is_none() || request.operation != Operation::Heads {
            return Err(SyncError::InvalidField);
        }
        let receipt = HeadsResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(request, &receipt)?;
        check_pin(self.state.registry_head(), receipt.registry)?;
        for previous in self.moving_heads.iter().flatten() {
            check_receipt_progress(previous, &receipt)?;
        }
        if self
            .state
            .registry_receipt()
            .is_some_and(|previous| receipt.time < previous.time)
        {
            return Err(SyncError::StaleResponse);
        }
        let mut local = None;
        for head in &receipt.vaults {
            if let Some((seq, hash, counter)) = self.state.vault_head(head.vault) {
                check_pin((seq, hash), (head.seq, head.hash))?;
                if let Some(drift) = counter_drift(counter, head.counter) {
                    if counter >= head.counter {
                        return Err(SyncError::Counter(drift));
                    }
                    if local.is_none() {
                        local = Some(store.sync_state()?);
                    }
                    let matches_pending = local.as_ref().is_some_and(|local| {
                        local.account() == self.state.account()
                            && local.device() == self.state.device()
                            && local.vault_head(head.vault)
                                == Some((head.seq, head.hash, head.counter))
                    });
                    if !matches_pending {
                        return Err(SyncError::Counter(drift));
                    }
                }
            } else {
                check_counter(0, head.counter)?;
            }
        }
        if self.state.registry_head() == receipt.registry {
            check_vault_set(&self.state, &receipt)?;
        }
        let candidate = self.state.clone();
        Ok(Pull {
            client: self,
            candidate,
            receipt,
        })
    }

    pub(crate) fn request(
        &self,
        signer: Option<&SyncSigner<'_>>,
        operation: Operation,
        path: &str,
        stamp: RequestStamp,
        body: Vec<u8>,
    ) -> Result<ClientRequest, SyncError> {
        let server = self.state.server_pin().ok_or(SyncError::InvalidField)?.0;
        let url = format!("{}/v1{path}", server.trim_end_matches('/'));
        let method = match operation {
            Operation::Register
            | Operation::AccountLink
            | Operation::WriteVault(_)
            | Operation::PairingAppend
            | Operation::PairingMailbox => HttpMethod::Post,
            _ => HttpMethod::Get,
        };
        let proof = signer
            .map(|signer| {
                let account = self.state.account();
                let device = self.state.device();
                RequestProof::sign_with(
                    method,
                    &url,
                    stamp.now_secs,
                    stamp.jti,
                    &body,
                    account,
                    device,
                    |body| Ok(signer.sign_proof(server, account, device, body)?),
                )
                .map(|proof| proof.to_header())
            })
            .transpose()?;
        Ok(ClientRequest {
            method,
            url,
            body,
            proof,
            stamp,
            operation,
        })
    }

    pub(crate) fn verify_receipt(
        &self,
        request: &ClientRequest,
        receipt: &ServerReceipt,
    ) -> Result<(), SyncError> {
        let (server, key) = self.state.server_pin().ok_or(SyncError::InvalidField)?;
        receipt.verify_for_pin(server, &key, self.state.account())?;
        if receipt.device != self.state.device()
            || (request.proof.is_some() && receipt.jti != request.stamp.jti)
        {
            return Err(SyncError::Tampered);
        }
        Ok(())
    }

    fn verify_link_receipt(
        &self,
        request: &ClientRequest,
        receipt: &ServerReceipt,
    ) -> Result<(), SyncError> {
        self.verify_receipt(request, receipt)?;
        check_pin(self.state.registry_head(), receipt.registry)?;
        if self
            .state
            .registry_receipt()
            .is_some_and(|previous| receipt.time < previous.time)
        {
            return Err(SyncError::StaleResponse);
        }
        for head in &receipt.vaults {
            if let Some((seq, hash, counter)) = self.state.vault_head(head.vault) {
                check_pin((seq, hash), (head.seq, head.hash))?;
                if head.counter < counter {
                    return Err(SyncError::Counter(CounterDrift::RolledBack));
                }
            }
        }
        if self.state.registry_head() == receipt.registry {
            for vault in self.state.vault_ids() {
                if self.state.receipt(vault).is_some()
                    && !receipt.vaults.iter().any(|head| head.vault == vault)
                {
                    return Err(SyncError::MissingVault);
                }
            }
        }
        Ok(())
    }
}

impl Pull<'_> {
    pub fn vault_ids(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.receipt.vaults.iter().map(|head| head.vault)
    }

    pub fn registry(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<Option<ClientRequest>, SyncError> {
        let (seq, hash) = self.candidate.registry_head();
        if self.receipt.registry == (seq, hash) {
            return Ok(None);
        }
        self.client
            .request(
                Some(signer),
                Operation::Registry(HeadRef { seq, hash }),
                &format!("/registry?after={seq}"),
                stamp,
                Vec::new(),
            )
            .map(Some)
    }

    pub fn accept_registry(
        &mut self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let (seq, hash) = self.candidate.registry_head();
        if request.operation != Operation::Registry(HeadRef { seq, hash }) {
            return Err(SyncError::StaleResponse);
        }
        let response = RegistryResponse::from_cbor(bytes)?;
        if let Some(bytes) = response.receipt {
            self.verify_read_receipt(request, &bytes)?;
        }
        if response.entries.is_empty() {
            return Err(SyncError::StaleResponse);
        }
        let mut candidate = self.candidate.clone();
        let remaining = self.receipt.registry.0 - seq;
        let count = response
            .entries
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        candidate.receive_registry(&response.entries[..count])?;
        let head = candidate.registry_head();
        check_pin(head, self.receipt.registry)?;
        for previous in self.client.moving_heads.iter().flatten() {
            if head.0 >= previous.registry.0
                && candidate.registry_entry_hash(previous.registry.0) != Some(previous.registry.1)
            {
                return Err(SyncError::Fork);
            }
        }
        if head == self.receipt.registry {
            check_vault_set(&candidate, &self.receipt)?;
        }
        self.candidate = candidate;
        Ok(())
    }

    pub fn vault(
        &self,
        signer: &SyncSigner<'_>,
        vault: VaultId,
        stamp: RequestStamp,
    ) -> Result<Option<ClientRequest>, SyncError> {
        exact_head(self.receipt.registry, self.candidate.registry_head())?;
        check_vault_set(&self.candidate, &self.receipt)?;
        let target = self
            .receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .ok_or(SyncError::MissingVault)?;
        let base = self
            .candidate
            .vault_head(vault)
            .map(|(seq, hash, _)| HeadRef { seq, hash });
        if base
            == Some(HeadRef {
                seq: target.seq,
                hash: target.hash,
            })
        {
            return Ok(None);
        }
        let mut path = format!("/vaults/{}/commits", vault_path(vault));
        if let Some(base) = base {
            path.push_str(&format!("?after={}", base.seq));
        }
        self.client
            .request(
                Some(signer),
                Operation::ReadVault(vault, base),
                &path,
                stamp,
                Vec::new(),
            )
            .map(Some)
    }

    pub fn accept_vault(&mut self, request: &ClientRequest, bytes: &[u8]) -> Result<(), SyncError> {
        let Operation::ReadVault(vault, base) = request.operation else {
            return Err(SyncError::InvalidField);
        };
        if base
            != self
                .candidate
                .vault_head(vault)
                .map(|(seq, hash, _)| HeadRef { seq, hash })
        {
            return Err(SyncError::StaleResponse);
        }
        let target = self
            .receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .cloned()
            .ok_or(SyncError::MissingVault)?;
        let response = CommitsReadResponse::from_cbor(bytes)?;
        if let Some(bytes) = response.receipt {
            self.verify_read_receipt(request, &bytes)?;
        }
        let mut candidate = self.candidate.clone();
        let pins: Vec<_> = self
            .client
            .moving_heads
            .iter()
            .flatten()
            .flat_map(|previous| &previous.vaults)
            .filter(|head| head.vault == vault)
            .cloned()
            .collect();
        candidate.receive_vault_with_pins(vault, &response.commits, response.records, &pins)?;
        let (seq, hash, counter) = candidate.vault_head(vault).ok_or(SyncError::MissingVault)?;
        check_pin((seq, hash), (target.seq, target.hash))?;
        check_counter(counter, target.counter)?;
        self.candidate = candidate;
        Ok(())
    }

    fn verify_read_receipt(
        &mut self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let receipt = ServerReceipt::from_cbor(bytes)?;
        self.client.verify_receipt(request, &receipt)?;
        let advanced = check_receipt_progress(&self.receipt, &receipt)?;
        if receipt.registry == self.candidate.registry_head() {
            check_vault_set(&self.candidate, &receipt)?;
        }
        if advanced {
            if self.client.moving_heads.is_none() {
                self.client.moving_heads = Some([self.receipt.clone(), receipt]);
            }
            self.client.needs_pull = true;
            return Err(SyncError::HeadAdvanced);
        }
        Ok(())
    }

    pub fn finish(mut self, store: &mut VaultStore) -> Result<(), SyncError> {
        exact_head(self.receipt.registry, self.candidate.registry_head())?;
        check_vault_set(&self.candidate, &self.receipt)?;
        for head in &self.receipt.vaults {
            let (seq, hash, counter) = self
                .candidate
                .vault_head(head.vault)
                .ok_or(SyncError::MissingVault)?;
            exact_head((seq, hash), (head.seq, head.hash))?;
            check_counter(counter, head.counter)?;
            if self
                .client
                .latest_receipt(head.vault)
                .is_some_and(|previous| self.receipt.time < previous.time)
            {
                return Err(SyncError::StaleResponse);
            }
        }
        store.persist_sync(
            &mut self.candidate,
            &self.receipt.to_cbor(),
            SyncScope::Pull,
        )?;
        self.client.state = self.candidate;
        self.client.needs_pull = false;
        self.client.moving_heads = None;
        Ok(())
    }
}

pub(crate) fn vault_path(vault: VaultId) -> String {
    data_encoding::HEXLOWER.encode(&vault.0)
}

fn head_only((seq, hash, _): (u64, crate::Hash, u64)) -> (u64, crate::Hash) {
    (seq, hash)
}

fn check_receipt_progress(
    previous: &ServerReceipt,
    current: &ServerReceipt,
) -> Result<bool, SyncError> {
    check_pin(previous.registry, current.registry)?;
    let mut advanced = current.registry.0 > previous.registry.0;
    for old in &previous.vaults {
        if let Some(new) = current.vaults.iter().find(|head| head.vault == old.vault) {
            check_pin((old.seq, old.hash), (new.seq, new.hash))?;
            advanced |= new.seq > old.seq;
            if old.seq == new.seq || new.counter < old.counter {
                check_counter(old.counter, new.counter)?;
            }
        }
    }
    if current.time < previous.time {
        return Err(SyncError::StaleResponse);
    }
    Ok(advanced)
}

fn check_vault_set(state: &SyncState, receipt: &ServerReceipt) -> Result<(), SyncError> {
    if !state
        .vault_ids()
        .eq(receipt.vaults.iter().map(|head| head.vault))
    {
        return Err(SyncError::MissingVault);
    }
    Ok(())
}

fn check_pin(pin: (u64, crate::Hash), head: (u64, crate::Hash)) -> Result<(), SyncError> {
    if head.0 < pin.0 {
        return Err(SyncError::Vault(astra_vault::VaultError::Rollback));
    }
    if head.0 == pin.0 && head.1 != pin.1 {
        return Err(SyncError::Fork);
    }
    Ok(())
}

pub(crate) fn exact_head(
    pin: (u64, crate::Hash),
    head: (u64, crate::Hash),
) -> Result<(), SyncError> {
    check_pin(pin, head)?;
    if pin != head {
        return Err(SyncError::StaleResponse);
    }
    Ok(())
}

fn check_counter(local: u64, server: u64) -> Result<(), SyncError> {
    if let Some(drift) = counter_drift(local, server) {
        return Err(SyncError::Counter(drift));
    }
    Ok(())
}
