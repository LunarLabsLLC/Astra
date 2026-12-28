use astra_vault::{AccountId, DeviceId, Hash, OutgoingRotation, SyncSigner};

use crate::api::{
    DeviceLabelRequest, DevicesResponse, HeadsResponse, MailboxCreateRequest, MailboxKind,
    MailboxReadResponse, RegistryAppendRequest, RegistryAppendResponse, RegistryResponse, VaultPin,
};
use crate::client::{Client, ClientRequest, Operation, RequestStamp, check_pin, exact_head};
use crate::{ServerReceipt, SyncError};

pub const APPEND_VAULT_HEADS_LABEL: &[u8] = b"astra/v1/append-vault-heads";

pub fn append_vault_heads_digest(account: AccountId, heads: &[VaultPin]) -> Hash {
    let mut sorted = heads.to_vec();
    sorted.sort_by_key(|pin| pin.vault.0);
    let mut input = APPEND_VAULT_HEADS_LABEL.to_vec();
    input.extend_from_slice(&account.0);
    input.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for pin in sorted {
        input.extend_from_slice(&pin.vault.0);
        input.extend_from_slice(&pin.seq.to_be_bytes());
        input.extend_from_slice(&pin.hash);
    }
    astra_crypto::sha256(&input)
}

impl Client {
    pub fn vault_pins(&self) -> Vec<VaultPin> {
        self.state
            .vault_ids()
            .filter(|vault| self.state.receipt(*vault).is_some())
            .filter_map(|vault| {
                let (seq, hash, _) = self.state.vault_head(vault)?;
                Some(VaultPin { vault, seq, hash })
            })
            .collect()
    }

    pub fn devices(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        self.list_devices(signer, stamp, "/devices?labels")
    }

    pub fn devices_without_labels(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        self.list_devices(signer, stamp, "/devices")
    }

    fn list_devices(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
        path: &str,
    ) -> Result<ClientRequest, SyncError> {
        self.request(Some(signer), Operation::Devices, path, stamp, Vec::new())
    }

    pub fn accept_devices(
        &self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<DevicesResponse, SyncError> {
        if request.operation != Operation::Devices {
            return Err(SyncError::StaleResponse);
        }
        DevicesResponse::from_cbor(bytes)
    }

    pub fn set_device_label(
        &self,
        signer: &SyncSigner<'_>,
        device: DeviceId,
        epoch: u64,
        label: Vec<u8>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        let body = DeviceLabelRequest {
            device,
            epoch,
            label,
        }
        .to_cbor()?;
        self.request(
            Some(signer),
            Operation::DeviceLabel,
            "/devices/labels",
            stamp,
            body,
        )
    }

    pub fn append_rotation(
        &self,
        signer: &SyncSigner<'_>,
        rotation: &OutgoingRotation,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_none() || self.needs_pull {
            return Err(SyncError::InvalidField);
        }
        exact_head(self.state.registry_head(), rotation.base)?;
        let body = RegistryAppendRequest {
            entries: rotation.entries.clone(),
        }
        .to_cbor()?;
        let digest = append_vault_heads_digest(self.state.account(), &self.vault_pins());
        self.request(
            Some(signer),
            Operation::RotationAppend,
            &format!(
                "/registry?vaults={}",
                data_encoding::HEXLOWER.encode(&digest)
            ),
            stamp,
            body,
        )
    }

    pub fn accept_rotation_append(
        &self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<Vec<u8>, SyncError> {
        if request.operation != Operation::RotationAppend {
            return Err(SyncError::StaleResponse);
        }
        let receipt = RegistryAppendResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(request, &receipt)?;
        Ok(receipt.to_cbor())
    }

    pub fn rotation_heads(
        &self,
        signer: &SyncSigner<'_>,
        device: DeviceId,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        self.request_as(
            Some(signer),
            device,
            Operation::RotationHeads,
            "/heads",
            stamp,
            Vec::new(),
        )
    }

    pub fn accept_rotation_heads(
        &self,
        request: &ClientRequest,
        device: DeviceId,
        bytes: &[u8],
    ) -> Result<ServerReceipt, SyncError> {
        if request.operation != Operation::RotationHeads {
            return Err(SyncError::StaleResponse);
        }
        let receipt = HeadsResponse::from_cbor(bytes)?.parsed_receipt()?;
        let (server, key) = self.state.server_pin().ok_or(SyncError::InvalidField)?;
        receipt.verify_for_pin(server, &key, self.state.account())?;
        if receipt.device != device || receipt.jti != request.stamp.jti {
            return Err(SyncError::Tampered);
        }
        Ok(receipt)
    }

    pub fn rotation_registry(
        &self,
        signer: &SyncSigner<'_>,
        device: DeviceId,
        after: u64,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        self.request_as(
            Some(signer),
            device,
            Operation::RotationRegistry(after),
            &format!("/registry?after={after}"),
            stamp,
            Vec::new(),
        )
    }

    pub fn accept_rotation_registry(
        &self,
        request: &ClientRequest,
        device: DeviceId,
        target: &ServerReceipt,
        bytes: &[u8],
    ) -> Result<Vec<Vec<u8>>, SyncError> {
        if !matches!(request.operation, Operation::RotationRegistry(_)) {
            return Err(SyncError::StaleResponse);
        }
        let response = RegistryResponse::from_cbor(bytes)?;
        if let Some(receipt_bytes) = response.receipt {
            let receipt = ServerReceipt::from_cbor(&receipt_bytes)?;
            let (server, key) = self.state.server_pin().ok_or(SyncError::InvalidField)?;
            receipt.verify_for_pin(server, &key, self.state.account())?;
            if receipt.device != device || receipt.jti != request.stamp.jti {
                return Err(SyncError::Tampered);
            }
            check_pin(target.registry, receipt.registry)?;
            if receipt.time < target.time {
                return Err(SyncError::StaleResponse);
            }
        }
        if response.entries.is_empty() {
            return Err(SyncError::StaleResponse);
        }
        Ok(response.entries)
    }

    pub fn rotation_mailbox(
        &self,
        signer: &SyncSigner<'_>,
        kind: MailboxKind,
        blob: Vec<u8>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if matches!(
            kind,
            MailboxKind::Pairing { .. } | MailboxKind::PairingChallenge { .. }
        ) {
            return Err(SyncError::InvalidField);
        }
        let body = MailboxCreateRequest { kind, blob }.to_cbor()?;
        self.request(
            Some(signer),
            Operation::RotationMailbox,
            "/mailboxes",
            stamp,
            body,
        )
    }

    pub fn read_rotation_mailbox(
        &self,
        signer: &SyncSigner<'_>,
        recovery: bool,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        let (operation, path) = if recovery {
            (Operation::ReadRecoveryMailbox, "/mailboxes/recovery")
        } else {
            (Operation::ReadRotationMailbox, "/mailboxes/rotation")
        };
        self.request(Some(signer), operation, path, stamp, Vec::new())
    }

    pub fn accept_mailbox_read(
        &self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<Vec<u8>, SyncError> {
        if !matches!(
            request.operation,
            Operation::ReadRotationMailbox | Operation::ReadRecoveryMailbox
        ) {
            return Err(SyncError::StaleResponse);
        }
        Ok(MailboxReadResponse::from_cbor(bytes)?.blob)
    }
}
