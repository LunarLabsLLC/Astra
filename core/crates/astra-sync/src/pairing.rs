use std::fmt;

use astra_crypto::{
    KEY_LEN, PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SealedBytes, SealingKey, SealingPublicKey,
    Suite, SymmetricKey, TAG_LEN, VerifyingKey, seal_bytes, sha256,
};
use astra_vault::{AccountId, Hash, ID_LEN, ServerReceipt};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use zeroize::Zeroizing;

use crate::SyncError;
use crate::api::{
    HeadRef, MAX_MAILBOX_BLOB_LEN, MAX_VAULTS_PER_ACCOUNT, VaultPin, WireHeadRef, WireVaultPin,
};
use crate::cbor::{SecretArray, SecretSlice, decode_canonical, encode, encode_secret};
use crate::url::validate_server_url;

pub const PAIRING_VERSION: u64 = 3;
pub const PAIRING_VERSION_XWING: u64 = 4;
pub const PAIRING_TRANSCRIPT_LABEL: &[u8] = b"astra/v1/pairing-transcript";
pub const PAIRING_COMMIT_LABEL: &[u8] = b"astra/v1/pairing-commit";
pub const PAIRING_CHALLENGE_ID_LABEL: &[u8] = b"astra/v1/pairing-challenge-id";
pub const PAIRING_DEK_HASH_LABEL: &[u8] = b"astra/v1/pairing-dek";
pub const PAIRING_BLOB_INFO: &[u8] = b"astra/v1/pairing-blob";
pub const PAIRING_OFFLINE_SERVER: &str = "offline";
pub const PAIRING_ID_LEN: usize = ID_LEN;
pub const READ_SECRET_LEN: usize = KEY_LEN;
pub const MAX_PAIRING_QR_LEN: usize = 4 * 1024;
pub const MAX_PAIRING_PAYLOAD_LEN: usize = MAX_MAILBOX_BLOB_LEN;
pub const MAX_PAIRING_RECEIPTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationCode(u32);

impl VerificationCode {
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    pub fn formatted(self) -> String {
        format!("{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Display for VerificationCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

pub fn pairing_dek_hash(dek_pub: &SealingPublicKey) -> Hash {
    let bytes = dek_pub.as_bytes();
    let mut preimage = Vec::with_capacity(PAIRING_DEK_HASH_LABEL.len() + 8 + bytes.len());
    preimage.extend_from_slice(PAIRING_DEK_HASH_LABEL);
    preimage.extend_from_slice(&dek_pub.suite().id().to_be_bytes());
    preimage.extend_from_slice(bytes);
    sha256(&preimage)
}

pub struct PairingQr {
    version: u64,
    pairing_id: [u8; PAIRING_ID_LEN],
    read_secret: Zeroizing<[u8; READ_SECRET_LEN]>,
    dek_pub: Option<SealingPublicKey>,
    dek_suite: Suite,
    dek_hash: Hash,
    dsk_pub: VerifyingKey,
    server: String,
    expiry: u64,
    commit: Hash,
}

impl PairingQr {
    pub fn new(
        pairing_id: [u8; PAIRING_ID_LEN],
        read_secret: Zeroizing<[u8; READ_SECRET_LEN]>,
        dek_pub: SealingPublicKey,
        dsk_pub: VerifyingKey,
        server: String,
        expiry: u64,
        commit: Hash,
    ) -> Result<Self, SyncError> {
        validate_pairing_server(&server)?;
        let dek_suite = dek_pub.suite();
        let dek_hash = pairing_dek_hash(&dek_pub);
        let version = if dek_suite == Suite::Two {
            PAIRING_VERSION_XWING
        } else {
            PAIRING_VERSION
        };
        Ok(Self {
            version,
            pairing_id,
            read_secret,
            dek_pub: Some(dek_pub),
            dek_suite,
            dek_hash,
            dsk_pub,
            server,
            expiry,
            commit,
        })
    }

    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        validate_pairing_server(&self.server)?;
        let bytes = if self.version == PAIRING_VERSION_XWING {
            encode_secret(
                &WirePairingQrV4Ref {
                    v: PAIRING_VERSION_XWING,
                    commit: ByteArray::new(self.commit),
                    expiry: self.expiry,
                    server: &self.server,
                    dek_hash: ByteArray::new(self.dek_hash),
                    dek_suite: self.dek_suite.id(),
                    dsk_pub: ByteArray::new(self.dsk_pub.to_bytes()),
                    pairing_id: ByteArray::new(self.pairing_id),
                    read_secret: SecretSlice(self.read_secret.as_slice()),
                },
                256,
            )
        } else {
            let dek_pub = self.dek_pub()?;
            encode_secret(
                &WirePairingQrRef {
                    v: PAIRING_VERSION,
                    commit: ByteArray::new(self.commit),
                    expiry: self.expiry,
                    server: &self.server,
                    dek_pub: ByteArray::new(dek_pub.fingerprint()),
                    dsk_pub: ByteArray::new(self.dsk_pub.to_bytes()),
                    pairing_id: ByteArray::new(self.pairing_id),
                    read_secret: SecretSlice(self.read_secret.as_slice()),
                },
                256,
            )
        };
        if bytes.len() > MAX_PAIRING_QR_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        if let Ok(wire) = decode_canonical::<WirePairingQr>(bytes, MAX_PAIRING_QR_LEN) {
            if wire.v != PAIRING_VERSION {
                return Err(SyncError::UnsupportedVersion);
            }
            validate_pairing_server(&wire.server)?;
            let dek_pub = SealingPublicKey::from_bytes(wire.dek_pub.into_array())?;
            let dek_hash = pairing_dek_hash(&dek_pub);
            return Ok(Self {
                version: PAIRING_VERSION,
                pairing_id: wire.pairing_id.into_array(),
                read_secret: wire.read_secret.0,
                dek_pub: Some(dek_pub),
                dek_suite: Suite::One,
                dek_hash,
                dsk_pub: VerifyingKey::from_bytes(&wire.dsk_pub.into_array())?,
                server: wire.server,
                expiry: wire.expiry,
                commit: wire.commit.into_array(),
            });
        }
        let wire: WirePairingQrV4 = decode_canonical(bytes, MAX_PAIRING_QR_LEN)?;
        if wire.v != PAIRING_VERSION_XWING {
            return Err(SyncError::UnsupportedVersion);
        }
        let dek_suite = Suite::from_sealing_id(wire.dek_suite)
            .filter(|suite| *suite == Suite::Two)
            .ok_or(SyncError::UnsupportedSuite)?;
        validate_pairing_server(&wire.server)?;
        Ok(Self {
            version: PAIRING_VERSION_XWING,
            pairing_id: wire.pairing_id.into_array(),
            read_secret: wire.read_secret.0,
            dek_pub: None,
            dek_suite,
            dek_hash: wire.dek_hash.into_array(),
            dsk_pub: VerifyingKey::from_bytes(&wire.dsk_pub.into_array())?,
            server: wire.server,
            expiry: wire.expiry,
            commit: wire.commit.into_array(),
        })
    }

    pub const fn version(&self) -> u64 {
        self.version
    }

    pub const fn dek_suite(&self) -> Suite {
        self.dek_suite
    }

    pub const fn dek_hash(&self) -> Hash {
        self.dek_hash
    }

    pub fn set_revealed_dek_pub(&mut self, bytes: &[u8]) -> Result<(), SyncError> {
        let dek = SealingPublicKey::from_suite_bytes(self.dek_suite, bytes)?;
        if pairing_dek_hash(&dek) != self.dek_hash {
            return Err(SyncError::Tampered);
        }
        if let Some(existing) = &self.dek_pub
            && existing != &dek
        {
            return Err(SyncError::Tampered);
        }
        self.dek_pub = Some(dek);
        Ok(())
    }

    pub const fn pairing_id(&self) -> &[u8; PAIRING_ID_LEN] {
        &self.pairing_id
    }

    pub fn read_secret(&self) -> &[u8; READ_SECRET_LEN] {
        &self.read_secret
    }

    pub fn read_secret_hash(&self) -> Hash {
        sha256(self.read_secret.as_slice())
    }

    pub fn dek_pub(&self) -> Result<&SealingPublicKey, SyncError> {
        self.dek_pub.as_ref().ok_or(SyncError::InvalidField)
    }

    pub const fn dsk_pub(&self) -> VerifyingKey {
        self.dsk_pub
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn challenge_id(&self) -> [u8; PAIRING_ID_LEN] {
        let digest = sha256(&[PAIRING_CHALLENGE_ID_LABEL, &self.pairing_id].concat());
        let mut id = [0; PAIRING_ID_LEN];
        id.copy_from_slice(&digest[..PAIRING_ID_LEN]);
        id
    }

    pub const fn commit(&self) -> Hash {
        self.commit
    }

    pub const fn expiry(&self) -> u64 {
        self.expiry
    }
}

pub fn pairing_transcript_hash(qr: &PairingQr) -> Result<Hash, SyncError> {
    let encoded = qr.to_cbor()?;
    let mut preimage = Zeroizing::new(Vec::with_capacity(
        PAIRING_TRANSCRIPT_LABEL.len() + encoded.len(),
    ));
    preimage.extend_from_slice(PAIRING_TRANSCRIPT_LABEL);
    preimage.extend_from_slice(encoded.as_slice());
    Ok(sha256(preimage.as_slice()))
}

pub fn pairing_commitment(nonce: &Hash) -> Hash {
    let mut bytes = Zeroizing::new(Vec::with_capacity(PAIRING_COMMIT_LABEL.len() + nonce.len()));
    bytes.extend_from_slice(PAIRING_COMMIT_LABEL);
    bytes.extend_from_slice(nonce);
    sha256(&bytes)
}

pub fn pairing_verification_code(
    qr: &PairingQr,
    nonce_new: &Hash,
    nonce_approver: &[u8],
) -> Result<VerificationCode, SyncError> {
    if nonce_approver.is_empty() {
        return Err(SyncError::InvalidField);
    }
    if nonce_approver.len() > crate::api::MAX_PAIRING_CHALLENGE_LEN {
        return Err(SyncError::TooLarge);
    }
    if pairing_commitment(nonce_new) != qr.commit {
        return Err(SyncError::Tampered);
    }
    let qr = qr.to_cbor()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        qr.len() + PAIRING_TRANSCRIPT_LABEL.len() + nonce_new.len() + nonce_approver.len(),
    ));
    bytes.extend_from_slice(PAIRING_TRANSCRIPT_LABEL);
    bytes.extend_from_slice(&qr);
    bytes.extend_from_slice(nonce_new);
    bytes.extend_from_slice(nonce_approver);
    let digest = sha256(&bytes);
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(VerificationCode(raw % 1_000_000))
}

pub fn pairing_aad(qr: &PairingQr) -> Result<Vec<u8>, SyncError> {
    let transcript = pairing_transcript_hash(qr)?;
    let dek_pub = qr.dek_pub()?;
    if qr.version == PAIRING_VERSION_XWING {
        return Ok(encode(&WirePairingAadV4 {
            v: PAIRING_VERSION_XWING,
            server: qr.server.clone(),
            dek_pub: ByteBuf::from(dek_pub.as_bytes().to_vec()),
            dsk_pub: ByteArray::new(qr.dsk_pub.to_bytes()),
            dek_hash: ByteArray::new(qr.dek_hash),
            dek_suite: qr.dek_suite.id(),
            pairing_id: ByteArray::new(qr.pairing_id),
            transcript: ByteArray::new(transcript),
        }));
    }
    Ok(encode(&WirePairingAad {
        v: PAIRING_VERSION,
        server: qr.server.clone(),
        dek_pub: ByteArray::new(dek_pub.fingerprint()),
        dsk_pub: ByteArray::new(qr.dsk_pub.to_bytes()),
        pairing_id: ByteArray::new(qr.pairing_id),
        transcript: ByteArray::new(transcript),
    }))
}

pub struct PairingPayload {
    user_key: Zeroizing<[u8; KEY_LEN]>,
    epoch: u64,
    account: AccountId,
    registry: HeadRef,
    vaults: Vec<VaultPin>,
    receipts: Vec<Vec<u8>>,
    recovery_blob: Option<Vec<u8>>,
}

impl PairingPayload {
    pub fn new(
        user_key: Zeroizing<[u8; KEY_LEN]>,
        epoch: u64,
        account: AccountId,
        registry: HeadRef,
        vaults: Vec<VaultPin>,
        receipts: Vec<Vec<u8>>,
    ) -> Result<Self, SyncError> {
        let payload = Self {
            user_key,
            epoch,
            account,
            registry,
            vaults,
            receipts,
            recovery_blob: None,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WirePairingPayload = decode_canonical(bytes, MAX_PAIRING_PAYLOAD_LEN)?;
        if wire.v != PAIRING_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let payload = Self {
            user_key: wire.user_key.0,
            epoch: wire.epoch,
            account: AccountId(wire.account.into_array()),
            registry: wire.registry.into_ref(),
            vaults: wire
                .vaults
                .into_iter()
                .map(WireVaultPin::into_pin)
                .collect(),
            recovery_blob: wire.recovery_blob.map(ByteBuf::into_vec),
            receipts: wire.receipts.into_iter().map(ByteBuf::into_vec).collect(),
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        self.validate()?;
        let bytes = encode_secret(
            &WirePairingPayloadRef {
                v: PAIRING_VERSION,
                epoch: self.epoch,
                vaults: self
                    .vaults
                    .iter()
                    .copied()
                    .map(WireVaultPin::from_pin)
                    .collect(),
                account: ByteArray::new(self.account.0),
                receipts: self
                    .receipts
                    .iter()
                    .map(|receipt| Bytes::new(receipt))
                    .collect(),
                registry: WireHeadRef::from_ref(self.registry),
                recovery_blob: self.recovery_blob.as_deref().map(Bytes::new),
                user_key: SecretSlice(self.user_key.as_slice()),
            },
            512,
        );
        if bytes.len() > MAX_PAIRING_PAYLOAD_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn user_key(&self) -> SymmetricKey {
        let mut copy = Zeroizing::new([0u8; KEY_LEN]);
        copy.copy_from_slice(self.user_key.as_slice());
        SymmetricKey::from_zeroizing(copy)
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn account(&self) -> AccountId {
        self.account
    }

    pub const fn registry(&self) -> HeadRef {
        self.registry
    }

    pub fn vaults(&self) -> &[VaultPin] {
        &self.vaults
    }

    pub(crate) fn with_recovery_blob(mut self, blob: Option<Vec<u8>>) -> Self {
        self.recovery_blob = blob;
        self
    }

    pub(crate) fn recovery_blob(&self) -> Option<&[u8]> {
        self.recovery_blob.as_deref()
    }

    pub fn receipts(&self) -> &[Vec<u8>] {
        &self.receipts
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.vaults.len() > MAX_VAULTS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        if !self
            .vaults
            .windows(2)
            .all(|pair| pair[0].vault < pair[1].vault)
        {
            return Err(SyncError::NonCanonical);
        }
        if self.receipts.len() > MAX_PAIRING_RECEIPTS {
            return Err(SyncError::TooLarge);
        }
        for receipt in &self.receipts {
            let parsed = ServerReceipt::from_cbor(receipt)?;
            if parsed.account != self.account {
                return Err(SyncError::InvalidField);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPairingPayload {
    pub pairing_id: [u8; PAIRING_ID_LEN],
    pub suite: Suite,
    pub encapped: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl SealedPairingPayload {
    pub fn seal(qr: &PairingQr, payload: &PairingPayload) -> Result<Self, SyncError> {
        let plaintext = payload.to_cbor()?;
        let aad = pairing_aad(qr)?;
        let dek_pub = qr.dek_pub()?;
        let sealed = seal_bytes(dek_pub, PAIRING_BLOB_INFO, &aad, plaintext.as_slice())?;
        let envelope = Self {
            pairing_id: qr.pairing_id,
            suite: sealed.suite,
            encapped: sealed.encapped,
            ciphertext: sealed.ciphertext,
        };
        if envelope.to_cbor().len() > MAX_PAIRING_PAYLOAD_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(envelope)
    }

    pub fn open(&self, dek: &SealingKey, qr: &PairingQr) -> Result<PairingPayload, SyncError> {
        if self.pairing_id != qr.pairing_id {
            return Err(SyncError::InvalidField);
        }
        let aad = pairing_aad(qr)?;
        let sealed = SealedBytes {
            suite: self.suite,
            encapped: self.encapped.clone(),
            ciphertext: self.ciphertext.clone(),
        };
        let plaintext = dek
            .open_bytes(PAIRING_BLOB_INFO, &aad, &sealed)
            .map_err(|_| SyncError::Tampered)?;
        PairingPayload::from_cbor(plaintext.as_bytes())
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        let v = if self.suite == Suite::Two {
            PAIRING_VERSION_XWING
        } else {
            PAIRING_VERSION
        };
        encode(&WireSealedPairingPayload {
            v,
            ct: ByteBuf::from(self.ciphertext.clone()),
            enc: ByteBuf::from(self.encapped.clone()),
            suite: self.suite.id(),
            pairing_id: ByteArray::new(self.pairing_id),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSealedPairingPayload = decode_canonical(bytes, MAX_PAIRING_PAYLOAD_LEN)?;
        let expected = match wire.v {
            PAIRING_VERSION => Suite::One,
            PAIRING_VERSION_XWING => Suite::Two,
            _ => return Err(SyncError::UnsupportedVersion),
        };
        let suite = Suite::from_sealed(wire.suite, &wire.enc)
            .filter(|suite| *suite == expected)
            .ok_or(SyncError::UnsupportedSuite)?;
        let encapped = wire.enc.into_vec();
        let ciphertext = wire.ct.into_vec();
        if ciphertext.len() < TAG_LEN {
            return Err(SyncError::Malformed);
        }
        Ok(Self {
            pairing_id: wire.pairing_id.into_array(),
            suite,
            encapped,
            ciphertext,
        })
    }
}

fn validate_pairing_server(server: &str) -> Result<(), SyncError> {
    if server == PAIRING_OFFLINE_SERVER {
        return Ok(());
    }
    validate_server_url(server)
}

#[derive(Serialize)]
struct WirePairingQrRef<'a> {
    v: u64,
    commit: ByteArray<KEY_LEN>,
    expiry: u64,
    server: &'a str,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    read_secret: SecretSlice<'a>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingQr {
    v: u64,
    commit: ByteArray<KEY_LEN>,
    expiry: u64,
    server: String,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    read_secret: SecretArray<READ_SECRET_LEN>,
}

#[derive(Serialize)]
struct WirePairingQrV4Ref<'a> {
    v: u64,
    commit: ByteArray<KEY_LEN>,
    expiry: u64,
    server: &'a str,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    dek_hash: ByteArray<KEY_LEN>,
    dek_suite: u64,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    read_secret: SecretSlice<'a>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingQrV4 {
    v: u64,
    commit: ByteArray<KEY_LEN>,
    expiry: u64,
    server: String,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    dek_hash: ByteArray<KEY_LEN>,
    dek_suite: u64,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    read_secret: SecretArray<READ_SECRET_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingAad {
    v: u64,
    server: String,
    dek_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    transcript: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingAadV4 {
    v: u64,
    server: String,
    dek_pub: ByteBuf,
    dsk_pub: ByteArray<PUBLIC_KEY_LEN>,
    dek_hash: ByteArray<KEY_LEN>,
    dek_suite: u64,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
    transcript: ByteArray<KEY_LEN>,
}

#[derive(Serialize)]
struct WirePairingPayloadRef<'a> {
    v: u64,
    epoch: u64,
    vaults: Vec<WireVaultPin>,
    account: ByteArray<ID_LEN>,
    receipts: Vec<&'a Bytes>,
    registry: WireHeadRef,
    user_key: SecretSlice<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_blob: Option<&'a Bytes>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingPayload {
    v: u64,
    epoch: u64,
    vaults: Vec<WireVaultPin>,
    account: ByteArray<ID_LEN>,
    receipts: Vec<ByteBuf>,
    registry: WireHeadRef,
    user_key: SecretArray<KEY_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_blob: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSealedPairingPayload {
    v: u64,
    ct: ByteBuf,
    enc: ByteBuf,
    suite: u64,
    pairing_id: ByteArray<PAIRING_ID_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use astra_crypto::SigningKey;

    #[test]
    fn xwing_pairing_qr_is_compact_and_binds_revealed_dek_pub() {
        let dek =
            SealingKey::from_seed_for_suite(Suite::Two, &SymmetricKey::from_bytes([0x41; KEY_LEN]))
                .unwrap();
        let other =
            SealingKey::from_seed_for_suite(Suite::Two, &SymmetricKey::from_bytes([0x42; KEY_LEN]))
                .unwrap();
        let dsk = SigningKey::from_seed(SymmetricKey::from_bytes([0x43; KEY_LEN]));
        let nonce_new = [0x44; KEY_LEN];
        let qr = PairingQr::new(
            [0x11; PAIRING_ID_LEN],
            Zeroizing::new([0x22; READ_SECRET_LEN]),
            dek.public_key(),
            dsk.verifying_key(),
            "https://sync.scala.gg/astra".to_owned(),
            1_700_000_600_000,
            pairing_commitment(&nonce_new),
        )
        .unwrap();
        assert_eq!(qr.version(), PAIRING_VERSION_XWING);
        let qr_bytes = qr.to_cbor().unwrap();
        assert!(qr_bytes.len() < 300);

        let mut scanned = PairingQr::from_cbor(&qr_bytes).unwrap();
        assert!(scanned.dek_pub().is_err());
        assert!(
            scanned
                .set_revealed_dek_pub(other.public_key().as_bytes())
                .is_err()
        );
        scanned
            .set_revealed_dek_pub(dek.public_key().as_bytes())
            .unwrap();

        let approver_nonce = [0x55; 32];
        let code_new = pairing_verification_code(&qr, &nonce_new, &approver_nonce).unwrap();
        let code_approver =
            pairing_verification_code(&scanned, &nonce_new, &approver_nonce).unwrap();
        assert_eq!(code_new, code_approver);

        let payload = PairingPayload::new(
            Zeroizing::new([0x66; KEY_LEN]),
            2,
            AccountId([0x77; ID_LEN]),
            HeadRef {
                seq: 1,
                hash: [0x88; KEY_LEN],
            },
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let sealed = SealedPairingPayload::seal(&scanned, &payload).unwrap();
        assert_eq!(sealed.suite, Suite::Two);
        assert_eq!(sealed.encapped.len(), 1120);
        let wire = sealed.to_cbor();
        let decoded = SealedPairingPayload::from_cbor(&wire).unwrap();
        let opened = decoded.open(&dek, &qr).unwrap();
        assert_eq!(
            opened.user_key().user_key_id(),
            payload.user_key().user_key_id()
        );
        assert!(decoded.open(&other, &qr).is_err());
    }
}
