use std::collections::BTreeMap;

use astra_crypto::{
    Argon2Profile, NONCE_LEN, Nonce, Purpose, SIGNATURE_LEN, Signature, SigningKey, Suite,
    SymmetricKey, TAG_LEN, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::model::MAX_RECORD_LEN;
use crate::{DeviceId, FORMAT_VERSION, ID_LEN, Vault, VaultError, VaultId, VaultKind};

pub const MANIFEST_SIGNATURE_LABEL: &[u8] = b"astra/v1/vault-manifest-signature";
pub const MANIFEST_META_LABEL: &str = "astra/v1/vault-manifest";
pub const MAX_MANIFEST_LEN: usize = MAX_RECORD_LEN + 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestHeader {
    pub vault: VaultId,
    pub kind: VaultKind,
    pub device: DeviceId,
    pub counter: u64,
    pub min_suite: u64,
    pub argon2: Argon2Profile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    header: ManifestHeader,
    nonce: Nonce,
    ciphertext: Vec<u8>,
    body: Vec<u8>,
    signature: Signature,
}

impl SignedManifest {
    pub(crate) fn seal(
        signer: &SigningKey,
        header: ManifestHeader,
        vault_key: &SymmetricKey,
        vault: &Vault,
    ) -> Result<Self, VaultError> {
        Self::seal_with_nonce(signer, header, vault_key, vault, Nonce::generate()?)
    }

    pub(crate) fn seal_with_nonce(
        signer: &SigningKey,
        header: ManifestHeader,
        vault_key: &SymmetricKey,
        vault: &Vault,
        nonce: Nonce,
    ) -> Result<Self, VaultError> {
        let ciphertext = astra_crypto::encrypt(
            &vault_key.derive(Purpose::VaultManifest),
            &nonce,
            &meta_aad(header.vault, header.kind),
            &vault.meta_to_cbor(),
        )?;
        let body = encode(&WireBody {
            v: FORMAT_VERSION,
            ct: ByteBuf::from(ciphertext.clone()),
            kind: header.kind.name().to_owned(),
            nonce: ByteArray::new(*nonce.as_bytes()),
            vault: ByteArray::new(header.vault.0),
            argon2: header.argon2.name().to_owned(),
            device: ByteArray::new(header.device.0),
            counter: header.counter,
            min_suite: header.min_suite,
        });
        let signature = signer.sign(&signed_message(&body));
        Ok(Self {
            header,
            nonce,
            ciphertext,
            body,
            signature,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireSigned = decode_canonical(bytes, MAX_MANIFEST_LEN)?;
        let wire: WireBody = decode_canonical(&signed.body, MAX_MANIFEST_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(wire.min_suite).ok_or(VaultError::UnsupportedSuite)?;
        if wire.ct.len() < TAG_LEN {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            header: ManifestHeader {
                vault: VaultId(wire.vault.into_array()),
                kind: VaultKind::from_name(&wire.kind).ok_or(VaultError::InvalidField)?,
                device: DeviceId(wire.device.into_array()),
                counter: wire.counter,
                min_suite: wire.min_suite,
                argon2: Argon2Profile::from_name(&wire.argon2).ok_or(VaultError::InvalidField)?,
            },
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_vec(),
            body: signed.body.into_vec(),
            signature: Signature::from_bytes(signed.signature.into_array()),
        })
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireSigned {
            body: ByteBuf::from(self.body.clone()),
            signature: ByteArray::new(self.signature.to_bytes()),
        })
    }

    pub fn unverified_header(&self) -> &ManifestHeader {
        &self.header
    }

    pub fn verify(&self, signer: &VerifyingKey) -> Result<&ManifestHeader, VaultError> {
        signer.verify(&signed_message(&self.body), &self.signature)?;
        Ok(&self.header)
    }

    pub(crate) fn open(
        &self,
        signer: &VerifyingKey,
        vault_key: &SymmetricKey,
    ) -> Result<Vault, VaultError> {
        let header = self.verify(signer)?;
        let meta = astra_crypto::decrypt(
            &vault_key.derive(Purpose::VaultManifest),
            &self.nonce,
            &meta_aad(header.vault, header.kind),
            &self.ciphertext,
        )?;
        Vault::from_meta_cbor(header.kind, meta.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestHistory {
    min_suite: u64,
    argon2: Argon2Profile,
    latest: Option<DeviceId>,
    counters: BTreeMap<DeviceId, (u64, Vec<u8>)>,
}

impl ManifestHistory {
    pub fn new(min_suite: u64, argon2: Argon2Profile) -> Self {
        Self {
            min_suite,
            argon2,
            latest: None,
            counters: BTreeMap::new(),
        }
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub fn argon2(&self) -> Argon2Profile {
        self.argon2
    }

    pub fn latest(&self) -> Option<DeviceId> {
        self.latest
    }

    pub fn counter(&self, device: DeviceId) -> Option<u64> {
        self.counters.get(&device).map(|(counter, _)| *counter)
    }

    pub fn check(&self, manifest: &SignedManifest) -> Result<(), VaultError> {
        let header = &manifest.header;
        if header.min_suite < self.min_suite || header.argon2.is_weaker_than(self.argon2) {
            return Err(VaultError::Downgrade);
        }
        match self.counters.get(&header.device) {
            Some((counter, _)) if header.counter < *counter => Err(VaultError::Rollback),
            Some((counter, body)) if header.counter == *counter && *body != manifest.body => {
                Err(VaultError::Rollback)
            }
            _ => Ok(()),
        }
    }

    pub fn accept(&mut self, manifest: &SignedManifest) -> Result<(), VaultError> {
        self.check(manifest)?;
        let header = &manifest.header;
        self.min_suite = header.min_suite;
        self.argon2 = header.argon2;
        self.latest = Some(header.device);
        self.counters
            .insert(header.device, (header.counter, manifest.body.clone()));
        Ok(())
    }

    pub(crate) fn devices(&self) -> impl Iterator<Item = (&DeviceId, &(u64, Vec<u8>))> {
        self.counters.iter()
    }

    pub(crate) fn keep_only(&mut self, device: DeviceId) {
        self.counters.retain(|known, _| *known == device);
    }

    pub(crate) fn restore_latest(&mut self, device: DeviceId) {
        self.latest = Some(device);
    }

    pub(crate) fn restore_counter(&mut self, device: DeviceId, counter: u64, body: Vec<u8>) {
        self.counters.insert(device, (counter, body));
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [MANIFEST_SIGNATURE_LABEL, body].concat()
}

fn meta_aad(vault: VaultId, kind: VaultKind) -> Vec<u8> {
    encode(&(
        MANIFEST_META_LABEL,
        FORMAT_VERSION,
        ByteArray::new(vault.0),
        kind.name(),
    ))
}

#[derive(Serialize, Deserialize)]
struct WireSigned {
    body: ByteBuf,
    signature: ByteArray<SIGNATURE_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    v: u64,
    ct: ByteBuf,
    kind: String,
    nonce: ByteArray<NONCE_LEN>,
    vault: ByteArray<ID_LEN>,
    argon2: String,
    device: ByteArray<ID_LEN>,
    counter: u64,
    min_suite: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::error_name;

    #[derive(serde::Deserialize)]
    struct Vectors {
        device_seed_hex: String,
        device_public_key_hex: String,
        vault_key_hex: String,
        nonce_hex: String,
        vault_id_hex: String,
        device_id_hex: String,
        name: String,
        order: u64,
        counter: u64,
        min_suite: u64,
        argon2: String,
        kind: String,
        body_hex: String,
        manifest_hex: String,
        history: Vec<HistoryCase>,
        verify_failures: Vec<VerifyFailure>,
        decode_failures: Vec<DecodeFailure>,
    }

    #[derive(serde::Deserialize)]
    struct HistoryCase {
        name: String,
        manifest_hex: String,
        error: Option<String>,
    }

    #[derive(serde::Deserialize)]
    struct VerifyFailure {
        name: String,
        manifest_hex: String,
    }

    #[derive(serde::Deserialize)]
    struct DecodeFailure {
        name: String,
        manifest_hex: String,
        error: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/manifest.json"
        ))
        .unwrap()
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    fn manifest(text: &str) -> SignedManifest {
        SignedManifest::from_cbor(&hex::decode(text).unwrap()).unwrap()
    }

    fn public_key(vectors: &Vectors) -> VerifyingKey {
        VerifyingKey::from_bytes(&array(&vectors.device_public_key_hex)).unwrap()
    }

    #[test]
    fn sealing_matches_the_shared_vector() {
        let vectors = vectors();
        let signer =
            SigningKey::from_seed(SymmetricKey::from_bytes(array(&vectors.device_seed_hex)));
        assert_eq!(signer.verifying_key(), public_key(&vectors));
        let header = ManifestHeader {
            vault: VaultId(array(&vectors.vault_id_hex)),
            kind: VaultKind::from_name(&vectors.kind).unwrap(),
            device: DeviceId(array(&vectors.device_id_hex)),
            counter: vectors.counter,
            min_suite: vectors.min_suite,
            argon2: Argon2Profile::from_name(&vectors.argon2).unwrap(),
        };
        let vault = Vault::new(header.kind, vectors.name.clone(), vectors.order).unwrap();
        let sealed = SignedManifest::seal_with_nonce(
            &signer,
            header,
            &SymmetricKey::from_bytes(array(&vectors.vault_key_hex)),
            &vault,
            Nonce::from_bytes(array(&vectors.nonce_hex)),
        )
        .unwrap();
        assert_eq!(hex::encode(&sealed.body), vectors.body_hex);
        assert_eq!(hex::encode(sealed.to_cbor()), vectors.manifest_hex);
    }

    #[test]
    fn the_shared_vector_verifies_and_opens() {
        let vectors = vectors();
        let decoded = manifest(&vectors.manifest_hex);
        assert_eq!(hex::encode(decoded.to_cbor()), vectors.manifest_hex);
        let header = decoded.verify(&public_key(&vectors)).unwrap();
        assert_eq!(header.counter, vectors.counter);
        assert_eq!(header.device, DeviceId(array(&vectors.device_id_hex)));
        let vault = decoded
            .open(
                &public_key(&vectors),
                &SymmetricKey::from_bytes(array(&vectors.vault_key_hex)),
            )
            .unwrap();
        assert_eq!(
            (vault.name(), vault.order(), vault.kind()),
            (vectors.name.as_str(), vectors.order, VaultKind::Personal)
        );
        assert!(
            decoded
                .open(&public_key(&vectors), &SymmetricKey::from_bytes([0; 32]))
                .is_err()
        );
    }

    #[test]
    fn history_rejects_rollback_forks_and_downgrades() {
        let vectors = vectors();
        let mut history = ManifestHistory::new(Suite::One.id(), Argon2Profile::Constrained);
        history.accept(&manifest(&vectors.manifest_hex)).unwrap();
        assert_eq!(history.argon2(), Argon2Profile::Standard);
        assert_eq!(
            history.counter(DeviceId(array(&vectors.device_id_hex))),
            Some(vectors.counter)
        );
        for case in &vectors.history {
            let candidate = manifest(&case.manifest_hex);
            assert!(
                candidate.verify(&public_key(&vectors)).is_ok(),
                "{}",
                case.name
            );
            match &case.error {
                Some(error) => assert_eq!(
                    error_name(history.check(&candidate).unwrap_err()),
                    error,
                    "{}",
                    case.name
                ),
                None => history.accept(&candidate).unwrap(),
            }
        }
        assert_eq!(
            history.counter(DeviceId(array(&vectors.device_id_hex))),
            Some(vectors.counter + 1)
        );
    }

    #[test]
    fn a_lower_minimum_suite_is_a_downgrade() {
        let vectors = vectors();
        let history = ManifestHistory::new(Suite::One.id() + 1, Argon2Profile::Constrained);
        assert_eq!(
            history.check(&manifest(&vectors.manifest_hex)).err(),
            Some(VaultError::Downgrade)
        );
    }

    #[test]
    fn forged_or_tampered_signatures_fail() {
        let vectors = vectors();
        assert!(!vectors.verify_failures.is_empty());
        for case in &vectors.verify_failures {
            assert_eq!(
                manifest(&case.manifest_hex)
                    .verify(&public_key(&vectors))
                    .err(),
                Some(VaultError::Crypto(astra_crypto::CryptoError::Signature)),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn malformed_manifests_are_rejected() {
        let vectors = vectors();
        for case in &vectors.decode_failures {
            let error = SignedManifest::from_cbor(&hex::decode(&case.manifest_hex).unwrap())
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.name));
            assert_eq!(error_name(error), case.error, "{}", case.name);
        }
    }
}
