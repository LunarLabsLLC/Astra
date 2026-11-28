use chacha20poly1305::aead::Generate;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CryptoError;

pub const KEY_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    Item,
    VaultManifest,
    Backup,
    SecretPortal,
    RecoveryId,
    RecoverySign,
    RecoverySeal,
}

impl Purpose {
    pub const ALL: [Self; 7] = [
        Self::Item,
        Self::VaultManifest,
        Self::Backup,
        Self::SecretPortal,
        Self::RecoveryId,
        Self::RecoverySign,
        Self::RecoverySeal,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Item => "astra/v1/item",
            Self::VaultManifest => "astra/v1/vault-manifest",
            Self::Backup => "astra/v1/backup",
            Self::SecretPortal => "astra/v1/secret-portal",
            Self::RecoveryId => "astra/v1/recovery-id",
            Self::RecoverySign => "astra/v1/recovery-sign",
            Self::RecoverySeal => "astra/v1/recovery-seal",
        }
    }
}

pub struct SymmetricKey(Zeroizing<[u8; KEY_LEN]>);

impl SymmetricKey {
    pub fn generate() -> Result<Self, CryptoError> {
        <[u8; KEY_LEN]>::try_generate()
            .map(Self::from_bytes)
            .map_err(|_| CryptoError::Random)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn zeroed() -> Self {
        Self::from_bytes([0u8; KEY_LEN])
    }

    pub(crate) fn expose_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }

    pub fn derive(&self, purpose: Purpose) -> SubKey {
        let mut output = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(None, self.0.as_slice())
            .expand(purpose.label().as_bytes(), output.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA-256 output length");
        SubKey {
            bytes: output,
            purpose,
        }
    }
}

pub struct SubKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
    purpose: Purpose,
}

impl SubKey {
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        ikm_hex: String,
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        label: String,
        okm_hex: String,
    }

    #[test]
    fn subkeys_match_the_shared_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../spec/vectors/crypto/hkdf-subkeys.json"
        ))
        .unwrap();
        let root =
            SymmetricKey::from_bytes(hex::decode(&vectors.ikm_hex).unwrap().try_into().unwrap());
        assert_eq!(vectors.cases.len(), Purpose::ALL.len());
        for (purpose, case) in Purpose::ALL.into_iter().zip(&vectors.cases) {
            assert_eq!(purpose.label(), case.label);
            let subkey = root.derive(purpose);
            assert_eq!(subkey.purpose(), purpose);
            assert_eq!(hex::encode(subkey.expose()), case.okm_hex, "{}", case.label);
        }
    }

    #[test]
    fn every_purpose_yields_a_distinct_subkey() {
        let root = SymmetricKey::generate().unwrap();
        let subkeys: std::collections::HashSet<[u8; KEY_LEN]> = Purpose::ALL
            .into_iter()
            .map(|purpose| *root.derive(purpose).expose())
            .collect();
        assert_eq!(subkeys.len(), Purpose::ALL.len());
    }

    #[test]
    fn generated_keys_differ() {
        let first = SymmetricKey::generate().unwrap();
        let second = SymmetricKey::generate().unwrap();
        assert_ne!(*first.0, *second.0);
    }
}
