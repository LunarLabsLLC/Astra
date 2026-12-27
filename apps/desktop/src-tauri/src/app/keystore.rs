use astra_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, KEY_LEN, NONCE_LEN, Nonce, Purpose, SubKey,
    SymmetricKey, decrypt, encrypt,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreError {
    Unavailable,
    Missing,
    Exists,
    Failed,
}

pub trait Keystore: Send + Sync {
    fn available(&self) -> bool;

    fn create(&self, binding: &str) -> Result<DeviceKey, KeystoreError>;

    fn load(&self, binding: &str) -> Result<DeviceKey, KeystoreError>;

    fn remove(&self, binding: &str);

    fn read_anchor(&self, store: &str) -> Result<Option<(u64, [u8; KEY_LEN])>, KeystoreError>;

    fn write_anchor(
        &self,
        store: &str,
        generation: u64,
        digest: &[u8; KEY_LEN],
    ) -> Result<(), KeystoreError>;
}

const ANCHOR_LEN: usize = 8 + KEY_LEN;

pub fn encode_anchor(generation: u64, digest: &[u8; KEY_LEN]) -> Vec<u8> {
    let mut bytes = generation.to_be_bytes().to_vec();
    bytes.extend(digest);
    bytes
}

pub fn decode_anchor(bytes: &[u8]) -> Option<(u64, [u8; KEY_LEN])> {
    if bytes.len() != ANCHOR_LEN {
        return None;
    }
    let (generation, digest) = bytes.split_first_chunk::<8>()?;
    let digest: [u8; KEY_LEN] = digest.try_into().ok()?;
    Some((u64::from_be_bytes(*generation), digest))
}

pub struct DeviceKey(SubKey);

impl DeviceKey {
    pub fn from_secret(secret: &[u8]) -> Result<Self, KeystoreError> {
        let bytes: [u8; KEY_LEN] = secret.try_into().map_err(|_| KeystoreError::Failed)?;
        Ok(Self(
            SymmetricKey::from_bytes(bytes).derive(Purpose::KeyWrap),
        ))
    }

    pub fn generate_secret() -> Result<Zeroizing<[u8; KEY_LEN]>, KeystoreError> {
        astra_crypto::random_bytes::<KEY_LEN>()
            .map(Zeroizing::new)
            .map_err(|_| KeystoreError::Failed)
    }
}

impl DeviceWrappingKey for DeviceKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::generate()?;
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(encrypt(&self.0, &nonce, aad, key)?);
        Ok(wrapped)
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::DeviceKey)?;
        let plaintext = decrypt(&self.0, &Nonce::from_bytes(*nonce), aad, ciphertext)?;
        Ok(Zeroizing::new(plaintext.as_bytes().to_vec()))
    }
}
