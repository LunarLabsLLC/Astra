#![allow(dead_code)]

use std::path::PathBuf;

use astra_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey,
};
use astra_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use zeroize::Zeroizing;

pub struct MemoryDeviceKey(SubKey);

impl MemoryDeviceKey {
    pub fn new() -> Self {
        Self(SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap))
    }
}

impl DeviceWrappingKey for MemoryDeviceKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::generate()?;
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(astra_crypto::encrypt(&self.0, &nonce, aad, key)?);
        Ok(wrapped)
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::DeviceKey)?;
        let plaintext =
            astra_crypto::decrypt(&self.0, &Nonce::from_bytes(*nonce), aad, ciphertext)?;
        Ok(Zeroizing::new(plaintext.as_bytes().to_vec()))
    }
}

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let name = hex::encode(astra_crypto::random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!("astra-vault-test-{name}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn otp(issuer: &str, account: &str, secret: &[u8]) -> OtpUri {
    OtpUri::new(
        OtpKind::Totp {
            period: Period::DEFAULT,
        },
        Secret::from_bytes(secret.to_vec()).unwrap(),
        Algorithm::Sha1,
        Digits::DEFAULT,
        Some(issuer.to_owned()),
        account.to_owned(),
    )
    .unwrap()
}

pub struct UnwrapFailsKey(pub MemoryDeviceKey);

impl DeviceWrappingKey for UnwrapFailsKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, _: &[u8], _: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        Err(CryptoError::DeviceKey)
    }
}
