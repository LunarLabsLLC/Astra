use std::cell::Cell;

use astra_crypto::{CryptoError, DeviceWrappingKey};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ProtectionLevel {
    SecureEnclave,
    StrongBox,
    Tee,
    Tpm,
    Keyring,
    Software,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum DeviceKeyError {
    #[error("the user cancelled the keystore prompt")]
    Cancelled,
    #[error("the keystore key was invalidated")]
    Invalidated,
    #[error("the keystore is unavailable")]
    Unavailable,
    #[error("the keystore operation failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for DeviceKeyError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

#[uniffi::export(with_foreign)]
pub trait DeviceKey: Send + Sync {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError>;

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError>;

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError>;
}

pub(crate) struct PlatformKey<'a> {
    key: &'a dyn DeviceKey,
    failure: Cell<Option<DeviceKeyError>>,
}

impl<'a> PlatformKey<'a> {
    pub(crate) fn new(key: &'a dyn DeviceKey) -> Self {
        Self {
            key,
            failure: Cell::new(None),
        }
    }

    pub(crate) fn failure(&self) -> Option<DeviceKeyError> {
        self.failure.get()
    }

    pub(crate) fn protection_level(&self) -> ProtectionLevel {
        self.key
            .protection_level()
            .unwrap_or(ProtectionLevel::Software)
    }

    fn record(&self, error: DeviceKeyError) -> CryptoError {
        self.failure.set(Some(error));
        CryptoError::DeviceKey
    }
}

impl DeviceWrappingKey for PlatformKey<'_> {
    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.key
            .wrap(aad.to_vec(), key.to_vec())
            .map_err(|error| self.record(error))
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.key
            .unwrap(aad.to_vec(), wrapped.to_vec())
            .map(Zeroizing::new)
            .map_err(|error| self.record(error))
    }
}
