use std::cell::Cell;
use std::sync::Arc;

use astra_crypto::{
    CryptoError, DeviceKeyAgreement, DeviceWrappingKey, unwrap_with_agreement, wrap_with_agreement,
};
use zeroize::Zeroizing;

use crate::SecretBytes;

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
pub trait WrappingKey: Send + Sync {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError>;

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError>;

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError>;
}

#[uniffi::export(with_foreign)]
pub trait AgreementKey: Send + Sync {
    fn public_key(&self) -> Result<Vec<u8>, DeviceKeyError>;

    fn agree(&self, ephemeral_public_key: Vec<u8>) -> Result<SecretBytes, DeviceKeyError>;

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError>;
}

#[derive(uniffi::Enum)]
pub enum DeviceKey {
    Wrapping { key: Arc<dyn WrappingKey> },
    Agreement { key: Arc<dyn AgreementKey> },
}

pub(crate) struct PlatformKey<'a> {
    key: &'a DeviceKey,
    failure: Cell<Option<DeviceKeyError>>,
}

impl<'a> PlatformKey<'a> {
    pub(crate) fn new(key: &'a DeviceKey) -> Self {
        Self {
            key,
            failure: Cell::new(None),
        }
    }

    pub(crate) fn failure(&self) -> Option<DeviceKeyError> {
        self.failure.get()
    }

    pub(crate) fn protection_level(&self) -> ProtectionLevel {
        match self.key {
            DeviceKey::Wrapping { key } => key.protection_level(),
            DeviceKey::Agreement { key } => key.protection_level(),
        }
        .unwrap_or(ProtectionLevel::Software)
    }

    fn record(&self, error: DeviceKeyError) -> CryptoError {
        self.failure.set(Some(error));
        CryptoError::DeviceKey
    }
}

impl DeviceWrappingKey for PlatformKey<'_> {
    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self.key {
            DeviceKey::Wrapping { key: platform } => platform
                .wrap(aad.to_vec(), key.to_vec())
                .map_err(|error| self.record(error)),
            DeviceKey::Agreement { key: platform } => {
                wrap_with_agreement(&Agreement(self, platform.as_ref()), aad, key)
            }
        }
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        match self.key {
            DeviceKey::Wrapping { key: platform } => platform
                .unwrap(aad.to_vec(), wrapped.to_vec())
                .map(SecretBytes::into_zeroizing)
                .map_err(|error| self.record(error)),
            DeviceKey::Agreement { key: platform } => {
                unwrap_with_agreement(&Agreement(self, platform.as_ref()), aad, wrapped)
            }
        }
    }
}

struct Agreement<'a>(&'a PlatformKey<'a>, &'a dyn AgreementKey);

impl DeviceKeyAgreement for Agreement<'_> {
    fn public_key(&self) -> Result<Vec<u8>, CryptoError> {
        self.1.public_key().map_err(|error| self.0.record(error))
    }

    fn agree(&self, ephemeral_public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.1
            .agree(ephemeral_public_key.to_vec())
            .map(SecretBytes::into_zeroizing)
            .map_err(|error| self.0.record(error))
    }
}
