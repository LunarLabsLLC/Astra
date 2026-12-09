use astra_crypto::CryptoError;
use astra_otp::{SecretError, UriError};
use astra_vault::VaultError;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UiError {
    Locked,
    Exists,
    NoVault,
    WrongPassword,
    WeakPassword,
    NewPasswordRequired,
    PasswordRequired,
    KeyMissing,
    Keyring,
    RecoveryKeyMistyped,
    RecoveryKeyWrong,
    CodeHidden,
    Damaged,
    Stale,
    Storage,
    InvalidKey,
    NotSetupLink,
    InvalidAccount,
    InvalidName,
    CredentialRequired,
    NotFound,
    Trashed,
    Internal,
    PairingExpired,
    SyncAddress,
    SyncBusy,
    SyncFailed,
    SyncIntegrity,
    SyncInvite,
    SyncMoved,
    SyncNotReady,
    SyncRecovery,
    Rollback,
    SyncOffline,
    SyncRateLimited,
    SyncTooLarge,
    SyncUnsupported,
    DeviceRevoked,
    KeyUpdateRequired,
    RekeyPending,
    KeyUpdatePending,
    CredentialTooWeak,
    CloudCancelled,
    CloudTimeout,
    CloudBrowser,
    CloudExpired,
    CloudDeleting,
    CloudDisabled,
    CloudLimit,
    CloudUnsupported,
    CloudOffline,
    CloudAlreadyLinked,
    CloudRefused,
    CloudFailed,
    Unsupported,
}

impl From<VaultError> for UiError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Crypto(CryptoError::Decrypt) => Self::WrongPassword,
            VaultError::PasswordChangeRequired => Self::NewPasswordRequired,
            VaultError::WeakPassword => Self::WeakPassword,
            VaultError::AlreadyExists => Self::Exists,
            VaultError::Stale => Self::Stale,
            VaultError::Storage | VaultError::InsecurePermissions => Self::Storage,
            VaultError::NotFound => Self::NotFound,
            VaultError::Trashed => Self::Trashed,
            VaultError::Rollback => Self::Rollback,
            VaultError::RotationRequired => Self::KeyUpdatePending,
            VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => Self::Unsupported,
            VaultError::Tampered
            | VaultError::Damaged
            | VaultError::RetirementBelowPin
            | VaultError::Downgrade
            | VaultError::UnknownSigner
            | VaultError::Malformed
            | VaultError::NonCanonical
            | VaultError::Envelope(_) => Self::Damaged,
            _ => Self::Internal,
        }
    }
}

impl From<UriError> for UiError {
    fn from(error: UriError) -> Self {
        match error {
            UriError::InvalidScheme => Self::NotSetupLink,
            UriError::MissingSecret | UriError::InvalidSecret => Self::InvalidKey,
            UriError::MissingAccount | UriError::InvalidText => Self::InvalidAccount,
            _ => Self::NotSetupLink,
        }
    }
}

impl From<SecretError> for UiError {
    fn from(_: SecretError) -> Self {
        Self::InvalidKey
    }
}
