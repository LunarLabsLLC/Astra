use astra_crypto::{CryptoError, RecoveryKeyError};
use astra_otp::{SecretError, UriError};
use astra_vault::{EnvelopeError, VaultError};

use crate::DeviceKeyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum AstraError {
    #[error("the vault store is locked")]
    Locked,
    #[error("the vault store is already unlocked")]
    AlreadyUnlocked,
    #[error("the vault store is busy with another operation; try again")]
    Busy,
    #[error("a vault store already exists at this path")]
    AlreadyExists,
    #[error("no vault, folder or entry has this id")]
    NotFound,
    #[error("the input is invalid")]
    InvalidInput,
    #[error("the otpauth URI or secret is invalid")]
    InvalidOtp,
    #[error("the Recovery Key is mistyped")]
    RecoveryKeyMistyped,
    #[error("the credential does not open this vault store")]
    WrongCredential,
    #[error("this action needs the Recovery Key or the master password")]
    CredentialTooWeak,
    #[error(
        "this device is not enrolled; unlock with the Recovery Key or pair it from an enrolled device"
    )]
    NotEnrolled,
    #[error("the keystore refused the operation")]
    DeviceKey { reason: DeviceKeyError },
    #[error("the operation is not allowed on this item")]
    NotAllowed,
    #[error("no Recovery Key was created for this vault store")]
    NoRecoveryKey,
    #[error("no replacement Recovery Key is waiting for confirmation")]
    NoPendingRecoveryKey,
    #[error("the master password may have leaked; set a new one to finish the key rotation")]
    NewPasswordRequired,
    #[error("the data is damaged or not an Astra file")]
    InvalidData,
    #[error("the data was made by a newer version of Astra")]
    Unsupported,
    #[error("the vault data failed an integrity check")]
    Tampered,
    #[error("the credential was accepted but the data it opens is damaged")]
    Damaged,
    #[error("the password is too weak")]
    PasswordTooWeak,
    #[error("no restore preview with this ticket is waiting")]
    NoPendingRestore,
    #[error("the vault store changed after the restore preview; preview again")]
    RestoreOutdated,
    #[error("another session changed the vault store; unlock it again")]
    Stale,
    #[error("the vault storage failed")]
    Storage,
    #[error("this store has to rotate keys before it can be uploaded")]
    RotationRequired,
    #[error("an internal error occurred")]
    Internal,
}

impl From<VaultError> for AstraError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::TooLarge | VaultError::InvalidField => Self::InvalidInput,
            VaultError::Malformed | VaultError::NonCanonical => Self::InvalidData,
            VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => Self::Unsupported,
            VaultError::Downgrade
            | VaultError::Rollback
            | VaultError::RetirementBelowPin
            | VaultError::UnknownSigner
            | VaultError::Tampered => Self::Tampered,
            VaultError::CredentialRequired => Self::CredentialTooWeak,
            VaultError::RotationRequired => Self::RotationRequired,
            VaultError::NotEnrolled => Self::NotEnrolled,
            VaultError::NotFound => Self::NotFound,
            VaultError::PersonalVault
            | VaultError::OrganisationVault
            | VaultError::FolderDepth
            | VaultError::Trashed
            | VaultError::NotTrashed
            | VaultError::NotCounterBased
            | VaultError::RecoveryKeyUnconfirmed => Self::NotAllowed,
            VaultError::WeakPassword => Self::PasswordTooWeak,
            VaultError::PasswordChangeRequired => Self::NewPasswordRequired,
            VaultError::Damaged => Self::Damaged,
            VaultError::PreviewOutdated => Self::RestoreOutdated,
            VaultError::NoRecoveryKey => Self::NoRecoveryKey,
            VaultError::AlreadyExists => Self::AlreadyExists,
            VaultError::Storage | VaultError::InsecurePermissions => Self::Storage,
            VaultError::Stale => Self::Stale,
            VaultError::Envelope(error) => error.into(),
            VaultError::Crypto(error) => error.into(),
        }
    }
}

impl From<EnvelopeError> for AstraError {
    fn from(error: EnvelopeError) -> Self {
        match error {
            EnvelopeError::TooLarge | EnvelopeError::Malformed | EnvelopeError::NonCanonical => {
                Self::InvalidData
            }
            EnvelopeError::UnsupportedVersion | EnvelopeError::UnsupportedSuite => {
                Self::Unsupported
            }
            EnvelopeError::WrongPurpose => Self::Internal,
            EnvelopeError::Crypto(error) => error.into(),
        }
    }
}

impl From<CryptoError> for AstraError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Decrypt | CryptoError::Signature => Self::WrongCredential,
            CryptoError::DeviceKey => Self::DeviceKey {
                reason: DeviceKeyError::Failed,
            },
            CryptoError::InvalidPublicKey => Self::InvalidData,
            CryptoError::Random
            | CryptoError::WrongPurpose
            | CryptoError::Encrypt
            | CryptoError::PasswordKdf => Self::Internal,
        }
    }
}

impl From<UriError> for AstraError {
    fn from(_: UriError) -> Self {
        Self::InvalidOtp
    }
}

impl From<SecretError> for AstraError {
    fn from(_: SecretError) -> Self {
        Self::InvalidOtp
    }
}

impl From<RecoveryKeyError> for AstraError {
    fn from(error: RecoveryKeyError) -> Self {
        match error {
            RecoveryKeyError::Mistyped => Self::RecoveryKeyMistyped,
            RecoveryKeyError::InvalidCharacter | RecoveryKeyError::InvalidLength => {
                Self::InvalidInput
            }
        }
    }
}
