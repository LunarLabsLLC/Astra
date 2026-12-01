use astra_crypto::CryptoError;
use astra_vault::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    #[error("the data exceeds the size limit")]
    TooLarge,
    #[error("the data is not valid CBOR or misses a field")]
    Malformed,
    #[error("the data is not in deterministic CBOR encoding")]
    NonCanonical,
    #[error("unsupported wire format version")]
    UnsupportedVersion,
    #[error("unsupported cryptographic suite")]
    UnsupportedSuite,
    #[error("a field holds a value outside the accepted range")]
    InvalidField,
    #[error("the proof or payload failed cryptographic verification")]
    Tampered,
    #[error("the proof timestamp is outside the allowed clock window")]
    Expired,
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}
