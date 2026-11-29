mod backup;
mod cbor;
mod envelope;
mod error;
mod keys;
mod manifest;
mod model;
mod store;

pub use backup::{BackupContents, BackupFile, BackupProtection, BackupUnlock, BackupVault};
pub use envelope::{
    AAD_LABEL, DeviceId, Envelope, EnvelopeError, FORMAT_VERSION, ID_LEN, ItemId, KeyId,
    MAX_ENVELOPE_LEN, RecordContext, StoreId, VaultId,
};
pub use error::VaultError;
pub use keys::{PasswordSlot, PasswordTarget, WRAP_LABEL, WrapContext, WrappedKey};
pub use manifest::{
    MANIFEST_META_LABEL, MANIFEST_SIGNATURE_LABEL, MAX_MANIFEST_LEN, ManifestHeader,
    ManifestHistory, SignedManifest,
};
pub use model::{
    Entry, EntryEdit, Folder, MAX_LIST_LEN, MAX_RECORD_LEN, Match, Vault, VaultKind, classify,
};
pub use store::{AddOutcome, Protection, RestoreReport, Unlock, UnlockMethods, VaultStore};

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub fn folder_round_trips(bytes: &[u8]) -> bool {
        match crate::Folder::from_cbor(bytes) {
            Ok(folder) => folder.to_cbor() == bytes,
            Err(_) => true,
        }
    }

    pub fn decode_backup_contents(bytes: &[u8]) -> bool {
        crate::BackupContents::from_cbor(bytes).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use crate::VaultError;

    pub(crate) fn error_name(error: VaultError) -> &'static str {
        match error {
            VaultError::TooLarge => "too_large",
            VaultError::Malformed => "malformed",
            VaultError::NonCanonical => "non_canonical",
            VaultError::UnsupportedVersion => "unsupported_version",
            VaultError::UnsupportedSuite => "unsupported_suite",
            VaultError::InvalidField => "invalid_field",
            VaultError::Downgrade => "downgrade",
            VaultError::Rollback => "rollback",
            VaultError::Crypto(_) => "crypto",
            other => panic!("unexpected error {other}"),
        }
    }
}
