mod backup;
mod cbor;
mod envelope;
mod error;
mod keys;
mod manifest;
mod model;
mod store;

pub use backup::{
    BackupContents, BackupFile, BackupProtection, BackupUnlock, BackupVault, RestoreItem,
    RestoreOutcome, RestorePreview, RestoreReport,
};
pub use envelope::{
    AAD_LABEL, DeviceId, Envelope, EnvelopeError, FORMAT_VERSION, ID_LEN, ItemId, KeyId,
    MAX_ENVELOPE_LEN, RecordContext, StoreId, VaultId,
};
pub use error::VaultError;
pub use keys::{
    MAX_PASSWORD_LEN, MIN_DISTINCT_CHARS, MIN_PASSWORD_CHARS, PasswordSlot, PasswordStrength,
    PasswordTarget, WRAP_LABEL, WrapContext, WrappedKey, normalize_password, password_strength,
};
pub use manifest::{
    MANIFEST_META_LABEL, MANIFEST_SIGNATURE_LABEL, MAX_MANIFEST_LEN, ManifestHeader,
    ManifestHistory, SignedManifest,
};
pub use model::{
    Entry, EntryEdit, Folder, MAX_LIST_LEN, MAX_RECORD_LEN, MAX_VAULT_ENTRIES, Match, Vault,
    VaultKind, classify,
};
pub use store::{AddOutcome, Existing, Protection, Unlock, UnlockMethods, VaultStore};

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

    pub fn preview_restore(bytes: &[u8]) -> bool {
        static STORE: std::sync::OnceLock<std::sync::Mutex<crate::VaultStore>> =
            std::sync::OnceLock::new();
        let Ok(contents) = crate::BackupContents::from_cbor(bytes) else {
            return false;
        };
        let store = STORE.get_or_init(|| std::sync::Mutex::new(seeded_store()));
        let store = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(preview) = store.preview_restore(&contents) else {
            return false;
        };
        let report = preview.report();
        let backup_entries: usize = contents
            .vaults()
            .iter()
            .map(|vault| vault.entries().len())
            .sum();
        assert_eq!(
            report.added + report.duplicates + report.seed_swaps,
            report.items.len()
        );
        assert!(report.items.len() <= backup_entries);
        assert_eq!(preview.planned_entries(), report.added);
        true
    }

    fn seeded_store() -> crate::VaultStore {
        let directory =
            std::env::temp_dir().join(format!("astra-fuzz-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("fuzz directory");
        let mut store = crate::VaultStore::create(
            &directory.join("vault.sqlite"),
            crate::Protection::Password(
                b"fuzzing store password",
                astra_crypto::Argon2Profile::Constrained,
            ),
        )
        .expect("fuzz store");
        let personal = store.personal_vault();
        let folder = store
            .create_folder(personal, "Work", None)
            .expect("fuzz folder");
        let otp = astra_otp::OtpUri::parse(
            "otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
        )
        .expect("fuzz otp");
        if let Ok(crate::AddOutcome::Added(item)) = store.add_entry(personal, otp, false) {
            let _ = store.edit_entry(personal, item, crate::EntryEdit::Folder(Some(folder)));
            let _ = store.trash_entry(personal, item);
        }
        let _ = std::fs::remove_dir_all(&directory);
        store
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
