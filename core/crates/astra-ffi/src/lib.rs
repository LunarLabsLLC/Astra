uniffi::setup_scaffolding!();

mod device;
mod error;
mod model;
mod store;

pub use device::{DeviceKey, DeviceKeyError, ProtectionLevel};
pub use error::AstraError;
pub use model::{
    AddResult, BackupCredential, BackupInfo, BackupProtection, Credential, CurrentCode,
    EntryChange, EntryKind, EntryView, FolderView, ManualEntry, NewProtection, OtpAlgorithm,
    PasswordProfile, RecoveryKeyDisplay, RestoreSummary, SecretBytes, UnlockMethods, VaultView,
};
pub use store::{AstraStore, inspect_backup};
