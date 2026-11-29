use astra_vault::{BackupContents, BackupVault, Entry, EntryEdit, Folder, Vault, VaultStore};

static_assertions::assert_not_impl_any!(Entry: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(VaultStore: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(BackupContents: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(BackupVault: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Vault: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(Folder: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(EntryEdit: std::fmt::Debug, std::fmt::Display);
