use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Protection {
    DesktopKeyring,
    PasswordOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub exists: bool,
    pub unsupported: bool,
    pub unlocked: bool,
    pub keyring: bool,
    pub password: bool,
    pub recovery_key: bool,
    pub recovery_key_saved: bool,
    pub protection: Option<Protection>,
    pub recovery_pending: bool,
    pub recovery_replacement: bool,
    pub password_reentry: bool,
    pub anchor_recreated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderView {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub count: usize,
    pub in_trash: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    pub id: String,
    pub name: String,
    pub personal: bool,
    pub count: usize,
    pub folders: Vec<FolderView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Library {
    pub vaults: Vec<VaultView>,
    pub all: usize,
    pub favourites: usize,
    pub trash: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRow {
    pub vault: String,
    pub id: String,
    pub issuer: Option<String>,
    pub account: String,
    pub name: Option<String>,
    pub vault_name: String,
    pub folder: Option<String>,
    pub folder_name: Option<String>,
    pub favourite: bool,
    pub period: Option<u32>,
    pub digits: u8,
    pub algorithm: &'static str,
    pub trashed: bool,
    pub trashed_at: Option<u64>,
    pub different_key: bool,
    pub added: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRef {
    pub vault: String,
    pub id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Filter {
    All,
    Favourites,
    Trash,
    Vault { vault: String },
    Folder { vault: String, folder: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Code {
    pub code: String,
    pub remaining: u32,
    pub period: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupPreview {
    pub link: bool,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccount {
    pub setup: String,
    pub issuer: Option<String>,
    pub account: String,
    pub vault: String,
    pub folder: Option<String>,
    pub second_account: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountEdit {
    pub issuer: Option<String>,
    pub account: String,
    pub name: Option<String>,
    pub folder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    pub vault: String,
    pub id: String,
    pub in_trash: bool,
    pub place: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Direction {
    Up,
    Down,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "outcome")]
pub enum Addition {
    Added { place: Place },
    Duplicate { existing: Place },
    DifferentKey { existing: Vec<Place> },
}
