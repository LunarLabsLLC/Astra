use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const LOCK_AFTER_CHOICES: [u32; 5] = [0, 30, 60, 300, 900];
pub const CLEAR_CLIPBOARD_AFTER: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Theme {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub theme: Theme,
    pub lock_after: u32,
    pub clear_after: u32,
    #[serde(default)]
    pub close_notice_seen: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            lock_after: 300,
            clear_after: CLEAR_CLIPBOARD_AFTER,
            close_notice_seen: false,
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .filter(|settings| LOCK_AFTER_CHOICES.contains(&settings.lock_after))
            .map(|settings| Self {
                clear_after: CLEAR_CLIPBOARD_AFTER,
                ..settings
            })
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = PathBuf::from(format!("{}.new", path.display()));
        std::fs::write(&temporary, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(temporary, path)
    }
}
