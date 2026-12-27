use std::sync::{Arc, Mutex};
use std::time::Duration;

use arboard::SetExtWindows;
use tauri::AppHandle;
use zeroize::Zeroizing;

use crate::app::Clipboard;

type Owned = Arc<Mutex<Option<Arc<Zeroizing<String>>>>>;

pub struct WindowsClipboard {
    owned: Owned,
}

impl WindowsClipboard {
    pub fn new(_: AppHandle) -> Self {
        Self {
            owned: Owned::default(),
        }
    }
}

fn clear_if_holds(text: &str) {
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return;
    };
    let current = clipboard.get_text().map(Zeroizing::new);
    if current.is_ok_and(|current| current.trim() == text.trim()) {
        let _ = clipboard.clear();
    }
}

impl Clipboard for WindowsClipboard {
    fn copy_secret(&self, text: Zeroizing<String>, clear_after: u32) {
        let copied = arboard::Clipboard::new().and_then(|mut clipboard| {
            clipboard
                .set()
                .exclude_from_monitoring()
                .text(text.as_str())
        });
        if copied.is_err() {
            return;
        }
        let text = Arc::new(text);
        *self.owned.lock().unwrap_or_else(|e| e.into_inner()) = Some(text.clone());
        let owned = self.owned.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(clear_after.into()));
            let mut owned = owned.lock().unwrap_or_else(|e| e.into_inner());
            if owned
                .as_ref()
                .is_some_and(|latest| Arc::ptr_eq(latest, &text))
            {
                *owned = None;
                clear_if_holds(&text);
            }
        });
    }

    fn copy_text(&self, text: &str) {
        let _ = arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text));
    }

    fn clear_owned(&self) {
        let owned = self.owned.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(text) = owned {
            clear_if_holds(&text);
        }
    }

    fn clear_if_holds(&self, text: Zeroizing<String>) {
        clear_if_holds(&text);
    }
}
