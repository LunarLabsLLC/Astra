use std::cell::Cell;
use std::rc::Rc;

use gtk::gdk;
use gtk::glib;
use gtk::{TargetEntry, TargetFlags};
use tauri::AppHandle;
use zeroize::Zeroizing;

use crate::app::Clipboard;

const HINT_TARGET: &str = "x-kde-passwordManagerHint";
const HINT_INFO: u32 = 3;

pub struct GtkClipboard(pub AppHandle);

struct Ownership(Rc<Cell<bool>>);

impl Drop for Ownership {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

fn copy(text: Zeroizing<String>, clear_after: u32) {
    let clipboard = gtk::Clipboard::get(&gdk::SELECTION_CLIPBOARD);
    let targets = [
        TargetEntry::new("text/plain;charset=utf-8", TargetFlags::empty(), 0),
        TargetEntry::new("UTF8_STRING", TargetFlags::empty(), 1),
        TargetEntry::new("text/plain", TargetFlags::empty(), 2),
        TargetEntry::new(HINT_TARGET, TargetFlags::empty(), HINT_INFO),
    ];
    let owned = Rc::new(Cell::new(true));
    let ownership = Ownership(owned.clone());
    let accepted = clipboard.set_with_data(&targets, move |_, selection, info| {
        let _ = &ownership;
        if info == HINT_INFO {
            selection.set(&selection.target(), 8, b"secret");
        } else {
            selection.set_text(&text);
        }
    });
    if !accepted {
        return;
    }
    glib::timeout_add_seconds_local_once(clear_after, move || {
        if owned.get() {
            clipboard.clear();
        }
    });
}

impl Clipboard for GtkClipboard {
    fn copy_secret(&self, text: Zeroizing<String>, clear_after: u32) {
        let _ = self.0.run_on_main_thread(move || copy(text, clear_after));
    }

    fn clear_if_holds(&self, text: Zeroizing<String>) {
        let _ = self.0.run_on_main_thread(move || {
            let clipboard = gtk::Clipboard::get(&gdk::SELECTION_CLIPBOARD);
            clipboard.request_text(move |clipboard, current| {
                if current.is_some_and(|current| current.trim() == text.trim()) {
                    clipboard.clear();
                }
            });
        });
    }
}
