#[cfg(feature = "e2e")]
pub mod e2e;
pub mod ipc;
pub mod tray;

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

use crate::app::Desktop;
use crate::platform::linux::{
    clipboard::GtkClipboard, keyring::SecretService, screen_lock, shortcut,
};

pub const MAIN: &str = "main";
pub const QUICK: &str = "quick";

#[derive(Default)]
pub struct Shell {
    focused: AtomicU8,
    tray: AtomicBool,
    shortcut: AtomicBool,
    shortcut_keys: Mutex<Option<String>>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutState {
    portal: bool,
    keys: Option<String>,
}

pub fn shortcut_state(app: &AppHandle) -> ShortcutState {
    let shell = app.state::<Shell>();
    ShortcutState {
        portal: shell.shortcut.load(Ordering::SeqCst),
        keys: shell
            .shortcut_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LockState {
    unlocked: bool,
}

pub fn setup(app: &AppHandle, quick_first: bool) -> tauri::Result<()> {
    let paths = app.path();
    let desktop = Desktop::new(
        paths.app_data_dir()?,
        paths.app_config_dir()?,
        Box::new(SecretService),
        Box::new(GtkClipboard(app.clone())),
    );
    app.manage(Arc::new(desktop));
    app.manage(Shell::default());
    main_window(app, !quick_first)?;
    if tray::build(app).is_ok() {
        app.state::<Shell>().tray.store(true, Ordering::SeqCst);
    }
    if quick_first {
        open_quick(app);
    }
    let locker = app.clone();
    screen_lock::watch(Arc::new(move || {
        let app = locker.clone();
        let _ = locker.run_on_main_thread(move || {
            close_quick(&app);
            lock(&app);
        });
    }));
    if is_wayland() {
        let opener = app.clone();
        let binder = app.clone();
        tauri::async_runtime::spawn(async move {
            let shortcut = shortcut::listen(
                move |keys| {
                    let shell = binder.state::<Shell>();
                    shell.shortcut.store(true, Ordering::SeqCst);
                    *shell
                        .shortcut_keys
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = keys;
                },
                move || {
                    let app = opener.clone();
                    let _ = opener.run_on_main_thread(move || open_quick(&app));
                },
            );
            if let Err(error) = shortcut.await {
                eprintln!("astra: global shortcut portal unavailable: {error}");
            }
        });
    }
    autolock(app.clone());
    #[cfg(feature = "e2e")]
    e2e::setup(app)?;
    Ok(())
}

fn is_wayland() -> bool {
    use gtk::glib::prelude::ObjectExt;
    gtk::gdk::Display::default().is_some_and(|display| display.type_().name().contains("Wayland"))
}

pub fn desktop(app: &AppHandle) -> Arc<Desktop> {
    app.state::<Arc<Desktop>>().inner().clone()
}

pub fn state_changed(app: &AppHandle) {
    let unlocked = desktop(app).is_unlocked();
    let _ = app.emit("astra://lock", LockState { unlocked });
    tray::refresh(app, unlocked);
}

pub fn lock(app: &AppHandle) {
    desktop(app).lock();
    state_changed(app);
}

fn track_focus(window: &WebviewWindow, bit: u8) {
    let app = window.app_handle().clone();
    let label = window.label().to_owned();
    window.on_window_event(move |event| match event {
        tauri::WindowEvent::Focused(focused) => {
            let shell = app.state::<Shell>();
            if *focused {
                shell.focused.fetch_or(bit, Ordering::SeqCst);
                desktop(&app).touch();
            } else {
                shell.focused.fetch_and(!bit, Ordering::SeqCst);
            }
        }
        tauri::WindowEvent::Destroyed => {
            app.state::<Shell>()
                .focused
                .fetch_and(!bit, Ordering::SeqCst);
        }
        tauri::WindowEvent::CloseRequested { api, .. } if label == MAIN => {
            let shell = app.state::<Shell>();
            if shell.tray.load(Ordering::SeqCst) {
                api.prevent_close();
                hide_main(&app);
            } else if shell.shortcut.load(Ordering::SeqCst) {
                api.prevent_close();
                if desktop(&app).settings().close_notice_seen {
                    keep_running(&app);
                } else {
                    let _ = app.emit_to(MAIN, "astra://closing", ());
                }
            }
        }
        _ => {}
    });
}

fn hide_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN) {
        let _ = window.hide();
    }
}

pub fn keep_running(app: &AppHandle) {
    close_quick(app);
    lock(app);
    hide_main(app);
}

fn main_window(app: &AppHandle, visible: bool) -> tauri::Result<WebviewWindow> {
    let window = WebviewWindowBuilder::new(app, MAIN, WebviewUrl::App("index.html".into()))
        .title("Astra")
        .inner_size(960.0, 736.0)
        .min_inner_size(880.0, 576.0)
        .visible(visible)
        .build()?;
    track_focus(&window, 1);
    Ok(window)
}

pub fn show_main(app: &AppHandle) {
    let window = match app.get_webview_window(MAIN) {
        Some(window) => window,
        None => match main_window(app, true) {
            Ok(window) => window,
            Err(_) => return,
        },
    };
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
}

pub fn navigate(app: &AppHandle, place: &str) {
    show_main(app);
    let _ = app.emit_to(MAIN, "astra://navigate", place.to_owned());
}

pub fn open_quick(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(QUICK) {
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }
    let built = WebviewWindowBuilder::new(app, QUICK, WebviewUrl::App("quick.html".into()))
        .title("Astra quick search")
        .inner_size(400.0, 468.0)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .center()
        .build();
    if let Ok(window) = built {
        track_focus(&window, 2);
    }
}

pub fn close_quick(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(QUICK) {
        let _ = window.destroy();
    }
}

pub fn activate(app: &AppHandle, quick: bool) {
    if quick {
        open_quick(app);
    } else {
        show_main(app);
    }
}

fn autolock(app: AppHandle) {
    std::thread::spawn(move || {
        let mut away = 0u32;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let desktop = desktop(&app);
            if !desktop.is_unlocked() {
                away = 0;
                continue;
            }
            let focused = app.state::<Shell>().focused.load(Ordering::SeqCst) != 0;
            away = if focused { 0 } else { away.saturating_add(1) };
            let lock_after = u64::from(desktop.settings().lock_after);
            let due = if lock_after == 0 {
                away >= 2
            } else {
                desktop.idle_seconds() >= lock_after
            };
            if due {
                let handle = app.clone();
                let _ = app.run_on_main_thread(move || {
                    close_quick(&handle);
                    lock(&handle);
                });
            }
        }
    });
}
