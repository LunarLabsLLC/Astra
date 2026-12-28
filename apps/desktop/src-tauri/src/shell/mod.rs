#[cfg(feature = "e2e")]
pub mod e2e;
pub mod ipc;
#[cfg(test)]
mod ipc_contract;
pub mod tray;

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

use crate::app::Desktop;
#[cfg(target_os = "linux")]
use crate::platform::linux::shortcut;
use crate::platform::{SystemClipboard, SystemKeystore, screen_lock};

pub const MAIN: &str = "main";
pub const QUICK: &str = "quick";
const LOCK_WAIT: Duration = Duration::from_secs(3);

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
        paths.app_local_data_dir()?,
        paths.app_config_dir()?,
        Box::new(SystemKeystore),
        Box::new(SystemClipboard::new(app.clone())),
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
        let (done, locked) = std::sync::mpsc::channel();
        let _ = locker.run_on_main_thread(move || {
            close_quick(&app);
            lock(&app);
            let _ = done.send(());
        });
        let _ = locked.recv_timeout(LOCK_WAIT);
    }));
    #[cfg(target_os = "linux")]
    if is_wayland() {
        let opener = app.clone();
        let binder = app.clone();
        tauri::async_runtime::spawn(async move {
            let shortcut = shortcut::listen(
                move |keys| {
                    let shell = binder.state::<Shell>();
                    shell.shortcut.store(keys.is_some(), Ordering::SeqCst);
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

#[cfg(target_os = "linux")]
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
            let action = on_close(
                shell.tray.load(Ordering::SeqCst),
                shell.shortcut.load(Ordering::SeqCst),
                desktop(&app).settings().close_notice_seen,
            );
            if action != OnClose::LockAndClose {
                api.prevent_close();
            }
            match action {
                OnClose::Hide => hide_main(&app),
                OnClose::KeepRunning => keep_running(&app),
                OnClose::Notice => {
                    let _ = app.emit_to(MAIN, "astra://closing", ());
                }
                OnClose::LockAndClose => {
                    close_quick(&app);
                    lock(&app);
                }
            }
        }
        _ => {}
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnClose {
    Hide,
    KeepRunning,
    Notice,
    LockAndClose,
}

fn on_close(tray: bool, shortcut: bool, notice_seen: bool) -> OnClose {
    match (tray, shortcut, notice_seen) {
        (true, _, _) => OnClose::Hide,
        (false, true, true) => OnClose::KeepRunning,
        (false, true, false) => OnClose::Notice,
        (false, false, _) => OnClose::LockAndClose,
    }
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
            if !due && desktop.take_sync_due() {
                let handle = app.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    if !desktop
                        .sync_status()
                        .is_ok_and(|status| status.registered && !status.stopped)
                    {
                        return;
                    }
                    let result = desktop.sync(None);
                    if result.is_err() && !desktop.is_unlocked() {
                        state_changed(&handle);
                    } else {
                        let _ = handle.emit("astra://sync", result);
                    }
                });
            }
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

#[cfg(test)]
mod tests {
    use super::{OnClose, on_close};

    #[test]
    fn closing_the_main_window_without_a_tray_or_a_bound_shortcut_locks_and_closes() {
        assert_eq!(on_close(false, false, false), OnClose::LockAndClose);
        assert_eq!(on_close(false, false, true), OnClose::LockAndClose);
    }

    #[test]
    fn closing_with_a_bound_shortcut_and_no_tray_keeps_running_after_the_notice() {
        assert_eq!(on_close(false, true, false), OnClose::Notice);
        assert_eq!(on_close(false, true, true), OnClose::KeepRunning);
    }

    #[test]
    fn closing_with_a_tray_hides_the_window() {
        assert_eq!(on_close(true, false, false), OnClose::Hide);
        assert_eq!(on_close(true, true, true), OnClose::Hide);
    }
}
