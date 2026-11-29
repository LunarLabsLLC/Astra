mod clipboard;
mod portal;

use std::env;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, Wry};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

pub fn log(event: &str, detail: impl std::fmt::Display) {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    println!("SPIKE {ms} {event} {detail}");
}

fn env_ms(name: &str) -> Option<u64> {
    env::var(name).ok().and_then(|v| v.parse().ok())
}

fn after(app: &AppHandle, ms: u64, f: impl FnOnce(&AppHandle) + Send + 'static) {
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        let inner = app.clone();
        let _ = app.run_on_main_thread(move || f(&inner));
    });
}

#[tauri::command]
fn copy_code(app: AppHandle, text: String, hint: bool) {
    let focused = app
        .get_webview_window("main")
        .and_then(|w| w.is_focused().ok());
    log("copy-request", format!("hint={hint} focused={focused:?}"));
    let _ = app.run_on_main_thread(move || clipboard::copy(text, hint, clear_secs()));
}

#[tauri::command]
fn open_quick(app: AppHandle) {
    let _ = app.run_on_main_thread({
        let app = app.clone();
        move || quick_search(&app)
    });
}

fn clear_secs() -> u32 {
    env::var("SPIKE_CLEAR_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
}

fn quick_search(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("quick") {
        let _ = w.show();
        log("quick-focus", format!("{:?}", w.set_focus()));
        return;
    }
    let built = WebviewWindowBuilder::new(app, "quick", WebviewUrl::App("quick.html".into()))
        .title("Astra quick search")
        .inner_size(560.0, 360.0)
        .center()
        .always_on_top(env::var("SPIKE_QUICK_ON_TOP").as_deref() != Ok("0"))
        .visible(env::var("SPIKE_QUICK_HIDDEN_FIRST").is_err())
        .decorations(false)
        .skip_taskbar(true)
        .resizable(false)
        .build();
    match built {
        Ok(w) => {
            log("quick-created", "ok");
            if env::var("SPIKE_QUICK_HIDDEN_FIRST").is_ok() {
                log("quick-show-after-build", format!("{:?}", w.show()));
            }
            after(app, 1500, move |_| {
                log(
                    "quick-geometry",
                    format!(
                        "outer_position={:?} inner_size={:?} always_on_top={:?} focused={:?}",
                        w.outer_position(),
                        w.inner_size(),
                        w.is_always_on_top(),
                        w.is_focused()
                    ),
                );
                let moved = w.set_position(tauri::PhysicalPosition::new(40, 40));
                log(
                    "quick-set-position",
                    format!("{moved:?} now={:?}", w.outer_position()),
                );
            });
        }
        Err(e) => log("quick-error", e),
    }
}

fn unlocked_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "open", "Open Astra", true, None::<&str>)?,
            &MenuItem::with_id(app, "quick", "Quick search", true, None::<&str>)?,
            &MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?,
            &MenuItem::with_id(app, "settings", "Settings", true, None::<&str>)?,
            &MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?,
        ],
    )
}

fn locked_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "unlock", "Unlock Astra", true, None::<&str>)?,
            &MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?,
        ],
    )
}

fn set_locked(app: &AppHandle, locked: bool) {
    let Some(tray) = app.tray_by_id("astra") else {
        return;
    };
    let menu = if locked {
        locked_menu(app)
    } else {
        unlocked_menu(app)
    };
    match menu {
        Ok(m) => log(
            "tray-menu-swap",
            format!("locked={locked} {:?}", tray.set_menu(Some(m))),
        ),
        Err(e) => log("tray-menu-error", e),
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?;
    TrayIconBuilder::with_id("astra")
        .icon(icon)
        .tooltip("Astra")
        .menu(&unlocked_menu(app)?)
        .on_menu_event(|app, event| {
            log("tray-menu-event", event.id().as_ref());
            match event.id().as_ref() {
                "open" => {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.show();
                        let _ = w.set_focus();
                    }
                }
                "quick" => quick_search(app),
                "lock" => set_locked(app, true),
                "unlock" => set_locked(app, false),
                "quit" => app.exit(0),
                _ => {}
            }
        })
        .on_tray_icon_event(|_, event| log("tray-icon-event", format!("{event:?}")))
        .build(app)?;
    log("tray-built", "id=astra");
    Ok(())
}

fn setup_shortcut(app: &AppHandle) {
    match env::var("SPIKE_SHORTCUT").as_deref() {
        Ok("portal") => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = portal::shortcuts(app).await {
                    log("portal-shortcut-error", e);
                }
            });
        }
        Ok("plugin") => {
            let result =
                app.global_shortcut()
                    .on_shortcut("ctrl+alt+KeyA", |app, shortcut, event| {
                        log(
                            "plugin-shortcut",
                            format!(
                                "{shortcut:?} pressed={}",
                                event.state == ShortcutState::Pressed
                            ),
                        );
                        if event.state == ShortcutState::Pressed {
                            let inner = app.clone();
                            let _ = app.run_on_main_thread(move || quick_search(&inner));
                        }
                    });
            log("plugin-shortcut-register", format!("{result:?}"));
        }
        _ => {}
    }
}

fn report_display(app: &AppHandle) {
    let display = gtk::gdk::Display::default().map(|d| {
        use gtk::glib::prelude::ObjectExt;
        d.type_().name().to_string()
    });
    log(
        "display",
        format!(
            "gdk={display:?} WAYLAND_DISPLAY={:?} DISPLAY={:?} GDK_BACKEND={:?}",
            env::var("WAYLAND_DISPLAY").ok(),
            env::var("DISPLAY").ok(),
            env::var("GDK_BACKEND").ok()
        ),
    );
    if let Some(w) = app.get_webview_window("main") {
        w.on_window_event(|e| {
            if let tauri::WindowEvent::Focused(f) = e {
                log("main-focus", f);
            }
        });
    }
}

fn autopilot(app: &AppHandle) {
    if let Ok(plan) = env::var("SPIKE_COPY") {
        let delay = env_ms("SPIKE_COPY_DELAY_MS").unwrap_or(3000);
        let gap = env_ms("SPIKE_COPY_GAP_MS").unwrap_or(1500);
        for (i, step) in plan.split(',').enumerate() {
            let step = step.to_string();
            after(app, delay + gap * i as u64, move |app| {
                let (hint, text) = match step.split_once(':') {
                    Some(("h", t)) => (true, t.to_string()),
                    Some((_, t)) => (false, t.to_string()),
                    None => (false, step.clone()),
                };
                copy_code(app.clone(), text, hint);
            });
        }
    }
    if let Some(ms) = env_ms("SPIKE_QUICK_AT_MS") {
        after(app, ms, quick_search);
    }
    if let Some(ms) = env_ms("SPIKE_LOCK_AT_MS") {
        after(app, ms, |app| set_locked(app, true));
    }
    if let Some(ms) = env_ms("SPIKE_EXIT_AT_MS") {
        after(app, ms, |app| app.exit(0));
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("secret") {
        portal::secrets_cli(args.get(2).map(String::as_str).unwrap_or("auto"));
        return;
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            log("single-instance", format!("argv={argv:?}"));
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                log("single-instance-focus", format!("{:?}", w.set_focus()));
            }
        }))
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .invoke_handler(tauri::generate_handler![copy_code, open_quick])
        .setup(|app| {
            let handle = app.handle();
            report_display(handle);
            if env::var("SPIKE_NO_TRAY").is_err() {
                setup_tray(handle)?;
            }
            setup_shortcut(handle);
            autopilot(handle);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("tauri run");
}
