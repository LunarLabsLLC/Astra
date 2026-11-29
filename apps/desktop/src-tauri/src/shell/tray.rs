use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Wry};

const TRAY: &str = "astra";

fn menu(app: &AppHandle, unlocked: bool) -> tauri::Result<Menu<Wry>> {
    let quit = MenuItem::with_id(app, "quit", "Quit Astra", true, None::<&str>)?;
    if unlocked {
        Menu::with_items(
            app,
            &[
                &MenuItem::with_id(app, "state", "Vault unlocked", false, None::<&str>)?,
                &PredefinedMenuItem::separator(app)?,
                &MenuItem::with_id(app, "open", "Open Astra", true, None::<&str>)?,
                &MenuItem::with_id(app, "quick", "Quick search", true, None::<&str>)?,
                &PredefinedMenuItem::separator(app)?,
                &MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?,
                &MenuItem::with_id(app, "settings", "Settings", true, None::<&str>)?,
                &PredefinedMenuItem::separator(app)?,
                &quit,
            ],
        )
    } else {
        Menu::with_items(
            app,
            &[
                &MenuItem::with_id(app, "state", "Vault locked", false, None::<&str>)?,
                &PredefinedMenuItem::separator(app)?,
                &MenuItem::with_id(app, "unlock", "Unlock Astra", true, None::<&str>)?,
                &PredefinedMenuItem::separator(app)?,
                &quit,
            ],
        )
    }
}

pub fn build(app: &AppHandle) -> tauri::Result<()> {
    let icon = tauri::image::Image::from_bytes(include_bytes!("../../icons/tray.png"))?;
    TrayIconBuilder::with_id(TRAY)
        .icon(icon)
        .menu(&menu(app, false)?)
        .show_menu_on_left_click(true)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" | "unlock" => super::show_main(app),
            "quick" => super::open_quick(app),
            "lock" => {
                super::close_quick(app);
                super::lock(app);
            }
            "settings" => super::navigate(app, "settings"),
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    Ok(())
}

pub fn refresh(app: &AppHandle, unlocked: bool) {
    if let (Some(tray), Ok(menu)) = (app.tray_by_id(TRAY), menu(app, unlocked)) {
        let _ = tray.set_menu(Some(menu));
    }
}
