#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(all(feature = "e2e", not(debug_assertions)))]
compile_error!("the e2e feature is for debug test builds only");

mod app;
mod platform;
mod shell;

macro_rules! commands {
    ($($extra:path),*) => {
        tauri::generate_handler![
            shell::ipc::status,
            shell::ipc::reset_unsupported_vault,
            shell::ipc::password_strength,
            shell::ipc::create_vault,
            shell::ipc::take_recovery_key,
            shell::ipc::copy_recovery_key,
            shell::ipc::finish_recovery_key,
            shell::ipc::unlock,
            shell::ipc::unlock_with_recovery_key,
            shell::ipc::set_master_password,
            shell::ipc::lock,
            shell::ipc::activity,
            shell::ipc::library,
            shell::ipc::entries,
            shell::ipc::search,
            shell::ipc::codes,
            shell::ipc::copy_code,
            shell::ipc::next_code,
            shell::ipc::inspect_setup,
            shell::ipc::add_account,
            shell::ipc::edit_account,
            shell::ipc::set_favourite,
            shell::ipc::move_to_trash,
            shell::ipc::restore,
            shell::ipc::settings,
            shell::ipc::set_theme,
            shell::ipc::screen_lock_available,
            shell::ipc::set_lock_after,
            shell::ipc::open_main,
            shell::ipc::close_quick,
            shell::ipc::quit,
            shell::ipc::keep_running,
            shell::ipc::shortcut,
            shell::ipc::copy_command,
            shell::ipc::replace_master_password,
            shell::ipc::delete_forever,
            shell::ipc::move_entry,
            shell::ipc::reorder,
            shell::ipc::create_folder,
            shell::ipc::rename_folder,
            shell::ipc::delete_folder,
            shell::ipc::version,
            shell::ipc::service_icons,
            shell::ipc::end_replacement,
            shell::ipc::pairing_start,
            shell::ipc::pairing_code,
            shell::ipc::pairing_cancel,
            shell::ipc::pairing_receive,
            shell::ipc::sync_status,
            shell::ipc::sync_now,
            shell::ipc::turn_on_sync,
            shell::ipc::copy_sync_account_id,
            shell::ipc::delete_sync_account,
            shell::ipc::cloud_status,
            shell::ipc::cloud_connect,
            shell::ipc::cloud_cancel,
            shell::ipc::sync_devices,
            shell::ipc::revoke_device,
            shell::ipc::begin_recovery_replacement,
            shell::ipc::finish_recovery_replacement,
            shell::ipc::continue_rotation,
            shell::ipc::dismiss_key_update,
            $($extra),*
        ]
    };
}

const QUICK_FLAG: &str = "--quick-search";

#[cfg(target_os = "linux")]
const APP_ID: &str = "gg.scala.astra";

fn main() {
    #[cfg(target_os = "linux")]
    gtk::glib::set_prgname(Some(APP_ID));
    let quick_first = std::env::args().any(|argument| argument == QUICK_FLAG);
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _| {
            shell::activate(app, argv.iter().any(|argument| argument == QUICK_FLAG));
        }))
        .setup(move |app| Ok(shell::setup(app.handle(), quick_first)?));
    #[cfg(feature = "e2e")]
    let builder = builder
        .on_page_load(shell::e2e::on_page_load)
        .invoke_handler(commands![shell::e2e::e2e_report]);
    #[cfg(not(feature = "e2e"))]
    let builder = builder.invoke_handler(commands![]);
    builder
        .build(tauri::generate_context!())
        .expect("Astra could not start")
        .run(|_app, _event| {
            #[cfg(windows)]
            if matches!(_event, tauri::RunEvent::Exit) {
                shell::desktop(_app).lock();
            }
        });
}
