const COMMANDS: &[&str] = &[
    "status",
    "reset_unsupported_vault",
    "password_strength",
    "create_vault",
    "take_recovery_key",
    "copy_recovery_key",
    "finish_recovery_key",
    "unlock",
    "unlock_with_recovery_key",
    "set_master_password",
    "lock",
    "activity",
    "library",
    "entries",
    "search",
    "codes",
    "copy_code",
    "next_code",
    "inspect_setup",
    "add_account",
    "edit_account",
    "set_favourite",
    "move_to_trash",
    "restore",
    "settings",
    "set_theme",
    "screen_lock_available",
    "set_lock_after",
    "open_main",
    "close_quick",
    "quit",
    "keep_running",
    "shortcut",
    "copy_command",
    "replace_master_password",
    "delete_forever",
    "move_entry",
    "reorder",
    "create_folder",
    "rename_folder",
    "delete_folder",
    "version",
    "service_icons",
    "end_replacement",
    "pairing_start",
    "pairing_code",
    "pairing_cancel",
    "pairing_receive",
    "sync_status",
    "sync_now",
    "turn_on_sync",
    "copy_sync_account_id",
    "delete_sync_account",
    "cloud_status",
    "cloud_connect",
    "cloud_cancel",
    "sync_devices",
    "revoke_device",
    "begin_recovery_replacement",
    "finish_recovery_replacement",
    "continue_rotation",
    "dismiss_key_update",
    "e2e_report",
];

fn main() {
    let e2e = std::env::var_os("CARGO_FEATURE_E2E").is_some();
    let profile = std::env::var("PROFILE").unwrap_or_default();
    let debug_assertions = std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some();
    if e2e && (profile != "debug" || !debug_assertions) {
        panic!("the e2e feature is for debug test builds only, not the {profile} profile");
    }
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
