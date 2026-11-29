const COMMANDS: &[&str] = &[
    "status",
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
    "set_lock_after",
    "open_main",
    "close_quick",
    "quit",
    "keep_running",
    "shortcut",
    "copy_command",
    "e2e_report",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
