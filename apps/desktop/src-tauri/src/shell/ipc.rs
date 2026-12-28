use std::sync::Arc;

use astra_vault::PasswordStrength;
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::app::view::{
    AccountEdit, Addition, Code, Direction, EntryRef, EntryRow, Filter, Library, NewAccount, Place,
    Protection, SetupPreview, Status,
};
use crate::app::{Desktop, DeviceView, PairingView, Settings, SyncView, Theme, UiError};

type Shared<'a> = State<'a, Arc<Desktop>>;
type Reply<T> = Result<T, UiError>;

async fn run<T: Send + 'static>(
    desktop: &Arc<Desktop>,
    work: impl FnOnce(&Desktop) -> Reply<T> + Send + 'static,
) -> Reply<T> {
    let desktop = desktop.clone();
    tauri::async_runtime::spawn_blocking(move || work(&desktop))
        .await
        .map_err(|_| UiError::Internal)?
}

fn secret(text: Option<String>) -> Option<Zeroizing<String>> {
    text.map(Zeroizing::new).filter(|text| !text.is_empty())
}

#[tauri::command]
pub async fn status(desktop: Shared<'_>) -> Reply<Status> {
    run(&desktop, Desktop::status).await
}

#[tauri::command]
pub async fn reset_unsupported_vault(app: AppHandle, desktop: Shared<'_>) -> Reply<()> {
    let result = run(&desktop, Desktop::reset_unsupported_vault).await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub fn password_strength(password: String) -> &'static str {
    let password = Zeroizing::new(password);
    match Desktop::password_strength(&password) {
        PasswordStrength::Weak => "weak",
        PasswordStrength::Fair => "fair",
        PasswordStrength::Strong => "strong",
        PasswordStrength::VeryStrong => "veryStrong",
    }
}

#[tauri::command]
pub async fn create_vault(
    app: AppHandle,
    desktop: Shared<'_>,
    password: Option<String>,
) -> Reply<Protection> {
    let password = secret(password);
    let created = run(&desktop, move |desktop| desktop.create_vault(password)).await;
    super::state_changed(&app);
    created
}

#[tauri::command]
pub async fn take_recovery_key(desktop: Shared<'_>) -> Reply<Option<Vec<String>>> {
    run(&desktop, Desktop::take_recovery_key).await
}

#[tauri::command]
pub async fn copy_recovery_key(desktop: Shared<'_>) -> Reply<u32> {
    run(&desktop, Desktop::copy_recovery_key).await
}

#[tauri::command]
pub async fn finish_recovery_key(desktop: Shared<'_>, saved: bool) -> Reply<()> {
    run(&desktop, move |desktop| desktop.finish_recovery_key(saved)).await
}

#[tauri::command]
pub async fn unlock(
    app: AppHandle,
    desktop: Shared<'_>,
    password: Option<String>,
) -> Reply<Protection> {
    let password = secret(password);
    let unlocked = run(&desktop, move |desktop| desktop.unlock(password)).await;
    super::state_changed(&app);
    unlocked
}

#[tauri::command]
pub async fn unlock_with_recovery_key(
    app: AppHandle,
    desktop: Shared<'_>,
    recovery_key: String,
) -> Reply<Protection> {
    let recovery_key = Zeroizing::new(recovery_key);
    let unlocked = run(&desktop, move |desktop| {
        desktop.unlock_with_recovery_key(&recovery_key)
    })
    .await;
    super::state_changed(&app);
    unlocked
}

#[tauri::command]
pub async fn set_master_password(
    desktop: Shared<'_>,
    recovery_key: String,
    password: String,
    leaked: bool,
) -> Reply<()> {
    let recovery_key = Zeroizing::new(recovery_key);
    let password = Zeroizing::new(password);
    run(&desktop, move |desktop| {
        if leaked && desktop.sync_status()?.registered {
            desktop.replace_leaked_password(&recovery_key, &password)
        } else {
            desktop.set_master_password(&recovery_key, password, leaked)
        }
    })
    .await
}

#[tauri::command]
pub async fn replace_master_password(desktop: Shared<'_>, password: String) -> Reply<()> {
    let password = Zeroizing::new(password);
    run(&desktop, move |desktop| {
        desktop.replace_master_password(password)
    })
    .await
}

#[tauri::command]
pub async fn end_replacement(desktop: Shared<'_>) -> Reply<()> {
    run(&desktop, |desktop| {
        desktop.end_replacement();
        Ok(())
    })
    .await
}

#[tauri::command]
pub fn lock(app: AppHandle) {
    super::lock(&app);
}

#[tauri::command]
pub fn activity(desktop: Shared<'_>) {
    desktop.touch();
}

#[tauri::command]
pub async fn library(desktop: Shared<'_>) -> Reply<Library> {
    run(&desktop, Desktop::library).await
}

#[tauri::command]
pub async fn entries(desktop: Shared<'_>, filter: Filter) -> Reply<Vec<EntryRow>> {
    run(&desktop, move |desktop| desktop.entries(&filter)).await
}

#[tauri::command]
pub async fn search(desktop: Shared<'_>, query: String) -> Reply<Vec<EntryRow>> {
    run(&desktop, move |desktop| desktop.search(&query)).await
}

#[tauri::command]
pub async fn codes(desktop: Shared<'_>, entries: Vec<EntryRef>) -> Reply<Vec<Option<Code>>> {
    run(&desktop, move |desktop| desktop.codes(&entries)).await
}

#[tauri::command]
pub async fn copy_code(desktop: Shared<'_>, entry: EntryRef) -> Reply<u32> {
    run(&desktop, move |desktop| desktop.copy_code(&entry)).await
}

#[tauri::command]
pub async fn next_code(desktop: Shared<'_>, entry: EntryRef) -> Reply<u32> {
    run(&desktop, move |desktop| desktop.next_code(&entry)).await
}

#[tauri::command]
pub fn inspect_setup(setup: String) -> Reply<SetupPreview> {
    let setup = Zeroizing::new(setup);
    Desktop::inspect_setup(&setup)
}

#[tauri::command]
pub async fn add_account(desktop: Shared<'_>, account: NewAccount) -> Reply<Addition> {
    run(&desktop, move |desktop| desktop.add_account(account)).await
}

#[tauri::command]
pub async fn edit_account(
    desktop: Shared<'_>,
    entry: EntryRef,
    edit: AccountEdit,
    original: Option<AccountEdit>,
) -> Reply<()> {
    run(&desktop, move |desktop| {
        desktop.edit_account(&entry, edit, original.as_ref())
    })
    .await
}

#[tauri::command]
pub async fn set_favourite(desktop: Shared<'_>, entry: EntryRef, favourite: bool) -> Reply<()> {
    run(&desktop, move |desktop| {
        desktop.set_favourite(&entry, favourite)
    })
    .await
}

#[tauri::command]
pub async fn move_to_trash(desktop: Shared<'_>, entry: EntryRef) -> Reply<()> {
    run(&desktop, move |desktop| desktop.move_to_trash(&entry)).await
}

#[tauri::command]
pub async fn restore(desktop: Shared<'_>, entry: EntryRef) -> Reply<()> {
    run(&desktop, move |desktop| desktop.restore(&entry)).await
}

#[tauri::command]
pub async fn delete_forever(desktop: Shared<'_>, entries: Vec<EntryRef>) -> Reply<()> {
    run(&desktop, move |desktop| desktop.delete_forever(&entries)).await
}

#[tauri::command]
pub async fn move_entry(
    desktop: Shared<'_>,
    entry: EntryRef,
    vault: String,
    folder: Option<String>,
) -> Reply<Place> {
    run(&desktop, move |desktop| {
        desktop.move_entry(&entry, &vault, folder.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn reorder(
    desktop: Shared<'_>,
    entry: EntryRef,
    filter: Filter,
    direction: Direction,
) -> Reply<()> {
    run(&desktop, move |desktop| {
        desktop.reorder(&entry, &filter, direction)
    })
    .await
}

#[tauri::command]
pub async fn create_folder(
    desktop: Shared<'_>,
    vault: String,
    name: String,
    parent: Option<String>,
) -> Reply<String> {
    run(&desktop, move |desktop| {
        desktop.create_folder(&vault, &name, parent.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn rename_folder(
    desktop: Shared<'_>,
    vault: String,
    folder: String,
    name: String,
) -> Reply<()> {
    run(&desktop, move |desktop| {
        desktop.rename_folder(&vault, &folder, &name)
    })
    .await
}

#[tauri::command]
pub async fn delete_folder(desktop: Shared<'_>, vault: String, folder: String) -> Reply<()> {
    run(&desktop, move |desktop| {
        desktop.delete_folder(&vault, &folder)
    })
    .await
}

#[tauri::command]
pub fn version(app: AppHandle) -> String {
    app.package_info().version.to_string()
}

#[tauri::command]
pub fn service_icons() -> tauri::ipc::Response {
    tauri::ipc::Response::new(
        include_str!("../../../../ios/Astra/Resources/ServiceIcons/service-icons.json").to_owned(),
    )
}

#[tauri::command]
pub fn settings(desktop: Shared<'_>) -> Settings {
    desktop.settings()
}

#[tauri::command]
pub fn set_theme(app: AppHandle, desktop: Shared<'_>, theme: Theme) -> Reply<Settings> {
    let updated = desktop.update_settings(|settings| settings.theme = theme)?;
    let _ = tauri::Emitter::emit(&app, "astra://settings", updated.clone());
    Ok(updated)
}

#[tauri::command]
pub async fn screen_lock_available() -> bool {
    super::screen_lock::available().await
}

#[tauri::command]
pub fn set_lock_after(desktop: Shared<'_>, seconds: u32) -> Reply<Settings> {
    desktop.update_settings(|settings| settings.lock_after = seconds)
}

#[tauri::command]
pub fn open_main(app: AppHandle) {
    super::close_quick(&app);
    super::show_main(&app);
}

#[tauri::command]
pub fn close_quick(app: AppHandle) {
    super::close_quick(&app);
}

#[tauri::command]
pub fn quit(app: AppHandle) {
    super::lock(&app);
    app.exit(0);
}

#[tauri::command]
pub fn keep_running(app: AppHandle, desktop: Shared<'_>) -> Reply<()> {
    desktop.update_settings(|settings| settings.close_notice_seen = true)?;
    super::keep_running(&app);
    Ok(())
}

#[tauri::command]
pub fn shortcut(app: AppHandle) -> super::ShortcutState {
    super::shortcut_state(&app)
}

#[tauri::command]
pub fn copy_command(desktop: Shared<'_>) {
    desktop.copy_quick_search_command();
}

#[tauri::command]
pub async fn pairing_start(desktop: Shared<'_>, server: String) -> Reply<PairingView> {
    run(&desktop, move |desktop| desktop.pairing_start(server)).await
}

#[tauri::command]
pub async fn pairing_code(desktop: Shared<'_>, id: u64) -> Reply<Option<String>> {
    run(&desktop, move |desktop| desktop.pairing_code(id)).await
}

#[tauri::command]
pub fn pairing_cancel(desktop: Shared<'_>, id: u64) {
    desktop.pairing_cancel(Some(id));
}

#[tauri::command]
pub async fn pairing_receive(
    app: AppHandle,
    desktop: Shared<'_>,
    id: u64,
    code: String,
    password: Option<String>,
) -> Reply<Protection> {
    let password = secret(password);
    let handle = app.clone();
    let result = run(&desktop, move |desktop| {
        desktop.pairing_receive(id, code, password, move |phase| {
            let _ = handle.emit("astra://pairing", (id, phase));
        })
    })
    .await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn sync_status(desktop: Shared<'_>) -> Reply<SyncView> {
    run(&desktop, Desktop::sync_status).await
}

#[tauri::command]
pub async fn sync_now(app: AppHandle, desktop: Shared<'_>) -> Reply<()> {
    let result = run(&desktop, |desktop| desktop.sync(None)).await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn turn_on_sync(
    app: AppHandle,
    desktop: Shared<'_>,
    server: String,
    invite: Option<String>,
) -> Reply<()> {
    let invite = secret(invite);
    let result = run(&desktop, move |desktop| {
        desktop.sync(Some((server, invite)))
    })
    .await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn copy_sync_account_id(desktop: Shared<'_>) -> Reply<()> {
    run(&desktop, Desktop::copy_sync_account_id).await
}

#[tauri::command]
pub async fn delete_sync_account(app: AppHandle, desktop: Shared<'_>) -> Reply<()> {
    let result = run(&desktop, Desktop::delete_sync_account).await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn cloud_status(desktop: Shared<'_>) -> Reply<Option<bool>> {
    run(&desktop, |desktop| desktop.cloud_status()).await
}

#[tauri::command]
pub async fn cloud_connect(app: AppHandle, desktop: Shared<'_>) -> Reply<()> {
    let opener = app.clone();
    let result = run(&desktop, move |desktop| {
        desktop.cloud_connect(|url| crate::platform::browser::open(&opener, url))
    })
    .await;
    if result != Err(UiError::CloudCancelled) {
        super::show_main(&app);
    }
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn cloud_cancel(desktop: Shared<'_>) -> Reply<()> {
    desktop.cloud_cancel();
    Ok(())
}

#[tauri::command]
pub async fn sync_devices(desktop: Shared<'_>) -> Reply<Vec<DeviceView>> {
    run(&desktop, Desktop::devices).await
}

#[tauri::command]
pub async fn revoke_device(
    app: AppHandle,
    desktop: Shared<'_>,
    device: String,
    password: Option<String>,
    recovery_key: Option<String>,
) -> Reply<()> {
    let (password, recovery_key) = (secret(password), secret(recovery_key));
    let result = run(&desktop, move |desktop| {
        desktop.revoke_device(&device, password, recovery_key)
    })
    .await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn begin_recovery_replacement(desktop: Shared<'_>, recovery_key: String) -> Reply<()> {
    let recovery_key = Zeroizing::new(recovery_key);
    run(&desktop, move |desktop| {
        desktop.begin_recovery_replacement(&recovery_key)
    })
    .await
}

#[tauri::command]
pub async fn finish_recovery_replacement(
    app: AppHandle,
    desktop: Shared<'_>,
    saved: bool,
    password: Option<String>,
) -> Reply<()> {
    let password = secret(password);
    let result = run(&desktop, move |desktop| {
        desktop.finish_recovery_replacement(saved, password)
    })
    .await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub async fn continue_rotation(
    app: AppHandle,
    desktop: Shared<'_>,
    password: Option<String>,
    new_password: Option<bool>,
) -> Reply<()> {
    let password = secret(password);
    let result = run(&desktop, move |desktop| {
        desktop.continue_rotation(password, new_password.unwrap_or(false))
    })
    .await;
    super::state_changed(&app);
    result
}

#[tauri::command]
pub fn dismiss_key_update(desktop: Shared<'_>) {
    desktop.dismiss_key_update();
}
