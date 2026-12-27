use tauri::AppHandle;

pub fn open(_: &AppHandle, url: &str) -> bool {
    open::that_detached(url).is_ok()
}
