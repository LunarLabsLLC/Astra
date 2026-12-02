use std::sync::mpsc;

use gtk::gio;
use tauri::AppHandle;

pub fn open(app: &AppHandle, url: &str) -> bool {
    let (sent, received) = mpsc::channel();
    let url = url.to_owned();
    let scheduled = app.run_on_main_thread(move || {
        let opened = gio::AppInfo::launch_default_for_uri(&url, None::<&gio::AppLaunchContext>);
        let _ = sent.send(opened.is_ok());
    });
    scheduled.is_ok() && received.recv().unwrap_or(false)
}
