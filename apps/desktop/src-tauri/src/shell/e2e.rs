use std::path::PathBuf;
use std::sync::Mutex;

static QUICK_MODE: Mutex<String> = Mutex::new(String::new());
use std::time::{Duration, Instant};

use tauri::ipc::CapabilityBuilder;
use tauri::webview::{PageLoadEvent, PageLoadPayload};
use tauri::{AppHandle, Manager};

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    app.add_capability(
        CapabilityBuilder::new("e2e")
            .windows([super::MAIN, super::QUICK])
            .permission("allow-e2e-report"),
    )?;
    Ok(())
}

pub fn on_page_load(webview: &tauri::Webview, payload: &PageLoadPayload<'_>) {
    if payload.event() != PageLoadEvent::Finished {
        return;
    }
    let variable = match webview.label() {
        super::MAIN => "ASTRA_E2E_SCRIPT",
        super::QUICK => "ASTRA_E2E_QUICK_SCRIPT",
        _ => return,
    };
    if let Some(script) =
        std::env::var_os(variable).and_then(|path| std::fs::read_to_string(path).ok())
    {
        let _ = webview.eval(script);
    }
}

#[tauri::command]
pub async fn e2e_report(app: AppHandle, step: String, detail: String) -> Result<String, String> {
    println!("E2E {step} {detail}");
    let directory = std::env::var_os("ASTRA_E2E_DIR")
        .map(PathBuf::from)
        .ok_or("no dir")?;
    match step.as_str() {
        "config" => {
            let mode = std::env::var("ASTRA_E2E_MODE").unwrap_or_default();
            let long = std::env::var("ASTRA_E2E_LONG").as_deref() == Ok("1");
            let quick = QUICK_MODE.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let sync = std::env::var("ASTRA_E2E_SYNC_URL").unwrap_or_default();
            return Ok(format!(
                "{{\"mode\":\"{mode}\",\"long\":{long},\"quick\":\"{quick}\",\"sync\":\"{sync}\"}}"
            ));
        }
        "quickmode" => {
            *QUICK_MODE.lock().unwrap_or_else(|e| e.into_inner()) = detail.clone();
        }
        "ack" => {
            let _ = std::fs::write(directory.join(format!("ack-{detail}")), b"");
        }
        "quick" => {
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || super::open_quick(&handle));
        }
        "wait" => {
            let name = detail.split_whitespace().next().unwrap_or_default();
            let ack = directory.join(format!("ack-{name}"));
            let started = Instant::now();
            while !ack.exists() {
                if started.elapsed() > Duration::from_secs(90) {
                    return Err(format!("no ack for {detail}"));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let _ = std::fs::remove_file(ack);
        }
        "done" => app.exit(0),
        _ => {}
    }
    Ok(String::new())
}
