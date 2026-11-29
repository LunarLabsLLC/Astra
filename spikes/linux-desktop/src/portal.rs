use std::collections::HashMap;
use std::time::Duration;

use ashpd::desktop::CreateSessionOptions;
use ashpd::desktop::global_shortcuts::{BindShortcutsOptions, GlobalShortcuts, NewShortcut};
use futures_util::StreamExt;
use tauri::AppHandle;

use crate::log;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub async fn shortcuts(app: AppHandle) -> Result<(), BoxError> {
    if !ashpd::is_sandboxed() {
        let registered = ashpd::register_host_app("gg.scala.astra.spike".try_into()?).await;
        log("portal-register-host-app", format!("{registered:?}"));
    }
    let proxy = GlobalShortcuts::new().await?;
    log("portal-shortcuts-version", proxy.version());
    let session = proxy
        .create_session(CreateSessionOptions::default())
        .await?;
    log("portal-session", "created");
    let wanted =
        [NewShortcut::new("quick-search", "Open Astra quick search")
            .preferred_trigger("CTRL+ALT+A")];
    let bound = tokio::time::timeout(
        Duration::from_secs(45),
        proxy.bind_shortcuts(&session, &wanted, None, BindShortcutsOptions::default()),
    )
    .await;
    match bound {
        Ok(Ok(request)) => match request.response() {
            Ok(r) => {
                for s in r.shortcuts() {
                    log(
                        "portal-bound",
                        format!("id={} trigger={:?}", s.id(), s.trigger_description()),
                    );
                }
                if r.shortcuts().is_empty() {
                    log("portal-bound", "no shortcuts in response");
                }
            }
            Err(e) => log("portal-bind-response-error", e),
        },
        Ok(Err(e)) => log("portal-bind-error", e),
        Err(_) => log(
            "portal-bind-timeout",
            "45s, no response (dialog unanswered?)",
        ),
    }
    let mut activated = proxy.receive_activated().await?;
    log("portal-listening", "Activated");
    while let Some(a) = activated.next().await {
        log(
            "portal-activated",
            format!("id={} ts={:?}", a.shortcut_id(), a.timestamp()),
        );
        let inner = app.clone();
        let _ = app.run_on_main_thread(move || crate::quick_search(&inner));
    }
    Ok(())
}

pub fn secrets_cli(mode: &str) {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    if let Err(e) = rt.block_on(secrets(mode)) {
        log("secret-error", e);
        std::process::exit(1);
    }
}

async fn secrets(mode: &str) -> Result<(), BoxError> {
    log(
        "secret-env",
        format!("mode={mode} sandboxed={}", ashpd::is_sandboxed()),
    );
    if mode == "portal" || (mode == "auto" && ashpd::is_sandboxed()) {
        match ashpd::desktop::secret::retrieve().await {
            Ok(master) => log("secret-portal-retrieve", format!("ok len={}", master.len())),
            Err(e) => log("secret-portal-retrieve", format!("error {e}")),
        }
    }
    let keyring = oo7::Keyring::new().await?;
    let backend = match &keyring {
        oo7::Keyring::DBus(_) => "dbus-secret-service",
        oo7::Keyring::File(..) => "file-keyring-with-portal-secret",
    };
    log("secret-backend", backend);
    keyring.unlock().await?;
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| e.to_string())?;
    let attributes = HashMap::from([
        ("application", "gg.scala.astra.spike"),
        ("purpose", "spike-wrapping-key"),
    ]);
    keyring
        .create_item("Astra spike wrapping key", &attributes, key.to_vec(), true)
        .await?;
    let items = keyring.search_items(&attributes).await?;
    let first = items.first().ok_or("item not found after store")?;
    let read = first.secret().await?;
    log(
        "secret-roundtrip",
        format!(
            "backend={backend} items={} stored_len={} read_len={} equal={}",
            items.len(),
            key.len(),
            read.len(),
            read.as_ref() == key.as_slice()
        ),
    );
    first.delete().await?;
    let left = keyring.search_items(&attributes).await?.len();
    log("secret-cleanup", format!("remaining={left}"));
    Ok(())
}
