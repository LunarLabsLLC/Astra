use ashpd::desktop::CreateSessionOptions;
use ashpd::desktop::global_shortcuts::{BindShortcutsOptions, GlobalShortcuts, NewShortcut};
use futures_util::StreamExt;

pub const QUICK_SEARCH: &str = "quick-search";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub async fn listen(on_quick_search: impl Fn() + Send + 'static) -> Result<(), BoxError> {
    if !ashpd::is_sandboxed() {
        ashpd::register_host_app("gg.scala.astra".try_into()?).await?;
    }
    let proxy = GlobalShortcuts::new().await?;
    let session = proxy
        .create_session(CreateSessionOptions::default())
        .await?;
    let wanted = [NewShortcut::new(QUICK_SEARCH, "Open Astra quick search")];
    proxy
        .bind_shortcuts(&session, &wanted, None, BindShortcutsOptions::default())
        .await?
        .response()?;
    let mut activated = proxy.receive_activated().await?;
    while let Some(activation) = activated.next().await {
        if activation.shortcut_id() == QUICK_SEARCH {
            on_quick_search();
        }
    }
    Ok(())
}
