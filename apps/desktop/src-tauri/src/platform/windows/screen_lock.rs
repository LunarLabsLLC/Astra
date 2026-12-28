use std::sync::Arc;

pub async fn available() -> bool {
    astra_session_lock::available()
}

pub fn watch(on_lock: Arc<dyn Fn() + Send + Sync>) {
    astra_session_lock::watch(move || on_lock());
}
