use std::sync::Arc;

pub fn watch(on_lock: Arc<dyn Fn() + Send + Sync>) {
    astra_session_lock::watch(move || on_lock());
}
