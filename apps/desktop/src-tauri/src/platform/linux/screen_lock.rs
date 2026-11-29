use std::sync::Arc;

use ashpd::zbus::{self, MatchRule, MessageStream, message::Type};
use futures_util::StreamExt;

type OnLock = Arc<dyn Fn() + Send + Sync>;

pub fn watch(on_lock: OnLock) {
    for interface in ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"] {
        let on_lock = on_lock.clone();
        tauri::async_runtime::spawn(async move {
            if let Ok(connection) = zbus::Connection::session().await {
                let _ = follow(&connection, interface, "ActiveChanged", None, on_lock).await;
            }
        });
    }
    let on_sleep = on_lock.clone();
    tauri::async_runtime::spawn(async move {
        if let Ok(connection) = zbus::Connection::system().await {
            let _ = follow(
                &connection,
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
                None,
                on_sleep,
            )
            .await;
        }
    });
    tauri::async_runtime::spawn(async move {
        let Ok(connection) = zbus::Connection::system().await else {
            return;
        };
        let Ok(reply) = connection
            .call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                "GetSessionByPID",
                &std::process::id(),
            )
            .await
        else {
            return;
        };
        let Ok(path) = reply.body().deserialize::<zbus::OwnedObjectPath>() else {
            return;
        };
        let _ = follow(
            &connection,
            "org.freedesktop.login1.Session",
            "Lock",
            Some(path),
            on_lock,
        )
        .await;
    });
}

async fn follow(
    connection: &zbus::Connection,
    interface: &'static str,
    member: &'static str,
    path: Option<zbus::OwnedObjectPath>,
    on_lock: OnLock,
) -> zbus::Result<()> {
    let mut rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(interface)
        .member(member);
    if let Some(path) = path {
        rule = rule.path(path);
    }
    let mut stream = MessageStream::for_match_rule(rule.build()?, connection, None).await?;
    while let Some(Ok(message)) = stream.next().await {
        let locking = member == "Lock" || message.body().deserialize::<bool>().unwrap_or(false);
        if locking {
            on_lock();
        }
    }
    Ok(())
}
