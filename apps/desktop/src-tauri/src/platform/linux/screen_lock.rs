use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use ashpd::zbus::{self, MatchRule, MessageStream, message::Type};
use futures_util::StreamExt;

type OnLock = Arc<dyn Fn() + Send + Sync>;

const RETRY: Duration = Duration::from_secs(30);
const SCREEN_SAVERS: [&str; 2] = ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"];

pub async fn available() -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        if let Ok(connection) = zbus::Connection::session().await
            && let Ok(bus) = zbus::fdo::DBusProxy::new(&connection).await
            && let Ok(names) = bus.list_names().await
            && names
                .iter()
                .any(|name| SCREEN_SAVERS.contains(&name.as_str()))
        {
            return true;
        }
        login_session().await.is_ok()
    })
    .await
    .unwrap_or(false)
}

async fn login_session() -> zbus::Result<(zbus::Connection, zbus::OwnedObjectPath)> {
    let connection = zbus::Connection::system().await?;
    let reply = connection
        .call_method(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "GetSessionByPID",
            &std::process::id(),
        )
        .await?;
    Ok((connection, reply.body().deserialize()?))
}

pub fn watch(on_lock: OnLock) {
    for interface in SCREEN_SAVERS {
        let on_lock = on_lock.clone();
        keep(interface, move || {
            let on_lock = on_lock.clone();
            async move {
                let connection = zbus::Connection::session().await?;
                follow(&connection, interface, "ActiveChanged", None, on_lock).await
            }
        });
    }
    let on_sleep = on_lock.clone();
    keep("org.freedesktop.login1.Manager", move || {
        let on_sleep = on_sleep.clone();
        async move {
            let connection = zbus::Connection::system().await?;
            follow(
                &connection,
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
                None,
                on_sleep,
            )
            .await
        }
    });
    keep("org.freedesktop.login1.Session", move || {
        let on_lock = on_lock.clone();
        async move {
            let (connection, path) = login_session().await?;
            follow(
                &connection,
                "org.freedesktop.login1.Session",
                "Lock",
                Some(path),
                on_lock,
            )
            .await
        }
    });
}

fn keep<F, W>(name: &'static str, start: F)
where
    F: Fn() -> W + Send + 'static,
    W: Future<Output = zbus::Result<()>> + Send,
{
    tauri::async_runtime::spawn(async move {
        loop {
            let ended = start().await;
            eprintln!("astra: the {name} lock signal is not watched ({ended:?}); retrying");
            tokio::time::sleep(RETRY).await;
        }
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
    while let Some(message) = stream.next().await {
        let message = message?;
        let locking = member == "Lock" || message.body().deserialize::<bool>().unwrap_or(false);
        if locking {
            on_lock();
        }
    }
    Ok(())
}
