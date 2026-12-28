use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use ashpd::zbus::{self, MatchRule, MessageStream, OwnedFd, message::Type};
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
            lock_before_sleep(&connection, on_sleep).await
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

async fn delay_sleep(connection: &zbus::Connection) -> Option<OwnedFd> {
    let held = async {
        connection
            .call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                "Inhibit",
                &("sleep", "Astra", "Lock the vault before sleep", "delay"),
            )
            .await?
            .body()
            .deserialize()
    };
    held.await
        .inspect_err(|error: &zbus::Error| {
            eprintln!("astra: sleep does not wait for the vault to lock ({error})")
        })
        .ok()
}

async fn lock_before_sleep(connection: &zbus::Connection, on_lock: OnLock) -> zbus::Result<()> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface("org.freedesktop.login1.Manager")
        .member("PrepareForSleep")
        .build()?;
    let mut stream = MessageStream::for_match_rule(rule, connection, None).await?;
    let mut delay = delay_sleep(connection).await;
    while let Some(message) = stream.next().await {
        if message?.body().deserialize::<bool>().unwrap_or(false) {
            on_lock();
            drop(delay.take());
        } else {
            delay = delay_sleep(connection).await;
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read};
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;

    async fn serve_inhibitor(
        calls: &mut MessageStream,
        login: &zbus::Connection,
    ) -> zbus::Result<UnixStream> {
        let call = calls.next().await.expect("an Inhibit call")?;
        assert_eq!(
            call.header().member().map(|name| name.as_str()),
            Some("Inhibit")
        );
        let (kept, given) = UnixStream::pair()?;
        kept.set_nonblocking(true)?;
        let given = std::os::fd::OwnedFd::from(given);
        login.reply(&call.header(), &OwnedFd::from(given)).await?;
        Ok(kept)
    }

    fn held(mut inhibitor: &UnixStream) -> bool {
        match inhibitor.read(&mut [0]) {
            Err(error) => error.kind() == ErrorKind::WouldBlock,
            Ok(read) => read > 0,
        }
    }

    #[test]
    fn sleep_waits_for_the_lock_and_is_delayed_again_after_waking() {
        tauri::async_runtime::block_on(async {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let guid = zbus::Guid::generate();
            let (astra, login) = futures_util::future::join(
                zbus::connection::Builder::unix_stream(ours).p2p().build(),
                zbus::connection::Builder::unix_stream(theirs)
                    .server(guid)
                    .p2p()
                    .build(),
            )
            .await;
            let (astra, login) = (astra.unwrap(), login.unwrap());
            let mut calls = MessageStream::from(&login);
            let inhibitor = Arc::new(Mutex::new(None));
            let (seen, mut locked) = tokio::sync::mpsc::unbounded_channel();
            let during = inhibitor.clone();
            let watching = tokio::spawn(async move {
                lock_before_sleep(
                    &astra,
                    Arc::new(move || {
                        let _ = seen.send(during.lock().unwrap().as_ref().is_some_and(held));
                    }),
                )
                .await
            });
            let prepare = async |sleeping: bool| {
                login
                    .emit_signal(
                        None::<&str>,
                        "/org/freedesktop/login1",
                        "org.freedesktop.login1.Manager",
                        "PrepareForSleep",
                        &sleeping,
                    )
                    .await
                    .unwrap();
            };
            for _ in 0..2 {
                *inhibitor.lock().unwrap() =
                    Some(serve_inhibitor(&mut calls, &login).await.unwrap());
                prepare(true).await;
                let waited = tokio::time::timeout(Duration::from_secs(5), locked.recv()).await;
                assert_eq!(waited.unwrap(), Some(true));
                tokio::time::timeout(Duration::from_secs(5), async {
                    while inhibitor.lock().unwrap().as_ref().is_some_and(held) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the delay is released after the lock");
                prepare(false).await;
            }
            watching.abort();
        });
    }
}
