use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};

use astra_sync::{
    ConnectError, ConnectFlow, ConnectSession, MAX_GATEWAY_RESPONSE_LEN, SCALA_CLOUD_SYNC_URL,
};
use astra_vault::SyncState;
use zeroize::Zeroize;

use super::*;

const SIGN_IN_WINDOW: Duration = Duration::from_secs(600);
const MAX_CALLBACK_REQUEST: usize = 8 * 1024;

impl Desktop {
    pub fn cloud_status(&self) -> Outcome<Option<bool>> {
        let start = |session: &mut Session| match session.store.sync_checkpoint() {
            Ok(state) => Ok(state.registry_receipt().is_some() && on_scala_cloud(&state)),
            Err(VaultError::RotationRequired | VaultError::RecoveryKeyUnconfirmed) => Ok(false),
            Err(error) => Err(error.into()),
        };
        self.online(start, |store, transport| {
            let client = Client::open(store).map_err(from_sync)?;
            let request = client
                .account_link_status(&store.sync_signer()?, stamp()?)
                .map_err(from_sync)?;
            let response = transport.request((&request).into())?;
            client
                .accept_account_link_status(&request, link_body(&response)?)
                .map_err(from_sync)
        })
    }

    pub fn cloud_connect(&self, open: impl FnOnce(&str) -> bool) -> Outcome<()> {
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let mut active = self.cloud.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_some() {
                return Err(UiError::SyncBusy);
            }
            *active = Some(cancelled.clone());
        }
        let result = self.cloud_flow(&cancelled, open);
        *self.cloud.lock().unwrap_or_else(|e| e.into_inner()) = None;
        match result {
            Err(_) if cancelled.load(Ordering::SeqCst) => Err(UiError::CloudCancelled),
            result => result,
        }
    }

    pub fn cloud_cancel(&self) {
        if let Some(cancelled) = self
            .cloud
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            cancelled.store(true, Ordering::SeqCst);
        }
    }

    fn cloud_flow(&self, cancelled: &AtomicBool, open: impl FnOnce(&str) -> bool) -> Outcome<()> {
        let epoch = self.locks.load(Ordering::SeqCst);
        let flow = self.with(|session| {
            let state = session.store.sync_checkpoint()?;
            if self.sync_stopped.load(Ordering::SeqCst) {
                return Err(UiError::SyncIntegrity);
            }
            if state.server_pin().is_some() && !on_scala_cloud(&state) {
                return Err(UiError::CloudUnsupported);
            }
            Ok(if state.registry_receipt().is_some() {
                ConnectFlow::Link {
                    account: state.account().0,
                }
            } else {
                ConnectFlow::Enrol
            })
        })?;
        let live =
            || !cancelled.load(Ordering::SeqCst) && self.locks.load(Ordering::SeqCst) == epoch;
        let response = Transport::new(live, || {})?.request(SyncRequest {
            method: SyncMethod::Get,
            url: format!("{SCALA_CLOUD_SYNC_URL}/v1/info"),
            body: Vec::new(),
            proof: None,
            mailbox_read_secret: None,
        })?;
        let info = ServerInfo::from_cbor(body(&response, &[200])?).map_err(from_sync)?;
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| UiError::CloudFailed)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| UiError::CloudFailed)?;
        let port = listener
            .local_addr()
            .map_err(|_| UiError::CloudFailed)?
            .port();
        let connect = ConnectSession::loopback(flow, info.connect_url.as_deref(), port)
            .map_err(cloud_error)?;
        if !open(&connect.authorization_url()) {
            return Err(UiError::CloudBrowser);
        }
        let code = await_callback(&listener, &connect, &live, Instant::now() + SIGN_IN_WINDOW)?;
        drop(listener);
        let mut token = exchange(&connect, &code)?;
        drop(code);
        if !live() {
            return Err(UiError::Locked);
        }
        match flow {
            ConnectFlow::Enrol => {
                let invite = String::from_utf8(std::mem::take(&mut *token))
                    .map_err(|_| UiError::CloudFailed)?;
                self.sync(Some((
                    SCALA_CLOUD_SYNC_URL.to_owned(),
                    Some(Zeroizing::new(invite)),
                )))
            }
            ConnectFlow::Link { account } => self
                .online(
                    |_| Ok(true),
                    |store, transport| link(store, transport, account, &token),
                )
                .map(|_| ()),
        }
    }
}

fn on_scala_cloud(state: &SyncState) -> bool {
    state
        .server_pin()
        .is_some_and(|(server, _)| server == SCALA_CLOUD_SYNC_URL)
}

fn link(
    store: &mut VaultStore,
    transport: &Transport<'_>,
    account: [u8; 16],
    token: &[u8],
) -> Outcome<()> {
    let client = Client::open(store).map_err(from_sync)?;
    let state = client.state();
    if state.registry_receipt().is_none() || !on_scala_cloud(state) || state.account().0 != account
    {
        return Err(UiError::CloudUnsupported);
    }
    let request = client
        .link_account(&store.sync_signer()?, token.to_vec(), stamp()?)
        .map_err(from_sync)?;
    let response = transport.request((&request).into())?;
    client
        .accept_account_link(&request, link_body(&response)?)
        .map(|_| ())
        .map_err(from_sync)
}

fn link_body(response: &SyncResponse) -> Outcome<&[u8]> {
    if response.status != 200
        && let Ok(error) = SyncErrorBody::from_cbor(&response.body)
    {
        match (response.status, error.error) {
            (403, SyncErrorCode::Unsupported) => return Err(UiError::CloudUnsupported),
            (403, SyncErrorCode::LinkTokenInvalid) => return Err(UiError::CloudRefused),
            (409, SyncErrorCode::AlreadyLinked) => return Err(UiError::CloudAlreadyLinked),
            _ => {}
        }
    }
    body(response, &[200])
}

fn exchange(connect: &ConnectSession, code: &str) -> Outcome<Zeroizing<Vec<u8>>> {
    let (url, body) = connect.token_request(code);
    let response = reqwest::blocking::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| UiError::CloudOffline)?
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(body.to_vec())
        .send()
        .map_err(|_| UiError::CloudOffline)?;
    let status = response.status().as_u16();
    let mut bytes = Zeroizing::new(Vec::new());
    response
        .take((MAX_GATEWAY_RESPONSE_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| UiError::CloudOffline)?;
    connect.accept_token(status, &bytes).map_err(cloud_error)
}

pub(in crate::app) fn await_callback(
    listener: &TcpListener,
    connect: &ConnectSession,
    live: &dyn Fn() -> bool,
    deadline: Instant,
) -> Outcome<Zeroizing<String>> {
    loop {
        if !live() {
            return Err(UiError::Locked);
        }
        if Instant::now() >= deadline {
            return Err(UiError::CloudTimeout);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(result) = answer(stream, connect) {
                    return result;
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return Err(UiError::CloudFailed),
        }
    }
}

fn answer(mut stream: TcpStream, connect: &ConnectSession) -> Option<Outcome<Zeroizing<String>>> {
    stream.set_nonblocking(false).ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut request = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|end| end == b"\r\n\r\n") && request.len() < MAX_CALLBACK_REQUEST
    {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => request.extend_from_slice(&chunk[..read]),
        }
    }
    chunk.zeroize();
    let line = request
        .split(|byte| *byte == b'\r' || *byte == b'\n')
        .next()?;
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    let target = match (parts.next(), parts.next(), parts.next()) {
        (Some("GET"), Some(target), Some(version))
            if target.starts_with("/?") && version.starts_with("HTTP/1.") =>
        {
            target
        }
        (None, ..) | (Some(""), ..) => return None,
        _ => {
            respond(&mut stream, "404 Not Found", "Not found.");
            return None;
        }
    };
    let result = connect.callback_code(target).map_err(cloud_error);
    respond(
        &mut stream,
        if result.is_ok() {
            "200 OK"
        } else {
            "400 Bad Request"
        },
        match result {
            Ok(_) => "You’re signed in. Return to Astra to finish.",
            Err(UiError::CloudCancelled) => "Sign-in cancelled. You can close this tab.",
            Err(_) => "Astra couldn’t finish signing in. Return to Astra and try again.",
        },
    );
    Some(result)
}

fn respond(stream: &mut TcpStream, status: &str, text: &str) {
    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"light dark\"><title>Astra</title><p>{text}</p>"
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
    let _ = stream.flush();
}

pub(in crate::app) fn cloud_error(error: ConnectError) -> UiError {
    match error {
        ConnectError::Cancelled => UiError::CloudCancelled,
        ConnectError::InvalidGrant => UiError::CloudExpired,
        ConnectError::AccountDeleting => UiError::CloudDeleting,
        ConnectError::SyncDisabled => UiError::CloudDisabled,
        ConnectError::AccountLimit => UiError::CloudLimit,
        ConnectError::RateLimited => UiError::SyncRateLimited,
        ConnectError::Unsupported => UiError::CloudUnsupported,
        ConnectError::Random => UiError::Internal,
        ConnectError::InvalidCallback
        | ConnectError::InvalidResponse
        | ConnectError::Gateway(_) => UiError::CloudFailed,
    }
}
