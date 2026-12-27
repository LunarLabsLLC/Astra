use astra_crypto::{random_bytes, sha256};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SCALA_CLOUD_SYNC_URL: &str = "https://sync.scala.gg/astra";
pub const SCALA_CLOUD_SYNC_ADDRESS: &str = "https://sync.lunarlabs.dev/astra";
pub const SCALA_CLOUD_CONNECT_URL: &str = "https://portal.lunarlabs.dev/connect/astra";
const FORMER_CONNECT_URL: &str = "https://portal.scala.gg/connect/astra";
pub const SCALA_CLOUD_ENROL_TOKEN_URL: &str =
    "https://gateway.lunarlabs.dev/v1/connect/astra/token";
pub const SCALA_CLOUD_LINK_TOKEN_URL: &str =
    "https://gateway.lunarlabs.dev/v1/connect/astra/link/token";
pub const MAX_GATEWAY_RESPONSE_LEN: usize = 64 * 1024;
pub const MAX_CONNECT_TOKEN_LEN: usize = 512;
const MAX_CALLBACK_CODE_LEN: usize = 256;
const QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn sync_address(url: String) -> String {
    swap_base(url, SCALA_CLOUD_SYNC_URL, SCALA_CLOUD_SYNC_ADDRESS)
}

pub fn sync_identity(url: String) -> String {
    swap_base(url, SCALA_CLOUD_SYNC_ADDRESS, SCALA_CLOUD_SYNC_URL)
}

fn swap_base(url: String, from: &str, to: &str) -> String {
    match url.strip_prefix(from) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{to}{rest}"),
        _ => url,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    #[error("the sign-in was cancelled")]
    Cancelled,
    #[error("the sign-in callback is not valid")]
    InvalidCallback,
    #[error("the gateway response is not valid")]
    InvalidResponse,
    #[error("the sign-in code expired or does not match")]
    InvalidGrant,
    #[error("the Scala Cloud account is being deleted")]
    AccountDeleting,
    #[error("sync is not enabled for this Scala Cloud account")]
    SyncDisabled,
    #[error("the Scala Cloud account reached its sync account limit")]
    AccountLimit,
    #[error("too many requests")]
    RateLimited,
    #[error("the gateway answered with HTTP {0}")]
    Gateway(u16),
    #[error("this server does not offer Scala Cloud sign-in")]
    Unsupported,
    #[error("no randomness available")]
    Random,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectFlow {
    Enrol,
    Link { account: [u8; 16] },
}

pub struct ConnectSession {
    flow: ConnectFlow,
    verifier: Zeroizing<String>,
    challenge: String,
    return_url: String,
}

impl ConnectSession {
    pub fn loopback(
        flow: ConnectFlow,
        advertised_connect_url: Option<&str>,
        port: u16,
    ) -> Result<Self, ConnectError> {
        let seed = Zeroizing::new(random_bytes::<32>().map_err(|_| ConnectError::Random)?);
        Self::with_verifier(
            flow,
            advertised_connect_url,
            port,
            Zeroizing::new(BASE64URL_NOPAD.encode(seed.as_slice())),
        )
    }

    fn with_verifier(
        flow: ConnectFlow,
        advertised_connect_url: Option<&str>,
        port: u16,
        verifier: Zeroizing<String>,
    ) -> Result<Self, ConnectError> {
        if !matches!(
            advertised_connect_url,
            Some(SCALA_CLOUD_CONNECT_URL | FORMER_CONNECT_URL)
        ) || port == 0
        {
            return Err(ConnectError::Unsupported);
        }
        if !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|byte| is_base64url(byte) || byte == b'.' || byte == b'~')
        {
            return Err(ConnectError::Random);
        }
        let challenge = BASE64URL_NOPAD.encode(&sha256(verifier.as_bytes()));
        Ok(Self {
            flow,
            verifier,
            challenge,
            return_url: format!("http://127.0.0.1:{port}/"),
        })
    }

    pub fn flow(&self) -> ConnectFlow {
        self.flow
    }

    pub fn authorization_url(&self) -> String {
        let mut url = format!("{SCALA_CLOUD_CONNECT_URL}?");
        if let ConnectFlow::Link { account } = self.flow {
            url.push_str("mode=existing&account=");
            url.push_str(&HEXLOWER.encode(&account));
            url.push('&');
        }
        url.push_str("challenge=");
        url.push_str(&self.challenge);
        url.push_str("&return=");
        url.extend(utf8_percent_encode(&self.return_url, QUERY));
        url
    }

    pub fn callback_code(&self, target: &str) -> Result<Zeroizing<String>, ConnectError> {
        let query = target
            .strip_prefix("/?")
            .filter(|query| !query.contains('#'))
            .ok_or(ConnectError::InvalidCallback)?;
        let mut codes = Vec::new();
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = Zeroizing::new(
                percent_decode_str(&value.replace('+', " "))
                    .decode_utf8()
                    .map_err(|_| ConnectError::InvalidCallback)?
                    .into_owned(),
            );
            match name {
                "error" if value.as_str() == "access_denied" => {
                    return Err(ConnectError::Cancelled);
                }
                "error" => return Err(ConnectError::InvalidCallback),
                "code" => codes.push(value),
                _ => {}
            }
        }
        match codes.pop() {
            Some(code)
                if codes.is_empty()
                    && !code.is_empty()
                    && code.len() <= MAX_CALLBACK_CODE_LEN
                    && code.bytes().all(is_visible_ascii) =>
            {
                Ok(code)
            }
            _ => Err(ConnectError::InvalidCallback),
        }
    }

    pub fn token_request(&self, code: &str) -> (&'static str, Zeroizing<Vec<u8>>) {
        let account = match self.flow {
            ConnectFlow::Enrol => None,
            ConnectFlow::Link { account } => Some(HEXLOWER.encode(&account)),
        };
        let body = TokenRequest {
            code,
            verifier: &self.verifier,
            account: account.as_deref(),
        };
        let url = if account.is_some() {
            SCALA_CLOUD_LINK_TOKEN_URL
        } else {
            SCALA_CLOUD_ENROL_TOKEN_URL
        };
        let encoded = serde_json::to_vec(&body).unwrap_or_default();
        (url, Zeroizing::new(encoded))
    }

    pub fn accept_token(
        &self,
        status: u16,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ConnectError> {
        if body.len() > MAX_GATEWAY_RESPONSE_LEN {
            return Err(ConnectError::InvalidResponse);
        }
        if status != 200 {
            return Err(gateway_error(status, body));
        }
        let response: TokenResponse =
            serde_json::from_slice(body).map_err(|_| ConnectError::InvalidResponse)?;
        let token = Zeroizing::new(response.token);
        let matches = match self.flow {
            ConnectFlow::Enrol => response.purpose.is_none() && response.account_id.is_none(),
            ConnectFlow::Link { account } => {
                response.purpose.as_deref() == Some("astra-link")
                    && response.account_id.as_deref() == Some(HEXLOWER.encode(&account).as_str())
            }
        };
        if !matches
            || response.sync_url != SCALA_CLOUD_SYNC_URL
            || token.is_empty()
            || token.len() > MAX_CONNECT_TOKEN_LEN
            || !token.bytes().all(is_visible_ascii)
        {
            return Err(ConnectError::InvalidResponse);
        }
        Ok(Zeroizing::new(token.as_bytes().to_vec()))
    }
}

fn gateway_error(status: u16, body: &[u8]) -> ConnectError {
    let code = serde_json::from_slice::<ErrorResponse>(body)
        .ok()
        .map(|body| body.error);
    match (status, code.as_deref()) {
        (400, Some("invalid_grant")) => ConnectError::InvalidGrant,
        (403, Some("account_deleting")) => ConnectError::AccountDeleting,
        (404, Some("sync_disabled")) => ConnectError::SyncDisabled,
        (409, Some("sync_account_limit")) => ConnectError::AccountLimit,
        (429, _) => ConnectError::RateLimited,
        _ => ConnectError::Gateway(status),
    }
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

fn is_visible_ascii(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte)
}

#[derive(Serialize)]
struct TokenRequest<'a> {
    code: &'a str,
    verifier: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenResponse {
    token: String,
    purpose: Option<String>,
    account_id: Option<String>,
    sync_url: String,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [0xab; 16];
    const ACCOUNT_HEX: &str = "abababababababababababababababab";

    fn session(flow: ConnectFlow) -> ConnectSession {
        ConnectSession::with_verifier(
            flow,
            Some(SCALA_CLOUD_CONNECT_URL),
            49152,
            Zeroizing::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into()),
        )
        .unwrap()
    }

    #[test]
    fn the_challenge_follows_rfc_7636_s256() {
        assert_eq!(
            session(ConnectFlow::Enrol).challenge,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_generated_verifier_is_fresh_and_well_formed() {
        let first =
            ConnectSession::loopback(ConnectFlow::Enrol, Some(SCALA_CLOUD_CONNECT_URL), 1).unwrap();
        let second =
            ConnectSession::loopback(ConnectFlow::Enrol, Some(SCALA_CLOUD_CONNECT_URL), 1).unwrap();
        assert_eq!(first.verifier.len(), 43);
        assert_eq!(first.challenge.len(), 43);
        assert_ne!(first.verifier.as_str(), second.verifier.as_str());
    }

    #[test]
    fn the_server_must_advertise_the_scala_cloud_portal() {
        for advertised in [None, Some("https://portal.example/connect/astra")] {
            assert_eq!(
                ConnectSession::loopback(ConnectFlow::Enrol, advertised, 1).err(),
                Some(ConnectError::Unsupported)
            );
        }
        assert_eq!(
            ConnectSession::loopback(ConnectFlow::Enrol, Some(SCALA_CLOUD_CONNECT_URL), 0).err(),
            Some(ConnectError::Unsupported)
        );
    }

    #[test]
    fn a_server_that_advertises_the_former_portal_still_opens_the_current_one() {
        let session =
            ConnectSession::loopback(ConnectFlow::Enrol, Some(FORMER_CONNECT_URL), 1).unwrap();
        assert!(
            session
                .authorization_url()
                .starts_with("https://portal.lunarlabs.dev/connect/astra?")
        );
    }

    #[test]
    fn the_authorization_url_matches_the_contract() {
        assert_eq!(
            session(ConnectFlow::Enrol).authorization_url(),
            "https://portal.lunarlabs.dev/connect/astra?challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&return=http%3A%2F%2F127.0.0.1%3A49152%2F"
        );
        assert_eq!(
            session(ConnectFlow::Link { account: ACCOUNT }).authorization_url(),
            format!(
                "https://portal.lunarlabs.dev/connect/astra?mode=existing&account={ACCOUNT_HEX}&challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&return=http%3A%2F%2F127.0.0.1%3A49152%2F"
            )
        );
    }

    #[test]
    fn the_callback_yields_exactly_one_code() {
        let session = session(ConnectFlow::Enrol);
        assert_eq!(
            session.callback_code("/?code=a%2Bb.c").unwrap().as_str(),
            "a+b.c"
        );
        for target in [
            "/",
            "/?",
            "/done?code=abc",
            "/favicon.ico",
            "/?code=",
            "/?code=a&code=b",
            "/?code=a%20b",
            "/?code=abc#x",
            "/?state=abc",
            "/?error=server_error",
            "//evil?code=abc",
        ] {
            assert_eq!(
                session.callback_code(target).err(),
                Some(ConnectError::InvalidCallback),
                "{target}"
            );
        }
        assert_eq!(
            session
                .callback_code(&format!("/?code={}", "a".repeat(257)))
                .err(),
            Some(ConnectError::InvalidCallback)
        );
        assert_eq!(
            session.callback_code("/?error=access_denied").err(),
            Some(ConnectError::Cancelled)
        );
    }

    #[test]
    fn the_token_request_carries_the_verifier_and_account() {
        let (url, body) = session(ConnectFlow::Enrol).token_request("one-time");
        assert_eq!(url, SCALA_CLOUD_ENROL_TOKEN_URL);
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"code":"one-time","verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}"#
        );
        let (url, body) = session(ConnectFlow::Link { account: ACCOUNT }).token_request("c");
        assert_eq!(url, SCALA_CLOUD_LINK_TOKEN_URL);
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .ends_with(&format!(r#""account":"{ACCOUNT_HEX}"}}"#))
        );
    }

    #[test]
    fn an_enrol_token_is_accepted_only_for_scala_cloud() {
        let session = session(ConnectFlow::Enrol);
        let good = br#"{"token":"tok.sig","expiresAt":"2026-12-01T17:15:00.000Z","expiresIn":900,"syncUrl":"https://sync.scala.gg/astra"}"#;
        assert_eq!(
            session.accept_token(200, good).unwrap().as_slice(),
            b"tok.sig"
        );
        for bad in [
            &br#"{"token":"tok","syncUrl":"https://sync.example/astra"}"#[..],
            br#"{"token":"","syncUrl":"https://sync.scala.gg/astra"}"#,
            br#"{"token":"a b","syncUrl":"https://sync.scala.gg/astra"}"#,
            br#"{"token":"tok","purpose":"astra-link","syncUrl":"https://sync.scala.gg/astra"}"#,
            br#"not json"#,
        ] {
            assert_eq!(
                session.accept_token(200, bad).err(),
                Some(ConnectError::InvalidResponse)
            );
        }
        let long = format!(
            r#"{{"token":"{}","syncUrl":"https://sync.scala.gg/astra"}}"#,
            "a".repeat(513)
        );
        assert_eq!(
            session.accept_token(200, long.as_bytes()).err(),
            Some(ConnectError::InvalidResponse)
        );
    }

    #[test]
    fn a_link_token_must_name_the_same_account() {
        let session = session(ConnectFlow::Link { account: ACCOUNT });
        let good = format!(
            r#"{{"token":"t","purpose":"astra-link","accountId":"{ACCOUNT_HEX}","expiresAt":"x","expiresIn":900,"syncUrl":"https://sync.scala.gg/astra"}}"#
        );
        assert_eq!(
            session
                .accept_token(200, good.as_bytes())
                .unwrap()
                .as_slice(),
            b"t"
        );
        for bad in [
            good.replace("astra-link", "astra-enrol"),
            good.replace(ACCOUNT_HEX, &"cd".repeat(16)),
            good.replace(r#""purpose":"astra-link","#, ""),
        ] {
            assert_eq!(
                session.accept_token(200, bad.as_bytes()).err(),
                Some(ConnectError::InvalidResponse)
            );
        }
    }

    #[test]
    fn gateway_errors_map_like_ios() {
        let session = session(ConnectFlow::Enrol);
        for (status, body, expected) in [
            (
                400,
                r#"{"error":"invalid_grant"}"#,
                ConnectError::InvalidGrant,
            ),
            (
                403,
                r#"{"error":"account_deleting"}"#,
                ConnectError::AccountDeleting,
            ),
            (
                404,
                r#"{"error":"sync_disabled"}"#,
                ConnectError::SyncDisabled,
            ),
            (
                409,
                r#"{"error":"sync_account_limit"}"#,
                ConnectError::AccountLimit,
            ),
            (
                429,
                r#"{"error":"mint_limit_reached"}"#,
                ConnectError::RateLimited,
            ),
            (
                400,
                r#"{"error":"invalid_request"}"#,
                ConnectError::Gateway(400),
            ),
            (502, "<html>", ConnectError::Gateway(502)),
        ] {
            assert_eq!(
                session.accept_token(status, body.as_bytes()).err(),
                Some(expected)
            );
        }
        assert_eq!(
            session
                .accept_token(200, &vec![b' '; MAX_GATEWAY_RESPONSE_LEN + 1])
                .err(),
            Some(ConnectError::InvalidResponse)
        );
    }

    #[test]
    fn only_the_scala_cloud_server_moves_between_its_address_and_identity() {
        for rest in ["", "/", "/v1/registry?after=5"] {
            let identity = format!("{SCALA_CLOUD_SYNC_URL}{rest}");
            let address = format!("{SCALA_CLOUD_SYNC_ADDRESS}{rest}");
            assert_eq!(sync_address(identity.clone()), address);
            assert_eq!(sync_address(address.clone()), address);
            assert_eq!(sync_identity(address), identity);
            assert_eq!(sync_identity(identity.clone()), identity);
        }
        for other in [
            "https://sync.example/astra/v1/info",
            "https://sync.scala.gg/astral",
            "https://sync.lunarlabs.dev/astral",
            "https://sync.scala.gg.example/astra",
        ] {
            assert_eq!(sync_address(other.to_owned()), other);
            assert_eq!(sync_identity(other.to_owned()), other);
        }
    }
}
