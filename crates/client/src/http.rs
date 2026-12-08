//! JSON calls to `/api/v1`. Rust is the only HTTP client in the app (plan
//! Q18): the webview never fetches, and the device token never leaves this
//! module except into the OS keychain.

use std::sync::{Arc, Mutex, OnceLock, RwLock};

use std::time::{Duration, SystemTime};

use http::header::{HeaderMap, HeaderValue, ACCEPT, ACCEPT_LANGUAGE, AUTHORIZATION, CONTENT_TYPE};
pub use http::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::env::{platform, Environment};
use crate::error::{ApiError, ErrorBody, ErrorCode, Result};

/// One deadline for connect, headers and body.
const TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest body the client reads. A full sync of a vault at the web's cap is
/// far below this; anything larger is a broken or hostile response.
const MAX_BODY: usize = 64 * 1024 * 1024;

/// Laravel resource envelope.
#[derive(Debug, Deserialize)]
struct Envelope<T> {
    data: T,
}

/// ring, not aws-lc-rs: it is already in the tree (updater) and needs no C
/// toolchain beyond what Rust ships with. rustls 0.23.48 deprecates it for
/// lacking post-quantum key exchange; everything sent over this channel
/// except the bearer token is already end-to-end ciphertext. Revisit when
/// aws-lc-rs is cheap to build on both CI runners.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn tls_config() -> std::result::Result<rustls::ClientConfig, ApiError> {
    let provider = Arc::new(ring_provider());
    let verifier =
        rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|_| ApiError::new(ErrorCode::Tls))?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ApiError::new(ErrorCode::Tls))?
        .dangerous() // a custom verifier, not a weakened one: the OS verifier
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(config)
}

/// Install ring as the process-wide rustls provider if nobody has, so other
/// rustls users in the app (the updater) have one. Idempotent.
pub fn install_default_crypto_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let _ = ring_provider().install_default();
    });
}

/// The device token for one request. The session hands one out together
/// with its generation, so a request is always sent with the credential of
/// the session whose rules apply to its answer. `Debug` never prints it.
#[derive(Clone)]
pub struct Bearer(Arc<Zeroizing<String>>);

impl Bearer {
    pub fn new(token: Zeroizing<String>) -> Self {
        Self(Arc::new(token))
    }

    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// A stable, non-reversible name for this token (domain-separated
    /// SHA-256, 16 bytes hex): binds local records (the installation's
    /// token record, the vault cache) to the token without storing it.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"murmurvault-desktop/token-id\0");
        h.update(self.as_str().as_bytes());
        h.finalize()[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl std::fmt::Debug for Bearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bearer(..)")
    }
}

/// Crash reports (plan Q18, opt-in): posted to the report server with the
/// same TLS as the API (rustls, the OS verifier), HTTPS only, no redirects,
/// no proxy-auth or cookies. Nothing else in the app talks to it.
pub struct ReportClient {
    http: reqwest::Client,
}

impl ReportClient {
    pub fn new(user_agent: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config()?)
            .https_only(true)
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent)
            .build()
            .map_err(|_| ApiError::new(ErrorCode::Tls))?;
        Ok(Self { http })
    }

    /// POST `body` (`content_type`) to `url` with the `X-Sentry-Auth`
    /// header. The answer's body is not read.
    pub async fn post(&self, url: &str, auth: &str, content_type: &str, body: Vec<u8>) -> Result<()> {
        let answer = self
            .http
            .post(url)
            .header("X-Sentry-Auth", auth)
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await
            .map_err(|_| ApiError::new(ErrorCode::Network))?;
        if answer.status().is_success() {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::Network))
        }
    }
}

pub struct ApiClient {
    env: Environment,
    http: reqwest::Client,
    locale: RwLock<String>,
    /// Server clock minus local clock, in seconds, from the last `Date`.
    skew_secs: Mutex<i64>,
}

impl ApiClient {
    pub fn new(env: Environment) -> Result<Self> {
        let builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config()?)
            .https_only(true);
        Self::with_builder(env, builder)
    }

    /// Plain HTTP against a local test server.
    #[cfg(test)]
    pub(crate) fn new_insecure_for_tests(env: Environment) -> Result<Self> {
        Self::with_builder(
            env,
            reqwest::Client::builder()
                .tls_backend_preconfigured(tls_config()?)
                .no_proxy(),
        )
    }

    fn with_builder(env: Environment, builder: reqwest::ClientBuilder) -> Result<Self> {
        let user_agent = format!("MurmurVault-Desktop/{} ({})", env.app_version(), platform());
        let http = builder
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            // The API never redirects; following one could carry the bearer
            // token somewhere unexpected.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent)
            .build()
            .map_err(|_| ApiError::new(ErrorCode::Tls))?;
        Ok(Self {
            env,
            http,
            locale: RwLock::new("en".into()),
            skew_secs: Mutex::new(0),
        })
    }

    pub fn env(&self) -> &Environment {
        &self.env
    }

    /// `Accept-Language` for every call: server messages and the emails the
    /// server sends (reveal codes, security notices) follow the app language.
    pub fn set_locale(&self, locale: &str) {
        if let Ok(mut slot) = self.locale.write() {
            *slot = locale.to_string();
        }
    }

    /// Server clock minus local clock, seconds (1 s resolution).
    pub fn server_clock_skew_secs(&self) -> i64 {
        self.skew_secs.lock().map(|s| *s).unwrap_or(0)
    }

    pub async fn get<T: DeserializeOwned>(&self, auth: &Bearer, path: &str, query: &[(&str, &str)]) -> Result<T> {
        self.call::<T, ()>(Method::GET, path, query, None, Some(auth)).await
    }

    /// GET returning the resource inside Laravel's `{ "data": … }`.
    pub async fn get_data<T: DeserializeOwned>(&self, auth: &Bearer, path: &str, query: &[(&str, &str)]) -> Result<T> {
        Ok(self.get::<Envelope<T>>(auth, path, query).await?.data)
    }

    pub async fn send_data<T: DeserializeOwned, B: Serialize>(
        &self,
        auth: &Bearer,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T> {
        Ok(self
            .call::<Envelope<T>, B>(method, path, &[], Some(body), Some(auth))
            .await?
            .data)
    }

    /// [`Self::send_data`], with the server's time when it answered: its
    /// `Date` header as Unix seconds, `None` when missing or unreadable.
    /// For a deadline that must be read on the server's clock.
    pub async fn send_data_dated<T: DeserializeOwned, B: Serialize>(
        &self,
        auth: &Bearer,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<(T, Option<u64>)> {
        let (envelope, date) = self
            .call_dated::<Envelope<T>, B>(method, path, &[], Some(body), Some(auth))
            .await?;
        Ok((envelope.data, date))
    }

    /// A call answered with 204 (or whose body is ignored).
    pub async fn send_empty(&self, auth: &Bearer, method: Method, path: &str) -> Result<()> {
        self.call::<serde::de::IgnoredAny, ()>(method, path, &[], None, Some(auth))
            .await
            .map(|_| ())
    }

    /// The one anonymous call: redeem a PKCE code.
    pub async fn post_anonymous_data<T: DeserializeOwned, B: Serialize>(&self, path: &str, body: &B) -> Result<T> {
        Ok(self
            .call::<Envelope<T>, B>(Method::POST, path, &[], Some(body), None)
            .await?
            .data)
    }

    fn headers(&self, auth: Option<&Bearer>) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let locale = self.locale.read().map(|l| l.clone()).unwrap_or_else(|_| "en".into());
        if let Ok(v) = HeaderValue::from_str(&locale) {
            headers.insert(ACCEPT_LANGUAGE, v);
        }
        // The server's minimum-version check (426 upgrade_required) reads these.
        headers.insert("x-app-platform", HeaderValue::from_static(platform()));
        if let Ok(v) = HeaderValue::from_str(self.env.app_version()) {
            headers.insert("x-app-version", v);
        }
        if let Some(token) = auth {
            let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
            // HeaderValue copies into an un-zeroized buffer that lives for the
            // request; accepted (the token is also in the OS keychain).
            let mut value = HeaderValue::from_str(&bearer).map_err(|_| ApiError::new(ErrorCode::TokenStore))?;
            value.set_sensitive(true);
            headers.insert(AUTHORIZATION, value);
        }
        Ok(headers)
    }

    async fn call<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&B>,
        auth: Option<&Bearer>,
    ) -> Result<T> {
        Ok(self.call_dated(method, path, query, body, auth).await?.0)
    }

    async fn call_dated<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&B>,
        auth: Option<&Bearer>,
    ) -> Result<(T, Option<u64>)> {
        let mut url = self.env.api_url(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let mut request = self.http.request(method, url).headers(self.headers(auth)?);
        if let Some(body) = body {
            let mut json = Zeroizing::new(serde_json::to_vec(body).map_err(|_| ApiError::new(ErrorCode::BadResponse))?);
            // reqwest takes ownership of the buffer (no copy) and frees it
            // without wiping; that one allocation is the request's floor.
            request = request
                .header(CONTENT_TYPE, "application/json")
                .body(std::mem::take(&mut *json));
        }

        let mut response = request.send().await.map_err(transport_error)?;
        let date = self.record_skew(response.headers());
        let status = response.status().as_u16();
        let ok = (200..300).contains(&status);
        // Once the status line is in, a broken, stalled or oversized body
        // still reports that status: a 401 must end the session whatever
        // happened to its body.
        let body_failed = |transport: ApiError| {
            if ok {
                ApiError::with_status(transport.code, status)
            } else {
                ApiError::from_response(status, None)
            }
        };

        if response.content_length().is_some_and(|len| len as usize > MAX_BODY) {
            return Err(body_failed(ApiError::new(ErrorCode::BadResponse)));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len() + chunk.len() > MAX_BODY {
                        return Err(body_failed(ApiError::new(ErrorCode::BadResponse)));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => return Err(body_failed(transport_error(e))),
            }
        }

        if ok {
            let text: &[u8] = if status == 204 || bytes.is_empty() {
                b"null"
            } else {
                &bytes
            };
            return serde_json::from_slice(text)
                .map(|value| (value, date))
                .map_err(|_| ApiError::with_status(ErrorCode::BadResponse, status));
        }
        let parsed = serde_json::from_slice::<ErrorBody>(&bytes).ok();
        Err(ApiError::from_response(status, parsed))
    }

    /// Keep the server's clock offset from this answer's `Date`, and return
    /// that time (Unix seconds).
    fn record_skew(&self, headers: &HeaderMap) -> Option<u64> {
        let date = headers.get(http::header::DATE).and_then(|v| v.to_str().ok())?;
        let server = parse_http_date(date)?;
        if let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
            if let Ok(mut skew) = self.skew_secs.lock() {
                *skew = server - now.as_secs() as i64;
            }
        }
        u64::try_from(server).ok()
    }
}

fn transport_error(e: reqwest::Error) -> ApiError {
    if e.is_timeout() {
        return ApiError::new(ErrorCode::Timeout);
    }
    // rustls certificate failures surface as connect errors whose source
    // chain names the TLS layer; anything else is "network".
    let mut source: Option<&dyn std::error::Error> = Some(&e);
    while let Some(err) = source {
        if err.downcast_ref::<rustls::Error>().is_some() {
            return ApiError::new(ErrorCode::Tls);
        }
        source = err.source();
    }
    ApiError::new(ErrorCode::Network)
}

/// IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 §5.6.7) → Unix
/// seconds. Other legacy formats are ignored (skew stays as it was).
pub(crate) fn parse_http_date(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    let field = |s: &str, max: i64| -> Option<i64> {
        (s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
            .filter(|v| (0..=max).contains(v))
    };
    if hms.len() != 3 || !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    let (h, m, sec) = (field(hms[0], 23)?, field(hms[1], 59)?, field(hms[2], 60)?);
    // Bounded inputs: no overflow below.
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + sec)
}

/// Howard Hinnant's days_from_civil.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex as AsyncMutex;

    use super::*;

    #[test]
    fn http_date() {
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"), None);
        // Out-of-range or overflowing fields are ignored, never panic.
        assert_eq!(parse_http_date("Sun, 06 Nov 99999999999999999 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 99999999999999999:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 24:00:00 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 -1:00:00 GMT"), None);
    }

    /// A canned HTTP/1.1 server: answers every request with the next
    /// (status, extra headers, body) and records the raw requests.
    pub struct MockServer {
        pub origin: String,
        pub requests: Arc<AsyncMutex<Vec<String>>>,
    }

    impl MockServer {
        pub async fn start(responses: Vec<(u16, &'static str, String)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
            let requests = Arc::new(AsyncMutex::new(Vec::new()));
            let log = requests.clone();
            tokio::spawn(async move {
                for (status, headers, body) in responses {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf);
                        if let Some(end) = text.find("\r\n\r\n") {
                            let len = text[..end]
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    log.lock().await.push(String::from_utf8_lossy(&buf).into_owned());
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nConnection: close\r\n{headers}\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
            Self { origin, requests }
        }

        pub fn client(&self) -> ApiClient {
            ApiClient::new_insecure_for_tests(Environment::with_origin(&self.origin, "0.1.0").unwrap()).unwrap()
        }
    }

    fn bearer(t: &str) -> Bearer {
        Bearer::new(Zeroizing::new(t.into()))
    }

    #[derive(Debug, Deserialize)]
    struct Thing {
        id: u32,
    }

    #[tokio::test]
    async fn sends_headers_and_unwraps_envelope() {
        let server = MockServer::start(vec![(200, "", json!({"data": {"id": 7}}).to_string())]).await;
        let client = server.client();
        client.set_locale("pl");
        let thing: Thing = client
            .get_data(&bearer("mvt_abc"), "me", &[("since", "2026-01-01T00:00:00Z")])
            .await
            .unwrap();
        assert_eq!(thing.id, 7);
        let raw = server.requests.lock().await[0].to_ascii_lowercase();
        assert!(raw.starts_with("get /api/v1/me?since=2026-01-01t00%3a00%3a00z http/1.1"));
        assert!(raw.contains("authorization: bearer mvt_abc"));
        assert!(raw.contains("accept-language: pl"));
        assert!(raw.contains(&format!("x-app-platform: {}", platform())));
        assert!(raw.contains("x-app-version: 0.1.0"));
        assert!(raw.contains("accept: application/json"));
        assert!(!raw.contains("cookie"));
        // Mock Date is 1994; the skew is hugely negative.
        assert!(client.server_clock_skew_secs() < -900_000_000);
    }

    #[tokio::test]
    async fn a_dated_call_gives_the_answers_own_date() {
        let server = MockServer::start(vec![(200, "", json!({"data": {"id": 7}}).to_string())]).await;
        let client = server.client();
        let (thing, date): (Thing, _) = client
            .send_data_dated(&bearer("t"), Method::POST, "x", &json!({}))
            .await
            .unwrap();
        assert_eq!(thing.id, 7);
        assert_eq!(date, Some(784_111_777));
    }

    #[tokio::test]
    async fn maps_errors() {
        let server = MockServer::start(vec![
            (401, "", json!({"message": "Unauthenticated."}).to_string()),
            (
                423,
                "",
                json!({"error": "account_pending_deletion", "deletion_scheduled_at": "2027-01-01T00:00:00Z"})
                    .to_string(),
            ),
            (426, "", json!({"error": "upgrade_required"}).to_string()),
            (
                422,
                "",
                json!({"message": "x", "errors": {"code": ["The code is invalid."]}}).to_string(),
            ),
            (500, "", "<html>".into()),
            (200, "", "not json".into()),
        ])
        .await;
        let client = server.client();
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!((e.code, e.status), (ErrorCode::Unauthenticated, 401));
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::AccountPendingDeletion);
        assert_eq!(e.deletion_scheduled_at(), Some("2027-01-01T00:00:00Z"));
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::UpgradeRequired);
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Validation);
        assert_eq!(e.server_message(), Some("The code is invalid."));
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Server);
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!((e.code, e.status), (ErrorCode::BadResponse, 200));
    }

    #[tokio::test]
    async fn a_401_with_a_truncated_body_is_still_a_401() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            // Promises 100 bytes, sends 5, closes.
            let _ = sock
                .write_all(b"HTTP/1.1 401 X\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"mes")
                .await;
            let _ = sock.shutdown().await;
        });
        let client = ApiClient::new_insecure_for_tests(Environment::with_origin(&origin, "0.1.0").unwrap()).unwrap();
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!((e.code, e.status), (ErrorCode::Unauthenticated, 401));
    }

    #[tokio::test]
    async fn refuses_redirects() {
        let server = MockServer::start(vec![(302, "Location: https://evil.example/\r\n", String::new())]).await;
        let client = server.client();
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!(e.status, 302);
        assert_eq!(server.requests.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn anonymous_post_has_no_authorization() {
        let server = MockServer::start(vec![(201, "", json!({"data": {"id": 1}}).to_string())]).await;
        let client = server.client();
        let _: Thing = client
            .post_anonymous_data("auth/token", &json!({"code": "c"}))
            .await
            .unwrap();
        let raw = server.requests.lock().await[0].to_ascii_lowercase();
        assert!(raw.starts_with("post /api/v1/auth/token "));
        assert!(!raw.contains("authorization"));
        assert!(raw.contains("content-type: application/json"));
        assert!(raw.ends_with("{\"code\":\"c\"}"));
    }

    #[tokio::test]
    async fn production_client_is_https_only() {
        install_default_crypto_provider();
        let client = ApiClient::new(Environment::with_origin("https://127.0.0.1:1", "0.1.0").unwrap()).unwrap();
        // Connection refused, not a scheme error: the URL is https.
        let e = client.get_data::<Thing>(&bearer("t"), "me", &[]).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Network);
    }
}
