//! RFC 8252 loopback redirect listener (plan Q13). The app listens on
//! `127.0.0.1:{random port}`; after consent the web page navigates the
//! browser to `http://127.0.0.1:{port}/callback?code&state` (or
//! `?error=access_denied&state`). The host is fixed server-side; only the
//! port is ours.
//!
//! The listener is deliberately tiny: it reads one request head per
//! connection, answers with a static page that never echoes the code, and
//! ignores anything that is not a GET of `/callback` for this attempt's
//! `state` on this exact host. A callback with a foreign state is answered
//! and ignored, so a stray or malicious request cannot end the real attempt.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::error::{ApiError, ErrorCode};

/// Longest request head read from one connection.
const MAX_HEAD: usize = 8 * 1024;
/// A connection that sends no complete head in this time is dropped
/// (browsers open speculative connections that never send anything).
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections handled at once; more wait in the OS backlog.
const MAX_CONNECTIONS: usize = 16;

/// What the browser brought back for this attempt.
#[derive(Debug)]
pub enum Callback {
    /// The single-use authorization code (60 s, PKCE-bound).
    Code(Zeroizing<String>),
    /// The person clicked "Cancel" on the consent page.
    Denied,
    /// Any other `error` value.
    Failed,
}

/// Localized texts for the page the browser shows after the redirect.
#[derive(Debug, Clone)]
pub struct Pages {
    pub lang: String,
    pub success_title: String,
    pub success_body: String,
    pub denied_title: String,
    pub denied_body: String,
    pub invalid_title: String,
    pub invalid_body: String,
}

impl Default for Pages {
    fn default() -> Self {
        Self {
            lang: "en".into(),
            // Shown before the code is redeemed: it can't claim success.
            success_title: "Return to MurmurVault".into(),
            success_body: "Finish signing in in the app. You can close this tab.".into(),
            denied_title: "Sign-in cancelled".into(),
            denied_body: "You can close this tab. Start signing in again from the app.".into(),
            invalid_title: "This sign-in link is not valid".into(),
            invalid_body: "Start signing in again from the app.".into(),
        }
    }
}

pub struct Listener {
    listener: TcpListener,
    port: u16,
}

impl Listener {
    /// Bind `127.0.0.1` (the IP literal, never `localhost`: RFC 8252 §8.3)
    /// on an OS-chosen port. The server accepts 1024–65535; OS ephemeral
    /// ranges are far above 1024, but check anyway.
    pub async fn bind() -> Result<Self, ApiError> {
        for _ in 0..8 {
            let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .map_err(|_| ApiError::new(ErrorCode::AuthListener))?;
            let port = listener
                .local_addr()
                .map_err(|_| ApiError::new(ErrorCode::AuthListener))?
                .port();
            if port >= 1024 {
                return Ok(Self { listener, port });
            }
        }
        Err(ApiError::new(ErrorCode::AuthListener))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Serve until a callback carrying `state` arrives. The caller bounds
    /// this with a timeout and drops the future to cancel; the socket closes
    /// with it.
    pub async fn wait(self, state: String, pages: Pages) -> Callback {
        let (tx, mut rx) = mpsc::channel::<Callback>(1);
        let ctx = std::sync::Arc::new(Ctx {
            state,
            host: format!("127.0.0.1:{}", self.port),
            pages,
        });
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                // Reap finished handlers so the set stays bounded.
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                Some(result) = rx.recv() => {
                    tasks.abort_all();
                    return result;
                }
                accepted = self.listener.accept() => {
                    let Ok((stream, peer)) = accepted else { continue };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    // The set holds every handler not yet reaped, finished or
                    // not, so this bounds both open sockets and the set.
                    if tasks.len() >= MAX_CONNECTIONS {
                        continue; // dropped: too many connections
                    }
                    let (tx, ctx) = (tx.clone(), ctx.clone());
                    tasks.spawn(async move {
                        if let Ok(Some(cb)) = tokio::time::timeout(READ_TIMEOUT, serve(stream, &ctx)).await {
                            let _ = tx.try_send(cb);
                        }
                    });
                }
            }
        }
    }
}

struct Ctx {
    state: String,
    host: String,
    pages: Pages,
}

async fn serve(mut stream: TcpStream, ctx: &Ctx) -> Option<Callback> {
    let mut head = Zeroizing::new(Vec::with_capacity(1024));
    let mut buf = [0u8; 1024];
    let end = loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        head.extend_from_slice(&buf[..n]);
        buf.fill(0);
        // The head (through its blank line) must fit in MAX_HEAD.
        let end = head.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        if end.unwrap_or(head.len()) > MAX_HEAD {
            respond(&mut stream, 431, "Request Header Fields Too Large", None).await;
            return None;
        }
        if let Some(end) = end {
            break end;
        }
    };
    // Bytes after the blank line (a body, a pipelined request) are not ours
    // to parse.
    let (status, reason, page, outcome) = route(&head[..end], ctx);
    respond(&mut stream, status, reason, page.map(|(t, b)| (t, b, &ctx.pages.lang))).await;
    outcome
}

type Routed<'a> = (u16, &'static str, Option<(&'a str, &'a str)>, Option<Callback>);

fn route<'a>(head: &[u8], ctx: &'a Ctx) -> Routed<'a> {
    let invalid = Some((ctx.pages.invalid_title.as_str(), ctx.pages.invalid_body.as_str()));
    let Ok(text) = std::str::from_utf8(head) else {
        return (400, "Bad Request", None, None);
    };
    let mut lines = text.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (method, target, version) = (request.next(), request.next(), request.next());
    if !matches!(version, Some("HTTP/1.1") | Some("HTTP/1.0")) {
        return (400, "Bad Request", None, None);
    }
    let host = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim());
    // DNS-rebinding guard: only the literal address and our port.
    if host != Some(ctx.host.as_str()) {
        return (400, "Bad Request", None, None);
    }
    if method != Some("GET") {
        return (405, "Method Not Allowed", None, None);
    }
    let Some(target) = target else {
        return (400, "Bad Request", None, None);
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        return (404, "Not Found", None, None);
    }

    let mut state = None;
    let mut code = None;
    let mut error = None;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        let slot = match k.as_ref() {
            "state" => &mut state,
            "code" => &mut code,
            "error" => &mut error,
            _ => continue,
        };
        if slot.is_some() {
            // Duplicate parameters: refuse rather than pick one.
            return (400, "Bad Request", invalid, None);
        }
        *slot = Some(Zeroizing::new(v.into_owned()));
    }
    let state_ok = state
        .as_ref()
        .is_some_and(|s| bool::from(s.as_bytes().ct_eq(ctx.state.as_bytes())));
    if !state_ok {
        return (400, "Bad Request", invalid, None);
    }
    match (code, error) {
        (Some(code), None) if !code.is_empty() && code.len() <= 128 => (
            200,
            "OK",
            Some((&ctx.pages.success_title, &ctx.pages.success_body)),
            Some(Callback::Code(code)),
        ),
        (None, Some(e)) if e.as_str() == "access_denied" => (
            200,
            "OK",
            Some((&ctx.pages.denied_title, &ctx.pages.denied_body)),
            Some(Callback::Denied),
        ),
        _ => (400, "Bad Request", invalid, Some(Callback::Failed)),
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn respond(stream: &mut TcpStream, status: u16, reason: &str, page: Option<(&str, &str, &String)>) {
    let body = match page {
        Some((title, text, lang)) => format!(
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title>\
             <style>body{{font:16px system-ui,sans-serif;background:#0a0a0a;color:#ededed;display:grid;place-items:center;min-height:90vh;margin:0}}\
             main{{max-width:28rem;padding:2rem;text-align:center}}h1{{font-size:1.25rem;font-weight:600}}p{{color:#a1a1a1}}\
             @media (prefers-color-scheme:light){{body{{background:#fff;color:#171717}}p{{color:#525252}}}}</style></head>\
             <body><main><h1>{}</h1><p>{}</p></main></body></html>",
            escape(lang),
            escape(title),
            escape(title),
            escape(text)
        ),
        None => String::new(),
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send(port: u16, raw: String) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    }

    fn get(port: u16, target: &str) -> String {
        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: test\r\n\r\n")
    }

    #[tokio::test]
    async fn code_with_matching_state_ends_the_wait() {
        let l = Listener::bind().await.unwrap();
        let port = l.port();
        assert!(port >= 1024);
        let wait = tokio::spawn(l.wait("S".repeat(43), Pages::default()));

        // An idle speculative connection must not block the real one.
        let _idle = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // Foreign state, other paths, wrong host, wrong method: answered, ignored.
        assert!(send(port, get(port, "/callback?code=x&state=nope"))
            .await
            .starts_with("HTTP/1.1 400"));
        assert!(send(port, get(port, "/favicon.ico")).await.starts_with("HTTP/1.1 404"));
        let rebound = format!(
            "GET /callback?code=x&state={} HTTP/1.1\r\nHost: evil.test:{port}\r\n\r\n",
            "S".repeat(43)
        );
        assert!(send(port, rebound).await.starts_with("HTTP/1.1 400"));
        let post = format!("POST /callback HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert!(send(port, post).await.starts_with("HTTP/1.1 405"));
        let dup = get(port, &format!("/callback?code=a&code=b&state={}", "S".repeat(43)));
        assert!(send(port, dup).await.starts_with("HTTP/1.1 400"));
        assert!(!wait.is_finished());

        let ok = send(
            port,
            get(port, &format!("/callback?code=abc%2Bdef&state={}", "S".repeat(43))),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert!(ok.contains("Cache-Control: no-store"));
        assert!(!ok.contains("abc"), "page never echoes the code");
        match wait.await.unwrap() {
            Callback::Code(c) => assert_eq!(c.as_str(), "abc+def"),
            other => panic!("unexpected {other:?}"),
        }
        // The socket is closed once the wait ends.
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }

    #[tokio::test]
    async fn denied_and_failed() {
        let l = Listener::bind().await.unwrap();
        let port = l.port();
        let wait = tokio::spawn(l.wait("abcdefghijklmnop".into(), Pages::default()));
        let r = send(port, get(port, "/callback?error=access_denied&state=abcdefghijklmnop")).await;
        assert!(r.contains("Sign-in cancelled"));
        assert!(matches!(wait.await.unwrap(), Callback::Denied));

        let l = Listener::bind().await.unwrap();
        let port = l.port();
        let wait = tokio::spawn(l.wait("abcdefghijklmnop".into(), Pages::default()));
        send(port, get(port, "/callback?error=server_error&state=abcdefghijklmnop")).await;
        assert!(matches!(wait.await.unwrap(), Callback::Failed));
    }

    #[tokio::test]
    async fn bytes_after_the_head_are_ignored() {
        let l = Listener::bind().await.unwrap();
        let port = l.port();
        let wait = tokio::spawn(l.wait("abcdefghijklmnop".into(), Pages::default()));
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut raw = get(port, "/callback?code=c&state=abcdefghijklmnop").into_bytes();
        raw.extend_from_slice(b"\xff\xfe not utf-8");
        s.write_all(&raw).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        assert!(out.starts_with(b"HTTP/1.1 200"));
        assert!(matches!(wait.await.unwrap(), Callback::Code(_)));
    }

    #[tokio::test]
    async fn oversized_head_is_refused() {
        let l = Listener::bind().await.unwrap();
        let port = l.port();
        let wait = tokio::spawn(l.wait("abcdefghijklmnop".into(), Pages::default()));
        let big = format!("GET /callback HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(9_000));
        let r = send(port, big).await;
        // The 431 may be lost to a reset (unread bytes at close); either way
        // the connection ends and the wait goes on.
        assert!(r.is_empty() || r.starts_with("HTTP/1.1 431"), "{r}");
        assert!(!wait.is_finished());
        wait.abort();
    }

    #[test]
    fn pages_escape_text() {
        assert_eq!(escape("<a href=\"x\">&"), "&lt;a href=&quot;x&quot;&gt;&amp;");
    }
}
