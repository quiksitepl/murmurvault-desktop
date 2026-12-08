//! Crash reports (plan Q18): opt-in (Settings, off by default), to the EU
//! Sentry project `murmurvault/murmurvault-desktop`.
//!
//! What may leave is an allow-list, built afresh for every event
//! ([`scrub`]): the event's id, time, level, release and environment, the
//! OS name, and for an error its type, an error code (`E_…`) if it is one,
//! and its stack frames (function, module, line; a file's name without its
//! path). Never a panic's message, breadcrumbs, user, request, extra data,
//! tags other than where it came from, or the machine's name. The webview
//! reports error codes only, through [`crash_report`].
//!
//! The SDK starts with the app either way, so a later opt-in covers every
//! thread; until the person opts in, every event is dropped before it is
//! built into a report ([`ENABLED`]). Reports go out through the app's own
//! rustls client ([`ReportClient`]), never through the webview.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use murmurvault_client::ReportClient;
use sentry::protocol::{Event, Exception, Frame, Mechanism, Stacktrace};
use sentry::{ClientInitGuard, ClientOptions, Envelope, Level, Transport};

/// The project's DSN: a public key only (no secret part), made to be
/// shipped in clients.
const DSN: &str = "https://91bd46cc43418a6f34a47e6d347ac452@o4512465729093632.ingest.de.sentry.io/4512545370931280";

/// The person opted in (Settings).
static ENABLED: AtomicBool = AtomicBool::new(false);
static GUARD: OnceLock<ClientInitGuard> = OnceLock::new();

/// Reports waiting at most; more are dropped.
const QUEUE: usize = 20;

/// Start the SDK (panics are caught from here on); reports leave only while
/// `enabled`.
pub fn init(enabled: bool) {
    set_enabled(enabled);
    GUARD.get_or_init(|| sentry::init(options()));
}

pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::SeqCst);
}

fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

fn options() -> ClientOptions {
    let mut options = ClientOptions::default();
    options.dsn = DSN.parse().ok();
    options.release = sentry::release_name!();
    options.environment = Some(
        if cfg!(debug_assertions) {
            "development"
        } else {
            "production"
        }
        .into(),
    );
    options.send_default_pii = false;
    options.server_name = None;
    options.max_breadcrumbs = 0;
    options.attach_stacktrace = false;
    options.auto_session_tracking = false;
    options.before_send = Some(Arc::new(|event| if enabled() { Some(scrub(event)) } else { None }));
    options.before_breadcrumb = Some(Arc::new(|_| None));
    options.transport = Some(Arc::new(|options: &ClientOptions| {
        let transport: Arc<dyn Transport> = Arc::new(Reporter::start(options));
        transport
    }));
    options
}

/// `E_` and up to 62 capitals, digits or underscores: an error code, never
/// free text.
pub fn is_code(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("E_") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 62
        && rest
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The allow-list: a new event with only what may leave.
fn scrub(event: Event<'static>) -> Event<'static> {
    let mut out = Event {
        event_id: event.event_id,
        level: event.level,
        platform: event.platform,
        timestamp: event.timestamp,
        release: event.release,
        environment: event.environment,
        sdk: event.sdk,
        message: event.message.filter(|m| is_code(m)),
        ..Event::default()
    };
    out.exception = event
        .exception
        .values
        .into_iter()
        .map(|e| Exception {
            ty: e.ty,
            value: e.value.filter(|v| is_code(v)),
            stacktrace: e.stacktrace.map(frames_only),
            mechanism: e.mechanism.map(|m| Mechanism {
                ty: m.ty,
                handled: m.handled,
                ..Mechanism::default()
            }),
            ..Exception::default()
        })
        .collect::<Vec<_>>()
        .into();
    out.stacktrace = event.stacktrace.map(frames_only);
    if let Some(source) = event.tags.get("source").filter(|s| *s == "webview") {
        out.tags.insert("source".into(), source.clone());
    }
    out.contexts.insert(
        "os".into(),
        sentry::protocol::OsContext {
            name: Some(std::env::consts::OS.into()),
            ..Default::default()
        }
        .into(),
    );
    out
}

/// Where in the code, nothing else: no variables or source lines, and a
/// file's name without the build machine's path.
fn frames_only(stack: Stacktrace) -> Stacktrace {
    Stacktrace {
        frames: stack
            .frames
            .into_iter()
            .map(|f| Frame {
                function: f.function,
                symbol: f.symbol,
                module: f.module,
                filename: f
                    .filename
                    .or(f.abs_path)
                    .map(|p| p.rsplit(['/', '\\']).next().unwrap_or_default().to_string()),
                lineno: f.lineno,
                colno: f.colno,
                in_app: f.in_app,
                instruction_addr: f.instruction_addr,
                ..Frame::default()
            })
            .collect(),
        frames_omitted: stack.frames_omitted,
        ..Stacktrace::default()
    }
}

/// Sends envelopes from one thread of its own, so a report from a panic
/// never needs the app's async runtime.
struct Reporter {
    jobs: Mutex<mpsc::Sender<Vec<u8>>>,
    waiting: Arc<(Mutex<usize>, Condvar)>,
}

impl Reporter {
    fn start(options: &ClientOptions) -> Self {
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let waiting = Arc::new((Mutex::new(0usize), Condvar::new()));
        let target = options.dsn.as_ref().map(|dsn| {
            let agent = format!("murmurvault-desktop/{}", env!("CARGO_PKG_VERSION"));
            (
                dsn.envelope_api_url().to_string(),
                dsn.to_auth(Some(&agent)).to_string(),
                agent,
            )
        });
        let done = Arc::clone(&waiting);
        let _ = std::thread::Builder::new().name("crash-reports".into()).spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok();
            let client = target.as_ref().and_then(|(_, _, agent)| ReportClient::new(agent).ok());
            for body in rx {
                if let (Some(runtime), Some(client), Some((url, auth, _))) = (&runtime, &client, &target) {
                    let _ = runtime.block_on(client.post(url, auth, "application/x-sentry-envelope", body));
                }
                let (count, changed) = &*done;
                let mut count = count.lock().unwrap_or_else(|e| e.into_inner());
                *count = count.saturating_sub(1);
                changed.notify_all();
            }
        });
        Self {
            jobs: Mutex::new(tx),
            waiting,
        }
    }
}

impl Transport for Reporter {
    fn send_envelope(&self, envelope: Envelope) {
        // Turned off since the event was built: not sent.
        if !enabled() {
            return;
        }
        let mut body = Vec::new();
        if envelope.to_writer(&mut body).is_err() {
            return;
        }
        let (count, _) = &*self.waiting;
        let mut count = count.lock().unwrap_or_else(|e| e.into_inner());
        if *count >= QUEUE {
            return;
        }
        if self.jobs.lock().unwrap_or_else(|e| e.into_inner()).send(body).is_ok() {
            *count += 1;
        }
    }

    /// Wait for the reports in flight (a panic's, before the process
    /// aborts), at most `timeout`.
    fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (count, changed) = &*self.waiting;
        let mut count = count.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            count = changed.wait_timeout(count, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

/// The webview's report: an error code, nothing else. Dropped unless the
/// person opted in, or if it isn't a code.
#[tauri::command]
pub fn crash_report(code: String) {
    if !enabled() || !is_code(&code) {
        return;
    }
    sentry::with_scope(
        |scope| scope.set_tag("source", "webview"),
        || sentry::capture_message(&code, Level::Error),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry::protocol::Values;

    #[test]
    fn only_error_codes_pass_as_text() {
        assert!(is_code("E_REVEAL_WINDOW_CLOSED"));
        assert!(is_code("E_UI_TYPE_ERROR2"));
        assert!(!is_code("E_"));
        assert!(!is_code("E_lower"));
        assert!(!is_code("E_WITH SPACE"));
        assert!(!is_code("called `Option::unwrap()` on a `None` value"));
        assert!(!is_code(&format!("E_{}", "A".repeat(63))));
    }

    #[test]
    fn a_report_keeps_only_the_allow_list() {
        let mut event = Event {
            message: Some("password: hunter2".into()),
            server_name: Some("Ada's MacBook".into()),
            release: Some("murmurvault-desktop@0.1.0".into()),
            user: Some(sentry::User {
                email: Some("ada@example.com".into()),
                ..Default::default()
            }),
            exception: Values::from(vec![Exception {
                ty: "panic".into(),
                value: Some("index out of bounds: secret=hunter2".into()),
                module: Some("murmurvault_desktop::entries".into()),
                stacktrace: Some(Stacktrace {
                    frames: vec![Frame {
                        function: Some("murmurvault_desktop::entries::copy_field".into()),
                        abs_path: Some("/Users/ada/src/murmurvault/src-tauri/src/entries.rs".into()),
                        lineno: Some(42),
                        context_line: Some("let secret = \"hunter2\";".into()),
                        vars: [("secret".to_string(), "hunter2".into())].into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                mechanism: Some(Mechanism {
                    ty: "panic".into(),
                    description: Some("hunter2".into()),
                    handled: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        };
        event.tags.insert("source".into(), "webview".into());
        event.tags.insert("vault".into(), "Private".into());
        event.extra.insert("record".into(), "hunter2".into());
        let out = scrub(event);
        let sent = serde_json::to_string(&out).unwrap();
        for leaked in ["hunter2", "Ada", "ada@example.com", "/Users/", "Private"] {
            assert!(!sent.contains(leaked), "{leaked} in {sent}");
        }
        let e = &out.exception.values[0];
        assert_eq!(e.ty, "panic");
        assert_eq!(e.value, None);
        let frame = &e.stacktrace.as_ref().unwrap().frames[0];
        assert_eq!(
            frame.function.as_deref(),
            Some("murmurvault_desktop::entries::copy_field")
        );
        assert_eq!(frame.filename.as_deref(), Some("entries.rs"));
        assert_eq!(frame.lineno, Some(42));
        assert_eq!(out.tags.get("source").map(String::as_str), Some("webview"));
        assert_eq!(out.release.as_deref(), Some("murmurvault-desktop@0.1.0"));

        let code = scrub(Event {
            message: Some("E_CLIPBOARD".into()),
            ..Default::default()
        });
        assert_eq!(code.message.as_deref(), Some("E_CLIPBOARD"));
    }
}
