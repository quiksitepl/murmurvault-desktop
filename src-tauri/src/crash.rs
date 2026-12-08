//! Crash reports (plan Q18): opt-in (Settings, off by default), to the EU
//! Sentry project `murmurvault/murmurvault-desktop`.
//!
//! What may leave is an allow-list, built afresh for every event
//! ([`scrub`]): the event's id, time, level, release and environment, the
//! OS name, and for an error its type and stack frames (function and
//! symbol name, module, line, instruction address; a file's name without
//! its path), plus the debug image of the app's own executable (its debug
//! id, load address and size, and file name), which Sentry needs to
//! symbolicate the stripped release binary against the symbols uploaded at
//! release. No other loaded library is listed. Text only as one of the app's
//! own error codes ([`KNOWN_CODES`], every `"E_…"` written in its sources,
//! collected by build.rs). Never a panic's message, breadcrumbs, user,
//! request, extra data, tags other than where it came from, the machine's
//! name, or any envelope item but the event (no sessions, no client
//! reports). The webview reports error codes only, through
//! [`crash_report`].
//!
//! The SDK starts with the app either way, so a later opt-in covers every
//! thread; until the person opts in, every event is dropped before it is
//! built into a report. Each report carries the consent it began under
//! ([`CONSENT`], a count of changes): a panic's from when its hook runs
//! ([`init`]), a webview error's the one its window knew when it caught it
//! ([`crash_report`], [`CONSENT_EVENT`]), to the moment it is sent; one
//! that began under another consent is dropped; turning
//! reports off (or off and on) drops the ones still waiting, cancels the
//! one being sent, and returns only once none is ([`SENDING`]). Reports go
//! out through the app's own rustls client
//! ([`ReportClient`]), never through the webview.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use murmurvault_client::ReportClient;
use sentry::protocol::EnvelopeItem;
use sentry::protocol::{DebugImage, DebugMeta, Event, Exception, Frame, Mechanism, Stacktrace, SymbolicDebugImage};
use sentry::{ClientInitGuard, ClientOptions, Envelope, Level, Transport};

/// The project's DSN: a public key only (no secret part), made to be
/// shipped in clients.
const DSN: &str = "https://91bd46cc43418a6f34a47e6d347ac452@o4512465729093632.ingest.de.sentry.io/4512545370931280";

include!(concat!(env!("OUT_DIR"), "/error_codes.rs"));

/// Whether the person opted in (Settings), and how many times that
/// changed: a report made under an earlier consent is not sent.
static CONSENT: Mutex<(bool, u64)> = Mutex::new((false, 0));
static GUARD: OnceLock<ClientInitGuard> = OnceLock::new();

/// Held while a report is being sent: a change of consent waits for it, so
/// once reports are turned off nothing made before can still go out.
static SENDING: Mutex<()> = Mutex::new(());

/// How often a report being sent checks that it may still go.
const RECHECK: Duration = Duration::from_millis(100);

/// The consent an event was accepted under, from [`gate`] to the transport
/// (which drops it with everything else, [`scrub`]).
const MADE_UNDER: &str = "murmurvault.consent";

/// Sent to the windows with the consent's new count when it changes: a
/// window reports an error under the one it knew when it caught it.
pub const CONSENT_EVENT: &str = "crash-consent";

/// Webview reports taken per run, at most.
const WEBVIEW_LIMIT: u32 = 50;
static WEBVIEW_REPORTS: AtomicU32 = AtomicU32::new(0);

/// How long a panic waits for its report before the process ends.
const PANIC_WAIT: Duration = Duration::from_secs(5);

/// Reports waiting at most; more are dropped.
const QUEUE: usize = 20;

/// Start the SDK (panics are caught from here on); reports leave only while
/// `enabled`. `version` is the app's version (the release build's comes
/// from its tag; the crate version stays 0.1.0).
pub fn init(enabled: bool, version: &str) {
    set_enabled(enabled);
    GUARD.get_or_init(|| {
        let guard = sentry::init(options(version));
        // Around the SDK's panic hook: a panic's report carries the consent
        // when the hook runs. That is the first the app can see of a panic
        // (the hook runs on the panicking thread before anything else of
        // it), so a panic and a change of consent are ordered here, by the
        // consent's lock.
        let report = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let (_, made_under) = consent();
            sentry::with_scope(|scope| scope.set_extra(MADE_UNDER, made_under.into()), || report(info));
        }));
        guard
    });
}

/// Whether reports are on for this run (what Settings shows; the stored
/// setting may differ if an opt-out couldn't be saved).
pub fn enabled() -> bool {
    consent().0
}

/// The consent's count of changes, for a window to report under.
#[tauri::command]
pub fn crash_consent() -> u64 {
    consent().1
}

fn consent() -> (bool, u64) {
    *CONSENT.lock().unwrap_or_else(|e| e.into_inner())
}

/// Blocks while a report is being sent, until it is cancelled (at most
/// about [`RECHECK`]): when this returns, no report made under the earlier
/// consent is being sent or can be.
pub fn set_enabled(on: bool) {
    let changed = {
        let mut consent = CONSENT.lock().unwrap_or_else(|e| e.into_inner());
        let changed = consent.0 != on;
        if changed {
            *consent = (on, consent.1 + 1);
        }
        changed
    };
    if changed {
        drop(SENDING.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

/// Still the consent a report was made under.
fn may_send(made_under: u64) -> bool {
    consent() == (true, made_under)
}

fn options(version: &str) -> ClientOptions {
    let mut options = ClientOptions::default();
    options.dsn = DSN.parse().ok();
    options.release = Some(release_name(version).into());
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
    options.shutdown_timeout = PANIC_WAIT;
    options.before_send = Some(Arc::new(gate));
    options.before_breadcrumb = Some(Arc::new(|_| None));
    options.transport = Some(Arc::new(|options: &ClientOptions| {
        let transport: Arc<dyn Transport> = Arc::new(Reporter::start(options));
        transport
    }));
    options
}

/// The Sentry release for an app version.
fn release_name(version: &str) -> String {
    format!("murmurvault-desktop@{version}")
}

/// Nothing leaves until the person opts in; then only the allow-list, of
/// a report that began under the consent that holds now (a panic's or
/// [`crash_report`]'s mark; an event without one is dropped).
fn gate(event: Event<'static>) -> Option<Event<'static>> {
    let (on, made_under) = consent();
    let began_under = event.extra.get(MADE_UNDER).and_then(|v| v.as_u64());
    (on && began_under == Some(made_under)).then(|| {
        let mut event = scrub(event);
        event.extra.insert(MADE_UNDER.into(), made_under.into());
        event
    })
}

/// The report for an envelope: its event only (no sessions, client reports
/// or other items), scrubbed again, with the consent [`gate`] accepted it
/// under; none if that consent no longer holds.
fn job(envelope: &Envelope) -> Option<(u64, Vec<u8>)> {
    let event = envelope.items().find_map(|item| match item {
        EnvelopeItem::Event(event) => Some(event),
        _ => None,
    })?;
    let made_under = event.extra.get(MADE_UNDER)?.as_u64()?;
    if !may_send(made_under) {
        return None;
    }
    let mut body = Vec::new();
    Envelope::from(scrub((**event).clone())).to_writer(&mut body).ok()?;
    Some((made_under, body))
}

/// One of the app's own error codes, never free text that looks like one.
pub fn is_code(s: &str) -> bool {
    KNOWN_CODES.binary_search(&s).is_ok()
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
        // The SDK's name and version only (not its integrations or packages).
        sdk: event.sdk.map(|sdk| {
            std::borrow::Cow::Owned(sentry::protocol::ClientSdkInfo {
                name: sdk.name.clone(),
                version: sdk.version.clone(),
                integrations: Vec::new(),
                packages: Vec::new(),
            })
        }),
        message: event.message.filter(|m| is_code(m)),
        ..Event::default()
    };
    out.exception = event
        .exception
        .values
        .into_iter()
        .map(|e| Exception {
            ty: e.ty,
            // A panic's message is free text (whatever was being handled):
            // never sent, whatever it looks like.
            value: None,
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
    let exe = std::env::current_exe().ok();
    let exe = exe.as_deref().and_then(|p| p.file_name()).and_then(|n| n.to_str());
    out.debug_meta = std::borrow::Cow::Owned(DebugMeta {
        images: app_image(&event.debug_meta.images, exe),
        ..DebugMeta::default()
    });
    out
}

/// A path's last component, for either separator.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

/// The image of the app's own executable (`exe`: its file name), with file
/// names instead of paths. Other images (system and injected libraries)
/// would list what else runs on the machine, and stay out.
fn app_image(images: &[DebugImage], exe: Option<&str>) -> Vec<DebugImage> {
    let Some(exe) = exe else {
        return Vec::new();
    };
    images
        .iter()
        .find_map(|image| match image {
            DebugImage::Symbolic(i) if file_name(&i.name) == exe => Some(DebugImage::Symbolic(SymbolicDebugImage {
                name: exe.to_string(),
                debug_file: i.debug_file.as_deref().map(|f| file_name(f).to_string()),
                ..i.clone()
            })),
            _ => None,
        })
        .into_iter()
        .collect()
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
        ..Stacktrace::default()
    }
}

/// Sends envelopes from one thread of its own, so a report from a panic
/// never needs the app's async runtime.
struct Reporter {
    /// Each report with the consent it was made under.
    jobs: Mutex<mpsc::Sender<(u64, Vec<u8>)>>,
    waiting: Arc<(Mutex<usize>, Condvar)>,
}

impl Reporter {
    fn start(options: &ClientOptions) -> Self {
        let (tx, rx) = mpsc::channel::<(u64, Vec<u8>)>();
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
            for (made_under, body) in rx {
                if let (Some(runtime), Some(client), Some((url, auth, _))) = (&runtime, &client, &target) {
                    send(runtime, client, url, auth, made_under, body);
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

/// Send one report while the consent it was made under holds, right before
/// it goes and while it goes: an opt-out cancels it ([`set_enabled`] waits
/// for this). Whether it went out.
fn send(
    runtime: &tokio::runtime::Runtime,
    client: &ReportClient,
    url: &str,
    auth: &str,
    made_under: u64,
    body: Vec<u8>,
) -> bool {
    let _sending = SENDING.lock().unwrap_or_else(|e| e.into_inner());
    if !may_send(made_under) {
        return false;
    }
    runtime.block_on(async {
        let mut post = std::pin::pin!(client.post(url, auth, "application/x-sentry-envelope", body));
        loop {
            match tokio::time::timeout(RECHECK, &mut post).await {
                Ok(sent) => return sent.is_ok(),
                Err(_) if !may_send(made_under) => return false,
                Err(_) => {}
            }
        }
    })
}

impl Transport for Reporter {
    fn send_envelope(&self, envelope: Envelope) {
        // Turned off (or off and on) since the event was accepted: not sent.
        let Some((made_under, body)) = job(&envelope) else {
            return;
        };
        let (count, _) = &*self.waiting;
        let mut count = count.lock().unwrap_or_else(|e| e.into_inner());
        if *count >= QUEUE {
            return;
        }
        if self
            .jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send((made_under, body))
            .is_ok()
        {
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

/// The webview's report: one of the app's error codes, nothing else, and
/// the consent its window knew when it caught the error (`under`,
/// [`crash_consent`] and [`CONSENT_EVENT`]). Whether it was taken: not
/// unless the person opted in, it is a code, and that consent still holds
/// (a window that hasn't heard of a change yet reports under the earlier
/// one: dropped).
#[tauri::command]
pub fn crash_report(code: String, under: u64) -> bool {
    let (on, made_under) = consent();
    if !on || under != made_under || !is_code(&code) {
        return false;
    }
    // A loop of errors is one problem, however often the webview reloads.
    if WEBVIEW_REPORTS.fetch_add(1, Ordering::Relaxed) >= WEBVIEW_LIMIT {
        return false;
    }
    sentry::with_scope(
        |scope| {
            scope.set_tag("source", "webview");
            scope.set_extra(MADE_UNDER, made_under.into());
        },
        || sentry::capture_message(&code, Level::Error),
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry::protocol::Values;

    #[test]
    fn only_the_apps_own_error_codes_pass_as_text() {
        assert!(is_code("E_REVEAL_WINDOW_CLOSED"));
        assert!(is_code("E_CLIPBOARD"));
        assert!(is_code("E_UI_TYPE_ERROR"), "the webview's own");
        // Written only in TypeScript (built here so this file doesn't add it).
        assert!(is_code(&format!("E_UI_{}", "RANGE_ERROR")), "collected from src/");
        // Built at run time: a literal here would be collected as a code.
        assert!(!is_code(&format!("E_{}", "SECRET_PASSWORD")), "looks like one, isn't");
        assert!(!is_code("E_"));
        assert!(!is_code("called `Option::unwrap()` on a `None` value"));
        assert!(KNOWN_CODES.windows(2).all(|w| w[0] < w[1]), "sorted, for the search");
    }

    /// The one test that turns consent on: tests run at once, and the
    /// others don't depend on it.
    #[test]
    fn nothing_leaves_before_an_opt_in_and_a_report_waiting_under_an_earlier_consent_is_not_sent() {
        set_enabled(false);
        let unmarked = || Event {
            message: Some("E_CLIPBOARD".into()),
            ..Default::default()
        };
        // Marked with the consent now, as a panic's hook or `crash_report` does.
        let event = || {
            let mut event = unmarked();
            event.extra.insert(MADE_UNDER.into(), consent().1.into());
            event
        };
        assert!(gate(event()).is_none(), "off: dropped before it is built");
        assert!(
            !crash_report("E_CLIPBOARD".into(), crash_consent()),
            "off: the webview's too"
        );
        let caught_while_off = crash_consent();
        set_enabled(true);
        assert_eq!(gate(event()).and_then(|e| e.message).as_deref(), Some("E_CLIPBOARD"));
        assert!(gate(unmarked()).is_none(), "no mark: dropped");
        assert!(!crash_report("not a code".into(), crash_consent()));
        assert!(
            !crash_report("E_CLIPBOARD".into(), caught_while_off),
            "caught before the opt-in"
        );
        let caught_under_the_first = crash_consent();
        set_enabled(false);
        set_enabled(true);
        assert!(
            !crash_report("E_CLIPBOARD".into(), caught_under_the_first),
            "caught under an earlier opt-in"
        );
        assert!(
            crash_report("E_CLIPBOARD".into(), crash_consent()),
            "caught under this one"
        );

        // Accepted, then off and on before the transport takes it: dropped.
        let accepted = gate(event()).unwrap();
        let (made_under, _) = job(&Envelope::from(accepted.clone())).expect("still the same consent");
        set_enabled(false);
        assert!(job(&Envelope::from(accepted.clone())).is_none(), "off");
        set_enabled(true);
        assert!(job(&Envelope::from(accepted)).is_none(), "off and on again");
        assert!(!may_send(made_under), "queued before: not sent");
        let (_, body) = job(&Envelope::from(gate(event()).unwrap())).expect("a new one is");
        assert!(
            !String::from_utf8_lossy(&body).contains(MADE_UNDER),
            "the mark stays here"
        );

        // Taken by `crash_report` under one consent, captured after an off
        // and on: dropped.
        let mut taken = event();
        taken.extra.insert(MADE_UNDER.into(), consent().1.into());
        set_enabled(false);
        set_enabled(true);
        assert!(gate(taken).is_none(), "taken under an earlier consent");
        let mut taken = event();
        taken.extra.insert(MADE_UNDER.into(), consent().1.into());
        assert!(gate(taken).is_some(), "taken under this one");

        // Being sent (to a server that never answers), then off: cancelled,
        // and turning off returns only once it is.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "https://127.0.0.1:{}/api/1/envelope/",
            listener.local_addr().unwrap().port()
        );
        let made_under = consent().1;
        let sender = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = ReportClient::new("murmurvault-desktop/test").unwrap();
            send(&runtime, &client, &url, "auth", made_under, b"{}".to_vec())
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while SENDING.try_lock().is_ok() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(SENDING.try_lock().is_err(), "the report is being sent");
        let off = Instant::now();
        set_enabled(false);
        assert!(off.elapsed() < Duration::from_secs(2), "{:?}", off.elapsed());
        assert!(!sender.join().unwrap(), "cancelled, not sent");
        drop(listener);

        set_enabled(true);
        let (_, first) = consent();
        set_enabled(false);
        set_enabled(true);
        assert_ne!(consent(), (true, first), "off and on again: a new consent");
        set_enabled(true);
        assert_eq!(consent().1, first + 2, "the same answer again changes nothing");
        set_enabled(false);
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
                value: Some("E_CLIPBOARD".into()),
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
        event.sdk = Some(std::borrow::Cow::Owned(sentry::protocol::ClientSdkInfo {
            name: "sentry.rust".into(),
            version: "0.49.6".into(),
            integrations: vec!["hunter2-integration".into()],
            packages: Vec::new(),
        }));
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

    fn image(name: &str, debug_file: Option<&str>, id: &str) -> DebugImage {
        DebugImage::Symbolic(SymbolicDebugImage {
            name: name.into(),
            arch: Some("arm64".into()),
            image_addr: 0x1000_0000_u64.into(),
            image_size: 0x20_0000,
            image_vmaddr: 0x1_0000_0000_u64.into(),
            id: id.parse().unwrap(),
            code_id: None,
            debug_file: debug_file.map(Into::into),
        })
    }

    #[test]
    fn the_release_is_the_app_version() {
        assert_eq!(release_name("1.2.0-rc.1"), "murmurvault-desktop@1.2.0-rc.1");
        assert_eq!(options("1.2.0").release.as_deref(), Some("murmurvault-desktop@1.2.0"));
    }

    #[test]
    fn a_report_names_only_the_apps_own_image_by_file_name() {
        let app_id = "9bacd6f1-c29f-3351-b7b6-10cddb7e2ba3";
        let images = vec![
            image(
                "/usr/lib/libInjectedByAda.dylib",
                None,
                "11111111-1111-1111-1111-111111111111",
            ),
            image(
                "C:\\Users\\Ada\\Apps\\murmurvault-desktop.exe",
                Some("D:\\a\\build\\murmurvault_desktop.pdb"),
                app_id,
            ),
        ];
        let kept = app_image(&images, Some("murmurvault-desktop.exe"));
        assert_eq!(kept.len(), 1);
        let DebugImage::Symbolic(i) = &kept[0] else {
            panic!("symbolic image");
        };
        assert_eq!(i.name, "murmurvault-desktop.exe");
        assert_eq!(i.debug_file.as_deref(), Some("murmurvault_desktop.pdb"));
        assert_eq!(i.id.to_string(), app_id);
        assert_eq!(i.image_addr, 0x1000_0000_u64.into());
        assert!(app_image(&images, Some("other.exe")).is_empty());
        assert!(app_image(&images, None).is_empty());

        // Through scrub: the running executable's image stays, by name only.
        let exe = std::env::current_exe().unwrap();
        let event = Event {
            debug_meta: std::borrow::Cow::Owned(DebugMeta {
                images: vec![
                    image(
                        "/Library/Ada/libSpy.dylib",
                        None,
                        "22222222-2222-2222-2222-222222222222",
                    ),
                    image(exe.to_str().unwrap(), None, app_id),
                ],
                ..DebugMeta::default()
            }),
            ..Event::default()
        };
        let out = scrub(event);
        let sent = serde_json::to_string(&out).unwrap();
        assert!(!sent.contains("Ada") && !sent.contains("libSpy"), "{sent}");
        assert_eq!(out.debug_meta.images.len(), 1);
        assert!(sent.contains(app_id));
    }
}
