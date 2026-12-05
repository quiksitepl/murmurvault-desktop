//! Global hotkeys: the plan's defaults (⌃⌘A / Ctrl+Win+A auto-type, ⌃⌘K /
//! Ctrl+Win+K palette). Registration failures are recorded and shown, never
//! silent (plan Q9).

#[cfg(feature = "probe")]
use murmurvault_input::autotype::{self, Options, Step};
use murmurvault_input::chord::{self, Chord, Os};
use serde::Serialize;
#[cfg(feature = "probe")]
use serde_json::json;
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::AppState;

#[derive(Debug, Clone, Serialize)]
pub struct HotkeyStatus {
    pub action: &'static str,
    pub label: String,
    pub accelerator: String,
    pub registered: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct HotkeyEvent {
    action: &'static str,
    label: String,
}

fn defaults() -> [(&'static str, Chord); 2] {
    [
        ("autotype", chord::default_autotype()),
        ("palette", chord::default_palette()),
    ]
}

fn action_for(shortcut: &Shortcut) -> Option<(&'static str, Chord)> {
    defaults()
        .into_iter()
        .find(|(_, c)| c.accelerator().parse::<Shortcut>().ok().as_ref() == Some(shortcut))
}

pub fn plugin<R: Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri_plugin_global_shortcut::Builder::new()
        .with_handler(|app, shortcut, event| {
            if event.state() != ShortcutState::Pressed {
                return;
            }
            let Some((action, chord)) = action_for(shortcut) else {
                return;
            };
            let os = Os::current().unwrap_or(Os::Windows);
            let announce = || {
                let event = HotkeyEvent {
                    action,
                    label: chord.label(os),
                };
                crate::probe_log::append("hotkey", &serde_json::to_value(&event).unwrap_or_default());
                let _ = app.emit("hotkey", event);
            };
            match action {
                // Typing exists only in probe builds; M2 adds the real engine
                // (match entry, unlock prompt, then type).
                #[cfg(feature = "probe")]
                "autotype" => {
                    if let Err(code) = capture_then_announce(|| schedule_autotype(app.clone(), None), announce) {
                        emit_result(app, json!({ "ok": false, "error": { "code": code } }));
                    }
                }
                "palette" => {
                    announce();
                    if let Some(window) = app.get_webview_window("main") {
                        // On Windows, show() + set_focus() make a minimised
                        // window foreground but leave it minimised (seen on
                        // Win11 26300), so the palette never appears.
                        let _ = window.unminimize();
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
                _ => announce(),
            }
        })
        .build()
}

#[cfg(feature = "probe")]
fn emit_result<R: Runtime>(app: &AppHandle<R>, payload: serde_json::Value) {
    crate::probe_log::append("autotype-result", &payload);
    let _ = app.emit("autotype-result", payload);
}

/// Hotkey press order for auto-type: capture the target first, and only then
/// write the probe log and emit the IPC event. Both can block (file I/O, the
/// webview), long enough for the person to switch windows.
#[cfg(feature = "probe")]
fn capture_then_announce<T>(capture: impl FnOnce() -> T, announce: impl FnOnce()) -> T {
    let captured = capture();
    announce();
    captured
}

/// Starts one auto-type run of the probe test string.
#[cfg(feature = "probe")]
pub fn schedule_autotype<R: Runtime>(app: AppHandle<R>, delay: Option<std::time::Duration>) -> Result<(), String> {
    let flight = app.state::<AppState>().autotype_flight.clone();
    let worker_app = app;
    schedule(&flight, delay, autotype::capture_target, move |target| {
        let payload = run_probe_text(&worker_app, target);
        emit_result(&worker_app, payload);
    })
    .map_err(str::to_string)
}

/// Single-flight scheduling, kept free of Tauri and OS calls for tests.
///
/// The slot is taken first, before any delay, so neither the hotkey nor the
/// debug screen can stack runs; it is freed when the run ends. With no delay
/// `capture` runs right away on the calling (hotkey) thread, before anything
/// can steal focus; with a delay it runs when the delay ends. `run` gets the
/// capture on a named worker thread; if that thread cannot be started the
/// slot is freed and `SPAWN_FAILED` returned, and nothing runs.
#[cfg(feature = "probe")]
fn schedule<T: Send + 'static, C: FnOnce() -> T + Send + 'static>(
    flight: &autotype::SingleFlight,
    delay: Option<std::time::Duration>,
    capture: C,
    run: impl FnOnce(T) + Send + 'static,
) -> Result<(), &'static str> {
    enum When<T, C> {
        Now(T),
        Later(std::time::Duration, C),
    }
    let guard = flight.try_begin().ok_or("BUSY")?;
    let when = match delay {
        None => When::Now(capture()),
        Some(d) => When::Later(d, capture),
    };
    let spawned = std::thread::Builder::new().name("autotype".into()).spawn(move || {
        let _guard = guard;
        let target = match when {
            When::Now(t) => t,
            When::Later(d, capture) => {
                std::thread::sleep(d);
                capture()
            }
        };
        run(target);
    });
    // On failure the closure (and the guard in it) is dropped, so the slot is
    // free again; the caller reports the error.
    spawned.map(|_| ()).map_err(|_| "SPAWN_FAILED")
}

#[cfg(feature = "probe")]
fn run_probe_text<R: Runtime>(
    app: &AppHandle<R>,
    target: Result<autotype::Target, autotype::AutoTypeError>,
) -> serde_json::Value {
    let target = match target {
        Ok(t) => t,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if i64::from(target.info.pid) == i64::from(std::process::id()) {
        return json!({ "ok": false, "error": { "code": "OWN_WINDOW" } });
    }
    let Ok(text) = app.state::<AppState>().autotype_text.lock().map(|t| t.clone()) else {
        return json!({ "ok": false, "error": { "code": "STATE" } });
    };
    match autotype::type_sequence(&target, &[Step::Text(text.expose())], Options::default()) {
        Ok(report) => json!({ "ok": true, "report": report }),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

pub fn register_defaults<R: Runtime>(app: &AppHandle<R>) {
    let os = Os::current().unwrap_or(Os::Windows);
    let mut statuses = Vec::new();
    for (action, chord) in defaults() {
        let accelerator = chord.accelerator();
        let validation = chord::validate(os, &chord);
        let outcome = match validation {
            Err(e) => Err(format!("rejected by validator: {e}")),
            Ok(()) => accelerator
                .parse::<Shortcut>()
                .map_err(|e| e.to_string())
                .and_then(|s| app.global_shortcut().register(s).map_err(|e| e.to_string())),
        };
        statuses.push(HotkeyStatus {
            action,
            label: chord.label(os),
            accelerator,
            registered: outcome.is_ok(),
            error: outcome.err(),
        });
    }
    if let Ok(mut slot) = app.state::<AppState>().hotkeys.lock() {
        *slot = statuses;
    }
}

#[cfg(all(test, feature = "probe"))]
mod tests {
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    use super::*;

    type Log = Arc<Mutex<Vec<&'static str>>>;

    fn push(log: &Log, s: &'static str) {
        log.lock().unwrap().push(s);
    }

    #[test]
    fn hotkey_captures_before_logging_and_emitting() {
        let log: Log = Arc::default();
        let flight = autotype::SingleFlight::default();
        let (done_tx, done) = mpsc::channel();
        let (l1, l2, l3) = (log.clone(), log.clone(), log.clone());
        let result = capture_then_announce(
            || {
                schedule(
                    &flight,
                    None,
                    move || {
                        push(&l1, "capture");
                        7
                    },
                    move |t| {
                        assert_eq!(t, 7);
                        push(&l2, "run");
                        done_tx.send(()).unwrap();
                    },
                )
            },
            || push(&l3, "announce"),
        );
        assert_eq!(result, Ok(()));
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        let log = log.lock().unwrap();
        let at = |s| log.iter().position(|x| *x == s).unwrap();
        assert_eq!(log[0], "capture");
        assert!(at("capture") < at("announce"));
    }

    #[test]
    fn delayed_runs_capture_after_the_delay_on_the_worker() {
        let log: Log = Arc::default();
        let flight = autotype::SingleFlight::default();
        let (done_tx, done) = mpsc::channel();
        let (l1, l2) = (log.clone(), log.clone());
        let caller = std::thread::current().id();
        schedule(
            &flight,
            Some(Duration::from_millis(200)),
            move || {
                assert_ne!(std::thread::current().id(), caller);
                push(&l1, "capture");
            },
            move |()| {
                push(&l2, "run");
                done_tx.send(()).unwrap();
            },
        )
        .unwrap();
        push(&log, "returned");
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(*log.lock().unwrap(), vec!["returned", "capture", "run"]);
    }

    #[test]
    fn busy_slot_refuses_without_capturing() {
        let flight = autotype::SingleFlight::default();
        let _held = flight.try_begin().unwrap();
        let captured = Arc::new(Mutex::new(false));
        let c = captured.clone();
        let r = schedule(&flight, None, move || *c.lock().unwrap() = true, |()| {});
        assert_eq!(r, Err("BUSY"));
        assert!(!*captured.lock().unwrap());
    }
}
