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
            let event = HotkeyEvent {
                action,
                label: chord.label(os),
            };
            crate::probe_log::append("hotkey", &serde_json::to_value(&event).unwrap_or_default());
            let _ = app.emit("hotkey", event);
            match action {
                // Typing exists only in probe builds; M2 adds the real engine
                // (match entry, unlock prompt, then type).
                #[cfg(feature = "probe")]
                "autotype" => {
                    if let Err(code) = schedule_autotype(app.clone(), None) {
                        emit_result(app, json!({ "ok": false, "error": { "code": code } }));
                    }
                }
                "palette" => {
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
                _ => {}
            }
        })
        .build()
}

#[cfg(feature = "probe")]
fn emit_result<R: Runtime>(app: &AppHandle<R>, payload: serde_json::Value) {
    crate::probe_log::append("autotype-result", &payload);
    let _ = app.emit("autotype-result", payload);
}

/// Starts one auto-type run of the probe test string.
///
/// Single-flight: the slot is taken here, before any delay, so neither the
/// hotkey nor the debug screen can stack runs; it is freed when the run ends.
/// With no delay the target is captured right away on the calling (hotkey)
/// thread, before anything can steal focus; with a delay it is captured when
/// the delay ends. Typing runs on a named worker thread; if that thread cannot
/// be started the run is reported as failed and nothing is typed.
#[cfg(feature = "probe")]
pub fn schedule_autotype<R: Runtime>(app: AppHandle<R>, delay: Option<std::time::Duration>) -> Result<(), String> {
    let flight = app.state::<AppState>().autotype_flight.clone();
    let guard = flight.try_begin().ok_or("BUSY")?;
    let captured = delay.is_none().then(autotype::capture_target);
    let worker_app = app;
    let spawned = std::thread::Builder::new().name("autotype".into()).spawn(move || {
        let _guard = guard;
        let target = match captured {
            Some(t) => t,
            None => {
                std::thread::sleep(delay.unwrap_or_default());
                autotype::capture_target()
            }
        };
        let payload = run_probe_text(&worker_app, target);
        emit_result(&worker_app, payload);
    });
    // On failure the closure (and the guard in it) is dropped, so the slot is
    // free again; the caller reports the error.
    spawned.map(|_| ()).map_err(|_| "SPAWN_FAILED".to_string())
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
