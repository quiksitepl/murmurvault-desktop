//! Global hotkeys: the plan's defaults (⌃⌘A / Ctrl+Win+A auto-type, ⌃⌘K /
//! Ctrl+Win+K palette). Registration failures are recorded and shown, never
//! silent (plan Q9).

use murmurvault_input::autotype::{self, Options, Step};
use murmurvault_input::chord::{self, Chord, Os};
use serde::Serialize;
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
            let _ = app.emit(
                "hotkey",
                HotkeyEvent {
                    action,
                    label: chord.label(os),
                },
            );
            match action {
                "autotype" => start_autotype(app.clone()),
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

/// Captures the target window right away (before anything can steal focus),
/// then types the test string on a worker thread.
pub fn start_autotype<R: Runtime>(app: AppHandle<R>) {
    let target = autotype::capture_target();
    std::thread::spawn(move || {
        let text = app.state::<AppState>().autotype_text.lock().map(|t| t.clone()).ok();
        let result = match (target, text) {
            (Ok(target), Some(text)) if i64::from(target.info.pid) == i64::from(std::process::id()) => {
                let _ = text;
                Err(serde_json::json!({ "code": "OWN_WINDOW", "title": target.info.title }))
            }
            (Ok(target), Some(text)) => {
                autotype::type_sequence(&target, &[Step::Text(text.expose())], Options::default())
                    .map(|r| serde_json::to_value(r).unwrap_or_default())
                    .map_err(|e| serde_json::to_value(e).unwrap_or_default())
            }
            (Err(e), _) => Err(serde_json::to_value(e).unwrap_or_default()),
            (_, None) => Err(serde_json::json!({ "code": "STATE" })),
        };
        let payload = match result {
            Ok(report) => serde_json::json!({ "ok": true, "report": report }),
            Err(error) => serde_json::json!({ "ok": false, "error": error }),
        };
        crate::probe_log::append("autotype-result", &payload);
        let _ = app.emit("autotype-result", payload);
    });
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
