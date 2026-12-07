//! Shortcut settings (plan Q9): the two global chords (auto-type, palette)
//! and the in-app ones (Ctrl on Windows, ⌘ on macOS: B copy username, C copy
//! password, V auto-type into the previous window, U open URL, Shift+U copy
//! URL, F find, L lock). All are rebindable and kept per computer in
//! `<local app data>/shortcuts.json`.
//!
//! A global chord must never produce a character (`chord::validate`: no
//! AltGr on Windows, no bare ⌥ / ⇧⌥ on macOS, no OS-reserved chord). An
//! in-app chord needs the platform's command modifier and no AltGr either:
//! it is pressed while typing in the search field. No two actions share a
//! chord. A global chord the OS refuses to register keeps the old one and
//! says so.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use murmurvault_input::chord::{self, Chord, ChordError, Os};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

use crate::account::CommandError;

/// Sent to every window when a binding changes (payload: [`ShortcutsView`]).
pub const CHANGED_EVENT: &str = "shortcuts-changed";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Autotype,
    Palette,
    CopyUsername,
    CopyPassword,
    TypeSelected,
    OpenUrl,
    CopyUrl,
    Find,
    Lock,
}

impl Action {
    pub const ALL: [Action; 9] = [
        Action::Autotype,
        Action::Palette,
        Action::CopyUsername,
        Action::CopyPassword,
        Action::TypeSelected,
        Action::OpenUrl,
        Action::CopyUrl,
        Action::Find,
        Action::Lock,
    ];

    /// Registered with the OS, working in every app.
    pub fn is_global(self) -> bool {
        matches!(self, Action::Autotype | Action::Palette)
    }

    /// The hotkey event's name for a global action (`hotkey` events, the
    /// status list).
    pub fn name(self) -> &'static str {
        match self {
            Action::Autotype => "autotype",
            Action::Palette => "palette",
            Action::CopyUsername => "copyUsername",
            Action::CopyPassword => "copyPassword",
            Action::TypeSelected => "typeSelected",
            Action::OpenUrl => "openUrl",
            Action::CopyUrl => "copyUrl",
            Action::Find => "find",
            Action::Lock => "lock",
        }
    }
}

fn in_app(os: Os, key: &str, shift: bool) -> Chord {
    Chord {
        ctrl: os == Os::Windows,
        alt: false,
        shift,
        meta: os == Os::Macos,
        key: key.into(),
    }
}

/// The plan's defaults (Q9).
pub fn defaults(os: Os) -> BTreeMap<Action, Chord> {
    BTreeMap::from([
        (Action::Autotype, chord::default_autotype()),
        (Action::Palette, chord::default_palette()),
        (Action::CopyUsername, in_app(os, "B", false)),
        (Action::CopyPassword, in_app(os, "C", false)),
        (Action::TypeSelected, in_app(os, "V", false)),
        (Action::OpenUrl, in_app(os, "U", false)),
        (Action::CopyUrl, in_app(os, "U", true)),
        (Action::Find, in_app(os, "F", false)),
        (Action::Lock, in_app(os, "L", false)),
    ])
}

/// Why a chord was refused, as a command error code.
fn refusal(e: &ChordError) -> &'static str {
    match e {
        ChordError::Unparseable => "E_SHORTCUT_INVALID",
        ChordError::AltGr => "E_SHORTCUT_ALTGR",
        ChordError::OptionOnly => "E_SHORTCUT_OPTION",
        ChordError::NoModifier => "E_SHORTCUT_MODIFIER",
        ChordError::Reserved => "E_SHORTCUT_RESERVED",
    }
}

/// Whether `chord` may be bound to `action` next to `bindings`.
pub fn check(os: Os, bindings: &BTreeMap<Action, Chord>, action: Action, chord: &Chord) -> Result<(), &'static str> {
    if action.is_global() {
        chord::validate(os, chord).map_err(|e| refusal(&e))?;
    } else {
        // Pressed while typing in the search field: it needs the command
        // modifier (⌘ / Ctrl) and must not be AltGr, which types letters.
        let command = match os {
            Os::Macos => chord.meta,
            Os::Windows => chord.ctrl,
        };
        if os == Os::Windows && chord.ctrl && chord.alt {
            return Err("E_SHORTCUT_ALTGR");
        }
        if !command {
            return Err("E_SHORTCUT_MODIFIER");
        }
    }
    let taken = bindings.iter().any(|(a, c)| *a != action && c == chord);
    if taken {
        return Err("E_SHORTCUT_IN_USE");
    }
    Ok(())
}

/// One binding as the settings show it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub action: Action,
    pub chord: Chord,
    pub label: String,
    pub global: bool,
    /// Global only: the OS accepted it. In-app ones are always `true`.
    pub registered: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutsView {
    pub os: Os,
    pub bindings: Vec<Binding>,
}

#[derive(Default)]
struct Inner {
    bindings: BTreeMap<Action, Chord>,
    /// Registration failures of global chords, by action.
    failures: BTreeMap<Action, String>,
    file: Option<PathBuf>,
}

/// The bindings in force (managed state).
#[derive(Default)]
pub struct Shortcuts(Mutex<Inner>);

impl Shortcuts {
    fn slot(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The global action bound to `accelerator`-equal `chord`, if any.
    pub fn global_action(&self, matches: impl Fn(&Chord) -> bool) -> Option<(Action, Chord)> {
        self.slot()
            .bindings
            .iter()
            .find(|(a, c)| a.is_global() && matches(c))
            .map(|(a, c)| (*a, c.clone()))
    }

    pub fn view(&self) -> ShortcutsView {
        let os = current_os();
        let inner = self.slot();
        ShortcutsView {
            os,
            bindings: inner
                .bindings
                .iter()
                .map(|(a, c)| Binding {
                    action: *a,
                    chord: c.clone(),
                    label: c.label(os),
                    global: a.is_global(),
                    registered: !inner.failures.contains_key(a),
                    error: inner.failures.get(a).cloned(),
                })
                .collect(),
        }
    }
}

pub fn current_os() -> Os {
    Os::current().unwrap_or(Os::Windows)
}

/// Saved bindings over the defaults: an unknown action, a missing one or a
/// chord that no longer passes [`check`] falls back to its default.
fn load(os: Os, saved: Option<&str>) -> BTreeMap<Action, Chord> {
    let mut bindings = defaults(os);
    let Some(saved) = saved.and_then(|s| serde_json::from_str::<BTreeMap<String, Chord>>(s).ok()) else {
        return bindings;
    };
    for action in Action::ALL {
        let Some(chord) = saved.get(action.name()) else {
            continue;
        };
        if check(os, &bindings, action, chord).is_ok() {
            bindings.insert(action, chord.clone());
        }
    }
    bindings
}

fn save(inner: &Inner) {
    let Some(file) = &inner.file else {
        return;
    };
    let saved: BTreeMap<&str, &Chord> = inner.bindings.iter().map(|(a, c)| (a.name(), c)).collect();
    if let Ok(json) = serde_json::to_string_pretty(&saved) {
        if let Some(dir) = file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(file, json);
    }
}

/// Load the saved bindings (before the global ones are registered).
pub fn init<R: Runtime>(app: &AppHandle<R>) {
    let file = app.path().app_local_data_dir().ok().map(|d| d.join("shortcuts.json"));
    let saved = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok());
    let bindings = load(current_os(), saved.as_deref());
    app.manage(Shortcuts(Mutex::new(Inner {
        bindings,
        failures: BTreeMap::new(),
        file,
    })));
}

/// Register every global binding; failures are kept for the settings and
/// the startup warning.
pub fn register_all<R: Runtime>(app: &AppHandle<R>) {
    let Some(state) = app.try_state::<Shortcuts>() else {
        return;
    };
    let globals: Vec<(Action, Chord)> = state
        .slot()
        .bindings
        .iter()
        .filter(|(a, _)| a.is_global())
        .map(|(a, c)| (*a, c.clone()))
        .collect();
    let mut failures = BTreeMap::new();
    for (action, chord) in globals {
        if let Err(e) = crate::hotkeys::register(app, &chord) {
            failures.insert(action, e);
        }
    }
    state.slot().failures = failures;
    publish_status(app);
}

/// The global bindings' registration, for the startup warning
/// (`AppState::hotkeys`).
fn publish_status<R: Runtime>(app: &AppHandle<R>) {
    let Some(state) = app.try_state::<Shortcuts>() else {
        return;
    };
    let statuses = state
        .view()
        .bindings
        .into_iter()
        .filter(|b| b.global)
        .map(|b| crate::hotkeys::HotkeyStatus {
            action: b.action.name(),
            accelerator: b.chord.accelerator(),
            label: b.label,
            registered: b.registered,
            error: b.error,
        })
        .collect();
    if let Ok(mut slot) = app.state::<crate::AppState>().hotkeys.lock() {
        *slot = statuses;
    }
}

fn error(code: &'static str, message: Option<String>) -> CommandError {
    CommandError {
        code,
        status: 0,
        message,
    }
}

#[tauri::command]
pub fn shortcuts_get(shortcuts: State<'_, Shortcuts>) -> ShortcutsView {
    shortcuts.view()
}

/// Bind `chord` to `action`. A global chord is registered first: if the OS
/// refuses it, the old one stays (`E_SHORTCUT_TAKEN`).
#[tauri::command]
pub fn shortcuts_set<R: Runtime>(
    app: AppHandle<R>,
    shortcuts: State<'_, Shortcuts>,
    action: Action,
    chord: Chord,
) -> Result<ShortcutsView, CommandError> {
    let os = current_os();
    let chord = Chord::parse(&chord.accelerator()).map_err(|e| error(refusal(&e), None))?;
    {
        let mut inner = shortcuts.slot();
        check(os, &inner.bindings, action, &chord).map_err(|code| error(code, None))?;
        let old = inner.bindings.get(&action).cloned();
        if old.as_ref() == Some(&chord) {
            drop(inner);
            return Ok(shortcuts.view());
        }
        if action.is_global() {
            crate::hotkeys::register(&app, &chord).map_err(|e| error("E_SHORTCUT_TAKEN", Some(e)))?;
            if let Some(old) = &old {
                crate::hotkeys::unregister(&app, old);
            }
            inner.failures.remove(&action);
        }
        inner.bindings.insert(action, chord);
        save(&inner);
    }
    publish_status(&app);
    let view = shortcuts.view();
    let _ = app.emit(CHANGED_EVENT, view.clone());
    Ok(view)
}

/// Back to the plan's defaults. A default global chord the OS refuses is
/// recorded as a failure, as at startup.
#[tauri::command]
pub fn shortcuts_reset<R: Runtime>(app: AppHandle<R>, shortcuts: State<'_, Shortcuts>) -> ShortcutsView {
    {
        let mut inner = shortcuts.slot();
        for (action, chord) in &inner.bindings {
            if action.is_global() && !inner.failures.contains_key(action) {
                crate::hotkeys::unregister(&app, chord);
            }
        }
        inner.bindings = defaults(current_os());
        inner.failures.clear();
        save(&inner);
    }
    register_all(&app);
    let view = shortcuts.view();
    let _ = app.emit(CHANGED_EVENT, view.clone());
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chord(s: &str) -> Chord {
        Chord::parse(s).unwrap()
    }

    #[test]
    fn defaults_follow_the_plan_and_pass_their_own_checks() {
        for os in [Os::Macos, Os::Windows] {
            let d = defaults(os);
            assert_eq!(d.len(), Action::ALL.len());
            for (a, c) in &d {
                assert_eq!(check(os, &d, *a, c), Ok(()), "{a:?} {c:?} on {os:?}");
            }
        }
        let mac = defaults(Os::Macos);
        assert_eq!(mac[&Action::CopyUrl].label(Os::Macos), "⇧⌘U");
        let win = defaults(Os::Windows);
        assert_eq!(win[&Action::Lock].label(Os::Windows), "Ctrl+L");
        assert_eq!(win[&Action::Autotype].label(Os::Windows), "Ctrl+Win+A");
    }

    #[test]
    fn chords_that_type_characters_or_clash_are_refused() {
        let d = defaults(Os::Windows);
        // AltGr (Ctrl+Alt) types ą ł € on Polish layouts: global and in-app.
        assert_eq!(
            check(Os::Windows, &d, Action::Palette, &chord("Ctrl+Alt+K")),
            Err("E_SHORTCUT_ALTGR")
        );
        assert_eq!(
            check(Os::Windows, &d, Action::Find, &chord("Ctrl+Alt+F")),
            Err("E_SHORTCUT_ALTGR")
        );
        // In-app chords need the command modifier.
        assert_eq!(
            check(Os::Windows, &d, Action::Find, &chord("Alt+F")),
            Err("E_SHORTCUT_MODIFIER")
        );
        assert_eq!(
            check(Os::Windows, &d, Action::Find, &chord("Shift+F")),
            Err("E_SHORTCUT_MODIFIER")
        );
        assert_eq!(check(Os::Windows, &d, Action::Find, &chord("Ctrl+Shift+F")), Ok(()));
        // Taken by another action.
        assert_eq!(
            check(Os::Windows, &d, Action::Find, &chord("Ctrl+L")),
            Err("E_SHORTCUT_IN_USE")
        );
        assert_eq!(
            check(Os::Windows, &d, Action::Palette, &chord("Ctrl+Win+A")),
            Err("E_SHORTCUT_IN_USE")
        );
        let m = defaults(Os::Macos);
        assert_eq!(
            check(Os::Macos, &m, Action::Palette, &chord("Alt+K")),
            Err("E_SHORTCUT_OPTION")
        );
        assert_eq!(
            check(Os::Macos, &m, Action::Palette, &chord("Shift+Alt+K")),
            Err("E_SHORTCUT_OPTION")
        );
        assert_eq!(
            check(Os::Macos, &m, Action::Palette, &chord("Ctrl+Cmd+Q")),
            Err("E_SHORTCUT_RESERVED")
        );
        assert_eq!(
            check(Os::Macos, &m, Action::Lock, &chord("Ctrl+L")),
            Err("E_SHORTCUT_MODIFIER")
        );
        assert_eq!(check(Os::Macos, &m, Action::Palette, &chord("Ctrl+Cmd+P")), Ok(()));
    }

    #[test]
    fn saved_bindings_fall_back_to_defaults_when_they_no_longer_pass() {
        let os = Os::Macos;
        assert_eq!(load(os, None), defaults(os));
        assert_eq!(load(os, Some("not json")), defaults(os));
        let saved = r#"{
            "palette": {"ctrl": true, "alt": false, "shift": false, "meta": true, "key": "P"},
            "find": {"ctrl": false, "alt": true, "shift": false, "meta": false, "key": "F"},
            "lock": {"ctrl": false, "alt": false, "shift": true, "meta": true, "key": "L"},
            "future": {"ctrl": false, "alt": false, "shift": false, "meta": true, "key": "J"}
        }"#;
        let b = load(os, Some(saved));
        assert_eq!(b[&Action::Palette].label(os), "⌃⌘P");
        assert_eq!(b[&Action::Find], defaults(os)[&Action::Find], "⌥F types a character");
        assert_eq!(b[&Action::Lock].label(os), "⇧⌘L");
        assert_eq!(b.len(), Action::ALL.len());
        // A saved chord taken by an earlier one: that action keeps its default.
        let clash = r#"{
            "find": {"ctrl": false, "alt": false, "shift": true, "meta": true, "key": "J"},
            "lock": {"ctrl": false, "alt": false, "shift": true, "meta": true, "key": "J"}
        }"#;
        let b = load(os, Some(clash));
        assert_ne!(b[&Action::Find], b[&Action::Lock]);
    }
}
