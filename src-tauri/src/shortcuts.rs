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

/// In-app chords the system or every app owns: they would quit, close,
/// hide, lock or switch instead of (or as well as) acting. That is every
/// chord a global one may not take, except ⌘C / ⌘V / ⌘X / ⌘A / ⌘Z (⌘C copies
/// the password by default; the frontend leaves them to text fields,
/// `editingChord`), plus a few that only matter inside an app.
fn app_staple(os: Os, chord: &Chord) -> bool {
    let k = chord.key.as_str();
    let editing = os == Os::Macos
        && chord.meta
        && !chord.ctrl
        && !chord.alt
        && !chord.shift
        && matches!(k, "C" | "V" | "X" | "A" | "Z");
    let system = chord::reserved(os, chord) && !editing;
    system
        || match os {
            // ⇧⌘Q log out.
            Os::Macos => chord.meta && chord.shift && !chord.ctrl && !chord.alt && k == "Q",
            // Ctrl+Esc Start, Ctrl+Shift+Esc Task Manager, Ctrl+F4 close.
            Os::Windows => chord.ctrl && matches!(k, "Escape" | "F4"),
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
        // With ⌘ / Ctrl these move or delete by word and line in a text
        // field (the search field): never an action.
        let editing = [
            "Backspace",
            "Delete",
            "ArrowLeft",
            "ArrowRight",
            "ArrowUp",
            "ArrowDown",
            "Home",
            "End",
            "PageUp",
            "PageDown",
        ];
        if editing.contains(&chord.key.as_str()) {
            return Err("E_SHORTCUT_EDITING");
        }
        if app_staple(os, chord) {
            return Err("E_SHORTCUT_RESERVED");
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
    /// The plan's default chord for this action.
    pub is_default: bool,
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
        let defaults = defaults(os);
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
                    is_default: defaults.get(a) == Some(c),
                })
                .collect(),
        }
    }
}

pub fn current_os() -> Os {
    Os::current().unwrap_or(Os::Windows)
}

/// A chord as `shortcuts_set` stores it (`Chord::parse` of its
/// accelerator): a hand-edited `"l"` becomes `"L"`.
fn normalised(chord: &Chord) -> Option<Chord> {
    Chord::parse(&chord.accelerator()).ok()
}

/// Saved bindings over the defaults. Each saved chord is checked on its
/// own (an unknown action, a missing one or a chord that no longer passes
/// [`check`] keeps its default); then, while two actions share a chord, one
/// that differs from its default goes back to it (the later one when both
/// do). Defaults never clash, so this ends with every chord distinct, and
/// swaps (A takes B's default, B something else) survive a restart.
fn load(os: Os, saved: Option<&str>) -> BTreeMap<Action, Chord> {
    let defaults = defaults(os);
    let mut bindings = defaults.clone();
    let Some(saved) = saved.and_then(|s| serde_json::from_str::<BTreeMap<String, Chord>>(s).ok()) else {
        return bindings;
    };
    for action in Action::ALL {
        let Some(chord) = saved.get(action.name()).and_then(normalised) else {
            continue;
        };
        if check(os, &BTreeMap::new(), action, &chord).is_ok() {
            bindings.insert(action, chord);
        }
    }
    loop {
        let clash = Action::ALL.iter().rev().find(|a| {
            bindings[*a] != defaults[*a] && Action::ALL.iter().any(|b| b != *a && bindings[b] == bindings[*a])
        });
        match clash {
            Some(a) => {
                bindings.insert(*a, defaults[a].clone());
            }
            None => break,
        }
    }
    bindings
}

/// Write the bindings: to a temporary file first, then renamed over the
/// old one, so a crash never leaves half a file.
fn save(inner: &Inner) -> Result<(), CommandError> {
    let Some(file) = &inner.file else {
        return Ok(());
    };
    let failed = |_| error("E_SHORTCUT_SAVE", None);
    let saved: BTreeMap<&str, &Chord> = inner.bindings.iter().map(|(a, c)| (a.name(), c)).collect();
    let json = serde_json::to_string_pretty(&saved).map_err(|_| error("E_SHORTCUT_SAVE", None))?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(failed)?;
    }
    let partial = file.with_extension("json.partial");
    let mut out = std::fs::File::create(&partial).map_err(failed)?;
    std::io::Write::write_all(&mut out, json.as_bytes()).map_err(failed)?;
    // On disk before the rename, so a power loss never leaves an empty file.
    out.sync_all().map_err(failed)?;
    drop(out);
    std::fs::rename(&partial, file).map_err(failed)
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
/// refuses it, the old one stays (`E_SHORTCUT_TAKEN`). The same chord again
/// retries one the OS refused before. If the file can't be written nothing
/// changes (`E_SHORTCUT_SAVE`).
// Synchronous commands run on the main thread, like the hotkey handler that
// takes the same lock (`hotkeys::action_for`), so holding it across the OS
// (un)register calls is safe. Making these `async` would need the calls
// moved out of the lock first.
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
        let old_active = action.is_global() && old.is_some() && !inner.failures.contains_key(&action);
        if old.as_ref() == Some(&chord) {
            if action.is_global() && !old_active {
                crate::hotkeys::register(&app, &chord).map_err(|e| error("E_SHORTCUT_TAKEN", Some(e)))?;
                inner.failures.remove(&action);
            }
        } else {
            if action.is_global() {
                crate::hotkeys::register(&app, &chord).map_err(|e| error("E_SHORTCUT_TAKEN", Some(e)))?;
            }
            inner.bindings.insert(action, chord.clone());
            if let Err(e) = save(&inner) {
                // Back to how it was: the old binding, still registered.
                if let Some(old) = old {
                    inner.bindings.insert(action, old);
                }
                if action.is_global() {
                    crate::hotkeys::unregister(&app, &chord);
                }
                return Err(e);
            }
            if action.is_global() {
                if let (Some(old), true) = (&old, old_active) {
                    crate::hotkeys::unregister(&app, old);
                }
                inner.failures.remove(&action);
            }
        }
    }
    publish_status(&app);
    let view = shortcuts.view();
    let _ = app.emit(CHANGED_EVENT, view.clone());
    Ok(view)
}

/// Back to the plan's defaults. Our own global chords are released first,
/// so swapped globals can take each other's defaults. A default the OS
/// refuses leaves a working custom chord in place when no other action now
/// uses it (the settings say so: `is_default` is false); otherwise the
/// default is kept and shown as not active, as at startup. If the file
/// can't be written, everything goes back as it was.
#[tauri::command]
pub fn shortcuts_reset<R: Runtime>(
    app: AppHandle<R>,
    shortcuts: State<'_, Shortcuts>,
) -> Result<ShortcutsView, CommandError> {
    {
        let mut inner = shortcuts.slot();
        let (before, failed_before) = (inner.bindings.clone(), inner.failures.clone());
        let active: Vec<(Action, Chord)> = before
            .iter()
            .filter(|(a, _)| a.is_global() && !failed_before.contains_key(*a))
            .map(|(a, c)| (*a, c.clone()))
            .collect();
        for (_, chord) in &active {
            crate::hotkeys::unregister(&app, chord);
        }
        let (bindings, failures, registered) = reset_bindings(current_os(), &before, &failed_before, |c| {
            crate::hotkeys::register(&app, c)
        });
        inner.bindings = bindings;
        inner.failures = failures;
        if let Err(e) = save(&inner) {
            for chord in &registered {
                crate::hotkeys::unregister(&app, chord);
            }
            (inner.bindings, inner.failures) = (before, failed_before);
            for (action, chord) in &active {
                if let Err(lost) = crate::hotkeys::register(&app, chord) {
                    inner.failures.insert(*action, lost);
                }
            }
            drop(inner);
            publish_status(&app);
            let _ = app.emit(CHANGED_EVENT, shortcuts.view());
            return Err(e);
        }
    }
    publish_status(&app);
    let view = shortcuts.view();
    let _ = app.emit(CHANGED_EVENT, view.clone());
    Ok(view)
}

/// The defaults with each global registered through `register` (none of
/// ours held). Returns the bindings, the failures and the chords now
/// registered.
fn reset_bindings(
    os: Os,
    before: &BTreeMap<Action, Chord>,
    failed_before: &BTreeMap<Action, String>,
    mut register: impl FnMut(&Chord) -> Result<(), String>,
) -> (BTreeMap<Action, Chord>, BTreeMap<Action, String>, Vec<Chord>) {
    let defaults = defaults(os);
    let mut bindings = defaults.clone();
    let mut failures = BTreeMap::new();
    let mut registered = Vec::new();
    for action in Action::ALL.into_iter().filter(|a| a.is_global()) {
        let default = &defaults[&action];
        let Err(refused) = register(default) else {
            registered.push(default.clone());
            continue;
        };
        // A working custom chord stays if nothing else now has it.
        let current = &before[&action];
        let keep = !failed_before.contains_key(&action)
            && current != default
            && !bindings.iter().any(|(a, c)| *a != action && c == current)
            && register(current).is_ok();
        if keep {
            registered.push(current.clone());
            bindings.insert(action, current.clone());
        } else {
            failures.insert(action, refused);
        }
    }
    (bindings, failures, registered)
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
    fn swapped_bindings_survive_a_restart() {
        let os = Os::Macos;
        // Copy password moved to ⌘P, then copy username to ⌘C (password's default).
        let saved = r#"{
            "copyPassword": {"ctrl": false, "alt": false, "shift": false, "meta": true, "key": "P"},
            "copyUsername": {"ctrl": false, "alt": false, "shift": false, "meta": true, "key": "c"},
            "palette": {"ctrl": true, "alt": false, "shift": false, "meta": true, "key": "J"},
            "autotype": {"ctrl": true, "alt": false, "shift": false, "meta": true, "key": "K"}
        }"#;
        let b = load(os, Some(saved));
        assert_eq!(b[&Action::CopyPassword].label(os), "⌘P");
        assert_eq!(b[&Action::CopyUsername].label(os), "⌘C", "normalised and kept");
        assert_eq!(b[&Action::Palette].label(os), "⌃⌘J");
        assert_eq!(b[&Action::Autotype].label(os), "⌃⌘K");
        let mut chords: Vec<_> = b.values().map(Chord::accelerator).collect();
        chords.sort();
        chords.dedup();
        assert_eq!(chords.len(), Action::ALL.len());
    }

    #[test]
    fn reset_lets_swapped_globals_take_each_others_defaults() {
        let os = Os::Macos;
        let mut before = defaults(os);
        before.insert(Action::Autotype, defaults(os)[&Action::Palette].clone());
        before.insert(Action::Palette, defaults(os)[&Action::Autotype].clone());
        // Ours are released first, so the OS takes both defaults.
        let (b, f, r) = reset_bindings(os, &before, &BTreeMap::new(), |_| Ok(()));
        assert_eq!(b, defaults(os));
        assert!(f.is_empty());
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn reset_keeps_a_working_custom_global_only_when_no_default_has_it() {
        let os = Os::Macos;
        let d = defaults(os);
        let refuse = |default: &Chord| {
            let default = default.clone();
            move |c: &Chord| {
                if *c == default {
                    Err("taken".to_string())
                } else {
                    Ok(())
                }
            }
        };
        // The OS refuses the palette default: ⌃⌘J stays.
        let mut before = d.clone();
        before.insert(Action::Palette, chord("Ctrl+Cmd+J"));
        let (b, f, _) = reset_bindings(os, &before, &BTreeMap::new(), refuse(&d[&Action::Palette]));
        assert_eq!(b[&Action::Palette].label(os), "⌃⌘J");
        assert!(f.is_empty());
        // Palette on ⌘B, copy username's default: the default comes back and
        // is shown as not active rather than two actions sharing ⌘B.
        before.insert(Action::Palette, chord("Cmd+B"));
        before.insert(Action::CopyUsername, chord("Cmd+J"));
        let (b, f, _) = reset_bindings(os, &before, &BTreeMap::new(), refuse(&d[&Action::Palette]));
        assert_eq!(b, d);
        assert!(f.contains_key(&Action::Palette));
        // A custom chord that wasn't working either: the default, not active.
        before.insert(Action::Palette, chord("Ctrl+Cmd+J"));
        let failed = BTreeMap::from([(Action::Palette, "taken".to_string())]);
        let (b, f, _) = reset_bindings(os, &before, &failed, refuse(&d[&Action::Palette]));
        assert_eq!(b, d);
        assert!(f.contains_key(&Action::Palette));
    }

    #[test]
    fn in_app_chords_leave_app_and_system_staples_alone() {
        let m = defaults(Os::Macos);
        for key in [
            "Cmd+Q",
            "Cmd+W",
            "Cmd+H",
            "Cmd+M",
            "Cmd+Tab",
            "Cmd+Space",
            "Shift+Cmd+Q",
            "Shift+Cmd+3",
            "Shift+Cmd+4",
            "Shift+Cmd+5",
            "Ctrl+Cmd+Q",
            "Ctrl+Cmd+F",
        ] {
            assert_eq!(
                check(Os::Macos, &m, Action::Lock, &chord(key)),
                Err("E_SHORTCUT_RESERVED"),
                "{key}"
            );
        }
        assert_eq!(check(Os::Macos, &m, Action::Lock, &chord("Cmd+K")), Ok(()));
        // ⌘C copies the password by default.
        assert_eq!(check(Os::Macos, &m, Action::CopyPassword, &chord("Cmd+C")), Ok(()));
        // Saved by an older build: back to the default.
        let saved = r#"{"lock": {"ctrl": false, "alt": false, "shift": false, "meta": true, "key": "Q"}}"#;
        assert_eq!(load(Os::Macos, Some(saved)), m);
        let w = defaults(Os::Windows);
        assert_eq!(
            check(Os::Windows, &w, Action::Lock, &chord("Ctrl+Win+D")),
            Err("E_SHORTCUT_RESERVED")
        );
        assert_eq!(
            check(Os::Windows, &w, Action::Lock, &chord("Ctrl+Escape")),
            Err("E_SHORTCUT_RESERVED")
        );
        assert_eq!(
            check(Os::Windows, &w, Action::Lock, &chord("Ctrl+F4")),
            Err("E_SHORTCUT_RESERVED")
        );
    }

    #[test]
    fn in_app_chords_never_take_text_editing_keys() {
        let d = defaults(Os::Windows);
        for key in [
            "Ctrl+Backspace",
            "Ctrl+Delete",
            "Ctrl+Left",
            "Ctrl+Shift+Right",
            "Ctrl+Home",
            "Ctrl+End",
        ] {
            assert_eq!(
                check(Os::Windows, &d, Action::Lock, &chord(key)),
                Err("E_SHORTCUT_EDITING"),
                "{key}"
            );
        }
        assert_eq!(check(Os::Windows, &d, Action::Lock, &chord("Ctrl+F5")), Ok(()));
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
        // Saved chords that clash: one goes back to its default.
        let clash = r#"{
            "find": {"ctrl": false, "alt": false, "shift": true, "meta": true, "key": "J"},
            "lock": {"ctrl": false, "alt": false, "shift": true, "meta": true, "key": "J"}
        }"#;
        let b = load(os, Some(clash));
        assert_ne!(b[&Action::Find], b[&Action::Lock]);
    }
}
