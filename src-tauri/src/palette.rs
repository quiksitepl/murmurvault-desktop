//! The palette (plan Q17): a separate frameless, always-on-top window that
//! searches every unlocked vault (plan Q11) and copies from the hit without
//! the value passing through any webview (plan Q10).
//!
//! The global palette chord toggles it ([`toggle`]). It opens on the monitor
//! under the cursor, in front of whatever app the person was in, and
//! remembers that app; closing it with Escape, the chord or a copy hands
//! focus back there ([`close`] with `restore`), so the person can paste
//! where they were. Losing focus (a click elsewhere) closes it without
//! moving focus again.
//!
//! Auto-type (`crate::auto_type`) uses it too: as a picker when a window
//! title matches several logins (only those are offered, and Enter types
//! the chosen one into the captured field), with the title as its query
//! when nothing matches, and to say why a run could not go on (a notice).
//! Enter on a plain search types the entry into the app the palette was
//! opened over.
//!
//! The palette's webview gets what the main list shows (entry name, type,
//! tier, vault name), never field values, and forgets it when it closes
//! (`palette-closed`).

use std::sync::Mutex;
use std::time::Duration;

use murmurvault_client::types::VaultRef;
use murmurvault_core::record::SoftRecord;
use murmurvault_input::focus::{self, Frontmost};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, LogicalSize, Manager, PhysicalPosition, Runtime, State};
use zeroize::Zeroizing;

use crate::account::CommandError;
use crate::auto_type::{self, Candidate, ChordOver, Notice, PaletteRun, Picker};
use crate::entries::{self, Copied};
use crate::unlock::{decrypted_read, ItemView};
use crate::vaults::Vaults;

/// The palette window's label (`tauri.conf.json`, `capabilities/palette.json`).
pub const LABEL: &str = "palette";
/// Sent to the palette when it opens: [`View`] (the opening's generation; a
/// query to start with, e.g. a window title from auto-type; whether it is a
/// picker; a notice).
pub const OPENED_EVENT: &str = "palette-opened";
/// Sent to the palette when it closes, `{ generation }`: it drops its query
/// and results.
pub const CLOSED_EVENT: &str = "palette-closed";

/// The window's size in logical pixels (as in `tauri.conf.json`).
const SIZE: (f64, f64) = (640.0, 400.0);
/// Most hits one search returns.
const LIMIT: usize = 200;
/// Longest query searched; anything longer is cut.
const MAX_QUERY_CHARS: usize = 256;

/// The palette's state, kept free of windows for tests.
#[derive(Default)]
struct Inner {
    open: bool,
    /// Bumped on every open and close: work started while the palette was
    /// open (a copy) checks it is still the same opening.
    generation: u64,
    /// The app in front before the palette opened (not ours).
    previous: Option<Frontmost>,
    /// The query it opened with, for a webview that missed `palette-opened`
    /// (auto-type's window title: wiped when replaced).
    query: Option<Zeroizing<String>>,
    /// The palette window has focus, as its `Focused` events say. Kept here
    /// rather than asked of the window: on Windows the focus sits in the
    /// WebView2 child, and the top-level window reports itself unfocused.
    focused: bool,
    /// Why auto-type stopped, shown instead of results.
    notice: Option<Notice>,
    /// Auto-type's capture and matches while it offers several entries.
    picker: Option<Picker>,
}

/// How a close ended: where focus may go back to, and whether the palette
/// was in front (only then may it hand focus on).
#[derive(Debug, PartialEq, Eq)]
struct Closed {
    previous: Option<Frontmost>,
    in_front: bool,
    generation: u64,
}

impl Inner {
    /// Opens it; the generation of this opening.
    fn opened(&mut self, previous: Option<Frontmost>, query: Option<String>) -> u64 {
        self.open = true;
        self.generation += 1;
        self.previous = previous;
        self.query = query.map(Zeroizing::new);
        self.generation
    }

    /// Closes it. `None` when it was not open (a second close does nothing).
    fn closed(&mut self) -> Option<Closed> {
        if !self.open {
            return None;
        }
        self.open = false;
        self.generation += 1;
        self.query = None;
        self.notice = None;
        // The capture goes, and with it auto-type's single-flight slot.
        self.picker = None;
        // A hidden window is not in front, even if its blur event never comes.
        let in_front = std::mem::take(&mut self.focused);
        Some(Closed {
            previous: self.previous.take(),
            in_front,
            generation: self.generation,
        })
    }

    fn view(&self) -> View {
        View {
            generation: self.generation,
            query: self.query.as_deref().cloned(),
            picker: self.picker.is_some(),
            notice: self.notice.clone(),
        }
    }

    /// Still the opening `generation`.
    fn is_open_as(&self, generation: u64) -> bool {
        self.open && self.generation == generation
    }
}

/// Whether the palette is open and where focus goes back to.
#[derive(Default)]
pub struct Palette(Mutex<Inner>);

impl Palette {
    fn slot(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

pub fn init<R: Runtime>(app: &AppHandle<R>) {
    app.manage(Palette::default());
}

/// The palette window gained or lost focus (its `Focused` events). Losing
/// it (a click elsewhere) closes the palette without moving focus again.
pub fn focus_changed<R: Runtime>(app: &AppHandle<R>, focused: bool) {
    let Some(state) = app.try_state::<Palette>() else {
        return;
    };
    state.slot().focused = focused;
    if !focused {
        close(app, false);
    }
}

/// The palette chord: open the palette; when it is open and in front, close
/// it (focus back to the previous app); when it is open but something else
/// took focus without closing it (Windows' foreground lock can refuse
/// `set_focus`), bring it to the front again.
pub fn toggle<R: Runtime>(app: &AppHandle<R>) {
    let (Some(state), Some(window)) = (app.try_state::<Palette>(), app.get_webview_window(LABEL)) else {
        return;
    };
    let (open, focused) = {
        let inner = state.slot();
        (inner.open, inner.focused)
    };
    if !open {
        show(app, None, None, None);
    } else if focused {
        close(app, true);
    } else {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// The auto-type chord was pressed (see `auto_type::on_hotkey`): the picker
/// comes to the front; a search or notice closes, handing focus back.
pub fn chord_pressed<R: Runtime>(app: &AppHandle<R>) -> ChordOver {
    let (Some(state), Some(window)) = (app.try_state::<Palette>(), app.get_webview_window(LABEL)) else {
        return ChordOver::Nothing;
    };
    let (open, focused, picking, previous) = {
        let inner = state.slot();
        (inner.open, inner.focused, inner.picker.is_some(), inner.previous)
    };
    if !open {
        ChordOver::Nothing
    } else if picking {
        let _ = window.show();
        let _ = window.set_focus();
        ChordOver::Picker
    } else if !focused {
        // Left open without focus (no blur came to close it): the chord was
        // pressed in another app, which is captured right away as usual.
        close(app, false);
        ChordOver::Nothing
    } else if previous.is_none() {
        // Opened over MurmurVault itself: nothing to type into; it stays.
        ChordOver::Palette(None)
    } else {
        close(app, true);
        ChordOver::Palette(previous)
    }
}

/// What the palette shows (`palette-opened`, `palette_state`).
#[derive(Debug, Clone, Serialize)]
pub struct View {
    /// The opening it belongs to: the page ignores anything older than
    /// what it has already seen.
    pub generation: u64,
    pub query: Option<String>,
    /// Auto-type offers only its matches; Enter types into its capture.
    pub picker: bool,
    pub notice: Option<Notice>,
}

/// Open the palette with `query` (or empty).
pub fn open_with<R: Runtime>(app: &AppHandle<R>, query: Option<String>) {
    show(app, query, None, None);
}

/// Open the palette to say why auto-type could not go on.
pub fn open_notice<R: Runtime>(app: &AppHandle<R>, notice: Notice) {
    show(app, None, Some(notice), None);
}

/// Open the palette with `query` and a notice above the results (auto-type
/// found no match: the window title as the query).
pub fn open_search<R: Runtime>(app: &AppHandle<R>, query: Option<String>, notice: Notice) {
    show(app, query, Some(notice), None);
}

/// Open the palette as auto-type's picker, near the cursor.
pub fn open_picker<R: Runtime>(app: &AppHandle<R>, picker: Picker) {
    show(app, None, None, Some(picker));
}

/// Show the palette. The app in front is read first, before the palette
/// takes focus; when the palette is already open (a notice over a search)
/// the app it was opened over stays the one focus goes back to.
fn show<R: Runtime>(app: &AppHandle<R>, query: Option<String>, notice: Option<Notice>, picker: Option<Picker>) {
    let (Some(state), Some(window)) = (app.try_state::<Palette>(), app.get_webview_window(LABEL)) else {
        return;
    };
    let frontmost = focus::frontmost().filter(|f| !f.is_own());
    let picking = picker.is_some();
    let (view, generation, _replaced) = {
        let mut inner = state.slot();
        let was_open = inner.open;
        let previous = if was_open { inner.previous } else { frontmost };
        let generation = inner.opened(previous, query);
        inner.notice = notice;
        // An open picker stays through a notice (a palette run that found
        // the slot busy): only closing the palette drops it.
        let replaced = if picker.is_some() || !was_open {
            std::mem::replace(&mut inner.picker, picker)
        } else {
            None
        };
        (inner.view(), generation, replaced)
    };
    if picking {
        place_at_cursor(app, &window);
    } else {
        place_under_cursor(app, &window);
    }
    let _ = window.show();
    let _ = window.set_focus();
    let _ = app.emit_to(LABEL, OPENED_EVENT, view);
    if picking {
        close_unless_focused(app, generation);
    }
}

/// How long a picker may wait for focus. One that never gets it (the OS
/// refused `set_focus`) would never see a blur, and would hold auto-type's
/// capture and slot until clicked: it closes instead.
const PICKER_FOCUS: Duration = Duration::from_millis(1500);

fn close_unless_focused<R: Runtime>(app: &AppHandle<R>, generation: u64) {
    let handle = app.clone();
    let _ = std::thread::Builder::new().name("palette-focus".into()).spawn(move || {
        std::thread::sleep(PICKER_FOCUS);
        let Some(state) = handle.try_state::<Palette>() else {
            return;
        };
        let unfocused = {
            let inner = state.slot();
            inner.is_open_as(generation) && !inner.focused
        };
        if unfocused {
            close(&handle, false);
        }
    });
}

/// Just below and right of the cursor (auto-type's picker), kept on the
/// cursor's monitor.
fn place_at_cursor<R: Runtime>(app: &AppHandle<R>, window: &tauri::WebviewWindow<R>) {
    let Ok(cursor) = app.cursor_position() else {
        return;
    };
    let Ok(Some(monitor)) = app.monitor_from_point(cursor.x, cursor.y) else {
        return;
    };
    let size = LogicalSize::new(SIZE.0, SIZE.1).to_physical::<f64>(monitor.scale_factor());
    let (origin, area) = (monitor.position(), monitor.size());
    let (left, top) = (f64::from(origin.x), f64::from(origin.y));
    let right = left + (f64::from(area.width) - size.width).max(0.0);
    let bottom = top + (f64::from(area.height) - size.height).max(0.0);
    let x = (cursor.x + 8.0).clamp(left, right);
    let y = (cursor.y + 16.0).clamp(top, bottom);
    let _ = window.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
}

/// Centre the window horizontally on the monitor under the cursor, a
/// quarter of the way down (where a launcher is expected).
fn place_under_cursor<R: Runtime>(app: &AppHandle<R>, window: &tauri::WebviewWindow<R>) {
    let Ok(cursor) = app.cursor_position() else {
        return;
    };
    let Ok(Some(monitor)) = app.monitor_from_point(cursor.x, cursor.y) else {
        return;
    };
    let scale = monitor.scale_factor();
    let size = LogicalSize::new(SIZE.0, SIZE.1).to_physical::<f64>(scale);
    let (origin, area) = (monitor.position(), monitor.size());
    let x = f64::from(origin.x) + (f64::from(area.width) - size.width).max(0.0) / 2.0;
    let y = f64::from(origin.y) + (f64::from(area.height) - size.height).max(0.0) / 4.0;
    let _ = window.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
}

/// Close the palette. With `restore`, focus goes back to the app that was
/// in front before it opened (Escape, the chord, a copy), but only while
/// the palette itself is in front: Windows lets only the foreground process
/// hand the foreground on. Without, focus stays wherever the person put it
/// (the palette lost focus).
pub fn close<R: Runtime>(app: &AppHandle<R>, restore: bool) {
    let Some(state) = app.try_state::<Palette>() else {
        return;
    };
    let Some(closed) = state.slot().closed() else {
        return;
    };
    let _ = app.emit_to(
        LABEL,
        CLOSED_EVENT,
        serde_json::json!({ "generation": closed.generation }),
    );
    let handle = app.clone();
    let restore = restore && closed.in_front;
    let previous = closed.previous;
    // On the main thread (AppKit), in this order: the previous app comes
    // back while the palette still has focus, then the palette hides.
    let _ = app.run_on_main_thread(move || {
        let window = handle.get_webview_window(LABEL);
        let restored = restore && previous.is_some_and(|p| p.restore());
        if let Some(window) = window {
            let _ = window.hide();
        }
        // macOS: nothing to go back to and no window of ours on screen: hide
        // the app, so the system activates the app that was in front.
        #[cfg(target_os = "macos")]
        if restore && !restored {
            let main_on_screen = handle
                .get_webview_window("main")
                .is_some_and(|w| w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false));
            if !main_on_screen {
                let _ = handle.hide();
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = restored;
    });
}

/// Whether the palette is open, and what it shows: for a webview that
/// loaded after `palette-opened` was sent.
#[derive(Debug, Serialize)]
pub struct PaletteState {
    pub open: bool,
    #[serde(flatten)]
    pub view: View,
}

#[tauri::command]
pub fn palette_state(palette: State<'_, Palette>) -> PaletteState {
    let inner = palette.slot();
    PaletteState {
        open: inner.open,
        view: inner.view(),
    }
}

/// Where a search stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Standing {
    SignedOut,
    /// Signed in, no vault unlocked: nothing to search.
    Locked,
    Ready,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaletteHit {
    pub vault: VaultRef,
    pub vault_name: String,
    /// The unlock the hit was found under: a copy from it happens only
    /// under that same unlock.
    pub unlock: u64,
    pub item: ItemView,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaletteResults {
    pub standing: Standing,
    pub hits: Vec<PaletteHit>,
}

/// Search every unlocked vault (name, username, URL host; an empty query
/// lists everything, up to the limit). Locked vaults are skipped and never
/// unlocked by a hit.
#[tauri::command]
pub fn palette_search(vaults: State<'_, Vaults>, palette: State<'_, Palette>, query: String) -> PaletteResults {
    let query = clip(&query);
    // The picker offers only auto-type's matches (all of them).
    let offered: Option<Vec<(VaultRef, u64)>> = palette.slot().picker.as_ref().map(Picker::offered);
    let limit = if offered.is_some() { usize::MAX } else { LIMIT };
    let found = decrypted_read(&vaults, |keyring| {
        let unlocked = keyring.unlocked();
        let any = !unlocked.is_empty();
        let hits: Vec<_> = keyring
            .search(&query, limit)
            .into_iter()
            .filter(|(r, item)| offered.as_ref().is_none_or(|o| o.contains(&(*r, item.id))))
            .filter_map(|(r, item)| Some((r, keyring.unlock_of(r)?, item)))
            .collect();
        (any, hits)
    });
    let Some((any, found)) = found else {
        return PaletteResults {
            standing: Standing::SignedOut,
            hits: Vec::new(),
        };
    };
    if !any {
        return PaletteResults {
            standing: Standing::Locked,
            hits: Vec::new(),
        };
    }
    let lists = crate::vaults::lists(&vaults).ok();
    let name_of = |r: VaultRef| {
        lists
            .iter()
            .flat_map(|l| l.vaults.iter().chain(&l.team_vaults))
            .find(|v| v.kind == r.kind && v.id == r.id)
            .map(|v| v.name.clone())
            .unwrap_or_default()
    };
    PaletteResults {
        standing: Standing::Ready,
        hits: found
            .iter()
            .map(|(vault, unlock, item)| PaletteHit {
                vault: *vault,
                vault_name: name_of(*vault),
                unlock: *unlock,
                item: item.into(),
            })
            .collect(),
    }
}

/// The query as searched: at most `MAX_QUERY_CHARS` characters.
fn clip(query: &str) -> String {
    query.chars().take(MAX_QUERY_CHARS).collect()
}

/// What a palette copy takes from the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CopyWhat {
    /// The type's secret: a login's password, an API key's value, the
    /// recovery codes, a secure note's body.
    Secret,
    /// A login's username.
    Username,
}

/// The field `what` names in `record`; `E_VALIDATION` when its type has
/// none (a username of a non-login).
fn pick(record: &SoftRecord, what: CopyWhat) -> Result<&'static str, CommandError> {
    let fields = entries::fields_of(&record.kind);
    let found = match what {
        CopyWhat::Secret => fields.iter().find(|(_, secret)| *secret),
        CopyWhat::Username => fields.iter().find(|(key, _)| *key == "username"),
    };
    found.map(|(key, _)| *key).ok_or(CommandError {
        code: "E_VALIDATION",
        status: 0,
        message: None,
    })
}

/// Copy from a hit as sensitive, the value never in a webview, then close
/// the palette and hand focus back (the person pastes there). The same
/// checks as a copy from the entry view (`entries::copy_field`), bound to
/// the unlock the hit was found under (`PaletteHit::unlock`) and to this
/// opening of the palette: closing it (Escape, a click elsewhere) while
/// the copy waits for the clipboard ends the copy.
#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
pub fn palette_copy<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    palette: State<'_, Palette>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
    what: CopyWhat,
) -> Result<Copied, CommandError> {
    let generation = {
        let inner = palette.slot();
        if !inner.open {
            return Err(CommandError {
                code: crate::clipboard::E_SUPERSEDED,
                status: 0,
                message: None,
            });
        }
        inner.generation
    };
    let wanted = || palette.slot().is_open_as(generation);
    let copied = entries::copy_field(&app, &vaults, vault, id, &revision, unlock, &wanted, |record| {
        pick(record, what)
    })?;
    if wanted() {
        close(&app, true);
    }
    Ok(copied)
}

/// Enter: type the hit's `{USERNAME}{TAB}{PASSWORD}{ENTER}` (plan Q12).
/// The palette closes and hands focus back first; a worker then types into
/// the picker's capture, or captures the field focus came back to in the
/// app the palette was opened over. `E_NO_TARGET` (palette stays open)
/// when it was opened over this app. Failures after the palette closed
/// reopen it with a notice.
#[tauri::command]
pub fn palette_autotype<R: Runtime>(
    app: AppHandle<R>,
    palette: State<'_, Palette>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
) -> Result<(), CommandError> {
    let error = |code| CommandError {
        code,
        status: 0,
        message: None,
    };
    let run = {
        let mut inner = palette.slot();
        if !inner.open {
            return Err(error(crate::clipboard::E_SUPERSEDED));
        }
        match inner.picker.take() {
            Some(picker) if picker.offers(vault, id) => PaletteRun::Picked(picker),
            Some(picker) => {
                inner.picker = Some(picker);
                return Err(error("E_VALIDATION"));
            }
            None => PaletteRun::Over(inner.previous.ok_or(error("E_NO_TARGET"))?),
        }
    };
    close(&app, true);
    let c = Candidate {
        vault,
        unlock,
        id,
        revision,
        // A top row is refused when read (`E_TOP_SECRET`), whatever this says.
        tier: murmurvault_vault::index::Tier::Soft,
    };
    auto_type::from_palette(&app, run, c);
    Ok(())
}

/// Escape: close and hand focus back.
#[tauri::command]
pub fn palette_hide<R: Runtime>(app: AppHandle<R>) {
    close(&app, true);
}

/// "Open MurmurVault" (nothing unlocked, signed out): close and show the
/// main window.
#[tauri::command]
pub fn palette_open_main<R: Runtime>(app: AppHandle<R>) {
    close(&app, false);
    crate::shell::show_main(&app);
}

#[cfg(test)]
mod tests {
    use murmurvault_core::record::{Fields, SecretString};

    use super::*;

    fn record(kind: &str) -> SoftRecord {
        SoftRecord {
            name: SecretString::new("n".into()),
            kind: kind.into(),
            fields: Fields::new(),
        }
    }

    #[test]
    fn copies_the_types_secret_or_a_logins_username() {
        let secret = |kind| pick(&record(kind), CopyWhat::Secret).map_err(|e| e.code);
        assert_eq!(secret("login"), Ok("password"));
        assert_eq!(secret("api_key"), Ok("value"));
        assert_eq!(secret("recovery_codes"), Ok("codes"));
        assert_eq!(secret("secure_note"), Ok("body"));
        assert_eq!(secret("unknown"), Err("E_VALIDATION"));
        let username = |kind| pick(&record(kind), CopyWhat::Username).map_err(|e| e.code);
        assert_eq!(username("login"), Ok("username"));
        assert_eq!(username("api_key"), Err("E_VALIDATION"));
        assert_eq!(username("secure_note"), Err("E_VALIDATION"));
    }

    #[test]
    fn opening_and_closing() {
        let mut inner = Inner::default();
        assert_eq!(inner.closed(), None, "closing a closed palette does nothing");
        // Whatever is in front (often nothing on CI): handed back unchanged.
        let previous = focus::frontmost();
        let first = inner.opened(previous, Some("title".into()));
        assert!(inner.is_open_as(first));
        assert_eq!(inner.view().query.as_deref(), Some("title"));
        assert_eq!(inner.view().generation, first);
        inner.focused = true;
        let closed = inner.closed().unwrap();
        assert_eq!(closed.previous, previous);
        assert!(closed.in_front);
        assert!(!inner.focused, "a closed palette is not in front, blur event or not");
        assert!(closed.generation > first, "the close is newer than the opening");
        assert!(!inner.is_open_as(first), "work of a closed opening stops");
        assert!(inner.query.is_none());
        // Blur after Escape: the second close finds nothing to hand back.
        assert_eq!(inner.closed(), None);
        let second = inner.opened(None, None);
        assert!(!inner.is_open_as(first), "nor does it resume in a later opening");
        assert!(inner.is_open_as(second));
        inner.focused = false;
        let closed = inner.closed().unwrap();
        assert_eq!(closed.previous, None);
        assert!(!closed.in_front, "not in front: focus is not handed on");
    }

    #[test]
    fn queries_are_clipped() {
        assert_eq!(clip("ab"), "ab");
        assert_eq!(clip(&"ą".repeat(300)).chars().count(), MAX_QUERY_CHARS);
    }

    /// The window's page exists and Vite builds it: a missing input would
    /// ship a blank palette.
    #[test]
    fn palette_page_is_built() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let url = conf["app"]["windows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["label"] == LABEL)
            .and_then(|w| w["url"].as_str())
            .unwrap()
            .to_string();
        assert_eq!(url, "palette.html");
        assert!(include_str!("../../palette.html").contains("/src/palette.ts"));
        assert!(include_str!("../../vite.config.ts").contains(r#"resolve(__dirname, "palette.html")"#));
    }

    #[test]
    fn palette_window_matches_the_config() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let window = conf["app"]["windows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["label"] == LABEL)
            .expect("palette window in tauri.conf.json");
        assert_eq!(window["width"].as_f64(), Some(SIZE.0));
        assert_eq!(window["height"].as_f64(), Some(SIZE.1));
        assert_eq!(window["visible"], false);
        assert_eq!(window["decorations"], false);
        assert_eq!(window["alwaysOnTop"], true);
    }
}
