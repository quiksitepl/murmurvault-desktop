//! The auto-type engine (plan Q12): the global chord types a matching
//! login's `{USERNAME}{TAB}{PASSWORD}{ENTER}` into the field it was pressed
//! in, and Enter in the palette types the chosen entry into the app the
//! palette was opened over.
//!
//! The chord:
//! 1. takes the single-flight slot (`BUSY` otherwise) and captures the
//!    focused app, window, field and window title on the hotkey thread,
//!    before anything else (logging, the palette) can move focus;
//! 2. on a worker, matches every unlocked vault's index (locked vaults are
//!    skipped, never unlocked) against what the target shows ([`Matching`]):
//!    outside a browser, the window title (a login's name or its URL's
//!    registrable domain); in a known browser, the page's address read
//!    through accessibility (the login's registrable domain must be the
//!    page's), never the title, which the page sets itself. A browser page
//!    whose address can't be read falls back to the title, confirmed in the
//!    picker;
//! 3. one match: types it. Two or more, or any match that must be
//!    confirmed: the palette opens as a picker of those entries near the
//!    cursor, holding the capture and the slot until it closes. None: the
//!    palette opens with the title (in a browser, the page's domain) as its
//!    query.
//!    Nothing unlocked: the palette asks for an unlock (passphrase, passkey,
//!    Touch ID / Windows Hello), holding the capture and the slot; once a
//!    vault unlocks there, the target is matched again
//!    ([`Matching::after_unlock`]) and the run goes on as above
//!    ([`resume`]). Signed out: the palette says so.
//! 4. a match made for a site is typed after the palette closed (after an
//!    unlock, or chosen in the picker) only while the page is still on
//!    that site ([`still_on_site`]).
//!
//! Values are read under the locks for the unlock the entry was matched
//! under (`entries::login_credentials`), typed with the M0 safety model
//! (`murmurvault_input::autotype`: focus checked before every key, Secure
//! Input, UIPI, modifiers released, a Tab may move focus once) and wiped
//! when the run ends. A lock of that vault (idle, screen lock, sign-out)
//! stops the run before its next key. Every failure is shown in the
//! palette, with how many keys had already been sent: never a silent
//! partial type. The values never reach a webview (plan Q10).

use std::time::Duration;

use murmurvault_client::types::VaultRef;
use murmurvault_input::autotype::{self, AutoTypeError, FlightGuard, Options, SingleFlight, Step, Target};
use murmurvault_input::focus::Frontmost;
use murmurvault_vault::index::{self, Tier};
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};
use zeroize::Zeroizing;

use crate::account::CommandError;
use crate::entries::Typed;
use crate::vaults::Vaults;
use crate::AppState;

/// How long a run started from the palette waits for the app it hands
/// focus back to.
const FOCUS_BACK: Duration = Duration::from_millis(1500);
/// A palette run whose capture just built the app's accessibility tree
/// (macOS, Chromium/Electron) captures once more after this.
const TREE_RETRY: Duration = Duration::from_millis(400);

/// One entry auto-type may type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub vault: VaultRef,
    /// The unlock it was matched under: typed only under that unlock.
    pub unlock: u64,
    pub id: u64,
    pub revision: String,
    pub tier: Tier,
}

/// What the palette shows when auto-type can't go on: an error code
/// (`AutoTypeError`'s, or a command's), the abort reason and how many keys
/// had already been sent. Never the Secure Input pid: it names the wrong
/// app at times (docs/m0-report.md), so the UI never names one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub code: String,
    pub reason: Option<String>,
    pub events_posted: Option<u64>,
}

impl Notice {
    pub fn code(code: &str) -> Self {
        Self {
            code: code.into(),
            reason: None,
            events_posted: None,
        }
    }
}

impl From<&AutoTypeError> for Notice {
    fn from(e: &AutoTypeError) -> Self {
        let v = serde_json::to_value(e).unwrap_or_default();
        Self {
            code: v["code"].as_str().unwrap_or("UNKNOWN").into(),
            reason: v.get("reason").and_then(|r| r.as_str()).map(Into::into),
            events_posted: v.get("events_posted").and_then(serde_json::Value::as_u64),
        }
    }
}

impl From<CommandError> for Notice {
    fn from(e: CommandError) -> Self {
        Self::code(e.code)
    }
}

/// What the logins are matched against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matching {
    /// Not a known browser: the window title.
    Title,
    /// A browser on an http(s) page: the page's registrable domain only.
    /// The title is ignored: the page sets it, and a phishing page can call
    /// itself "github.com — Sign in".
    Site(Zeroizing<String>),
    /// A browser whose page address could not be read (the address bar has
    /// the focus, an `about:` page, no accessibility answer): the title,
    /// but nothing is typed without the person choosing it in the picker.
    TitleConfirmed,
}

impl Matching {
    /// `browser`: the target is a known browser; `url`: the address of the
    /// page that holds the field, when it could be read.
    pub fn of(browser: bool, url: Option<&str>) -> Self {
        if !browser {
            return Self::Title;
        }
        match url.and_then(web_domain) {
            Some(domain) => Self::Site(domain),
            None => Self::TitleConfirmed,
        }
    }

    /// Every match goes through the picker, even a single one.
    pub fn confirm(&self) -> bool {
        matches!(self, Self::TitleConfirmed)
    }

    /// The site matches were made for, checked again before typing once
    /// the palette has handed focus back ([`still_on_site`]).
    fn site(&self) -> Option<Zeroizing<String>> {
        match self {
            Self::Site(domain) => Some(domain.clone()),
            Self::Title | Self::TitleConfirmed => None,
        }
    }

    /// After an unlock in the palette: what the page shows now, with two
    /// exceptions. A site read at the chord stands when no site can be
    /// read now (Windows reads it through the focused element, which is
    /// the palette's while it is in front); it is checked again before
    /// typing, once the page has the focus back. And a target seen as a
    /// browser at the chord never drops to plain title matching. Another
    /// site read now wins: the page may have changed during the unlock.
    pub fn after_unlock(at_chord: &Self, now: Self) -> Self {
        match (at_chord, now) {
            (Self::Site(domain), Self::TitleConfirmed | Self::Title) => Self::Site(domain.clone()),
            (Self::TitleConfirmed, Self::Title) => Self::TitleConfirmed,
            (_, now) => now,
        }
    }

    /// The search the palette opens with when nothing matches.
    fn query(&self, title: Option<&str>) -> Option<String> {
        match self {
            Self::Site(domain) => Some(domain.to_string()),
            Self::Title | Self::TitleConfirmed => title.map(str::to_string),
        }
    }
}

/// The registrable domain of an `http:` or `https:` address (any case),
/// also inside a `blob:` address (`blob:https://site/…` has that site's
/// origin). Any other scheme (`about:`, `file:`, `chrome:`, `data:`) or an
/// address without a host has none: those pages are not a site a login
/// belongs to.
fn web_domain(url: &str) -> Option<Zeroizing<String>> {
    let url = url.trim();
    let url = match url.get(..5) {
        Some(blob) if blob.eq_ignore_ascii_case("blob:") => &url[5..],
        _ => url,
    };
    let (scheme, _) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let host = index::host_of(url)?;
    let domain = index::registrable_domain(host.expose())?;
    Some(Zeroizing::new(domain.expose().to_string()))
}

/// What the chord does once the target is matched.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing unlocked: the palette asks for an unlock first.
    Unlock,
    /// No match: the palette, with [`Matching::query`] as its query.
    Search,
    Type(Candidate),
    Pick(Vec<Candidate>),
    /// Matches that must be chosen in the picker, even a single one: the
    /// page's address could not be read ([`Matching::TitleConfirmed`]).
    Confirm(Vec<Candidate>),
}

/// `confirm`: never type without the picker ([`Matching::confirm`]).
pub fn decide(any_unlocked: bool, mut candidates: Vec<Candidate>, confirm: bool) -> Decision {
    match candidates.len() {
        _ if !any_unlocked => Decision::Unlock,
        0 => Decision::Search,
        _ if confirm => Decision::Confirm(candidates),
        1 => Decision::Type(candidates.remove(0)),
        _ => Decision::Pick(candidates),
    }
}

/// The notice the picker shows for matches that must be confirmed.
const URL_UNKNOWN: &str = "URL_UNKNOWN";
/// The page is no longer on the site a login was matched for.
const PAGE_CHANGED: &str = "PAGE_CHANGED";

/// Logins of every unlocked vault matching the target (`matching`, and
/// `title` for the title modes), with whether anything is unlocked. `None`
/// when signed out.
fn candidates(vaults: &Vaults, matching: &Matching, title: Option<&str>) -> Option<(bool, Vec<Candidate>)> {
    let folded = murmurvault_core::record::SecretString::new(index::fold(title.unwrap_or_default()));
    let matches = |i: &index::Item| match matching {
        Matching::Site(domain) => i.matches_site(domain),
        Matching::Title | Matching::TitleConfirmed => i.matches_title(folded.expose()),
    };
    crate::unlock::decrypted_read(vaults, |keyring| {
        let refs = keyring.unlocked();
        let mut found = Vec::new();
        for r in &refs {
            let Some(unlock) = keyring.unlock_of(*r) else {
                continue;
            };
            keyring.with_index(*r, |idx| {
                found.extend(idx.items.iter().filter(|i| matches(i)).map(|i| Candidate {
                    vault: *r,
                    unlock,
                    id: i.id,
                    revision: i.revision.clone(),
                    tier: i.tier,
                }));
            });
        }
        (!refs.is_empty(), found)
    })
}

/// The chord fired. Runs on the hotkey (main) thread: the slot and the
/// capture come first, `announce` (log, event) after.
///
/// Over the palette the chord would capture the palette itself, so instead:
/// over the picker or an unlock it waits for, it brings the palette to the
/// front (or, while an OS unlock prompt is up, does nothing); over a search or a
/// notice ("press the shortcut again") it closes the palette, waits for
/// focus to be back in the app it was opened over and captures there.
/// While a run is typing a second press does nothing: opening the palette
/// would take focus and stop the run halfway.
pub fn on_hotkey<R: Runtime>(app: &AppHandle<R>, announce: impl FnOnce()) {
    let flight = app.state::<AppState>().autotype_flight.clone();
    let worker = match crate::palette::chord_pressed(app) {
        ChordOver::Held => return announce(),
        ChordOver::Palette(None) => {
            announce();
            return crate::palette::open_notice(app, Notice::code("OWN_WINDOW"));
        }
        ChordOver::Palette(Some(previous)) => {
            let Some(slot) = flight.try_begin() else {
                return announce();
            };
            announce();
            let handle = app.clone();
            std::thread::Builder::new()
                .name("autotype".into())
                .spawn(move || chord(&handle, slot, capture_back(previous)))
        }
        ChordOver::Nothing => {
            let Some((slot, captured)) = begin(&flight, autotype::capture_target, announce) else {
                return;
            };
            let handle = app.clone();
            std::thread::Builder::new()
                .name("autotype".into())
                .spawn(move || chord(&handle, slot, captured))
        }
    };
    if worker.is_err() {
        crate::palette::open_notice(app, Notice::code("SPAWN_FAILED"));
    }
}

/// What the chord found the palette doing.
pub enum ChordOver {
    /// Closed: capture the focused field as usual.
    Nothing,
    /// Auto-type's picker, or the palette asking for an unlock with a
    /// capture held: brought to the front, nothing else.
    Held,
    /// A search or a notice, now closed: the app it was opened over (none:
    /// opened over MurmurVault itself, nothing to capture).
    Palette(Option<Frontmost>),
}

/// The chord's order, kept free of Tauri and OS calls for tests: the slot,
/// then the capture, and only then `announce` (the log write and the event
/// can block long enough for the person to switch windows). Busy: nothing
/// is captured.
fn begin<T>(flight: &SingleFlight, capture: impl FnOnce() -> T, announce: impl FnOnce()) -> Option<(FlightGuard, T)> {
    let Some(slot) = flight.try_begin() else {
        announce();
        return None;
    };
    let captured = capture();
    announce();
    Some((slot, captured))
}

fn chord<R: Runtime>(app: &AppHandle<R>, slot: FlightGuard, captured: Result<Target, AutoTypeError>) {
    let target = match captured {
        Ok(t) => t,
        Err(e) => return crate::palette::open_notice(app, Notice::from(&e)),
    };
    if is_own(target.info.pid) {
        return crate::palette::open_notice(app, Notice::code("OWN_WINDOW"));
    }
    let Some(vaults) = app.try_state::<Vaults>() else {
        return crate::palette::open_notice(app, Notice::code("E_LOCKED"));
    };
    // Read here, on the worker: it asks the app over accessibility.
    let matching = {
        let page = target.page_now();
        Matching::of(page.browser, page.url.as_deref().map(String::as_str))
    };
    let Some((any, found)) = candidates(&vaults, &matching, target.title()) else {
        // Signed out (or the screen is locked): the palette says so.
        return crate::palette::open_with(app, None);
    };
    match decide(any, found, matching.confirm()) {
        Decision::Unlock => crate::palette::open_unlock(app, Waiting { target, slot, matching }),
        // The title stays in Rust and the palette's own webview.
        Decision::Search => crate::palette::open_search(app, matching.query(target.title()), Notice::code("NO_MATCH")),
        Decision::Type(c) => {
            if let Err(n) = type_candidate(&vaults, &target, &c, Options::default(), Kinds::Logins) {
                crate::palette::open_notice(app, n);
            }
        }
        Decision::Pick(cs) => crate::palette::open_picker(app, Picker::new(target, slot, cs, matching.site()), None),
        Decision::Confirm(cs) => crate::palette::open_picker(
            app,
            Picker::new(target, slot, cs, None),
            Some(Notice::code(URL_UNKNOWN)),
        ),
    }
}

/// The capture and the single-flight slot, held while the palette asks for
/// an unlock (nothing was unlocked when the chord was pressed); dropped
/// (slot freed) when it closes. Once a vault unlocks there, [`resume`]
/// matches the target again and goes on as the chord does.
pub struct Waiting {
    target: Target,
    slot: FlightGuard,
    /// What the chord matched by ([`Matching::after_unlock`]).
    matching: Matching,
}

/// An unlock in the palette succeeded (`palette_resume`). When the palette,
/// still at opening `generation`, holds a chord's capture waiting for it,
/// the run goes on as the chord's: one match is typed, several are offered
/// in the picker, none opens the search ([`Matching::query`]).
///
/// The captured window's title and page are read again for this: an
/// unlock may take a while, and the page may have changed meanwhile. The palette's focus is
/// waited for first (an OS prompt just had it): only a palette in front
/// hands focus back to the captured app, and the typing waits for that
/// app's field to be in front again ([`type_picked`]). Still nothing
/// unlocked (a lock overtook the unlock): it keeps waiting. The capture is
/// out of the palette while this decides; a palette closed or reopened
/// meanwhile drops it (and frees the slot).
pub async fn resume<R: Runtime>(app: &AppHandle<R>, generation: u64) {
    let Some(waiting) = crate::palette::take_waiting(app, generation) else {
        return;
    };
    let handle = app.clone();
    let decided = tauri::async_runtime::spawn_blocking(move || {
        crate::palette::wait_for_focus(&handle, generation);
        let title = waiting.target.title_now();
        let title = title.as_deref().map(String::as_str);
        let now = {
            let page = waiting.target.page_now();
            Matching::of(page.browser, page.url.as_deref().map(String::as_str))
        };
        let matching = Matching::after_unlock(&waiting.matching, now);
        let found = handle
            .try_state::<Vaults>()
            .and_then(|vaults| candidates(&vaults, &matching, title));
        let decision = match found {
            Some((any, found)) => decide(any, found, matching.confirm()),
            None => Decision::Unlock,
        };
        (waiting, matching.query(title), matching.site(), decision)
    })
    .await;
    let Ok((waiting, query, site, decision)) = decided else {
        return;
    };
    match decision {
        Decision::Unlock => crate::palette::put_back(app, generation, waiting),
        Decision::Search => crate::palette::search_as(app, generation, query, Notice::code("NO_MATCH")),
        Decision::Type(c) => {
            // Closed or reopened meanwhile: nothing is typed.
            if !crate::palette::close_as(app, generation, true) {
                return;
            }
            let handle = app.clone();
            let spawned = std::thread::Builder::new().name("autotype".into()).spawn(move || {
                let Waiting {
                    target, slot: _slot, ..
                } = waiting;
                if let Err(n) = type_picked(&handle, &target, &c, site.as_deref().map(String::as_str)) {
                    crate::palette::open_notice(&handle, n);
                }
            });
            if spawned.is_err() {
                crate::palette::open_notice(app, Notice::code("SPAWN_FAILED"));
            }
        }
        Decision::Pick(cs) => {
            let picker = Picker::new(waiting.target, waiting.slot, cs, site);
            crate::palette::picker_as(app, generation, picker, None);
        }
        Decision::Confirm(cs) => {
            let picker = Picker::new(waiting.target, waiting.slot, cs, None);
            crate::palette::picker_as(app, generation, picker, Some(Notice::code(URL_UNKNOWN)));
        }
    }
}

fn is_own(pid: i32) -> bool {
    i64::from(pid) == i64::from(std::process::id())
}

/// The capture and the single-flight slot, held while the palette offers
/// several matches; dropped (slot freed) when it closes.
pub struct Picker {
    target: Target,
    _slot: FlightGuard,
    candidates: Vec<Candidate>,
    /// The site the candidates were matched for: the page must still be
    /// on it when the chosen one is typed.
    site: Option<Zeroizing<String>>,
}

impl Picker {
    pub fn new(target: Target, slot: FlightGuard, candidates: Vec<Candidate>, site: Option<Zeroizing<String>>) -> Self {
        Self {
            target,
            _slot: slot,
            candidates,
            site,
        }
    }

    /// The entries offered, as (vault, id).
    pub fn offered(&self) -> Vec<(VaultRef, u64)> {
        self.candidates.iter().map(|c| (c.vault, c.id)).collect()
    }

    pub fn offers(&self, vault: VaultRef, id: u64) -> bool {
        self.candidates.iter().any(|c| c.vault == vault && c.id == id)
    }

    fn candidate(&self, vault: VaultRef, id: u64) -> Option<&Candidate> {
        self.candidates.iter().find(|c| c.vault == vault && c.id == id)
    }
}

/// Which entries a run may type.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kinds {
    /// The chord and the palette: logins only (plan Q12).
    Logins,
    /// In-app V: any type, a login's sequence or another type's value.
    Any,
}

/// Type `{USERNAME}{TAB}{PASSWORD}{ENTER}` of `c` into `target` (with
/// [`Kinds::Any`], another type's one-line value). A top entry types what
/// its reveal opened (plan Q12: reveal, type, zero): unrevealed it answers
/// `E_TOP_SECRET`, and once typed its revealed values are dropped.
fn type_candidate(
    vaults: &Vaults,
    target: &Target,
    c: &Candidate,
    options: Options,
    kinds: Kinds,
) -> Result<autotype::Report, Notice> {
    let typed = crate::entries::typed_values(vaults, c.vault, c.id, &c.revision, c.unlock)?;
    let steps = match &typed {
        Typed::Login(username, password) => sequence(username.expose(), password.expose())?,
        // In-app V on another type: its value, no Enter.
        Typed::Value(value) if kinds == Kinds::Any => vec![Step::Text(value.expose())],
        Typed::Value(_) => return Err(Notice::code("E_VALIDATION")),
    };
    // A top entry stops too once its reveal ends (window over, Hide).
    let still_unlocked = || {
        vaults.keyring.unlocked_at(c.vault, c.unlock)
            && (c.tier != Tier::Top || crate::top::still_revealed(c.vault, c.unlock, c.id, &c.revision))
    };
    let report = autotype::type_sequence(target, &steps, options, &still_unlocked);
    drop(steps);
    drop(typed);
    // Once any key went out, a top entry's revealed values go (reveal,
    // type, zero). A run refused before the first key (permission, Secure
    // Input, no target) keeps them for the next try.
    let posted = match &report {
        Ok(r) => r.events_posted,
        Err(
            autotype::AutoTypeError::Aborted { events_posted, .. }
            | autotype::AutoTypeError::Injection { events_posted },
        ) => *events_posted,
        Err(_) => 0,
    };
    if posted > 0 {
        crate::top::forget(c.vault, c.id);
    }
    let report = report.map_err(|e| Notice::from(&e))?;
    vaults.keyring.touch(c.vault);
    Ok(report)
}

/// `{USERNAME}{TAB}{PASSWORD}{ENTER}`. No password: nothing is typed (Enter
/// would submit the form without one). No username: the password goes into
/// the field the chord was pressed in (a password-only step of a sign-in;
/// in a browser's own password field Secure Input is already on, so the run
/// stops before the first key and copy is the way there).
fn sequence<'a>(username: &'a str, password: &'a str) -> Result<Vec<Step<'a>>, Notice> {
    if password.is_empty() {
        return Err(Notice::code("E_NOTHING_TO_TYPE"));
    }
    let mut steps = Vec::with_capacity(4);
    if !username.is_empty() {
        steps.extend([Step::Text(username), Step::Tab]);
    }
    steps.extend([Step::Text(password), Step::Enter]);
    Ok(steps)
}

/// What Enter in the palette types into.
pub enum PaletteRun {
    /// The picker: the chord's capture.
    Picked(Picker),
    /// A search the palette shows while it holds a chord's capture waiting
    /// for an unlock: the chosen entry goes into that capture.
    Captured(Waiting),
    /// A plain search: the app the palette was opened over, captured once
    /// focus is back there.
    Over(Frontmost),
}

/// Enter in the palette, after it closed and handed focus back: type entry
/// `c` on a worker.
pub fn from_palette<R: Runtime>(app: &AppHandle<R>, run: PaletteRun, c: Candidate) {
    let flight = app.state::<AppState>().autotype_flight.clone();
    let handle = app.clone();
    let spawned = std::thread::Builder::new().name("autotype".into()).spawn(move || {
        let result = match run {
            PaletteRun::Picked(picker) => match picker.candidate(c.vault, c.id) {
                // Typed as matched, under the unlock it was matched under.
                Some(matched) => {
                    let site = picker.site.as_deref().map(String::as_str);
                    type_picked(&handle, &picker.target, matched, site)
                }
                None => Err(Notice::code("E_VALIDATION")),
            },
            // Chosen in a search: by the person, not by a match.
            PaletteRun::Captured(Waiting {
                target, slot: _slot, ..
            }) => type_picked(&handle, &target, &c, None),
            PaletteRun::Over(previous) => match flight.try_begin() {
                None => Err(Notice::from(&AutoTypeError::Busy)),
                Some(_slot) => type_over(&handle, previous, &c),
            },
        };
        if let Err(n) = result {
            crate::palette::open_notice(&handle, n);
        }
    });
    if spawned.is_err() {
        crate::palette::open_notice(app, Notice::code("SPAWN_FAILED"));
    }
}

/// Type `c` into `target` once the palette has handed focus back. `site`:
/// `c` was matched for that site; the page must still be on it.
fn type_picked<R: Runtime>(
    app: &AppHandle<R>,
    target: &Target,
    c: &Candidate,
    site: Option<&str>,
) -> Result<(), Notice> {
    let vaults = app.try_state::<Vaults>().ok_or_else(|| Notice::code("E_LOCKED"))?;
    if let Some(site) = site {
        still_on_site(target, site)?;
    }
    let options = Options {
        focus_wait: FOCUS_BACK,
        ..Options::default()
    };
    type_candidate(&vaults, target, c, options, Kinds::Logins).map(|_| ())
}

/// The captured browser's page is still on `site`, read once the app is in
/// front again (up to [`FOCUS_BACK`]; Windows reads the page through the
/// focused element). The picker or an unlock may have been open a while,
/// and on Windows the captured window stays the same across navigations.
/// Another site, or no readable address in time (the app never came back
/// to the front, or its page can't be read): `PAGE_CHANGED`, nothing
/// typed. Typing still checks the field before every key.
fn still_on_site(target: &Target, site: &str) -> Result<(), Notice> {
    let start = std::time::Instant::now();
    loop {
        if murmurvault_input::focus::frontmost().is_some_and(|f| f.pid == target.info.pid) {
            let page = target.page_now();
            match Matching::of(page.browser, page.url.as_deref().map(String::as_str)) {
                Matching::Site(now) if now.as_str() == site => return Ok(()),
                Matching::Site(_) => return Err(Notice::code(PAGE_CHANGED)),
                Matching::Title | Matching::TitleConfirmed => {}
            }
        }
        if start.elapsed() >= FOCUS_BACK {
            return Err(Notice::code(PAGE_CHANGED));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait for `previous` to be in front again, capture its focused field and
/// type there. A capture that just built the app's accessibility tree is
/// taken once more after a short wait: unlike the chord, there is no
/// "field the hotkey was pressed in" to lose, only the field focus came
/// back to, and the second capture must still be stable on its own.
fn type_over<R: Runtime>(app: &AppHandle<R>, previous: Frontmost, c: &Candidate) -> Result<(), Notice> {
    let vaults = app.try_state::<Vaults>().ok_or_else(|| Notice::code("E_LOCKED"))?;
    let target = capture_back(previous).map_err(|e| Notice::from(&e))?;
    type_candidate(&vaults, &target, c, Options::default(), Kinds::Logins).map(|_| ())
}

/// Wait (up to [`FOCUS_BACK`]) for `previous` to be in front again after
/// the palette closed, then capture its focused field there.
fn capture_back(previous: Frontmost) -> Result<Target, AutoTypeError> {
    capture_when(|pid| pid == previous.pid)
}

/// Wait (up to [`FOCUS_BACK`]) for an app `wanted` accepts to be in front,
/// then capture its focused field. A capture that just built the app's
/// accessibility tree is taken once more after a short wait: there is no
/// "field the hotkey was pressed in" to lose here, only the field focus
/// came back to, and the second capture must still be stable on its own.
fn capture_when(wanted: impl Fn(i32) -> bool) -> Result<Target, AutoTypeError> {
    let moved = || AutoTypeError::Aborted {
        reason: autotype::AbortReason::ForegroundChanged,
        events_posted: 0,
    };
    let start = std::time::Instant::now();
    while !murmurvault_input::focus::frontmost().is_some_and(|f| wanted(f.pid)) {
        if start.elapsed() >= FOCUS_BACK {
            return Err(moved());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let target = match autotype::capture_target() {
        Err(AutoTypeError::AccessibilityNotReady) => {
            std::thread::sleep(TREE_RETRY);
            autotype::capture_target()
        }
        other => other,
    }?;
    if !wanted(target.info.pid) {
        return Err(moved());
    }
    Ok(target)
}

/// In-app V (plan Q9): type the selected entry into the window that was in
/// front before MurmurVault. The main window steps aside (macOS hides the
/// app, so the system activates the previous one; Windows minimises the
/// window, which activates the next one down), then the first other app to
/// come to the front is captured and typed into. Failures open the palette
/// with a notice, as for the chord.
pub fn from_main<R: Runtime>(app: &AppHandle<R>, c: Candidate) -> Result<(), CommandError> {
    let flight = app.state::<AppState>().autotype_flight.clone();
    let slot = flight.try_begin().ok_or(CommandError {
        code: "E_AUTOTYPE_BUSY",
        status: 0,
        message: None,
    })?;
    step_aside(app);
    let handle = app.clone();
    let spawned = std::thread::Builder::new().name("autotype".into()).spawn(move || {
        let _slot = slot;
        let result = (|| {
            let vaults = handle.try_state::<Vaults>().ok_or_else(|| Notice::code("E_LOCKED"))?;
            let target = capture_when(|pid| !is_own(pid)).map_err(|e| Notice::from(&e))?;
            type_candidate(&vaults, &target, &c, Options::default(), Kinds::Any).map(|_| ())
        })();
        if let Err(n) = result {
            crate::palette::open_notice(&handle, n);
        }
    });
    if spawned.is_err() {
        crate::palette::open_notice(app, Notice::code("SPAWN_FAILED"));
    }
    Ok(())
}

fn step_aside<R: Runtime>(app: &AppHandle<R>) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.hide();
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.minimize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: u64) -> Candidate {
        Candidate {
            vault: VaultRef::private(1),
            unlock: 1,
            id,
            revision: "r".into(),
            tier: Tier::Soft,
        }
    }

    #[test]
    fn one_match_types_several_pick_none_searches() {
        assert_eq!(decide(false, vec![c(1)], false), Decision::Unlock, "nothing unlocked");
        assert_eq!(decide(true, vec![], false), Decision::Search);
        assert_eq!(decide(true, vec![c(1)], false), Decision::Type(c(1)));
        assert_eq!(decide(true, vec![c(1), c(2)], false), Decision::Pick(vec![c(1), c(2)]));
    }

    #[test]
    fn matches_that_need_confirming_are_never_typed_directly() {
        assert_eq!(decide(false, vec![c(1)], true), Decision::Unlock);
        assert_eq!(decide(true, vec![], true), Decision::Search);
        assert_eq!(decide(true, vec![c(1)], true), Decision::Confirm(vec![c(1)]));
        assert_eq!(
            decide(true, vec![c(1), c(2)], true),
            Decision::Confirm(vec![c(1), c(2)])
        );
    }

    fn site(domain: &str) -> Matching {
        Matching::Site(Zeroizing::new(domain.into()))
    }

    #[test]
    fn browsers_match_by_page_address_other_apps_by_title() {
        // Not a browser: the title, whatever the address.
        assert_eq!(Matching::of(false, None), Matching::Title);
        assert_eq!(Matching::of(false, Some("https://github.com/")), Matching::Title);
        // A browser on a web page: its registrable domain.
        assert_eq!(Matching::of(true, Some("https://github.com/login")), site("github.com"));
        assert_eq!(
            Matching::of(true, Some("HTTP://Accounts.Google.com:8443/x?y#z")),
            site("google.com")
        );
        assert_eq!(Matching::of(true, Some("http://localhost:3000/")), site("localhost"));
        // A blob page has its creator's origin.
        assert_eq!(
            Matching::of(true, Some("blob:https://evil.example/1234")),
            site("evil.example")
        );
        assert_eq!(
            Matching::of(true, Some("BLOB:https://github.com/1")),
            site("github.com")
        );
        assert_eq!(Matching::of(true, Some("https://192.168.1.1/")), site("192.168.1.1"));
        assert_eq!(
            Matching::of(true, Some("https://github.com@evil.example/")),
            site("evil.example"),
            "userinfo is not the host"
        );
        // A browser without a readable web address: the title, confirmed.
        for url in [
            None,
            Some(""),
            Some("about:blank"),
            Some("chrome://settings"),
            Some("file:///Users/me/login.html"),
            Some("blob:null/1234"),
            Some("blob:blob:https://github.com/1234"),
            Some("data:text/html,github.com"),
            Some("view-source:https://github.com/"),
            Some("javascript://github.com"),
            Some("https://"),
            Some("github.com"),
        ] {
            assert_eq!(Matching::of(true, url), Matching::TitleConfirmed, "{url:?}");
        }
        assert!(Matching::TitleConfirmed.confirm());
        assert!(!Matching::Title.confirm());
        assert!(!site("github.com").confirm());
    }

    #[test]
    fn after_an_unlock_the_page_read_now_wins_unless_its_address_is_unreadable() {
        // Windows: the palette has the focus, so the address can't be read
        // now; the chord's site stands (and is checked before typing).
        assert_eq!(
            Matching::after_unlock(&site("github.com"), Matching::TitleConfirmed),
            site("github.com")
        );
        // The page moved to another site during the unlock.
        assert_eq!(
            Matching::after_unlock(&site("github.com"), site("evil.example")),
            site("evil.example")
        );
        // Nothing becomes a site unless a site is read now (and checked
        // again before typing).
        assert_eq!(
            Matching::after_unlock(&Matching::TitleConfirmed, Matching::TitleConfirmed),
            Matching::TitleConfirmed
        );
        assert_eq!(
            Matching::after_unlock(&Matching::Title, site("github.com")),
            site("github.com")
        );
        assert_eq!(
            Matching::after_unlock(&Matching::TitleConfirmed, site("github.com")),
            site("github.com")
        );
        // Seen as a browser at the chord: never plain title matching later.
        assert_eq!(
            Matching::after_unlock(&site("github.com"), Matching::Title),
            site("github.com")
        );
        assert_eq!(
            Matching::after_unlock(&Matching::TitleConfirmed, Matching::Title),
            Matching::TitleConfirmed
        );
        assert_eq!(
            Matching::after_unlock(&Matching::Title, Matching::Title),
            Matching::Title
        );
        assert_eq!(
            Matching::after_unlock(&Matching::Title, Matching::TitleConfirmed),
            Matching::TitleConfirmed
        );
        assert_eq!(
            site("github.com").site().as_deref().map(String::as_str),
            Some("github.com")
        );
        assert_eq!(Matching::TitleConfirmed.site(), None);
        assert_eq!(Matching::Title.site(), None);
    }

    #[test]
    fn a_search_in_a_browser_starts_from_the_page_domain_not_the_title() {
        let title = Some("github.com — Sign in");
        assert_eq!(site("evil.example").query(title).as_deref(), Some("evil.example"));
        assert_eq!(Matching::Title.query(title).as_deref(), title);
        assert_eq!(Matching::TitleConfirmed.query(title).as_deref(), title);
        assert_eq!(Matching::Title.query(None), None);
    }

    #[test]
    fn the_chord_captures_before_announcing_and_not_when_busy() {
        let log = std::cell::RefCell::new(Vec::new());
        let flight = SingleFlight::default();
        let (slot, captured) = begin(
            &flight,
            || {
                log.borrow_mut().push("capture");
                7
            },
            || log.borrow_mut().push("announce"),
        )
        .unwrap();
        assert_eq!(captured, 7);
        assert_eq!(*log.borrow(), ["capture", "announce"]);
        // A second press while the first run holds the slot.
        log.borrow_mut().clear();
        let busy = begin(
            &flight,
            || log.borrow_mut().push("capture"),
            || log.borrow_mut().push("announce"),
        );
        assert!(busy.is_none());
        assert_eq!(*log.borrow(), ["announce"]);
        drop(slot);
        assert!(flight.try_begin().is_some(), "the slot is freed with the run");
    }

    #[test]
    fn empty_fields_are_never_typed_blindly() {
        assert_eq!(
            sequence("me", "pw").unwrap(),
            [Step::Text("me"), Step::Tab, Step::Text("pw"), Step::Enter]
        );
        assert_eq!(sequence("", "pw").unwrap(), [Step::Text("pw"), Step::Enter]);
        assert_eq!(sequence("me", ""), Err(Notice::code("E_NOTHING_TO_TYPE")));
    }

    #[test]
    fn notices_carry_codes_and_counts_never_the_secure_input_pid() {
        let n = Notice::from(&AutoTypeError::Aborted {
            reason: autotype::AbortReason::FocusChanged,
            events_posted: 7,
        });
        assert_eq!(
            n,
            Notice {
                code: "ABORTED".into(),
                reason: Some("FOCUS_CHANGED".into()),
                events_posted: Some(7),
            }
        );
        let n = Notice::from(&AutoTypeError::SecureInput { pid: Some(123) });
        assert_eq!(n, Notice::code("SECURE_INPUT"));
        let json = serde_json::to_string(&n).unwrap();
        assert!(!json.contains("123"));
        assert_eq!(Notice::from(&AutoTypeError::Busy), Notice::code("BUSY"));
    }
}
