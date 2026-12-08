//! Type text into another app's focused field, KeePass-style.
//!
//! Safety rules (plan Q12):
//! * capture the focused app, window **and** focused control/element when
//!   the hotkey fires; a capture with any of them missing is refused;
//! * while waiting for the hotkey's modifiers to be released, keep checking
//!   that focus has not moved;
//! * immediately before **every** posted key pair, re-check the
//!   app/window/element first (the slow accessibility query), then
//!   Accessibility trust and Secure Input (macOS) and physically held
//!   modifiers, then post at once. The key events are built before the
//!   checks, so nothing slow sits between the last check and the post. Any
//!   change or failed lookup aborts and reports how many pairs had been
//!   posted; the caller's `still_wanted` (the vault is still unlocked) is
//!   checked there too (`Cancelled`);
//! * a `Tab` step is the one key allowed to move focus: after it the same
//!   app and window must stay in front, and the new focused element becomes
//!   the target once it reads the same twice and takes text (see
//!   [`settle_after_tab`] for an element that did not move and for the
//!   reasons a Tab stops the run);
//! * a key pair is atomic: key-up follows key-down immediately with no check
//!   in between, so a check can never leave a key logically held down;
//! * refuse when the OS would silently drop or redirect synthetic input
//!   (macOS Secure Input, Windows UIPI), or when the integrity level cannot
//!   be read;
//! * never touch the clipboard.
//!
//! A run that starts while focus is still on its way back (Enter in the
//! palette, which hands focus back to the captured app) first waits up to
//! `focus_wait` for the captured target to be in front again.
//!
//! Residual races (docs/m0-report.md, decisions for M1): the check and the
//! post are two calls. On macOS events go to the captured pid only
//! (`CGEventPostToPid`), so a focus change can at worst land a key in another
//! field of the same app. On Windows `SendInput` cannot be targeted, so a
//! foreground switch can take at most the one character in flight; apps that
//! draw all their fields in one HWND (XAML, Chromium) hide field switches
//! from the focus check entirely.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
#[path = "autotype/macos.rs"]
mod imp;
#[cfg(windows)]
#[path = "autotype/windows.rs"]
mod imp;
#[cfg(not(any(target_os = "macos", windows)))]
#[path = "autotype/unsupported.rs"]
mod imp;

/// One step of an auto-type sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    /// Literal text, typed as Unicode (layout-independent).
    Text(&'a str),
    /// The Tab key (virtual key, not a character).
    Tab,
    /// The Return / Enter key.
    Enter,
}

/// One posted key press + release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    Char(char),
    Tab,
    Enter,
}

fn events<'a>(steps: &'a [Step<'a>]) -> impl Iterator<Item = Event> + 'a {
    steps.iter().flat_map(|step| -> Box<dyn Iterator<Item = Event> + 'a> {
        match step {
            Step::Text(text) => Box::new(text.chars().map(Event::Char)),
            Step::Tab => Box::new(std::iter::once(Event::Tab)),
            Step::Enter => Box::new(std::iter::once(Event::Enter)),
        }
    })
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// How long to wait for the hotkey's modifiers to be released.
    pub modifier_release_timeout: Duration,
    /// Pause after each key event pair; some apps drop faster input.
    pub key_delay: Duration,
    /// Poll interval while waiting for modifiers, focus to come back, or
    /// focus to settle after a Tab.
    pub poll_interval: Duration,
    /// How long the captured target may take to be in front again before
    /// typing starts (zero: it must already be). For runs started from the
    /// palette, which hands focus back first.
    pub focus_wait: Duration,
    /// After a Tab, how long to give the target app to move its focus
    /// before an unmoved (but stable) focus is accepted as the next field,
    /// where a move can't be seen (see [`settle_after_tab`]).
    pub tab_settle: Duration,
    /// After a Tab, the longest wait for the focus to settle; past it the
    /// run stops (`FOCUS_CHANGED`, `NOT_TEXT_FIELD`, `TAB_IGNORED` or
    /// `FOCUS_LOOKUP_FAILED`).
    pub tab_timeout: Duration,
}

/// Windows: Win11 Notepad (and other XAML/TSF text hosts) can resolve a
/// queued `VK_PACKET` key to a later packet's character when keys arrive
/// faster than it processes them, so text comes out with characters replaced
/// by ones typed after them. Measured on Win11 26300 with a 35-character
/// string: 9/10 runs corrupted at 8 ms per key, 10/10 exact at 25 ms. Win32
/// edits, Edge and Windows Terminal were exact at either speed.
const DEFAULT_KEY_DELAY: Duration = if cfg!(windows) {
    Duration::from_millis(25)
} else {
    Duration::from_millis(8)
};

impl Default for Options {
    fn default() -> Self {
        Self {
            modifier_release_timeout: Duration::from_secs(3),
            key_delay: DEFAULT_KEY_DELAY,
            poll_interval: Duration::from_millis(15),
            focus_wait: Duration::ZERO,
            tab_settle: Duration::from_millis(150),
            tab_timeout: Duration::from_secs(1),
        }
    }
}

/// Why a running sequence stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AbortReason {
    /// Another app or window is in front.
    ForegroundChanged,
    /// Same window, different control/element (a tab, another field).
    FocusChanged,
    /// The focus could not be read; treated as changed.
    FocusLookupFailed,
    /// A modifier went down mid-sequence (keys would become shortcuts).
    ModifiersPressed,
    /// macOS Secure Input turned on.
    SecureInput,
    /// macOS Accessibility trust went away.
    PermissionLost,
    /// The caller no longer wants the keys typed (the vault locked).
    Cancelled,
    /// A Tab moved focus to something that does not take text (a link, a
    /// button): the rest of the sequence would land there.
    NotTextField,
    /// A Tab did not move focus (macOS, where every field is its own
    /// element): the password would go into the same field as the username.
    TabIgnored,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutoTypeError {
    /// macOS: the app lacks the Accessibility permission, so posted events are
    /// silently discarded.
    #[error("accessibility permission missing")]
    NotPermitted,
    /// macOS: Secure Event Input is on (a password field, a terminal with
    /// "Secure Keyboard Entry"). `pid` is only a hint: the session dictionary
    /// has been seen naming the wrong process.
    #[error("secure input is enabled")]
    SecureInput { pid: Option<i32> },
    /// Windows: the target runs at a higher integrity level than us, or its
    /// level cannot be read (elevated and protected processes). UIPI would
    /// drop our SendInput without telling us.
    #[error("target window is elevated or unreadable (UIPI)")]
    Elevated { target_integrity: Option<u32> },
    /// Windows: our own integrity level could not be read.
    #[error("own integrity level unreadable")]
    IntegrityUnknown,
    #[error("no foreground window")]
    NoForeground,
    /// The foreground window has no focused control/element to type into.
    #[error("no focused field")]
    NoFocusedElement,
    /// macOS: this hotkey press just asked the app (Chromium/Electron) to
    /// build its accessibility tree, so the field it was pressed in could not
    /// be identified yet. Nothing was typed; pressing the hotkey again works
    /// once the tree is up.
    #[error("app accessibility not ready; press the hotkey again")]
    AccessibilityNotReady,
    /// Modifiers were still held when the release wait timed out.
    #[error("modifier keys still held")]
    ModifiersHeld,
    /// Another auto-type is already running or scheduled.
    #[error("auto-type already running")]
    Busy,
    /// Stopped by a safety check. `events_posted` key presses had already
    /// been handed to the OS (delivery is not confirmed by the OS).
    #[error("aborted ({reason:?}) after {events_posted} events")]
    Aborted { reason: AbortReason, events_posted: usize },
    /// The OS refused an injected event.
    #[error("input injection failed after {events_posted} events")]
    Injection { events_posted: usize },
    #[error("auto-type is not supported on this OS")]
    Unsupported,
}

/// Where the keys go: app, top-level window and focused control/element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Focus<W, E> {
    pub pid: i32,
    pub window: W,
    pub element: E,
}

/// The target-compare rules, kept free of OS calls so they can be tested.
pub(crate) fn compare<W: PartialEq, E: PartialEq>(
    captured: &Focus<W, E>,
    now: Option<&Focus<W, E>>,
) -> Result<(), AbortReason> {
    let now = now.ok_or(AbortReason::FocusLookupFailed)?;
    if now.pid != captured.pid || now.window != captured.window {
        return Err(AbortReason::ForegroundChanged);
    }
    if now.element != captured.element {
        return Err(AbortReason::FocusChanged);
    }
    Ok(())
}

/// What the engine needs from an OS.
pub(crate) trait Platform {
    type Window: PartialEq + Clone;
    type Element: PartialEq + Clone;
    /// One key press + release, ready to post.
    type Keys;
    /// Current focus; `None` when any part of it cannot be read.
    fn focus(&self) -> Option<Focus<Self::Window, Self::Element>>;
    fn modifiers_held(&self) -> bool;
    /// Environment hazards that must stop typing (trust, Secure Input).
    fn hazard(&self) -> Option<AbortReason>;
    /// macOS: the process holding Secure Input, as the session reports it
    /// (only a hint: it has been seen naming the wrong process).
    fn secure_input_holder(&self) -> Option<i32>;
    /// Whether `element` takes typed text (macOS: its accessibility role).
    /// `true` where the platform cannot tell.
    fn takes_text(&self, element: &Self::Element) -> bool;
    /// Whether every field is its own element, so a Tab that leaves the
    /// element unchanged did not move (macOS). `false` where apps draw all
    /// their fields in one window handle (Windows).
    fn fields_are_elements(&self) -> bool;
    /// Builds the key-down/key-up pair for `event`. Runs before the guard so
    /// the guard can be followed by the post with nothing in between.
    fn prepare(&self, event: Event) -> Result<Self::Keys, ()>;
    /// Posts key-down then key-up back to back, aimed at `target` where the
    /// OS allows. No check runs between the two: once key-down is posted,
    /// key-up always follows.
    fn post(&self, target: &Focus<Self::Window, Self::Element>, keys: Self::Keys) -> Result<(), ()>;
}

/// The guard run right before every key pair. The focus query goes first
/// because it is the slow one (a synchronous accessibility round trip to the
/// target app); the hazard, caller and modifier checks are cheap local
/// reads, so they run last and Secure Input, a lock or a modifier that
/// changed during the focus query is still caught right before the post.
///
/// `tabbed`: our own Tab has moved focus; from then on Secure Input is
/// tolerated while the session names the target app itself as its holder
/// (see [`run`]).
fn guard<P: Platform>(
    p: &P,
    target: &Focus<P::Window, P::Element>,
    check_modifiers: bool,
    tabbed: bool,
    still_wanted: &dyn Fn() -> bool,
) -> Result<(), AbortReason> {
    compare(target, p.focus().as_ref())?;
    match p.hazard() {
        None => {}
        Some(AbortReason::SecureInput) if tabbed && p.secure_input_holder() == Some(target.pid) => {}
        Some(h) => return Err(h),
    }
    if !still_wanted() {
        return Err(AbortReason::Cancelled);
    }
    if check_modifiers && p.modifiers_held() {
        return Err(AbortReason::ModifiersPressed);
    }
    Ok(())
}

/// Waits up to `options.focus_wait` for the captured target to be in front
/// again (the palette handing focus back). Never longer: a target that does
/// not come back stops the run with the reason of the last compare.
fn wait_for_target<P: Platform>(
    p: &P,
    target: &Focus<P::Window, P::Element>,
    options: Options,
) -> Result<(), AbortReason> {
    let start = Instant::now();
    loop {
        match compare(target, p.focus().as_ref()) {
            Ok(()) => return Ok(()),
            Err(reason) if start.elapsed() >= options.focus_wait => return Err(reason),
            Err(_) => std::thread::sleep(options.poll_interval),
        }
    }
}

/// After a posted Tab: the one transition a step may cause on purpose
/// (docs/m0-report.md, "intentional focus transitions"). The focus must stay
/// in the same app and window, and the element it lands on must read the
/// same twice in a row; that element is the target from then on.
///
/// * Moved: taken once stable on something that takes text; a non-text
///   element on the way (a browser passing through its page) or a moment
///   with no focus at all is waited past.
/// * Not moved: taken once `tab_settle` has passed, unless the Tab left a
///   real text field where every field is its own element (macOS): then
///   the Tab was ignored and the password would follow the username.
///   Apps that draw all fields in one window handle (Windows) or expose one
///   element for a whole view (remote desktops, some Java/Qt apps) never
///   show the move.
///
/// Past `tab_timeout`: `TAB_IGNORED` (unmoved text field as above),
/// `NOT_TEXT_FIELD` (stable on a non-text element), `FOCUS_LOOKUP_FAILED`
/// (no focus) or `FOCUS_CHANGED`.
fn settle_after_tab<P: Platform>(
    p: &P,
    before: &Focus<P::Window, P::Element>,
    options: Options,
) -> Result<Focus<P::Window, P::Element>, AbortReason> {
    let start = Instant::now();
    let must_move = p.fields_are_elements() && p.takes_text(&before.element);
    let mut last: Option<Focus<P::Window, P::Element>> = None;
    loop {
        std::thread::sleep(options.poll_interval);
        let timed_out = start.elapsed() >= options.tab_timeout;
        let Some(now) = p.focus() else {
            if timed_out {
                return Err(AbortReason::FocusLookupFailed);
            }
            last = None;
            continue;
        };
        if now.pid != before.pid || now.window != before.window {
            return Err(AbortReason::ForegroundChanged);
        }
        let stable = last.as_ref() == Some(&now);
        let moved = now.element != before.element;
        let landed = moved && p.takes_text(&now.element);
        let unmoved_ok = !moved && !must_move && start.elapsed() >= options.tab_settle;
        if stable && (landed || unmoved_ok) {
            return Ok(now);
        }
        if timed_out {
            return Err(if !moved && must_move {
                AbortReason::TabIgnored
            } else if moved && stable {
                AbortReason::NotTextField
            } else {
                AbortReason::FocusChanged
            });
        }
        last = Some(now);
    }
}

/// What capture saw before asking the app to build its accessibility tree
/// (macOS `AXManualAccessibility`). The element may be missing at that point
/// (Chromium/Electron expose no field until asked).
// macOS capture only; the rule is unit-tested on every OS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct PreFocus<W, E> {
    pub pid: i32,
    pub window: W,
    pub element: Option<E>,
}

/// Decides whether a capture stands. `before` is the snapshot taken before
/// the tree request, `after` and `again` two reads after it.
///
/// The capture must identify the real field the hotkey was pressed in, and
/// keep identifying that same field:
///
/// * `before.element` must be a real field (the platform maps window and
///   web-area placeholders to `None`), else there is nothing to type into.
/// * If the tree request just built the app's accessibility tree
///   (`tree_built`), the field read before it cannot be trusted to match the
///   field after it (Electron builds its tree after a delay and may expose a
///   stable placeholder meanwhile), so the capture is refused with
///   `AccessibilityNotReady` and the person presses the hotkey again.
/// * `after` must exist and keep `before`'s app, window and element, and
///   `again` must equal `after`.
// macOS capture only; the rule is unit-tested on every OS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn confirm_capture<W: PartialEq, E: PartialEq>(
    before: PreFocus<W, E>,
    tree_built: bool,
    after: Option<Focus<W, E>>,
    again: Option<Focus<W, E>>,
) -> Result<Focus<W, E>, AutoTypeError> {
    let aborted = |reason| AutoTypeError::Aborted {
        reason,
        events_posted: 0,
    };
    if tree_built {
        return Err(AutoTypeError::AccessibilityNotReady);
    }
    let field = before.element.ok_or(AutoTypeError::NoFocusedElement)?;
    let after = after.ok_or(AutoTypeError::NoFocusedElement)?;
    if after.pid != before.pid || after.window != before.window {
        return Err(aborted(AbortReason::ForegroundChanged));
    }
    if after.element != field {
        return Err(aborted(AbortReason::FocusChanged));
    }
    compare(&after, again.as_ref()).map_err(aborted)?;
    Ok(after)
}

pub(crate) fn run<P: Platform>(
    p: &P,
    target: &Focus<P::Window, P::Element>,
    events: impl Iterator<Item = Event>,
    options: Options,
    still_wanted: &dyn Fn() -> bool,
) -> Result<usize, AutoTypeError> {
    let aborted = |reason, events_posted| AutoTypeError::Aborted { reason, events_posted };
    let mut target = target.clone();
    if !options.focus_wait.is_zero() {
        wait_for_target(p, &target, options).map_err(|r| aborted(r, 0))?;
    }
    // Secure Input that the target app turns on for the field our own Tab
    // moved into (a password field, Chrome and Safari): it was off before
    // the Tab (every guard so far passed with `tabbed` false), the app and
    // window are the same, and the session names the target as the holder,
    // checked again before every key. Keys go to the target's pid only
    // (`CGEventPostToPid`), so they are typed there; Secure Input held by
    // any other process, or on before the Tab, still stops the run. A run
    // without a Tab (a password-only step) never gets this: pressed in a
    // browser's password field it stops before the first key.
    let mut tabbed = false;
    let start = Instant::now();
    loop {
        guard(p, &target, false, false, still_wanted).map_err(|r| aborted(r, 0))?;
        if !p.modifiers_held() {
            break;
        }
        if start.elapsed() >= options.modifier_release_timeout {
            return Err(AutoTypeError::ModifiersHeld);
        }
        std::thread::sleep(options.poll_interval);
    }
    let mut posted = 0usize;
    for event in events {
        let keys = p
            .prepare(event)
            .map_err(|()| AutoTypeError::Injection { events_posted: posted })?;
        guard(p, &target, true, tabbed, still_wanted).map_err(|r| aborted(r, posted))?;
        p.post(&target, keys)
            .map_err(|()| AutoTypeError::Injection { events_posted: posted })?;
        posted += 1;
        if !options.key_delay.is_zero() {
            std::thread::sleep(options.key_delay);
        }
        if event == Event::Tab {
            target = settle_after_tab(p, &target, options).map_err(|r| aborted(r, posted))?;
            tabbed = true;
        }
    }
    Ok(posted)
}

/// What the app is about to type into. Deliberately no window title: titles
/// can carry document names or private data and are kept out of reports
/// and logs ([`Target::title`] is for matching entries only).
#[derive(Debug, Clone, Serialize)]
pub struct TargetInfo {
    pub pid: i32,
}

/// The captured focus. Create it with [`capture_target`] when the hotkey
/// fires, before anything (a picker, an unlock prompt) can steal focus.
pub struct Target {
    inner: imp::Captured,
    pub info: TargetInfo,
    /// The target window's title when it was captured, for matching entries
    /// (plan Q12). Never logged or sent anywhere by this crate; wiped on drop.
    title: Option<Zeroizing<String>>,
}

impl Target {
    /// The window title read at capture (`None`: unreadable or empty).
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref().map(String::as_str)
    }

    /// The captured window's title read again now (`None`: unreadable,
    /// empty, or the window is gone). For a capture held a while (an
    /// unlock in between): the page may have changed since. Same rules as
    /// [`Target::title`]; it may block briefly on a slow app.
    pub fn title_now(&self) -> Option<Zeroizing<String>> {
        imp::window_title(&self.inner.focus.window)
            .map(Zeroizing::new)
            .filter(|t| !t.trim().is_empty())
    }

    /// Whether the captured app is a browser and, if so, the address of
    /// the page (frame) that holds the captured field, read now. It may
    /// block briefly on a slow app: read it on a worker, never on the
    /// hotkey thread. Typing still checks the app, window and field before
    /// every key; this only chooses what is matched.
    pub fn page_now(&self) -> Page {
        imp::page(&self.inner)
    }
}

/// The page shown where the field is, for matching logins by the site
/// rather than by a title the page itself chooses (a phishing page can
/// call itself "github.com — Sign in").
#[derive(Default)]
pub struct Page {
    /// The target shows web content, so its title can't be trusted: a
    /// known web browser ([`is_browser_bundle`], [`is_browser_exe`]), on
    /// macOS any app whose field sits in a web area (or may: the walk up
    /// could not finish), or an app that could not be identified (fails
    /// closed).
    pub browser: bool,
    /// In a browser: the address of the frame that holds the focused field,
    /// as the browser reports it through accessibility. A frame without an
    /// address of its own (any `about:` address, such as `about:blank` or
    /// `about:srcdoc`: it has its embedder's origin) gives way to the frame
    /// around it; any other
    /// frame's address is never replaced by an outer one's. `None`: not a
    /// browser, the focus is outside a page (the address bar), or the
    /// address could not be read. Never logged or sent anywhere by this
    /// crate; this copy is wiped on drop (the OS's own copies are not).
    pub url: Option<Zeroizing<String>>,
}

/// Whether a frame's address is one it has no origin of its own for, so
/// the frame around it says where it is: any `about:` address.
/// `about:blank` and `about:srcdoc` frames run with their embedder's
/// origin; other `about:` pages are browser pages, which reach the top
/// without an address and are confirmed in the picker.
// macOS and Windows only; the rule is unit-tested on every OS.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub(crate) fn inherits_origin(url: &str) -> bool {
    url.trim()
        .get(..6)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("about:"))
}

/// How far up from the field the page is looked for, and for how long:
/// the walk asks the browser once or twice per step, and a hung browser
/// must not hold the auto-type slot.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub(crate) const MAX_PARENTS: usize = 64;
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub(crate) const PAGE_BUDGET: Duration = Duration::from_millis(1000);

/// Known browsers by bundle id (macOS). Each matches itself and its
/// channels (`com.google.Chrome.beta`, `com.microsoft.edgemac.Canary`).
const BROWSER_BUNDLES: [&str; 24] = [
    "com.apple.Safari",
    "com.apple.SafariTechnologyPreview",
    "com.google.Chrome",
    "com.microsoft.edgemac",
    "org.mozilla.firefox",
    "org.mozilla.firefoxdeveloperedition",
    "org.mozilla.nightly",
    "com.brave.Browser",
    "company.thebrowser.Browser",
    "com.operasoftware.Opera",
    "com.operasoftware.OperaGX",
    "com.operasoftware.OperaNext",
    "com.operasoftware.OperaDeveloper",
    "com.duckduckgo.macos.browser",
    "company.thebrowser.dia",
    "org.torproject.torbrowser",
    "net.mullvad.mullvadbrowser",
    "net.waterfox.waterfox",
    "io.gitlab.librewolf-community",
    "org.mozilla.librewolf",
    "com.vivaldi.Vivaldi",
    "org.chromium.Chromium",
    "com.kagi.kagimacOS",
    "app.zen-browser.zen",
];

/// Whether a macOS bundle id is a known web browser (or one of its
/// channels). Others are still treated as browsers when their field sits
/// in a web area; the list covers their own fields (the address bar).
// macOS only; the rule is unit-tested on every OS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn is_browser_bundle(id: &str) -> bool {
    BROWSER_BUNDLES.iter().any(|known| {
        id.eq_ignore_ascii_case(known)
            || id.len() > known.len()
                && id.is_char_boundary(known.len())
                && id[..known.len()].eq_ignore_ascii_case(known)
                && id[known.len()..].starts_with('.')
    })
}

/// Known browsers by executable name (Windows).
const BROWSER_EXES: [&str; 17] = [
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "chromium.exe",
    "zen.exe",
    "librewolf.exe",
    "waterfox.exe",
    "duckduckgo.exe",
    "mullvadbrowser.exe",
    "floorp.exe",
    "thorium.exe",
    "browser.exe",
    "iexplore.exe",
];

/// Whether a Windows executable path is a known web browser (by its file
/// name). Unknown browsers fall back to title matching.
// Windows only; the rule is unit-tested on every OS.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_browser_exe(path: &str) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    BROWSER_EXES.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// Environment checks for the debug screen.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub os: &'static str,
    /// macOS Accessibility trust; always true on Windows.
    pub permitted: bool,
    /// macOS: pid holding Secure Event Input, if any (a hint only).
    pub secure_input_pid: Option<i32>,
    pub secure_input: bool,
    /// Windows: this process's mandatory integrity level (RID), e.g. 0x2000.
    pub integrity_level: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Key press/release pairs handed to the OS. The OS does not confirm
    /// delivery, so this is "posted", not "typed".
    pub events_posted: usize,
    pub target: TargetInfo,
    pub elapsed_ms: u128,
}

pub fn status() -> Status {
    imp::status()
}

/// macOS: shows the system prompt that sends the person to
/// Privacy & Security → Accessibility. Returns the current trust state.
pub fn request_permission() -> bool {
    imp::request_permission()
}

/// Captures the focused app, window and element, and runs the checks that
/// do not change while focus stays put (trust, Secure Input, UIPI).
/// macOS probe diagnostics for capture failures (AX error codes per read).
#[cfg(target_os = "macos")]
pub fn diagnose() -> Vec<(&'static str, String)> {
    imp::diagnose()
}

pub fn capture_target() -> Result<Target, AutoTypeError> {
    let inner = imp::capture()?;
    let info = TargetInfo { pid: inner.focus.pid };
    let title = imp::window_title(&inner.focus.window)
        .map(Zeroizing::new)
        .filter(|t| !t.trim().is_empty());
    Ok(Target { inner, info, title })
}

/// Types `steps` into `target`. `still_wanted` is asked before every key
/// pair, with the other checks; false stops the run (`CANCELLED`).
pub fn type_sequence(
    target: &Target,
    steps: &[Step<'_>],
    options: Options,
    still_wanted: &dyn Fn() -> bool,
) -> Result<Report, AutoTypeError> {
    let start = Instant::now();
    let posted = run(&imp::Os, &target.inner.focus, events(steps), options, still_wanted)?;
    Ok(Report {
        events_posted: posted,
        target: target.info.clone(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Lets one auto-type run (or scheduled run) exist at a time.
#[derive(Debug, Clone, Default)]
pub struct SingleFlight(Arc<AtomicBool>);

/// Held for the lifetime of a run; dropping it frees the slot.
#[derive(Debug)]
pub struct FlightGuard(Arc<AtomicBool>);

impl SingleFlight {
    /// `None` while another run holds the slot.
    pub fn try_begin(&self) -> Option<FlightGuard> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| FlightGuard(Arc::clone(&self.0)))
    }

    pub fn busy(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    type F = Focus<u32, u32>;

    fn f(pid: i32, window: u32, element: u32) -> F {
        Focus { pid, window, element }
    }

    #[test]
    fn compare_rules() {
        let c = f(10, 1, 100);
        assert_eq!(compare(&c, Some(&f(10, 1, 100))), Ok(()));
        assert_eq!(compare(&c, None), Err(AbortReason::FocusLookupFailed));
        assert_eq!(compare(&c, Some(&f(11, 1, 100))), Err(AbortReason::ForegroundChanged));
        assert_eq!(compare(&c, Some(&f(10, 2, 100))), Err(AbortReason::ForegroundChanged));
        assert_eq!(compare(&c, Some(&f(10, 1, 101))), Err(AbortReason::FocusChanged));
    }

    /// Scripted OS: each `focus()` / `modifiers_held()` / `hazard()` call
    /// pops the next value (the last one repeats).
    struct Fake {
        focus: RefCell<Vec<Option<F>>>,
        modifiers: RefCell<Vec<bool>>,
        hazard: RefCell<Vec<Option<AbortReason>>>,
        posted: RefCell<Vec<Event>>,
        fail_post_at: Option<usize>,
        focus_reads: Cell<usize>,
        calls: RefCell<Vec<&'static str>>,
        holder: Cell<Option<i32>>,
        not_text: RefCell<Vec<u32>>,
        fields_are_elements: Cell<bool>,
    }

    fn next<T: Clone>(v: &RefCell<Vec<T>>) -> T {
        let mut v = v.borrow_mut();
        if v.len() > 1 {
            v.remove(0)
        } else {
            v[0].clone()
        }
    }

    impl Fake {
        fn new() -> Self {
            Self {
                focus: RefCell::new(vec![Some(f(10, 1, 100))]),
                modifiers: RefCell::new(vec![false]),
                hazard: RefCell::new(vec![None]),
                posted: RefCell::new(Vec::new()),
                fail_post_at: None,
                focus_reads: Cell::new(0),
                calls: RefCell::new(Vec::new()),
                holder: Cell::new(None),
                not_text: RefCell::new(Vec::new()),
                fields_are_elements: Cell::new(false),
            }
        }
    }

    impl Platform for Fake {
        type Window = u32;
        type Element = u32;
        type Keys = Event;
        fn focus(&self) -> Option<F> {
            self.calls.borrow_mut().push("focus");
            self.focus_reads.set(self.focus_reads.get() + 1);
            next(&self.focus)
        }
        fn modifiers_held(&self) -> bool {
            self.calls.borrow_mut().push("modifiers");
            next(&self.modifiers)
        }
        fn hazard(&self) -> Option<AbortReason> {
            self.calls.borrow_mut().push("hazard");
            next(&self.hazard)
        }
        fn secure_input_holder(&self) -> Option<i32> {
            self.holder.get()
        }
        fn takes_text(&self, element: &u32) -> bool {
            !self.not_text.borrow().contains(element)
        }
        fn fields_are_elements(&self) -> bool {
            self.fields_are_elements.get()
        }
        fn prepare(&self, e: Event) -> Result<Event, ()> {
            self.calls.borrow_mut().push("prepare");
            Ok(e)
        }
        fn post(&self, _: &F, e: Event) -> Result<(), ()> {
            self.calls.borrow_mut().push("post");
            if self.fail_post_at == Some(self.posted.borrow().len()) {
                return Err(());
            }
            self.posted.borrow_mut().push(e);
            Ok(())
        }
    }

    fn fast() -> Options {
        Options {
            modifier_release_timeout: Duration::from_millis(50),
            key_delay: Duration::ZERO,
            poll_interval: Duration::from_millis(1),
            focus_wait: Duration::ZERO,
            tab_settle: Duration::from_millis(5),
            tab_timeout: Duration::from_millis(50),
        }
    }

    const TARGET: F = Focus {
        pid: 10,
        window: 1,
        element: 100,
    };

    #[test]
    fn types_every_event_and_checks_focus_before_each() {
        let p = Fake::new();
        // The fake focus stays put across the Tab (an app that keeps every
        // field in one window handle): after `tab_settle` the unmoved,
        // stable focus is taken as the next field.
        let steps = [Step::Text("ząb€"), Step::Tab, Step::Enter];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(6));
        assert_eq!(
            *p.posted.borrow(),
            vec![
                Event::Char('z'),
                Event::Char('ą'),
                Event::Char('b'),
                Event::Char('€'),
                Event::Tab,
                Event::Enter
            ]
        );
        // One read in the modifier wait, one per event, and the reads
        // while the focus settles after the Tab.
        assert!(p.focus_reads.get() > 1 + 6);
    }

    /// Reads that return `TARGET` `n` times, then `then` forever.
    fn target_then(n: usize, then: Option<F>) -> Vec<Option<F>> {
        let mut v = vec![Some(TARGET); n];
        v.push(then);
        v
    }

    #[test]
    fn a_tab_that_moves_focus_makes_the_new_field_the_target() {
        let p = Fake::new();
        // Reads: modifier wait, a, b, the Tab's guard (4 × TARGET); from
        // then on the next field.
        *p.focus.borrow_mut() = target_then(4, Some(f(10, 1, 200)));
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd"), Step::Enter];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(6));
        assert_eq!(
            *p.posted.borrow(),
            vec![
                Event::Char('a'),
                Event::Char('b'),
                Event::Tab,
                Event::Char('c'),
                Event::Char('d'),
                Event::Enter
            ]
        );
    }

    #[test]
    fn secure_input_the_target_turns_on_after_our_tab_is_typed_through() {
        let p = Fake::new();
        *p.focus.borrow_mut() = target_then(4, Some(f(10, 1, 200)));
        // Off for the wait and "ab" and the Tab; on from the password field.
        *p.hazard.borrow_mut() = vec![None, None, None, None, Some(AbortReason::SecureInput)];
        p.holder.set(Some(10));
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd"), Step::Enter];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(6));
    }

    #[test]
    fn secure_input_of_another_app_or_on_before_the_tab_still_stops() {
        // Another process holds it after the Tab.
        let p = Fake::new();
        *p.focus.borrow_mut() = target_then(4, Some(f(10, 1, 200)));
        *p.hazard.borrow_mut() = vec![None, None, None, None, Some(AbortReason::SecureInput)];
        p.holder.set(Some(99));
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd")];
        assert_eq!(
            run(&p, &TARGET, events(&steps), fast(), &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::SecureInput,
                events_posted: 3
            })
        );
        // The target holds it, but it was on before the Tab: no key goes out.
        let p = Fake::new();
        *p.hazard.borrow_mut() = vec![None, Some(AbortReason::SecureInput)];
        p.holder.set(Some(10));
        assert_eq!(
            run(&p, &TARGET, events(&steps), fast(), &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::SecureInput,
                events_posted: 0
            })
        );
    }

    #[test]
    fn secure_input_turning_on_late_after_our_tab_is_still_typed_through() {
        let p = Fake::new();
        *p.focus.borrow_mut() = target_then(4, Some(f(10, 1, 200)));
        // Off through the Tab, still off for the first key after it, then on.
        *p.hazard.borrow_mut() = vec![None, None, None, None, None, Some(AbortReason::SecureInput)];
        p.holder.set(Some(10));
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd"), Step::Enter];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(6));
    }

    #[test]
    fn a_tab_passing_through_a_non_text_element_waits_for_the_field() {
        let p = Fake::new();
        // Stable on a non-text element (the page) for a few reads, then the field.
        let mut reads = target_then(4, Some(f(10, 1, 150)));
        reads.extend([Some(f(10, 1, 150)), Some(f(10, 1, 150)), Some(f(10, 1, 200))]);
        *p.focus.borrow_mut() = reads;
        p.not_text.borrow_mut().push(150);
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd")];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(5));
    }

    #[test]
    fn a_tab_that_does_not_move_stops_the_run_where_fields_are_elements() {
        let p = Fake::new();
        p.fields_are_elements.set(true);
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("secret")];
        assert_eq!(
            run(&p, &TARGET, events(&steps), fast(), &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::TabIgnored,
                events_posted: 3
            })
        );
        assert!(!p.posted.borrow().contains(&Event::Char('s')));
    }

    #[test]
    fn an_unmoved_tab_is_accepted_where_the_field_is_not_its_own_element() {
        // macOS, but the app shows one element for its whole view (a remote
        // desktop): the move can't be seen.
        let p = Fake::new();
        p.fields_are_elements.set(true);
        p.not_text.borrow_mut().push(100);
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd")];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(5));
    }

    #[test]
    fn a_moment_without_focus_after_a_tab_is_waited_past() {
        let p = Fake::new();
        let mut reads = target_then(4, None);
        reads.extend([None, Some(f(10, 1, 200))]);
        *p.focus.borrow_mut() = reads;
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("cd")];
        assert_eq!(run(&p, &TARGET, events(&steps), fast(), &|| true), Ok(5));
    }

    #[test]
    fn a_tab_onto_something_that_takes_no_text_stops_the_run() {
        let p = Fake::new();
        *p.focus.borrow_mut() = target_then(4, Some(f(10, 1, 200)));
        p.not_text.borrow_mut().push(200);
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("secret"), Step::Enter];
        assert_eq!(
            run(&p, &TARGET, events(&steps), fast(), &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::NotTextField,
                events_posted: 3
            })
        );
    }

    #[test]
    fn a_tab_into_another_window_stops_the_run() {
        let p = Fake::new();
        *p.focus.borrow_mut() = target_then(4, Some(f(10, 2, 200)));
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("secret")];
        assert_eq!(
            run(&p, &TARGET, events(&steps), fast(), &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::ForegroundChanged,
                events_posted: 3
            })
        );
        assert!(!p.posted.borrow().contains(&Event::Char('s')));
    }

    #[test]
    fn focus_that_never_settles_after_a_tab_stops_the_run() {
        let p = Fake::new();
        let mut reads = target_then(4, Some(f(10, 1, 200)));
        for i in 0..2000 {
            reads.push(Some(f(10, 1, 300 + i % 2)));
        }
        *p.focus.borrow_mut() = reads;
        let steps = [Step::Text("ab"), Step::Tab, Step::Text("secret")];
        assert_eq!(
            run(&p, &TARGET, events(&steps), fast(), &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::FocusChanged,
                events_posted: 3
            })
        );
    }

    #[test]
    fn a_failed_lookup_after_a_tab_stops_the_run() {
        let p = Fake::new();
        *p.focus.borrow_mut() = target_then(4, None);
        assert_eq!(
            run(
                &p,
                &TARGET,
                events(&[Step::Text("ab"), Step::Tab, Step::Text("c")]),
                fast(),
                &|| true
            ),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::FocusLookupFailed,
                events_posted: 3
            })
        );
    }

    #[test]
    fn the_caller_can_stop_a_run_before_any_key() {
        let p = Fake::new();
        let asked = Cell::new(0);
        // Wanted for the modifier wait and "a", not for "b".
        let wanted = || {
            asked.set(asked.get() + 1);
            asked.get() <= 2
        };
        assert_eq!(
            run(&p, &TARGET, events(&[Step::Text("ab")]), fast(), &wanted),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::Cancelled,
                events_posted: 1
            })
        );
        assert_eq!(*p.posted.borrow(), vec![Event::Char('a')]);
    }

    #[test]
    fn typing_waits_for_the_target_to_come_back() {
        let p = Fake::new();
        // The palette is still in front for a few reads.
        *p.focus.borrow_mut() = vec![Some(f(99, 9, 9)), Some(f(99, 9, 9)), Some(TARGET)];
        let options = Options {
            focus_wait: Duration::from_millis(500),
            ..fast()
        };
        assert_eq!(run(&p, &TARGET, events(&[Step::Text("a")]), options, &|| true), Ok(1));
        // It never comes back: nothing typed.
        let p = Fake::new();
        *p.focus.borrow_mut() = vec![Some(f(99, 9, 9))];
        let options = Options {
            focus_wait: Duration::from_millis(20),
            ..fast()
        };
        assert_eq!(
            run(&p, &TARGET, events(&[Step::Text("a")]), options, &|| true),
            Err(AutoTypeError::Aborted {
                reason: AbortReason::ForegroundChanged,
                events_posted: 0
            })
        );
        assert!(p.posted.borrow().is_empty());
    }

    #[test]
    fn focus_change_mid_sequence_stops_before_the_next_event() {
        let p = Fake::new();
        // wait, z, ą, then the field changes.
        *p.focus.borrow_mut() = vec![Some(TARGET), Some(TARGET), Some(TARGET), Some(f(10, 1, 999))];
        let r = run(&p, &TARGET, events(&[Step::Text("ząb")]), fast(), &|| true);
        assert_eq!(
            r,
            Err(AutoTypeError::Aborted {
                reason: AbortReason::FocusChanged,
                events_posted: 2
            })
        );
        assert_eq!(p.posted.borrow().len(), 2);
    }

    #[test]
    fn failed_lookup_aborts() {
        let p = Fake::new();
        *p.focus.borrow_mut() = vec![Some(TARGET), None];
        let r = run(&p, &TARGET, events(&[Step::Text("ab")]), fast(), &|| true);
        assert_eq!(
            r,
            Err(AutoTypeError::Aborted {
                reason: AbortReason::FocusLookupFailed,
                events_posted: 0
            })
        );
    }

    #[test]
    fn focus_is_rechecked_while_waiting_for_modifiers() {
        let p = Fake::new();
        *p.modifiers.borrow_mut() = vec![true, true, false];
        *p.focus.borrow_mut() = vec![Some(TARGET), Some(f(20, 5, 5))];
        let r = run(&p, &TARGET, events(&[Step::Text("a")]), fast(), &|| true);
        assert_eq!(
            r,
            Err(AutoTypeError::Aborted {
                reason: AbortReason::ForegroundChanged,
                events_posted: 0
            })
        );
        assert!(p.posted.borrow().is_empty());
    }

    #[test]
    fn modifier_wait_times_out() {
        let p = Fake::new();
        *p.modifiers.borrow_mut() = vec![true];
        assert_eq!(
            run(&p, &TARGET, events(&[Step::Text("a")]), fast(), &|| true),
            Err(AutoTypeError::ModifiersHeld)
        );
    }

    #[test]
    fn modifier_pressed_mid_sequence_aborts() {
        let p = Fake::new();
        // wait: released; a: released; b: pressed.
        *p.modifiers.borrow_mut() = vec![false, false, true];
        let r = run(&p, &TARGET, events(&[Step::Text("ab")]), fast(), &|| true);
        assert_eq!(
            r,
            Err(AutoTypeError::Aborted {
                reason: AbortReason::ModifiersPressed,
                events_posted: 1
            })
        );
    }

    #[test]
    fn hazards_abort_with_count() {
        let p = Fake::new();
        // wait: none; a: none; b: secure input on.
        *p.hazard.borrow_mut() = vec![None, None, Some(AbortReason::SecureInput)];
        let r = run(&p, &TARGET, events(&[Step::Text("ab")]), fast(), &|| true);
        assert_eq!(
            r,
            Err(AutoTypeError::Aborted {
                reason: AbortReason::SecureInput,
                events_posted: 1
            })
        );
    }

    #[test]
    fn injection_failure_reports_posted_count() {
        let mut p = Fake::new();
        p.fail_post_at = Some(2);
        assert_eq!(
            run(&p, &TARGET, events(&[Step::Text("abc")]), fast(), &|| true),
            Err(AutoTypeError::Injection { events_posted: 2 })
        );
    }

    #[test]
    fn keys_are_built_before_the_guard_and_hazards_run_after_the_focus_read() {
        let p = Fake::new();
        assert_eq!(run(&p, &TARGET, events(&[Step::Text("a")]), fast(), &|| true), Ok(1));
        assert_eq!(
            *p.calls.borrow(),
            vec![
                // modifier-release wait: guard (no modifier check) + release poll
                "focus",
                "hazard",
                "modifiers",
                // the key pair: build, then focus → hazard → modifiers → post
                "prepare",
                "focus",
                "hazard",
                "modifiers",
                "post",
            ]
        );
    }

    #[test]
    fn secure_input_turning_on_during_the_focus_read_is_caught_before_posting() {
        let p = Fake::new();
        // The focus read for "a" succeeds; Secure Input is on by the time the
        // hazard check (which follows it) runs.
        *p.hazard.borrow_mut() = vec![None, Some(AbortReason::SecureInput)];
        let r = run(&p, &TARGET, events(&[Step::Text("a")]), fast(), &|| true);
        assert_eq!(
            r,
            Err(AutoTypeError::Aborted {
                reason: AbortReason::SecureInput,
                events_posted: 0
            })
        );
        assert!(!p.calls.borrow().contains(&"post"));
    }

    fn pre(pid: i32, window: u32, element: Option<u32>) -> PreFocus<u32, u32> {
        PreFocus { pid, window, element }
    }

    #[test]
    fn capture_stands_when_nothing_changed() {
        let got = confirm_capture(pre(10, 1, Some(100)), false, Some(TARGET), Some(TARGET));
        assert_eq!(got, Ok(TARGET));
    }

    #[test]
    fn capture_aborts_when_the_snapshot_changed() {
        let aborted = |reason| {
            Err(AutoTypeError::Aborted {
                reason,
                events_posted: 0,
            })
        };
        // Another app or window after the tree request.
        assert_eq!(
            confirm_capture(pre(10, 1, Some(100)), false, Some(f(11, 1, 100)), Some(f(11, 1, 100))),
            aborted(AbortReason::ForegroundChanged)
        );
        assert_eq!(
            confirm_capture(pre(10, 1, Some(100)), false, Some(f(10, 2, 100)), Some(f(10, 2, 100))),
            aborted(AbortReason::ForegroundChanged)
        );
        // Same window, other field: the person moved, even if it is stable.
        assert_eq!(
            confirm_capture(pre(10, 1, Some(100)), false, Some(f(10, 1, 101)), Some(f(10, 1, 101))),
            aborted(AbortReason::FocusChanged)
        );
        // Unstable between the two reads.
        assert_eq!(
            confirm_capture(pre(10, 1, Some(100)), false, Some(TARGET), Some(f(10, 1, 101))),
            aborted(AbortReason::FocusChanged)
        );
        assert_eq!(
            confirm_capture(pre(10, 1, Some(100)), false, Some(TARGET), None),
            aborted(AbortReason::FocusLookupFailed)
        );
    }

    #[test]
    fn capture_needs_the_original_field() {
        assert_eq!(
            confirm_capture(pre(10, 1, Some(100)), false, None, Some(TARGET)),
            Err(AutoTypeError::NoFocusedElement)
        );
        // No real field before (none, or a window/web-area placeholder the
        // platform mapped to None): nothing to hold the later reads to.
        assert_eq!(
            confirm_capture(pre(10, 1, None), false, Some(TARGET), Some(TARGET)),
            Err(AutoTypeError::NoFocusedElement)
        );
    }

    #[test]
    fn capture_refuses_when_the_tree_was_just_built() {
        // A stable field after the tree request is not proof it is the field
        // the hotkey was pressed in: refuse and let the person retry.
        for before in [None, Some(100), Some(5)] {
            assert_eq!(
                confirm_capture(pre(10, 1, before), true, Some(TARGET), Some(TARGET)),
                Err(AutoTypeError::AccessibilityNotReady)
            );
        }
    }

    #[test]
    fn single_flight_allows_one_run_at_a_time() {
        let flight = SingleFlight::default();
        let first = flight.try_begin().expect("free");
        assert!(flight.busy());
        assert!(flight.try_begin().is_none());
        let clone = flight.clone();
        assert!(clone.try_begin().is_none(), "clones share the slot");
        drop(first);
        assert!(!flight.busy());
        assert!(clone.try_begin().is_some());
    }

    #[test]
    fn single_flight_across_threads() {
        let flight = SingleFlight::default();
        let winners: usize = (0..16)
            .map(|_| {
                let f = flight.clone();
                std::thread::spawn(move || f.try_begin().map(std::mem::forget).is_some())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(winners, 1);
    }

    #[test]
    fn errors_serialize_with_codes() {
        let e = AutoTypeError::Aborted {
            reason: AbortReason::ForegroundChanged,
            events_posted: 3,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(
            json,
            r#"{"code":"ABORTED","reason":"FOREGROUND_CHANGED","events_posted":3}"#
        );
        assert_eq!(
            serde_json::to_string(&AutoTypeError::Elevated { target_integrity: None }).unwrap(),
            r#"{"code":"ELEVATED","target_integrity":null}"#
        );
    }

    #[test]
    fn browsers_by_bundle_id_with_their_channels() {
        for id in [
            "com.apple.Safari",
            "com.apple.SafariTechnologyPreview",
            "com.google.Chrome",
            "com.google.Chrome.beta",
            "com.google.Chrome.canary",
            "com.microsoft.edgemac.Dev",
            "org.mozilla.firefox",
            "org.mozilla.firefoxdeveloperedition",
            "com.brave.Browser.nightly",
            "company.thebrowser.Browser",
            "com.operasoftware.OperaGX",
            "com.operasoftware.OperaNext",
            "com.duckduckgo.macos.browser",
            "com.vivaldi.Vivaldi",
            "org.chromium.Chromium",
            "com.kagi.kagimacOS.RC",
            "app.zen-browser.zen",
        ] {
            assert!(is_browser_bundle(id), "{id}");
        }
        for id in [
            "com.apple.mail",
            "com.apple.SafariViewService",
            "com.google.Chromecast",
            "com.microsoft.edgemacx",
            "com.tinyspeck.slackmacgap",
            "",
        ] {
            assert!(!is_browser_bundle(id), "{id}");
        }
    }

    #[test]
    fn only_frames_without_an_origin_of_their_own_defer_to_their_embedder() {
        assert!(inherits_origin("about:blank"));
        assert!(inherits_origin("about:srcdoc"));
        assert!(inherits_origin(" ABOUT:blank#x"));
        assert!(!inherits_origin("https://evil.example/"));
        assert!(!inherits_origin("blob:https://evil.example/1"));
        assert!(!inherits_origin("data:text/html,x"));
        assert!(!inherits_origin("about"));
        assert!(!inherits_origin(""));
    }

    #[test]
    fn browsers_by_exe_name() {
        assert!(is_browser_exe(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert!(is_browser_exe(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\MSEDGE.EXE"
        ));
        assert!(is_browser_exe("firefox.exe"));
        assert!(is_browser_exe(
            r"C:\Users\me\AppData\Local\Chromium\Application\chromium.exe"
        ));
        assert!(!is_browser_exe(r"C:\Windows\notepad.exe"));
        assert!(!is_browser_exe(r"C:\tools\notchrome.exe"));
        assert!(!is_browser_exe(r"C:\chrome.exe\app.exe"));
    }
}
