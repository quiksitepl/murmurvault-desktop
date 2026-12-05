//! Type text into another app's focused field, KeePass-style.
//!
//! Safety rules (plan Q12):
//! * capture the focused app, window **and** focused control/element when
//!   the hotkey fires; a capture with any of them missing is refused;
//! * while waiting for the hotkey's modifiers to be released, keep checking
//!   that focus has not moved;
//! * immediately before **every** posted event, re-check: Accessibility
//!   trust and Secure Input (macOS), physically held modifiers, and the
//!   app/window/element. Any change or failed lookup aborts and reports how
//!   many events had been posted;
//! * refuse when the OS would silently drop or redirect synthetic input
//!   (macOS Secure Input, Windows UIPI), or when the integrity level cannot
//!   be read;
//! * never touch the clipboard.
//!
//! Residual race: the check and the post are two calls. On macOS events go
//! to the captured pid only (`CGEventPostToPid`), so a focus change can at
//! worst land a key in another field of the same app. On Windows `SendInput`
//! cannot be targeted; the window is one check per single character (see
//! docs/m0-report.md, decision for M1).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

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
    /// Poll interval while waiting for modifiers.
    pub poll_interval: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            modifier_release_timeout: Duration::from_secs(3),
            key_delay: Duration::from_millis(8),
            poll_interval: Duration::from_millis(15),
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
    type Window: PartialEq;
    type Element: PartialEq;
    /// Current focus; `None` when any part of it cannot be read.
    fn focus(&self) -> Option<Focus<Self::Window, Self::Element>>;
    fn modifiers_held(&self) -> bool;
    /// Environment hazards that must stop typing (trust, Secure Input).
    fn hazard(&self) -> Option<AbortReason>;
    /// Posts one key press + release, aimed at `target` where the OS allows.
    fn post(&self, target: &Focus<Self::Window, Self::Element>, event: Event) -> Result<(), ()>;
}

/// The guard run right before every event, cheapest-to-change last so the
/// focus read is as close to the post as possible.
fn guard<P: Platform>(p: &P, target: &Focus<P::Window, P::Element>, check_modifiers: bool) -> Result<(), AbortReason> {
    if let Some(h) = p.hazard() {
        return Err(h);
    }
    if check_modifiers && p.modifiers_held() {
        return Err(AbortReason::ModifiersPressed);
    }
    compare(target, p.focus().as_ref())
}

pub(crate) fn run<P: Platform>(
    p: &P,
    target: &Focus<P::Window, P::Element>,
    events: impl Iterator<Item = Event>,
    options: Options,
) -> Result<usize, AutoTypeError> {
    let aborted = |reason, events_posted| AutoTypeError::Aborted { reason, events_posted };
    let start = Instant::now();
    loop {
        guard(p, target, false).map_err(|r| aborted(r, 0))?;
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
        guard(p, target, true).map_err(|r| aborted(r, posted))?;
        p.post(target, event)
            .map_err(|()| AutoTypeError::Injection { events_posted: posted })?;
        posted += 1;
        if !options.key_delay.is_zero() {
            std::thread::sleep(options.key_delay);
        }
    }
    Ok(posted)
}

/// What the app is about to type into. Deliberately no window title: titles
/// can carry document names or private data and never leave Rust.
#[derive(Debug, Clone, Serialize)]
pub struct TargetInfo {
    pub pid: i32,
}

/// The captured focus. Create it with [`capture_target`] when the hotkey
/// fires, before anything (a picker, an unlock prompt) can steal focus.
pub struct Target {
    inner: imp::Captured,
    pub info: TargetInfo,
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
pub fn capture_target() -> Result<Target, AutoTypeError> {
    let inner = imp::capture()?;
    let info = TargetInfo { pid: inner.focus.pid };
    Ok(Target { inner, info })
}

/// Types `steps` into `target`.
pub fn type_sequence(target: &Target, steps: &[Step<'_>], options: Options) -> Result<Report, AutoTypeError> {
    let start = Instant::now();
    let posted = run(&imp::Os, &target.inner.focus, events(steps), options)?;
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
            }
        }
    }

    impl Platform for Fake {
        type Window = u32;
        type Element = u32;
        fn focus(&self) -> Option<F> {
            self.focus_reads.set(self.focus_reads.get() + 1);
            next(&self.focus)
        }
        fn modifiers_held(&self) -> bool {
            next(&self.modifiers)
        }
        fn hazard(&self) -> Option<AbortReason> {
            next(&self.hazard)
        }
        fn post(&self, _: &F, e: Event) -> Result<(), ()> {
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
        let steps = [Step::Text("ząb€"), Step::Tab, Step::Enter];
        assert_eq!(run(&p, &TARGET, events(&steps), fast()), Ok(6));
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
        // One read in the modifier wait, then one per event.
        assert_eq!(p.focus_reads.get(), 1 + 6);
    }

    #[test]
    fn focus_change_mid_sequence_stops_before_the_next_event() {
        let p = Fake::new();
        // wait, z, ą, then the field changes.
        *p.focus.borrow_mut() = vec![Some(TARGET), Some(TARGET), Some(TARGET), Some(f(10, 1, 999))];
        let r = run(&p, &TARGET, events(&[Step::Text("ząb")]), fast());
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
        let r = run(&p, &TARGET, events(&[Step::Text("ab")]), fast());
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
        let r = run(&p, &TARGET, events(&[Step::Text("a")]), fast());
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
            run(&p, &TARGET, events(&[Step::Text("a")]), fast()),
            Err(AutoTypeError::ModifiersHeld)
        );
    }

    #[test]
    fn modifier_pressed_mid_sequence_aborts() {
        let p = Fake::new();
        // wait: released; a: released; b: pressed.
        *p.modifiers.borrow_mut() = vec![false, false, true];
        let r = run(&p, &TARGET, events(&[Step::Text("ab")]), fast());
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
        let r = run(&p, &TARGET, events(&[Step::Text("ab")]), fast());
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
            run(&p, &TARGET, events(&[Step::Text("abc")]), fast()),
            Err(AutoTypeError::Injection { events_posted: 2 })
        );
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
}
