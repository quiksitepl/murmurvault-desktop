//! Type text into another app's focused window, KeePass-style.
//!
//! Safety rules (plan Q12):
//! * wait until the hotkey's modifiers are physically released, or give up;
//! * capture the foreground window first and re-check it before every
//!   character; if it changed, stop and report how much was typed;
//! * refuse when the OS would silently drop or redirect synthetic input
//!   (macOS Secure Input, Windows UIPI) instead of typing a partial value;
//! * never touch the clipboard.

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

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// How long to wait for the hotkey's modifiers to be released.
    pub modifier_release_timeout: Duration,
    /// Pause after each key event pair; some apps drop faster input.
    pub key_delay: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            modifier_release_timeout: Duration::from_secs(3),
            key_delay: Duration::from_millis(8),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutoTypeError {
    /// macOS: the app lacks the Accessibility permission, so posted events are
    /// silently discarded.
    #[error("accessibility permission missing")]
    NotPermitted,
    /// macOS: another process has Secure Event Input on (a password field,
    /// a terminal with "Secure Keyboard Entry"). Synthetic keys won't arrive.
    #[error("secure input is enabled by pid {pid:?}")]
    SecureInput { pid: Option<i32> },
    /// Windows: the target runs at a higher integrity level (elevated), and
    /// UIPI drops our SendInput without telling us.
    #[error("target window is elevated (UIPI)")]
    Elevated,
    #[error("no foreground window")]
    NoForeground,
    #[error("modifier keys still held")]
    ModifiersHeld,
    /// The foreground window changed mid-sequence. `typed` characters had
    /// already been sent.
    #[error("foreground window changed after {typed} characters")]
    ForegroundChanged { typed: usize },
    /// The OS refused an injected event. `typed` characters had been sent.
    #[error("input injection failed after {typed} characters")]
    Injection { typed: usize },
    #[error("auto-type is not supported on this OS")]
    Unsupported,
}

/// What the app is about to type into.
#[derive(Debug, Clone, Serialize)]
pub struct TargetInfo {
    pub pid: i32,
    /// App or window title, for display and window matching (plan Q12).
    pub title: String,
}

/// An opaque handle on the foreground window at capture time.
pub struct Target {
    inner: imp::Target,
    pub info: TargetInfo,
}

/// Environment checks for the debug screen and preflight.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub os: &'static str,
    /// macOS Accessibility trust; always true on Windows.
    pub permitted: bool,
    /// macOS: pid holding Secure Event Input, if any.
    pub secure_input_pid: Option<i32>,
    pub secure_input: bool,
    /// Windows: this process's mandatory integrity level (RID), e.g. 0x2000.
    pub integrity_level: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub chars_typed: usize,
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

/// Captures the window that currently has focus.
pub fn capture_target() -> Result<Target, AutoTypeError> {
    let (inner, info) = imp::capture_target()?;
    Ok(Target { inner, info })
}

/// Blocks until no modifier key is held, or fails after `timeout`.
pub fn wait_for_modifiers_released(timeout: Duration) -> Result<(), AutoTypeError> {
    let start = Instant::now();
    while imp::modifiers_held() {
        if start.elapsed() >= timeout {
            return Err(AutoTypeError::ModifiersHeld);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(())
}

/// Types `steps` into `target`. Call [`capture_target`] when the hotkey fires,
/// before anything (a picker, an unlock prompt) can steal focus.
pub fn type_sequence(target: &Target, steps: &[Step<'_>], options: Options) -> Result<Report, AutoTypeError> {
    let start = Instant::now();
    wait_for_modifiers_released(options.modifier_release_timeout)?;
    imp::preflight(&target.inner)?;

    let mut typed = 0usize;
    for step in steps {
        match step {
            Step::Text(text) => {
                for ch in text.chars() {
                    ensure_same_target(target, typed)?;
                    imp::type_char(ch).map_err(|()| AutoTypeError::Injection { typed })?;
                    typed += 1;
                    std::thread::sleep(options.key_delay);
                }
            }
            Step::Tab | Step::Enter => {
                ensure_same_target(target, typed)?;
                imp::press_key(*step).map_err(|()| AutoTypeError::Injection { typed })?;
                std::thread::sleep(options.key_delay);
            }
        }
    }
    Ok(Report {
        chars_typed: typed,
        target: target.info.clone(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}

fn ensure_same_target(target: &Target, typed: usize) -> Result<(), AutoTypeError> {
    if imp::is_still_foreground(&target.inner) {
        Ok(())
    } else {
        Err(AutoTypeError::ForegroundChanged { typed })
    }
}

/// Posts a key chord (for probes that test global hotkeys). macOS only for
/// now; `keycode` is a macOS virtual key code, `flags` CGEventFlags.
#[cfg(target_os = "macos")]
pub fn post_chord(keycode: u16, flags: u64) -> Result<(), AutoTypeError> {
    imp::post_chord(keycode, flags)
}
