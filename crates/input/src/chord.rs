//! Global hotkey chords and the rule that none may produce a character.
//!
//! Polish (and most Latin-extended) layouts type ą ć ę ł ń ó ś ź ż € with
//! AltGr, which Windows reports as Ctrl+Alt, and macOS types them with ⌥ or
//! ⇧⌥. A global hotkey on such a chord would swallow those letters in every
//! app, so settings reject them (plan Q9).

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Macos,
    Windows,
}

impl Os {
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "macos") {
            Some(Self::Macos)
        } else if cfg!(windows) {
            Some(Self::Windows)
        } else {
            None
        }
    }
}

/// A chord: modifiers plus one key. `meta` is ⌘ on macOS and the Windows key
/// on Windows; `alt` is ⌥ / Alt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chord {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
    /// Upper-case letter or digit ("A", "7"), or a named key ("F5", "Space").
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChordError {
    #[error("unrecognised chord")]
    Unparseable,
    /// Ctrl+Alt is AltGr on Windows: it types ą, ł, € and friends.
    #[error("Ctrl+Alt is AltGr on Windows and types characters such as ą ł €")]
    AltGr,
    /// ⌥ or ⇧⌥ alone types characters on macOS.
    #[error("Option without Command or Control types characters on macOS")]
    OptionOnly,
    /// No modifier, or Shift only: the chord would type its key.
    #[error("a global chord needs Ctrl, Alt, Command or the Windows key")]
    NoModifier,
    /// Taken by the operating system.
    #[error("reserved by the operating system")]
    Reserved,
}

impl Chord {
    /// Parses `"Ctrl+Win+A"`, `"Control+Command+K"`, `"⌃⌘A"`, `"Ctrl+Shift+F5"`.
    /// Modifier names: Ctrl/Control/⌃, Alt/Option/Opt/⌥, Shift/⇧,
    /// Win/Super/Meta/Cmd/Command/⌘.
    pub fn parse(input: &str) -> Result<Self, ChordError> {
        let mut chord = Chord {
            ctrl: false,
            alt: false,
            shift: false,
            meta: false,
            key: String::new(),
        };
        // Accept glyph form without separators: split glyphs off the front.
        let mut rest = input.trim();
        let mut tokens: Vec<String> = Vec::new();
        while let Some(first) = rest.chars().next().filter(|c| matches!(c, '⌃' | '⌥' | '⇧' | '⌘')) {
            tokens.push(first.to_string());
            rest = &rest[first.len_utf8()..];
        }
        tokens.extend(rest.split('+').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()));
        let Some((key, modifiers)) = tokens.split_last() else {
            return Err(ChordError::Unparseable);
        };
        for m in modifiers {
            match m.to_ascii_lowercase().as_str() {
                "ctrl" | "control" | "⌃" => chord.ctrl = true,
                "alt" | "option" | "opt" | "⌥" => chord.alt = true,
                "shift" | "⇧" => chord.shift = true,
                "win" | "super" | "meta" | "cmd" | "command" | "⌘" => chord.meta = true,
                _ => return Err(ChordError::Unparseable),
            }
        }
        chord.key = normalise_key(key).ok_or(ChordError::Unparseable)?;
        Ok(chord)
    }

    fn is_function_key(&self) -> bool {
        self.key
            .strip_prefix('F')
            .and_then(|n| n.parse::<u8>().ok())
            .is_some_and(|n| (1..=24).contains(&n))
    }

    /// Accelerator string for tauri-plugin-global-shortcut.
    pub fn accelerator(&self) -> String {
        let mut parts = Vec::new();
        if self.ctrl {
            parts.push("Control");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        if self.meta {
            parts.push("Super");
        }
        parts.push(&self.key);
        parts.join("+")
    }

    /// Human label for `os` (`⌃⌘A`, `Ctrl+Win+A`).
    pub fn label(&self, os: Os) -> String {
        match os {
            Os::Macos => {
                let mut s = String::new();
                if self.ctrl {
                    s.push('⌃');
                }
                if self.alt {
                    s.push('⌥');
                }
                if self.shift {
                    s.push('⇧');
                }
                if self.meta {
                    s.push('⌘');
                }
                s + &self.key
            }
            Os::Windows => {
                let mut parts = Vec::new();
                if self.ctrl {
                    parts.push("Ctrl");
                }
                if self.meta {
                    parts.push("Win");
                }
                if self.alt {
                    parts.push("Alt");
                }
                if self.shift {
                    parts.push("Shift");
                }
                parts.push(&self.key);
                parts.join("+")
            }
        }
    }
}

impl fmt::Display for Chord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.accelerator())
    }
}

fn normalise_key(key: &str) -> Option<String> {
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphanumeric() => Some(c.to_ascii_uppercase().to_string()),
        _ => {
            let upper = key.to_ascii_uppercase();
            let named = match upper.as_str() {
                "SPACE" => "Space",
                "TAB" => "Tab",
                "ENTER" | "RETURN" => "Enter",
                "ESC" | "ESCAPE" => "Escape",
                "BACKSPACE" => "Backspace",
                "DELETE" | "DEL" => "Delete",
                "HOME" => "Home",
                "END" => "End",
                "PAGEUP" => "PageUp",
                "PAGEDOWN" => "PageDown",
                "UP" => "ArrowUp",
                "DOWN" => "ArrowDown",
                "LEFT" => "ArrowLeft",
                "RIGHT" => "ArrowRight",
                f if f.starts_with('F') && f[1..].parse::<u8>().is_ok_and(|n| (1..=24).contains(&n)) => {
                    return Some(f.to_string())
                }
                _ => return None,
            };
            Some(named.to_string())
        }
    }
}

/// Chords the OS itself owns. Registration may "succeed" for some of them and
/// never fire, so they are rejected up front. Not exhaustive: M0 checks the
/// defaults on real machines, and registration failures surface in the UI.
pub fn reserved(os: Os, chord: &Chord) -> bool {
    let k = chord.key.as_str();
    match os {
        Os::Macos => {
            let ctrl_cmd = chord.ctrl && chord.meta && !chord.alt && !chord.shift;
            let cmd_only = chord.meta && !chord.ctrl && !chord.alt && !chord.shift;
            let cmd_shift = chord.meta && chord.shift && !chord.ctrl && !chord.alt;
            // ⌃⌘Q lock screen, ⌃⌘F full screen, ⌃⌘Space emoji, ⌃⌘D look up.
            (ctrl_cmd && matches!(k, "Q" | "F" | "Space" | "D"))
                // ⌘Q/W/H/M/Tab/Space are app or system staples.
                || (cmd_only && matches!(k, "Q" | "W" | "H" | "M" | "Tab" | "Space" | "C" | "V" | "X" | "A" | "Z"))
                // ⇧⌘3/4/5 screenshots.
                || (cmd_shift && matches!(k, "3" | "4" | "5"))
        }
        Os::Windows => {
            let win_ctrl = chord.meta && chord.ctrl && !chord.alt && !chord.shift;
            let win_only = chord.meta && !chord.ctrl && !chord.alt && !chord.shift;
            // Win+Ctrl: D new desktop, F4 close desktop, ←/→ switch, Enter
            // Narrator, O on-screen keyboard, Q Quick Assist, S speech, N
            // Narrator settings, C colour filters, F find computers.
            (win_ctrl && matches!(k, "D" | "F4" | "ArrowLeft" | "ArrowRight" | "Enter" | "O" | "Q" | "S" | "N" | "C" | "F"))
                // Win+letter is almost entirely taken by the shell.
                || (win_only && k.len() == 1)
                // F12 is reserved for the debugger in any combination
                // (RegisterHotKey docs).
                || k == "F12"
        }
    }
}

/// Validates a global chord for `os` (plan Q9).
pub fn validate(os: Os, chord: &Chord) -> Result<(), ChordError> {
    let produces_text = !chord.is_function_key();
    match os {
        Os::Windows => {
            if chord.ctrl && chord.alt {
                return Err(ChordError::AltGr);
            }
            if produces_text && !(chord.ctrl || chord.alt || chord.meta) {
                return Err(ChordError::NoModifier);
            }
        }
        Os::Macos => {
            // Bare ⌥ / ⇧⌥ types characters; with F-keys it is a system
            // modifier (⌥F1 = Displays, ⌥F10 = Sound…). Reject both.
            if chord.alt && !(chord.ctrl || chord.meta) {
                return Err(ChordError::OptionOnly);
            }
            if produces_text && !(chord.ctrl || chord.meta || chord.alt) {
                return Err(ChordError::NoModifier);
            }
        }
    }
    if reserved(os, chord) {
        return Err(ChordError::Reserved);
    }
    Ok(())
}

/// The plan's default global chords (Q9).
pub fn default_autotype() -> Chord {
    Chord::parse("Ctrl+Meta+A").expect("valid default")
}

/// The plan's default palette chord (Q9).
pub fn default_palette() -> Chord {
    Chord::parse("Ctrl+Meta+K").expect("valid default")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(os: Os, s: &str) -> Result<(), ChordError> {
        validate(os, &Chord::parse(s).unwrap())
    }

    #[test]
    fn defaults_are_allowed_on_both_oses() {
        for os in [Os::Macos, Os::Windows] {
            assert_eq!(validate(os, &default_autotype()), Ok(()));
            assert_eq!(validate(os, &default_palette()), Ok(()));
        }
        assert_eq!(default_autotype().label(Os::Macos), "⌃⌘A");
        assert_eq!(default_autotype().label(Os::Windows), "Ctrl+Win+A");
        assert_eq!(default_palette().accelerator(), "Control+Super+K");
    }

    #[test]
    fn windows_rejects_altgr_chords() {
        for s in [
            "Ctrl+Alt+A",
            "Ctrl+Alt+L",
            "Ctrl+Alt+E",
            "Ctrl+Alt+Shift+Z",
            "Ctrl+Alt+Win+K",
            "Ctrl+Alt+F5",
        ] {
            assert_eq!(check(Os::Windows, s), Err(ChordError::AltGr), "{s}");
        }
        // Same chords are fine on macOS (no AltGr there).
        assert_eq!(check(Os::Macos, "Ctrl+Alt+A"), Ok(()));
    }

    #[test]
    fn macos_rejects_bare_option_and_shift_option() {
        for s in ["⌥A", "⌥L", "⇧⌥E", "Option+Shift+Z", "Alt+4"] {
            assert_eq!(check(Os::Macos, s), Err(ChordError::OptionOnly), "{s}");
        }
        assert_eq!(check(Os::Macos, "⌥⌘A"), Ok(()));
        assert_eq!(check(Os::Macos, "⌃⌥A"), Ok(()));
        // Alt+letter does not type on Windows.
        assert_eq!(check(Os::Windows, "Alt+Shift+A"), Ok(()));
    }

    #[test]
    fn chords_without_a_real_modifier_are_rejected() {
        for os in [Os::Macos, Os::Windows] {
            assert_eq!(check(os, "A"), Err(ChordError::NoModifier));
            assert_eq!(check(os, "Shift+A"), Err(ChordError::NoModifier));
            assert_eq!(check(os, "Shift+Space"), Err(ChordError::NoModifier));
            // Function keys type nothing.
            assert_eq!(check(os, "F9"), Ok(()));
        }
    }

    #[test]
    fn known_os_chords_are_reserved() {
        assert_eq!(check(Os::Macos, "⌃⌘Q"), Err(ChordError::Reserved));
        assert_eq!(check(Os::Macos, "⌃⌘Space"), Err(ChordError::Reserved));
        assert_eq!(check(Os::Macos, "⇧⌘4"), Err(ChordError::Reserved));
        assert_eq!(check(Os::Windows, "Ctrl+Win+D"), Err(ChordError::Reserved));
        assert_eq!(check(Os::Windows, "Win+L"), Err(ChordError::Reserved));
        assert_eq!(check(Os::Windows, "Ctrl+Win+Left"), Err(ChordError::Reserved));
        for s in ["F12", "Ctrl+F12", "Ctrl+Shift+F12", "Ctrl+Win+F12", "Alt+F12"] {
            assert_eq!(check(Os::Windows, s), Err(ChordError::Reserved), "{s}");
        }
        assert_eq!(check(Os::Windows, "Ctrl+Shift+F11"), Ok(()));
        // F12 is not special on macOS.
        assert_eq!(check(Os::Macos, "⌃⌘F12"), Ok(()));
    }

    #[test]
    fn macos_rejects_option_with_function_keys() {
        for s in ["⌥F1", "⌥F10", "⇧⌥F5", "Option+F12"] {
            assert_eq!(check(Os::Macos, s), Err(ChordError::OptionOnly), "{s}");
        }
        assert_eq!(check(Os::Macos, "⌃⌥F1"), Ok(()));
        assert_eq!(check(Os::Macos, "⌥⌘F1"), Ok(()));
        assert_eq!(check(Os::Macos, "F9"), Ok(()));
    }

    #[test]
    fn parses_names_and_glyphs() {
        assert_eq!(
            Chord::parse("⌃⌘A").unwrap(),
            Chord::parse("control + command + a").unwrap()
        );
        assert_eq!(Chord::parse("Ctrl+Win+k").unwrap().key, "K");
        assert_eq!(Chord::parse("Ctrl+Shift+f12").unwrap().key, "F12");
        assert_eq!(Chord::parse("Ctrl+Hyper+A"), Err(ChordError::Unparseable));
        assert_eq!(Chord::parse("Ctrl+ą"), Err(ChordError::Unparseable));
        assert_eq!(Chord::parse(""), Err(ChordError::Unparseable));
        assert_eq!(Chord::parse("Ctrl+F25"), Err(ChordError::Unparseable));
    }
}
