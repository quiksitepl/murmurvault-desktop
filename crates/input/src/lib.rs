//! Desktop input: KeePass-style auto-type and global-hotkey chord rules.
//!
//! * [`autotype`] types Unicode text into the focused window of another app
//!   (macOS `CGEventKeyboardSetUnicodeString`, Windows `SendInput` +
//!   `KEYEVENTF_UNICODE`), never through the clipboard. It waits for the
//!   hotkey's modifiers to be released, re-checks the foreground window before
//!   every character and refuses to type into an elevated window (Windows
//!   UIPI) or while Secure Input is on (macOS).
//! * [`chord`] decides which global chords are allowed: none that can
//!   produce a character (Ctrl+Alt = AltGr on Windows, bare ⌥ / ⇧⌥ on macOS).

pub mod autotype;
pub mod chord;
