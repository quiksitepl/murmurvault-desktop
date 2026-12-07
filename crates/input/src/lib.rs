//! Desktop input: KeePass-style auto-type and global-hotkey chord rules.
//!
//! * [`autotype`] types Unicode text into the focused window of another app
//!   (macOS `CGEventKeyboardSetUnicodeString`, Windows `SendInput` +
//!   `KEYEVENTF_UNICODE`), never through the clipboard. It waits for the
//!   hotkey's modifiers to be released, re-checks app, window, focused
//!   element, modifiers and (macOS) trust + Secure Input before every event,
//!   and refuses to type into an elevated window (Windows UIPI).
//! * [`chord`] decides which global chords are allowed: none that can
//!   produce a character (Ctrl+Alt = AltGr on Windows, bare ⌥ / ⇧⌥ on macOS), and none the OS
//!   reserves.
//! * [`focus`] remembers which app was in front before ours and hands focus
//!   back to it (the palette).

pub mod autotype;
pub mod chord;
pub mod focus;
