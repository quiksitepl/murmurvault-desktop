//! macOS: CGEvent keyboard events carrying a Unicode string, posted at the
//! HID tap. Needs the Accessibility permission; without it the OS discards
//! posted events silently, so we check trust first.

use std::ffi::c_void;
use std::ptr;

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation_sys::base::{CFEqual, CFTypeRef};

use super::{AutoTypeError, Status, Step, TargetInfo};

type AXUIElementRef = CFTypeRef;
type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;

const K_AX_ERROR_SUCCESS: i32 = 0;
const K_CG_EVENT_SOURCE_STATE_PRIVATE: i32 = -1;
const K_CG_EVENT_SOURCE_STATE_HID_SYSTEM: i32 = 1;
const K_CG_HID_EVENT_TAP: u32 = 0;
const FLAG_SHIFT: u64 = 0x0002_0000;
const FLAG_CONTROL: u64 = 0x0004_0000;
const FLAG_OPTION: u64 = 0x0008_0000;
const FLAG_COMMAND: u64 = 0x0010_0000;
const KVK_TAB: u16 = 0x30;
const KVK_RETURN: u16 = 0x24;
/// Key code sent with Unicode-string events; the string wins over the code.
const KVK_UNICODE_CARRIER: u16 = 0;

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    static kAXTrustedCheckOptionPrompt: CFStringRef;
    fn AXIsProcessTrusted() -> bool;
    fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> bool;
    fn AXUIElementCreateSystemWide() -> AXUIElementRef;
    fn AXUIElementCopyAttributeValue(element: AXUIElementRef, attribute: CFStringRef, value: *mut CFTypeRef) -> i32;
    fn AXUIElementGetPid(element: AXUIElementRef, pid: *mut i32) -> i32;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceCreate(state: i32) -> CGEventSourceRef;
    fn CGEventCreateKeyboardEvent(source: CGEventSourceRef, keycode: u16, keydown: bool) -> CGEventRef;
    fn CGEventKeyboardSetUnicodeString(event: CGEventRef, length: usize, string: *const u16);
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventPost(tap: u32, event: CGEventRef);
    fn CGEventSourceFlagsState(state: i32) -> u64;
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
}

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn IsSecureEventInputEnabled() -> u8;
}

/// Owned CF object (Create/Copy rule), released on drop.
struct Owned(CFType);

impl Owned {
    /// # Safety
    /// `r` must be a +1 retained CF object or null.
    unsafe fn from_create(r: CFTypeRef) -> Option<Self> {
        if r.is_null() {
            None
        } else {
            // SAFETY: caller guarantees a +1 reference we now own.
            Some(Self(unsafe { CFType::wrap_under_create_rule(r) }))
        }
    }

    fn as_ptr(&self) -> CFTypeRef {
        self.0.as_CFTypeRef()
    }
}

fn copy_attribute(element: AXUIElementRef, name: &str) -> Option<Owned> {
    let attr = CFString::new(name);
    let mut value: CFTypeRef = ptr::null();
    // SAFETY: element is a live AXUIElement; value receives a +1 reference.
    let err = unsafe { AXUIElementCopyAttributeValue(element, attr.as_concrete_TypeRef(), &mut value) };
    if err == K_AX_ERROR_SUCCESS {
        // SAFETY: Copy rule.
        unsafe { Owned::from_create(value) }
    } else {
        None
    }
}

fn string_attribute(element: AXUIElementRef, name: &str) -> Option<String> {
    copy_attribute(element, name)?
        .0
        .downcast::<CFString>()
        .map(|s| s.to_string())
}

fn pid_of(element: AXUIElementRef) -> Option<i32> {
    let mut pid = 0;
    // SAFETY: element is a live AXUIElement.
    (unsafe { AXUIElementGetPid(element, &mut pid) } == K_AX_ERROR_SUCCESS).then_some(pid)
}

/// Focused application and its focused window, via the system-wide element.
fn focused() -> Option<(i32, Owned, Option<Owned>)> {
    // SAFETY: Create rule.
    let system = unsafe { Owned::from_create(AXUIElementCreateSystemWide()) }?;
    let app = copy_attribute(system.as_ptr(), "AXFocusedApplication")?;
    let pid = pid_of(app.as_ptr())?;
    let window = copy_attribute(app.as_ptr(), "AXFocusedWindow");
    Some((pid, app, window))
}

pub struct Target {
    pid: i32,
    window: Option<Owned>,
}

// SAFETY: the only CF object held is an AXUIElementRef. CF retain/release is
// thread-safe, and the element is an immutable token (pid + remote id) that
// is only passed to CFEqual and AX copy calls, which may run on any thread.
// The capture happens on the hotkey thread and typing on a worker thread.
unsafe impl Send for Target {}

fn secure_input_pid() -> Option<i32> {
    // SAFETY: Copy rule; may be null.
    let dict = unsafe { CGSessionCopyCurrentDictionary() };
    if dict.is_null() {
        return None;
    }
    // SAFETY: +1 dictionary we now own.
    let dict: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(dict) };
    dict.find(CFString::from_static_string("kCGSSessionSecureInputPID"))
        .and_then(|v| v.downcast::<CFNumber>())
        .and_then(|n| n.to_i32())
        .filter(|pid| *pid > 0)
}

fn secure_input_enabled() -> bool {
    // SAFETY: plain query.
    unsafe { IsSecureEventInputEnabled() != 0 }
}

pub fn status() -> Status {
    Status {
        os: "macos",
        // SAFETY: plain query.
        permitted: unsafe { AXIsProcessTrusted() },
        secure_input: secure_input_enabled(),
        secure_input_pid: secure_input_pid(),
        integrity_level: None,
    }
}

pub fn request_permission() -> bool {
    // SAFETY: the static is a valid CFString provided by the framework.
    let key = unsafe { CFString::wrap_under_get_rule(kAXTrustedCheckOptionPrompt) };
    let options = CFDictionary::from_CFType_pairs(&[(key, CFBoolean::true_value())]);
    // SAFETY: valid dictionary.
    unsafe { AXIsProcessTrustedWithOptions(options.as_concrete_TypeRef()) }
}

pub fn capture_target() -> Result<(Target, TargetInfo), AutoTypeError> {
    // SAFETY: plain query.
    if !unsafe { AXIsProcessTrusted() } {
        return Err(AutoTypeError::NotPermitted);
    }
    let (pid, app, window) = focused().ok_or(AutoTypeError::NoForeground)?;
    let app_title = string_attribute(app.as_ptr(), "AXTitle").unwrap_or_default();
    let window_title = window
        .as_ref()
        .and_then(|w| string_attribute(w.as_ptr(), "AXTitle"))
        .unwrap_or_default();
    let title = match (app_title.is_empty(), window_title.is_empty()) {
        (false, false) => format!("{app_title} — {window_title}"),
        (false, true) => app_title,
        _ => window_title,
    };
    Ok((Target { pid, window }, TargetInfo { pid, title }))
}

pub fn modifiers_held() -> bool {
    // SAFETY: plain query.
    let flags = unsafe { CGEventSourceFlagsState(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM) };
    flags & (FLAG_SHIFT | FLAG_CONTROL | FLAG_OPTION | FLAG_COMMAND) != 0
}

pub fn preflight(_target: &Target) -> Result<(), AutoTypeError> {
    // SAFETY: plain query.
    if !unsafe { AXIsProcessTrusted() } {
        return Err(AutoTypeError::NotPermitted);
    }
    if secure_input_enabled() {
        return Err(AutoTypeError::SecureInput {
            pid: secure_input_pid(),
        });
    }
    Ok(())
}

pub fn is_still_foreground(target: &Target) -> bool {
    let Some((pid, _app, window)) = focused() else {
        return false;
    };
    if pid != target.pid {
        return false;
    }
    match (&target.window, &window) {
        // SAFETY: both are live CF objects.
        (Some(a), Some(b)) => unsafe { CFEqual(a.as_ptr(), b.as_ptr()) != 0 },
        (None, None) => true,
        _ => false,
    }
}

fn post_key(keycode: u16, flags: u64, text: Option<&[u16]>) -> Result<(), ()> {
    // SAFETY: Create rule; a private source keeps the physical modifier state
    // out of our events.
    let source =
        unsafe { Owned::from_create(CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_PRIVATE) as CFTypeRef) }.ok_or(())?;
    for down in [true, false] {
        // SAFETY: valid source; Create rule.
        let event = unsafe {
            Owned::from_create(
                CGEventCreateKeyboardEvent(source.as_ptr() as CGEventSourceRef, keycode, down) as CFTypeRef,
            )
        }
        .ok_or(())?;
        let e = event.as_ptr() as CGEventRef;
        // SAFETY: e is a live CGEvent; text outlives the call.
        unsafe {
            CGEventSetFlags(e, flags);
            if let Some(units) = text {
                CGEventKeyboardSetUnicodeString(e, units.len(), units.as_ptr());
            }
            CGEventPost(K_CG_HID_EVENT_TAP, e);
        }
    }
    Ok(())
}

pub fn type_char(ch: char) -> Result<(), ()> {
    let mut units = [0u16; 2];
    let encoded = ch.encode_utf16(&mut units);
    post_key(KVK_UNICODE_CARRIER, 0, Some(encoded))
}

pub fn press_key(step: Step<'_>) -> Result<(), ()> {
    match step {
        Step::Tab => post_key(KVK_TAB, 0, None),
        Step::Enter => post_key(KVK_RETURN, 0, None),
        Step::Text(_) => Err(()),
    }
}

pub fn post_chord(keycode: u16, flags: u64) -> Result<(), AutoTypeError> {
    post_key(keycode, flags, None).map_err(|()| AutoTypeError::Injection { typed: 0 })
}
