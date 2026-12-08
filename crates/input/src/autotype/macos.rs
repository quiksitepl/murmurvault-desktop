//! macOS: CGEvent keyboard events carrying a Unicode string, posted to the
//! captured process only (`CGEventPostToPid`). Needs the Accessibility
//! permission; without it the OS discards posted events silently, so trust is
//! checked at capture and before every event.

use std::ffi::c_void;
use std::ptr;
use std::time::Instant;

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation::url::CFURL;
use core_foundation_sys::base::{CFEqual, CFTypeRef};
use zeroize::Zeroizing;

use super::{
    confirm_capture, inherits_origin, is_browser_bundle, AbortReason, AutoTypeError, Event, Focus, Page, Platform,
    PreFocus, Status, MAX_PARENTS, PAGE_BUDGET,
};

type AXUIElementRef = CFTypeRef;
type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;

const K_AX_ERROR_SUCCESS: i32 = 0;
const K_CG_EVENT_SOURCE_STATE_PRIVATE: i32 = -1;
const K_CG_EVENT_SOURCE_STATE_HID_SYSTEM: i32 = 1;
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
    // `Boolean` is an unsigned char: bind as u8 and compare with 0.
    fn AXIsProcessTrusted() -> u8;
    fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> u8;
    fn AXUIElementCreateSystemWide() -> AXUIElementRef;
    fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
    fn AXUIElementCopyAttributeValue(element: AXUIElementRef, attribute: CFStringRef, value: *mut CFTypeRef) -> i32;
    fn AXUIElementSetAttributeValue(element: AXUIElementRef, attribute: CFStringRef, value: CFTypeRef) -> i32;
    fn AXUIElementGetPid(element: AXUIElementRef, pid: *mut i32) -> i32;
    fn AXUIElementSetMessagingTimeout(element: AXUIElementRef, seconds: f32) -> i32;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceCreate(state: i32) -> CGEventSourceRef;
    fn CGEventCreateKeyboardEvent(source: CGEventSourceRef, keycode: u16, keydown: bool) -> CGEventRef;
    fn CGEventKeyboardSetUnicodeString(event: CGEventRef, length: usize, string: *const u16);
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventPostToPid(pid: i32, event: CGEventRef);
    fn CGEventSourceFlagsState(state: i32) -> u64;
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
}

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn IsSecureEventInputEnabled() -> u8;
}

/// Owned CF object (Create/Copy rule), released on drop; a clone retains
/// it. Equality is `CFEqual`, which for AXUIElements compares the remote
/// element identity.
#[derive(Clone)]
pub struct AxRef(CFType);

impl AxRef {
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

impl PartialEq for AxRef {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: both are live CF objects.
        unsafe { CFEqual(self.as_ptr(), other.as_ptr()) != 0 }
    }
}

// SAFETY: AxRef only holds AXUIElementRefs. CF retain/release is thread-safe,
// and an AXUIElement is an immutable token (pid + remote id) that is only
// passed to CFEqual and AX copy calls, which may run on any thread. Capture
// happens on the hotkey thread and typing on a worker thread.
unsafe impl Send for AxRef {}

fn copy_attribute(element: AXUIElementRef, name: &str) -> Option<AxRef> {
    let attr = CFString::new(name);
    let mut value: CFTypeRef = ptr::null();
    // SAFETY: element is a live AXUIElement; value receives a +1 reference.
    let err = unsafe { AXUIElementCopyAttributeValue(element, attr.as_concrete_TypeRef(), &mut value) };
    if err == K_AX_ERROR_SUCCESS {
        // SAFETY: Copy rule.
        unsafe { AxRef::from_create(value) }
    } else {
        None
    }
}

fn pid_of(element: AXUIElementRef) -> Option<i32> {
    let mut pid = 0;
    // SAFETY: element is a live AXUIElement.
    (unsafe { AXUIElementGetPid(element, &mut pid) } == K_AX_ERROR_SUCCESS && pid > 0).then_some(pid)
}

/// The focused application's AX element and pid.
///
/// The system-wide `AXFocusedApplication` is the first choice. Chrome has
/// been seen frontmost with that attribute returning `kAXErrorNoValue`
/// (-25212) on every read, so when it has no value the frontmost app from
/// `NSWorkspace` is used instead. Both name the app that receives keyboard
/// focus; the window and element checks that follow are the same either way.
fn focused_app() -> Option<(AxRef, i32)> {
    // SAFETY: Create rule.
    let system = unsafe { AxRef::from_create(AXUIElementCreateSystemWide()) }?;
    if let Some(app) = copy_attribute(system.as_ptr(), "AXFocusedApplication") {
        let pid = pid_of(app.as_ptr())?;
        return Some((app, pid));
    }
    let pid = frontmost_pid()?;
    // SAFETY: Create rule.
    let app = unsafe { AxRef::from_create(AXUIElementCreateApplication(pid)) }?;
    Some((app, pid))
}

fn frontmost_pid() -> Option<i32> {
    let app = objc2_app_kit::NSWorkspace::sharedWorkspace().frontmostApplication()?;
    Some(app.processIdentifier()).filter(|pid| *pid > 0)
}

/// Focused app, its focused window and its focused element. Any missing part
/// is `None`: the caller treats that as "unknown", never as a match.
fn read_focus() -> Option<Focus<AxRef, AxRef>> {
    let (app, pid) = focused_app()?;
    let window = copy_attribute(app.as_ptr(), "AXFocusedWindow")?;
    let element = copy_attribute(app.as_ptr(), "AXFocusedUIElement")?;
    // The element must belong to the same process as the app.
    (pid_of(element.as_ptr())? == pid).then_some(Focus { pid, window, element })
}

const K_AX_ERROR_ATTRIBUTE_UNSUPPORTED: i32 = -25205;

fn ax_bool(element: AXUIElementRef, name: &str) -> Option<bool> {
    copy_attribute(element, name)
        .and_then(|v| v.0.downcast::<CFBoolean>())
        .map(bool::from)
}

fn ax_set_true(element: AXUIElementRef, name: &str) -> i32 {
    let attr = CFString::new(name);
    // SAFETY: live element, valid CFBoolean; an unsupported attribute only
    // returns an error code.
    unsafe {
        AXUIElementSetAttributeValue(
            element,
            attr.as_concrete_TypeRef(),
            CFBoolean::true_value().as_CFTypeRef(),
        )
    }
}

/// Asks the app to build its accessibility tree, so the focused element is a
/// real field instead of the window or a web area. Returns true when this
/// call may just have built it; `confirm_capture` then refuses the capture
/// (`AccessibilityNotReady`) and the next hotkey press, with the tree
/// already on, captures normally.
///
/// * Electron honours `AXManualAccessibility` (Chrome rejects it as
///   unsupported). Built when the set succeeds and it was not already on.
/// * Chrome builds its tree only for `AXEnhancedUserInterface`, the
///   attribute VoiceOver sets. It is set only when no real field was found
///   (`field_missing`), because some apps change window animation under it.
///   Chrome answers the set with `kAXErrorNotImplemented` yet builds the
///   tree, so anything but "unsupported" counts, unless it was already on.
fn request_tree(pid: i32, field_missing: bool) -> bool {
    // SAFETY: Create rule.
    let Some(app) = (unsafe { AxRef::from_create(AXUIElementCreateApplication(pid)) }) else {
        return false;
    };
    let manual_was_on = ax_bool(app.as_ptr(), "AXManualAccessibility") == Some(true);
    let manual = ax_set_true(app.as_ptr(), "AXManualAccessibility") == K_AX_ERROR_SUCCESS && !manual_was_on;
    let enhanced = field_missing && {
        let was_on = ax_bool(app.as_ptr(), "AXEnhancedUserInterface") == Some(true);
        ax_set_true(app.as_ptr(), "AXEnhancedUserInterface") != K_AX_ERROR_ATTRIBUTE_UNSUPPORTED && !was_on
    };
    manual || enhanced
}

fn trusted() -> bool {
    // SAFETY: plain query.
    unsafe { AXIsProcessTrusted() != 0 }
}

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
        permitted: trusted(),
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
    unsafe { AXIsProcessTrustedWithOptions(options.as_concrete_TypeRef()) != 0 }
}

/// Roles that stand in for a field rather than being one: what Chromium and
/// Electron report as focused before their accessibility tree is built.
const PLACEHOLDER_ROLES: [&str; 3] = ["AXWindow", "AXWebArea", "AXApplication"];

/// Roles that take typed text: where a Tab may move the rest of the
/// sequence (password and search fields are `AXTextField`s with the
/// `AXSecureTextField` / `AXSearchField` subroles).
const TEXT_ROLES: [&str; 3] = ["AXTextField", "AXTextArea", "AXComboBox"];

/// True when the focused element is the window itself or a placeholder role,
/// so it cannot identify the field the hotkey was pressed in. An unreadable
/// role also counts: capture must not guess.
fn is_placeholder(element: &AxRef, window: &AxRef) -> bool {
    if element == window {
        return true;
    }
    let role = copy_attribute(element.as_ptr(), "AXRole")
        .and_then(|r| r.0.downcast::<CFString>())
        .map(|r| r.to_string());
    match role {
        Some(role) => PLACEHOLDER_ROLES.contains(&role.as_str()),
        None => true,
    }
}

/// Probe diagnostics: the AX error code (0 = success) of each capture read,
/// in order, plus the focused element's role. No titles or values.
pub fn diagnose() -> Vec<(&'static str, String)> {
    fn step(element: AXUIElementRef, name: &str) -> (Option<AxRef>, String) {
        let attr = CFString::new(name);
        let mut value: CFTypeRef = ptr::null();
        // SAFETY: element is a live AXUIElement; value receives a +1 reference.
        let err = unsafe { AXUIElementCopyAttributeValue(element, attr.as_concrete_TypeRef(), &mut value) };
        // SAFETY: Copy rule.
        let owned = if err == K_AX_ERROR_SUCCESS {
            unsafe { AxRef::from_create(value) }
        } else {
            None
        };
        (owned, err.to_string())
    }
    let mut out = Vec::new();
    // SAFETY: Create rule.
    let Some(system) = (unsafe { AxRef::from_create(AXUIElementCreateSystemWide()) }) else {
        out.push(("system_wide", "null".into()));
        return out;
    };
    let (app, e) = step(system.as_ptr(), "AXFocusedApplication");
    out.push(("focused_application", e));
    out.push((
        "frontmost_pid",
        frontmost_pid().map_or("none".into(), |p| p.to_string()),
    ));
    let app = app.or_else(|| focused_app().map(|(a, _)| a));
    let Some(app) = app else { return out };
    out.push(("pid", pid_of(app.as_ptr()).map_or("none".into(), |p| p.to_string())));
    let (window, e) = step(app.as_ptr(), "AXFocusedWindow");
    out.push(("focused_window", e));
    let (_, e) = step(app.as_ptr(), "AXMainWindow");
    out.push(("main_window", e));
    let (_, e) = step(app.as_ptr(), "AXWindows");
    out.push(("windows", e));
    let (element, e) = step(app.as_ptr(), "AXFocusedUIElement");
    out.push(("focused_element", e));
    let (manual, e) = step(app.as_ptr(), "AXManualAccessibility");
    out.push((
        "manual_accessibility_read",
        match manual.and_then(|v| v.0.downcast::<CFBoolean>()) {
            Some(b) => bool::from(b).to_string(),
            None => e,
        },
    ));
    let (enhanced, e) = step(app.as_ptr(), "AXEnhancedUserInterface");
    out.push((
        "enhanced_ui_read",
        match enhanced.and_then(|v| v.0.downcast::<CFBoolean>()) {
            Some(b) => bool::from(b).to_string(),
            None => e,
        },
    ));
    if let Some(element) = element {
        let role = copy_attribute(element.as_ptr(), "AXRole")
            .and_then(|r| r.0.downcast::<CFString>())
            .map_or("unreadable".into(), |r| r.to_string());
        out.push(("element_role", role));
        if let Some(w) = window {
            out.push(("element_is_window", (element == w).to_string()));
        }
    }
    out
}

pub struct Captured {
    pub focus: Focus<AxRef, AxRef>,
}

/// The window's `AXTitle`, if it has a readable one.
pub fn window_title(window: &AxRef) -> Option<String> {
    copy_attribute(window.as_ptr(), "AXTitle")
        .and_then(|t| t.0.downcast::<CFString>())
        .map(|t| t.to_string())
}

/// The element's `AXRole`, if readable.
fn role_of(element: AXUIElementRef) -> Option<String> {
    copy_attribute(element, "AXRole")
        .and_then(|r| r.0.downcast::<CFString>())
        .map(|r| r.to_string())
}

/// Whether a running app is a known browser by its bundle id. `None`: no
/// such running app (it can't be identified). An app without a bundle id
/// (a plain executable) is not a known browser.
fn known_browser(pid: i32) -> Option<bool> {
    // A worker thread has no autorelease pool of its own.
    objc2::rc::autoreleasepool(|_| {
        let app = objc2_app_kit::NSRunningApplication::runningApplicationWithProcessIdentifier(pid)?;
        Some(
            app.bundleIdentifier()
                .is_some_and(|id| is_browser_bundle(&id.to_string())),
        )
    })
}

/// How long one accessibility read on the way up may take.
const STEP_TIMEOUT_SECS: f32 = 0.25;

/// A web area's `AXURL` (a CFURL; some apps give a string).
fn url_of(web_area: &AxRef) -> Option<Zeroizing<String>> {
    let value = copy_attribute(web_area.as_ptr(), "AXURL")?;
    let url = match value.0.downcast::<CFURL>() {
        Some(url) => url.get_string().to_string(),
        None => value.0.downcast::<CFString>()?.to_string(),
    };
    let url = Zeroizing::new(url);
    (!url.trim().is_empty()).then_some(url)
}

/// Where the walk up from the field ended.
enum WebArea {
    /// Reached the captured window without passing a web area: the field
    /// is not web content.
    Outside,
    /// The nearest web area with an origin of its own: its address, `None`
    /// when unreadable.
    Inside(Option<Zeroizing<String>>),
    /// The walk could not finish (too deep, too slow, a read failed): it
    /// may be web content, so it counts as such (fails closed).
    Unknown,
}

/// Walks up from `element` (at most [`MAX_PARENTS`] steps, within
/// [`PAGE_BUDGET`]) to the nearest `AXWebArea`, the frame that holds the
/// field. A frame without an origin of its own ([`inherits_origin`]) gives
/// way to the web area around it; any other frame's address, readable or
/// not, is never replaced by an outer frame's. Only reaching the captured
/// window itself (compared as an AX object, not by role: a page chooses
/// the roles of its own elements) means the field is outside any page
/// (browser chrome, such as the address bar, or a native app).
fn web_area(element: &AxRef, window: &AxRef) -> WebArea {
    let start = Instant::now();
    let mut inside = false;
    let mut current = element.clone();
    for _ in 0..MAX_PARENTS {
        if start.elapsed() >= PAGE_BUDGET {
            return WebArea::Unknown;
        }
        if current == *window {
            // Above every page: an `about:` frame at the top has no
            // address to give.
            return if inside {
                WebArea::Inside(None)
            } else {
                WebArea::Outside
            };
        }
        // SAFETY: live element. The timeout stays with the AX object, the
        // captured field's included (it is only compared after this).
        unsafe { AXUIElementSetMessagingTimeout(current.as_ptr(), STEP_TIMEOUT_SECS) };
        match role_of(current.as_ptr()).as_deref() {
            None => return WebArea::Unknown,
            Some("AXWebArea") => {
                inside = true;
                match url_of(&current) {
                    Some(url) if inherits_origin(&url) => {}
                    url => return WebArea::Inside(url),
                }
            }
            Some(_) => {}
        }
        match copy_attribute(current.as_ptr(), "AXParent") {
            Some(parent) => current = parent,
            None => return WebArea::Unknown,
        }
    }
    WebArea::Unknown
}

/// A browser: a known one, any app whose field sits in a web area (its
/// title is the page's) or may (the walk could not finish), or an app that
/// can't be identified.
pub fn page(captured: &Captured) -> Page {
    let known = known_browser(captured.focus.pid);
    let (web, url) = match web_area(&captured.focus.element, &captured.focus.window) {
        WebArea::Outside => (false, None),
        WebArea::Inside(url) => (true, url),
        WebArea::Unknown => (true, None),
    };
    // An address comes only from a web area, which makes it a browser.
    Page {
        browser: known.unwrap_or(true) || web,
        url,
    }
}

pub fn capture() -> Result<Captured, AutoTypeError> {
    if !trusted() {
        return Err(AutoTypeError::NotPermitted);
    }
    if secure_input_enabled() {
        return Err(AutoTypeError::SecureInput {
            pid: secure_input_pid(),
        });
    }
    // Snapshot first: the app, window and (if it already exposes one) the
    // field the person was in when the hotkey fired.
    let (app, pid) = focused_app().ok_or(AutoTypeError::NoForeground)?;
    let window = copy_attribute(app.as_ptr(), "AXFocusedWindow").ok_or(AutoTypeError::NoForeground)?;
    let element = copy_attribute(app.as_ptr(), "AXFocusedUIElement")
        .filter(|e| pid_of(e.as_ptr()) == Some(pid))
        .filter(|e| !is_placeholder(e, &window));
    let before = PreFocus { pid, window, element };
    // Then ask for the tree, read twice more, and keep the capture only if
    // it still describes that snapshot (see `confirm_capture`).
    let tree_built = request_tree(pid, before.element.is_none());
    let after = read_focus();
    let again = read_focus();
    let focus = confirm_capture(before, tree_built, after, again)?;
    Ok(Captured { focus })
}

pub struct Os;

impl Platform for Os {
    type Window = AxRef;
    type Element = AxRef;
    type Keys = KeyPair;

    fn focus(&self) -> Option<Focus<AxRef, AxRef>> {
        read_focus()
    }

    fn modifiers_held(&self) -> bool {
        // SAFETY: plain query of the physical (HID) modifier state.
        let flags = unsafe { CGEventSourceFlagsState(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM) };
        flags & (FLAG_SHIFT | FLAG_CONTROL | FLAG_OPTION | FLAG_COMMAND) != 0
    }

    fn hazard(&self) -> Option<AbortReason> {
        if !trusted() {
            Some(AbortReason::PermissionLost)
        } else if secure_input_enabled() {
            Some(AbortReason::SecureInput)
        } else {
            None
        }
    }

    fn secure_input_holder(&self) -> Option<i32> {
        secure_input_pid()
    }

    fn fields_are_elements(&self) -> bool {
        true
    }

    fn takes_text(&self, element: &AxRef) -> bool {
        let role = copy_attribute(element.as_ptr(), "AXRole")
            .and_then(|r| r.0.downcast::<CFString>())
            .map(|r| r.to_string());
        role.is_some_and(|r| TEXT_ROLES.contains(&r.as_str()))
    }

    fn prepare(&self, event: Event) -> Result<KeyPair, ()> {
        let mut units = [0u16; 2];
        match event {
            Event::Char(ch) => key_pair(KVK_UNICODE_CARRIER, Some(ch.encode_utf16(&mut units))),
            Event::Tab => key_pair(KVK_TAB, None),
            Event::Enter => key_pair(KVK_RETURN, None),
        }
    }

    fn post(&self, target: &Focus<AxRef, AxRef>, keys: KeyPair) -> Result<(), ()> {
        // Down then up, back to back: no check between them, so a key is
        // never left logically held.
        for event in &keys.0 {
            // SAFETY: live CGEvent; delivered to the captured process only.
            unsafe { CGEventPostToPid(target.pid, event.as_ptr() as CGEventRef) };
        }
        Ok(())
    }
}

/// A built key-down + key-up pair (CGEvents, owned).
pub struct KeyPair([AxRef; 2]);

fn key_pair(keycode: u16, text: Option<&[u16]>) -> Result<KeyPair, ()> {
    // SAFETY: Create rule; a private source keeps the physical modifier state
    // out of our events.
    let source =
        unsafe { AxRef::from_create(CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_PRIVATE) as CFTypeRef) }.ok_or(())?;
    // Build both events up front so a failure never leaves a key "down".
    let mut pair = Vec::with_capacity(2);
    for down in [true, false] {
        // SAFETY: valid source; Create rule.
        let event = unsafe {
            AxRef::from_create(
                CGEventCreateKeyboardEvent(source.as_ptr() as CGEventSourceRef, keycode, down) as CFTypeRef,
            )
        }
        .ok_or(())?;
        let e = event.as_ptr() as CGEventRef;
        // SAFETY: e is a live CGEvent; text outlives the call.
        unsafe {
            CGEventSetFlags(e, 0);
            if let Some(units) = text {
                CGEventKeyboardSetUnicodeString(e, units.len(), units.as_ptr());
            }
        }
        pair.push(event);
    }
    let [down, up]: [AxRef; 2] = pair.try_into().map_err(|_| ())?;
    Ok(KeyPair([down, up]))
}
