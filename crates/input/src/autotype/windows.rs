//! Windows: `SendInput` with `KEYEVENTF_UNICODE` (layout-independent; AltGr
//! never involved). UIPI silently drops input aimed at a window of a higher
//! integrity level and SendInput does not report it, so we compare integrity
//! levels at capture and refuse; an unreadable level is an error, never
//! assumed. SendInput goes to whatever has focus and cannot be aimed, so the
//! foreground window and its focused control are re-read right before each
//! single-character SendInput (residual race: docs/m0-report.md).

use std::mem::size_of;
use std::time::Instant;

use windows::core::{Interface, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, RPC_E_CHANGED_MODE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, CUIAutomation8, IUIAutomation, IUIAutomation2, IUIAutomationElement, IUIAutomationValuePattern,
    UIA_DocumentControlTypeId, UIA_ValuePatternId,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_RETURN, VK_RWIN, VK_SHIFT, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetGUIThreadInfo, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    GUITHREADINFO,
};
use zeroize::Zeroizing;

use super::{
    inherits_origin, is_browser_exe, AbortReason, AutoTypeError, Event, Focus, Page, Platform, Status, MAX_PARENTS,
    PAGE_BUDGET,
};

/// Foreground window and its thread's focused control, as integers so they
/// can cross threads. `None` when either cannot be read.
fn read_focus() -> Option<Focus<isize, isize>> {
    // SAFETY: plain query.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_invalid() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: hwnd may go stale; the call then returns 0.
    let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if tid == 0 || pid == 0 {
        return None;
    }
    let mut info = GUITHREADINFO {
        cbSize: size_of::<GUITHREADINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: info is sized; tid is the window's GUI thread.
    unsafe { GetGUIThreadInfo(tid, &mut info) }.ok()?;
    if info.hwndFocus.is_invalid() {
        return None;
    }
    Some(Focus {
        pid: i32::try_from(pid).ok()?,
        window: hwnd.0 as isize,
        element: info.hwndFocus.0 as isize,
    })
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Mandatory integrity level RID of a process token (0x2000 medium,
/// 0x3000 high, 0x4000 system).
fn integrity_of(process: HANDLE) -> Option<u32> {
    let mut token = HANDLE::default();
    // SAFETY: valid process handle; token receives a handle we then own.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
    let token = OwnedHandle(token);
    let mut needed = 0u32;
    // SAFETY: size query; expected to fail with ERROR_INSUFFICIENT_BUFFER.
    let _ = unsafe { GetTokenInformation(token.0, TokenIntegrityLevel, None, 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    // u64 storage keeps the buffer aligned for TOKEN_MANDATORY_LABEL.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: buffer is at least `needed` bytes.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .ok()?;
    // SAFETY: the API filled a TOKEN_MANDATORY_LABEL at the start of buf.
    let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let sid = label.Label.Sid;
    // SAFETY: sid points into buf, which outlives these reads.
    unsafe {
        let count = *GetSidSubAuthorityCount(sid);
        if count == 0 {
            return None;
        }
        Some(*GetSidSubAuthority(sid, u32::from(count - 1)))
    }
}

fn own_integrity() -> Option<u32> {
    // SAFETY: pseudo handle, no close needed.
    integrity_of(unsafe { GetCurrentProcess() })
}

/// None = cannot open the process or read its token (typical for elevated
/// and protected processes).
fn integrity_of_pid(pid: u32) -> Option<u32> {
    // SAFETY: plain call; returns a handle we own.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let process = OwnedHandle(process);
    integrity_of(process.0)
}

pub fn status() -> Status {
    Status {
        os: "windows",
        permitted: true,
        secure_input_pid: None,
        secure_input: false,
        integrity_level: own_integrity(),
    }
}

pub fn request_permission() -> bool {
    true
}

pub struct Captured {
    pub focus: Focus<isize, isize>,
}

/// The top-level window's title (`GetWindowTextW`), if it has one.
pub fn window_title(window: &isize) -> Option<String> {
    let hwnd = HWND(*window as *mut core::ffi::c_void);
    // SAFETY: plain query; a stale handle yields 0.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    let len = usize::try_from(len).ok().filter(|n| *n > 0)?;
    let mut buf = Zeroizing::new(vec![0u16; len + 1]);
    // SAFETY: the buffer holds len + 1 units, as the call is told.
    let got = unsafe { GetWindowTextW(hwnd, &mut buf) };
    let got = usize::try_from(got).ok().filter(|n| *n > 0)?;
    String::from_utf16(&buf[..got.min(len)]).ok()
}

/// The full path of a process's executable.
fn exe_path(pid: u32) -> Option<String> {
    // SAFETY: plain call; returns a handle we own.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let process = OwnedHandle(process);
    let mut buf = vec![0u16; 32_768];
    let mut len = u32::try_from(buf.len()).ok()?;
    // SAFETY: the buffer holds `len` units, as the call is told; it writes
    // back how many it filled.
    unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.ok()?;
    String::from_utf16(buf.get(..len as usize)?).ok()
}

/// Balances a successful `CoInitializeEx` on this thread.
struct ComGuard(bool);

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: paired with the successful CoInitializeEx above.
            unsafe { CoUninitialize() };
        }
    }
}

/// A Document's address (its Value pattern).
///
/// # Safety
/// COM is initialised on this thread.
unsafe fn value_of(document: &IUIAutomationElement) -> Option<Zeroizing<String>> {
    // SAFETY: live UIA element; errors come back as `Err`.
    let value: IUIAutomationValuePattern = unsafe { document.GetCurrentPatternAs(UIA_ValuePatternId) }.ok()?;
    // SAFETY: as above.
    let url = Zeroizing::new(unsafe { value.CurrentValue() }.ok()?.to_string());
    (!url.trim().is_empty()).then_some(url)
}

/// How long one UI Automation call may wait for the browser.
const UIA_TIMEOUT_MS: u32 = 500;

/// The address of the page that holds the focused element, through UI
/// Automation: the focused element must belong to `pid`; the nearest
/// Document control above it without an ARIA role (the frame that holds
/// the field) gives its Value, which Chromium and Firefox set to the page
/// address. A frame
/// without an origin of its own ([`inherits_origin`]) gives way to the
/// Document around it. `None` when the focus is outside a page (the
/// address bar), in another process (after an unlock in the palette the
/// palette has it), or anything cannot be read within [`PAGE_BUDGET`]; an
/// outer frame's address is never used instead of a frame's own.
fn document_url(pid: i32) -> Option<Zeroizing<String>> {
    // SAFETY: plain call. S_OK and S_FALSE are balanced by the guard; a
    // thread already in a single-threaded apartment can still use UIA.
    let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    // Declared first, dropped last: after every COM object below.
    let _com = ComGuard(init.is_ok());
    if init.is_err() && init != RPC_E_CHANGED_MODE {
        return None;
    }
    // SAFETY: COM is initialised on this thread. `CUIAutomation8` (Windows
    // 8 and later) gives the `IUIAutomation2` timeouts; the legacy class
    // does not.
    let automation: IUIAutomation = unsafe {
        CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER)
            .or_else(|_| CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER))
    }
    .ok()?;
    if let Ok(timeouts) = automation.cast::<IUIAutomation2>() {
        // SAFETY: live UIA object. Without them a hung browser blocks for
        // the default (minutes) while the auto-type slot is held.
        unsafe {
            let _ = timeouts.SetConnectionTimeout(UIA_TIMEOUT_MS);
            let _ = timeouts.SetTransactionTimeout(UIA_TIMEOUT_MS);
        }
    }
    let start = Instant::now();
    // SAFETY: live UIA objects; every call returns an error or an owned
    // interface.
    unsafe {
        let mut current = automation.GetFocusedElement().ok()?;
        if current.CurrentProcessId().ok()? != pid {
            return None;
        }
        let walker = automation.ControlViewWalker().ok()?;
        for _ in 0..MAX_PARENTS {
            if start.elapsed() >= PAGE_BUDGET {
                return None;
            }
            // A page can make a Document of its own (`role="document"`),
            // and with it a Value it chooses: frames have no ARIA role, so
            // a Document with one is only a part of the page around it.
            let frame = current.CurrentControlType().ok()? == UIA_DocumentControlTypeId
                && current.CurrentAriaRole().ok()?.is_empty();
            if frame {
                match value_of(&current) {
                    Some(url) if inherits_origin(&url) => {}
                    url => return url,
                }
            }
            current = walker.GetParentElement(&current).ok()?;
        }
    }
    None
}

pub fn page(captured: &Captured) -> Page {
    let pid = captured.focus.pid;
    // An app that can't be identified counts as a browser (fails closed).
    let browser = u32::try_from(pid)
        .ok()
        .and_then(exe_path)
        .is_none_or(|path| is_browser_exe(&path));
    let url = if browser { document_url(pid) } else { None };
    Page { browser, url }
}

pub fn capture() -> Result<Captured, AutoTypeError> {
    // SAFETY: plain query.
    if unsafe { GetForegroundWindow() }.is_invalid() {
        return Err(AutoTypeError::NoForeground);
    }
    let focus = read_focus().ok_or(AutoTypeError::NoFocusedElement)?;
    let ours = own_integrity().ok_or(AutoTypeError::IntegrityUnknown)?;
    let pid = u32::try_from(focus.pid).map_err(|_| AutoTypeError::NoForeground)?;
    match integrity_of_pid(pid) {
        Some(theirs) if theirs <= ours => Ok(Captured { focus }),
        theirs => Err(AutoTypeError::Elevated {
            target_integrity: theirs,
        }),
    }
}

pub struct Os;

impl Platform for Os {
    type Window = isize;
    type Element = isize;
    type Keys = Vec<INPUT>;

    fn focus(&self) -> Option<Focus<isize, isize>> {
        read_focus()
    }

    fn modifiers_held(&self) -> bool {
        [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN]
            .into_iter()
            // SAFETY: plain query; high bit set = key physically down.
            .any(|vk| unsafe { GetAsyncKeyState(i32::from(vk.0)) } < 0)
    }

    fn hazard(&self) -> Option<AbortReason> {
        None
    }

    fn secure_input_holder(&self) -> Option<i32> {
        None
    }

    fn fields_are_elements(&self) -> bool {
        false
    }

    fn takes_text(&self, _: &Self::Element) -> bool {
        // Fields drawn inside one window (Chromium, XAML) have no handle of
        // their own to ask; the focus checks still apply.
        true
    }

    fn prepare(&self, event: Event) -> Result<Vec<INPUT>, ()> {
        Ok(match event {
            Event::Char(ch) => {
                let mut units = [0u16; 2];
                let mut inputs = Vec::with_capacity(4);
                for unit in ch.encode_utf16(&mut units).iter() {
                    inputs.push(key_input(VIRTUAL_KEY(0), *unit, KEYEVENTF_UNICODE));
                    inputs.push(key_input(VIRTUAL_KEY(0), *unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                }
                inputs
            }
            Event::Tab => vk_pair(VK_TAB),
            Event::Enter => vk_pair(VK_RETURN),
        })
    }

    /// One SendInput call for the whole pair: down and up enter the input
    /// stream together, with nothing in between.
    fn post(&self, _target: &Focus<isize, isize>, keys: Vec<INPUT>) -> Result<(), ()> {
        send(&keys)
    }
}

fn key_input(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// One SendInput call per character, so the inputs of a character are
/// inserted atomically into the input stream.
fn send(inputs: &[INPUT]) -> Result<(), ()> {
    // SAFETY: inputs is a valid slice of INPUT.
    let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
    if sent as usize == inputs.len() {
        Ok(())
    } else {
        Err(())
    }
}

fn vk_pair(vk: VIRTUAL_KEY) -> Vec<INPUT> {
    vec![
        key_input(vk, 0, KEYBD_EVENT_FLAGS(0)),
        key_input(vk, 0, KEYEVENTF_KEYUP),
    ]
}
