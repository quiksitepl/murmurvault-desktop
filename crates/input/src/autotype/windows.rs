//! Windows: `SendInput` with `KEYEVENTF_UNICODE` (layout-independent; AltGr
//! never involved). UIPI silently drops input aimed at a window of a higher
//! integrity level and SendInput does not report it, so we compare integrity
//! levels first and refuse.

use std::mem::size_of;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_RETURN, VK_RWIN, VK_SHIFT, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId};

use super::{AutoTypeError, Status, Step, TargetInfo};

pub struct Target {
    /// HWND as an integer so the handle can cross threads.
    hwnd: isize,
}

fn foreground() -> Option<(HWND, u32)> {
    // SAFETY: plain query.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_invalid() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: hwnd may go stale; the call then returns 0 and pid stays 0.
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    (pid != 0).then_some((hwnd, pid))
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

/// None = cannot open the process at all (protected or elevated: treat as
/// higher than us).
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

pub fn capture_target() -> Result<(Target, TargetInfo), AutoTypeError> {
    let (hwnd, pid) = foreground().ok_or(AutoTypeError::NoForeground)?;
    let mut title = [0u16; 512];
    // SAFETY: buffer is valid for its length.
    let len = unsafe { GetWindowTextW(hwnd, &mut title) };
    let title = String::from_utf16_lossy(&title[..usize::try_from(len).unwrap_or(0)]);
    Ok((
        Target { hwnd: hwnd.0 as isize },
        TargetInfo {
            pid: i32::try_from(pid).unwrap_or(i32::MAX),
            title,
        },
    ))
}

pub fn modifiers_held() -> bool {
    [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN]
        .into_iter()
        // SAFETY: plain query; high bit set = key down.
        .any(|vk| unsafe { GetAsyncKeyState(i32::from(vk.0)) } < 0)
}

pub fn preflight(target: &Target) -> Result<(), AutoTypeError> {
    let (hwnd, pid) = foreground().ok_or(AutoTypeError::NoForeground)?;
    if hwnd.0 as isize != target.hwnd {
        return Err(AutoTypeError::ForegroundChanged { typed: 0 });
    }
    let ours = own_integrity().unwrap_or(0x2000);
    match integrity_of_pid(pid) {
        Some(theirs) if theirs <= ours => Ok(()),
        _ => Err(AutoTypeError::Elevated),
    }
}

pub fn is_still_foreground(target: &Target) -> bool {
    foreground().is_some_and(|(hwnd, _)| hwnd.0 as isize == target.hwnd)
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

fn send(inputs: &[INPUT]) -> Result<(), ()> {
    // SAFETY: inputs is a valid slice of INPUT.
    let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
    if sent as usize == inputs.len() {
        Ok(())
    } else {
        Err(())
    }
}

pub fn type_char(ch: char) -> Result<(), ()> {
    let mut units = [0u16; 2];
    let mut inputs = Vec::with_capacity(4);
    for unit in ch.encode_utf16(&mut units).iter() {
        inputs.push(key_input(VIRTUAL_KEY(0), *unit, KEYEVENTF_UNICODE));
        inputs.push(key_input(VIRTUAL_KEY(0), *unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
    }
    send(&inputs)
}

pub fn press_key(step: Step<'_>) -> Result<(), ()> {
    let vk = match step {
        Step::Tab => VK_TAB,
        Step::Enter => VK_RETURN,
        Step::Text(_) => return Err(()),
    };
    send(&[
        key_input(vk, 0, KEYBD_EVENT_FLAGS(0)),
        key_input(vk, 0, KEYEVENTF_KEYUP),
    ])
}
