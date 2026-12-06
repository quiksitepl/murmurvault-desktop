//! OS events that lock every vault (plan Q14): screen lock, system sleep,
//! user switch. Quit is handled where the app exits (`lib.rs`).
//!
//! - macOS: `com.apple.screenIsLocked` (distributed), and the workspace's
//!   `WillSleep` and `SessionDidResignActive` (fast user switching).
//! - Windows: a hidden window on its own thread registered for session
//!   notifications (`WTS_SESSION_LOCK`, console/remote disconnect, logoff)
//!   and suspend (`PBT_APMSUSPEND`).

use murmurvault_vault::LockReason;
use tauri::{AppHandle, Runtime};

/// Start watching. Observers live for the rest of the process.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    imp::watch(Box::new(move |reason| crate::unlock::lock_all(&app, reason)));
}

type OnLock = Box<dyn Fn(LockReason) + Send + Sync + 'static>;

#[cfg(target_os = "macos")]
mod imp {
    use std::ptr::NonNull;
    use std::sync::Arc;

    use block2::RcBlock;
    use murmurvault_vault::LockReason;
    use objc2_app_kit::{NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification};
    use objc2_foundation::{NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSString};

    use super::OnLock;

    fn observe(center: &NSNotificationCenter, name: &NSString, on_lock: &Arc<OnLock>, reason: LockReason) {
        let on_lock = on_lock.clone();
        let block = RcBlock::new(move |_: NonNull<NSNotification>| on_lock(reason));
        // SAFETY: no object filter, no queue (delivered on the posting
        // thread), and the block only calls a Send + Sync closure.
        let token = unsafe { center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &block) };
        // The registration lasts for the process: keep the token alive.
        std::mem::forget(token);
    }

    pub fn watch(on_lock: OnLock) {
        let on_lock = Arc::new(on_lock);
        let distributed = NSDistributedNotificationCenter::defaultCenter();
        observe(
            &distributed,
            &NSString::from_str("com.apple.screenIsLocked"),
            &on_lock,
            LockReason::ScreenLocked,
        );
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: AppKit's exported notification-name constants.
        let (sleep, resign) = unsafe {
            (
                NSWorkspaceWillSleepNotification,
                NSWorkspaceSessionDidResignActiveNotification,
            )
        };
        observe(&workspace, sleep, &on_lock, LockReason::Sleep);
        observe(&workspace, resign, &on_lock, LockReason::SessionSwitch);
    }
}

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;

    use murmurvault_vault::LockReason;
    use windows::core::w;
    use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW, TranslateMessage,
        DEVICE_NOTIFY_WINDOW_HANDLE, MSG, PBT_APMSUSPEND, WINDOW_EX_STYLE, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
        WNDCLASSW, WS_OVERLAPPED, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
    };

    use super::OnLock;

    static ON_LOCK: OnceLock<OnLock> = OnceLock::new();

    fn fire(reason: LockReason) {
        if let Some(cb) = ON_LOCK.get() {
            cb(reason);
        }
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_WTSSESSION_CHANGE => match wparam.0 as u32 {
                WTS_SESSION_LOCK => fire(LockReason::ScreenLocked),
                WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT | WTS_SESSION_LOGOFF => fire(LockReason::SessionSwitch),
                _ => {}
            },
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMSUSPEND => fire(LockReason::Sleep),
            _ => {}
        }
        // SAFETY: forwarding the message this procedure was given.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn watch(on_lock: OnLock) {
        if ON_LOCK.set(on_lock).is_err() {
            return;
        }
        let _ = std::thread::Builder::new().name("lock-triggers".into()).spawn(|| {
            // SAFETY: plain Win32 window setup on this thread; the window
            // and its message loop live as long as the process.
            unsafe {
                let Ok(module) = GetModuleHandleW(None) else {
                    return;
                };
                let class = w!("MurmurVaultLockTriggers");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wndproc),
                    hInstance: module.into(),
                    lpszClassName: class,
                    ..Default::default()
                };
                if RegisterClassW(&wc) == 0 {
                    return;
                }
                // A hidden top-level window (never shown): message-only
                // windows don't get broadcasts.
                let Ok(hwnd) = CreateWindowExW(
                    WINDOW_EX_STYLE::default(),
                    class,
                    w!(""),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    Some(module.into()),
                    None,
                ) else {
                    return;
                };
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                let _ = RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE);
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    pub fn watch(_: super::OnLock) {}
}
