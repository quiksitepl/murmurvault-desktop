//! OS events that lock every vault (plan Q14): screen lock, system sleep,
//! user switch. Quit is handled where the app exits (`lib.rs`).
//!
//! - macOS: `com.apple.screenIsLocked` (distributed, delivered immediately
//!   even while the app is in the background, when AppKit suspends normal
//!   distributed delivery), and the workspace's `WillSleep` and
//!   `SessionDidResignActive` (fast user switching).
//! - Windows: a hidden window on its own thread registered for session
//!   notifications (`WTS_SESSION_LOCK`, console/remote disconnect, logoff)
//!   and suspend / resume (`PBT_APMSUSPEND`, and `PBT_APMRESUMEAUTOMATIC`
//!   for a critical suspend that skipped the first). Session notifications can't be
//!   registered before the Terminal Services service is up (an app started
//!   at sign-in may get there first): a failed registration is retried
//!   every 5 s, then every minute, for as long as the app runs. Until it
//!   succeeds no vault unlocks ([`ready`]): a key mustn't be resident that
//!   a screen lock couldn't remove.

use murmurvault_vault::LockReason;
use tauri::{AppHandle, Runtime};

/// Start watching. Observers live for the rest of the process.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    imp::watch(Box::new(move |reason| crate::unlock::lock_all(&app, reason)));
}

/// Whether screen-lock and session events are being watched, so an unlock
/// may proceed. macOS observers register synchronously; Windows waits for
/// its session notification registration.
pub fn ready() -> bool {
    imp::ready()
}

type OnLock = Box<dyn Fn(LockReason) + Send + Sync + 'static>;

#[cfg(target_os = "macos")]
mod imp {
    use std::ptr::NonNull;
    use std::sync::Arc;

    use block2::RcBlock;
    use murmurvault_vault::LockReason;
    use objc2::rc::Retained;
    use objc2::{define_class, msg_send, sel, AllocAnyThread, DefinedClass};
    use objc2_app_kit::{NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification};
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationSuspensionBehavior,
        NSObject, NSObjectProtocol, NSString,
    };

    use super::OnLock;

    struct ScreenLockIvars {
        on_lock: Arc<OnLock>,
    }

    define_class!(
        // SAFETY: NSObject has no subclassing requirements; no Drop impl.
        #[unsafe(super = NSObject)]
        #[ivars = ScreenLockIvars]
        struct ScreenLockObserver;

        unsafe impl NSObjectProtocol for ScreenLockObserver {}

        impl ScreenLockObserver {
            #[unsafe(method(screenLocked:))]
            fn screen_locked(&self, _notification: &NSNotification) {
                (self.ivars().on_lock)(LockReason::ScreenLocked);
            }
        }
    );

    /// The screen lock comes from another process. AppKit suspends
    /// distributed delivery while the app is inactive (in the tray, most of
    /// the time) and a block observer would only hear of the lock once the
    /// app is activated again, so this one is registered with
    /// `DeliverImmediately`, which only the selector form takes.
    fn observe_screen_lock(on_lock: &Arc<OnLock>) {
        let observer = ScreenLockObserver::alloc().set_ivars(ScreenLockIvars {
            on_lock: on_lock.clone(),
        });
        // SAFETY: NSObject's init.
        let observer: Retained<ScreenLockObserver> = unsafe { msg_send![super(observer), init] };
        let name = NSString::from_str("com.apple.screenIsLocked");
        // SAFETY: the selector exists on the observer with the expected
        // signature (one NSNotification argument).
        unsafe {
            NSDistributedNotificationCenter::defaultCenter().addObserver_selector_name_object_suspensionBehavior(
                &observer,
                sel!(screenLocked:),
                Some(&name),
                None,
                NSNotificationSuspensionBehavior::DeliverImmediately,
            );
        }
        // The center doesn't retain observers: this one lives for the process.
        std::mem::forget(observer);
    }

    fn observe(center: &NSNotificationCenter, name: &NSString, on_lock: &Arc<OnLock>, reason: LockReason) {
        let on_lock = on_lock.clone();
        let block = RcBlock::new(move |_: NonNull<NSNotification>| on_lock(reason));
        // SAFETY: no object filter, no queue (delivered on the posting
        // thread), and the block only calls a Send + Sync closure.
        let token = unsafe { center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &block) };
        // The registration lasts for the process: keep the token alive.
        std::mem::forget(token);
    }

    pub fn ready() -> bool {
        true
    }

    pub fn watch(on_lock: OnLock) {
        let on_lock = Arc::new(on_lock);
        observe_screen_lock(&on_lock);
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
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::OnceLock;

    use murmurvault_vault::LockReason;
    use windows::core::w;
    use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, KillTimer, PostMessageW, RegisterClassW,
        SetTimer, TranslateMessage, DEVICE_NOTIFY_WINDOW_HANDLE, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND,
        WINDOW_EX_STYLE, WM_POWERBROADCAST, WM_TIMER, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_OVERLAPPED,
        WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
    };

    use super::OnLock;

    static ON_LOCK: OnceLock<OnLock> = OnceLock::new();

    /// Timer that retries a failed session-notification registration.
    const RETRY_TIMER: usize = 1;
    /// Fast retries (5 s apart) before slowing to one a minute.
    const FAST_RETRIES: u32 = 24;
    static FAILURES: AtomicU32 = AtomicU32::new(0);
    /// Session notifications registered: unlocks may proceed.
    static READY: AtomicBool = AtomicBool::new(false);

    pub fn ready() -> bool {
        READY.load(Ordering::Acquire)
    }

    fn note(event: &str, failures: u32) {
        #[cfg(feature = "probe")]
        crate::probe_log::append(
            "lock_triggers",
            &serde_json::json!({ "event": event, "failures": failures }),
        );
        #[cfg(not(feature = "probe"))]
        let _ = (event, failures);
    }

    /// Register for session notifications; on failure schedule a retry.
    /// The timer stays armed (same id, so re-arming replaces it) until a
    /// registration succeeds.
    ///
    /// SAFETY: `hwnd` is this thread's live window.
    unsafe fn register_session(hwnd: HWND) {
        // SAFETY: per the function contract.
        let ok = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) }.is_ok();
        if ok {
            READY.store(true, Ordering::Release);
            let failures = FAILURES.swap(0, Ordering::AcqRel);
            if failures > 0 {
                // SAFETY: our window, our timer id.
                let _ = unsafe { KillTimer(Some(hwnd), RETRY_TIMER) };
                note("registered", failures);
            }
            return;
        }
        let failures = FAILURES.fetch_add(1, Ordering::AcqRel) + 1;
        let every = if failures <= FAST_RETRIES { 5_000 } else { 60_000 };
        if failures == 1 || failures == FAST_RETRIES + 1 {
            note("registration_failed", failures);
        }
        // SAFETY: our window; WM_TIMER comes back to `wndproc`.
        if unsafe { SetTimer(Some(hwnd), RETRY_TIMER, every, None) } == 0 {
            // No timer (out of timers): a one-shot thread posts the same
            // message instead.
            note("timer_failed", failures);
            let target = hwnd.0 as isize;
            let spawned = std::thread::Builder::new()
                .name("lock-triggers-retry".into())
                .spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(every)));
                    // SAFETY: posting to our window; it lives as long as the
                    // process. A failed post leaves unlocks refused.
                    let _ = unsafe {
                        PostMessageW(
                            Some(HWND(target as *mut core::ffi::c_void)),
                            WM_TIMER,
                            WPARAM(RETRY_TIMER),
                            LPARAM(0),
                        )
                    };
                });
            if spawned.is_err() {
                note("retry_failed", failures);
            }
        }
    }

    /// The message loop ended: nothing would lock on a screen lock any
    /// more. Unlocks are refused from now on and every vault locks (which
    /// also supersedes unlocks in flight).
    fn stopped() {
        READY.store(false, Ordering::Release);
        note("loop_ended", FAILURES.load(Ordering::Acquire));
        fire(LockReason::LockWatchStopped);
    }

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
            // Resume too: a critical suspend (battery, thermal) skips the
            // suspend notice, so a key may still be resident on wake.
            WM_POWERBROADCAST if matches!(wparam.0 as u32, PBT_APMSUSPEND | PBT_APMRESUMEAUTOMATIC) => {
                fire(LockReason::Sleep)
            }
            // SAFETY: `hwnd` is the window this procedure serves.
            WM_TIMER if wparam.0 == RETRY_TIMER => unsafe { register_session(hwnd) },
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
                    note("setup_failed", 1);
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
                    note("setup_failed", 1);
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
                    note("setup_failed", 1);
                    return;
                };
                register_session(hwnd);
                if RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE).is_err() {
                    // Sleep then still locks through the idle timers (the
                    // wall clock keeps counting while asleep).
                    note("suspend_registration_failed", 1);
                }
                let mut msg = MSG::default();
                loop {
                    // 0: WM_QUIT; -1: error (invalid arguments, nothing to
                    // retry). Either way the watcher is gone.
                    match GetMessageW(&mut msg, None, 0, 0).0 {
                        0 | -1 => break,
                        _ => {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                }
                stopped();
            }
        });
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    /// No lock triggers on this platform (not a release target); idle
    /// timers only.
    pub fn ready() -> bool {
        true
    }

    pub fn watch(_: super::OnLock) {}
}
