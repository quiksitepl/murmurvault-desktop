//! OS events that lock every vault (plan Q14): screen lock, system sleep,
//! user switch. Quit is handled where the app exits (`lib.rs`).
//!
//! - macOS: `com.apple.screenIsLocked` (distributed, delivered immediately
//!   even while the app is in the background, when AppKit suspends normal
//!   distributed delivery), and the workspace's `WillSleep` and `DidWake`
//!   (a key installed as the system went to sleep goes on wake) and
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
//!
//! An unlock also asks the OS whether the session is open right now (screen
//! unlocked, session in front: [`ready`]), right after it takes its ticket
//! and again just before its key goes in. An unlock asked before a lock but
//! run after it (commands are scheduled asynchronously) is refused rather
//! than installing a key on a locked screen, whether or not the lock's
//! notification has arrived yet; one that is let through is superseded by
//! the lock when its notification does arrive. Asking the OS, rather than
//! tracking notifications, means no dropped notification can leave unlocks
//! refused (or allowed) for the rest of the run. A state that can't be read
//! refuses.
//!
//! Sleep is the exception: the session stays open as the system goes to
//! sleep, so the sleep notice closes unlock admission before it locks, and
//! the wake notice locks again before it reopens it. An unlock between the
//! two is refused instead of leaving a key resident through the sleep.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use murmurvault_vault::LockReason;
use tauri::{AppHandle, Runtime};

/// Start watching. Observers live for the rest of the process.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    imp::watch(Box::new(move |reason| crate::unlock::lock_all(&app, reason)));
}

/// Whether an unlock may proceed now: screen-lock and session events are
/// being watched (macOS observers register synchronously; Windows waits for
/// its session notification registration) and the OS says the session is
/// open. Checked after the unlock takes its ticket (a lock notified later
/// supersedes the ticket) and again under the locks its key goes in under.
pub fn ready() -> bool {
    !asleep() && allows(imp::ready(), imp::session_open())
}

/// When the sleep notice came (`None`: awake). Bounded by [`SLEEP_HOLD`] so
/// a wake notice that never comes (a suspend that failed without one) can't
/// refuse unlocks for the rest of the run.
static SLEEPING: Mutex<Option<Instant>> = Mutex::new(None);
/// Longer than any system takes from the sleep notice to sleeping.
const SLEEP_HOLD: Duration = Duration::from_secs(60);

fn asleep() -> bool {
    SLEEPING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some_and(|since| since.elapsed() < SLEEP_HOLD)
}

/// The system is going to sleep: admission closes first, then every vault
/// locks (which supersedes unlocks in flight), so no unlock lands between.
fn going_to_sleep(on_lock: impl Fn(LockReason)) {
    *SLEEPING.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
    on_lock(LockReason::Sleep);
}

/// The system woke: lock again (a key let through as it went to sleep),
/// then reopen admission.
fn woke(on_lock: impl Fn(LockReason)) {
    on_lock(LockReason::Sleep);
    *SLEEPING.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// [`ready`] from its parts. `open`: `None` when the OS state couldn't be
/// read, which refuses.
fn allows(watching: bool, open: Option<bool>) -> bool {
    watching && open == Some(true)
}

type OnLock = Box<dyn Fn(LockReason) + Send + Sync + 'static>;

#[cfg(target_os = "macos")]
mod imp {
    use std::ptr::NonNull;
    use std::sync::Arc;

    use block2::RcBlock;
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::CFString;
    use murmurvault_vault::LockReason;
    use objc2::rc::Retained;
    use objc2::{define_class, msg_send, sel, AllocAnyThread, DefinedClass};
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidResignActiveNotification,
        NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationSuspensionBehavior,
        NSObject, NSObjectProtocol, NSString,
    };

    use super::OnLock;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }

    /// The login session's state from the window server: on the console
    /// (not switched away) and the screen not locked. `None` when there is
    /// no window-server session or it doesn't say whether it is on the
    /// console.
    pub fn session_open() -> Option<bool> {
        // SAFETY: returns a dictionary we own (create rule), or NULL.
        let raw = unsafe { CGSessionCopyCurrentDictionary() };
        if raw.is_null() {
            return None;
        }
        // SAFETY: a non-null CFDictionary under the create rule.
        let dict: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(raw) };
        let flag = |key: &'static str| {
            dict.find(CFString::from_static_string(key))
                .and_then(|v| v.downcast::<CFBoolean>())
                .map(bool::from)
        };
        let on_console = flag("kCGSSessionOnConsoleKey")?;
        // Present (and true) only while the screen is locked.
        let locked = flag("CGSSessionScreenIsLocked").unwrap_or(false);
        Some(on_console && !locked)
    }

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

    fn observe(center: &NSNotificationCenter, name: &NSString, action: impl Fn() + 'static) {
        let block = RcBlock::new(move |_: NonNull<NSNotification>| action());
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
        let (sleep, wake, resign) = unsafe {
            (
                NSWorkspaceWillSleepNotification,
                NSWorkspaceDidWakeNotification,
                NSWorkspaceSessionDidResignActiveNotification,
            )
        };
        let l = on_lock.clone();
        observe(&workspace, sleep, move || super::going_to_sleep(|r| l(r)));
        // Wake too: an unlock let through as the system went to sleep (the
        // screen not locked yet) must not stay resident.
        let l = on_lock.clone();
        observe(&workspace, wake, move || super::woke(|r| l(r)));
        let l = on_lock.clone();
        observe(&workspace, resign, move || l(LockReason::SessionSwitch));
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

    /// The current session from Terminal Services: active (connected, in
    /// front) and its screen unlocked. `None` when it can't be read or the
    /// lock state is unknown.
    pub fn session_open() -> Option<bool> {
        use windows::core::PWSTR;
        use windows::Win32::System::RemoteDesktop::{
            WTSActive, WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW,
            WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
        };
        let mut buffer = PWSTR::null();
        let mut bytes = 0u32;
        // SAFETY: the buffer is allocated by the call, read as the struct
        // this info class returns (checked by size and level), then freed.
        unsafe {
            WTSQuerySessionInformationW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                WTS_CURRENT_SESSION,
                WTSSessionInfoEx,
                &mut buffer,
                &mut bytes,
            )
            .ok()?;
            // Length and pointer checked before any reference is made.
            let whole = !buffer.0.is_null() && bytes as usize >= std::mem::size_of::<WTSINFOEXW>();
            let info = if whole {
                (buffer.0 as *const WTSINFOEXW).as_ref()
            } else {
                None
            };
            let open = info.filter(|i| i.Level == 1).and_then(|i| {
                let level1 = i.Data.WTSInfoExLevel1;
                let active = level1.SessionState == WTSActive;
                match level1.SessionFlags as u32 {
                    WTS_SESSIONSTATE_UNLOCK => Some(active),
                    WTS_SESSIONSTATE_LOCK => Some(false),
                    _ => None,
                }
            });
            if !buffer.0.is_null() {
                WTSFreeMemory(buffer.0 as *mut core::ffi::c_void);
            }
            open
        }
    }

    static ON_LOCK: OnceLock<OnLock> = OnceLock::new();

    /// Timer that retries a failed notification registration.
    const RETRY_TIMER: usize = 1;
    /// Fast retries (5 s apart) before slowing to one a minute.
    const FAST_RETRIES: u32 = 24;
    static FAILURES: AtomicU32 = AtomicU32::new(0);
    /// Session notifications registered.
    static SESSION: AtomicBool = AtomicBool::new(false);
    /// Suspend/resume notifications registered (Modern Standby sends these
    /// only to registered windows).
    static SUSPEND: AtomicBool = AtomicBool::new(false);
    /// Both registered: unlocks may proceed.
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

    /// Register for session and suspend/resume notifications, whichever
    /// isn't yet; unless both are, schedule a retry. The timer stays armed
    /// (same id, so re-arming replaces it) until both succeed. Unlocks wait
    /// for both: without suspend notices a short Modern Standby sleep would
    /// keep a key resident.
    ///
    /// SAFETY: `hwnd` is this thread's live window.
    unsafe fn register(hwnd: HWND) {
        // SAFETY (both calls): per the function contract.
        if !SESSION.load(Ordering::Acquire)
            && unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) }.is_ok()
        {
            SESSION.store(true, Ordering::Release);
        }
        if !SUSPEND.load(Ordering::Acquire)
            && unsafe { RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE) }.is_ok()
        {
            SUSPEND.store(true, Ordering::Release);
        }
        if SESSION.load(Ordering::Acquire) && SUSPEND.load(Ordering::Acquire) {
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
            let event = if SESSION.load(Ordering::Acquire) {
                "suspend_registration_failed"
            } else {
                "registration_failed"
            };
            note(event, failures);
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
            // suspend notice, and an unlock let through as the system went
            // to sleep must not stay resident.
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMSUSPEND => super::going_to_sleep(fire),
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMRESUMEAUTOMATIC => super::woke(fire),
            // SAFETY: `hwnd` is the window this procedure serves.
            WM_TIMER if wparam.0 == RETRY_TIMER => unsafe { register(hwnd) },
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
                register(hwnd);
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

    pub fn session_open() -> Option<bool> {
        Some(true)
    }

    pub fn watch(_: super::OnLock) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_unlock_between_the_sleep_and_wake_notices() {
        let order = Mutex::new(Vec::new());
        going_to_sleep(|r| order.lock().unwrap().push((r, asleep())));
        assert!(asleep(), "admission closed until wake");
        woke(|r| order.lock().unwrap().push((r, asleep())));
        assert!(!asleep());
        assert_eq!(
            *order.lock().unwrap(),
            [(LockReason::Sleep, true), (LockReason::Sleep, true)],
            "closed before the sleep lock, reopened after the wake lock"
        );
        // A wake notice that never comes holds admission only so long.
        *SLEEPING.lock().unwrap() = Instant::now().checked_sub(SLEEP_HOLD);
        assert!(!asleep());
        *SLEEPING.lock().unwrap() = None;
    }

    #[test]
    fn an_unlock_needs_the_watcher_and_an_open_session() {
        assert!(allows(true, Some(true)));
        assert!(!allows(false, Some(true)), "watcher not registered yet");
        assert!(!allows(true, Some(false)), "screen locked or switched away");
        assert!(!allows(true, None), "state unknown");
    }
}
