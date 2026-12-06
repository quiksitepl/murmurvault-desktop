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
//!
//! Each lock also closes a gate ([`Gate`]) until its counterpart arrives
//! (screen unlocked, woken, session active again): an unlock asked before
//! the lock but run after it (commands are scheduled asynchronously) is
//! refused rather than installing a key on a locked screen.

use std::sync::atomic::{AtomicBool, Ordering};

use murmurvault_vault::LockReason;
use tauri::{AppHandle, Runtime};

/// Start watching. Observers live for the rest of the process.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    imp::watch(Box::new(move |reason| crate::unlock::lock_all(&app, reason)));
}

/// Whether an unlock may proceed: screen-lock and session events are being
/// watched (macOS observers register synchronously; Windows waits for its
/// session notification registration) and the OS session is open (no gate
/// closed). Checked after the unlock takes its ticket: a lock that comes
/// later supersedes the ticket, and one that came earlier closed its gate
/// first.
pub fn ready() -> bool {
    imp::ready() && Gate::ALL.iter().all(|g| !g.flag().load(Ordering::SeqCst))
}

/// Why the OS session doesn't allow keys right now.
#[derive(Clone, Copy)]
enum Gate {
    /// The screen is locked.
    Screen,
    /// The system is going to sleep (closed until it wakes).
    Sleep,
    /// Another user's session is in front (fast user switching, remote
    /// disconnect).
    Away,
}

static SCREEN_LOCKED: AtomicBool = AtomicBool::new(false);
static ASLEEP: AtomicBool = AtomicBool::new(false);
static AWAY: AtomicBool = AtomicBool::new(false);

impl Gate {
    const ALL: [Gate; 3] = [Gate::Screen, Gate::Sleep, Gate::Away];

    fn flag(self) -> &'static AtomicBool {
        match self {
            Gate::Screen => &SCREEN_LOCKED,
            Gate::Sleep => &ASLEEP,
            Gate::Away => &AWAY,
        }
    }

    /// Closed before the lock fires, so an unlock that took its ticket
    /// after the lock's sweep still sees it.
    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    fn close(self) {
        self.flag().store(true, Ordering::SeqCst);
    }

    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    fn open(self) {
        self.flag().store(false, Ordering::SeqCst);
    }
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
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidBecomeActiveNotification,
        NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationSuspensionBehavior,
        NSObject, NSObjectProtocol, NSString,
    };

    use super::{Gate, OnLock};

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
                Gate::Screen.close();
                (self.ivars().on_lock)(LockReason::ScreenLocked);
            }

            #[unsafe(method(screenUnlocked:))]
            fn screen_unlocked(&self, _notification: &NSNotification) {
                Gate::Screen.open();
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
        let center = NSDistributedNotificationCenter::defaultCenter();
        for (name, selector) in [
            ("com.apple.screenIsLocked", sel!(screenLocked:)),
            ("com.apple.screenIsUnlocked", sel!(screenUnlocked:)),
        ] {
            let name = NSString::from_str(name);
            // SAFETY: both selectors exist on the observer with the expected
            // signature (one NSNotification argument).
            unsafe {
                center.addObserver_selector_name_object_suspensionBehavior(
                    &observer,
                    selector,
                    Some(&name),
                    None,
                    NSNotificationSuspensionBehavior::DeliverImmediately,
                );
            }
        }
        // The center doesn't retain observers: this one lives for the process.
        std::mem::forget(observer);
    }

    /// `name` closes `gate` and locks; `reopen` opens it again.
    fn observe(center: &NSNotificationCenter, name: &NSString, on_lock: &Arc<OnLock>, reason: LockReason, gate: Gate) {
        let on_lock = on_lock.clone();
        add_block(center, name, move || {
            gate.close();
            on_lock(reason);
        });
    }

    fn reopen(center: &NSNotificationCenter, name: &NSString, gate: Gate) {
        add_block(center, name, move || gate.open());
    }

    fn add_block(center: &NSNotificationCenter, name: &NSString, f: impl Fn() + 'static) {
        let block = RcBlock::new(move |_: NonNull<NSNotification>| f());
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
        let (sleep, wake, resign, active) = unsafe {
            (
                NSWorkspaceWillSleepNotification,
                NSWorkspaceDidWakeNotification,
                NSWorkspaceSessionDidResignActiveNotification,
                NSWorkspaceSessionDidBecomeActiveNotification,
            )
        };
        observe(&workspace, sleep, &on_lock, LockReason::Sleep, Gate::Sleep);
        reopen(&workspace, wake, Gate::Sleep);
        observe(&workspace, resign, &on_lock, LockReason::SessionSwitch, Gate::Away);
        reopen(&workspace, active, Gate::Away);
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
        WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_CONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
        WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
    };

    use super::{Gate, OnLock};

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
                WTS_SESSION_LOCK => {
                    Gate::Screen.close();
                    fire(LockReason::ScreenLocked);
                }
                WTS_SESSION_UNLOCK => Gate::Screen.open(),
                WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT | WTS_SESSION_LOGOFF => {
                    Gate::Away.close();
                    fire(LockReason::SessionSwitch);
                }
                WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT => Gate::Away.open(),
                _ => {}
            },
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMSUSPEND => {
                Gate::Sleep.close();
                fire(LockReason::Sleep);
            }
            // Resume locks too: a critical suspend (battery, thermal) skips
            // the suspend notice, so a key may still be resident on wake.
            // The lock comes first, then the gate opens.
            WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMRESUMEAUTOMATIC => {
                fire(LockReason::Sleep);
                Gate::Sleep.open();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unlock_waits_for_every_closed_gate_to_open() {
        assert!(ready());
        Gate::Screen.close();
        Gate::Sleep.close();
        assert!(!ready(), "screen locked");
        Gate::Screen.open();
        assert!(!ready(), "still asleep");
        Gate::Sleep.open();
        assert!(ready());
        Gate::Away.close();
        assert!(!ready(), "another session in front");
        Gate::Away.open();
        assert!(ready());
    }
}
