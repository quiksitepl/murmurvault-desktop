//! The app that was in front before ours took focus (the palette), so focus
//! can go back to it when the palette closes: the person pastes, or (later)
//! auto-type types, where they were.
//!
//! This is a hand-back only, never a safety check: auto-type still captures
//! and compares the focused app, window and element itself
//! ([`crate::autotype`]).

/// The frontmost app or window when it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frontmost {
    /// macOS: the app's pid. Windows: the foreground window's process id.
    pub pid: i32,
    /// Windows: the foreground top-level window (`HWND` as an integer, so
    /// the value can cross threads). Always 0 on macOS.
    window: isize,
}

impl Frontmost {
    /// Whether it is this process (our own window was in front).
    pub fn is_own(&self) -> bool {
        i64::from(self.pid) == i64::from(std::process::id())
    }

    /// A value for tests elsewhere (no window).
    #[doc(hidden)]
    pub fn for_tests(pid: i32) -> Self {
        Self { pid, window: 0 }
    }

    /// Bring it back to the front. False when it is gone or the OS refused.
    /// macOS: call it on the main thread.
    pub fn restore(&self) -> bool {
        imp::restore(self)
    }
}

/// The app (macOS) or top-level window (Windows) in front right now.
pub fn frontmost() -> Option<Frontmost> {
    imp::frontmost()
}

#[cfg(target_os = "macos")]
mod imp {
    use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication, NSWorkspace};

    use super::Frontmost;

    pub fn frontmost() -> Option<Frontmost> {
        let app = NSWorkspace::sharedWorkspace().frontmostApplication()?;
        let pid = app.processIdentifier();
        (pid > 0).then_some(Frontmost { pid, window: 0 })
    }

    pub fn restore(f: &Frontmost) -> bool {
        let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(f.pid) else {
            return false;
        };
        !app.isTerminated() && app.activateWithOptions(NSApplicationActivationOptions::empty())
    }
}

#[cfg(windows)]
mod imp {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId, IsWindow, SetForegroundWindow,
    };

    use super::Frontmost;

    fn pid_of(hwnd: HWND) -> Option<i32> {
        let mut pid = 0u32;
        // SAFETY: plain Win32 query; a stale handle only yields 0.
        let thread = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        (thread != 0 && pid != 0).then(|| i32::try_from(pid).ok()).flatten()
    }

    pub fn frontmost() -> Option<Frontmost> {
        // SAFETY: no preconditions.
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_invalid() {
            return None;
        }
        Some(Frontmost {
            pid: pid_of(hwnd)?,
            window: hwnd.0 as isize,
        })
    }

    pub fn restore(f: &Frontmost) -> bool {
        let hwnd = HWND(f.window as *mut core::ffi::c_void);
        // SAFETY: IsWindow accepts any value; the pid check below makes sure
        // a recycled handle of another process is never brought forward.
        if hwnd.is_invalid() || !unsafe { IsWindow(Some(hwnd)) }.as_bool() || pid_of(hwnd) != Some(f.pid) {
            return false;
        }
        // SAFETY: a live top-level window. Windows only lets the foreground
        // process hand the foreground on, which we are while the palette is
        // in front.
        unsafe { SetForegroundWindow(hwnd) }.as_bool()
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    use super::Frontmost;

    pub fn frontmost() -> Option<Frontmost> {
        None
    }

    pub fn restore(_: &Frontmost) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_recognised() {
        let pid = i32::try_from(std::process::id()).unwrap();
        assert!(Frontmost { pid, window: 0 }.is_own());
        assert!(!Frontmost {
            pid: pid + 1,
            window: 0
        }
        .is_own());
    }
}
