//! Windows: starting the app while it already runs shows the running copy's
//! window (it may be hidden in the tray), then the second process exits.
//! The two talk through a named event in the login session. macOS does this
//! itself (`RunEvent::Reopen`).

#[cfg(not(windows))]
pub fn listen<R: tauri::Runtime>(_app: &tauri::AppHandle<R>) {}

#[cfg(not(windows))]
pub fn signal(_identifier: &str) {}

#[cfg(windows)]
pub use imp::{listen, signal};

#[cfg(windows)]
mod imp {
    use tauri::{AppHandle, Runtime};
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

    /// Packaged and unpackaged copies have separate data and instance
    /// locks, so they can run side by side: each has its own event.
    fn event_name(identifier: &str) -> HSTRING {
        let kind = if crate::native::runs_unpackaged() {
            "unpackaged"
        } else {
            "packaged"
        };
        HSTRING::from(format!("Local\\{identifier}.{kind}.show"))
    }

    /// Show the main window whenever another launch signals. Best effort:
    /// without the event a second launch only exits, and the tray still
    /// opens the window.
    pub fn listen<R: Runtime>(app: &AppHandle<R>) {
        let app = app.clone();
        let _ = std::thread::Builder::new().name("second-launch".into()).spawn(move || {
            let name = event_name(&app.config().identifier);
            // SAFETY: a valid, NUL-terminated name; auto-reset, not signalled.
            let Ok(event) = (unsafe { CreateEventW(None, false, false, &name) }) else {
                return;
            };
            // SAFETY: `event` is ours and stays open for the whole loop.
            while unsafe { WaitForSingleObject(event, INFINITE) } == WAIT_OBJECT_0 {
                crate::shell::show_main(&app);
            }
            // SAFETY: opened above, not used after this.
            let _ = unsafe { CloseHandle(event) };
        });
    }

    /// Ask the running copy to show its window.
    pub fn signal(identifier: &str) {
        let name = event_name(identifier);
        // SAFETY: plain calls; the handle is closed before returning.
        unsafe {
            let Ok(event) = OpenEventW(EVENT_MODIFY_STATE, false, &name) else {
                return;
            };
            // This process was just started by the person, so it may take the
            // foreground; hand that right to the running copy.
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            let _ = SetEvent(event);
            let _ = CloseHandle(event);
        }
    }
}
