//! Quit (tray Quit, `app.exit`): every vault locks, and a copied secret
//! still on the clipboard is cleared before the process goes.
//!
//! The clear runs on a worker while the exit waits (`prevent_exit`), so the
//! event loop keeps running: on Windows `EmptyClipboard` waits for our
//! window, the clipboard owner, to handle `WM_DESTROYCLIPBOARD` on the main
//! thread. Once done the worker exits for real. If another app keeps the
//! clipboard open throughout, the app stays up, shows its window and says
//! so (`clipboard-clear-failed`); quitting again leaves that one value
//! behind. A newer copy starts over.
//!
//! macOS Cmd+Q and restarts end the process without an exit request; the
//! exit hook clears there ([`clipboard::clear_pending_now`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tauri::{AppHandle, Emitter, ExitRequestApi, Runtime};

use crate::{clipboard, shell, unlock};

pub const CLEAR_FAILED_EVENT: &str = "clipboard-clear-failed";

/// The write the user was told couldn't be cleared: the next quit with
/// that same write pending goes through, once.
static WARNED: Mutex<Option<u64>> = Mutex::new(None);
/// A clear for quit is in progress (until its warning is shown); further
/// requests just wait for it.
static CLEARING: AtomicBool = AtomicBool::new(false);

fn warned() -> std::sync::MutexGuard<'static, Option<u64>> {
    WARNED.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn requested<R: Runtime>(app: &AppHandle<R>, api: &ExitRequestApi, code: Option<i32>) {
    unlock::lock_all(app, murmurvault_vault::LockReason::Quit);
    // No copy starts from here on, and one still in progress counts: its
    // write may already be out.
    let Some(id) = clipboard::close_for_quit() else {
        return;
    };
    if CLEARING.load(Ordering::SeqCst) {
        api.prevent_exit();
        return;
    }
    {
        let mut warned = warned();
        if *warned == Some(id) {
            // Told about this very value; quitting again leaves it.
            *warned = None;
            return;
        }
    }
    api.prevent_exit();
    if CLEARING.swap(true, Ordering::SeqCst) {
        return;
    }
    let handle = app.clone();
    let worker = std::thread::Builder::new().name("quit-clear".into()).spawn(move || {
        let Err(failed) = clipboard::clear_for_quit() else {
            CLEARING.store(false, Ordering::SeqCst);
            handle.exit(code.unwrap_or(0));
            return;
        };
        shell::show_main(&handle);
        let _ = handle.emit(CLEAR_FAILED_EVENT, ());
        // Only now (the warning is out) may a quit leave a value, and only
        // the one the warning is about: a copy made since is cleared as usual.
        *warned() = Some(failed);
        CLEARING.store(false, Ordering::SeqCst);
    });
    if worker.is_err() {
        // No worker to clear off the main thread: stay up and say so, like a
        // clear that failed. Quitting again leaves this value (the exit hook
        // still tries once).
        shell::show_main(app);
        let _ = app.emit(CLEAR_FAILED_EVENT, ());
        *warned() = Some(id);
        CLEARING.store(false, Ordering::SeqCst);
        clipboard::reopen_after_quit();
    }
}
