//! Quit (tray Quit, Cmd+Q, `app.exit`): every vault locks, and a copied
//! secret still on the clipboard is cleared before the process goes.
//!
//! The clear runs on a worker while the exit waits (`prevent_exit`), so the
//! event loop keeps running: on Windows `EmptyClipboard` waits for our
//! window, the clipboard owner, to handle `WM_DESTROYCLIPBOARD` on the main
//! thread. Once done the worker exits for real. If another app keeps the
//! clipboard open throughout, the app stays up, shows its window and says
//! so (`clipboard-clear-failed`); quitting again leaves the value behind.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{AppHandle, Emitter, ExitRequestApi, Runtime};

use crate::{clipboard, shell, unlock};

pub const CLEAR_FAILED_EVENT: &str = "clipboard-clear-failed";

/// The next exit request goes through: the clear finished, or failed and
/// the user was told.
static LET_GO: AtomicBool = AtomicBool::new(false);
/// A clear for quit is in progress; further requests just wait for it.
static CLEARING: AtomicBool = AtomicBool::new(false);

pub fn requested<R: Runtime>(app: &AppHandle<R>, api: &ExitRequestApi, code: Option<i32>) {
    unlock::lock_all(app, murmurvault_vault::LockReason::Quit);
    if LET_GO.load(Ordering::SeqCst) || !clipboard::has_pending() {
        return;
    }
    api.prevent_exit();
    if CLEARING.swap(true, Ordering::SeqCst) {
        return;
    }
    let handle = app.clone();
    let worker = std::thread::Builder::new().name("quit-clear".into()).spawn(move || {
        let cleared = clipboard::clear_for_quit();
        LET_GO.store(true, Ordering::SeqCst);
        CLEARING.store(false, Ordering::SeqCst);
        if cleared {
            handle.exit(code.unwrap_or(0));
        } else {
            shell::show_main(&handle);
            let _ = handle.emit(CLEAR_FAILED_EVENT, ());
        }
    });
    if worker.is_err() {
        // No worker: let this exit go (the exit hook still tries once).
        CLEARING.store(false, Ordering::SeqCst);
        LET_GO.store(true, Ordering::SeqCst);
        app.exit(code.unwrap_or(0));
    }
}
