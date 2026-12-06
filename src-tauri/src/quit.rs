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

use std::sync::{Mutex, MutexGuard, PoisonError};

use tauri::{AppHandle, Emitter, ExitRequestApi, Runtime};

use crate::{clipboard, shell, unlock};

pub const CLEAR_FAILED_EVENT: &str = "clipboard-clear-failed";

/// One quit attempt at a time. Its owner (the request that started it, or
/// its worker) ends it under this lock: the warning, the flag and copy
/// admission change together, so a quit asked meanwhile either waits for
/// the attempt or sees it over, never half.
struct Attempt {
    /// A clear for quit is in progress (until its warning is shown);
    /// further requests just wait for it.
    clearing: bool,
    /// The write the user was told couldn't be cleared: the next quit with
    /// that same write pending goes through, once.
    warned: Option<u64>,
}

static ATTEMPT: Mutex<Attempt> = Mutex::new(Attempt {
    clearing: false,
    warned: None,
});

fn attempt() -> MutexGuard<'static, Attempt> {
    ATTEMPT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The attempt failed: the user is told, then (the warning is out, and not
/// under the lock: showing the window may involve the main thread) the
/// attempt ends: the write is named, and copies are admitted again.
fn give_up<R: Runtime>(app: &AppHandle<R>, failed: u64) {
    shell::show_main(app);
    let _ = app.emit(CLEAR_FAILED_EVENT, ());
    let mut state = attempt();
    // Only now may a quit leave a value, and only the one the warning is
    // about: a copy made since is cleared as usual.
    state.warned = Some(failed);
    state.clearing = false;
    clipboard::reopen_after_quit();
}

pub fn requested<R: Runtime>(app: &AppHandle<R>, api: &ExitRequestApi, code: Option<i32>) {
    unlock::lock_all(app, murmurvault_vault::LockReason::Quit);
    let mut state = attempt();
    // No copy starts from here on, and one still in progress counts: its
    // write may already be out.
    let Some(id) = clipboard::close_for_quit() else {
        return;
    };
    if state.clearing {
        api.prevent_exit();
        return;
    }
    if state.warned == Some(id) {
        // Told about this very value; quitting again leaves it.
        state.warned = None;
        return;
    }
    api.prevent_exit();
    state.clearing = true;
    let handle = app.clone();
    let worker =
        std::thread::Builder::new()
            .name("quit-clear".into())
            .spawn(move || match clipboard::clear_for_quit() {
                Ok(()) => {
                    attempt().clearing = false;
                    handle.exit(code.unwrap_or(0));
                }
                Err(failed) => give_up(&handle, failed),
            });
    drop(state);
    if worker.is_err() {
        // No worker to clear off the main thread: stay up and say so, like a
        // clear that failed. Quitting again leaves this value (the exit hook
        // still tries once).
        give_up(app, id);
    }
}
