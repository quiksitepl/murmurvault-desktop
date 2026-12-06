//! Sensitive clipboard (plan Q16), every build: the text is written with
//! the OS's "secret" markers and cleared after a delay if the clipboard
//! still holds it. Callers pass the value as a `SecretString`; it never
//! comes from the webview for entry fields (see `crate::entries`).
//!
//! * macOS: one pasteboard item carrying the text plus the nspasteboard.org
//!   Concealed + Transient markers, current host only (no Universal
//!   Clipboard).
//! * Windows: `ExcludeClipboardContentFromMonitorProcessing`,
//!   `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`,
//!   then the text.
//!
//! The latest sensitive write is tracked: its timer clears it, and so does
//! a lock of the vault it came from (any lock, sign-out), each time only if
//! the clipboard still holds that write. Quit clears it before the process
//! goes, with the event loop still running (see [`clear_for_quit`]).

#[cfg(target_os = "macos")]
mod imp {
    use murmurvault_core::record::SecretString;
    use objc2::runtime::ProtocolObject;
    use objc2_app_kit::{
        NSPasteboard, NSPasteboardContentsOptions, NSPasteboardItem, NSPasteboardTypeString, NSPasteboardWriting,
    };
    use objc2_foundation::{NSArray, NSData, NSString};
    use serde_json::{json, Value};
    use tauri::{Runtime, WebviewWindow};

    const CONCEALED: &str = "org.nspasteboard.ConcealedType";
    const TRANSIENT: &str = "org.nspasteboard.TransientType";

    /// Clears the pasteboard only if nobody has written to it since `ours`.
    /// Best effort: NSPasteboard has no compare-and-clear, so a copy landing
    /// between the compare and the clear can still be wiped.
    fn clear_if_still_ours(pb: &NSPasteboard, ours: isize) {
        if pb.changeCount() == ours {
            pb.clearContents();
        }
    }

    /// Writes one pasteboard item holding the text and both markers, so no
    /// reader ever sees the text without them. Returns our change count.
    ///
    /// Order matters. The item is built before we touch the pasteboard, so a
    /// failure there changes nothing. Then we take ownership: the change count
    /// returned by `prepareForNewContentsWithOptions` is the one our contents
    /// carry (`writeObjects` does not bump it), so expiry and the error cleanup
    /// compare against that exact count and never against a later copy by
    /// another app.
    fn pasteboard_write(text: &str) -> Result<isize, String> {
        let item = NSPasteboardItem::new();
        let empty = NSData::new();
        // SAFETY: NSPasteboardTypeString is a framework constant.
        let string_type = unsafe { NSPasteboardTypeString };
        let complete = item.setData_forType(&empty, &NSString::from_str(CONCEALED))
            && item.setData_forType(&empty, &NSString::from_str(TRANSIENT))
            && item.setString_forType(&NSString::from_str(text), string_type);
        if !complete {
            return Err("E_PASTEBOARD_ITEM".into());
        }
        let objects = NSArray::from_retained_slice(&[ProtocolObject::<dyn NSPasteboardWriting>::from_retained(item)]);
        let pb = NSPasteboard::generalPasteboard();
        // Take ownership; never sync to other devices via Universal Clipboard.
        let ours = pb.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
        if !pb.writeObjects(&objects) {
            clear_if_still_ours(&pb, ours);
            return Err("E_PASTEBOARD_WRITE".into());
        }
        Ok(ours)
    }

    /// Our write: the pasteboard change count it carries.
    pub type Mark = isize;

    pub fn write<R: Runtime>(_window: Option<&WebviewWindow<R>>, text: SecretString) -> Result<(Mark, Value), String> {
        let change_count = pasteboard_write(text.expose())?;
        drop(text);
        Ok((
            change_count,
            json!({
                "markers": [CONCEALED, TRANSIENT],
                "current_host_only": true,
                "change_count": change_count,
                "clear_is_best_effort": true,
            }),
        ))
    }

    /// Clear if nobody wrote since our own write (plan Q16).
    /// Always done: the pasteboard needs no opening.
    pub fn clear(mark: &Mark) -> bool {
        clear_if_still_ours(&NSPasteboard::generalPasteboard(), *mark);
        true
    }
}

#[cfg(windows)]
mod imp {
    use std::time::Duration;

    use murmurvault_core::record::SecretString;
    use serde_json::{json, Value};
    use tauri::{Runtime, WebviewWindow};
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardOwner, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;

    fn hwnd_of<R: Runtime>(window: &WebviewWindow<R>) -> Result<HWND, String> {
        let raw = window.hwnd().map_err(|_| "E_WINDOW")?;
        Ok(HWND(raw.0))
    }

    fn global_bytes(bytes: &[u8]) -> Result<HGLOBAL, String> {
        // SAFETY: allocate, copy, unlock; ownership passes to the clipboard on success.
        unsafe {
            let handle = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)).map_err(|_| "E_ALLOC")?;
            let ptr = GlobalLock(handle) as *mut u8;
            if ptr.is_null() {
                let _ = GlobalFree(Some(handle));
                return Err("E_ALLOC".into());
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(handle);
            Ok(handle)
        }
    }

    /// Zero a block we still own (it may hold the text), then free it.
    fn free_wiped(handle: HGLOBAL, len: usize) {
        // SAFETY: our own allocation of at least `len` bytes.
        unsafe {
            let ptr = GlobalLock(handle) as *mut u8;
            if !ptr.is_null() {
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0);
                }
                let _ = GlobalUnlock(handle);
            }
            let _ = GlobalFree(Some(handle));
        }
    }

    fn set_format(format: u32, bytes: &[u8]) -> Result<(), String> {
        let handle = global_bytes(bytes)?;
        // SAFETY: clipboard is open; on success the system owns the memory.
        match unsafe { SetClipboardData(format, Some(HANDLE(handle.0))) } {
            Ok(_) => Ok(()),
            Err(e) => {
                // We still own it after a failed SetClipboardData.
                free_wiped(handle, bytes.len());
                Err(format!("E_SET_CLIPBOARD {e}"))
            }
        }
    }

    fn register(name: &str) -> u32 {
        // SAFETY: valid wide string.
        unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) }
    }

    /// Empties the clipboard if it still holds our write (same sequence number).
    /// Opening first makes the compare and the empty atomic against other
    /// writers, who cannot write while we hold it open.
    ///
    /// `owner`: our window, when the copy had one. Checked together with the
    /// sequence number, so a copy by another app is never wiped.
    ///
    /// `Busy` when the clipboard couldn't be opened (another app holds it
    /// open) and `Failed` when emptying it failed: the caller retries both.
    fn clear_if_unchanged(sequence: u32, owner: Option<isize>) -> Outcome {
        // SAFETY: plain clipboard calls; closed on every path that opened it.
        unsafe {
            if OpenClipboard(None).is_err() {
                return Outcome::Busy;
            }
            let still_ours = GetClipboardSequenceNumber() == sequence
                && owner.is_none_or(|o| GetClipboardOwner().is_ok_and(|h| h.0 as isize == o));
            let outcome = if !still_ours {
                Outcome::Replaced
            } else if EmptyClipboard().is_ok() {
                Outcome::Cleared
            } else {
                Outcome::Failed
            };
            let _ = CloseClipboard();
            outcome
        }
    }

    enum Outcome {
        Cleared,
        /// Something else was copied since: nothing of ours left to clear.
        Replaced,
        Busy,
        Failed,
    }

    /// Our write: the sequence number after it, and our window if any.
    pub type Mark = (u32, Option<isize>);

    /// Clear if nobody copied anything since (plan Q16). Another app may hold
    /// the clipboard open for a moment: retry for about two seconds, checking
    /// ownership afresh on each attempt. False when the value may still be
    /// there (the caller keeps the record and tries again later).
    pub fn clear(mark: &Mark) -> bool {
        for _ in 0..20 {
            match clear_if_unchanged(mark.0, mark.1) {
                Outcome::Cleared | Outcome::Replaced => return true,
                Outcome::Busy | Outcome::Failed => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        false
    }

    pub fn write<R: Runtime>(window: Option<&WebviewWindow<R>>, text: SecretString) -> Result<(Mark, Value), String> {
        let hwnd = window.map(hwnd_of).transpose()?;
        // Zeroed on every path out, an OpenClipboard failure included.
        let wide: Zeroizing<Vec<u16>> =
            Zeroizing::new(text.expose().encode_utf16().chain(std::iter::once(0)).collect());
        // SAFETY: plain Win32 clipboard sequence, closed on every path below.
        unsafe { OpenClipboard(hwnd) }.map_err(|e| format!("E_OPEN_CLIPBOARD {e}"))?;
        let outcome = (|| {
            // SAFETY: clipboard is open.
            unsafe { EmptyClipboard() }.map_err(|e| format!("E_EMPTY {e}"))?;
            // Markers first: a monitor that reacts to the first format must
            // already see the exclusions. Any data marks the content as excluded
            // from clipboard monitors; DWORD 0 = not in Win+V history / not
            // synced to the cloud clipboard.
            set_format(register("ExcludeClipboardContentFromMonitorProcessing"), &[0])?;
            set_format(register("CanIncludeInClipboardHistory"), &0u32.to_le_bytes())?;
            set_format(register("CanUploadToCloudClipboard"), &0u32.to_le_bytes())?;
            // SAFETY: wide is a valid u16 buffer; viewed as bytes for the copy.
            let bytes = unsafe { std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2) };
            set_format(CF_UNICODETEXT, bytes)
        })();
        if outcome.is_err() {
            // Never leave text without its markers (or markers half-written).
            // SAFETY: clipboard is still open.
            let _ = unsafe { EmptyClipboard() };
        }
        // SAFETY: we opened it.
        let _ = unsafe { CloseClipboard() };
        drop(wide);
        drop(text);
        outcome?;
        // Read after the close, not inside the session: CloseClipboard adds the
        // synthesized formats (CF_TEXT, CF_OEMTEXT, CF_LOCALE) and each one bumps
        // the number (+3 on Win11 26300), so a number read while open never
        // matches later and the clear never ran. The owner check in
        // clear_if_unchanged covers a copy by another app between close and read.
        // SAFETY: plain query.
        let sequence = unsafe { GetClipboardSequenceNumber() };
        let owner = hwnd.map(|h| h.0 as isize);
        Ok((
            (sequence, owner),
            json!({
                "formats": ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory=0", "CanUploadToCloudClipboard=0", "CF_UNICODETEXT"],
                "sequence": sequence,
            }),
        ))
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use murmurvault_core::record::SecretString;
    use serde_json::Value;
    use tauri::{Runtime, WebviewWindow};

    pub type Mark = ();

    pub fn write<R: Runtime>(_: Option<&WebviewWindow<R>>, _: SecretString) -> Result<(Mark, Value), String> {
        Err("E_UNSUPPORTED".into())
    }

    pub fn clear(_: &Mark) -> bool {
        true
    }
}

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use murmurvault_client::types::VaultRef;
use murmurvault_core::record::SecretString;
use serde_json::Value;
use tauri::{Runtime, WebviewWindow};

/// The latest sensitive write still due to be cleared.
struct Pending {
    id: u64,
    /// The vault the value came from and the unlock it was copied under
    /// (`None`: not from a vault, e.g. probes).
    vault: Option<(VaultRef, u64)>,
    mark: imp::Mark,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
/// Held for the length of an OS clear, so quit waits for one in progress.
/// Never taken while `PENDING` is held.
static CLEARING: Mutex<()> = Mutex::new(());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Attempts after the timer (or a lock) before giving up on a clipboard
/// another app keeps open; each takes up to ~2 s on Windows.
const ATTEMPTS: u32 = 30;
const RETRY_EVERY: Duration = Duration::from_secs(2);

fn pending() -> std::sync::MutexGuard<'static, Option<Pending>> {
    PENDING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Write `text` as sensitive and clear it after `clear_after_secs` (0: no
/// timer) if the clipboard still holds it. A value from `vault` (copied
/// under the given unlock) is also cleared when that unlock ends. Replaces
/// any earlier pending write: that one is no longer on the clipboard.
pub fn copy_from<R: Runtime>(
    window: Option<&WebviewWindow<R>>,
    text: SecretString,
    clear_after_secs: u64,
    vault: Option<(VaultRef, u64)>,
) -> Result<Value, String> {
    let (mark, mut info) = imp::write(window, text)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    if clear_after_secs == 0 {
        *pending() = None;
    } else {
        *pending() = Some(Pending { id, vault, mark });
        let delay = Duration::from_secs(clear_after_secs);
        if !in_background(move || {
            std::thread::sleep(delay);
            expire_patiently(|p| p.id == id);
        }) {
            // No timer: do not leave the secret behind.
            expire(|p| p.id == id);
            return Err("E_SPAWN".into());
        }
    }
    if let Value::Object(map) = &mut info {
        map.insert("clear_after_secs".into(), clear_after_secs.into());
    }
    Ok(info)
}

fn in_background(f: impl FnOnce() + Send + 'static) -> bool {
    std::thread::Builder::new()
        .name("clipboard-clear".into())
        .spawn(f)
        .is_ok()
}

/// Clear the pending write if `which` selects it and the clipboard still
/// holds it. The record stays until the OS clear is done (cleared, or the
/// clipboard holds something else), so a clipboard another app keeps open
/// is tried again by the next caller. True when nothing selected is left.
fn expire(which: impl Fn(&Pending) -> bool) -> bool {
    let _clearing = CLEARING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((id, mark)) = pending().as_ref().filter(|p| which(p)).map(|p| (p.id, p.mark)) else {
        return true;
    };
    if !imp::clear(&mark) {
        return false;
    }
    let mut slot = pending();
    if slot.as_ref().is_some_and(|p| p.id == id) {
        *slot = None;
    }
    true
}

/// [`expire`], retried for about a minute while the clipboard is held open.
fn expire_patiently(which: impl Fn(&Pending) -> bool) {
    for _ in 0..ATTEMPTS {
        if expire(&which) {
            return;
        }
        std::thread::sleep(RETRY_EVERY);
    }
}

/// A vault locked: clear the value copied from it if the unlock it was
/// copied under is over (`still_unlocked` says whether an unlock is still
/// resident). A late lock notice never clears a copy made after the vault
/// was unlocked again. The write is picked now, by its id, and every retry
/// clears only that one. In the background, so the lock is announced (and
/// the UI hides the vault) without waiting for the clipboard.
pub fn clear_from(vault: VaultRef, still_unlocked: impl FnOnce(u64) -> bool) {
    // Read, then ask the keyring with PENDING released: a copy holds the
    // keyring lock while it takes PENDING.
    let Some((id, unlock)) = pending()
        .as_ref()
        .and_then(|p| p.vault.filter(|(v, _)| *v == vault).map(|(_, unlock)| (p.id, unlock)))
    else {
        return;
    };
    if still_unlocked(unlock) {
        return;
    }
    let which = move |p: &Pending| p.id == id;
    if !in_background(move || expire_patiently(which)) {
        expire(which);
    }
}

/// The sensitive write still due to be cleared, if any.
pub fn pending_id() -> Option<u64> {
    pending().as_ref().map(|p| p.id)
}

/// Attempts at quit: about ten seconds before the user is told.
const QUIT_ATTEMPTS: u32 = 5;

/// Quit: clear whatever sensitive write is still pending, retrying while
/// another app holds the clipboard open. Called off the main thread while
/// the event loop still runs: on Windows `EmptyClipboard` waits for our
/// window (the clipboard owner) to handle `WM_DESTROYCLIPBOARD`. False when
/// it never got the clipboard.
pub fn clear_for_quit() -> bool {
    for attempt in 0..QUIT_ATTEMPTS {
        if expire(|_| true) {
            return true;
        }
        if attempt + 1 < QUIT_ATTEMPTS {
            std::thread::sleep(RETRY_EVERY);
        }
    }
    false
}

/// Last chance as the process ends (the main thread, event loop stopped;
/// macOS Cmd+Q and restarts get here without an exit request). On macOS a
/// pasteboard clear never waits on the main thread, so this waits for a
/// clear in progress and then clears. On Windows a clear in progress may be
/// waiting for this very thread (`WM_DESTROYCLIPBOARD`): no wait, and no
/// try while one runs.
pub fn clear_pending_now() {
    #[cfg(target_os = "macos")]
    let _clearing = CLEARING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(not(target_os = "macos"))]
    let Ok(_clearing) = CLEARING.try_lock() else {
        return;
    };
    let Some(mark) = pending().as_ref().map(|p| p.mark) else {
        return;
    };
    if imp::clear(&mark) {
        *pending() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_lock_notice_spares_a_copy_from_a_newer_unlock() {
        let vault = VaultRef::private(1);
        *pending() = Some(Pending {
            id: 7,
            vault: Some((vault, 5)),
            mark: imp::Mark::default(),
        });
        // Copied under unlock 5, which is still resident: not this lock's copy.
        clear_from(vault, |unlock| unlock == 5);
        assert_eq!(pending_id(), Some(7));
        // Another vault's lock never touches it.
        clear_from(VaultRef::team(1), |_| false);
        assert_eq!(pending_id(), Some(7));
        *pending() = None;
    }
}
