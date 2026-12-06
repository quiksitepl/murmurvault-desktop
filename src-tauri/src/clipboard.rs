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
//! the clipboard still holds that write. One background worker does those
//! clears, retrying slowly for as long as the clipboard still holds the
//! value, so no caller (the main thread least of all) waits on the
//! clipboard. Quit clears it before the process goes, with the event loop
//! still running (see [`clear_for_quit`]).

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
    /// Best effort: NSPasteboard has no compare-and-clear, so a copy by
    /// another app landing between the compare and the clear can still be
    /// wiped. Our own copies never land there: a copy and a clear never run
    /// at the same time (see `copy_from`).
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
    use std::sync::OnceLock;

    use murmurvault_core::record::SecretString;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use tauri::{Runtime, WebviewWindow};
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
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

    /// Key for the text digests below, random per process: a digest kept in
    /// memory tells nothing about the value without it.
    fn digest_key() -> &'static [u8; 32] {
        static KEY: OnceLock<[u8; 32]> = OnceLock::new();
        KEY.get_or_init(|| {
            let mut key = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
            key
        })
    }

    /// Keyed digest of UTF-16 text (without its terminator).
    fn digest(units: &[u16]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"murmurvault-desktop/clipboard-text\0");
        h.update(digest_key());
        // SAFETY: the same memory viewed as bytes (little-endian on Windows).
        h.update(unsafe { std::slice::from_raw_parts(units.as_ptr() as *const u8, units.len() * 2) });
        let mut out = [0u8; 32];
        out.copy_from_slice(&h.finalize());
        out
    }

    /// Whether the open clipboard's text has `expected` as its digest,
    /// read in place (never copied). `None` when there is text but it
    /// couldn't be read: unknown.
    ///
    /// # Safety
    /// The clipboard must be open by this thread.
    unsafe fn text_matches(expected: &[u8; 32]) -> Option<bool> {
        // SAFETY: the caller holds the clipboard open; the block is locked
        // for the read and only read within its size.
        unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
                return Some(false);
            }
            let handle = HGLOBAL(GetClipboardData(CF_UNICODETEXT).ok()?.0);
            let size = GlobalSize(handle);
            let ptr = GlobalLock(handle) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let units = std::slice::from_raw_parts(ptr, size / 2);
            let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            let same = digest(&units[..len]) == *expected;
            let _ = GlobalUnlock(handle);
            Some(same)
        }
    }

    /// Empties the clipboard if it still holds our value. Opening first makes
    /// the check and the empty atomic against other writers, who cannot write
    /// while we hold it open.
    ///
    /// Same sequence number (and our window still the owner, when the copy
    /// had one): nothing changed. Otherwise the sequence alone proves
    /// nothing (another app may add a format without emptying the
    /// clipboard): the current text is compared, by keyed digest, with the
    /// value we wrote. A different text, or none, means ours is gone; the
    /// same text is cleared whoever put it there.
    ///
    /// `Busy` when the clipboard couldn't be opened (another app holds it
    /// open) and `Failed` when emptying it, or reading the text, failed: the
    /// caller retries both.
    fn clear_if_still_there(mark: &Mark) -> Outcome {
        // SAFETY: plain clipboard calls; closed on every path that opened it.
        unsafe {
            if OpenClipboard(None).is_err() {
                return Outcome::Busy;
            }
            let unchanged = GetClipboardSequenceNumber() == mark.sequence
                && mark
                    .owner
                    .is_none_or(|o| GetClipboardOwner().is_ok_and(|h| h.0 as isize == o));
            let still_there = if unchanged {
                Some(true)
            } else {
                text_matches(&mark.digest)
            };
            let outcome = match still_there {
                Some(false) => Outcome::Replaced,
                None => Outcome::Failed,
                Some(true) if EmptyClipboard().is_ok() => Outcome::Cleared,
                Some(true) => Outcome::Failed,
            };
            let _ = CloseClipboard();
            outcome
        }
    }

    enum Outcome {
        Cleared,
        /// Our value is no longer there: nothing left to clear.
        Replaced,
        Busy,
        Failed,
    }

    /// Our write: the sequence number after it, our window if any, and the
    /// keyed digest of the text.
    #[derive(Clone, Copy, Default)]
    pub struct Mark {
        sequence: u32,
        owner: Option<isize>,
        digest: [u8; 32],
    }

    /// Clear if the clipboard still holds our value (plan Q16): one attempt,
    /// which never sleeps. False when another app held the clipboard open or
    /// emptying it failed: the value may still be there, so the caller keeps
    /// the record and tries again later, checking afresh.
    pub fn clear(mark: &Mark) -> bool {
        match clear_if_still_there(mark) {
            Outcome::Cleared | Outcome::Replaced => true,
            Outcome::Busy | Outcome::Failed => false,
        }
    }

    pub fn write<R: Runtime>(window: Option<&WebviewWindow<R>>, text: SecretString) -> Result<(Mark, Value), String> {
        let hwnd = window.map(hwnd_of).transpose()?;
        // Zeroed on every path out, an OpenClipboard failure included. Sized
        // up front (UTF-16 never has more units than UTF-8 has bytes), so it
        // never grows and leaves a copy behind in a freed block.
        let mut wide: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(text.expose().len() + 1));
        wide.extend(text.expose().encode_utf16());
        wide.push(0);
        let text_digest = digest(&wide[..wide.len() - 1]);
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
        // clear_if_still_there covers a copy by another app between close and read.
        // SAFETY: plain query.
        let sequence = unsafe { GetClipboardSequenceNumber() };
        let owner = hwnd.map(|h| h.0 as isize);
        Ok((
            Mark {
                sequence,
                owner,
                digest: text_digest,
            },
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
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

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
    /// When the worker next tries to clear it (`None`: not scheduled).
    due: Option<Instant>,
    /// Failed attempts since it was last due: the first come quickly, the
    /// rest slowly.
    tries: u32,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
/// Wakes the worker when the pending write is due sooner than it waits for.
static DUE: Condvar = Condvar::new();
/// Held for the length of an OS clear (and, on macOS, of a copy), so quit
/// waits for one in progress. Never taken while `PENDING` is held.
static CLEARING: Mutex<()> = Mutex::new(());
/// Whether the clearing worker runs. Nothing is copied without it.
static WORKER: Mutex<bool> = Mutex::new(false);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Another app may hold the clipboard open: quick retries first, then slow
/// ones for as long as the clipboard holds the value.
const QUICK_TRIES: u32 = 20;
const QUICK_RETRY: Duration = Duration::from_millis(100);
const SLOW_RETRY: Duration = Duration::from_secs(2);

fn retry_after(tries: u32) -> Duration {
    if tries < QUICK_TRIES {
        QUICK_RETRY
    } else {
        SLOW_RETRY
    }
}

fn pending() -> MutexGuard<'static, Option<Pending>> {
    PENDING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn clearing() -> MutexGuard<'static, ()> {
    CLEARING.lock().unwrap_or_else(PoisonError::into_inner)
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
    // No worker, no clear: never write the secret.
    if !worker_running() {
        return Err("E_SPAWN".into());
    }
    // NSPasteboard has no compare-and-clear: a clear of the previous write
    // running now could compare before this write and empty after it. A
    // copy waits for that clear (a pasteboard clear never waits on anything),
    // and none starts until this write is recorded.
    #[cfg(target_os = "macos")]
    let _clearing = clearing();
    let (mark, mut info) = imp::write(window, text)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    *pending() = (clear_after_secs != 0).then(|| Pending {
        id,
        vault,
        mark,
        due: Instant::now().checked_add(Duration::from_secs(clear_after_secs)),
        tries: 0,
    });
    DUE.notify_one();
    if let Value::Object(map) = &mut info {
        map.insert("clear_after_secs".into(), clear_after_secs.into());
    }
    Ok(info)
}

/// Start the clearing worker once; false if it can't run.
fn worker_running() -> bool {
    let mut running = WORKER.lock().unwrap_or_else(PoisonError::into_inner);
    if !*running {
        *running = std::thread::Builder::new()
            .name("clipboard-clear".into())
            .spawn(work)
            .is_ok();
    }
    *running
}

/// The clearing worker: clears the pending write when it is due, and while
/// the clipboard still holds it, tries again later.
fn work() {
    loop {
        let id = next_due();
        if !expire(|p| p.id == id) {
            if let Some(p) = pending().as_mut().filter(|p| p.id == id) {
                p.tries = p.tries.saturating_add(1);
                p.due = Some(Instant::now() + retry_after(p.tries));
            }
        }
    }
}

/// Waits until the pending write is due and returns its id.
fn next_due() -> u64 {
    let mut slot = pending();
    loop {
        let due = slot.as_ref().and_then(|p| p.due.map(|at| (p.id, at)));
        slot = match due {
            None => DUE.wait(slot).unwrap_or_else(PoisonError::into_inner),
            Some((id, at)) => match at.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => DUE.wait_timeout(slot, left).unwrap_or_else(PoisonError::into_inner).0,
                _ => return id,
            },
        };
    }
}

/// Clear the pending write if `which` selects it and the clipboard still
/// holds it: one attempt. The record stays until the OS clear is done
/// (cleared, or the clipboard holds something else), so a clipboard another
/// app keeps open is tried again. True when nothing selected is left.
fn expire(which: impl Fn(&Pending) -> bool) -> bool {
    let _clearing = clearing();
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

/// A vault locked: clear the value copied from it if the unlock it was
/// copied under is over (`still_unlocked` says whether an unlock is still
/// resident). A late lock notice never clears a copy made after the vault
/// was unlocked again. The write is picked now, by its id: the worker clears
/// only that one, so the lock is announced (and the UI hides the vault)
/// without waiting for the clipboard.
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
    if let Some(p) = pending().as_mut().filter(|p| p.id == id) {
        p.due = Some(Instant::now());
        p.tries = 0;
        DUE.notify_one();
    }
}

/// The sensitive write still due to be cleared, if any.
pub fn pending_id() -> Option<u64> {
    pending().as_ref().map(|p| p.id)
}

/// Attempts at quit, [`QUICK_RETRY`] apart: about ten seconds before the
/// user is told.
const QUIT_TRIES: u32 = 100;

/// Quit: clear whatever sensitive write is still pending, retrying while
/// another app holds the clipboard open. Called off the main thread while
/// the event loop still runs: on Windows `EmptyClipboard` waits for our
/// window (the clipboard owner) to handle `WM_DESTROYCLIPBOARD`. On failure,
/// the id of the write it could not clear.
pub fn clear_for_quit() -> Result<(), u64> {
    for attempt in 1..=QUIT_TRIES {
        let Some(id) = pending_id() else {
            return Ok(());
        };
        if !expire(|p| p.id == id) {
            if attempt == QUIT_TRIES {
                return Err(id);
            }
            std::thread::sleep(QUICK_RETRY);
        }
    }
    pending_id().map_or(Ok(()), Err)
}

/// Last chance as the process ends (the main thread, event loop stopped;
/// macOS Cmd+Q and restarts get here without an exit request). On macOS a
/// pasteboard clear never waits on the main thread, so this waits for a
/// clear in progress and then clears. On Windows a clear in progress may be
/// waiting for this very thread (`WM_DESTROYCLIPBOARD`): no wait, no try
/// while one runs, and a single attempt.
pub fn clear_pending_now() {
    #[cfg(target_os = "macos")]
    let _clearing = clearing();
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

    /// The tests share the one pending slot.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn record(id: u64, vault: Option<(VaultRef, u64)>, due: Option<Instant>) {
        *pending() = Some(Pending {
            id,
            vault,
            mark: imp::Mark::default(),
            due,
            tries: 0,
        });
    }

    fn due_of(id: u64) -> Option<Instant> {
        pending().as_ref().filter(|p| p.id == id).and_then(|p| p.due)
    }

    #[test]
    fn a_late_lock_notice_spares_a_copy_from_a_newer_unlock() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let vault = VaultRef::private(1);
        let later = Instant::now() + Duration::from_secs(60);
        record(7, Some((vault, 5)), Some(later));
        // Copied under unlock 5, which is still resident: not this lock's copy.
        clear_from(vault, |unlock| unlock == 5);
        assert_eq!(due_of(7), Some(later));
        // Another vault's lock never touches it.
        clear_from(VaultRef::team(1), |_| false);
        assert_eq!(due_of(7), Some(later));
        *pending() = None;
    }

    #[test]
    fn a_lock_makes_its_copy_due_now_for_the_worker() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let vault = VaultRef::private(2);
        record(8, Some((vault, 3)), Instant::now().checked_add(Duration::from_secs(60)));
        pending().as_mut().unwrap().tries = 25;
        clear_from(vault, |_| false);
        let due = due_of(8).expect("still recorded until the worker clears it");
        assert!(due <= Instant::now());
        assert_eq!(pending().as_ref().map(|p| p.tries), Some(0));
        // Due now: the worker takes it at once.
        assert_eq!(next_due(), 8);
        *pending() = None;
    }

    #[test]
    fn retries_come_quickly_then_slowly_without_end() {
        assert_eq!(retry_after(0), QUICK_RETRY);
        assert_eq!(retry_after(QUICK_TRIES - 1), QUICK_RETRY);
        assert_eq!(retry_after(QUICK_TRIES), SLOW_RETRY);
        assert_eq!(retry_after(u32::MAX), SLOW_RETRY);
    }

    #[test]
    fn quit_with_nothing_pending_succeeds() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        *pending() = None;
        assert_eq!(clear_for_quit(), Ok(()));
    }
}
