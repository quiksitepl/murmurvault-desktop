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

    /// A write in the making. Nothing to take beforehand on macOS: the
    /// pasteboard is written by [`Staged::fill`]. Dropped filled but not
    /// finished, the write is cleared again.
    pub struct Staged {
        change_count: Option<isize>,
        /// The pasteboard was taken (`prepareForNewContents`): what was
        /// there before is gone, whether or not our write then succeeded.
        cleared: bool,
    }

    pub fn stage<R: Runtime>(
        _window: Option<&WebviewWindow<R>>,
        still_wanted: impl FnOnce() -> bool,
    ) -> Result<Staged, String> {
        if !still_wanted() {
            return Err(super::E_SUPERSEDED.into());
        }
        Ok(Staged {
            change_count: None,
            cleared: false,
        })
    }

    impl Staged {
        /// Write the pasteboard (published now).
        pub fn fill(&mut self, text: SecretString) -> Result<(), String> {
            // Off the main thread there's no pool draining AppKit's
            // autoreleased objects: one per call, so a long-lived thread
            // never accumulates them.
            let written = objc2::rc::autoreleasepool(|_| pasteboard_write(text.expose()));
            drop(text);
            // Only an item that couldn't be built leaves the pasteboard as it was.
            self.cleared = !matches!(&written, Err(e) if e == "E_PASTEBOARD_ITEM");
            self.change_count = Some(written?);
            Ok(())
        }

        /// Whether what was on the pasteboard before is gone.
        pub fn took(&self) -> bool {
            self.cleared
        }

        pub fn finish(mut self) -> Result<(Mark, Value), String> {
            let change_count = self.change_count.take().ok_or("E_NOT_FILLED")?;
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
    }

    impl Drop for Staged {
        fn drop(&mut self) {
            if let Some(ours) = self.change_count.take() {
                objc2::rc::autoreleasepool(|_| clear_if_still_ours(&NSPasteboard::generalPasteboard(), ours));
            }
        }
    }

    /// Clear if nobody wrote since our own write (plan Q16).
    /// Always done: the pasteboard needs no opening.
    pub fn clear(mark: &Mark) -> bool {
        // Drained per call (see `write`): the worker thread lives for the run.
        objc2::rc::autoreleasepool(|_| clear_if_still_ours(&NSPasteboard::generalPasteboard(), *mark));
        true
    }

    /// [`clear`]: it never waits on anything.
    pub fn clear_quick(mark: &Mark) -> bool {
        clear(mark)
    }
}

#[cfg(windows)]
mod imp {
    use murmurvault_core::record::SecretString;
    use serde_json::{json, Value};
    use tauri::{Runtime, WebviewWindow};
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
    };
    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;

    fn hwnd_of<R: Runtime>(window: &WebviewWindow<R>) -> Result<HWND, String> {
        let raw = window.hwnd().map_err(|_| "E_WINDOW")?;
        Ok(HWND(raw.0))
    }

    fn global_bytes(bytes: &[u8]) -> Result<HGLOBAL, String> {
        // SAFETY: allocate, zero, copy, unlock; ownership passes to the
        // clipboard on success.
        unsafe {
            let handle = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len().max(1)).map_err(|_| "E_ALLOC")?;
            let ptr = GlobalLock(handle) as *mut u8;
            if ptr.is_null() {
                let _ = GlobalFree(Some(handle));
                return Err("E_ALLOC".into());
            }
            // The block may be larger than asked for, and readers get all of
            // it: no byte of it may be left over from another allocation.
            std::ptr::write_bytes(ptr, 0, GlobalSize(handle).max(bytes.len()));
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(handle);
            Ok(handle)
        }
    }

    /// Zero a block we still own (it may hold the text), then free it.
    fn free_wiped(handle: HGLOBAL, len: usize) {
        // SAFETY: our own allocation of at least `len` bytes (its whole
        // size is wiped).
        unsafe {
            let ptr = GlobalLock(handle) as *mut u8;
            if !ptr.is_null() {
                for i in 0..GlobalSize(handle).max(len) {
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

    /// Our private format, written with every copy: a random id of that
    /// copy, its data handed over at once (never delayed-rendered).
    const COPY_MARKER: &str = "MurmurVault.ClipboardCopy";

    /// Whether the open clipboard still carries the marker of our copy
    /// `nonce`. Only our own format is read, never another app's, so no
    /// delayed rendering is ever asked for. `None` when the marker is there
    /// but couldn't be read: unknown.
    ///
    /// # Safety
    /// The clipboard must be open by this thread.
    unsafe fn marker_matches(nonce: &[u8; 16]) -> Option<bool> {
        let format = register(COPY_MARKER);
        // SAFETY: the caller holds the clipboard open; the block is locked
        // for the read and only read within its size.
        unsafe {
            if format == 0 || IsClipboardFormatAvailable(format).is_err() {
                return Some(false);
            }
            let handle = HGLOBAL(GetClipboardData(format).ok()?.0);
            if GlobalSize(handle) < nonce.len() {
                return Some(false);
            }
            let ptr = GlobalLock(handle) as *const u8;
            if ptr.is_null() {
                return None;
            }
            let same = std::slice::from_raw_parts(ptr, nonce.len()) == nonce;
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
    /// clipboard): our copy's marker is checked. Every new copy empties the
    /// clipboard first, which drops the marker; while it is there, so is
    /// our value.
    ///
    /// `Busy` when the clipboard couldn't be opened (another app holds it
    /// open) and `Failed` when emptying it, or reading the marker, failed:
    /// the caller retries both.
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
                marker_matches(&mark.nonce)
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
    /// random id its marker carries.
    #[derive(Clone, Copy, Default)]
    pub struct Mark {
        sequence: u32,
        owner: Option<isize>,
        nonce: [u8; 16],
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

    /// The exit hook's clear: only when nothing changed since our write
    /// (same sequence number and owner). Never reads the text, which could
    /// wait on another app's delayed rendering. True when cleared.
    pub fn clear_quick(mark: &Mark) -> bool {
        // SAFETY: plain clipboard calls; closed on every path that opened it.
        unsafe {
            if OpenClipboard(None).is_err() {
                return false;
            }
            let unchanged = GetClipboardSequenceNumber() == mark.sequence
                && mark
                    .owner
                    .is_none_or(|o| GetClipboardOwner().is_ok_and(|h| h.0 as isize == o));
            let cleared = unchanged && EmptyClipboard().is_ok();
            let _ = CloseClipboard();
            cleared
        }
    }

    /// The clipboard opened by this thread and emptied (ours now), not yet
    /// released. Taking it is what may wait (`EmptyClipboard` waits for the
    /// previous owner to handle `WM_DESTROYCLIPBOARD`), so it is done before
    /// any lock is held; nobody else can read or write it until
    /// [`Staged::finish`] closes it. Filling and closing never wait on
    /// another window (the data is rendered up front, and `CloseClipboard`
    /// only posts its change notices), so they may run under app locks.
    /// Dropped unfinished, it is emptied and closed: nothing half-written,
    /// and nothing published by a drop. Emptying may wait for the main
    /// thread (we own the clipboard by then), so a drop must happen with no
    /// app lock held.
    pub struct Staged {
        hwnd: Option<HWND>,
        open: bool,
        /// `EmptyClipboard` succeeded: what was there before is gone, and a
        /// drop empties again whatever was written since.
        emptied: bool,
        formats: Formats,
        nonce: Option<[u8; 16]>,
    }

    /// The registered formats a copy writes, registered before the
    /// clipboard is touched: a registration that fails leaves it as it was.
    struct Formats {
        exclude: u32,
        history: u32,
        cloud: u32,
        marker: u32,
    }

    impl Formats {
        fn register() -> Result<Self, String> {
            let formats = Self {
                exclude: register("ExcludeClipboardContentFromMonitorProcessing"),
                history: register("CanIncludeInClipboardHistory"),
                cloud: register("CanUploadToCloudClipboard"),
                marker: register(COPY_MARKER),
            };
            let all = [formats.exclude, formats.history, formats.cloud, formats.marker];
            if all.contains(&0) {
                return Err("E_REGISTER_FORMAT".into());
            }
            Ok(formats)
        }
    }

    /// `still_wanted` is asked with the clipboard open, right before it is
    /// emptied: a copy that stopped being wanted while we waited for it
    /// (the vault locked) closes it again untouched.
    pub fn stage<R: Runtime>(
        window: Option<&WebviewWindow<R>>,
        still_wanted: impl FnOnce() -> bool,
    ) -> Result<Staged, String> {
        // Opened without an owner, the clipboard would be emptied and then
        // refuse the value: the user's previous contents lost for nothing.
        let hwnd = hwnd_of(window.ok_or("E_WINDOW")?)?;
        if hwnd.is_invalid() {
            return Err("E_WINDOW".into());
        }
        let hwnd = Some(hwnd);
        let formats = Formats::register()?;
        // SAFETY: plain Win32 clipboard call; closed by `finish` or `drop`.
        unsafe { OpenClipboard(hwnd) }.map_err(|e| format!("E_OPEN_CLIPBOARD {e}"))?;
        if !still_wanted() {
            // SAFETY: opened above; nothing written, nothing emptied.
            let _ = unsafe { CloseClipboard() };
            return Err(super::E_SUPERSEDED.into());
        }
        let mut staged = Staged {
            hwnd,
            open: true,
            emptied: false,
            formats,
            nonce: None,
        };
        // SAFETY: clipboard is open (a failure closes it on drop, without
        // emptying it again).
        unsafe { EmptyClipboard() }.map_err(|e| format!("E_EMPTY {e}"))?;
        staged.emptied = true;
        Ok(staged)
    }

    impl Staged {
        /// Write the value and its markers. Still invisible to other apps:
        /// the clipboard stays open until [`Staged::finish`]. On failure,
        /// whatever was written is emptied when this drops (not here: that
        /// may wait for the main thread, and this runs under app locks).
        pub fn fill(&mut self, text: SecretString) -> Result<(), String> {
            // CF_UNICODETEXT ends at the first NUL: readers would paste a prefix.
            if text.expose().contains('\0') {
                return Err("E_CLIPBOARD_NUL".into());
            }
            // Zeroed on every path out. Sized up front (UTF-16 never has more
            // units than UTF-8 has bytes), so it never grows and leaves a copy
            // behind in a freed block.
            let mut wide: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(text.expose().len() + 1));
            wide.extend(text.expose().encode_utf16());
            wide.push(0);
            drop(text);
            let mut nonce = [0u8; 16];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
            let outcome = (|| {
                // Markers first: a monitor that reacts to the first format must
                // already see the exclusions. Any data marks the content as
                // excluded from clipboard monitors; DWORD 0 = not in Win+V
                // history / not synced to the cloud clipboard.
                let f = &self.formats;
                set_format(f.exclude, &[0])?;
                set_format(f.history, &0u32.to_le_bytes())?;
                set_format(f.cloud, &0u32.to_le_bytes())?;
                set_format(f.marker, &nonce)?;
                // SAFETY: wide is a valid u16 buffer; viewed as bytes for the copy.
                let bytes = unsafe { std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2) };
                set_format(CF_UNICODETEXT, bytes)
            })();
            drop(wide);
            outcome?;
            self.nonce = Some(nonce);
            Ok(())
        }

        /// Whether what was on the clipboard before is gone (emptied).
        pub fn took(&self) -> bool {
            self.emptied
        }

        /// Close the clipboard: the value is published.
        pub fn finish(mut self) -> Result<(Mark, Value), String> {
            let nonce = self.nonce.ok_or("E_NOT_FILLED")?;
            self.open = false;
            // SAFETY: we opened it.
            let _ = unsafe { CloseClipboard() };
            // Read after the close, not inside the session: CloseClipboard adds
            // the synthesized formats (CF_TEXT, CF_OEMTEXT, CF_LOCALE) and each
            // one bumps the number (+3 on Win11 26300), so a number read while
            // open never matches later and the clear never ran. The owner check
            // in clear_if_still_there covers a copy by another app between
            // close and read.
            // SAFETY: plain query.
            let sequence = unsafe { GetClipboardSequenceNumber() };
            let owner = self.hwnd.map(|h| h.0 as isize);
            Ok((
                Mark { sequence, owner, nonce },
                json!({
                    "formats": ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory=0", "CanUploadToCloudClipboard=0", "CF_UNICODETEXT"],
                    "sequence": sequence,
                }),
            ))
        }
    }

    impl Drop for Staged {
        fn drop(&mut self) {
            if self.open {
                // SAFETY: still open by this thread.
                unsafe {
                    if self.emptied {
                        let _ = EmptyClipboard();
                    }
                    let _ = CloseClipboard();
                }
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use murmurvault_core::record::SecretString;
    use serde_json::Value;
    use tauri::{Runtime, WebviewWindow};

    pub type Mark = ();

    pub struct Staged;

    pub fn stage<R: Runtime>(_: Option<&WebviewWindow<R>>, _: impl FnOnce() -> bool) -> Result<Staged, String> {
        Err("E_UNSUPPORTED".into())
    }

    impl Staged {
        pub fn took(&self) -> bool {
            false
        }

        pub fn fill(&mut self, _: SecretString) -> Result<(), String> {
            Err("E_UNSUPPORTED".into())
        }

        pub fn finish(self) -> Result<(Mark, Value), String> {
            Err("E_UNSUPPORTED".into())
        }
    }

    pub fn clear(_: &Mark) -> bool {
        true
    }

    pub fn clear_quick(_: &Mark) -> bool {
        true
    }
}

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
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
/// Signalled on every change of `PENDING` (a write recorded, made due,
/// cleared): wakes the worker when the write is due sooner than it waits
/// for, and quit when the write is gone.
static CHANGED: Condvar = Condvar::new();
/// Held for the length of an OS clear and of a copy (the write and its
/// record, see [`SensitiveCopy`]), so neither interleaves with the other. Taken
/// before the session, cache and keyring locks (a copy records its write
/// under them) and before `PENDING`, never while holding any of them.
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

/// `CLEARING` if nobody holds it, without waiting.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn try_clearing() -> Option<MutexGuard<'static, ()>> {
    match CLEARING.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// A sensitive copy in progress: the clipboard taken ([`stage`]), then
/// the value written, published and recorded ([`SensitiveCopy::publish`]).
/// Holds `CLEARING` throughout, so no clear (of the previous write, which
/// could check before this write and empty after it) runs meanwhile, and
/// counts as in flight, so quit waits for it. Dropped unpublished, whatever
/// was written is emptied again: drop it with no app lock held (emptying
/// may wait for the main thread). Created and used on one thread, off the
/// main thread: taking the clipboard waits for its previous owner
/// (`WM_DESTROYCLIPBOARD` on Windows) and for a clear in progress, which
/// may itself wait for the main thread.
pub struct SensitiveCopy {
    staged: Option<imp::Staged>,
    // Dropped in this order, after `staged`: quit stops waiting only once
    // the write is recorded or emptied, and a clear runs only after that.
    in_flight: InFlight,
    _clearing: MutexGuard<'static, ()>,
}

/// Quit started: no new copy is admitted (until the attempt fails).
static QUITTING: AtomicBool = AtomicBool::new(false);
/// A restart is under way (updater): no new copy is admitted, for good.
/// Separate from [`QUITTING`], which a failed quit attempt reopens.
static RESTARTING: AtomicBool = AtomicBool::new(false);
/// The ids of copies admitted and not yet over. Locked only while `PENDING`
/// is held (and changed with `CHANGED` signalled), so quit, waiting there,
/// sees every change.
static IN_FLIGHT: Mutex<Vec<u64>> = Mutex::new(Vec::new());

fn in_flight() -> MutexGuard<'static, Vec<u64>> {
    IN_FLIGHT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One admitted copy, until dropped. Its id becomes its write's.
struct InFlight(u64);

impl InFlight {
    fn enter() -> Result<Self, String> {
        let _slot = pending();
        if QUITTING.load(Ordering::SeqCst) || RESTARTING.load(Ordering::SeqCst) {
            return Err("E_QUITTING".into());
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        in_flight().push(id);
        Ok(InFlight(id))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let _slot = pending();
        in_flight().retain(|id| *id != self.0);
        CHANGED.notify_all();
    }
}

/// Whether the clipboard can hold `text` whole. Windows `CF_UNICODETEXT`
/// ends at the first NUL: readers would paste a prefix. Checked before the
/// clipboard is taken, so a copy bound to fail leaves it alone.
pub fn can_hold(text: &str) -> bool {
    !cfg!(windows) || !text.contains('\0')
}

/// [`stage`] found the copy no longer wanted once it got its turn.
pub const E_SUPERSEDED: &str = "E_SUPERSEDED";

/// Take the clipboard for a sensitive copy, with no app lock held (this is
/// the part that may wait). Never done without a worker to clear it, nor
/// once quit has started. `still_wanted` is asked after the waits (a clear
/// in progress, the clipboard itself) and before anything on the clipboard
/// changes: false ends the copy with [`E_SUPERSEDED`], the clipboard as it
/// was. It may take the session, cache and keyring locks (they come after
/// `CLEARING`) and must release them before it returns: emptying may wait
/// for the main thread (`WM_DESTROYCLIPBOARD`).
pub fn stage<R: Runtime>(
    window: Option<&WebviewWindow<R>>,
    still_wanted: impl FnOnce() -> bool,
) -> Result<SensitiveCopy, String> {
    if !worker_running() {
        return Err("E_SPAWN".into());
    }
    let in_flight = InFlight::enter()?;
    let clearing = clearing();
    let staged = imp::stage(window, still_wanted)?;
    Ok(SensitiveCopy {
        staged: Some(staged),
        in_flight,
        _clearing: clearing,
    })
}

impl SensitiveCopy {
    /// Unpublished, but what was on the clipboard before is already gone
    /// (Windows empties it when the copy takes it): the user must be told.
    pub fn cleared_previous(&self) -> bool {
        self.staged.as_ref().is_some_and(imp::Staged::took)
    }

    /// Write `text`, publish it, and record it: cleared after
    /// `clear_after_secs` (0: no timer; not recorded at all unless from a
    /// vault) if the clipboard still
    /// holds it, and, for a value from `vault` (copied under the given
    /// unlock), when that unlock ends. Meant to run under the locks the
    /// value was read under, so a lock of that unlock comes either before
    /// (nothing published) or after (it finds this record). Never waits on
    /// another window (that was [`stage`]). Replaces any earlier pending
    /// write: that one is no longer on the clipboard.
    pub fn publish(
        &mut self,
        text: SecretString,
        clear_after_secs: u64,
        vault: Option<(VaultRef, u64)>,
    ) -> Result<Value, String> {
        let staged = self.staged.as_mut().ok_or("E_COPY_OVER")?;
        // On failure `staged` stays, and is emptied when this copy drops.
        staged.fill(text)?;
        let staged = self.staged.take().ok_or("E_COPY_OVER")?;
        let (mark, mut info) = staged.finish()?;
        // A vault's value is recorded even with no timer (Settings: never):
        // its vault's lock and quit still clear it.
        if clear_after_secs != 0 || vault.is_some() {
            let due = (clear_after_secs != 0)
                .then(|| Instant::now().checked_add(Duration::from_secs(clear_after_secs)))
                .flatten();
            *pending() = Some(Pending {
                id: self.in_flight.0,
                vault,
                mark,
                due,
                tries: 0,
            });
            CHANGED.notify_all();
        }
        if let Value::Object(map) = &mut info {
            map.insert("clear_after_secs".into(), clear_after_secs.into());
        }
        Ok(info)
    }
}

/// The three steps in one, for a value not tied to a vault's unlock (probe
/// builds' copy command).
#[cfg(feature = "probe")]
pub fn copy_from<R: Runtime>(
    window: Option<&WebviewWindow<R>>,
    text: SecretString,
    clear_after_secs: u64,
    vault: Option<(VaultRef, u64)>,
) -> Result<Value, String> {
    let mut copy = stage(window, || true)?;
    let published = copy.publish(text, clear_after_secs, vault);
    drop(copy);
    published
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
            None => CHANGED.wait(slot).unwrap_or_else(PoisonError::into_inner),
            Some((id, at)) => match at.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => {
                    CHANGED
                        .wait_timeout(slot, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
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
        CHANGED.notify_all();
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
        CHANGED.notify_all();
    }
}

/// What quit must clear, under `PENDING`: the sensitive write still due to
/// be cleared, or else the latest copy in progress (its id becomes its
/// write's), if any.
fn outstanding_in(slot: &Option<Pending>) -> Option<u64> {
    slot.as_ref()
        .map(|p| p.id)
        .or_else(|| in_flight().iter().max().copied())
}

/// Quit was asked for: from now on no copy is admitted (until the quit
/// attempt is over, [`reopen_after_quit`]). What is left to clear, if
/// anything: the id of the write still pending or of the latest copy in
/// progress.
pub fn close_for_quit() -> Option<u64> {
    let slot = pending();
    QUITTING.store(true, Ordering::SeqCst);
    outstanding_in(&slot)
}

/// The quit attempt is over without quitting (its clear failed or couldn't
/// start): copies are admitted again. Called by whoever owns the attempt.
pub fn reopen_after_quit() {
    let _slot = pending();
    QUITTING.store(false, Ordering::SeqCst);
}

/// A restart (updater) is about to happen: no copy is admitted from now on,
/// whatever a quit attempt ending meanwhile does. Call before
/// [`clear_for_quit`].
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn close_for_restart() {
    let _slot = pending();
    RESTARTING.store(true, Ordering::SeqCst);
}

/// How long quit waits for the clear before the user is told.
const QUIT_WAIT: Duration = Duration::from_secs(10);

/// Quit: clear whatever sensitive write is still pending, waiting at most
/// [`QUIT_WAIT`]. No new copy is admitted from now on, and a copy in
/// progress is waited for (its write is recorded, or emptied again, before
/// it ends): the caller closed admission first ([`close_for_quit`] or
/// [`close_for_restart`]). The worker does the clearing (made due now, its retries start
/// over); this only waits for the record to go, so a clipboard call that
/// blocks (another app's delayed rendering can take 30 s) never holds the
/// warning back. Called off the main thread while the event loop still
/// runs: on Windows `EmptyClipboard` waits for our window (the clipboard
/// owner) to handle `WM_DESTROYCLIPBOARD`. On failure, the id of the write
/// still pending, or of the latest copy still in progress; copies stay
/// refused until the quit attempt is over ([`reopen_after_quit`]).
pub fn clear_for_quit() -> Result<(), u64> {
    let deadline = Instant::now() + QUIT_WAIT;
    let mut slot = pending();
    let mut hurried = None;
    loop {
        match slot.as_mut() {
            Some(p) if hurried != Some(p.id) => {
                // Each write once (one recorded meanwhile included).
                hurried = Some(p.id);
                p.due = Some(Instant::now());
                p.tries = 0;
                CHANGED.notify_all();
            }
            Some(_) => {}
            None if in_flight().is_empty() => return Ok(()),
            None => {}
        }
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return Err(outstanding_in(&slot).unwrap_or(0));
        };
        slot = CHANGED
            .wait_timeout(slot, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

/// Last chance as the process ends (the main thread, event loop stopped;
/// macOS Cmd+Q and restarts get here without an exit request). On macOS a
/// pasteboard clear never waits on the main thread, so this waits for a
/// clear in progress and then clears. On Windows a clear in progress may be
/// waiting for this very thread (`WM_DESTROYCLIPBOARD`): no wait, no try
/// while one runs, and only the quick check (nothing that could wait on
/// another app's delayed rendering).
pub fn clear_pending_now() {
    #[cfg(target_os = "macos")]
    let _clearing = clearing();
    #[cfg(not(target_os = "macos"))]
    let Some(_clearing) = try_clearing() else {
        return;
    };
    let Some(mark) = pending().as_ref().map(|p| p.mark) else {
        return;
    };
    if imp::clear_quick(&mark) {
        *pending() = None;
        CHANGED.notify_all();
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
    fn a_copy_kept_until_its_vault_locks_is_cleared_by_the_lock() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let vault = VaultRef::private(4);
        // Settings: never cleared by time. Recorded, not scheduled.
        record(10, Some((vault, 3)), None);
        clear_from(vault, |_| true);
        assert_eq!(due_of(10), None, "still unlocked");
        clear_from(vault, |_| false);
        assert!(due_of(10).is_some_and(|d| d <= Instant::now()));
        assert_eq!(next_due(), 10);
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
    fn quit_hurries_the_pending_write_and_waits_for_it_to_go() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        record(9, None, Instant::now().checked_add(Duration::from_secs(60)));
        let quit = std::thread::spawn(clear_for_quit);
        // The worker's part: the write is made due now, then cleared.
        let mut hurried = false;
        for _ in 0..200 {
            if due_of(9).is_some_and(|d| d <= Instant::now()) {
                hurried = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(hurried, "quit makes the write due now");
        *pending() = None;
        CHANGED.notify_all();
        assert_eq!(quit.join().unwrap(), Ok(()));
        QUITTING.store(false, Ordering::SeqCst);
    }

    #[test]
    fn quit_with_nothing_pending_succeeds() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        *pending() = None;
        assert_eq!(clear_for_quit(), Ok(()));
        QUITTING.store(false, Ordering::SeqCst);
    }

    #[test]
    fn quit_waits_for_a_copy_in_progress_and_admits_no_new_one() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        *pending() = None;
        let first = InFlight::enter().unwrap();
        let copy = InFlight::enter().unwrap();
        assert_ne!(first.0, copy.0, "each copy has its own id");
        drop(first);
        // Nothing recorded yet, but the write may already be out. Asking
        // closes admission at once.
        assert_eq!(close_for_quit(), Some(copy.0));
        assert!(
            InFlight::enter().is_err(),
            "no copy is admitted once quit was asked for"
        );
        let quit = std::thread::spawn(clear_for_quit);
        // The copy records its write (under its own id), then ends; quit
        // hurries that write.
        let id = copy.0;
        record(id, None, Instant::now().checked_add(Duration::from_secs(60)));
        drop(copy);
        let mut hurried = false;
        for _ in 0..200 {
            if due_of(id).is_some_and(|d| d <= Instant::now()) {
                hurried = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(hurried, "quit makes the copy's write due now");
        assert!(!quit.is_finished(), "quit waits while the write is pending");
        *pending() = None;
        CHANGED.notify_all();
        assert_eq!(quit.join().unwrap(), Ok(()));
        assert_eq!(outstanding_in(&pending()), None);
        reopen_after_quit();
        drop(InFlight::enter().unwrap());
    }

    #[test]
    fn a_restart_stays_closed_when_a_quit_attempt_ends() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        *pending() = None;
        close_for_restart();
        // A tray quit that timed out meanwhile reopens its own admission.
        close_for_quit();
        reopen_after_quit();
        let refused = InFlight::enter().is_err();
        RESTARTING.store(false, Ordering::SeqCst);
        assert!(refused, "no copy is admitted once a restart is under way");
    }
}
