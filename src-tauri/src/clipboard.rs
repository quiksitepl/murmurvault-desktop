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

#[cfg(target_os = "macos")]
mod imp {
    use std::time::Duration;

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

    pub fn copy_sensitive<R: Runtime>(
        _window: Option<&WebviewWindow<R>>,
        text: SecretString,
        clear_after_secs: u64,
    ) -> Result<Value, String> {
        let change_count = pasteboard_write(text.expose())?;
        drop(text);
        if clear_after_secs > 0 {
            let spawned = std::thread::Builder::new()
                .name("clipboard-clear".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_secs(clear_after_secs));
                    // Clear only if nobody wrote since our own write (plan Q16).
                    clear_if_still_ours(&NSPasteboard::generalPasteboard(), change_count);
                });
            if spawned.is_err() {
                // No timer: do not leave the secret behind.
                clear_if_still_ours(&NSPasteboard::generalPasteboard(), change_count);
                return Err("E_SPAWN".into());
            }
        }
        Ok(json!({
            "markers": [CONCEALED, TRANSIENT],
            "current_host_only": true,
            "change_count": change_count,
            "clear_after_secs": clear_after_secs,
            "clear_is_best_effort": true,
        }))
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
    use zeroize::Zeroize;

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

    fn set_format(format: u32, bytes: &[u8]) -> Result<(), String> {
        let handle = global_bytes(bytes)?;
        // SAFETY: clipboard is open; on success the system owns the memory.
        match unsafe { SetClipboardData(format, Some(HANDLE(handle.0))) } {
            Ok(_) => Ok(()),
            Err(e) => {
                // SAFETY: we still own it after a failed SetClipboardData.
                let _ = unsafe { GlobalFree(Some(handle)) };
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
    fn clear_if_unchanged(sequence: u32, owner: Option<isize>) -> bool {
        // SAFETY: plain clipboard calls; closed on every path that opened it.
        unsafe {
            if OpenClipboard(None).is_err() {
                return false;
            }
            let still_ours = GetClipboardSequenceNumber() == sequence
                && owner.is_none_or(|o| GetClipboardOwner().is_ok_and(|h| h.0 as isize == o));
            let cleared = still_ours && EmptyClipboard().is_ok();
            let _ = CloseClipboard();
            cleared
        }
    }

    pub fn copy_sensitive<R: Runtime>(
        window: Option<&WebviewWindow<R>>,
        text: SecretString,
        clear_after_secs: u64,
    ) -> Result<Value, String> {
        let hwnd = window.map(hwnd_of).transpose()?;
        let mut wide: Vec<u16> = text.expose().encode_utf16().chain(std::iter::once(0)).collect();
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
        wide.zeroize();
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
        if clear_after_secs > 0 {
            let spawned = std::thread::Builder::new()
                .name("clipboard-clear".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_secs(clear_after_secs));
                    // Only clear if nobody copied anything since (plan Q16).
                    clear_if_unchanged(sequence, owner);
                });
            if spawned.is_err() {
                clear_if_unchanged(sequence, owner);
                return Err("E_SPAWN".into());
            }
        }
        Ok(json!({
            "formats": ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory=0", "CanUploadToCloudClipboard=0", "CF_UNICODETEXT"],
            "sequence": sequence,
            "clear_after_secs": clear_after_secs,
        }))
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use murmurvault_core::record::SecretString;
    use serde_json::Value;
    use tauri::{Runtime, WebviewWindow};

    pub fn copy_sensitive<R: Runtime>(_: Option<&WebviewWindow<R>>, _: SecretString, _: u64) -> Result<Value, String> {
        Err("E_UNSUPPORTED".into())
    }
}

pub use imp::copy_sensitive;
