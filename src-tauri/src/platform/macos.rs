//! macOS probes: capture exclusion (best effort, `NSWindow.sharingType =
//! .none`) and the sensitive pasteboard (nspasteboard.org Concealed +
//! Transient markers, current host only, auto-clear).

use std::time::Duration;

use murmurvault_core::record::SecretString;
use objc2::runtime::ProtocolObject;
use objc2_app_kit::{
    NSPasteboard, NSPasteboardContentsOptions, NSPasteboardItem, NSPasteboardTypeString, NSPasteboardWriting, NSWindow,
    NSWindowSharingType,
};
use objc2_foundation::{NSArray, NSData, NSString};
use serde_json::{json, Value};
use tauri::{Runtime, WebviewWindow};

const CONCEALED: &str = "org.nspasteboard.ConcealedType";
const TRANSIENT: &str = "org.nspasteboard.TransientType";

pub fn set_capture_exclusion<R: Runtime>(window: &WebviewWindow<R>, enabled: bool) -> Result<Value, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let w = window.clone();
    window
        .run_on_main_thread(move || {
            // Resolve the NSWindow on the main thread, right where it is used.
            let outcome = w.ns_window().map(|ptr| {
                // SAFETY: Tauri hands out the live NSWindow of this webview
                // window, and we are on the main thread.
                let ns_window: &NSWindow = unsafe { &*(ptr as *const NSWindow) };
                ns_window.setSharingType(if enabled {
                    NSWindowSharingType::None
                } else {
                    NSWindowSharingType::ReadOnly
                });
            });
            let _ = tx.send(outcome.is_ok());
        })
        .map_err(|_| "E_MAIN_THREAD")?;
    if !rx.recv_timeout(Duration::from_secs(5)).unwrap_or(false) {
        return Err("E_WINDOW".into());
    }
    Ok(json!({
        "sharing_type": if enabled { "none" } else { "readOnly" },
        "best_effort": true,
        "note": "macOS 15+ ScreenCaptureKit capture may ignore sharingType; verify with a screenshot"
    }))
}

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
