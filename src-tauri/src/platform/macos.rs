//! macOS: capture exclusion (best effort, `NSWindow.sharingType = .none`) and
//! the sensitive pasteboard (nspasteboard.org Concealed + Transient markers).

use std::time::Duration;

use murmurvault_core::record::SecretString;
use objc2::rc::Retained;
use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString, NSWindow, NSWindowSharingType};
use objc2_foundation::{NSData, NSString};
use serde_json::{json, Value};
use tauri::{Runtime, WebviewWindow};

const CONCEALED: &str = "org.nspasteboard.ConcealedType";
const TRANSIENT: &str = "org.nspasteboard.TransientType";

pub fn set_capture_exclusion<R: Runtime>(window: &WebviewWindow<R>, enabled: bool) -> Result<Value, String> {
    let ns_window = window.ns_window().map_err(|_| "E_WINDOW")? as usize;
    window
        .run_on_main_thread(move || {
            // SAFETY: Tauri hands out the live NSWindow pointer; we are on the main thread.
            let window: &NSWindow = unsafe { &*(ns_window as *const NSWindow) };
            window.setSharingType(if enabled {
                NSWindowSharingType::None
            } else {
                NSWindowSharingType::ReadOnly
            });
        })
        .map_err(|_| "E_MAIN_THREAD")?;
    Ok(json!({
        "sharing_type": if enabled { "none" } else { "readOnly" },
        "note": "macOS 15 ScreenCaptureKit may ignore sharingType; verify with a screenshot"
    }))
}

fn pasteboard_write(text: &str) -> isize {
    let pb = NSPasteboard::generalPasteboard();
    let empty: Retained<NSData> = NSData::new();
    pb.clearContents();
    // SAFETY: NSPasteboardTypeString is a framework constant.
    let string_type = unsafe { NSPasteboardTypeString };
    pb.setString_forType(&NSString::from_str(text), string_type);
    pb.setData_forType(Some(&empty), &NSString::from_str(CONCEALED));
    pb.setData_forType(Some(&empty), &NSString::from_str(TRANSIENT));
    pb.changeCount()
}

pub fn copy_sensitive<R: Runtime>(
    _window: Option<&WebviewWindow<R>>,
    text: SecretString,
    clear_after_secs: u64,
) -> Result<Value, String> {
    let change_count = pasteboard_write(text.expose());
    drop(text);
    if clear_after_secs > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(clear_after_secs));
            let pb = NSPasteboard::generalPasteboard();
            // Only clear if nobody copied anything since (plan Q16).
            if pb.changeCount() == change_count {
                pb.clearContents();
            }
        });
    }
    Ok(json!({ "markers": [CONCEALED, TRANSIENT], "change_count": change_count, "clear_after_secs": clear_after_secs }))
}
