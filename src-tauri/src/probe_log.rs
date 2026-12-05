//! Probe builds only (`probe` feature): when `MURMURVAULT_PROBE_REPORT=<path>`
//! is set, append probe results as JSON lines to that file, so a run can be
//! checked (or pasted into the M0 report) without copying from the window.
//! Never logs the auto-type text or window titles.

use serde_json::Value;

#[cfg(feature = "probe")]
pub fn append(kind: &str, value: &Value) {
    let Some(path) = std::env::var_os("MURMURVAULT_PROBE_REPORT") else {
        return;
    };
    // One complete line, one write, one writer at a time: the hotkey thread
    // and the auto-type worker log at the same moment, and `writeln!` may
    // split a line into several writes, which interleaved two events into one
    // garbled line on Windows.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let mut line = serde_json::json!({ "kind": kind, "value": value }).to_string();
    line.push('\n');
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(line.as_bytes())
    };
    let _ = write();
}

#[cfg(not(feature = "probe"))]
pub fn append(_kind: &str, _value: &Value) {}
