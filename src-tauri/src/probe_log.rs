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
    let line = serde_json::json!({ "kind": kind, "value": value });
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(f, "{line}")
    };
    let _ = write();
}

#[cfg(not(feature = "probe"))]
pub fn append(_kind: &str, _value: &Value) {}
