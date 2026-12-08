//! Security activity (plan Q23): the account's sign-ins and changes the
//! server can see, shown only after the person confirmed it is them (Touch
//! ID / Windows Hello where quick unlock is on for a vault, else a vault
//! passphrase), like the mobile app.
//!
//! The confirmation opens a gate here, in Rust: the list is fetched only
//! while it is open. It closes when the view goes, on any lock of all
//! vaults (screen lock, sleep, the tray), with the session, and after
//! [`IDLE`] without a page asked.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use murmurvault_client::types::{SecurityEvent, VaultRef};
use murmurvault_client::ErrorCode;
use murmurvault_core::record::SecretString;
use murmurvault_vault::keyring;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

use crate::account::CommandError;
use crate::quick_unlock::QuickUnlock;
use crate::unlock::{code, locked, snapshot_for};
use crate::vaults::Vaults;

/// How long the gate stays open without a page asked.
const IDLE: Duration = Duration::from_secs(5 * 60);

struct Open {
    /// The session it was confirmed in: a new sign-in asks again.
    generation: u64,
    until: Instant,
}

#[derive(Default)]
pub struct ActivityGate(Mutex<Option<Open>>);

impl ActivityGate {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Open>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn open(&self, generation: u64) {
        *self.slot() = Some(Open {
            generation,
            until: Instant::now() + IDLE,
        });
    }

    /// Open for `generation` now; each page asked keeps it open longer.
    fn admit(&self, generation: u64) -> bool {
        let mut slot = self.slot();
        match &mut *slot {
            Some(open) if open.generation == generation && open.until > Instant::now() => {
                open.until = Instant::now() + IDLE;
                true
            }
            _ => {
                *slot = None;
                false
            }
        }
    }

    fn close(&self) {
        *self.slot() = None;
    }
}

/// The webview hears the activity closed (every vault locked at once).
pub const CLOSED_EVENT: &str = "security-activity-closed";

/// Every vault locked at once: the activity closes too, and its view goes
/// back to asking.
pub fn close<R: Runtime>(app: &AppHandle<R>) {
    if let Some(gate) = app.try_state::<ActivityGate>() {
        gate.close();
        let _ = app.emit(CLOSED_EVENT, ());
    }
}

/// How the person confirms it is them.
#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "camelCase")]
pub enum GateConfirm {
    /// Touch ID / Windows Hello of a vault with quick unlock on, with the
    /// prompt's text.
    Quick { vault: VaultRef, prompt: String },
    /// A vault's passphrase (a Private vault, or a team membership's own).
    Passphrase { vault: VaultRef, passphrase: SecretString },
}

fn gate_closed() -> CommandError {
    code("E_ACTIVITY_LOCKED")
}

/// Confirm the person; the activity opens. Either way checks the vault's
/// key against its verifier as cached here, so a locked vault works too.
#[tauri::command]
pub async fn security_activity_confirm<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    quick: State<'_, QuickUnlock>,
    gate: State<'_, ActivityGate>,
    confirm: GateConfirm,
) -> Result<(), CommandError> {
    let (generation, bearer) = vaults
        .session
        .credential()
        .ok_or_else(|| CommandError::from(ErrorCode::SignedOut))?;
    let owner = bearer.fingerprint();
    drop(bearer);
    match confirm {
        GateConfirm::Quick { vault, prompt } => {
            let state = snapshot_for(&vaults, generation, &owner, vault)?.state;
            let same = |key: &murmurvault_core::Key32| Ok(keyring::is_key_of(&state, key));
            crate::quick_unlock::confirm_with_quick(&app, &vaults, &quick, vault, &prompt, same).await?;
        }
        GateConfirm::Passphrase { vault, passphrase } => {
            let state = snapshot_for(&vaults, generation, &owner, vault)?.state;
            crate::unlock::confirm_with_passphrase(state, passphrase).await?;
        }
    }
    // Still the session it was confirmed in.
    if vaults.session.credential().map(|(g, _)| g) != Some(generation) {
        return Err(locked());
    }
    gate.open(generation);
    Ok(())
}

/// One activity row as the view shows it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventView {
    pub id: u64,
    pub event: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub meta: Option<serde_json::Map<String, serde_json::Value>>,
    pub created_at: Option<String>,
}

impl From<SecurityEvent> for EventView {
    fn from(e: SecurityEvent) -> Self {
        Self {
            id: e.id,
            event: e.event,
            ip: e.ip,
            user_agent: e.user_agent,
            meta: e.meta,
            created_at: e.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityView {
    pub events: Vec<EventView>,
    /// The page after this one; `None` on the last.
    pub next_page: Option<u32>,
}

/// Page `page` (from 1) of the account's activity, newest first; refused
/// (`E_ACTIVITY_LOCKED`) unless the person confirmed it is them.
#[tauri::command]
pub async fn security_activity(
    vaults: State<'_, Vaults>,
    gate: State<'_, ActivityGate>,
    page: u32,
) -> Result<ActivityView, CommandError> {
    let generation = vaults.session.credential().map(|(g, _)| g).ok_or_else(gate_closed)?;
    if !gate.admit(generation) {
        return Err(gate_closed());
    }
    let answer = vaults.session.security_activity(page).await?;
    let next_page = (answer.meta.current_page < answer.meta.last_page).then(|| answer.meta.current_page + 1);
    Ok(ActivityView {
        events: answer.data.into_iter().map(EventView::from).collect(),
        next_page,
    })
}

/// The view went: the activity closes until the next confirmation.
#[tauri::command]
pub fn security_activity_close(gate: State<'_, ActivityGate>) {
    gate.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_opens_for_one_session_and_closes() {
        let gate = ActivityGate::default();
        assert!(!gate.admit(1), "closed until confirmed");
        gate.open(1);
        assert!(gate.admit(1));
        assert!(!gate.admit(2), "another session");
        assert!(!gate.admit(1), "and that closed it");
        gate.open(1);
        gate.close();
        assert!(!gate.admit(1));
        // Idle too long.
        gate.open(1);
        gate.slot().as_mut().unwrap().until = Instant::now();
        assert!(!gate.admit(1));
    }
}
