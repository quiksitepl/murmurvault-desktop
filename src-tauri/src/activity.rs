//! Security activity (plan Q23): the account's sign-ins and changes the
//! server can see, shown only after the person confirmed it is them (Touch
//! ID / Windows Hello where quick unlock is on for a vault, else a vault
//! passphrase), like the mobile app.
//!
//! The confirmation opens a gate here, in Rust: the list is fetched only
//! while it is open. It closes when the view goes, on any vault lock
//! (manual, idle, screen lock, sleep, the tray), with the session, and
//! after [`IDLE`] without a page asked (a timer closes it then, and the view
//! hears it). Every close starts a new gate revision: a confirmation or a
//! page that began before it is refused.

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
/// How often the idle limit is looked at.
const SWEEP: Duration = Duration::from_secs(5);

struct Open {
    /// The session it was confirmed in: a new sign-in asks again.
    generation: u64,
    until: Instant,
}

#[derive(Default)]
struct Gate {
    /// Bumped by every close.
    revision: u64,
    open: Option<Open>,
}

#[derive(Default)]
pub struct ActivityGate(Mutex<Gate>);

impl ActivityGate {
    fn slot(&self) -> std::sync::MutexGuard<'_, Gate> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The revision a confirmation starts in.
    fn revision(&self) -> u64 {
        self.slot().revision
    }

    /// Open for `generation`, unless the gate closed since `revision` (a
    /// lock or the view going while the person confirmed).
    fn open(&self, generation: u64, revision: u64) -> bool {
        let mut gate = self.slot();
        if gate.revision != revision {
            return false;
        }
        gate.open = Some(Open {
            generation,
            until: Instant::now() + IDLE,
        });
        true
    }

    /// Open for `generation` now: the revision a page asked now is fetched
    /// in. Each page asked keeps it open longer.
    fn admit(&self, generation: u64) -> Option<u64> {
        let mut gate = self.slot();
        match &mut gate.open {
            Some(open) if open.generation == generation && open.until > Instant::now() => {
                open.until = Instant::now() + IDLE;
                Some(gate.revision)
            }
            _ => {
                if gate.open.is_some() {
                    Self::shut(&mut gate);
                }
                None
            }
        }
    }

    /// Still open in `revision` (a page fetched in it may be shown).
    fn still(&self, revision: u64) -> bool {
        let gate = self.slot();
        gate.revision == revision && gate.open.is_some()
    }

    fn shut(gate: &mut Gate) {
        gate.revision += 1;
        gate.open = None;
    }

    fn close(&self) {
        Self::shut(&mut self.slot());
    }

    /// Close it if its idle limit passed; whether it did.
    fn expire(&self) -> bool {
        let mut gate = self.slot();
        let over = gate.open.as_ref().is_some_and(|o| o.until <= Instant::now());
        if over {
            Self::shut(&mut gate);
        }
        over
    }
}

/// The webview hears the activity closed (a lock, or the idle limit).
pub const CLOSED_EVENT: &str = "security-activity-closed";

/// A vault locked: the activity closes too, and its view goes back to
/// asking.
pub fn close<R: Runtime>(app: &AppHandle<R>) {
    if let Some(gate) = app.try_state::<ActivityGate>() {
        gate.close();
        let _ = app.emit(CLOSED_EVENT, ());
    }
}

/// Close the activity once its idle limit passes, so a list on screen
/// doesn't stay there.
pub fn start_sweeper<R: Runtime>(app: &AppHandle<R>) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP);
        loop {
            tick.tick().await;
            if handle.try_state::<ActivityGate>().is_some_and(|g| g.expire()) {
                let _ = handle.emit(CLOSED_EVENT, ());
            }
        }
    });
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
    let revision = gate.revision();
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
            crate::recall::proved(&vaults, generation, vault);
        }
    }
    // Still the session it was confirmed in, not frozen or outdated since,
    // and nothing closed the gate meanwhile.
    if vaults
        .session
        .with_access(generation, || gate.open(generation, revision))
        != Some(true)
    {
        return Err(locked());
    }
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
    // A frozen or outdated session reads no activity (as no vault data).
    let revision = vaults
        .session
        .with_access(generation, || gate.admit(generation))
        .flatten()
        .ok_or_else(gate_closed)?;
    let answer = vaults.session.security_activity(generation, page).await?;
    // Closed while it was fetched (a lock, the view gone, a restriction):
    // not shown.
    if vaults.session.with_access(generation, || gate.still(revision)) != Some(true) {
        return Err(gate_closed());
    }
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
        assert!(gate.admit(1).is_none(), "closed until confirmed");
        assert!(gate.open(1, gate.revision()));
        let revision = gate.admit(1).unwrap();
        assert!(gate.still(revision));
        assert!(gate.admit(2).is_none(), "another session");
        assert!(gate.admit(1).is_none(), "and that closed it");
        assert!(!gate.still(revision));
        assert!(gate.open(1, gate.revision()));
        gate.close();
        assert!(gate.admit(1).is_none());
        // Idle too long: the timer closes it.
        assert!(gate.open(1, gate.revision()));
        assert!(!gate.expire());
        gate.slot().open.as_mut().unwrap().until = Instant::now();
        assert!(gate.expire());
        assert!(gate.admit(1).is_none());
        assert!(!gate.expire(), "once");
    }

    #[test]
    fn a_close_refuses_what_began_before_it() {
        let gate = ActivityGate::default();
        // A lock while the person confirmed: the confirmation opens nothing.
        let began = gate.revision();
        gate.close();
        assert!(!gate.open(1, began));
        assert!(gate.admit(1).is_none());
        // A page fetched across a close is not shown.
        assert!(gate.open(1, gate.revision()));
        let fetching = gate.admit(1).unwrap();
        gate.close();
        assert!(!gate.still(fetching));
    }
}
