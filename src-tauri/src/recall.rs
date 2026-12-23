//! The optional passphrase check (plan Q14): there is no recovery, so a
//! person who only ever uses Touch ID, Windows Hello or a passkey is asked
//! every 30 days, in an unlocked vault, whether they still know its
//! passphrase. It never blocks anything. On by default, off per vault in
//! Settings; the same rules as the mobile app.
//!
//! What is stored is one time per vault (the last time the passphrase was
//! proved, or the question put off) and whether the check is off. Both are
//! account data in the cache: a sign-out clears them.

use std::time::{SystemTime, UNIX_EPOCH};

use murmurvault_client::types::VaultRef;
use murmurvault_core::record::SecretString;
use murmurvault_vault::cache::Recall;
use murmurvault_vault::UnlockError;
use serde::Serialize;
use tauri::State;

use crate::account::CommandError;
use crate::unlock::{code, confirm_with_passphrase, locked};
use crate::vaults::Vaults;

const INTERVAL_SECS: i64 = 30 * 24 * 60 * 60;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[derive(Debug, PartialEq, Eq)]
enum Clock {
    Off,
    /// No time yet (never opened with the passphrase here), or one in the
    /// future (the computer's clock was set back): counting starts now.
    Start,
    Running,
    Due,
}

fn clock(recall: &Recall, now: i64) -> Clock {
    if recall.off {
        return Clock::Off;
    }
    match recall.at {
        Some(at) if at > now => Clock::Start,
        Some(at) if now - at >= INTERVAL_SECS => Clock::Due,
        Some(_) => Clock::Running,
        None => Clock::Start,
    }
}

/// Run `f` on the cache under the signed-in session `generation`, so a
/// sign-out's wipe never leaves a time written after it.
fn with_cache<T>(
    vaults: &Vaults,
    generation: u64,
    f: impl FnOnce(&murmurvault_vault::Cache) -> murmurvault_vault::cache::Result<T>,
) -> Result<T, CommandError> {
    vaults
        .session
        .with_access(generation, || f(vaults.syncer.cache()).map_err(|_| code("E_CACHE")))
        .unwrap_or_else(|| Err(locked()))
}

fn generation(vaults: &Vaults) -> Result<u64, CommandError> {
    vaults.session.credential().map(|(g, _)| g).ok_or_else(locked)
}

/// The person just proved they know `vault`'s passphrase (an unlock, a
/// confirmed delete, the security activity, the check itself): 30 days from
/// now. Best effort: a time that can't be saved never fails what it was
/// typed for.
pub(crate) fn proved(vaults: &Vaults, generation: u64, vault: VaultRef) {
    let _ = with_cache(vaults, generation, |c| c.set_recall_at(vault, now()));
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecallStatus {
    pub enabled: bool,
    /// Ask now: on, unlocked, and 30 days since the last proof.
    pub due: bool,
}

/// Whether the check is on for `vault` and due. Asked about an unlocked
/// vault with no time yet, the 30 days start.
#[tauri::command(async)]
pub fn vault_recall_status(vaults: State<'_, Vaults>, vault: VaultRef) -> Result<RecallStatus, CommandError> {
    let generation = generation(&vaults)?;
    let recall = with_cache(&vaults, generation, |c| c.recall(vault))?;
    let unlocked = vaults.keyring.is_unlocked(vault);
    let clock = clock(&recall, now());
    if unlocked && clock == Clock::Start {
        proved(&vaults, generation, vault);
    }
    Ok(RecallStatus {
        enabled: clock != Clock::Off,
        due: unlocked && clock == Clock::Due,
    })
}

/// Does `passphrase` still open `vault`? The vault must be unlocked, and
/// the key derived must be the resident one; nothing is installed.
/// `E_PASSPHRASE_INCORRECT` when it doesn't.
#[tauri::command]
pub async fn vault_recall_check(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    passphrase: SecretString,
) -> Result<(), CommandError> {
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    let (generation, state) =
        crate::writes::with_vault(&vaults, vault, Some(unlock), |snap, _| Ok(snap.state.clone()))?;
    let derived = confirm_with_passphrase(state, passphrase).await?;
    let same = vaults
        .keyring
        .with_key_at(vault, unlock, |resident| resident == derived.key())
        .ok_or_else(locked)?;
    if !same {
        return Err(UnlockError::VerifierMismatch.into());
    }
    proved(&vaults, generation, vault);
    Ok(())
}

/// "Not now": asked again in 30 days.
#[tauri::command(async)]
pub fn vault_recall_snooze(vaults: State<'_, Vaults>, vault: VaultRef) -> Result<(), CommandError> {
    let generation = generation(&vaults)?;
    with_cache(&vaults, generation, |c| c.set_recall_at(vault, now()))
}

/// Turn the check on or off for `vault` on this computer.
#[tauri::command(async)]
pub fn vault_recall_set_enabled(vaults: State<'_, Vaults>, vault: VaultRef, enabled: bool) -> Result<(), CommandError> {
    let generation = generation(&vaults)?;
    with_cache(&vaults, generation, |c| c.set_recall_off(vault, !enabled))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_after_thirty_days_unless_off() {
        let at = |at, off| Recall { at, off };
        let t = 1_800_000_000;
        assert_eq!(clock(&at(None, false), t), Clock::Start);
        assert_eq!(clock(&at(Some(t), false), t), Clock::Running);
        assert_eq!(clock(&at(Some(t), false), t + INTERVAL_SECS - 1), Clock::Running);
        assert_eq!(clock(&at(Some(t), false), t + INTERVAL_SECS), Clock::Due);
        assert_eq!(clock(&at(Some(t), true), t + INTERVAL_SECS), Clock::Off);
        // The clock was ahead when it was saved: start over, not years of silence.
        assert_eq!(clock(&at(Some(t + 1), false), t), Clock::Start);
    }
}
