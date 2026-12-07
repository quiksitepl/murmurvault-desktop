//! Unlock, lock and the decrypted lists of unlocked vaults
//! (`murmurvault_vault::Keyring`) behind commands. Keys never leave Rust;
//! the webview gets entry names and types (what the list shows), never
//! field values.

use std::sync::Arc;
use std::time::Duration;

use murmurvault_client::session::Status;
use murmurvault_client::types::{VaultRef, VaultState};
use murmurvault_core::record::SecretString;
use murmurvault_vault::cache::Snapshot;
use murmurvault_vault::index::Tier;
use murmurvault_vault::keyring::{self, Changes, KeyringChange};
use murmurvault_vault::{Keyring, LockReason, UnlockError};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

use crate::account::CommandError;
use crate::vaults::Vaults;

/// Event after every lock and unlock: `{what: "unlocked", vault}` or
/// `{what: "locked", vault, reason}`.
pub const KEYRING_EVENT: &str = "keyring-changed";

/// How often idle timers are checked.
const IDLE_TICK: Duration = Duration::from_secs(10);
/// Unlocked vaults sync this often (plan Q15), besides unlock and focus.
const SYNC_EVERY: Duration = Duration::from_secs(5 * 60);

impl From<UnlockError> for CommandError {
    fn from(e: UnlockError) -> Self {
        Self {
            code: e.code(),
            status: 0,
            message: None,
        }
    }
}

fn locked() -> CommandError {
    UnlockError::Superseded.into()
}

/// One passphrase unlock at a time, app-wide: each Argon2id derivation may
/// take up to the vault's memory limit (256 MiB by default, 1 GiB at most).
/// Waited for before anything is read, so a burst holds no snapshots or
/// blocking threads while it queues.
static DERIVING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Session changes reach the keyring here, after the session lock is
/// released: locks from a sign-out (held back by the wiper, which runs
/// under that lock) are announced, and a frozen account or a required
/// update locks every vault. Reads and unlocks are already refused from
/// the moment either flag is set ([`murmurvault_client::Session::with_access`]).
pub fn on_session_change<R: Runtime>(app: &AppHandle<R>, status: &Status) {
    let Some(vaults) = app.try_state::<Vaults>() else {
        return;
    };
    vaults.keyring.emit(vaults.take_held_locks());
    if status.frozen_until.is_some() || status.upgrade_required {
        vaults.keyring.lock_all(LockReason::Restricted);
    }
}

/// The keyring's events go to the webview.
pub fn forward_events<R: Runtime>(app: &AppHandle<R>, keyring: &Keyring) {
    let handle = app.clone();
    keyring.set_on_change(move |change: KeyringChange| {
        // A value copied from a vault doesn't outlive its unlock. The lock
        // may be announced late (after a re-unlock and a new copy): only a
        // copy whose unlock is over is cleared. A replacing unlock (a second
        // one admitted before the first finished) ends the first without a
        // lock, so it is checked too.
        let (KeyringChange::Locked { vault, .. } | KeyringChange::Unlocked { vault }) = change;
        let vaults = handle.try_state::<Vaults>();
        crate::clipboard::clear_from(vault, |unlock| {
            vaults.as_ref().is_some_and(|v| v.keyring.unlocked_at(vault, unlock))
        });
        let _ = handle.emit(KEYRING_EVENT, change);
    });
}

/// Idle locks and the periodic sync of unlocked vaults.
pub fn start_timers<R: Runtime>(app: &AppHandle<R>) {
    let Some(vaults) = app.try_state::<Vaults>() else {
        return;
    };
    let keyring = vaults.keyring.clone();
    let sweeper = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(IDLE_TICK);
        loop {
            tick.tick().await;
            keyring.lock_idle();
            // A screen lock whose notification never came (or a session
            // switched away) still locks, within a tick.
            if !keyring.unlocked().is_empty() && !crate::lock_triggers::ready() {
                lock_all(&sweeper, LockReason::ScreenLocked);
            }
        }
    });
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(SYNC_EVERY);
        tick.tick().await; // the first tick fires at once; unlock already syncs
        loop {
            tick.tick().await;
            sync_unlocked(&handle);
        }
    });
}

/// Delta-sync every unlocked vault in the background (focus, timer).
pub fn sync_unlocked<R: Runtime>(app: &AppHandle<R>) {
    let Some(vaults) = app.try_state::<Vaults>() else {
        return;
    };
    for r in vaults.keyring.unlocked() {
        let syncer = vaults.syncer.clone();
        tauri::async_runtime::spawn(async move {
            let _ = syncer.sync(r).await;
        });
    }
}

/// Lock every vault (OS screen lock, sleep, user switch, quit).
pub fn lock_all<R: Runtime>(app: &AppHandle<R>, reason: LockReason) {
    if let Some(vaults) = app.try_state::<Vaults>() {
        vaults.keyring.lock_all(reason);
    }
}

/// The fields a passphrase unlock depends on: if any changed while
/// Argon2id ran (passphrase changed or vault re-created on the web), the
/// typed passphrase is checked again against the fresh state.
fn passphrase_terms(state: &VaultState) -> (&murmurvault_client::types::KdfDto, &str, &str) {
    (&state.kdf, &state.mk_wrapped_by_passphrase, &state.verifier)
}

/// The vault's snapshot, read under the signed-in session `generation`
/// while the cache belongs to that session's account (`owner`).
fn snapshot_for(vaults: &Vaults, generation: u64, owner: &str, r: VaultRef) -> Result<Snapshot, CommandError> {
    vaults
        .session
        .with_access(generation, || {
            let cache = vaults.syncer.cache();
            if cache.owner().ok().flatten().as_deref() != Some(owner) {
                return Err(locked());
            }
            cache
                .snapshot(r)
                .ok()
                .flatten()
                .ok_or_else(|| UnlockError::BadState.into())
        })
        .unwrap_or_else(|| Err(locked()))
}

/// Refused while the OS lock watcher isn't up or the OS session isn't
/// open (see [`crate::lock_triggers::ready`]).
fn lock_watch() -> CommandError {
    CommandError {
        code: "E_LOCK_WATCH",
        status: 0,
        message: None,
    }
}

enum Install {
    /// Installed; these keyring changes are announced once every lock is let go.
    Done(Changes),
    /// The unlock terms changed while deriving: derive again with these.
    Again(Box<Snapshot>),
}

/// Unlock with the vault's passphrase. Argon2id runs on a blocking thread
/// with the vault's stored params and hands back the key already on its
/// locked page; the passphrase is wiped when dropped.
///
/// Order matters: the ticket is taken before anything is read, so a lock,
/// sign-out or removal during the unlock supersedes it. The key is then
/// installed under the same signed-in session it was derived for and under
/// the cache lock, against the state and rows as they are at that moment:
/// no commit (whose keyring refresh would miss a vault not yet unlocked)
/// can land in between. If the unlock terms changed while deriving (a
/// passphrase change synced meanwhile), the passphrase is tried again on
/// the fresh terms, whether or not the first derive succeeded. The vault
/// then syncs in the background.
///
/// `E_LOCK_WATCH` while the OS lock triggers aren't registered (Windows,
/// moments after sign-in): a key mustn't be resident that a screen lock
/// couldn't remove. Also while the OS says the screen is locked or another
/// session is in front, asked again as the key goes in: an unlock asked
/// before a lock but run after it never installs a key on a locked screen
/// ([`crate::lock_triggers::ready`]).
#[tauri::command]
pub async fn vault_unlock_passphrase(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    passphrase: SecretString,
) -> Result<(), CommandError> {
    let keyring: Arc<Keyring> = vaults.keyring.clone();
    // Ticket first: a lock watcher that stops after this check also locks
    // everything, which supersedes the ticket.
    let ticket = keyring.begin(vault);
    // The session too, at admission: a sign-out and a new sign-in while
    // this waits its turn below end it (every read is under this
    // generation), so a passphrase typed before never opens anything after.
    let (generation, bearer) = vaults.session.credential().ok_or_else(locked)?;
    let owner = bearer.fingerprint();
    drop(bearer);
    if !crate::lock_triggers::ready() {
        return Err(lock_watch());
    }
    let _one = DERIVING.acquire().await.map_err(|_| locked())?;
    // Queued behind another unlock: give up if this one was superseded.
    if !keyring.is_current(ticket) {
        return Err(locked());
    }
    let mut snap = snapshot_for(&vaults, generation, &owner, vault)?;
    let passphrase = Arc::new(passphrase);
    // A change mid-derive costs one more derive; give up after a few.
    for _ in 0..3 {
        let (state, pw, k) = (snap.state.clone(), passphrase.clone(), keyring.clone());
        let derived = tauri::async_runtime::spawn_blocking(move || {
            let derived = keyring::derive_with_passphrase(&state, pw.expose().as_bytes())?;
            // Registered with the keyring as its ticket is checked: a lock
            // from here on zeroes it, wherever it is; one that came while
            // deriving drops it here, on the worker.
            k.lend_candidate(ticket, derived)
        })
        .await
        .map_err(|_| UnlockError::Crypto)?;
        // Locked meanwhile: no more work (another derive, the index) for a
        // key that can't go in.
        if !keyring.is_current(ticket) {
            return Err(locked());
        }
        let installed = keyring::deferring(|| {
            vaults
                .session
                .with_access(generation, || -> Result<Install, CommandError> {
                    let cache = vaults.syncer.cache();
                    if cache.owner().ok().flatten().as_deref() != Some(owner.as_str()) {
                        return Err(locked());
                    }
                    cache
                        .with_snapshot(vault, |fresh| {
                            let fresh = fresh.ok_or_else(locked)?;
                            if passphrase_terms(&fresh.state) != passphrase_terms(&snap.state) {
                                return Ok(Install::Again(Box::new(fresh)));
                            }
                            // The OS is asked again as the key goes in (after
                            // the index is built): the screen may have locked
                            // meanwhile, its notice not yet here.
                            let changes = keyring.adopt_candidate_quiet(
                                derived?,
                                &fresh.state,
                                &fresh.rows,
                                fresh.revision,
                                crate::lock_triggers::ready,
                            )?;
                            Ok(Install::Done(changes))
                        })
                        .map_err(|_| locked())?
                })
                .unwrap_or_else(|| Err(locked()))
        })?;
        match installed {
            Install::Again(fresh) => snap = *fresh,
            Install::Done(changes) => {
                keyring.emit(changes);
                let syncer = vaults.syncer.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = syncer.sync(vault).await;
                });
                return Ok(());
            }
        }
    }
    Err(locked())
}

#[tauri::command]
pub fn vault_lock(vaults: State<'_, Vaults>, vault: VaultRef) {
    vaults.keyring.lock(vault, LockReason::Manual);
}

#[tauri::command]
pub fn vault_lock_all(vaults: State<'_, Vaults>) {
    vaults.keyring.lock_all(LockReason::Manual);
}

/// Activity in a vault (the UI calls it, throttled, while one is open).
#[tauri::command]
pub fn vault_touch(vaults: State<'_, Vaults>, vault: VaultRef) {
    vaults.keyring.touch(vault);
}

#[tauri::command]
pub fn vaults_unlocked(vaults: State<'_, Vaults>) -> Vec<VaultRef> {
    vaults.keyring.unlocked()
}

/// One list row: what the web's list shows, nothing more.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemView {
    pub id: u64,
    pub uid: String,
    pub tier: Tier,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    /// Opaque; names this version of the entry in detail reads.
    pub revision: String,
}

impl From<&murmurvault_vault::index::Item> for ItemView {
    fn from(i: &murmurvault_vault::index::Item) -> Self {
        Self {
            id: i.id,
            uid: i.uid.clone(),
            tier: i.tier,
            kind: i.kind.clone(),
            name: i.name.expose().to_string(),
            created_at: i.created_at.clone(),
            updated_at: i.updated_at.clone(),
            revision: i.revision.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItems {
    pub items: Vec<ItemView>,
    /// Rows that did not decrypt (not shown, like the web).
    pub skipped: usize,
}

/// The unlocked vault's decrypted list, newest first. `E_LOCKED` when
/// locked.
#[tauri::command]
pub fn vault_items(vaults: State<'_, Vaults>, vault: VaultRef) -> Result<VaultItems, CommandError> {
    decrypted_read(&vaults, |keyring| {
        keyring.with_index(vault, |idx| VaultItems {
            items: idx.items.iter().map(ItemView::from).collect(),
            skipped: idx.skipped,
        })
    })
    .flatten()
    .ok_or_else(locked)
}

/// Read the keyring's decrypted lists under the signed-in session and the
/// cache connection: never between a commit and the keyring refresh that
/// goes with it, never across a sign-out. Keyring events (idle locks) go out
/// after both are released. `None` when signed out.
pub(crate) fn decrypted_read<T>(vaults: &Vaults, f: impl FnOnce(&Keyring) -> T) -> Option<T> {
    let (generation, _) = vaults.session.credential()?;
    keyring::deferring(|| {
        vaults
            .session
            .with_access(generation, || vaults.syncer.cache().hold(|| f(&vaults.keyring)).ok())
            .flatten()
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub vault: VaultRef,
    pub item: ItemView,
}

/// Search every unlocked vault (name, username, URL host). Locked vaults
/// are skipped.
#[tauri::command]
pub fn vault_search(vaults: State<'_, Vaults>, query: String, limit: Option<usize>) -> Vec<SearchHit> {
    decrypted_read(&vaults, |keyring| keyring.search(&query, limit.unwrap_or(50).min(500)))
        .unwrap_or_default()
        .iter()
        .map(|(vault, item)| SearchHit {
            vault: *vault,
            item: item.into(),
        })
        .collect()
}
