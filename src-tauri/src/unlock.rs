//! Unlock, lock and the decrypted lists of unlocked vaults
//! (`murmurvault_vault::Keyring`) behind commands. Keys never leave Rust;
//! the webview gets entry names and types (what the list shows), never
//! field values.

use std::sync::Arc;
use std::time::Duration;

use murmurvault_client::types::{VaultRef, VaultState};
use murmurvault_core::record::SecretString;
use murmurvault_vault::cache::Snapshot;
use murmurvault_vault::index::Tier;
use murmurvault_vault::keyring::{self, KeyringChange};
use murmurvault_vault::sync::Change;
use murmurvault_vault::{Cache, Keyring, LockReason, UnlockError};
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

/// The keyring's events go to the webview.
pub fn forward_events<R: Runtime>(app: &AppHandle<R>, keyring: &Keyring) {
    let handle = app.clone();
    keyring.set_on_change(move |change: KeyringChange| {
        let _ = handle.emit(KEYRING_EVENT, change);
    });
}

/// After the cache changed (before the UI hears of it): bring every
/// affected unlocked vault up to the cache's current snapshot (see
/// [`Keyring::refresh`]: a changed key or membership locks it, otherwise
/// its idle setting and decrypted list follow). Snapshots carry the cache
/// revision, so of two racing refreshes the newer one wins.
pub fn after_cache_change(keyring: &Keyring, cache: &Cache, change: Change) {
    let refs = match change {
        Change::Lists => keyring.unlocked(),
        Change::Vault { vault } => vec![vault],
    };
    for r in refs {
        if !keyring.is_unlocked(r) {
            continue;
        }
        // A vault no longer held was locked by the removal hook.
        if let Ok(Some(snap)) = cache.snapshot(r) {
            keyring.refresh(r, &snap);
        }
    }
}

/// Idle locks and the periodic sync of unlocked vaults.
pub fn start_timers<R: Runtime>(app: &AppHandle<R>) {
    let Some(vaults) = app.try_state::<Vaults>() else {
        return;
    };
    let keyring = vaults.keyring.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(IDLE_TICK);
        loop {
            tick.tick().await;
            keyring.lock_idle();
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
        .with_generation(generation, || {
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

enum Install {
    Done,
    /// The unlock terms changed while deriving: derive again with these.
    Again(Box<Snapshot>),
}

/// Unlock with the vault's passphrase. Argon2id runs on a blocking thread
/// with the vault's stored params and hands back the key already on its
/// locked page; the passphrase is wiped when dropped.
///
/// Order matters: the ticket is taken before anything is read, so a lock,
/// sign-out or removal during the unlock supersedes it; the key is then
/// installed under the same signed-in session it was derived for, against
/// the cache's state and rows as they are at that moment. The vault then
/// syncs in the background.
#[tauri::command]
pub async fn vault_unlock_passphrase(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    passphrase: SecretString,
) -> Result<(), CommandError> {
    let keyring: Arc<Keyring> = vaults.keyring.clone();
    let ticket = keyring.begin(vault);
    let (generation, bearer) = vaults.session.credential().ok_or_else(locked)?;
    let owner = bearer.fingerprint();
    drop(bearer);
    let mut snap = snapshot_for(&vaults, generation, &owner, vault)?;
    let passphrase = Arc::new(passphrase);
    // A change mid-derive costs one more derive; give up after a few.
    for _ in 0..3 {
        let (state, pw) = (snap.state.clone(), passphrase.clone());
        let key = tauri::async_runtime::spawn_blocking(move || {
            keyring::derive_with_passphrase(&state, pw.expose().as_bytes())
        })
        .await
        .map_err(|_| UnlockError::Crypto)??;
        let installed = vaults
            .session
            .with_generation(generation, || -> Result<Install, CommandError> {
                let cache = vaults.syncer.cache();
                if cache.owner().ok().flatten().as_deref() != Some(owner.as_str()) {
                    return Err(locked());
                }
                let fresh = cache.snapshot(vault).ok().flatten().ok_or_else(locked)?;
                if passphrase_terms(&fresh.state) != passphrase_terms(&snap.state) {
                    return Ok(Install::Again(Box::new(fresh)));
                }
                keyring.adopt(ticket, &fresh.state, key, &fresh.rows, fresh.revision)?;
                Ok(Install::Done)
            })
            .unwrap_or_else(|| Err(locked()))?;
        match installed {
            Install::Again(fresh) => snap = *fresh,
            Install::Done => {
                // Anything committed since the install's snapshot.
                after_cache_change(&keyring, vaults.syncer.cache(), Change::Vault { vault });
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
    vaults
        .keyring
        .with_index(vault, |idx| VaultItems {
            items: idx.items.iter().map(ItemView::from).collect(),
            skipped: idx.skipped,
        })
        .ok_or_else(locked)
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
    vaults
        .keyring
        .search(&query, limit.unwrap_or(50).min(500))
        .iter()
        .map(|(vault, item)| SearchHit {
            vault: *vault,
            item: item.into(),
        })
        .collect()
}
