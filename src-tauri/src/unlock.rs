//! Unlock, lock and the decrypted lists of unlocked vaults
//! (`murmurvault_vault::Keyring`) behind commands. Keys never leave Rust;
//! the webview gets entry names and types (what the list shows), never
//! field values.

use std::sync::Arc;
use std::time::Duration;

use murmurvault_client::types::{VaultKind, VaultRef, VaultState};
use murmurvault_core::record::SecretString;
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

/// The vault's unlock state as last synced.
pub fn state_of(cache: &Cache, r: VaultRef) -> Option<VaultState> {
    match r.kind {
        VaultKind::Private => cache.vault(r.id).ok().flatten().map(|v| v.state),
        VaultKind::Team => cache.team_vault(r.id).ok().flatten().map(|v| v.state),
    }
}

/// The keyring's events go to the webview.
pub fn forward_events<R: Runtime>(app: &AppHandle<R>, keyring: &Keyring) {
    let handle = app.clone();
    keyring.set_on_change(move |change: KeyringChange| {
        let _ = handle.emit(KEYRING_EVENT, change);
    });
}

/// After the cache changed (before the UI hears of it): for every affected
/// unlocked vault, lock it if its key no longer opens the fresh verifier,
/// pick up a changed idle setting, and rebuild its decrypted list.
pub fn after_cache_change(keyring: &Keyring, cache: &Cache, change: Change) {
    let refs = match change {
        Change::Lists => keyring.unlocked(),
        Change::Vault { vault } => vec![vault],
    };
    for r in refs {
        if !keyring.is_unlocked(r) {
            continue;
        }
        let Some(state) = state_of(cache, r) else { continue };
        if keyring.check_verifier(r, &state.verifier) {
            continue;
        }
        keyring.set_auto_lock(r, state.auto_lock_minutes);
        if let Ok(rows) = cache.secrets(r) {
            keyring.reindex(r, &state, &rows);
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

/// Unlock with the vault's passphrase. Argon2id runs on a blocking thread
/// with the vault's stored params; the passphrase is wiped when dropped.
/// The vault then syncs in the background.
#[tauri::command]
pub async fn vault_unlock_passphrase(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    passphrase: SecretString,
) -> Result<(), CommandError> {
    let cache = vaults.syncer.cache().clone();
    let state = state_of(&cache, vault).ok_or(UnlockError::BadState)?;
    let keyring: Arc<Keyring> = vaults.keyring.clone();
    let ticket = keyring.begin(vault);
    let for_kdf = state.clone();
    let key = tauri::async_runtime::spawn_blocking(move || {
        keyring::derive_with_passphrase(&for_kdf, passphrase.expose().as_bytes())
    })
    .await
    .map_err(|_| UnlockError::Crypto)??;
    let rows = cache.secrets(vault).unwrap_or_default();
    keyring.adopt(ticket, &state, key, &rows)?;
    let syncer = vaults.syncer.clone();
    tauri::async_runtime::spawn(async move {
        let _ = syncer.sync(vault).await;
    });
    Ok(())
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
