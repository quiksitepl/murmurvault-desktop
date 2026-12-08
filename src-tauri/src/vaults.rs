//! Vault lists and delta sync (`murmurvault-vault`) behind commands. The
//! webview gets list summaries only: names, order, counts, team role and
//! permissions. Key material and ciphertext stay in Rust.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use murmurvault_client::types::{ApiTeamVault, ApiVault, TeamCan, VaultKind, VaultRef};
use murmurvault_client::Session;
use murmurvault_vault::keyring::Changes;
use murmurvault_vault::sync::Change;
use murmurvault_vault::{ApiRemote, Cache, Keyring, LockReason, SyncError, Syncer};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

use crate::account::{Account, CommandError};

/// Event after the cache changed: `{what: "lists"}` or
/// `{what: "vault", vault: {kind, id}}`.
pub const VAULTS_EVENT: &str = "vaults-changed";

/// Focus refreshes the lists at most this often.
const FOCUS_REFRESH_SECS: i64 = 60;

pub struct Vaults {
    pub syncer: Arc<Syncer<ApiRemote>>,
    /// Resident keys of unlocked vaults (see `crate::unlock`).
    pub keyring: Arc<Keyring>,
    pub(crate) session: Arc<Session>,
    store: Arc<CacheStore>,
    last_focus_refresh: AtomicI64,
    /// Locks made by the sign-out wiper under the session lock, announced
    /// once it is released ([`crate::unlock::on_session_change`]).
    held_locks: Arc<Mutex<Changes>>,
}

impl Vaults {
    pub(crate) fn take_held_locks(&self) -> Changes {
        std::mem::take(
            &mut *self
                .held_locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl From<SyncError> for CommandError {
    fn from(e: SyncError) -> Self {
        Self {
            code: e.code(),
            status: e.status(),
            message: match &e {
                SyncError::Api(api) => api.server_message().map(str::to_string),
                _ => None,
            },
        }
    }
}

/// The cache directory: owner-only on Unix, created that way (not
/// tightened afterwards) and checked, so the SQLite file and its `-wal` /
/// `-shm` companions are never readable by other local users whatever the
/// umask. False when it can't be made private. (Windows: the per-user
/// Local AppData ACL.)
fn private_dir(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .is_err()
        {
            return false;
        }
        // An existing directory keeps its mode: tighten, then check.
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        std::fs::metadata(dir).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o077 == 0)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).is_ok()
    }
}

/// The cache in use, and the file it should have been when it fell back
/// to memory.
struct CacheStore {
    cache: Arc<Cache>,
    /// Set when the cache runs in memory instead of `path`: an older file
    /// there may still hold a previous account's rows.
    fallback_from: Option<PathBuf>,
}

impl CacheStore {
    /// Account wipe: the active cache, and when it is the in-memory
    /// fallback, the file it stands in for too. Fails (so the wipe stays
    /// pending and is retried) while that file can't be confirmed gone.
    fn wipe(&self) -> Result<(), ()> {
        self.cache.clear().map_err(|_| ())?;
        match &self.fallback_from {
            Some(path) => remove_cache_files(path),
            None => Ok(()),
        }
    }
}

/// Delete the cache file and its `-wal` / `-shm` companions, then its
/// denial file and quarantine marker. Ok only when none is left. The
/// markers go only once the data is confirmed gone (and, on Unix, its
/// removal durable): a file Windows keeps open for a moment must not
/// outlive the denials that hide its revoked vaults.
fn remove_cache_files(path: &Path) -> Result<(), ()> {
    let gone = |p: PathBuf| match std::fs::remove_file(&p) {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    let with = |suffix: &str| {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        PathBuf::from(p)
    };
    // The database first, and nothing else while it stays: its `-wal` may
    // hold a committed revocation the database file alone doesn't have.
    if !gone(with("")) {
        return Err(());
    }
    // Every sidecar is tried (arrays map eagerly), then judged.
    let data = ["-wal", "-shm"].map(|s| gone(with(s)));
    if !data.iter().all(|&ok| ok) || !durable_dir(path) {
        return Err(());
    }
    let markers = [Cache::denied_path_of(path), Cache::quarantine_path_of(path)].map(gone);
    markers.iter().all(|&ok| ok).then_some(()).ok_or(())
}

/// Make removals in `file`'s directory durable (Unix; elsewhere the
/// directory entry needs no sync).
fn durable_dir(file: &Path) -> bool {
    #[cfg(unix)]
    {
        file.parent()
            .is_some_and(|dir| std::fs::File::open(dir).and_then(|d| d.sync_all()).is_ok())
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        true
    }
}

/// The cache file for this server, owner-only. A file that won't open
/// (corrupt, schema from a broken build, wrong mode) is deleted and
/// recreated: it only ever holds what the server can send again. If even
/// that fails, or the directory can't be made private, an in-memory cache
/// keeps the app usable online, and wiping it also has to remove the file.
fn open_cache(dir: &Path, path: &Path) -> CacheStore {
    let in_memory = || CacheStore {
        cache: Arc::new(Cache::open_in_memory().expect("in-memory SQLite")),
        fallback_from: Some(path.to_path_buf()),
    };
    if !private_dir(dir) {
        return in_memory();
    }
    let persistent = |cache| CacheStore {
        cache: Arc::new(cache),
        fallback_from: None,
    };
    if let Ok(cache) = Cache::open(path) {
        return persistent(cache);
    }
    // Cleanup that didn't finish leaves files a later start could read
    // without what protects them: run in memory instead, and quarantine
    // what's left, since this run's revocations and new passphrases only
    // reach memory. If even the marker can't be made durable, a later
    // offline start may read the old file until a list settles it (the
    // case of a denial that can't be saved).
    if remove_cache_files(path).is_err() {
        let _ = Cache::mark_quarantined(path);
        return in_memory();
    }
    match Cache::open(path) {
        Ok(cache) => persistent(cache),
        Err(_) => in_memory(),
    }
}

/// After [`crate::account::init`], before [`crate::account::boot`]: open
/// the cache and register its wipe, so a wipe pending from the last run
/// clears it at boot.
pub fn init<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    let account = app.state::<Account>();
    let session: Arc<Session> = account.session.clone();
    // Per server and credential backend, like the wipe marker.
    let slot = account.local_slot.clone();
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|_| CommandError::from(murmurvault_client::ErrorCode::Wipe))?
        .join("cache");
    let store = Arc::new(open_cache(&dir, &dir.join(format!("vaults@{slot}.sqlite"))));

    let keyring = Arc::new(Keyring::new());
    crate::unlock::forward_events(app, &keyring);
    // Sign-out, 401: every key goes with the account data. Keys first (the
    // wipers run in order), so they go at once and lock as `signedOut`.
    let wipe = keyring.clone();
    let held_locks: Arc<Mutex<Changes>> = Arc::default();
    let held = held_locks.clone();
    session.add_wiper("keyring", move || {
        let changes = wipe.lock_all_quiet(LockReason::SignedOut);
        held.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(changes);
        Ok(())
    });
    let wipe = store.clone();
    session.add_wiper("cache", move || wipe.wipe());

    let cache = store.cache.clone();
    let syncer = Arc::new(Syncer::new(session.clone(), cache.clone(), ApiRemote(session.clone())));
    // Removals lock their vault in the cache commit itself (below), not in
    // a hook after it: a hook running late could lock a fresh unlock of a
    // vault that came back meanwhile.
    // Every commit brings the unlocked vaults up to date under the cache
    // lock, before the UI hears of it.
    cache.attach_keyring(keyring.clone());
    let handle = app.clone();
    syncer.set_on_change(move |change: Change| {
        crate::quick_unlock::on_vaults_change(&handle, &change);
        let _ = handle.emit(VAULTS_EVENT, change);
    });
    app.manage(Vaults {
        keyring,
        syncer,
        session,
        store,
        last_focus_refresh: AtomicI64::new(0),
        held_locks,
    });
    crate::unlock::start_timers(app);
    crate::top::start_sweeper(app);
    Ok(())
}

/// After [`crate::account::boot`]: refresh the lists when signed in. When
/// signed out with rows left (the token vanished from the keychain, a
/// build without the wiper), clear them so the next account never sees
/// them; a pending wipe already did, or will on the next sign-in attempt.
pub fn after_boot<R: Runtime>(app: &AppHandle<R>) {
    let Some(vaults) = app.try_state::<Vaults>() else {
        return;
    };
    let status = vaults.session.status();
    if status.state == murmurvault_client::session::State::SignedIn {
        // Cached data written for another session (another account, a
        // build that never wiped) is cleared before anything reads it.
        let _ = vaults.syncer.bind_to_session();
        refresh_in_background(app);
    } else if !status.wipe_pending
        && status.signed_out_reason != Some(murmurvault_client::session::SignedOutReason::TokenStoreUnavailable)
    {
        // Signed out for good: nothing cached may stay. An unreadable
        // credential store is not a sign-out (the token may come back, see
        // `Session::boot`): the cache stays, bound to its owner, and only
        // that session can read it again.
        let _ = vaults.store.wipe();
    }
}

/// Refresh the lists without waiting (launch, sign-in, focus). Failures
/// are already applied to the session (401, 423, 426); the UI keeps the
/// cached lists.
pub fn refresh_in_background<R: Runtime>(app: &AppHandle<R>) {
    let Some(vaults) = app.try_state::<Vaults>() else {
        return;
    };
    let syncer = vaults.syncer.clone();
    tauri::async_runtime::spawn(async move {
        let _ = syncer.refresh_lists().await;
    });
}

/// Window focus: refresh the lists and sync unlocked vaults, at most once
/// a minute.
/// Runs on a worker, never the main thread (focus events arrive there): the
/// session lock it checks is held by a sync while it commits.
pub fn on_focus<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let Some(vaults) = app.try_state::<Vaults>() else {
            return;
        };
        if !vaults.session.is_signed_in() {
            return;
        }
        let now = unix_now();
        let last = vaults.last_focus_refresh.load(Ordering::Relaxed);
        if now - last < FOCUS_REFRESH_SECS {
            return;
        }
        vaults.last_focus_refresh.store(now, Ordering::Relaxed);
        refresh_in_background(&app);
        crate::unlock::sync_unlocked(&app);
    });
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamSummary {
    pub owner_name: String,
    pub role: String,
    pub permission: String,
    /// `pending` memberships can't be opened yet.
    pub status: String,
    pub rekey_required: bool,
    pub can: Option<TeamCan>,
}

/// One sidebar row.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSummary {
    pub kind: VaultKind,
    pub id: u64,
    pub name: String,
    pub position: i64,
    pub secrets_total: u64,
    pub top_enabled: bool,
    pub auto_lock_minutes: u32,
    /// Passkeys linked to the vault (how many; which ones stays in Rust).
    pub passkeys: usize,
    /// Unix seconds of the last delta sync applied on this device.
    pub synced_at: Option<i64>,
    pub team: Option<TeamSummary>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultLists {
    pub vaults: Vec<VaultSummary>,
    pub team_vaults: Vec<VaultSummary>,
    pub team_available: bool,
}

fn private_summary(v: &ApiVault, synced_at: Option<i64>) -> VaultSummary {
    VaultSummary {
        kind: VaultKind::Private,
        id: v.id,
        name: v.display_name.clone(),
        position: v.position,
        secrets_total: v.secrets_total,
        top_enabled: v.state.top_enabled,
        auto_lock_minutes: v.state.auto_lock_minutes,
        passkeys: v.state.wrappers.len(),
        synced_at,
        team: None,
    }
}

fn team_summary(v: &ApiTeamVault, synced_at: Option<i64>) -> VaultSummary {
    let details = v.state.team.as_ref();
    VaultSummary {
        kind: VaultKind::Team,
        id: v.id,
        name: v.display_name.clone(),
        position: v.position,
        secrets_total: v.secrets_total,
        top_enabled: v.state.top_enabled,
        auto_lock_minutes: v.state.auto_lock_minutes,
        passkeys: v.state.wrappers.len(),
        synced_at,
        team: Some(TeamSummary {
            owner_name: v.owner_name.clone(),
            role: v.role.clone(),
            permission: v.permission.clone(),
            status: v.status.clone(),
            rekey_required: details.is_some_and(|d| d.rekey_required),
            can: details.map(|d| d.can),
        }),
    }
}

/// The cached lists, read under the session lock while signed in: never
/// rows of an account that just signed out (empty lists instead).
pub(crate) fn lists(vaults: &Vaults) -> Result<VaultLists, CommandError> {
    let session = &vaults.session;
    let empty = || VaultLists {
        vaults: Vec::new(),
        team_vaults: Vec::new(),
        team_available: false,
    };
    // Who is signed in, read before the lock (credential() takes it too);
    // the read itself then runs under it, for that same session only.
    let Some((generation, bearer)) = session.credential() else {
        return Ok(empty());
    };
    let owner = bearer.fingerprint();
    session
        .with_generation(generation, || read_lists(vaults, &owner))
        .unwrap_or_else(|| Ok(empty()))
}

fn read_lists(vaults: &Vaults, owner: &str) -> Result<VaultLists, CommandError> {
    let syncer = &vaults.syncer;
    let lists = syncer.lists_for(owner)?;
    let synced = |r: VaultRef| syncer.cache().sync_info(r).ok().flatten().and_then(|i| i.synced_at);
    Ok(VaultLists {
        vaults: lists
            .vaults
            .iter()
            .map(|v| private_summary(v, synced(VaultRef::private(v.id))))
            .collect(),
        team_vaults: lists
            .team_vaults
            .iter()
            .map(|v| team_summary(v, synced(VaultRef::team(v.id))))
            .collect(),
        team_available: lists.team_available,
    })
}

/// The lists as cached (instant, offline-safe). Off the main thread: it
/// waits for the session lock, which a sync holds while it commits.
#[tauri::command(async)]
pub fn vaults_list(vaults: State<'_, Vaults>) -> Result<VaultLists, CommandError> {
    lists(&vaults)
}

/// Refresh the lists from the server, then return them.
#[tauri::command]
pub async fn vaults_refresh(vaults: State<'_, Vaults>) -> Result<VaultLists, CommandError> {
    vaults.syncer.refresh_lists().await?;
    lists(&vaults)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResult {
    /// False when the vault is no longer listed.
    pub synced: bool,
    pub synced_at: Option<i64>,
}

/// Delta-sync one vault into the cache.
#[tauri::command]
pub async fn vault_sync(vaults: State<'_, Vaults>, vault: VaultRef) -> Result<SyncResult, CommandError> {
    let generation = vaults.session.generation();
    let synced = vaults.syncer.sync(vault).await?;
    // Only for the session the sync ran for.
    let synced_at = vaults
        .session
        .with_generation(generation, || vaults.syncer.cache().sync_info(vault).ok().flatten())
        .flatten()
        .and_then(|i| i.synced_at);
    Ok(SyncResult { synced, synced_at })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fallback_wipe_removes_the_file_it_stands_in_for() {
        let dir = std::env::temp_dir().join(format!("mv-fallback-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vaults@x.sqlite");
        for suffix in ["", "-wal"] {
            std::fs::write(format!("{}{suffix}", path.display()), b"old account").unwrap();
        }
        let store = CacheStore {
            cache: Arc::new(Cache::open_in_memory().unwrap()),
            fallback_from: Some(path.clone()),
        };
        assert!(store.wipe().is_ok());
        assert!(!path.exists());
        assert!(!dir.join("vaults@x.sqlite-wal").exists());
        // A file that can't be removed (here: a directory in its place)
        // keeps the wipe failing.
        std::fs::create_dir_all(&path).unwrap();
        assert!(store.wipe().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summaries_carry_no_key_material() {
        let v: ApiTeamVault = serde_json::from_str(
            r#"{
              "id": 3, "name": "Shared", "display_name": "Shared", "owner_name": "Owner", "role": "member",
              "scope": "vault", "permission": "edit", "status": "active", "position": 0, "secrets_total": 1,
              "state": {
                "id": 3, "kind": "team", "name": "Shared", "position": 0, "topEnabled": true, "topSecretsTotal": 0,
                "autoLockMinutes": 10, "topWindowSeconds": 180, "topWindowExpiresAt": null,
                "mkWrappedByPassphrase": "WRAPPED_MK", "verifier": "VERIFIER",
                "kdf": {"salt": "SALT", "params": {"algo": "argon2id13", "ops": 3, "mem": 268435456, "alg": 2}},
                "wrappers": [],
                "team": {"keyVersion": 2, "rekeyRequired": false, "ownerName": "Owner",
                  "member": {"id": 5, "role": "member", "scope": "vault", "permission": "edit", "status": "active",
                    "identitySeedWrapped": "SEED", "boxPublicKey": "b", "signPublicKey": "g", "topPublicKey": null,
                    "topPublicKeySignature": null, "vaultKeySealed": "SEALED", "vaultTopKeySealed": null},
                  "can": {"create": true, "edit": true, "delete": false, "manageAccess": false}}
              }
            }"#,
        )
        .unwrap();
        let json = serde_json::to_string(&team_summary(&v, Some(5))).unwrap();
        for secret in ["WRAPPED_MK", "VERIFIER", "SALT", "SEED", "SEALED"] {
            assert!(!json.contains(secret), "{secret} leaked: {json}");
        }
        assert!(json.contains(r#""kind":"team""#));
        assert!(json.contains(r#""manageAccess":false"#));
    }
}
