//! Unlock, lock and the decrypted lists of unlocked vaults
//! (`murmurvault_vault::Keyring`) behind commands. Keys never leave Rust;
//! the webview gets entry names and types (what the list shows), never
//! field values.

use std::sync::Arc;
use std::time::Duration;

use murmurvault_client::session::Status;
use murmurvault_client::types::{VaultRef, VaultState};
use murmurvault_core::encoding::{from_b64, to_b64};
use murmurvault_core::record::SecretString;
use murmurvault_vault::cache::Snapshot;
use murmurvault_vault::index::Tier;
use murmurvault_vault::keyring::{self, Changes, KeyringChange, Ticket};
use murmurvault_vault::locked::LockedKey;
use murmurvault_vault::{Keyring, LockReason, UnlockError};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State, WebviewWindow};
use zeroize::Zeroizing;

use crate::native_auth::AuthError;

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

pub(crate) fn locked() -> CommandError {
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
        // With no vault unlocked there is no lock event: closed here too.
        crate::activity::close(app);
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
        // What a top reveal opened goes with its unlock too.
        crate::top::clear_from(vault, |unlock| {
            vaults.as_ref().is_some_and(|v| v.keyring.unlocked_at(vault, unlock))
        });
        // Any lock (manual, idle, restricted, all) closes the security
        // activity too.
        if matches!(change, KeyringChange::Locked { .. }) {
            crate::activity::close(&handle);
        }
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

/// Lock every vault (OS screen lock, sleep, user switch, quit, Lock all).
pub fn lock_all<R: Runtime>(app: &AppHandle<R>, reason: LockReason) {
    crate::activity::close(app);
    if let Some(vaults) = app.try_state::<Vaults>() {
        vaults.keyring.lock_all(reason);
    }
}

/// The fields a passphrase unlock depends on: if any changed while
/// Argon2id ran (passphrase changed or vault re-created on the web), the
/// typed passphrase is checked again against the fresh state.
fn same_passphrase_terms(a: &VaultState, b: &VaultState) -> bool {
    (&a.kdf, &a.mk_wrapped_by_passphrase, &a.verifier) == (&b.kdf, &b.mk_wrapped_by_passphrase, &b.verifier)
}

/// The vault's snapshot, read under the signed-in session `generation`
/// while the cache belongs to that session's account (`owner`).
pub(crate) fn snapshot_for(
    vaults: &Vaults,
    generation: u64,
    owner: &str,
    r: VaultRef,
) -> Result<Snapshot, CommandError> {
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
pub(crate) fn lock_watch() -> CommandError {
    CommandError {
        code: "E_LOCK_WATCH",
        status: 0,
        message: None,
    }
}

pub(crate) fn code(code: &'static str) -> CommandError {
    CommandError {
        code,
        status: 0,
        message: None,
    }
}

/// One OS prompt at a time (passkey, Touch ID, Windows Hello): a second
/// one asked meanwhile is refused with `E_BUSY`, not queued behind a sheet
/// the person may not see.
pub(crate) static CEREMONY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(crate) fn ceremony() -> Result<tokio::sync::SemaphorePermit<'static>, CommandError> {
    CEREMONY.try_acquire().map_err(|_| code("E_BUSY"))
}

/// An unlock admitted: its ticket, taken before anything is read (a lock,
/// sign-out or removal from here on supersedes it), and the session it
/// runs under (every read is under this generation, so a sign-out and a
/// new sign-in meanwhile end it).
pub(crate) struct Admitted {
    pub ticket: Ticket,
    pub generation: u64,
    pub owner: String,
}

/// Admit an unlock of `vault`. `E_LOCK_WATCH` while the OS lock triggers
/// aren't registered (Windows, moments after sign-in) or the OS says the
/// screen is locked: a key mustn't be resident that a screen lock couldn't
/// remove.
pub(crate) fn admit(vaults: &Vaults, vault: VaultRef) -> Result<Admitted, CommandError> {
    // Ticket first: a lock watcher that stops after this check also locks
    // everything, which supersedes the ticket.
    let ticket = vaults.keyring.begin(vault);
    let (generation, bearer) = vaults.session.credential().ok_or_else(locked)?;
    let owner = bearer.fingerprint();
    drop(bearer);
    if !crate::lock_triggers::ready() {
        return Err(lock_watch());
    }
    Ok(Admitted {
        ticket,
        generation,
        owner,
    })
}

/// Derives the vault key from the vault's state, on a blocking worker.
pub(crate) type Deriver = Arc<dyn Fn(&VaultState) -> Result<LockedKey, UnlockError> + Send + Sync>;

/// What opened the vault: a passphrase also restarts its 30-day check
/// ([`crate::recall`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum How {
    Passphrase,
    /// A passkey, Touch ID or Windows Hello.
    Device,
}

enum Install {
    /// Installed; these keyring changes are announced once every lock is let go.
    Done(Changes),
    /// The unlock terms changed while deriving: derive again with these.
    Again(Box<Snapshot>),
}

/// The common end of every unlock. `derive` runs on a blocking thread and
/// hands back the key already on its locked page; it is registered with the
/// keyring as its ticket is checked ([`Keyring::lend_candidate`]), so a lock
/// from then on zeroes it wherever it is.
///
/// The key is installed under the same signed-in session it was derived
/// for and under the cache lock, against the state and rows as they are at
/// that moment: no commit (whose keyring refresh would miss a vault not yet
/// unlocked) can land in between. If the unlock terms changed while
/// deriving (`same_terms` says no: a passphrase change synced meanwhile),
/// `derive` runs again on the fresh state, whether or not the first one
/// succeeded. The OS is asked again as the key goes in (after the index is
/// built): an unlock asked before a screen lock but finishing after it
/// never installs a key on a locked screen. The vault then syncs in the
/// background.
pub(crate) async fn install(
    vaults: &Vaults,
    vault: VaultRef,
    admitted: &Admitted,
    mut snap: Snapshot,
    derive: Deriver,
    same_terms: impl Fn(&VaultState, &VaultState) -> bool,
    how: How,
) -> Result<(), CommandError> {
    let keyring: Arc<Keyring> = vaults.keyring.clone();
    let Admitted {
        ticket,
        generation,
        ref owner,
    } = *admitted;
    // A change mid-derive costs one more derive; give up after a few.
    for _ in 0..3 {
        let (state, d, k) = (snap.state.clone(), derive.clone(), keyring.clone());
        let derived = tauri::async_runtime::spawn_blocking(move || {
            let derived = d(&state)?;
            // A lock that came while deriving drops the key here, on the worker.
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
                            if !same_terms(&fresh.state, &snap.state) {
                                return Ok(Install::Again(Box::new(fresh)));
                            }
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
                // Before the unlock is announced: the window then asks
                // whether the passphrase check is due.
                if how == How::Passphrase {
                    crate::recall::proved(vaults, generation, vault);
                }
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

/// Unlock with the vault's passphrase. Argon2id runs on a blocking thread
/// with the vault's stored params; the passphrase is wiped when dropped.
/// See [`install`] for the order of checks.
///
/// The passphrase arrives as JSON over IPC. The webview's copy (a JS
/// string) can't be wiped, nor can the request body Tauri owns, so taking
/// it as raw bytes instead would remove no unwiped copy; only a native
/// input field would.
#[tauri::command]
pub async fn vault_unlock_passphrase(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    passphrase: SecretString,
) -> Result<(), CommandError> {
    let admitted = admit(&vaults, vault)?;
    let _one = DERIVING.acquire().await.map_err(|_| locked())?;
    // Queued behind another unlock: give up if this one was superseded.
    if !vaults.keyring.is_current(admitted.ticket) {
        return Err(locked());
    }
    let snap = snapshot_for(&vaults, admitted.generation, &admitted.owner, vault)?;
    let passphrase = Arc::new(passphrase);
    let derive: Deriver =
        Arc::new(move |state: &VaultState| keyring::derive_with_passphrase(state, passphrase.expose().as_bytes()));
    install(
        &vaults,
        vault,
        &admitted,
        snap,
        derive,
        same_passphrase_terms,
        How::Passphrase,
    )
    .await
}

/// Confirm the person with the vault's passphrase before a delete (plan
/// Q15): Argon2id with the stored params, one derivation at a time like an
/// unlock. The key it gives is returned for the caller to compare with the
/// resident one; nothing is installed.
pub(crate) async fn confirm_with_passphrase(
    state: VaultState,
    passphrase: SecretString,
) -> Result<LockedKey, CommandError> {
    let _one = DERIVING.acquire().await.map_err(|_| locked())?;
    tauri::async_runtime::spawn_blocking(move || {
        keyring::derive_with_passphrase(&state, passphrase.expose().as_bytes())
    })
    .await
    .map_err(|_| CommandError::from(UnlockError::Crypto))?
    .map_err(CommandError::from)
}

/// What a passkey unlock with `credential` depends on: the verifier and
/// that passkey's wrap (salt and wrapped key).
fn passkey_terms<'a>(state: &'a VaultState, credential: &str) -> (&'a str, Option<(&'a str, &'a str)>) {
    (
        &state.verifier,
        state
            .wrappers
            .iter()
            .find(|w| w.credential_id == credential)
            .map(|w| (w.prf_salt.as_str(), w.mk_wrapped_by_passkey.as_str())),
    )
}

/// The passkey ceremony's failure as an error code (mobile's codes).
pub(crate) fn passkey_error(e: AuthError) -> CommandError {
    code(match e {
        AuthError::Cancelled => "E_PASSKEY_CANCELLED",
        AuthError::NoCredential => "E_PASSKEY_NO_CREDENTIAL",
        AuthError::PrfUnsupported => "E_PRF_UNSUPPORTED",
        AuthError::Unsupported => "E_PASSKEY_UNSUPPORTED",
        AuthError::Invalidated | AuthError::Lockout | AuthError::Failed => "E_PASSKEY_FAILED",
    })
}

/// Unlock with a passkey linked to the vault (plan Q6): one native
/// assertion over every linked passkey with the vault's PRF salt (web
/// rule), the PRF output unwraps the key. AuthenticationServices on macOS,
/// webauthn.dll on Windows; the prompt is over `window` (the main window or
/// the palette, which the prompt's focus then doesn't close). One prompt at
/// a time (`E_BUSY`). A lock while the prompt is up supersedes the unlock:
/// the answer is dropped.
#[tauri::command]
pub async fn vault_unlock_passkey<R: Runtime>(
    window: WebviewWindow<R>,
    vaults: State<'_, Vaults>,
    vault: VaultRef,
) -> Result<(), CommandError> {
    let admitted = admit(&vaults, vault)?;
    let _one = ceremony()?;
    let snap = snapshot_for(&vaults, admitted.generation, &admitted.owner, vault)?;
    let (salt_b64, ids_b64) = keyring::passkey_request(&snap.state)?;
    let salt = Zeroizing::new(from_b64(&salt_b64).map_err(|_| UnlockError::BadState)?);
    let ids: Vec<Vec<u8>> = ids_b64.iter().filter_map(|id| from_b64(id).ok()).collect();
    if ids.is_empty() {
        return Err(UnlockError::BadState.into());
    }
    let rp_id = vaults.session.api().env().host().to_string();
    let prompting = crate::palette::prompt(&window);
    let assertion =
        tauri::async_runtime::spawn_blocking(move || crate::native_auth::passkey_assert(&window, &rp_id, &salt, &ids))
            .await
            .map_err(|_| code("E_PASSKEY_FAILED"))?
            .map_err(passkey_error)?;
    drop(prompting);
    if !vaults.keyring.is_current(admitted.ticket) {
        return Err(locked());
    }
    let credential = to_b64(&assertion.credential_id);
    let prf = Arc::new(assertion.prf);
    let used = credential.clone();
    let derive: Deriver = Arc::new(move |state: &VaultState| {
        // Fresh terms (a re-derive): the passkey must still be linked with
        // the salt the authenticator answered for.
        let (_, wrap) = passkey_terms(state, &used);
        match wrap {
            Some((salt, _)) if salt == salt_b64 => keyring::derive_with_prf(state, &used, &prf),
            Some(_) => Err(UnlockError::Superseded),
            None => Err(UnlockError::PasskeyNotLinked),
        }
    });
    install(
        &vaults,
        vault,
        &admitted,
        snap,
        derive,
        move |a, b| passkey_terms(a, &credential) == passkey_terms(b, &credential),
        How::Device,
    )
    .await
}

#[tauri::command]
pub fn vault_lock(vaults: State<'_, Vaults>, vault: VaultRef) {
    vaults.keyring.lock(vault, LockReason::Manual);
}

/// Lock all (sidebar, palette): the security activity closes too, even
/// with no vault unlocked.
#[tauri::command]
pub fn vault_lock_all<R: Runtime>(app: AppHandle<R>) {
    lock_all(&app, LockReason::Manual);
}

/// Input in the main window or the palette (the UI calls it, throttled):
/// activity for every unlocked vault. One already past its limit locks.
#[tauri::command]
pub fn vaults_touch(vaults: State<'_, Vaults>) {
    vaults.keyring.touch_all();
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdleLeftView {
    pub left_ms: u64,
    pub limit_ms: u64,
}

/// How long until `vault` idles out, for the editor's warning; `null` when
/// locked. Asking doesn't restart the timer.
#[tauri::command]
pub fn vault_idle_left(vaults: State<'_, Vaults>, vault: VaultRef) -> Option<IdleLeftView> {
    let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    vaults.keyring.idle_left(vault).map(|i| IdleLeftView {
        left_ms: ms(i.left),
        limit_ms: ms(i.limit),
    })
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
/// locked. Off the main thread: it waits for the session and cache locks,
/// which a sync holds while it commits.
#[tauri::command(async)]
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
/// after both are released. `None` when signed out, and while the OS says
/// the screen is locked (its notice may not have locked the keyring yet):
/// asked again once the locks are held, right before the answer is built.
pub(crate) fn decrypted_read<T>(vaults: &Vaults, f: impl FnOnce(&Keyring) -> T) -> Option<T> {
    let (generation, _) = vaults.session.credential()?;
    keyring::deferring(|| {
        vaults
            .session
            .with_access(generation, || {
                vaults
                    .syncer
                    .cache()
                    .hold(|| crate::lock_triggers::ready().then(|| f(&vaults.keyring)))
                    .ok()
                    .flatten()
            })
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
/// are skipped. Off the main thread, like [`vault_items`].
#[tauri::command(async)]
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

#[cfg(test)]
mod tests {
    use super::*;

    fn state(wrappers: serde_json::Value) -> VaultState {
        serde_json::from_value(serde_json::json!({
            "id": 1, "name": "V", "position": 0, "topEnabled": false, "topSecretsTotal": 0,
            "autoLockMinutes": 10, "topWindowSeconds": 180, "topWindowExpiresAt": null,
            "mkWrappedByPassphrase": "W", "verifier": "V1",
            "kdf": {"salt": "S", "params": {"algo": "argon2id13", "ops": 3, "mem": 8192, "alg": 2}},
            "wrappers": wrappers,
        }))
        .unwrap()
    }

    fn wrapper(cred: &str, salt: &str, wrapped: &str, name: &str) -> serde_json::Value {
        serde_json::json!({
            "id": 1, "credentialId": cred, "name": name, "prfSalt": salt,
            "mkWrappedByPasskey": wrapped, "tkWrappedByPasskey": null, "hasTopKey": false,
        })
    }

    #[test]
    fn a_passkey_unlock_depends_on_its_own_wrap_and_the_verifier_only() {
        let base = state(serde_json::json!([
            wrapper("a", "s", "m", "Mac"),
            wrapper("b", "s", "n", "Key")
        ]));
        let same = |other: &VaultState| passkey_terms(&base, "a") == passkey_terms(other, "a");
        // Renamed, another passkey changed or gone, the passphrase changed: still the same terms.
        assert!(same(&state(serde_json::json!([wrapper("a", "s", "m", "Renamed")]))));
        let mut passphrase = base.clone();
        passphrase.mk_wrapped_by_passphrase = "W2".into();
        assert!(same(&passphrase));
        // Its own wrap rewrapped or re-salted, or unlinked, or a new verifier: changed.
        assert!(!same(&state(serde_json::json!([wrapper("a", "s", "m2", "Mac")]))));
        assert!(!same(&state(serde_json::json!([wrapper("a", "s2", "m", "Mac")]))));
        assert!(!same(&state(serde_json::json!([wrapper("b", "s", "n", "Key")]))));
        let mut verifier = base.clone();
        verifier.verifier = "V2".into();
        assert!(!same(&verifier));
    }
}
