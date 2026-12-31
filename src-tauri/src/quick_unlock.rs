//! Quick unlock commands (plan Q14): turn it on for an unlocked vault, use
//! it to unlock, turn it off. Opt-in per vault per device; the enrolments
//! are [`murmurvault_vault::quick`]'s file, the device secrets come from
//! `crate::native_auth` (Touch ID, Windows Hello).
//!
//! An enrolment goes away:
//! - on sign-out, a 401 or a token revoke (a session wiper, with its OS
//!   keys);
//! - when the OS key is gone (new fingerprints enrolled, Hello PIN reset):
//!   `E_QUICK_INVALIDATED`;
//! - when its wrap or the key it gives no longer opens the vault (the vault
//!   re-keyed or re-created on the web): `E_QUICK_STALE`. A passphrase change
//!   alone rewraps the same key, so quick unlock keeps working, as a
//!   passkey does;
//! - when the vault is no longer listed (deleted, access removed);
//! - when the person turns it off.

use std::sync::Arc;

use murmurvault_client::types::{VaultRef, VaultState};
use murmurvault_core::encoding::{from_b64, to_b64};
use murmurvault_vault::quick::{self, Enrolment, QuickStore};
use murmurvault_vault::sync::Change;
use murmurvault_vault::UnlockError;
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime, State, WebviewWindow};
use zeroize::Zeroizing;

use crate::account::{Account, CommandError};
use crate::native_auth::{self, AuthError, QuickMethod, QUICK_METHOD, QUICK_SOURCE};
use crate::unlock::{admit, ceremony, code, locked, snapshot_for, Deriver};
use crate::vaults::Vaults;

pub struct QuickUnlock {
    store: Arc<QuickStore>,
}

/// After [`crate::vaults::init`]: the enrolments file of this server and
/// credential backend, wiped (with every OS key) with the account.
pub fn init<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    let account = app.state::<Account>();
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|_| CommandError::from(murmurvault_client::ErrorCode::Wipe))?;
    let store = Arc::new(QuickStore::new(
        dir.join(format!("quick-unlock@{}.json", account.local_slot)),
    ));
    let wipe = store.clone();
    let handle = app.clone();
    account.session.add_wiper("quick-unlock", move || {
        // The enrolments go now; their OS keys stay listed as doomed until
        // deleted (a failure or a crash is retried at the next start).
        let (names, written) = wipe.wipe();
        // Off this thread: the wiper holds the session lock; Hello waits on
        // WinRT. On macOS also every other key with our label.
        let (app, store) = (handle.clone(), wipe.clone());
        let started = std::thread::Builder::new()
            .name("quick-unlock-wipe".into())
            .spawn(move || {
                let deleted: Vec<String> = names
                    .into_iter()
                    .filter(|n| native_auth::quick_delete(&app, std::slice::from_ref(n), false))
                    .collect();
                let _ = store.deleted(&deleted);
                native_auth::quick_delete(&app, &[], true);
            });
        if started.is_err() {
            // The names are still in the file (when it was written): the
            // next start deletes them.
            return Err(());
        }
        written.map_err(|_| ())
    });
    // Keys a crash or a failed delete left behind.
    forget_names(app, &store, store.doomed());
    app.manage(QuickUnlock { store });
    Ok(())
}

/// Delete OS keys of dropped enrolments, off the caller's thread.
fn forget_keys<R: Runtime>(app: &AppHandle<R>, store: &Arc<QuickStore>, gone: Vec<Enrolment>) {
    forget_names(app, store, gone.into_iter().map(|e| e.key_name).collect());
}

/// Delete the OS keys `names` (doomed in the store), off the caller's
/// thread; each one deleted is forgotten, the rest wait for the next start.
fn forget_names<R: Runtime>(app: &AppHandle<R>, store: &Arc<QuickStore>, names: Vec<String>) {
    if names.is_empty() {
        return;
    }
    let (app, store) = (app.clone(), store.clone());
    tauri::async_runtime::spawn_blocking(move || {
        let deleted: Vec<String> = names
            .into_iter()
            .filter(|n| native_auth::quick_delete(&app, std::slice::from_ref(n), false))
            .collect();
        let _ = store.deleted(&deleted);
    });
}

/// Drop the session's enrolments of vaults the cache no longer holds
/// (deleted, access removed, team vaults off). A vault only hidden for now
/// (a denial waiting for a fresh answer) keeps its enrolment. Called after
/// every list write (the syncer's `Lists` change).
pub fn on_vaults_change<R: Runtime>(app: &AppHandle<R>, change: &Change) {
    if !matches!(change, Change::Lists) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (Some(vaults), Some(quick)) = (app.try_state::<Vaults>(), app.try_state::<QuickUnlock>()) else {
            return;
        };
        let Some((generation, bearer)) = vaults.session.credential() else {
            return;
        };
        let owner = bearer.fingerprint();
        drop(bearer);
        let gone = vaults
            .session
            .with_generation(generation, || {
                let cache = vaults.syncer.cache();
                // Only against this session's lists: a cache bound to no one
                // yet (or to another account) says nothing about these vaults.
                if cache.owner().ok().flatten().as_deref() != Some(owner.as_str()) {
                    return None;
                }
                let held = cache.held().ok()?;
                quick.store.remove_where(&owner, |e| !held.contains(&e.vault)).ok()
            })
            .flatten()
            .unwrap_or_default();
        forget_keys(&app, &quick.store, gone);
    });
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickStatus {
    /// The method this OS has (`touchId`, `windowsHello`), even when not
    /// set up; `null` elsewhere.
    pub method: Option<QuickMethod>,
    /// Usable now: biometry set up, OS key store reachable (signed build).
    pub available: bool,
    /// Vaults with quick unlock on this device, for this session.
    pub enrolled: Vec<VaultRef>,
}

fn owner_of(vaults: &Vaults) -> Option<(u64, String)> {
    let (generation, bearer) = vaults.session.credential()?;
    Some((generation, bearer.fingerprint()))
}

/// What the unlock screen offers. Async: asking Windows Hello takes a
/// moment.
#[tauri::command]
pub async fn quick_unlock_status<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    quick: State<'_, QuickUnlock>,
) -> Result<QuickStatus, CommandError> {
    let enrolled = owner_of(&vaults)
        .map(|(_, owner)| quick.store.list(&owner).into_iter().map(|e| e.vault).collect())
        .unwrap_or_default();
    let available = tauri::async_runtime::spawn_blocking(move || native_auth::quick_available(&app))
        .await
        .unwrap_or(false);
    Ok(QuickStatus {
        method: QUICK_METHOD,
        available,
        enrolled,
    })
}

/// The OS prompt's failure as an error code (mobile's `E_BIO_*`, renamed:
/// desktop has Touch ID and Windows Hello, not only fingerprints).
fn quick_error(e: AuthError) -> CommandError {
    code(match e {
        AuthError::Cancelled => "E_QUICK_CANCELLED",
        AuthError::Lockout => "E_QUICK_LOCKOUT",
        AuthError::Invalidated => "E_QUICK_INVALIDATED",
        AuthError::Unsupported => "E_QUICK_UNAVAILABLE",
        AuthError::NoCredential | AuthError::PrfUnsupported | AuthError::Failed => "E_QUICK_FAILED",
    })
}

/// The prompt's text, from the UI (macOS shows it under "MurmurVault is
/// trying to …"). Bounded; never logged.
fn reason(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(150).collect()
}

/// Turn quick unlock on for `vault`, which must be unlocked: a new OS key
/// (Touch ID or Windows Hello prompts), its secret wraps the resident key.
/// The wrap uses the key of the unlock that was resident when this began:
/// a lock or another unlock during the prompt ends it (`E_LOCKED`) and the
/// new OS key is deleted.
#[tauri::command]
pub async fn vault_quick_unlock_enable<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    quick: State<'_, QuickUnlock>,
    vault: VaultRef,
    prompt: String,
) -> Result<(), CommandError> {
    let source = QUICK_SOURCE.ok_or_else(|| code("E_QUICK_UNAVAILABLE"))?;
    let (generation, owner) = owner_of(&vaults).ok_or_else(locked)?;
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    if !crate::lock_triggers::ready() {
        return Err(crate::unlock::lock_watch());
    }
    let _one = ceremony()?;
    let name = quick::key_name(&owner, vault);
    // Noted before the key exists, so no crash can leave it unnamed.
    quick.store.reserve(&name).map_err(|_| code("E_QUICK_FAILED"))?;
    let (a, n, why) = (app.clone(), name.clone(), reason(&prompt));
    let enrolled = match tauri::async_runtime::spawn_blocking(move || native_auth::quick_enrol(&a, &n, &why)).await {
        Ok(Ok(enrolled)) => enrolled,
        failed => {
            forget_names(&app, &quick.store, vec![name]);
            return Err(match failed {
                Ok(Err(e)) => quick_error(e),
                _ => code("E_QUICK_FAILED"),
            });
        }
    };
    // Wrapped and stored under the session it began in, with the key of
    // the same unlock: a sign-out's wipe can't interleave.
    // Keyring events (an idle lock found by `with_key_at`) go out after the
    // session lock.
    let stored = murmurvault_vault::keyring::deferring(|| {
        vaults
            .session
            .with_access(generation, || -> Result<Vec<Enrolment>, CommandError> {
                let wrapped = vaults
                    .keyring
                    .with_key_at(vault, unlock, |key| {
                        quick::wrap(&enrolled.secret, source, &owner, vault, key)
                    })
                    .ok_or_else(locked)??;
                let enrolment = Enrolment {
                    vault,
                    source: source.label().into(),
                    key_name: name.clone(),
                    material: to_b64(&enrolled.material),
                    wrapped,
                };
                quick.store.put(&owner, enrolment).map_err(|_| code("E_QUICK_FAILED"))
            })
    });
    drop(enrolled);
    match stored.unwrap_or_else(|| Err(locked())) {
        Ok(displaced) => {
            forget_keys(&app, &quick.store, displaced);
            Ok(())
        }
        Err(e) => {
            // Not stored, or stored by a write that then failed: whatever
            // uses the new OS key goes, then the key.
            let _ = quick.store.abandon(&name);
            forget_names(&app, &quick.store, vec![name]);
            Err(e)
        }
    }
}

/// Turn quick unlock off for `vault` on this device (no prompt: it only
/// removes a way in).
#[tauri::command]
pub async fn vault_quick_unlock_disable<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    quick: State<'_, QuickUnlock>,
    vault: VaultRef,
) -> Result<(), CommandError> {
    let (_, owner) = owner_of(&vaults).ok_or_else(locked)?;
    let gone = quick.store.remove(&owner, vault).map_err(|_| code("E_QUICK_FAILED"))?;
    forget_keys(&app, &quick.store, gone);
    Ok(())
}

/// Confirm the person with Touch ID / Windows Hello before a delete (plan
/// Q15): the vault's enrolment gives its key, which `same` compares with
/// the resident one (`Ok(false)`: it opens something else). An enrolment
/// that can't give the vault's key any more is dropped (`E_QUICK_STALE`,
/// `E_QUICK_INVALIDATED`), as on unlock.
pub(crate) async fn confirm_with_quick<R: Runtime>(
    app: &AppHandle<R>,
    vaults: &Vaults,
    quick: &QuickUnlock,
    vault: VaultRef,
    prompt: &str,
    same: impl FnOnce(&murmurvault_core::Key32) -> Result<bool, CommandError>,
) -> Result<(), CommandError> {
    let (_, owner) = owner_of(vaults).ok_or_else(locked)?;
    let _one = ceremony()?;
    let enrolment = quick
        .store
        .get(&owner, vault)
        .ok_or_else(|| code("E_QUICK_NOT_SET_UP"))?;
    let drop_enrolment = || {
        if let Ok(gone) = quick.store.remove(&owner, vault) {
            forget_keys(app, &quick.store, gone);
        }
    };
    let Ok(material) = from_b64(&enrolment.material) else {
        drop_enrolment();
        return Err(code("E_QUICK_STALE"));
    };
    let (a, n, why) = (app.clone(), enrolment.key_name.clone(), reason(prompt));
    let secret: Zeroizing<Vec<u8>> =
        match tauri::async_runtime::spawn_blocking(move || native_auth::quick_secret(&a, &n, &material, &why))
            .await
            .map_err(|_| code("E_QUICK_FAILED"))?
        {
            Ok(secret) => secret,
            Err(AuthError::Invalidated) => {
                drop_enrolment();
                return Err(quick_error(AuthError::Invalidated));
            }
            Err(e) => return Err(quick_error(e)),
        };
    let o = owner.clone();
    let derived = tauri::async_runtime::spawn_blocking(move || quick::derive_with_quick(&secret, &enrolment, &o))
        .await
        .map_err(|_| code("E_QUICK_FAILED"))?;
    let derived = match derived {
        Ok(key) => key,
        Err(UnlockError::QuickStale) => {
            drop_enrolment();
            return Err(code("E_QUICK_STALE"));
        }
        Err(e) => return Err(e.into()),
    };
    if same(derived.key())? {
        Ok(())
    } else {
        drop_enrolment();
        Err(code("E_QUICK_STALE"))
    }
}

/// Unlock with Touch ID / Windows Hello. The OS secret unwraps the key on
/// a blocking worker; the rest is [`crate::unlock::install`]. An enrolment
/// that can't open the vault any more is dropped (`E_QUICK_INVALIDATED`,
/// `E_QUICK_STALE`): the person unlocks another way and turns it on again.
/// Asked from the palette (`window`), the prompt's focus doesn't close it.
///
/// `opening`: the palette, at that opening, starts it by itself rather than
/// on a press ([`crate::palette::auto_prompt`]). Its focus is waited for
/// first; without it, or a second time, no prompt shows (`E_SUPERSEDED`).
#[tauri::command]
pub async fn vault_unlock_quick<R: Runtime>(
    app: AppHandle<R>,
    window: WebviewWindow<R>,
    vaults: State<'_, Vaults>,
    quick: State<'_, QuickUnlock>,
    vault: VaultRef,
    prompt: String,
    opening: Option<u64>,
) -> Result<(), CommandError> {
    if let Some(generation) = opening {
        // Before the one-prompt slot is taken: a press meanwhile goes first.
        let app = app.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || crate::palette::wait_for_focus(&app, generation)).await;
    }
    let admitted = admit(&vaults, vault)?;
    let _one = ceremony()?;
    let owner = admitted.owner.clone();
    let enrolment = quick
        .store
        .get(&owner, vault)
        .ok_or_else(|| code("E_QUICK_NOT_SET_UP"))?;
    let drop_enrolment = || {
        if let Ok(gone) = quick.store.remove(&owner, vault) {
            forget_keys(&app, &quick.store, gone);
        }
    };
    let Ok(material) = from_b64(&enrolment.material) else {
        drop_enrolment();
        return Err(code("E_QUICK_STALE"));
    };
    let snap = snapshot_for(&vaults, admitted.generation, &owner, vault)?;
    let (a, n, why) = (app.clone(), enrolment.key_name.clone(), reason(&prompt));
    let prompting = match opening {
        None => crate::palette::prompt(&window),
        Some(generation) => {
            Some(crate::palette::auto_prompt(&window, generation).ok_or_else(|| code(crate::clipboard::E_SUPERSEDED))?)
        }
    };
    let secret: Zeroizing<Vec<u8>> =
        match tauri::async_runtime::spawn_blocking(move || native_auth::quick_secret(&a, &n, &material, &why))
            .await
            .map_err(|_| code("E_QUICK_FAILED"))?
        {
            Ok(secret) => secret,
            Err(AuthError::Invalidated) => {
                drop_enrolment();
                return Err(quick_error(AuthError::Invalidated));
            }
            Err(e) => return Err(quick_error(e)),
        };
    drop(prompting);
    if !vaults.keyring.is_current(admitted.ticket) {
        return Err(locked());
    }
    let secret = Arc::new(secret);
    let derive: Deriver = {
        let owner = owner.clone();
        Arc::new(move |_: &VaultState| quick::derive_with_quick(&secret, &enrolment, &owner))
    };
    let unlocked = crate::unlock::install(
        &vaults,
        vault,
        &admitted,
        snap,
        derive,
        |a, b| a.verifier == b.verifier,
        crate::unlock::How::Device,
    )
    .await;
    match unlocked {
        Err(e) if e.code == UnlockError::QuickStale.code() || e.code == UnlockError::VerifierMismatch.code() => {
            drop_enrolment();
            Err(code("E_QUICK_STALE"))
        }
        other => other,
    }
}
