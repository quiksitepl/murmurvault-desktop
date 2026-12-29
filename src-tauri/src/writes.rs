//! Soft create, edit and delete of entries (plan Q15, Q23), private and
//! team vaults. Rust builds every body ([`murmurvault_vault::write`]) with
//! the resident key and sends it; the webview gets the edit form's values
//! (plan Q10: plaintext enters JS in the edit form) and the outcome, never
//! a key or ciphertext.
//!
//! - Writes are online only: a failed request is reported, nothing queues.
//! - An edit names the entry revision its form was read at, and the unlock:
//!   a row that changed since (synced edit) answers `E_CHANGED`, a lock or
//!   another unlock meanwhile `E_LOCKED`. The edit is built from the record
//!   as cached at that revision, so fields this client doesn't show survive.
//! - Delete first confirms the person: Touch ID / Windows Hello when quick
//!   unlock is on for the vault, else the vault passphrase. Either must give
//!   the very key that is resident.
//! - Team vaults: `team.can` is checked before anything is built (the
//!   server checks again). A 409 means the vault keys or the entry's grants
//!   changed since the last sync: the lists and the vault refresh, and the
//!   person tries again (`E_TEAM_KEYS_CHANGED`). A 403 refreshes the lists
//!   (the member's permission changed).
//! - After a write the vault syncs (a sync of its own, never one that was
//!   already out): the cache and the decrypted list (search, palette,
//!   auto-type) pick up the change from that sync's commit.

use murmurvault_client::http::Method;
use murmurvault_client::types::{ApiSecret, VaultKind, VaultRef};
use murmurvault_client::{ApiError, ErrorCode};
use murmurvault_core::encoding::to_b64;
use murmurvault_core::record::SecretString;
use murmurvault_core::Key32;
use murmurvault_vault::cache::Snapshot;
use murmurvault_vault::index::{self, Opener};
use murmurvault_vault::sync::SyncError;
use murmurvault_vault::top;
use murmurvault_vault::write::{self, Draft, EditForm, Holds, StoreBody, UpdateBody, WriteError};
use murmurvault_vault::UnlockError;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Runtime, State, WebviewWindow};

use crate::account::CommandError;
use crate::quick_unlock::QuickUnlock;
use crate::unlock::{code, locked};
use crate::vaults::Vaults;

impl From<WriteError> for CommandError {
    fn from(e: WriteError) -> Self {
        code(e.code())
    }
}

/// Run `f` with the vault's snapshot and an opener over its resident key
/// (the key of `unlock` when given), under the signed-in session, the cache
/// lock and the keyring lock: no lock, sign-out or sync commit lands while
/// a body is built from them. Returns the session generation `f` ran under,
/// for the request that follows.
pub(crate) fn with_vault<T>(
    vaults: &Vaults,
    vault: VaultRef,
    unlock: Option<u64>,
    f: impl FnOnce(&Snapshot, &Opener<'_>) -> Result<T, CommandError>,
) -> Result<(u64, T), CommandError> {
    let (generation, _) = vaults.session.credential().ok_or_else(locked)?;
    let out = murmurvault_vault::keyring::deferring(|| {
        vaults
            .session
            .with_access(generation, || {
                vaults
                    .syncer
                    .cache()
                    .with_snapshot(vault, |snap| {
                        // As for a copy: a screen lock whose notice hasn't
                        // locked the keyring yet answers nothing.
                        if !crate::lock_triggers::ready() {
                            return Err(locked());
                        }
                        let snap = snap.ok_or_else(locked)?;
                        let run = |key: &murmurvault_core::Key32| {
                            let opener = Opener::new(key, vault, &snap.state)
                                .map_err(|_| CommandError::from(UnlockError::Crypto))?;
                            f(&snap, &opener)
                        };
                        let out = match unlock {
                            Some(unlock) => vaults.keyring.with_key_at(vault, unlock, run),
                            None => vaults.keyring.with_key(vault, run),
                        }
                        .ok_or_else(locked)??;
                        vaults.keyring.touch(vault);
                        Ok(out)
                    })
                    .map_err(|_| code("E_CACHE"))?
            })
            .unwrap_or_else(|| Err(locked()))
    })?;
    Ok((generation, out))
}

/// Row `id` as cached, if it is still at `revision`.
pub(crate) fn row_at<'a>(snap: &'a Snapshot, id: u64, revision: &str) -> Result<&'a ApiSecret, CommandError> {
    let row = snap
        .rows
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| code("E_NOT_FOUND"))?;
    if index::row_revision(row) != revision {
        return Err(code("E_CHANGED"));
    }
    Ok(row)
}

pub(crate) fn secrets_path(vault: VaultRef) -> String {
    match vault.kind {
        VaultKind::Private => format!("vaults/{}/secrets", vault.id),
        VaultKind::Team => format!("team-vaults/{}/secrets", vault.id),
    }
}

/// Send one write for the session `generation` (never with another
/// session's token); 401 / 423 / 426 apply to that session.
pub(crate) async fn send<B: Serialize>(
    vaults: &Vaults,
    generation: u64,
    method: Method,
    path: String,
    body: Option<&B>,
) -> Result<Option<ApiSecret>, ApiError> {
    call::<ApiSecret, B>(vaults, generation, method, path, body).await
}

/// [`call`] with a body and an answer, plus the server's time when it
/// answered (its `Date`, Unix seconds; `None` when missing or unreadable).
pub(crate) async fn call_dated<T: serde::de::DeserializeOwned, B: Serialize>(
    vaults: &Vaults,
    generation: u64,
    method: Method,
    path: String,
    body: &B,
) -> Result<(T, Option<u64>), ApiError> {
    let session = &vaults.session;
    let bearer = match session.credential() {
        Some((g, bearer)) if g == generation => bearer,
        _ => return Err(ApiError::new(murmurvault_client::ErrorCode::SignedOut)),
    };
    let result = session
        .api()
        .send_data_dated::<T, B>(&bearer, method, &path, body)
        .await;
    if let Err(e) = &result {
        session.on_error(generation, e);
    }
    result
}

/// [`send`] with any `{data}` answer.
pub(crate) async fn call<T: serde::de::DeserializeOwned, B: Serialize>(
    vaults: &Vaults,
    generation: u64,
    method: Method,
    path: String,
    body: Option<&B>,
) -> Result<Option<T>, ApiError> {
    let session = &vaults.session;
    let bearer = match session.credential() {
        Some((g, bearer)) if g == generation => bearer,
        _ => return Err(ApiError::new(murmurvault_client::ErrorCode::SignedOut)),
    };
    let result = match body {
        Some(body) => session
            .api()
            .send_data::<T, B>(&bearer, method, &path, body)
            .await
            .map(Some),
        None => session.api().send_empty(&bearer, method, &path).await.map(|()| None),
    };
    if let Err(e) = &result {
        session.on_error(generation, e);
    }
    result
}

/// A refused team write: the lists (permissions, key version) and the
/// vault (grants) refresh before the answer, so a try again builds on them.
/// Lists unreachable (offline since): the vault's sync would wait out the
/// same timeouts, so it is left to the next sync.
pub(crate) async fn failed(vaults: &Vaults, vault: VaultRef, e: ApiError) -> CommandError {
    if vault.kind == VaultKind::Team && matches!(e.status, 403 | 409) {
        let lists = vaults.syncer.refresh_lists().await;
        if !lists.as_ref().is_err_and(|e| unreachable(e).is_some()) {
            let _ = vaults.syncer.sync_fresh(vault).await;
        }
        if e.status == 409 {
            return code("E_TEAM_KEYS_CHANGED");
        }
    }
    e.into()
}

/// PUT `body` to entry `id` for the session `generation`, then sync. Gone
/// on the server (deleted elsewhere, no longer shared): `E_NOT_FOUND`, and
/// the sync takes it away.
async fn put(
    vaults: &Vaults,
    generation: u64,
    vault: VaultRef,
    id: u64,
    body: &UpdateBody,
) -> Result<Saved, CommandError> {
    let path = format!("{}/{id}", secrets_path(vault));
    match send(vaults, generation, Method::PUT, path, Some(body)).await {
        Ok(_) => Ok(Saved {
            id,
            synced: resync(vaults, vault).await,
        }),
        Err(e) if e.status == 404 => {
            resync(vaults, vault).await;
            Err(e.into())
        }
        Err(e) => Err(failed(vaults, vault, e).await),
    }
}

/// Offline or the server not answering: the write that would follow fails
/// the same way, so it is reported now instead of after a second wait.
fn unreachable(e: &SyncError) -> Option<CommandError> {
    match e {
        SyncError::Api(e) if matches!(e.code, ErrorCode::Network | ErrorCode::Timeout | ErrorCode::Tls) => {
            Some(e.clone().into())
        }
        _ => None,
    }
}

/// The vault's own sync after a write. False when it didn't land (offline
/// since, signed out): the next sync brings the change.
pub(crate) async fn resync(vaults: &Vaults, vault: VaultRef) -> bool {
    let synced = matches!(vaults.syncer.sync_fresh(vault).await, Ok(true));
    // The entry count in the sidebar comes from the vault lists, not from
    // the vault's own sync. The answer doesn't wait for it.
    if synced {
        let syncer = vaults.syncer.clone();
        tauri::async_runtime::spawn(async move {
            let _ = syncer.refresh_lists().await;
        });
    }
    synced
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Saved {
    /// The entry's id (a new one for a create).
    pub id: u64,
    /// Whether the vault synced after the write (the list shows it).
    pub synced: bool,
}

/// The edit form of an entry, its content revision and the unlock it was
/// read under.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FormView {
    #[serde(flatten)]
    pub form: EditForm,
    /// The save names it ([`index::content_revision`]): another device's
    /// edit meanwhile refuses the save, a key or grant change doesn't.
    pub revision: String,
    /// A save from this form happens only under this same unlock.
    pub unlock: u64,
}

/// The edit form of entry `id` at `revision`: a soft entry's name and every
/// field of its type with its value; a top entry's name only. Values are
/// zeroed when the response drops. Off the main thread: it waits for the
/// session and cache locks.
#[tauri::command(async)]
pub fn vault_entry_edit_form(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
) -> Result<FormView, CommandError> {
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    let (_, (form, revision)) = with_vault(&vaults, vault, Some(unlock), |snap, opener| {
        let row = row_at(snap, id, &revision)?;
        Ok((
            write::edit_form(opener, &snap.state, row)?,
            index::content_revision(row),
        ))
    })?;
    Ok(FormView { form, revision, unlock })
}

/// A new entry's uid (base64url of 16 random bytes, as the web makes
/// them). The form asks once and resends it with every attempt: a create
/// that did land but whose answer was lost is found by it instead of
/// saved twice.
#[tauri::command]
pub fn vault_entry_new_uid() -> String {
    write::new_uid(&mut OsRng)
}

/// Create a soft entry of type `kind` in `vault` (unlocked). A 422 after an
/// earlier attempt with this `uid` (answer lost, form sent again) is that
/// attempt's entry, found by a sync: done when it holds this draft, else
/// edited to it (the person changed the form between the attempts). An
/// earlier attempt of another type answers `E_SAVED_OTHER_TYPE`.
///
/// `top`: a top entry (Private vaults, behind the server's `top_create`):
/// a passkey holding the top key seals its value. An earlier attempt found
/// by its uid answers `E_SAVED_EARLIER` (its value can't be compared
/// without another passkey prompt). One saved with the other protection
/// (the form switched between the attempts) answers
/// `E_SAVED_OTHER_PROTECTION`, whichever way.
#[tauri::command]
pub async fn vault_entry_create<R: Runtime>(
    window: WebviewWindow<R>,
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    uid: String,
    kind: String,
    top: Option<bool>,
    draft: Draft,
) -> Result<Saved, CommandError> {
    let top = top.unwrap_or(false);
    let (generation, body) = if top {
        top_body(window, &vaults, vault, &uid, &kind, &draft).await?
    } else {
        with_vault(&vaults, vault, None, |snap, opener| {
            Ok(write::create_body(
                &mut OsRng,
                opener,
                &snap.state,
                &uid,
                &kind,
                &draft,
            )?)
        })?
    };
    let e = match send(&vaults, generation, Method::POST, secrets_path(vault), Some(&body)).await {
        Ok(Some(secret)) => {
            return Ok(Saved {
                id: secret.id,
                synced: resync(&vaults, vault).await,
            })
        }
        Ok(None) => return Err(code("E_BAD_RESPONSE")),
        Err(e) if e.status == 422 => e,
        Err(e) => return Err(failed(&vaults, vault, e).await),
    };
    if !resync(&vaults, vault).await {
        return Err(e.into());
    }
    let (generation, earlier) = with_vault(&vaults, vault, None, |snap, opener| {
        let Some(row) = snap.rows.iter().find(|r| r.uid == uid) else {
            return Ok(None);
        };
        // Protection switched between the attempts: the earlier one stands.
        if row.tier != if top { "top" } else { "soft" } {
            return Err(code("E_SAVED_OTHER_PROTECTION"));
        }
        if top {
            return Err(code("E_SAVED_EARLIER"));
        }
        Ok(Some(match write::holds(opener, row, Some(&kind), &draft)? {
            Holds::Draft => (row.id, None),
            Holds::Other => (
                row.id,
                Some(write::update_body(&mut OsRng, opener, &snap.state, row, &draft)?),
            ),
            Holds::OtherType => return Err(code("E_SAVED_OTHER_TYPE")),
        }))
    })?;
    drop(draft);
    match earlier {
        None => Err(e.into()),
        Some((id, None)) => Ok(Saved { id, synced: true }),
        Some((id, Some(body))) => put(&vaults, generation, vault, id, &body).await,
    }
}

/// The body of a new top entry: everything a passkey prompt can't fix is
/// checked first (with a throwaway key), then one prompt over the vault's
/// top-key holders gives the TK for this one seal.
async fn top_body<R: Runtime>(
    window: WebviewWindow<R>,
    vaults: &Vaults,
    vault: VaultRef,
    uid: &str,
    kind: &str,
    draft: &Draft,
) -> Result<(u64, StoreBody), CommandError> {
    let feature = vaults
        .session
        .status()
        .me
        .is_some_and(|me| me.features.iter().any(|f| f == "top_create"));
    if !feature {
        return Err(code("E_TOP_CREATE_UNSUPPORTED"));
    }
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    let (_, (salt, ids)) = with_vault(vaults, vault, Some(unlock), |snap, opener| {
        let throwaway = Key32::generate(&mut OsRng);
        write::create_top_body(&mut OsRng, opener, &snap.state, &throwaway, uid, kind, draft)?;
        Ok(top::request(&snap.state)?)
    })?;
    let assertion = crate::top::assert_top(window, vaults, &salt, &ids).await?;
    let credential = to_b64(&assertion.credential_id);
    with_vault(vaults, vault, Some(unlock), |snap, opener| {
        let top_key = top::top_key(&snap.state, &credential, &assertion.prf)?;
        Ok(write::create_top_body(
            &mut OsRng,
            opener,
            &snap.state,
            &top_key,
            uid,
            kind,
            draft,
        )?)
    })
}

/// Save the edit form of entry `id`, read at content `revision` under
/// `unlock` ([`vault_entry_edit_form`]). A soft entry is re-sealed whole (its type
/// stays); a top entry is renamed. Gone on the server (deleted elsewhere,
/// no longer shared): `E_NOT_FOUND`, and the vault syncs it away.
///
/// The vault syncs first, so another device's edit is not written over
/// (the server has no precondition): a row changed since the form was read
/// answers `E_CHANGED`, unless it already holds this draft (this form's
/// earlier attempt landed, its answer lost). A change of the row's keys
/// only (rekey, grants) is no conflict: the body is built over them.
#[tauri::command]
pub async fn vault_entry_update(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
    draft: Draft,
) -> Result<Saved, CommandError> {
    if let Err(e) = vaults.syncer.sync_fresh(vault).await {
        if let Some(e) = unreachable(&e) {
            return Err(e);
        }
    }
    let (generation, body) = with_vault(&vaults, vault, Some(unlock), |snap, opener| {
        let row = snap
            .rows
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| code("E_NOT_FOUND"))?;
        if index::content_revision(row) != revision {
            return match write::holds(opener, row, None, &draft)? {
                Holds::Draft => Ok(None),
                Holds::Other | Holds::OtherType => Err(code("E_CHANGED")),
            };
        }
        Ok(Some(write::update_body(&mut OsRng, opener, &snap.state, row, &draft)?))
    })?;
    drop(draft);
    match body {
        Some(body) => put(&vaults, generation, vault, id, &body).await,
        None => Ok(Saved { id, synced: true }),
    }
}

/// How the person confirms a delete.
#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "camelCase")]
pub enum Confirm {
    /// Touch ID / Windows Hello, with the prompt's text.
    Quick {
        prompt: String,
    },
    Passphrase {
        passphrase: SecretString,
    },
}

/// Delete entry `id` (soft or top), shown at `revision`, once the person
/// confirmed it ([`Confirm`]). Already gone on the server counts as done.
#[tauri::command]
pub async fn vault_entry_delete<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    quick: State<'_, QuickUnlock>,
    vault: VaultRef,
    id: u64,
    revision: String,
    confirm: Confirm,
) -> Result<Saved, CommandError> {
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    // Gone from the cache (deleted elsewhere, synced): the outcome asked for.
    let gone = Saved { id, synced: true };
    let check = |snap: &Snapshot| -> Result<bool, CommandError> {
        match row_at(snap, id, &revision) {
            Err(e) if e.code == "E_NOT_FOUND" => return Ok(false),
            r => r?,
        };
        write::may_delete(&snap.state)?;
        Ok(true)
    };
    let (generation, state) = with_vault(&vaults, vault, Some(unlock), |snap, _| {
        Ok(check(snap)?.then(|| snap.state.clone()))
    })?;
    let Some(state) = state else {
        return Ok(gone);
    };
    // The confirmation must give the key of this very unlock.
    let same = |key: &murmurvault_core::Key32| {
        vaults
            .keyring
            .with_key_at(vault, unlock, |resident| resident == key)
            .ok_or_else(locked)
    };
    match confirm {
        Confirm::Quick { prompt } => {
            crate::quick_unlock::confirm_with_quick(&app, &vaults, &quick, vault, &prompt, same).await?;
        }
        Confirm::Passphrase { passphrase } => {
            let derived = crate::unlock::confirm_with_passphrase(state, passphrase).await?;
            if !same(derived.key())? {
                return Err(UnlockError::VerifierMismatch.into());
            }
            crate::recall::proved(&vaults, generation, vault);
        }
    }
    // Still the entry the person confirmed for, and still allowed.
    let (generation, present) = with_vault(&vaults, vault, Some(unlock), |snap, _| check(snap))?;
    if !present {
        return Ok(gone);
    }
    let path = format!("{}/{id}", secrets_path(vault));
    match send::<()>(&vaults, generation, Method::DELETE, path, None).await {
        Ok(_) => {}
        // Already gone: the outcome asked for.
        Err(e) if e.status == 404 => {}
        Err(e) => return Err(failed(&vaults, vault, e).await),
    }
    Ok(Saved {
        id,
        synced: resync(&vaults, vault).await,
    })
}
