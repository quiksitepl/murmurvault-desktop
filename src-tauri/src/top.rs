//! Top entries: the reveal (plan Q6, Q10, Q23).
//!
//! 1. The person asks for an emailed code (`POST …/reveal/code`).
//! 2. A correct code opens the vault's reveal window on the server, for
//!    this device token and `top_window_seconds` (`…/reveal/verify`).
//! 3. While it is open, each top entry's value is released as ciphertext
//!    (`…/secrets/{id}/reveal`) and opened here with a passkey's PRF
//!    ([`murmurvault_vault::top`]): one passkey prompt per entry.
//!
//! What a reveal opened stays in Rust, in this module, until the window
//! closes (its time is up, the server says so, the vault locks or unlocks
//! again, sign-out): the entry view then shows it like a soft entry
//! (unmasked fields with values, secret fields on an explicit reveal), and
//! copy reads it from here. Nothing of it is written anywhere.
//!
//! The window here is the server's, measured on this computer from the
//! moment the code was accepted, a little short of it: a release the
//! server refuses (`reveal_window_closed`) closes it here too.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use murmurvault_client::http::Method;
use murmurvault_client::types::{RevealWindow, TopValue, VaultKind, VaultRef, VaultState};
use murmurvault_client::ErrorCode;
use murmurvault_core::encoding::{from_b64, to_b64};
use murmurvault_core::record::SoftRecord;
use murmurvault_vault::top::{self, TopError};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State, WebviewWindow};
use zeroize::Zeroizing;

use crate::account::CommandError;
use crate::native_auth::PrfAssertion;
use crate::unlock::{code, locked};
use crate::vaults::Vaults;
use crate::writes::{call, with_vault};

/// The webview hears that a vault's revealed values went (window over,
/// lock): `{ kind, id }`.
pub const TOP_EVENT: &str = "top-reveal-changed";

/// How much earlier than the server this computer closes the window: the
/// verify answer's time on the way back.
const MARGIN: Duration = Duration::from_secs(3);

impl From<TopError> for CommandError {
    fn from(e: TopError) -> Self {
        code(e.code())
    }
}

/// One vault's open reveal window and what was revealed in it.
struct Window {
    /// The vault unlock it was opened under: another unlock ends it.
    unlock: u64,
    until: Instant,
    /// Revealed entries by id, each at the revision it was revealed at.
    values: HashMap<u64, (String, SoftRecord)>,
}

#[derive(Default)]
struct Windows {
    open: HashMap<VaultRef, Window>,
    /// Vaults whose revealed values went without the webview hearing it
    /// yet ([`forget`] from auto-type): the sweeper says so.
    changed: Vec<VaultRef>,
}

static WINDOWS: Mutex<Option<Windows>> = Mutex::new(None);

fn all<T>(f: impl FnOnce(&mut Windows) -> T) -> T {
    let mut guard = WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(Windows::default))
}

fn windows<T>(f: impl FnOnce(&mut HashMap<VaultRef, Window>) -> T) -> T {
    all(|w| f(&mut w.open))
}

/// The open window of `vault` under `unlock`; an ended one is dropped.
fn open_window<T>(vault: VaultRef, unlock: u64, f: impl FnOnce(&mut Window) -> T) -> Option<T> {
    windows(|all| {
        let open = all
            .get(&vault)
            .is_some_and(|w| w.unlock == unlock && w.until > Instant::now());
        if !open {
            all.remove(&vault);
            return None;
        }
        all.get_mut(&vault).map(f)
    })
}

/// Close the window of `vault` (and drop what it revealed).
fn close(vault: VaultRef) -> bool {
    windows(|all| all.remove(&vault).is_some())
}

/// The keyring changed for `vault`: a window whose unlock is over closes.
pub(crate) fn clear_from(vault: VaultRef, still: impl Fn(u64) -> bool) -> bool {
    windows(|all| {
        let over = all.get(&vault).is_some_and(|w| !still(w.unlock));
        if over {
            all.remove(&vault);
        }
        over
    })
}

/// Close every window whose time is up, and say so to the webview.
pub(crate) fn sweep<R: Runtime>(app: &AppHandle<R>) {
    let now = Instant::now();
    let ended: Vec<VaultRef> = all(|w| {
        let mut ended: Vec<VaultRef> = w.open.iter().filter(|(_, w)| w.until <= now).map(|(v, _)| *v).collect();
        for v in &ended {
            w.open.remove(v);
        }
        ended.append(&mut w.changed);
        ended.sort();
        ended.dedup();
        ended
    });
    for vault in ended {
        let _ = app.emit(TOP_EVENT, vault);
    }
}

/// The revealed record of entry `id` at `revision` under the vault's
/// current unlock, with that unlock and the seconds left in its window.
/// The caller holds the keyring's lock on that unlock while it uses it.
pub(crate) fn revealed(vault: VaultRef, unlock: u64, id: u64, revision: &str) -> Option<(SoftRecord, u64)> {
    open_window(vault, unlock, |w| {
        let left = w.until.saturating_duration_since(Instant::now()).as_secs();
        w.values
            .get(&id)
            .filter(|(at, _)| at == revision)
            .map(|(_, record)| (record.clone(), left))
    })
    .flatten()
}

fn reveal_path(vault: VaultRef, rest: &str) -> String {
    match vault.kind {
        VaultKind::Private => format!("vaults/{}/{rest}", vault.id),
        VaultKind::Team => format!("team-vaults/{}/{rest}", vault.id),
    }
}

/// The vault's cached state (unlocked vaults only), with the session
/// generation and the unlock it was read under.
fn state_of(vaults: &Vaults, vault: VaultRef) -> Result<(u64, u64, VaultState), CommandError> {
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    let (generation, state) = with_vault(vaults, vault, Some(unlock), |snap, _| Ok(snap.state.clone()))?;
    Ok((generation, unlock, state))
}

/// What a vault's top entries offer on this computer now.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopStatus {
    /// A passkey linked to the vault holds the top key.
    pub holders: bool,
    /// Team: the owner gave this member top-secret access (always true for
    /// a Private vault).
    pub shared: bool,
    /// Seconds left in the vault's reveal window; `None` when closed.
    pub window: Option<u64>,
    /// A new entry may be a top one: the server has `top_create`, it is a
    /// Private vault with top entries enabled and a passkey holds the TK.
    pub can_create: bool,
}

#[tauri::command(async)]
pub fn vault_top_status(vaults: State<'_, Vaults>, vault: VaultRef) -> Result<TopStatus, CommandError> {
    let (_, unlock, state) = state_of(&vaults, vault)?;
    let holders = top::holders(&state).next().is_some();
    let feature = vaults
        .session
        .status()
        .me
        .is_some_and(|me| me.features.iter().any(|f| f == "top_create"));
    let window = open_window(vault, unlock, |w| {
        w.until.saturating_duration_since(Instant::now()).as_secs()
    });
    Ok(TopStatus {
        holders,
        shared: top::shared(&state),
        window,
        can_create: feature && vault.kind == VaultKind::Private && state.top_enabled && holders,
    })
}

/// Email the person a reveal code for `vault` (3 per 10 minutes, shared by
/// every vault and device: a 429 says so).
#[tauri::command]
pub async fn vault_reveal_code(vaults: State<'_, Vaults>, vault: VaultRef) -> Result<(), CommandError> {
    let (generation, _, _) = state_of(&vaults, vault)?;
    call::<serde_json::Value, ()>(
        &vaults,
        generation,
        Method::POST,
        reveal_path(vault, "reveal/code"),
        None,
    )
    .await
    .map_err(CommandError::from)?;
    Ok(())
}

/// The reveal window as the webview counts it down.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowView {
    pub seconds: u64,
}

#[derive(Serialize)]
struct CodeBody<'a> {
    code: &'a str,
}

/// Verify an emailed code: the server opens the vault's reveal window for
/// this device, and it opens here under the vault's current unlock.
#[tauri::command]
pub async fn vault_reveal_verify(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    code: String,
) -> Result<WindowView, CommandError> {
    let entered = Zeroizing::new(code.trim().to_string());
    drop(code);
    if entered.len() != 6 || !entered.bytes().all(|b| b.is_ascii_digit()) {
        return Err(self::code("E_REVEAL_CODE_INCORRECT"));
    }
    let (generation, unlock, state) = state_of(&vaults, vault)?;
    let body = CodeBody { code: &entered };
    call::<RevealWindow, _>(
        &vaults,
        generation,
        Method::POST,
        reveal_path(vault, "reveal/verify"),
        Some(&body),
    )
    .await
    .map_err(CommandError::from)?;
    let length = Duration::from_secs(state.top_window_seconds.into()).saturating_sub(MARGIN);
    // Still the unlock the code was entered under: a lock meanwhile ends it.
    if !vaults.keyring.unlocked_at(vault, unlock) {
        return Err(locked());
    }
    let until = Instant::now() + length;
    windows(|all| match all.get_mut(&vault) {
        // A second code while one is open: the same window, longer.
        Some(w) if w.unlock == unlock => w.until = until,
        _ => {
            all.insert(
                vault,
                Window {
                    unlock,
                    until,
                    values: HashMap::new(),
                },
            );
        }
    });
    Ok(WindowView {
        seconds: length.as_secs(),
    })
}

/// One passkey prompt over the vault's top-key holders (`salt`, `ids` as
/// [`top::request`] gives them), over `window`. One prompt at a time.
pub(crate) async fn assert_top<R: Runtime>(
    window: WebviewWindow<R>,
    vaults: &Vaults,
    salt: &str,
    ids: &[String],
) -> Result<PrfAssertion, CommandError> {
    let _one = crate::unlock::ceremony()?;
    let salt = Zeroizing::new(from_b64(salt).map_err(|_| code("E_CRYPTO"))?);
    let ids: Vec<Vec<u8>> = ids.iter().filter_map(|id| from_b64(id).ok()).collect();
    if ids.is_empty() {
        return Err(TopError::NoHolder.into());
    }
    let rp_id = vaults.session.api().env().host().to_string();
    let prompting = crate::palette::prompt(&window);
    let assertion =
        tauri::async_runtime::spawn_blocking(move || crate::native_auth::passkey_assert(&window, &rp_id, &salt, &ids))
            .await
            .map_err(|_| code("E_PASSKEY_FAILED"))?
            .map_err(crate::unlock::passkey_error)?;
    drop(prompting);
    Ok(assertion)
}

/// Reveal top entry `id` at `revision`: the server releases its value
/// (the vault's reveal window must be open), a passkey holding the top key
/// opens it, and it stays here until the window closes. The entry view
/// ([`crate::entries::vault_entry`]) then shows it.
#[tauri::command]
pub async fn vault_entry_reveal_top<R: Runtime>(
    window: WebviewWindow<R>,
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
) -> Result<(), CommandError> {
    let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
    if open_window(vault, unlock, |_| ()).is_none() {
        return Err(code("E_REVEAL_WINDOW_CLOSED"));
    }
    let (generation, (salt, ids)) = with_vault(&vaults, vault, Some(unlock), |snap, _| {
        let row = crate::writes::row_at(snap, id, &revision)?;
        if row.tier != "top" {
            return Err(code("E_VALIDATION"));
        }
        if !top::shared(&snap.state) {
            return Err(TopError::NotShared.into());
        }
        Ok(top::request(&snap.state)?)
    })?;
    let path = format!("{}/{id}/reveal", crate::writes::secrets_path(vault));
    let value = match call::<TopValue, _>(&vaults, generation, Method::POST, path, Some(&serde_json::json!({}))).await {
        Ok(Some(value)) => value,
        Ok(None) => return Err(code("E_REVEAL_NO_VALUE")),
        Err(e) if e.code == ErrorCode::RevealWindowClosed => {
            close(vault);
            return Err(e.into());
        }
        // A team entry whose top key the owner hasn't shared with this member.
        Err(e) if vault.kind == VaultKind::Team && e.status == 409 => return Err(TopError::NotShared.into()),
        Err(e) => return Err(e.into()),
    };
    let assertion = assert_top(window, &vaults, &salt, &ids).await?;
    let credential = to_b64(&assertion.credential_id);
    let (_, record) = with_vault(&vaults, vault, Some(unlock), |snap, opener| {
        let row = crate::writes::row_at(snap, id, &revision)?;
        let key = top::top_key(&snap.state, &credential, &assertion.prf)?;
        Ok(top::open(opener, &snap.state, row, &key, &value)?)
    })?;
    drop(assertion);
    // Kept only in the window it was released in, under this same unlock.
    open_window(vault, unlock, |w| {
        w.values.insert(id, (revision.clone(), record));
    })
    .ok_or_else(|| code("E_REVEAL_WINDOW_CLOSED"))
}

/// Drop what was revealed of entry `id` (after auto-type typed it, plan
/// Q12; Hide). The window stays open.
pub(crate) fn forget(vault: VaultRef, id: u64) {
    all(|w| {
        let gone = w.open.get_mut(&vault).is_some_and(|w| w.values.remove(&id).is_some());
        if gone {
            w.changed.push(vault);
        }
    });
}

/// Hide a revealed top entry before its window closes.
#[tauri::command]
pub fn vault_entry_hide_top(vault: VaultRef, id: u64) {
    forget(vault, id);
}

/// Close windows whose time is up, every second.
pub(crate) fn start_sweeper<R: Runtime>(app: &AppHandle<R>) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            if handle.try_state::<Vaults>().is_some() {
                sweep(&handle);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use murmurvault_core::record::SecretString;

    fn record() -> SoftRecord {
        SoftRecord {
            name: SecretString::new("Bank".into()),
            kind: "login".into(),
            fields: [("password".to_string(), SecretString::new("pw".into()))].into(),
        }
    }

    fn opened(vault: VaultRef, unlock: u64, for_: Duration) {
        windows(|all| {
            all.insert(
                vault,
                Window {
                    unlock,
                    until: Instant::now() + for_,
                    values: [(9, ("r9".to_string(), record()))].into(),
                },
            )
        });
    }

    #[test]
    fn a_revealed_value_is_read_only_under_its_unlock_revision_and_window() {
        let vault = VaultRef::private(101);
        opened(vault, 3, Duration::from_secs(60));
        let (record, left) = revealed(vault, 3, 9, "r9").unwrap();
        assert_eq!(record.fields["password"].expose(), "pw");
        assert!((58..=60).contains(&left));
        assert!(revealed(vault, 3, 9, "r8").is_none(), "another revision");
        assert!(revealed(vault, 3, 8, "r9").is_none(), "another entry");
        // Another unlock ends the window and what it held.
        assert!(revealed(vault, 4, 9, "r9").is_none());
        assert!(revealed(vault, 3, 9, "r9").is_none());
        // So does its time running out.
        opened(vault, 3, Duration::ZERO);
        assert!(revealed(vault, 3, 9, "r9").is_none());
        assert!(windows(|all| !all.contains_key(&vault)));
    }

    #[test]
    fn a_lock_closes_the_window_and_a_typed_entry_is_forgotten() {
        let vault = VaultRef::private(102);
        opened(vault, 5, Duration::from_secs(60));
        assert!(!clear_from(vault, |unlock| unlock == 5), "still unlocked");
        forget(vault, 9);
        assert!(revealed(vault, 5, 9, "r9").is_none());
        assert!(all(|w| w.changed.contains(&vault)), "the webview hears it");
        assert!(open_window(vault, 5, |_| ()).is_some(), "the window stays");
        assert!(clear_from(vault, |_| false));
        assert!(open_window(vault, 5, |_| ()).is_none());
    }
}
