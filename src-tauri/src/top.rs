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
//! The window here is the server's, a little short of it: its end is read
//! on the server's clock (the verify answer's `Date`) and counted from
//! before the code was sent ([`window_until`]). A release the server
//! refuses (`reveal_window_closed`) closes it here too.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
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
use crate::writes::{call, call_dated, with_vault};

/// The webview hears that a vault's revealed values went (window over,
/// lock): `{ kind, id }`.
pub const TOP_EVENT: &str = "top-reveal-changed";

/// How much earlier than the server this computer closes the window: the
/// sweeper's tick, and the webview's countdown on its own timer.
const MARGIN: Duration = Duration::from_secs(3);
/// The shortest reveal window a vault can have (the server's 30-900 s).
const SHORTEST: Duration = Duration::from_secs(30);

impl From<TopError> for CommandError {
    fn from(e: TopError) -> Self {
        code(e.code())
    }
}

/// Names each window opened: a value released in one is never kept in a
/// later one.
static NEXT_WINDOW: AtomicU64 = AtomicU64::new(1);

/// Orders reveals and hides: a reveal is kept only if its entry wasn't
/// hidden since the reveal began, and a run typing it stops if it was
/// hidden (or revealed anew) since it began.
static TICKETS: AtomicU64 = AtomicU64::new(1);

fn ticket() -> u64 {
    TICKETS.fetch_add(1, Ordering::Relaxed)
}

/// What a reveal opened, at the revision it was revealed at.
struct Shown {
    revision: String,
    record: SoftRecord,
    /// The reveal's ticket: which reveal this is.
    ticket: u64,
}

/// One vault's open reveal window and what was revealed in it.
struct Window {
    id: u64,
    /// The vault unlock it was opened under: another unlock ends it.
    unlock: u64,
    until: Instant,
    /// The code that last opened or renewed it (a ticket): the server's
    /// refusal of a request sent before then says nothing of it.
    verified: u64,
    /// Revealed entries by id.
    values: HashMap<u64, Shown>,
    /// When each entry was last hidden, or a reveal of it typed (a
    /// ticket): a reveal begun before that is not kept.
    hidden: HashMap<u64, u64>,
}

#[derive(Default)]
struct Windows {
    open: HashMap<VaultRef, Window>,
    /// Vaults whose revealed values went without the webview hearing it
    /// yet ([`typed`] from auto-type): the sweeper says so.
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
    all(|w| {
        // Over: dropped. Another unlock's window is left to `clear_from`
        // (the caller may hold a stale unlock id).
        if w.open.get(&vault).is_some_and(|w| w.until <= Instant::now()) {
            remove(w, vault);
        }
        w.open.get_mut(&vault).filter(|w| w.unlock == unlock).map(f)
    })
}

/// Drop the window of `vault`; if it had revealed anything, the sweeper
/// tells the webview (its views of them seal).
fn remove(w: &mut Windows, vault: VaultRef) -> bool {
    let Some(old) = w.open.remove(&vault) else {
        return false;
    };
    if !old.values.is_empty() {
        w.changed.push(vault);
    }
    true
}

/// Close the window of `vault` (and drop what it revealed), if no code
/// opened or renewed it since `verified`: the server's refusal of a
/// request sent before then says nothing of the window now.
fn close(vault: VaultRef, verified: u64) -> bool {
    all(|w| w.open.get(&vault).is_some_and(|open| open.verified == verified) && remove(w, vault))
}

/// Entry `id` at `revision` is still revealed under `unlock` by the same
/// reveal (`ticket`): a run typing it stops when its window ends or it is
/// hidden, even if revealed again meanwhile.
pub(crate) fn still_revealed(vault: VaultRef, unlock: u64, id: u64, revision: &str, ticket: u64) -> bool {
    open_window(vault, unlock, |w| {
        w.values
            .get(&id)
            .is_some_and(|s| s.revision == revision && s.ticket == ticket)
    })
    .unwrap_or(false)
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

/// A revealed top entry as read: the seconds left in its window, and which
/// reveal it is (for [`still_revealed`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TopRead {
    pub left: u64,
    pub ticket: u64,
}

/// The revealed record of entry `id` at `revision` under the vault's
/// current unlock. The caller holds the keyring's lock on that unlock
/// while it uses it.
pub(crate) fn revealed(vault: VaultRef, unlock: u64, id: u64, revision: &str) -> Option<(SoftRecord, TopRead)> {
    open_window(vault, unlock, |w| {
        let left = w.until.saturating_duration_since(Instant::now()).as_secs();
        w.values
            .get(&id)
            .filter(|s| s.revision == revision)
            .map(|s| (s.record.clone(), TopRead { left, ticket: s.ticket }))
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
    // The server's window started no earlier than this.
    let asked = Instant::now();
    let (window, date) = call_dated::<RevealWindow, _>(
        &vaults,
        generation,
        Method::POST,
        reveal_path(vault, "reveal/verify"),
        &body,
    )
    .await
    .map_err(CommandError::from)?;
    let ends = unix_seconds(&window.window_expires_at);
    let until = window_until(asked, Instant::now(), state.top_window_seconds.into(), ends, date)
        .ok_or_else(|| self::code("E_REVEAL_WINDOW_CLOSED"))?;
    // Still the unlock the code was entered under: a lock meanwhile ends it.
    if !open_until(vault, unlock, until, || vaults.keyring.unlocked_at(vault, unlock)) {
        return Err(locked());
    }
    Ok(WindowView {
        seconds: until
            .saturating_duration_since(Instant::now())
            .as_millis()
            .div_ceil(1000) as u64,
    })
}

/// When a window just opened ends here, never after the server's; `None`
/// when it has (nearly) ended already, or is over by `now` (a slow answer
/// used it all up).
///
/// Everything counts from `asked`, before the code was sent: the server
/// opened its window after that, and its time then was before its answer's
/// `Date` (`date`, whole seconds, so up to one more). The time left is the
/// server's end (`ends`) less that `Date` and the second, on the server's
/// own clock (this computer's never enters it), capped by the vault's
/// setting as cached, less [`MARGIN`]. Without a readable end or `Date`
/// (not UTC, a proxy dropped the header), the shortest window the server
/// allows ([`SHORTEST`]) stands in: the cached setting may be older than a
/// shorter one set since.
fn window_until(
    asked: Instant,
    now: Instant,
    setting_secs: u64,
    ends: Option<u64>,
    date: Option<u64>,
) -> Option<Instant> {
    let left = match (ends, date) {
        (Some(ends), Some(date)) => Duration::from_secs(ends.checked_sub(date)?.checked_sub(1)?),
        _ => SHORTEST,
    };
    let length = left
        .min(Duration::from_secs(setting_secs))
        .checked_sub(MARGIN)
        .filter(|d| !d.is_zero())?;
    Some(asked + length).filter(|until| *until > now)
}

/// Open the window of `vault` under `unlock` until `until`, if `unlock` is
/// still the vault's (`current`, asked under the store's lock: a lock or
/// another unlock either came first and nothing opens, or comes after and
/// its keyring hook, [`clear_from`], closes this window). A second code
/// while one is open: the same window, its end set anew. One that has ended (the
/// sweeper not yet run) or belongs to another unlock starts over, and what
/// it revealed goes: the sweeper tells the webview.
fn open_until(vault: VaultRef, unlock: u64, until: Instant, current: impl FnOnce() -> bool) -> bool {
    all(|w| {
        if !current() {
            return false;
        }
        match w.open.get_mut(&vault) {
            // Set, not extended: the server's latest answer is its window
            // now (a setting shortened since ends it sooner).
            Some(open) if open.unlock == unlock && open.until > Instant::now() => {
                open.until = until;
                open.verified = ticket();
            }
            _ => {
                let old = w.open.insert(
                    vault,
                    Window {
                        id: NEXT_WINDOW.fetch_add(1, Ordering::Relaxed),
                        unlock,
                        until,
                        verified: ticket(),
                        values: HashMap::new(),
                        hidden: HashMap::new(),
                    },
                );
                if old.is_some_and(|old| !old.values.is_empty()) {
                    w.changed.push(vault);
                }
            }
        }
        true
    })
}

/// Seconds since the Unix epoch of an ISO 8601 UTC time as the server
/// writes it (`2026-12-08T10:03:00Z`, or `+00:00`; fractions ignored).
fn unix_seconds(iso: &str) -> Option<u64> {
    let utc = iso.ends_with('Z') || iso.ends_with("+00:00");
    let b = iso.as_bytes();
    if !utc || b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |from: usize, to: usize| iso.get(from..to)?.parse::<i64>().ok();
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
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
    // The window this reveal runs in (what it releases is kept only there),
    // and its ticket (a Hide after this point drops it).
    let (opened, verified, began) =
        open_window(vault, unlock, |w| (w.id, w.verified, ticket())).ok_or_else(|| code("E_REVEAL_WINDOW_CLOSED"))?;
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
            close(vault, verified);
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
    let shown = Shown {
        revision,
        record,
        ticket: began,
    };
    if keep(vault, unlock, opened, id, shown, || {
        vaults.keyring.unlocked_at(vault, unlock)
    }) {
        Ok(())
    } else {
        Err(code("E_REVEAL_WINDOW_CLOSED"))
    }
}

/// Keep what a reveal opened, only in the window it was released in
/// (`opened`), if its entry wasn't hidden since the reveal began (its
/// ticket), and under this same unlock (`current`, asked under the store's
/// lock, as when a window opens). False: dropped. True: the entry is
/// revealed (by this reveal, or a newer one that landed first).
fn keep(vault: VaultRef, unlock: u64, opened: u64, id: u64, shown: Shown, current: impl FnOnce() -> bool) -> bool {
    open_window(vault, unlock, |w| {
        let hidden_since = w.hidden.get(&id).is_some_and(|&at| at > shown.ticket);
        let same = w.id == opened && !hidden_since && current();
        // Two reveals of one entry at once: the later one stays, whichever
        // answer lands last (a run typing it goes on).
        let newer = w.values.get(&id).is_some_and(|s| s.ticket > shown.ticket);
        if same && !newer {
            w.values.insert(id, shown);
        }
        same
    })
    .unwrap_or(false)
}

/// Drop what auto-type typed (plan Q12: reveal, type, zero): entry `id`'s
/// values if they are still those of the reveal it typed (`ticket`), and
/// any reveal of it begun before that one. A newer reveal of it, already
/// kept or on its way, stays.
pub(crate) fn typed(vault: VaultRef, id: u64, ticket: u64) {
    all(|w| {
        let Some(open) = w.open.get_mut(&vault) else {
            return;
        };
        if open.values.get(&id).is_some_and(|s| s.ticket == ticket) {
            open.values.remove(&id);
            let at = open.hidden.entry(id).or_default();
            *at = (*at).max(ticket);
            w.changed.push(vault);
        }
    });
}

/// Hide entry `id`: drop what was revealed of it, and a reveal of it still
/// on its way. The window stays open.
fn forget(vault: VaultRef, id: u64) {
    all(|w| {
        let Some(open) = w.open.get_mut(&vault) else {
            return;
        };
        open.hidden.insert(id, ticket());
        if open.values.remove(&id).is_some() {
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

    fn shown(ticket: u64) -> Shown {
        Shown {
            revision: "r9".into(),
            record: record(),
            ticket,
        }
    }

    fn opened(vault: VaultRef, unlock: u64, for_: Duration) {
        windows(|all| {
            all.insert(
                vault,
                Window {
                    id: NEXT_WINDOW.fetch_add(1, Ordering::Relaxed),
                    unlock,
                    until: Instant::now() + for_,
                    verified: ticket(),
                    values: [(9, shown(1))].into(),
                    hidden: HashMap::new(),
                },
            )
        });
    }

    #[test]
    fn a_revealed_value_is_read_only_under_its_unlock_revision_and_window() {
        let vault = VaultRef::private(101);
        opened(vault, 3, Duration::from_secs(60));
        let (record, read) = revealed(vault, 3, 9, "r9").unwrap();
        assert_eq!(record.fields["password"].expose(), "pw");
        assert!((58..=60).contains(&read.left));
        assert_eq!(read.ticket, 1);
        assert!(revealed(vault, 3, 9, "r8").is_none(), "another revision");
        assert!(revealed(vault, 3, 8, "r9").is_none(), "another entry");
        // Asked under another unlock: nothing, and a stale unlock id never
        // ends the window (the keyring's change does, `clear_from`).
        assert!(revealed(vault, 4, 9, "r9").is_none());
        assert!(revealed(vault, 3, 9, "r9").is_some());
        // So does its time running out.
        opened(vault, 3, Duration::ZERO);
        assert!(revealed(vault, 3, 9, "r9").is_none());
        assert!(windows(|all| !all.contains_key(&vault)));
    }

    #[test]
    fn a_window_never_outlasts_the_servers() {
        let asked = Instant::now();
        let secs = |until: Option<Instant>| until.map(|u| u.duration_since(asked).as_secs());
        // The server answered at 1000 on its clock, its window ending at
        // 1180: 179 s from before the code was sent, less the margin.
        assert_eq!(
            secs(window_until(asked, asked, 180, Some(1_180), Some(1_000))),
            Some(176)
        );
        assert_eq!(
            secs(window_until(asked, asked, 40, Some(1_180), Some(1_000))),
            Some(37),
            "the setting is sooner"
        );
        // A setting cut from 900 to 30 since the last sync: the server's
        // end decides, on its own clock.
        assert_eq!(
            secs(window_until(asked, asked, 900, Some(1_030), Some(1_000))),
            Some(26)
        );
        // Over, or too close to it: nothing opens.
        assert_eq!(
            secs(window_until(asked, asked, 180, Some(1_000), Some(1_000))),
            None,
            "ended"
        );
        assert_eq!(
            secs(window_until(asked, asked, 180, Some(900), Some(1_000))),
            None,
            "past"
        );
        assert_eq!(
            secs(window_until(asked, asked, 180, Some(1_004), Some(1_000))),
            None,
            "within the margin"
        );
        // No readable end or no Date: the shortest window the server allows.
        assert_eq!(
            secs(window_until(asked, asked, 900, None, Some(1_000))),
            Some(27),
            "unreadable end"
        );
        assert_eq!(
            secs(window_until(asked, asked, 900, Some(1_900), None)),
            Some(27),
            "no Date"
        );
        assert_eq!(
            secs(window_until(asked, asked, 2, Some(1_060), Some(1_000))),
            None,
            "below the margin"
        );
        // A slow answer: by the time it came, the window was over here.
        let late = asked + Duration::from_secs(30);
        assert_eq!(
            secs(window_until(asked, late, 180, Some(1_030), Some(1_000))),
            None,
            "used up"
        );
        assert_eq!(
            secs(window_until(asked, late, 180, Some(1_180), Some(1_000))),
            Some(176)
        );
    }

    #[test]
    fn a_new_code_resets_an_open_window_and_replaces_an_ended_one() {
        let vault = VaultRef::private(103);
        opened(vault, 7, Duration::from_secs(60));
        let first = open_window(vault, 7, |w| w.id).unwrap();
        assert!(open_until(vault, 7, Instant::now() + Duration::from_secs(120), || true));
        let (_, read) = revealed(vault, 7, 9, "r9").expect("extended, values kept");
        assert!((118..=120).contains(&read.left));
        assert_eq!(open_window(vault, 7, |w| w.id), Some(first), "the same window");
        assert!(all(|w| !w.changed.contains(&vault)));

        // Ended, the sweeper not yet run: a new window, without the values.
        // A reveal released in the old one is not kept in it (another id).
        opened(vault, 7, Duration::ZERO);
        let ended = all(|w| w.open[&vault].id);
        assert!(open_until(vault, 7, Instant::now() + Duration::from_secs(60), || true));
        assert!(open_window(vault, 7, |w| w.id != ended).unwrap());
        assert!(revealed(vault, 7, 9, "r9").is_none());
        assert!(all(|w| w.changed.contains(&vault)), "the webview hears it");

        // A value released in the ended window is not kept in this one,
        // nor under an unlock that ended meanwhile.
        assert!(!keep(vault, 7, ended, 9, shown(ticket()), || true));
        let now_open = open_window(vault, 7, |w| w.id).unwrap();
        assert!(!keep(vault, 7, now_open, 9, shown(ticket()), || false));
        assert!(revealed(vault, 7, 9, "r9").is_none());
        assert!(keep(vault, 7, now_open, 9, shown(ticket()), || true));
        assert!(revealed(vault, 7, 9, "r9").is_some());

        // A lock that came first: nothing opens.
        let locked = VaultRef::private(108);
        assert!(!open_until(locked, 7, Instant::now() + Duration::from_secs(60), || {
            false
        }));
        assert!(open_window(locked, 7, |_| ()).is_none());

        // Another unlock's window starts over too.
        let other = VaultRef::private(104);
        opened(other, 1, Duration::from_secs(60));
        assert!(open_until(other, 2, Instant::now() + Duration::from_secs(60), || true));
        assert!(revealed(other, 2, 9, "r9").is_none());
        assert!(open_window(other, 2, |_| ()).is_some());
    }

    #[test]
    fn a_reveal_still_on_its_way_when_hidden_is_dropped() {
        let vault = VaultRef::private(109);
        opened(vault, 4, Duration::from_secs(60));
        // Hidden before a reveal began: that reveal is kept (below).
        forget(vault, 9);
        // A reveal began (its window and ticket taken), then Hide, then the
        // server's answer: not kept.
        let (window, began) = open_window(vault, 4, |w| (w.id, ticket())).unwrap();
        forget(vault, 9);
        assert!(!keep(vault, 4, window, 9, shown(began), || true));
        assert!(revealed(vault, 4, 9, "r9").is_none());
        // One begun after the Hide is kept; another entry's Hide doesn't
        // touch it.
        let (window, began) = open_window(vault, 4, |w| (w.id, ticket())).unwrap();
        forget(vault, 8);
        assert!(keep(vault, 4, window, 9, shown(began), || true));
        assert!(revealed(vault, 4, 9, "r9").is_some());
    }

    #[test]
    fn the_servers_window_end_is_read_as_utc() {
        assert_eq!(unix_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_seconds("2026-12-08T10:03:00Z"), Some(1_796_724_180));
        assert_eq!(unix_seconds("2026-12-08T10:03:00+00:00"), Some(1_796_724_180));
        assert_eq!(unix_seconds("2024-02-29T23:59:59.123Z"), Some(1_709_251_199));
        assert_eq!(unix_seconds("2026-12-08T10:03:00+01:00"), None, "not UTC");
        assert_eq!(unix_seconds("garbage"), None);
    }

    #[test]
    fn a_window_the_server_closed_tells_the_webview_and_stops_typing() {
        let vault = VaultRef::private(105);
        opened(vault, 2, Duration::from_secs(60));
        assert!(still_revealed(vault, 2, 9, "r9", 1));
        assert!(!still_revealed(vault, 2, 9, "r8", 1), "another revision");
        assert!(!still_revealed(vault, 3, 9, "r9", 1), "another unlock");
        assert!(!still_revealed(vault, 2, 9, "r9", 2), "another reveal");
        // Refused for a request sent before a code renewed it: it stays.
        let sent = open_window(vault, 2, |w| w.verified).unwrap();
        assert!(open_until(vault, 2, Instant::now() + Duration::from_secs(60), || true));
        assert!(!close(vault, sent));
        assert!(still_revealed(vault, 2, 9, "r9", 1));
        let sent = open_window(vault, 2, |w| w.verified).unwrap();
        assert!(close(vault, sent));
        assert!(!still_revealed(vault, 2, 9, "r9", 1));
        assert!(all(|w| w.changed.contains(&vault)), "the webview hears it");

        // Hidden while it types: the run stops.
        let hidden = VaultRef::private(106);
        opened(hidden, 2, Duration::from_secs(60));
        forget(hidden, 9);
        assert!(!still_revealed(hidden, 2, 9, "r9", 1));
        // Hidden and revealed again before the next key: still stops (the
        // run types what the first reveal opened, not the second).
        let again = open_window(hidden, 2, |w| w.id).unwrap();
        let (older, newer) = (ticket(), ticket());
        assert!(keep(hidden, 2, again, 9, shown(newer), || true));
        assert!(revealed(hidden, 2, 9, "r9").is_some());
        assert!(!still_revealed(hidden, 2, 9, "r9", 1));
        // An older reveal's answer landing last doesn't replace it.
        assert!(keep(hidden, 2, again, 9, shown(older), || true));
        assert!(still_revealed(hidden, 2, 9, "r9", newer));

        // Over before the sweeper ran: dropped on the next look, and said.
        let over = VaultRef::private(107);
        opened(over, 2, Duration::ZERO);
        assert!(!still_revealed(over, 2, 9, "r9", 1));
        assert!(all(|w| w.changed.contains(&over)));
    }

    #[test]
    fn a_lock_closes_the_window_and_a_typed_entry_is_forgotten() {
        let vault = VaultRef::private(102);
        opened(vault, 5, Duration::from_secs(60));
        assert!(!clear_from(vault, |unlock| unlock == 5), "still unlocked");
        // Typed under another reveal: what is there now stays.
        typed(vault, 9, 2);
        assert!(revealed(vault, 5, 9, "r9").is_some());
        typed(vault, 9, 1);
        assert!(revealed(vault, 5, 9, "r9").is_none());
        // A reveal begun before the typed one, landing after: not kept.
        // One begun after it is.
        let window = open_window(vault, 5, |w| w.id).unwrap();
        assert!(!keep(vault, 5, window, 9, shown(0), || true));
        assert!(revealed(vault, 5, 9, "r9").is_none());
        assert!(keep(vault, 5, window, 9, shown(ticket()), || true));
        assert!(all(|w| w.changed.contains(&vault)), "the webview hears it");
        assert!(open_window(vault, 5, |_| ()).is_some(), "the window stays");
        assert!(clear_from(vault, |_| false));
        assert!(open_window(vault, 5, |_| ()).is_none());
    }
}
