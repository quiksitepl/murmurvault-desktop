//! The device session: one Sanctum token per device, in the OS store,
//! mirrored in the API client for request headers. Mirrors the mobile app's
//! `session.ts`:
//!
//! * signed-in state survives offline launches; `GET me` refreshes it when
//!   the server is reachable;
//! * 401 on an authenticated call ends the session and wipes every piece of
//!   account data on this device (token revoked on the web, password
//!   changed);
//! * 423 `account_pending_deletion` freezes the UI with a link to the web;
//! * 426 `upgrade_required` blocks the UI until the app is updated;
//! * a wipe writes a marker first and removes it only after every wiper
//!   succeeded, so a wipe that dies half-way is finished on the next launch,
//!   and no new sign-in is accepted while one is pending.
//!
//! Every credential transition (sign-in commit, session end + wipe) runs
//! under one lock and bumps the session **generation**. Work that started
//! under an older generation (a request sent with the previous token, a sync
//! in flight) is ignored: its 401/423 can't end or flag a newer session, its
//! profile can't land on a newer account, and its cache writes go through
//! [`Session::with_generation`], which runs them under the same lock.

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::error::{ApiError, ErrorCode, Result};
use crate::http::{ApiClient, Bearer};
use crate::loopback::{Callback, Listener, Pages};
use crate::token_store::TokenStore;
use crate::types::{ActivityPage, IssueTokenBody, IssuedToken, Me};
use crate::{env, pkce};

/// How long the app waits for the browser to come back. The person may
/// have to sign in on the web first (password, 2FA, passkey).
pub const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    SignedOut,
    SignedIn,
}

/// Why the last session ended, for a one-line notice on the sign-in screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SignedOutReason {
    /// The server answered 401: the token was revoked or deleted.
    Revoked,
    /// Explicit sign-out while the server could not be reached: the token
    /// may still be live; the person should revoke the device on the web.
    RemoteRevokeFailed,
    /// The OS credential store could not be read at launch. Nothing was
    /// deleted; signing in reads it again first.
    TokenStoreUnavailable,
}

/// What the UI sees. Never contains the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Grows with every published change; the UI ignores a status older
    /// than the one it shows (events and command results can cross).
    pub revision: u64,
    pub state: State,
    pub me: Option<Me>,
    /// 423: the account is scheduled for deletion on the web (ISO date).
    pub frozen_until: Option<String>,
    /// 426: this version is below the server minimum.
    pub upgrade_required: bool,
    pub signed_out_reason: Option<SignedOutReason>,
    /// The server host this build talks to.
    pub server: String,
    pub signing_in: bool,
    /// The last wipe did not finish (some local data could not be deleted).
    /// It is retried on the next launch and before the next sign-in.
    pub wipe_pending: bool,
}

type Wiper = Box<dyn Fn() -> std::result::Result<(), ()> + Send + Sync>;
type OnChange = Box<dyn Fn(&Status) + Send + Sync>;

/// Device-scoped files next to the credential, outside every wiped store:
///
/// - the **wipe marker** (present = a wipe is unfinished);
/// - optionally the **token record**: the fingerprint of the token this
///   installation stored. A token without a matching record was left by
///   another installation (Windows app reset, macOS reinstall: the
///   keychain or Credential Manager outlives the app's data) and is wiped
///   instead of restored;
/// - optionally the **revoke flag**: a sign-out whose server revoke isn't
///   confirmed yet, so the warning survives a quit;
/// - optionally the **restrictions**: a freeze (423) recorded for the
///   stored token, and the app version a 426 refused, so a restart (offline
///   included) keeps vault access shut until they are lifted (the profile
///   loads again; an update, or a sign-in the server accepts).
///
/// Every write is durable (file and directory entry synced) before it
/// counts.
pub struct WipeMarker {
    path: PathBuf,
    record: Option<PathBuf>,
    revoke: Option<PathBuf>,
    freeze: Option<PathBuf>,
    upgrade: Option<PathBuf>,
}

impl WipeMarker {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            record: None,
            revoke: None,
            freeze: None,
            upgrade: None,
        }
    }

    /// Bind stored tokens to this installation (see the type docs).
    pub fn with_token_record(mut self, path: PathBuf) -> Self {
        self.record = Some(path);
        self
    }

    /// Persist unconfirmed revokes (see the type docs).
    pub fn with_revoke_flag(mut self, path: PathBuf) -> Self {
        self.revoke = Some(path);
        self
    }

    /// Persist freezes and refused versions (see the type docs).
    pub fn with_restrictions(mut self, freeze: PathBuf, upgrade: PathBuf) -> Self {
        self.freeze = Some(freeze);
        self.upgrade = Some(upgrade);
        self
    }

    fn set(&self) -> std::io::Result<()> {
        durable_write(&self.path, b"1")
    }
    fn clear(&self) -> std::io::Result<()> {
        durable_remove(&self.path)
    }
    /// An unreadable marker counts as set: it blocks rather than skips.
    fn is_set(&self) -> bool {
        self.path.try_exists().unwrap_or(true)
    }

    /// Whether `token` is the one this installation stored. Always true
    /// without a record file configured. Err when the record can't be read.
    fn owns(&self, token: &Bearer) -> std::io::Result<bool> {
        let Some(path) = &self.record else {
            return Ok(true);
        };
        match std::fs::read(path) {
            Ok(bytes) => Ok(bytes == token.fingerprint().as_bytes()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn set_record(&self, token: &Bearer) -> std::io::Result<()> {
        match &self.record {
            Some(path) => durable_write(path, token.fingerprint().as_bytes()),
            None => Ok(()),
        }
    }
    fn clear_record(&self) -> std::io::Result<()> {
        self.record.as_deref().map_or(Ok(()), durable_remove)
    }

    /// Names the token whose revoke is unconfirmed (its fingerprint).
    fn set_revoke_pending(&self, token: &Bearer) -> std::io::Result<()> {
        self.revoke
            .as_deref()
            .map_or(Ok(()), |p| durable_write(p, token.fingerprint().as_bytes()))
    }
    /// The revoke of `token` is confirmed: clear the flag if it is still
    /// about that token (a later sign-out may have replaced it).
    fn clear_revoke_pending_for(&self, token: &Bearer) -> std::io::Result<()> {
        let Some(path) = self.revoke.as_deref() else {
            return Ok(());
        };
        match std::fs::read(path) {
            Ok(bytes) if bytes == token.fingerprint().as_bytes() => durable_remove(path),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
    fn clear_revoke_pending(&self) -> std::io::Result<()> {
        self.revoke.as_deref().map_or(Ok(()), durable_remove)
    }
    fn revoke_pending(&self) -> bool {
        self.revoke.as_deref().is_some_and(|p| p.try_exists().unwrap_or(false))
    }

    /// The account of `token` is frozen until `until` (423).
    fn set_frozen(&self, token: &Bearer, until: &str) -> std::io::Result<()> {
        self.freeze.as_deref().map_or(Ok(()), |p| {
            durable_replace(p, format!("{}\n{until}", token.fingerprint()).as_bytes())
        })
    }
    /// The freeze recorded for `token`, if any. A freeze recorded for
    /// another token (an earlier session) doesn't count. Err when the file
    /// can't be read: the caller counts that as frozen.
    fn frozen(&self, token: &Bearer) -> std::io::Result<Option<String>> {
        let Some(path) = &self.freeze else {
            return Ok(None);
        };
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(text
                .split_once('\n')
                .filter(|(fingerprint, _)| *fingerprint == token.fingerprint())
                .map(|(_, until)| until.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn clear_frozen(&self) -> std::io::Result<()> {
        self.freeze.as_deref().map_or(Ok(()), durable_remove)
    }

    /// The server refused app `version` (426).
    fn set_upgrade_required(&self, version: &str) -> std::io::Result<()> {
        self.upgrade
            .as_deref()
            .map_or(Ok(()), |p| durable_replace(p, version.as_bytes()))
    }
    /// Whether the server refused this very `version`: an update clears it
    /// by being another version. Err when the file can't be read: the
    /// caller counts that as refused.
    fn upgrade_required(&self, version: &str) -> std::io::Result<bool> {
        let Some(path) = &self.upgrade else {
            return Ok(false);
        };
        match std::fs::read(path) {
            Ok(bytes) => Ok(bytes == version.as_bytes()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn clear_upgrade_required(&self) -> std::io::Result<()> {
        self.upgrade.as_deref().map_or(Ok(()), durable_remove)
    }
}

/// Write `bytes` to `path` and sync the file and its directory entry.
fn durable_write(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_dir_checked(path)
}

/// Replace `path` with `bytes` in one step: a crash leaves the old file or
/// the new one, never a torn one. Written beside it, synced, renamed over
/// it, and the directory entry synced.
fn durable_replace(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    durable_write(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // Not durable until the directory entry is: an error here counts.
    sync_dir_checked(path)
}

/// Remove `path` (gone already is fine) and sync its directory entry.
fn durable_remove(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    sync_dir_checked(path)
}

/// Flush the directory holding `path`, so a created, renamed or removed
/// entry survives power loss: until then the write doesn't count, so the
/// Unix fsync's error is returned. Windows: a directory handle (backup
/// semantics) flushed with FlushFileBuffers, best effort (not every volume
/// flushes a directory handle), reported as success.
fn sync_dir_checked(path: &std::path::Path) -> std::io::Result<()> {
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        if let Ok(d) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Ok(())
    }
}

struct Inner {
    status: Status,
    generation: u64,
    /// The device token of the current session; handed out only together
    /// with `generation` (see [`Session::authorized`]).
    bearer: Option<Bearer>,
    /// The OS store failed to read at launch: signed out, nothing wiped,
    /// read again before the next sign-in.
    store_unreadable: bool,
    /// Bumped by every recorded 423: a `GET me` that started before the
    /// latest one can't lift the freeze.
    freezes: u64,
}

impl Inner {
    /// The status to emit: every published change gets a new revision, so
    /// the UI can drop a snapshot that arrives after a newer one.
    fn publish(&mut self) -> Status {
        self.status.revision += 1;
        self.status.clone()
    }
}

/// A registered sign-in attempt: its id, the generation it started at, and
/// the handle that cancels it.
struct Attempt {
    id: u64,
    generation: u64,
    cancel: oneshot::Sender<()>,
}

pub struct Session {
    api: Arc<ApiClient>,
    store: Box<dyn TokenStore>,
    marker: WipeMarker,
    wipers: Mutex<Vec<(&'static str, Wiper)>>,
    inner: Mutex<Inner>,
    on_change: Mutex<Option<OnChange>>,
    /// The running sign-in attempt. Lock order: `sign_in` before `inner`.
    sign_in: Mutex<Option<Attempt>>,
    attempt: AtomicU64,
}

/// What [`Session::begin_sign_in`] decided.
enum Begin {
    /// Already signed in.
    SignedIn(Status),
    /// The stored token became readable again: signed in without a browser.
    Restored,
    Started(u64, oneshot::Receiver<()>),
}

impl Session {
    pub fn new(api: Arc<ApiClient>, store: Box<dyn TokenStore>, marker: WipeMarker) -> Self {
        let server = api.env().host().to_string();
        Self {
            api,
            store,
            marker,
            wipers: Mutex::new(Vec::new()),
            inner: Mutex::new(Inner {
                status: Status {
                    revision: 0,
                    state: State::SignedOut,
                    me: None,
                    frozen_until: None,
                    upgrade_required: false,
                    signed_out_reason: None,
                    server,
                    signing_in: false,
                    wipe_pending: false,
                },
                generation: 0,
                bearer: None,
                store_unreadable: false,
                freezes: 0,
            }),
            on_change: Mutex::new(None),
            sign_in: Mutex::new(None),
            attempt: AtomicU64::new(0),
        }
    }

    pub fn api(&self) -> &Arc<ApiClient> {
        &self.api
    }

    /// Called with the new status after every change (the shell emits it to
    /// the webview). Never called with a lock held, so two emits can arrive
    /// out of order: [`Status::revision`] orders them.
    pub fn set_on_change(&self, f: impl Fn(&Status) + Send + Sync + 'static) {
        if let Ok(mut slot) = self.on_change.lock() {
            *slot = Some(Box::new(f));
        }
    }

    /// Register account data to delete on sign-out / 401 (the token itself
    /// is always deleted first). Wipers run under the session lock and must
    /// not call back into the session.
    pub fn add_wiper(
        &self,
        name: &'static str,
        wiper: impl Fn() -> std::result::Result<(), ()> + Send + Sync + 'static,
    ) {
        if let Ok(mut w) = self.wipers.lock() {
            w.push((name, Box::new(wiper)));
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn attempt_slot(&self) -> MutexGuard<'_, Option<Attempt>> {
        self.sign_in.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Changes on every sign-in and every session end. Capture it before
    /// slow work; see [`Session::with_generation`].
    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// The current session's generation and token, read together. `None`
    /// when signed out.
    pub fn credential(&self) -> Option<(u64, Bearer)> {
        let inner = self.lock();
        match (&inner.bearer, inner.status.state) {
            (Some(b), State::SignedIn) => Some((inner.generation, b.clone())),
            _ => None,
        }
    }

    /// Run `write` only if the session is still at `generation` and signed
    /// in, under the session lock (so no wipe can interleave). Returns
    /// `None` when the result was dropped.
    pub fn with_generation<T>(&self, generation: u64, write: impl FnOnce() -> T) -> Option<T> {
        let inner = self.lock();
        (inner.generation == generation && inner.status.state == State::SignedIn).then(write)
    }

    /// [`Session::with_generation`] for access to decrypted vault data:
    /// also refused while the account is frozen (423, pending deletion) or
    /// this app version must be updated (426). Those flags are set under
    /// the same lock, so nothing reads or unlocks after either lands.
    pub fn with_access<T>(&self, generation: u64, f: impl FnOnce() -> T) -> Option<T> {
        let inner = self.lock();
        let open = inner.generation == generation
            && inner.status.state == State::SignedIn
            && inner.status.frozen_until.is_none()
            && !inner.status.upgrade_required;
        open.then(f)
    }

    pub fn status(&self) -> Status {
        self.lock().status.clone()
    }

    /// The signed-in session's generation and its account's id, read
    /// together. `None` when signed out (or the profile isn't known yet).
    pub fn signed_in_account(&self) -> Option<(u64, u64)> {
        let inner = self.lock();
        match (&inner.status.me, inner.status.state) {
            (Some(me), State::SignedIn) => Some((inner.generation, me.id)),
            _ => None,
        }
    }

    pub fn is_signed_in(&self) -> bool {
        self.status().state == State::SignedIn
    }

    fn emit(&self, status: Option<Status>) {
        if let Some(status) = status {
            if let Ok(cb) = self.on_change.lock() {
                if let Some(cb) = cb.as_ref() {
                    cb(&status);
                }
            }
        }
    }

    /// Launch: finish an interrupted wipe, then load the token. Offline
    /// launches stay signed in; call [`Session::refresh_me`] afterwards. A
    /// store that can't be read leaves the session signed out without
    /// deleting anything (it may be a passing keychain error); the read is
    /// retried before the next sign-in.
    pub fn boot(&self) -> Status {
        let status = {
            let mut inner = self.lock();
            let mut wipe_ok = true;
            if self.marker.is_set() || inner.status.wipe_pending {
                wipe_ok = self.wipe_local().is_ok();
            }
            let mut unreadable = false;
            let token = if !wipe_ok {
                None
            } else {
                match self.store.load() {
                    Ok(t) => t.map(Bearer::new),
                    Err(_) => {
                        unreadable = true;
                        None
                    }
                }
            };
            let token = match token.as_ref().map(|t| self.marker.owns(t)) {
                Some(Ok(false)) => {
                    // Another installation's token (app reset/reinstall):
                    // never restore it, and clear what it left.
                    wipe_ok = self.wipe_local().is_ok();
                    None
                }
                Some(Err(_)) => {
                    unreadable = true;
                    None
                }
                _ => token,
            };
            let signed_in = token.is_some();
            // Restrictions the server set before this launch stand until it
            // lifts them, offline included: restored before anything can
            // unlock. A file that can't be read counts as a restriction.
            let frozen_until = token.as_ref().and_then(|t| self.saved_freeze(t));
            let upgrade_required = self.saved_upgrade_required();
            inner.bearer = token;
            inner.store_unreadable = unreadable;
            inner.generation += 1;
            let s = &mut inner.status;
            s.state = if signed_in { State::SignedIn } else { State::SignedOut };
            s.frozen_until = frozen_until;
            s.upgrade_required |= upgrade_required;
            s.wipe_pending = !wipe_ok;
            if unreadable {
                s.signed_out_reason = Some(SignedOutReason::TokenStoreUnavailable);
            } else if !signed_in && self.marker.revoke_pending() {
                // A sign-out whose revoke was never confirmed (quit while
                // it was out, or it failed): keep saying so.
                s.signed_out_reason = Some(SignedOutReason::RemoteRevokeFailed);
            }
            inner.publish()
        };
        self.emit(Some(status.clone()));
        status
    }

    /// Send an authenticated call with the current session's token and
    /// apply the session rules to its error for that same session. Errors
    /// with `E_SIGNED_OUT` (no request) when signed out.
    pub async fn authorized<T, F, Fut>(&self, call: F) -> Result<T>
    where
        F: FnOnce(Bearer) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let (generation, bearer) = self.credential().ok_or(ApiError::new(ErrorCode::SignedOut))?;
        let result = call(bearer).await;
        if let Err(e) = &result {
            self.on_error(generation, e);
        }
        result
    }

    /// The session rules for an error answered to a request sent at
    /// `generation`.
    pub fn on_error(&self, generation: u64, e: &ApiError) {
        if e.status == 401 {
            // Any 401 to an authenticated call, whatever its body said.
            self.end_session(Some(generation), Some(SignedOutReason::Revoked));
            return;
        }
        match e.code {
            ErrorCode::AccountPendingDeletion => {
                let until = e.deletion_scheduled_at().map(str::to_string).unwrap_or_default();
                let changed = {
                    let mut inner = self.lock();
                    if inner.generation != generation {
                        return;
                    }
                    inner.freezes += 1;
                    // Kept for the next launch (see `WipeMarker`). If it
                    // can't be, this process still holds the freeze and the
                    // next launch must not restore the session offline.
                    if let Some(bearer) = &inner.bearer {
                        if self.marker.set_frozen(bearer, &until).is_err() {
                            self.forfeit_restore();
                        }
                    }
                    let before = inner.status.clone();
                    inner.status.frozen_until = Some(until);
                    (inner.status != before).then(|| inner.publish())
                };
                self.emit(changed);
            }
            // About this app version, not the account: applies to any session.
            ErrorCode::UpgradeRequired => self.note_upgrade_required(),
            _ => {}
        }
    }

    /// A 426: this version is refused, for this session and the next
    /// launches of the same version (an update is another version; a
    /// sign-in the server accepts lifts it).
    fn note_upgrade_required(&self) {
        let changed = {
            let mut inner = self.lock();
            // If it can't be written, this process still holds the flag
            // and the next launch must not restore the session offline.
            if self.marker.set_upgrade_required(self.api.env().app_version()).is_err() {
                self.forfeit_restore();
            }
            let before = inner.status.clone();
            inner.status.upgrade_required = true;
            (inner.status != before).then(|| inner.publish())
        };
        self.emit(changed);
    }

    /// The freeze saved for `token` (a file that can't be read counts as
    /// one, date unknown). Every restore of a stored token reads it under
    /// the session lock before `SignedIn` is published.
    fn saved_freeze(&self, token: &Bearer) -> Option<String> {
        self.marker.frozen(token).unwrap_or_else(|_| Some(String::new()))
    }

    /// Whether a 426 refused this very version (a file that can't be read
    /// counts as refused).
    fn saved_upgrade_required(&self) -> bool {
        self.marker
            .upgrade_required(self.api.env().app_version())
            .unwrap_or(true)
    }

    /// A restriction couldn't be kept on disk: the next launch must not
    /// restore this session (offline it would open the vaults the
    /// restriction shut). The token record goes, so a launch wipes the
    /// stored token instead of restoring it; if the record can't be
    /// removed, the stored token itself. This run keeps its session, with
    /// the restriction in memory. Caller holds the session lock.
    fn forfeit_restore(&self) {
        if self.marker.clear_record().is_err() {
            let _ = self.store.delete();
        }
    }

    pub async fn refresh_me(&self) -> Result<Me> {
        let (generation, bearer) = self.credential().ok_or(ApiError::new(ErrorCode::SignedOut))?;
        // Read before the request goes out: a 423 answered after this
        // point may be newer than our answer.
        let freezes = self.lock().freezes;
        let result = self.api.get_data::<Me>(&bearer, "me", &[]).await;
        match &result {
            Ok(me) => {
                let changed = {
                    let mut inner = self.lock();
                    if inner.generation != generation {
                        return result;
                    }
                    let before = inner.status.clone();
                    inner.status.me = Some(me.clone());
                    // Only lift a freeze no newer 423 confirmed meanwhile, on
                    // disk too. If the file can't be removed, keep the flag:
                    // the next launch would bring it back anyway.
                    if inner.freezes == freezes && self.marker.clear_frozen().is_ok() {
                        inner.status.frozen_until = None;
                    }
                    (inner.status != before).then(|| inner.publish())
                };
                self.emit(changed);
            }
            Err(e) => self.on_error(generation, e),
        }
        result
    }

    /// Store `locale` as the account language (`PUT me/locale`), so the
    /// server's emails (reveal codes, security notices) follow the app. The
    /// answer's account replaces the session's. Sent only in the session
    /// `generation` (another one answers `SignedOut`).
    pub async fn update_locale(&self, generation: u64, locale: &str) -> Result<Me> {
        #[derive(Serialize)]
        struct Body<'a> {
            locale: &'a str,
        }
        let (now, bearer) = self.credential().ok_or(ApiError::new(ErrorCode::SignedOut))?;
        if now != generation {
            return Err(ApiError::new(ErrorCode::SignedOut));
        }
        let result = self
            .api
            .send_data::<Me, _>(&bearer, reqwest::Method::PUT, "me/locale", &Body { locale })
            .await;
        match &result {
            Ok(me) => {
                let changed = {
                    let mut inner = self.lock();
                    if inner.generation != generation {
                        return result;
                    }
                    let before = inner.status.clone();
                    inner.status.me = Some(me.clone());
                    (inner.status != before).then(|| inner.publish())
                };
                self.emit(changed);
            }
            Err(e) => self.on_error(generation, e),
        }
        result
    }

    /// Page `page` (from 1) of the account's security activity, newest
    /// first, of the session `generation` only: another session's (signed
    /// out, or another account since) answers `SignedOut`, as does one that
    /// changed while the page was fetched.
    pub async fn security_activity(&self, generation: u64, page: u32) -> Result<ActivityPage> {
        let signed_out = || ApiError::new(ErrorCode::SignedOut);
        let (now, bearer) = self.credential().ok_or_else(signed_out)?;
        if now != generation {
            return Err(signed_out());
        }
        let page = page.max(1).to_string();
        let result = self
            .api
            .get::<ActivityPage>(&bearer, "security-activity", &[("page", page.as_str())])
            .await;
        drop(bearer);
        if let Err(e) = &result {
            self.on_error(generation, e);
        }
        if self.credential().map(|(g, _)| g) != Some(generation) {
            return Err(signed_out());
        }
        result
    }

    /// Browser sign-in (plan Q13). `open` launches the default browser on
    /// the authorize URL. Starting a new attempt cancels the previous one.
    /// Refused while a wipe of the previous account is unfinished.
    pub async fn sign_in(
        &self,
        pages: Pages,
        device_name: &str,
        open: impl FnOnce(&url::Url) -> std::result::Result<(), ()>,
    ) -> Result<Status> {
        let (id, cancel_rx) = match self.begin_sign_in()? {
            Begin::SignedIn(status) => return Ok(status),
            Begin::Restored => {
                // Same check as a launch: a revoked token or frozen account
                // shows up now, not at the next manual refresh.
                let _ = self.refresh_me().await;
                return Ok(self.status());
            }
            Begin::Started(id, rx) => (id, rx),
        };
        let result = self.run_sign_in(id, pages, device_name, open, cancel_rx).await;
        self.finish_attempt(id);
        if let Err(e) = &result {
            if e.code == ErrorCode::UpgradeRequired {
                self.note_upgrade_required();
            }
        }
        result.map(|_| self.status())
    }

    /// Under both locks: the signed-out check, the pending-wipe retry, the
    /// store re-read and the attempt registration happen as one step, so no
    /// other sign-in can commit in between.
    fn begin_sign_in(&self) -> Result<Begin> {
        let mut slot = self.attempt_slot();
        let mut inner = self.lock();
        if inner.status.state == State::SignedIn {
            return Ok(Begin::SignedIn(inner.status.clone()));
        }
        // A pending wipe comes first: nothing may restore or replace a
        // credential until the previous session's data is gone.
        // Same signed-out generation: a revoke still out from the sign-out
        // that left the wipe can still report its failure.
        if self.marker.is_set() || inner.status.wipe_pending {
            let ok = self.wipe_local().is_ok();
            inner.status.wipe_pending = !ok;
            if ok {
                inner.store_unreadable = false;
            }
            if !ok {
                let status = inner.publish();
                drop(inner);
                drop(slot);
                self.emit(Some(status));
                return Err(ApiError::new(ErrorCode::Wipe));
            }
        }
        if inner.store_unreadable {
            let loaded = self.store.load().map(|t| t.map(Bearer::new));
            let owned = match &loaded {
                Ok(Some(token)) => self
                    .marker
                    .owns(token)
                    .map_err(|_| ApiError::new(ErrorCode::TokenStore))?,
                _ => true,
            };
            if !owned {
                // Another installation's token: clear it, then sign in.
                let ok = self.wipe_local().is_ok();
                inner.status.wipe_pending = !ok;
                if !ok {
                    let status = inner.publish();
                    drop(inner);
                    drop(slot);
                    self.emit(Some(status));
                    return Err(ApiError::new(ErrorCode::Wipe));
                }
            }
            match loaded {
                Ok(Some(token)) if owned => {
                    // The keychain is back and still holds the session. Its
                    // restrictions come back with it, as at launch, before
                    // anything can unlock.
                    inner.store_unreadable = false;
                    inner.status.frozen_until = self.saved_freeze(&token);
                    inner.status.upgrade_required |= self.saved_upgrade_required();
                    inner.bearer = Some(token);
                    inner.generation += 1;
                    inner.status.state = State::SignedIn;
                    inner.status.signed_out_reason = None;
                    let status = inner.publish();
                    drop(inner);
                    drop(slot);
                    self.emit(Some(status.clone()));
                    return Ok(Begin::Restored);
                }
                Ok(_) => inner.store_unreadable = false,
                Err(_) => return Err(ApiError::new(ErrorCode::TokenStore)),
            }
        }
        let id = self.attempt.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel, cancel_rx) = oneshot::channel();
        if let Some(previous) = slot.replace(Attempt {
            id,
            generation: inner.generation,
            cancel,
        }) {
            let _ = previous.cancel.send(());
        }
        inner.status.signing_in = true;
        // The reason (e.g. a failed revoke) stays until a new session
        // commits: a cancelled or failed attempt must not hide it.
        let status = inner.publish();
        drop(inner);
        drop(slot);
        self.emit(Some(status));
        Ok(Begin::Started(id, cancel_rx))
    }

    /// Cancel a running sign-in (the person closed the dialog).
    pub fn cancel_sign_in(&self) {
        let status = {
            let mut slot = self.attempt_slot();
            let mut inner = self.lock();
            if let Some(attempt) = slot.take() {
                let _ = attempt.cancel.send(());
            }
            inner.status.signing_in.then(|| {
                inner.status.signing_in = false;
                inner.publish()
            })
        };
        self.emit(status);
    }

    /// Clear attempt `id` if it is still the current one, and the
    /// `signing_in` flag with it, in one step: a newer attempt that started
    /// meanwhile keeps both.
    fn finish_attempt(&self, id: u64) {
        let status = {
            let mut slot = self.attempt_slot();
            let mut inner = self.lock();
            if !slot.as_ref().is_some_and(|a| a.id == id) {
                return;
            }
            *slot = None;
            inner.status.signing_in.then(|| {
                inner.status.signing_in = false;
                inner.publish()
            })
        };
        self.emit(status);
    }

    fn is_current_attempt(&self, id: u64) -> bool {
        self.attempt_slot().as_ref().is_some_and(|a| a.id == id)
    }

    async fn run_sign_in(
        &self,
        id: u64,
        pages: Pages,
        device_name: &str,
        open: impl FnOnce(&url::Url) -> std::result::Result<(), ()>,
        cancel: oneshot::Receiver<()>,
    ) -> Result<()> {
        let listener = Listener::bind().await?;
        let verifier = pkce::new_verifier();
        let state = pkce::new_state();
        let mut url = self.api.env().web_url("/app/authorize");
        url.query_pairs_mut()
            .append_pair("code_challenge", &pkce::challenge_for(&verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("client", "desktop")
            .append_pair("port", &listener.port().to_string());
        open(&url).map_err(|_| ApiError::new(ErrorCode::AuthBrowser))?;

        let callback = tokio::select! {
            cb = tokio::time::timeout(SIGN_IN_TIMEOUT, listener.wait(state, pages)) => {
                cb.map_err(|_| ApiError::new(ErrorCode::AuthTimeout))?
            }
            _ = cancel => return Err(ApiError::new(ErrorCode::AuthCancelled)),
        };
        let code: Zeroizing<String> = match callback {
            Callback::Code(code) => code,
            Callback::Denied => return Err(ApiError::new(ErrorCode::AuthDenied)),
            Callback::Failed => return Err(ApiError::new(ErrorCode::AuthBrowser)),
        };
        if !self.is_current_attempt(id) {
            return Err(ApiError::new(ErrorCode::AuthCancelled));
        }

        let issued: IssuedToken = self
            .api
            .post_anonymous_data(
                "auth/token",
                &IssueTokenBody {
                    code: &code,
                    code_verifier: &verifier,
                    device_name,
                    platform: env::platform(),
                },
            )
            .await?;
        let bearer = Bearer::new(issued.token);

        // Commit: attempt lock, then session lock. The attempt must still be
        // current and the session exactly where the attempt found it (signed
        // out, same generation, no wipe pending). Data an earlier session
        // left behind is cleared first, then the token, generation and
        // status change together.
        let committed = {
            let slot = self.attempt_slot();
            let mut inner = self.lock();
            let current = slot
                .as_ref()
                .is_some_and(|a| a.id == id && a.generation == inner.generation);
            if !current || inner.status.state != State::SignedOut {
                Err(ErrorCode::AuthCancelled)
            } else if self.marker.is_set() || inner.status.wipe_pending || self.run_wipers().is_err() {
                Err(ErrorCode::Wipe)
            } else if self.store.save(bearer.as_str()).is_err() {
                Err(ErrorCode::TokenStore)
            } else if self.marker.set_record(&bearer).is_err() {
                // Without its record the token would be wiped at the next
                // launch; take it back out now and fail cleanly.
                let _ = self.store.delete();
                Err(ErrorCode::TokenStore)
            } else {
                // A new session: an older unconfirmed revoke is no longer
                // this device's concern to show.
                let _ = self.marker.clear_revoke_pending();
                // The server issued a token to this version; a freeze
                // recorded for another token never applies to this one.
                let _ = self.marker.clear_upgrade_required();
                let _ = self.marker.clear_frozen();
                inner.bearer = Some(bearer.clone());
                inner.generation += 1;
                let s = &mut inner.status;
                s.state = State::SignedIn;
                s.me = None;
                s.frozen_until = None;
                s.upgrade_required = false;
                s.signed_out_reason = None;
                s.wipe_pending = false;
                Ok(inner.publish())
            }
        };
        match committed {
            Ok(status) => self.emit(Some(status)),
            Err(code) => {
                // The fresh token is orphaned on the server (it would show in
                // Settings → Devices); revoke it best effort.
                let _ = self.api.send_empty(&bearer, http::Method::DELETE, "auth/token").await;
                return Err(ApiError::new(code));
            }
        }
        let _ = self.refresh_me().await;
        Ok(())
    }

    /// Revoke this device's token on the server, then clear every piece of
    /// local account data. Local data goes even when the server can't be
    /// reached; the status then says so. A session that changed while the
    /// revoke was in flight (a 401 ended it, or a new sign-in) is left alone.
    pub async fn sign_out(&self) -> Status {
        self.cancel_sign_in();
        // Generation and token read together, signed out included: a
        // sign-in that commits after this point is a newer session and is
        // left alone.
        // One locked step: the check, the token snapshot, the revoke flag
        // and the local wipe. Nothing (a 401, a sign-in) can land between
        // the flag and the wipe, so the flag always names the session this
        // sign-out ended. Local first: the token, cache and keys are gone
        // before the network is touched, so quitting (or a hung request)
        // mid-revoke can't leave this device signed in.
        let (generation, bearer, status) = {
            let mut inner = self.lock();
            if inner.status.state == State::SignedOut {
                // Already signed out: idempotent. Keep the generation (and
                // the reason), so a revoke still out from the first
                // sign-out can report its failure; only wipe what may be
                // left.
                drop(inner);
                self.wipe_signed_out();
                return self.status();
            }
            let generation = inner.generation;
            let bearer = inner.bearer.clone();
            if let Some(bearer) = &bearer {
                let _ = self.marker.set_revoke_pending(bearer);
            }
            let status = self.end_locked(&mut inner, None);
            (generation, bearer, status)
        };
        self.emit(Some(status));
        if let Some(bearer) = bearer {
            match self.api.send_empty(&bearer, http::Method::DELETE, "auth/token").await {
                // 401: already dead, which is what we wanted.
                Err(e) if e.status != 401 => {
                    self.note_signed_out(generation + 1, SignedOutReason::RemoteRevokeFailed);
                }
                _ => {
                    // Under the lock, like every write of the flag: a newer
                    // sign-out can't replace it between the read and the
                    // delete.
                    let _inner = self.lock();
                    let _ = self.marker.clear_revoke_pending_for(&bearer);
                }
            }
        }
        self.status()
    }

    /// Sign-out while signed out: wipe again if anything may be left (a
    /// wipe that didn't finish, or a token store that couldn't be read at
    /// launch and may still hold a token). Same generation.
    fn wipe_signed_out(&self) {
        let status = {
            let mut inner = self.lock();
            let needed = inner.status.wipe_pending || inner.store_unreadable || self.marker.is_set();
            if inner.status.state != State::SignedOut || !needed {
                return;
            }
            let ok = self.wipe_local().is_ok();
            if ok {
                inner.store_unreadable = false;
            }
            inner.status.wipe_pending = !ok;
            inner.publish()
        };
        self.emit(Some(status));
    }

    /// Record why the sign-out at `generation` happened, if nothing has
    /// happened since (a new sign-in clears it).
    fn note_signed_out(&self, generation: u64, reason: SignedOutReason) {
        let status = {
            let mut inner = self.lock();
            if inner.generation != generation || inner.status.state != State::SignedOut {
                return;
            }
            inner.status.signed_out_reason = Some(reason);
            inner.publish()
        };
        self.emit(Some(status));
    }

    /// End the session at `expected` (any, if None): drop the token, wipe,
    /// bump the generation. Returns false when the session moved on.
    fn end_session(&self, expected: Option<u64>, reason: Option<SignedOutReason>) -> bool {
        let status = {
            let mut inner = self.lock();
            if expected.is_some_and(|g| g != inner.generation) {
                return false;
            }
            self.end_locked(&mut inner, reason)
        };
        self.emit(Some(status));
        true
    }

    /// The body of [`Self::end_session`], for a caller holding the lock.
    fn end_locked(&self, inner: &mut Inner, reason: Option<SignedOutReason>) -> Status {
        inner.bearer = None;
        let ok = self.wipe_local().is_ok();
        if ok {
            // The stored token is gone: nothing left to read back.
            inner.store_unreadable = false;
        }
        inner.generation += 1;
        let s = &mut inner.status;
        s.state = State::SignedOut;
        s.me = None;
        s.frozen_until = None;
        s.signing_in = false;
        s.signed_out_reason = reason;
        s.wipe_pending = !ok;
        inner.publish()
    }

    /// Marker → token → registered wipers → marker cleared only if
    /// everything succeeded (marker removal included). Caller holds the
    /// session lock.
    ///
    /// Known limit: if the marker can't be written *and* the token can't be
    /// deleted, nothing on this device can record the unfinished wipe, so a
    /// relaunch reloads the token. The status reports `wipePending` (the UI
    /// tells the person to revoke the device on the web); a revoke that did
    /// reach the server makes that token answer 401, which wipes again.
    fn wipe_local(&self) -> std::result::Result<(), ApiError> {
        // If even the marker can't be written, still delete; the in-memory
        // `wipe_pending` then carries the retry for this process.
        let marker_ok = self.marker.set().is_ok();
        // The record first: once it's gone no launch restores the token,
        // even if deleting the token itself fails or never happens.
        let record_ok = self.marker.clear_record().is_ok();
        let token_ok = self.store.delete().is_ok();
        let wipers_ok = self.run_wipers().is_ok();
        // Bound to the token being wiped: harmless if left behind.
        let _ = self.marker.clear_frozen();
        if marker_ok && record_ok && token_ok && wipers_ok && self.marker.clear().is_ok() {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::Wipe))
        }
    }

    /// Every registered wiper (all run even if one fails).
    fn run_wipers(&self) -> std::result::Result<(), ()> {
        let mut ok = true;
        if let Ok(wipers) = self.wipers.lock() {
            for (_, wipe) in wipers.iter() {
                ok &= wipe().is_ok();
            }
        }
        ok.then_some(()).ok_or(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::http::tests::MockServer;
    use crate::token_store::MemoryStore;

    fn temp_marker() -> (WipeMarker, PathBuf) {
        let mut p = std::env::temp_dir();
        p.push(format!("mv-wipe-{}-{}", std::process::id(), pkce::new_state()));
        (WipeMarker::new(p.clone()), p)
    }

    fn session(server: &MockServer) -> (Session, PathBuf) {
        let (marker, path) = temp_marker();
        let s = Session::new(Arc::new(server.client()), Box::new(MemoryStore::default()), marker);
        (s, path)
    }

    fn me_json() -> String {
        json!({"data": {"id": 1, "name": "A", "email": "a@example.com", "locale": "pl", "has_passkeys": true, "features": ["top_create"]}}).to_string()
    }

    /// Plays the browser: parses the authorize URL and calls the loopback.
    fn browser(query: &str) -> impl FnOnce(&url::Url) -> std::result::Result<(), ()> {
        let extra = query.to_string();
        move |url: &url::Url| {
            assert_eq!(url.path(), "/app/authorize");
            let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(q["client"], "desktop");
            assert_eq!(q["code_challenge_method"], "S256");
            assert_eq!(q["code_challenge"].len(), 43);
            let port: u16 = q["port"].parse().unwrap();
            let state = q["state"].clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let req = format!("GET /callback?{extra}&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
                s.write_all(req.as_bytes()).await.unwrap();
                let mut out = Vec::new();
                let _ = s.read_to_end(&mut out).await;
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn sign_in_redeems_stores_and_loads_me() {
        let token = json!({"data": {"token": "mvt_new", "token_type": "Bearer", "device": {"id": 9, "name": "Mac", "platform": "macos"}}});
        let server = MockServer::start(vec![(201, "", token.to_string()), (200, "", me_json())]).await;
        let (s, _) = session(&server);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        s.set_on_change(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        });
        let status = s
            .sign_in(Pages::default(), "Mac", browser("code=thecode"))
            .await
            .unwrap();
        assert_eq!(status.state, State::SignedIn);
        assert_eq!(status.me.unwrap().email, "a@example.com");
        assert!(!status.signing_in);
        assert!(changes.load(Ordering::SeqCst) >= 2);
        assert_eq!(s.store.load().unwrap().unwrap().as_str(), "mvt_new");

        let reqs = server.requests.lock().await;
        let body = reqs[0].split("\r\n\r\n").nth(1).unwrap();
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["code"], "thecode");
        assert_eq!(body["platform"], env::platform());
        assert_eq!(body["device_name"], "Mac");
        assert_eq!(body["code_verifier"].as_str().unwrap().len(), 43);
        assert!(reqs[1].contains("authorization: Bearer mvt_new") || reqs[1].contains("Authorization: Bearer mvt_new"));
    }

    #[tokio::test]
    async fn denied_and_invalid_grant() {
        let server = MockServer::start(vec![(400, "", json!({"error": "invalid_grant"}).to_string())]).await;
        let (s, _) = session(&server);
        let e = s
            .sign_in(Pages::default(), "Mac", browser("error=access_denied"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthDenied);
        let e = s.sign_in(Pages::default(), "Mac", browser("code=x")).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthInvalidGrant);
        assert_eq!(s.status().state, State::SignedOut);
        assert!(s.store.load().unwrap().is_none());
    }

    #[tokio::test]
    async fn cancel_ends_the_attempt() {
        let server = MockServer::start(vec![]).await;
        let (s, _) = session(&server);
        let s = Arc::new(s);
        let s2 = s.clone();
        let run = tokio::spawn(async move { s2.sign_in(Pages::default(), "Mac", |_| Ok(())).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(s.status().signing_in);
        s.cancel_sign_in();
        let e = run.await.unwrap().unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthCancelled);
        assert!(!s.status().signing_in);
    }

    #[tokio::test]
    async fn unauthorized_ends_session_and_runs_wipers() {
        let server = MockServer::start(vec![(401, "", "{}".into())]).await;
        let (s, marker) = session(&server);
        s.store.save("mvt_old").unwrap();
        let wiped = Arc::new(AtomicUsize::new(0));
        let w = wiped.clone();
        s.add_wiper("cache", move || {
            w.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(s.boot().state, State::SignedIn);
        let generation = s.generation();
        let e = s.refresh_me().await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthenticated);
        let st = s.status();
        assert_eq!(st.state, State::SignedOut);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::Revoked));
        assert_eq!(wiped.load(Ordering::SeqCst), 1);
        assert!(s.generation() > generation);
        assert!(s.store.load().unwrap().is_none());
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn the_account_language_is_stored_and_activity_read_a_page_at_a_time() {
        let me_de =
            json!({"data": {"id": 1, "name": "A", "email": "a@example.com", "locale": "de", "has_passkeys": true}})
                .to_string();
        let page = json!({
            "data": [{"id": 7, "event": "login.succeeded", "ip": "192.0.2.1", "user_agent": "UA", "meta": {"device": "Mac"}, "created_at": "2026-12-08T10:00:00+00:00"}],
            "links": {"next": null},
            "meta": {"current_page": 2, "last_page": 2, "per_page": 20, "total": 21}
        })
        .to_string();
        let server = MockServer::start(vec![(200, "", me_de), (200, "", page)]).await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        assert_eq!(
            s.update_locale(s.generation() + 1, "de").await.unwrap_err().code,
            ErrorCode::SignedOut,
            "another session's: nothing sent"
        );
        let me = s.update_locale(s.generation(), "de").await.unwrap();
        assert_eq!(s.signed_in_account(), Some((s.generation(), 1)));
        assert_eq!(me.locale.as_deref(), Some("de"));
        assert_eq!(s.status().me.and_then(|m| m.locale).as_deref(), Some("de"));
        assert_eq!(
            s.security_activity(s.generation() + 1, 2).await.unwrap_err().code,
            ErrorCode::SignedOut,
            "another session's: nothing sent"
        );
        let page = s.security_activity(s.generation(), 2).await.unwrap();
        assert_eq!(page.meta.current_page, 2);
        assert_eq!(page.meta.last_page, 2);
        assert_eq!(page.data[0].event, "login.succeeded");
        assert_eq!(
            page.data[0].meta.as_ref().and_then(|m| m.get("device")),
            Some(&json!("Mac"))
        );
        let requests = server.requests.lock().await;
        assert!(requests[0].starts_with("PUT /api/v1/me/locale "), "{}", requests[0]);
        assert!(requests[0].ends_with(r#"{"locale":"de"}"#));
        assert!(
            requests[1].starts_with("GET /api/v1/security-activity?page=2 "),
            "{}",
            requests[1]
        );
    }

    #[tokio::test]
    async fn frozen_and_upgrade_flags() {
        let server = MockServer::start(vec![
            (
                423,
                "",
                json!({"error": "account_pending_deletion", "deletion_scheduled_at": "2027-01-02T00:00:00Z"})
                    .to_string(),
            ),
            (426, "", json!({"error": "upgrade_required"}).to_string()),
            (200, "", me_json()),
        ])
        .await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        let generation = s.generation();
        assert_eq!(s.with_access(generation, || 1), Some(1));
        s.refresh_me().await.unwrap_err();
        assert_eq!(s.status().frozen_until.as_deref(), Some("2027-01-02T00:00:00Z"));
        assert_eq!(s.with_access(generation, || 1), None, "frozen: no vault access");
        assert_eq!(s.with_generation(generation, || 1), Some(1));
        s.refresh_me().await.unwrap_err();
        assert!(s.status().upgrade_required);
        s.refresh_me().await.unwrap();
        assert!(s.status().frozen_until.is_none());
        assert_eq!(s.status().state, State::SignedIn);
        assert_eq!(s.with_access(generation, || 1), None, "outdated app: no vault access");
    }

    #[tokio::test]
    async fn a_profile_asked_before_a_freeze_does_not_lift_it() {
        let server = MockServer::start(vec![(200, "", me_json())]).await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        let generation = s.generation();
        // The profile request goes out; a 423 to another request lands
        // before its answer.
        let (me, ()) = tokio::join!(s.refresh_me(), async {
            s.on_error(generation, &ApiError::new(ErrorCode::AccountPendingDeletion));
        });
        me.unwrap();
        assert!(s.status().frozen_until.is_some(), "the freeze stands");
        assert_eq!(s.with_access(generation, || ()), None);
    }

    #[tokio::test]
    async fn sign_out_offline_still_wipes_and_says_so() {
        let server = MockServer::start(vec![(503, "", "{}".into())]).await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        let st = s.sign_out().await;
        assert_eq!(st.state, State::SignedOut);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
        assert!(s.store.load().unwrap().is_none());
    }

    #[tokio::test]
    async fn sign_out_wipes_locally_before_the_revoke_answers() {
        // A server that accepts and never answers: the revoke hangs.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let held = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let h = held.clone();
        // Signalled once the revoke request has fully arrived.
        let (arrived, mut revoke_in) = tokio::sync::mpsc::unbounded_channel::<()>();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                let whole = loop {
                    if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        break true;
                    }
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break false,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                };
                // Only the revoke itself, headers whole, counts as arrived.
                let revoke = seen.to_ascii_lowercase().starts_with(b"delete /api/v1/auth/token ");
                h.lock().await.push(sock);
                if whole && revoke {
                    let _ = arrived.send(());
                }
            }
        });
        let server = MockServer {
            origin,
            requests: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        };
        let (s, marker) = session(&server);
        s.store.save("mvt_a").unwrap();
        let wiped = Arc::new(AtomicUsize::new(0));
        let w = wiped.clone();
        s.add_wiper("cache", move || {
            w.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        s.boot();
        let s = Arc::new(s);
        let s2 = s.clone();
        let run = tokio::spawn(async move { s2.sign_out().await });
        tokio::time::timeout(Duration::from_secs(10), revoke_in.recv())
            .await
            .expect("the revoke request arrives")
            .expect("the server runs");
        // The request is still out, held unanswered (as if the app quit
        // now), yet nothing of the account is left on the device.
        assert!(!run.is_finished());
        assert_eq!(held.lock().await.len(), 1);
        let st = s.status();
        assert_eq!(st.state, State::SignedOut);
        assert!(!st.wipe_pending);
        assert!(s.store.load().unwrap().is_none());
        assert_eq!(wiped.load(Ordering::SeqCst), 1);
        assert!(!marker.exists());
        run.abort();
    }

    #[tokio::test]
    async fn a_second_sign_out_keeps_the_first_revoke_result() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Answers the revoke with 503 after a delay.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                        .await;
                });
            }
        });
        let server = MockServer {
            origin,
            requests: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        };
        let (s, _) = session(&server);
        s.store.save("mvt_a").unwrap();
        s.boot();
        let s = Arc::new(s);
        let s2 = s.clone();
        let first = tokio::spawn(async move { s2.sign_out().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let generation = s.generation();
        // Double click: no second wipe, no new generation.
        let second = s.sign_out().await;
        assert_eq!(second.state, State::SignedOut);
        assert_eq!(s.generation(), generation);
        let st = first.await.unwrap();
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
        assert_eq!(s.status().signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
    }

    #[tokio::test]
    async fn a_wipe_retried_by_sign_in_keeps_the_revoke_warning() {
        let server = MockServer::start(vec![(503, "", "{}".into())]).await;
        let (s, marker) = session(&server);
        s.store.save("mvt_a").unwrap();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = fail.clone();
        s.add_wiper("cache", move || if f.load(Ordering::SeqCst) { Err(()) } else { Ok(()) });
        s.boot();
        let st = s.sign_out().await;
        assert!(st.wipe_pending);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
        let generation = s.generation();
        fail.store(false, Ordering::SeqCst);
        let s = Arc::new(s);
        let s2 = s.clone();
        let run = tokio::spawn(async move { s2.sign_in(Pages::default(), "Mac", |_| Ok(())).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The retried wipe finished in the same signed-out generation, and
        // the warning is still shown while the new attempt runs ...
        let st = s.status();
        assert!(!st.wipe_pending);
        assert!(!marker.exists());
        assert_eq!(s.generation(), generation);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
        // ... and after it is cancelled.
        s.cancel_sign_in();
        assert_eq!(run.await.unwrap().unwrap_err().code, ErrorCode::AuthCancelled);
        assert_eq!(s.status().signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
    }

    #[test]
    fn the_wipe_marker_is_written_durably() {
        let (marker, path) = temp_marker();
        marker.set().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"1");
        assert!(marker.is_set());
        marker.clear().unwrap();
        assert!(!marker.is_set());
    }

    /// A session whose device files (marker, token record, revoke flag)
    /// live in one temp dir, over a shared store: "relaunch" by building
    /// another session on the same dir and store.
    fn installed(server: &MockServer, dir: &std::path::Path, store: &Arc<MemoryStore>) -> Session {
        struct Shared(Arc<MemoryStore>);
        impl TokenStore for Shared {
            fn load(&self) -> Result<Option<Zeroizing<String>>> {
                self.0.load()
            }
            fn save(&self, t: &str) -> Result<()> {
                self.0.save(t)
            }
            fn delete(&self) -> Result<()> {
                self.0.delete()
            }
        }
        let files = WipeMarker::new(dir.join("wipe-pending"))
            .with_token_record(dir.join("token-record"))
            .with_revoke_flag(dir.join("revoke-pending"))
            .with_restrictions(dir.join("frozen"), dir.join("upgrade-required"));
        Session::new(Arc::new(server.client()), Box::new(Shared(store.clone())), files)
    }

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mv-install-{}-{}", std::process::id(), pkce::new_state()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn token_json() -> String {
        json!({"data": {"token": "mvt_new", "token_type": "Bearer", "device": {"id": 9, "name": "Mac", "platform": "macos"}}})
            .to_string()
    }

    #[tokio::test]
    async fn a_freeze_survives_an_offline_restart_until_the_profile_loads() {
        let frozen = json!({"error": "account_pending_deletion", "deletion_scheduled_at": "2027-01-02T00:00:00Z"});
        let server = MockServer::start(vec![
            (201, "", token_json()),
            (423, "", frozen.to_string()),
            (200, "", me_json()),
        ])
        .await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = installed(&server, &dir, &store);
        s.boot();
        s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        assert!(s.status().frozen_until.is_some());

        // A restart, before any request answers: the freeze is back before
        // anything can unlock.
        let relaunched = installed(&server, &dir, &store);
        let st = relaunched.boot();
        assert_eq!(st.state, State::SignedIn);
        assert_eq!(st.frozen_until.as_deref(), Some("2027-01-02T00:00:00Z"));
        assert_eq!(relaunched.with_access(relaunched.generation(), || ()), None);

        // The server lets the account through again: lifted, on disk too.
        relaunched.refresh_me().await.unwrap();
        assert!(relaunched.status().frozen_until.is_none());
        let again = installed(&server, &dir, &store);
        assert!(again.boot().frozen_until.is_none());
        assert_eq!(again.with_access(again.generation(), || 1), Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_freeze_that_cannot_be_read_back_counts_as_frozen() {
        let server = MockServer::start(vec![(201, "", token_json()), (200, "", me_json())]).await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = installed(&server, &dir, &store);
        s.boot();
        s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        // Unreadable as a file.
        std::fs::create_dir(dir.join("frozen")).unwrap();
        let relaunched = installed(&server, &dir, &store);
        assert_eq!(relaunched.boot().frozen_until.as_deref(), Some(""));
        assert_eq!(relaunched.with_access(relaunched.generation(), || ()), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_refused_version_stays_refused_after_a_restart() {
        let server = MockServer::start(vec![
            (201, "", token_json()),
            (426, "", json!({"error": "upgrade_required"}).to_string()),
        ])
        .await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = installed(&server, &dir, &store);
        s.boot();
        s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        assert!(s.status().upgrade_required);

        let relaunched = installed(&server, &dir, &store);
        let st = relaunched.boot();
        assert_eq!(st.state, State::SignedIn);
        assert!(st.upgrade_required);
        assert_eq!(relaunched.with_access(relaunched.generation(), || ()), None);
        // Bound to the refused version: an update is another one.
        let files = WipeMarker::new(dir.join("wipe-pending"))
            .with_restrictions(dir.join("frozen"), dir.join("upgrade-required"));
        let version = server.client().env().app_version().to_string();
        assert!(files.upgrade_required(&version).unwrap());
        assert!(!files.upgrade_required("99.0.0").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_freeze_that_cannot_be_saved_forfeits_the_next_restore() {
        let frozen = json!({"error": "account_pending_deletion", "deletion_scheduled_at": "2027-01-02T00:00:00Z"});
        let server = MockServer::start(vec![(201, "", token_json()), (423, "", frozen.to_string())]).await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = installed(&server, &dir, &store);
        s.boot();
        // The freeze file can't be written (a directory stands in its way).
        std::fs::create_dir(dir.join("frozen")).unwrap();
        std::fs::write(dir.join("frozen").join("x"), b"").unwrap();
        s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        // This run holds the freeze in memory.
        assert!(s.status().frozen_until.is_some());
        assert_eq!(s.with_access(s.generation(), || ()), None);
        assert!(!dir.join("token-record").exists(), "the record went instead");
        // An offline restart can't restore the session at all.
        let relaunched = installed(&server, &dir, &store);
        assert_eq!(relaunched.boot().state, State::SignedOut);
        assert!(store.load().unwrap().is_none(), "the orphaned token is wiped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_store_that_comes_back_restores_the_freeze_with_the_token() {
        let frozen = json!({"error": "account_pending_deletion", "deletion_scheduled_at": "2027-01-02T00:00:00Z"});
        let server = MockServer::start(vec![
            (201, "", token_json()),
            (423, "", frozen.to_string()),
            (503, "", "{}".into()),
        ])
        .await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = installed(&server, &dir, &store);
        s.boot();
        s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        assert!(s.status().frozen_until.is_some());

        /// Unreadable at launch, readable afterwards.
        struct Flaky(Arc<MemoryStore>, std::sync::atomic::AtomicBool);
        impl TokenStore for Flaky {
            fn load(&self) -> Result<Option<Zeroizing<String>>> {
                if self.1.swap(false, Ordering::SeqCst) {
                    return Err(ApiError::new(ErrorCode::TokenStore));
                }
                self.0.load()
            }
            fn save(&self, t: &str) -> Result<()> {
                self.0.save(t)
            }
            fn delete(&self) -> Result<()> {
                self.0.delete()
            }
        }
        let files = WipeMarker::new(dir.join("wipe-pending"))
            .with_token_record(dir.join("token-record"))
            .with_revoke_flag(dir.join("revoke-pending"))
            .with_restrictions(dir.join("frozen"), dir.join("upgrade-required"));
        let flaky = Flaky(store.clone(), std::sync::atomic::AtomicBool::new(true));
        let relaunched = Session::new(Arc::new(server.client()), Box::new(flaky), files);
        assert_eq!(relaunched.boot().state, State::SignedOut);
        // Signing in reads the store again and restores the session; the
        // profile can't load (offline). The freeze is back with the token.
        let st = relaunched
            .sign_in(Pages::default(), "Mac", browser("code=c"))
            .await
            .unwrap();
        assert_eq!(st.state, State::SignedIn);
        assert_eq!(st.frozen_until.as_deref(), Some("2027-01-02T00:00:00Z"));
        assert_eq!(relaunched.with_access(relaunched.generation(), || ()), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_freeze_recorded_for_another_token_does_not_apply() {
        let dir = temp_dir();
        let files = WipeMarker::new(dir.join("wipe-pending"))
            .with_restrictions(dir.join("frozen"), dir.join("upgrade-required"));
        files
            .set_frozen(&Bearer::new(Zeroizing::new("mvt_old".into())), "2027-01-02")
            .unwrap();
        assert_eq!(
            files
                .frozen(&Bearer::new(Zeroizing::new("mvt_old".into())))
                .unwrap()
                .as_deref(),
            Some("2027-01-02")
        );
        assert_eq!(
            files.frozen(&Bearer::new(Zeroizing::new("mvt_new".into()))).unwrap(),
            None
        );
        assert!(!dir.join("frozen.tmp").exists(), "written by rename");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_token_left_by_another_installation_is_wiped_not_restored() {
        let token = json!({"data": {"token": "mvt_new", "token_type": "Bearer", "device": {"id": 9, "name": "Mac", "platform": "macos"}}});
        let server = MockServer::start(vec![(201, "", token.to_string()), (200, "", me_json())]).await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        // The credential store kept a token, the app's data was reset.
        store.save("mvt_old").unwrap();
        let s = installed(&server, &dir, &store);
        let wiped = Arc::new(AtomicUsize::new(0));
        let w = wiped.clone();
        s.add_wiper("cache", move || {
            w.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let st = s.boot();
        assert_eq!(st.state, State::SignedOut);
        assert!(!st.wipe_pending);
        assert!(store.load().unwrap().is_none());
        assert_eq!(wiped.load(Ordering::SeqCst), 1);
        // A sign-in here records its token; the next launch restores it.
        s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        assert!(dir.join("token-record").exists());
        let relaunched = installed(&server, &dir, &store);
        assert_eq!(relaunched.boot().state, State::SignedIn);
        // A different token under the same name is not ours either.
        store.save("mvt_other").unwrap();
        assert_eq!(installed(&server, &dir, &store).boot().state, State::SignedOut);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_unconfirmed_revoke_is_still_reported_after_a_relaunch() {
        // The revoke never answers: the person quits while it is out.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let held = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let h = held.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                h.lock().await.push(sock);
            }
        });
        let server = MockServer {
            origin,
            requests: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        };
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = Arc::new(installed(&server, &dir, &store));
        store.save("mvt_a").unwrap();
        s.marker
            .set_record(&Bearer::new(Zeroizing::new("mvt_a".into())))
            .unwrap();
        assert_eq!(s.boot().state, State::SignedIn);
        let s2 = s.clone();
        let run = tokio::spawn(async move { s2.sign_out().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        run.abort();
        let st = installed(&server, &dir, &store).boot();
        assert_eq!(st.state, State::SignedOut);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_older_revoke_never_clears_a_newer_warning() {
        let dir = temp_dir();
        let files = WipeMarker::new(dir.join("wipe-pending")).with_revoke_flag(dir.join("revoke-pending"));
        let (a, b) = (
            Bearer::new(Zeroizing::new("mvt_a".into())),
            Bearer::new(Zeroizing::new("mvt_b".into())),
        );
        files.set_revoke_pending(&a).unwrap();
        // Signed in again and out again: the flag now names B.
        files.set_revoke_pending(&b).unwrap();
        // A's slow revoke is confirmed: B's warning stays.
        files.clear_revoke_pending_for(&a).unwrap();
        assert!(files.revoke_pending());
        files.clear_revoke_pending_for(&b).unwrap();
        assert!(!files.revoke_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_confirmed_revoke_leaves_no_warning() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        let dir = temp_dir();
        let store = Arc::new(MemoryStore::default());
        let s = installed(&server, &dir, &store);
        store.save("mvt_a").unwrap();
        s.marker
            .set_record(&Bearer::new(Zeroizing::new("mvt_a".into())))
            .unwrap();
        s.boot();
        let st = s.sign_out().await;
        assert_eq!(st.signed_out_reason, None);
        assert!(!dir.join("revoke-pending").exists());
        assert!(!dir.join("token-record").exists());
        assert_eq!(installed(&server, &dir, &store).boot().signed_out_reason, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_token_that_cannot_be_deleted_keeps_the_wipe_pending() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        let (marker, path) = temp_marker();
        let store = Arc::new(MemoryStore::default());
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        struct Stuck(Arc<MemoryStore>, Arc<std::sync::atomic::AtomicBool>);
        impl TokenStore for Stuck {
            fn load(&self) -> Result<Option<Zeroizing<String>>> {
                self.0.load()
            }
            fn save(&self, t: &str) -> Result<()> {
                self.0.save(t)
            }
            fn delete(&self) -> Result<()> {
                if self.1.load(Ordering::SeqCst) {
                    Err(ApiError::new(ErrorCode::TokenStore))
                } else {
                    self.0.delete()
                }
            }
        }
        let s = Session::new(
            Arc::new(server.client()),
            Box::new(Stuck(store.clone(), fail.clone())),
            marker,
        );
        store.save("mvt_a").unwrap();
        let wiped = Arc::new(AtomicUsize::new(0));
        let w = wiped.clone();
        s.add_wiper("cache", move || {
            w.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        s.boot();
        let st = s.sign_out().await;
        assert_eq!(st.state, State::SignedOut);
        assert!(st.wipe_pending);
        assert!(path.exists(), "the marker records the unfinished wipe");
        // The other stores were still wiped.
        assert_eq!(wiped.load(Ordering::SeqCst), 1);
        // Relaunch with the credential store working again: the token that
        // is still there is deleted, not loaded.
        fail.store(false, Ordering::SeqCst);
        let st = s.boot();
        assert_eq!(st.state, State::SignedOut);
        assert!(!st.wipe_pending);
        assert!(store.load().unwrap().is_none());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn failed_wipe_is_finished_on_next_boot() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        let (marker, path) = temp_marker();
        let store = Arc::new(MemoryStore::default());
        struct Shared(Arc<MemoryStore>);
        impl TokenStore for Shared {
            fn load(&self) -> Result<Option<Zeroizing<String>>> {
                self.0.load()
            }
            fn save(&self, t: &str) -> Result<()> {
                self.0.save(t)
            }
            fn delete(&self) -> Result<()> {
                self.0.delete()
            }
        }
        let s = Session::new(Arc::new(server.client()), Box::new(Shared(store.clone())), marker);
        store.save("t").unwrap();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = fail.clone();
        s.add_wiper("cache", move || if f.load(Ordering::SeqCst) { Err(()) } else { Ok(()) });
        s.boot();
        s.sign_out().await;
        assert!(path.exists(), "marker survives a failed wipe");
        // A token that reappears (e.g. restored) is ignored while marked.
        store.save("stale").unwrap();
        fail.store(false, Ordering::SeqCst);
        let st = s.boot();
        assert_eq!(st.state, State::SignedOut);
        assert!(!path.exists());
        assert!(store.load().unwrap().is_none());
    }

    #[tokio::test]
    async fn sign_in_is_refused_while_a_wipe_is_pending() {
        let token = json!({"data": {"token": "mvt_b", "token_type": "Bearer", "device": {"id": 9, "name": "Mac", "platform": "macos"}}});
        let server = MockServer::start(vec![
            (204, "", String::new()),
            (201, "", token.to_string()),
            (200, "", me_json()),
        ])
        .await;
        let (s, marker) = session(&server);
        s.store.save("mvt_a").unwrap();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = fail.clone();
        s.add_wiper("cache", move || if f.load(Ordering::SeqCst) { Err(()) } else { Ok(()) });
        s.boot();
        let st = s.sign_out().await;
        assert!(st.wipe_pending);
        assert!(marker.exists());
        // Account A's data could not be wiped: no new account may sign in.
        let e = s
            .sign_in(Pages::default(), "Mac", |_| panic!("browser must not open"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Wipe);
        // Once the wipe can finish, sign-in proceeds.
        fail.store(false, Ordering::SeqCst);
        let st = s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap();
        assert_eq!(st.state, State::SignedIn);
        assert!(!st.wipe_pending);
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn a_late_401_from_an_older_session_is_ignored() {
        let server = MockServer::start(vec![]).await;
        let (s, _) = session(&server);
        s.store.save("mvt_a").unwrap();
        s.boot();
        let old = s.generation();
        // Account B signs in meanwhile (simulated commit).
        s.end_session(None, None);
        {
            let mut inner = s.lock();
            inner.bearer = Some(Bearer::new(Zeroizing::new("mvt_b".into())));
            inner.generation += 1;
            inner.status.state = State::SignedIn;
        }
        let e401 = ApiError::from_response(401, None);
        s.on_error(old, &e401);
        let e423 = ApiError::from_response(423, None);
        s.on_error(old, &e423);
        let st = s.status();
        assert_eq!(st.state, State::SignedIn, "B is not signed out by A's 401");
        assert!(st.frozen_until.is_none());
        // The same 401 for the current session ends it.
        s.on_error(s.generation(), &e401);
        assert_eq!(s.status().state, State::SignedOut);
    }

    #[tokio::test]
    async fn cache_writes_are_dropped_after_the_session_changes() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        let g = s.generation();
        assert_eq!(s.with_generation(g, || 1), Some(1));
        s.sign_out().await;
        assert_eq!(s.with_generation(g, || 1), None);
    }

    #[tokio::test]
    async fn upgrade_required_on_token_exchange_sets_the_flag() {
        let server = MockServer::start(vec![(426, "", json!({"error": "upgrade_required"}).to_string())]).await;
        let (s, _) = session(&server);
        let e = s.sign_in(Pages::default(), "Mac", browser("code=c")).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::UpgradeRequired);
        assert!(s.status().upgrade_required);
    }

    /// A store whose reads fail until told otherwise.
    struct Flaky {
        inner: MemoryStore,
        fail_load: Arc<std::sync::atomic::AtomicBool>,
    }

    impl TokenStore for Flaky {
        fn load(&self) -> Result<Option<Zeroizing<String>>> {
            if self.fail_load.load(Ordering::SeqCst) {
                return Err(ApiError::new(ErrorCode::TokenStore));
            }
            self.inner.load()
        }
        fn save(&self, t: &str) -> Result<()> {
            self.inner.save(t)
        }
        fn delete(&self) -> Result<()> {
            self.inner.delete()
        }
    }

    #[tokio::test]
    async fn an_unreadable_store_deletes_nothing_and_is_read_again() {
        let server = MockServer::start(vec![(200, "", me_json())]).await;
        let (marker, _) = temp_marker();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let store = Flaky {
            inner: MemoryStore::default(),
            fail_load: fail.clone(),
        };
        store.inner.save("mvt_a").unwrap();
        let s = Session::new(Arc::new(server.client()), Box::new(store), marker);
        let wiped = Arc::new(AtomicUsize::new(0));
        let w = wiped.clone();
        s.add_wiper("cache", move || {
            w.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let st = s.boot();
        assert_eq!(st.state, State::SignedOut);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::TokenStoreUnavailable));
        assert_eq!(wiped.load(Ordering::SeqCst), 0, "nothing wiped on a read error");
        // Still unreadable: sign-in refuses before opening the browser.
        let e = s
            .sign_in(Pages::default(), "Mac", |_| panic!("browser must not open"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::TokenStore);
        // Readable again: the stored session comes back without a browser.
        fail.store(false, Ordering::SeqCst);
        let st = s
            .sign_in(Pages::default(), "Mac", |_| panic!("browser must not open"))
            .await
            .unwrap();
        assert_eq!(st.state, State::SignedIn);
        assert_eq!(s.credential().unwrap().1.as_str(), "mvt_a");
        // Checked against the server like a launch.
        assert_eq!(st.me.map(|m| m.id), Some(1));
    }

    #[tokio::test]
    async fn a_pending_wipe_wins_over_a_store_that_becomes_readable() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        let (marker, path) = temp_marker();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let store = Flaky {
            inner: MemoryStore::default(),
            fail_load: fail.clone(),
        };
        store.inner.save("mvt_a").unwrap();
        let s = Session::new(Arc::new(server.client()), Box::new(store), marker);
        let wipe_fails = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let w = wipe_fails.clone();
        s.add_wiper("cache", move || if w.load(Ordering::SeqCst) { Err(()) } else { Ok(()) });
        assert_eq!(s.boot().signed_out_reason, Some(SignedOutReason::TokenStoreUnavailable));
        // Sign-out while unreadable: the wipe fails (cache), the token is deleted.
        assert!(s.sign_out().await.wipe_pending);
        fail.store(false, Ordering::SeqCst);
        let e = s
            .sign_in(Pages::default(), "Mac", |_| panic!("browser must not open"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Wipe);
        assert!(s.credential().is_none());
        assert!(path.exists());
    }

    #[tokio::test]
    async fn a_superseded_attempt_leaves_the_newer_one_signing_in() {
        let server = MockServer::start(vec![]).await;
        let (s, _) = session(&server);
        let s = Arc::new(s);
        let start = |s: Arc<Session>| tokio::spawn(async move { s.sign_in(Pages::default(), "Mac", |_| Ok(())).await });
        let a = start(s.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let b = start(s.clone());
        assert_eq!(a.await.unwrap().unwrap_err().code, ErrorCode::AuthCancelled);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(s.status().signing_in, "B is still waiting for the browser");
        s.cancel_sign_in();
        assert_eq!(b.await.unwrap().unwrap_err().code, ErrorCode::AuthCancelled);
        assert!(!s.status().signing_in);
    }

    #[tokio::test]
    async fn a_wipe_without_a_marker_file_still_blocks_sign_in() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        // The marker's parent is a file: the marker can never be written.
        let mut parent = std::env::temp_dir();
        parent.push(format!("mv-not-a-dir-{}-{}", std::process::id(), pkce::new_state()));
        std::fs::write(&parent, b"x").unwrap();
        let s = Session::new(
            Arc::new(server.client()),
            Box::new(MemoryStore::default()),
            WipeMarker::new(parent.join("wipe-pending")),
        );
        s.store.save("mvt_a").unwrap();
        s.add_wiper("cache", || Err(()));
        s.boot();
        let st = s.sign_out().await;
        assert!(st.wipe_pending);
        let e = s
            .sign_in(Pages::default(), "Mac", |_| panic!("browser must not open"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Wipe);
        let _ = std::fs::remove_file(parent);
    }

    #[tokio::test]
    async fn a_sign_in_whose_session_moved_on_is_refused_and_revoked() {
        let token = json!({"data": {"token": "mvt_b", "token_type": "Bearer", "device": {"id": 9, "name": "Mac", "platform": "macos"}}});
        let server = MockServer::start(vec![(201, "", token.to_string()), (204, "", String::new())]).await;
        let (s, _) = session(&server);
        let open = browser("code=c");
        let e = s
            .sign_in(Pages::default(), "Mac", |url| {
                let r = open(url);
                // Something else moved the session while the browser was open.
                s.boot();
                r
            })
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthCancelled);
        assert_eq!(s.status().state, State::SignedOut);
        assert!(s.store.load().unwrap().is_none());
        let requests = server.requests.lock().await;
        assert_eq!(requests.len(), 2);
        let revoke = requests[1].to_ascii_lowercase();
        assert!(revoke.starts_with("delete /api/v1/auth/token "));
        assert!(revoke.contains("authorization: bearer mvt_b"));
    }

    #[tokio::test]
    async fn every_emitted_status_has_a_newer_revision() {
        let server = MockServer::start(vec![(503, "", "{}".into())]).await;
        let (s, _) = session(&server);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        s.set_on_change(move |st| log.lock().unwrap().push(st.revision));
        s.store.save("t").unwrap();
        s.boot();
        s.note_upgrade_required();
        s.sign_out().await;
        let revs = seen.lock().unwrap().clone();
        assert!(revs.len() >= 3);
        assert!(revs.windows(2).all(|w| w[0] < w[1]), "{revs:?}");
    }
}
