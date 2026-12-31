//! Resident vault keys (plan Q11, Q14). Desktop-only exception to the web's
//! one-key rule: any number of private and team vaults can be unlocked at
//! once, each with its own idle timer (`auto_lock_minutes`).
//!
//! A private vault's slot holds its master key (MK); a team vault's slot
//! holds the signed-in member's own member key (its state has the private
//! shape, so the same unlock paths open it). Keys live only here, in
//! zeroize-on-drop [`Key32`]s, each on its own locked page
//! ([`LockedKey`]: kept out of swap), and never leave Rust: callers borrow them
//! for one operation through [`Keyring::with_key`].
//!
//! Every lock bumps that vault's epoch. An unlock captures the epoch before
//! its slow part (Argon2id, a passkey tap) and is adopted only if nothing
//! locked the vault meanwhile, mirroring mobile `vaultSession.ts`.
//!
//! Idle expiry is enforced on every access, not only by the periodic
//! sweep: a vault past its timeout locks before any activity, key use or
//! list read can see it.
//!
//! Activity is the person's input in the main window or the palette, and it
//! counts for every unlocked vault ([`Keyring::touch_all`]): each keeps its
//! own limit, but none locks while the app is in use. Reads and syncs are
//! not activity: they also run with nobody there.
//!
//! Each resident index remembers the cache revision it was built from
//! ([`Snapshot`]); a refresh only replaces it with a newer one, so racing
//! cache changes can't leave an older list in place.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use murmurvault_client::types::{ApiSecret, TeamCan, TeamMember, VaultKind, VaultRef, VaultState};
use murmurvault_core::keys::Key32;

use crate::cache::Snapshot;
use crate::locked::LockedKey;
use murmurvault_core::{kdf::KdfParams, private, CryptoError};
use serde::Serialize;

use crate::index::{self, Item, Opener, VaultIndex};

/// Why an unlock failed. Codes match mobile's where one exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    /// Wrong passphrase (the key didn't unwrap or didn't open the verifier).
    PassphraseIncorrect,
    /// The assertion came from a passkey that isn't linked to this vault.
    PasskeyNotLinked,
    /// No passkey is linked to this vault.
    PasskeyNoneLinked,
    /// A key that unwrapped but doesn't open the verifier (vault re-created,
    /// stale quick-unlock wrap).
    VerifierMismatch,
    /// The vault was locked (or the account wiped) while this unlock ran.
    Superseded,
    /// Team membership not confirmed by the owner yet.
    MembershipPending,
    /// The state doesn't describe this vault, or holds unusable parameters.
    BadState,
    Crypto,
    /// The OS session refused keys at the moment of insertion (screen
    /// locked, another session in front, or lock watching not up).
    SessionClosed,
    /// A quick-unlock wrap that no longer opens (or whose key no longer
    /// opens the vault): the enrolment is dropped.
    QuickStale,
}

impl UnlockError {
    pub fn code(self) -> &'static str {
        match self {
            Self::PassphraseIncorrect => "E_PASSPHRASE_INCORRECT",
            Self::PasskeyNotLinked => "E_PASSKEY_NOT_LINKED",
            Self::PasskeyNoneLinked => "E_PASSKEY_NONE_LINKED",
            Self::VerifierMismatch => "E_VERIFIER_MISMATCH",
            Self::Superseded => "E_LOCKED",
            Self::MembershipPending => "E_TEAM_PENDING",
            Self::BadState => "E_VAULT_STATE",
            Self::Crypto => "E_CRYPTO",
            Self::SessionClosed => "E_LOCK_WATCH",
            Self::QuickStale => "E_QUICK_STALE",
        }
    }
}

/// Why a vault locked. Shown once on its unlock screen unless silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LockReason {
    Manual,
    Idle,
    ScreenLocked,
    Sleep,
    SessionSwitch,
    Quit,
    SignedOut,
    /// Fresh state no longer matches the resident key (re-created vault,
    /// changed membership passphrase).
    KeyChanged,
    /// The server stopped listing the vault.
    Removed,
    /// The account was frozen (pending deletion) or this app version must
    /// be updated: no vault stays open until that is resolved.
    Restricted,
    /// The OS lock watcher stopped (Windows): a screen lock would go
    /// unnoticed, so nothing stays unlocked.
    LockWatchStopped,
}

/// A change for the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "what", rename_all = "camelCase")]
pub enum KeyringChange {
    Unlocked { vault: VaultRef },
    Locked { vault: VaultRef, reason: LockReason },
}

/// Captured before an unlock's slow part; see [`Keyring::adopt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    vault: VaultRef,
    epoch: u64,
}

/// What a team membership may do and which keys it holds. Any change
/// (narrowed scope or permission, a rekey, a suspended member) locks the
/// vault: the resident member key was unlocked under the old terms.
type Access = Option<(u64, TeamMember, TeamCan)>;

fn access_of(state: &VaultState) -> Access {
    state.team.as_ref().map(|t| (t.key_version, t.member.clone(), t.can))
}

struct Resident {
    key: LockedKey,
    /// The decrypted list; built after unlock and after every sync.
    index: Option<VaultIndex>,
    /// Cache revision `index` was built from.
    revision: u64,
    access: Access,
    idle: Duration,
    /// Last activity on both clocks: the monotonic one survives wall-clock
    /// changes, the wall clock keeps counting while the machine sleeps
    /// (macOS's monotonic clock stops then).
    last_mono: Instant,
    last_wall: SystemTime,
    /// Which unlock this key came from: unique per adopt, so it changes
    /// only when this vault's key does (never when another vault locks).
    unlock: u64,
}

/// Keys used outside the keyring lock to decrypt a vault's rows (an
/// unlock's first list, a rebuild after a sync): the vault key (a
/// candidate, or a copy of the resident one) and a team's derived keys.
/// They sit in a slot the keyring registers for the vault, never with the
/// work itself, so any lock of the vault empties the slot (zeroing them) at
/// once; the work borrows them for one row at a time.
struct WorkKeys {
    key: LockedKey,
    team: Option<Opener<'static>>,
}

/// One lent set of [`WorkKeys`].
struct Work {
    /// Set by a lock before it waits for `keys`: the work stops at the next
    /// row instead of taking the mutex again ahead of the lock.
    revoking: AtomicBool,
    /// An unlock's key ([`Candidate`]), not a resident's copy: its ticket
    /// goes stale with every era bump.
    candidate: bool,
    keys: Mutex<Option<WorkKeys>>,
}

type WorkSlot = Arc<Work>;

fn held(s: &WorkSlot) -> std::sync::MutexGuard<'_, Option<WorkKeys>> {
    s.keys.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The keys lent in `s`, unless a lock is taking them.
fn borrowed(s: &WorkSlot) -> Option<std::sync::MutexGuard<'_, Option<WorkKeys>>> {
    if s.revoking.load(Ordering::Acquire) {
        return None;
    }
    let keys = held(s);
    (keys.is_some() && !s.revoking.load(Ordering::Acquire)).then_some(keys)
}

impl WorkKeys {
    fn new(key: LockedKey, r: VaultRef, state: &VaultState) -> Result<Self, CryptoError> {
        let mut keys = Self { key, team: None };
        keys.prepare(r, state)?;
        Ok(keys)
    }

    /// Derive a team's keys from the member key (nothing for a private
    /// vault). The derivation's copies on the stack are wiped before this
    /// returns.
    fn prepare(&mut self, r: VaultRef, state: &VaultState) -> Result<(), CryptoError> {
        let team = team_keys(&self.key, r, state);
        crate::locked::wipe_stack();
        self.team = team?;
        Ok(())
    }
}

#[inline(never)]
fn team_keys(key: &LockedKey, r: VaultRef, state: &VaultState) -> Result<Option<Opener<'static>>, CryptoError> {
    state
        .team
        .as_ref()
        .map(|t| Opener::team_owned(key.key(), r, t))
        .transpose()
}

/// A derived key waiting to be adopted ([`Keyring::lend_candidate`]). It is
/// registered with the keyring from the moment its ticket is checked, so a
/// lock at any point after (on its way to the adopting task, while its list
/// is built) zeroes it; dropping the candidate zeroes it too.
pub struct Candidate {
    ticket: Ticket,
    slot: WorkSlot,
}

impl Drop for Candidate {
    fn drop(&mut self) {
        *held(&self.slot) = None;
    }
}

impl Resident {
    fn expired(&self, now_mono: Instant, now_wall: SystemTime) -> bool {
        let mono = now_mono.saturating_duration_since(self.last_mono);
        let wall = now_wall.duration_since(self.last_wall).unwrap_or_default();
        mono >= self.idle || wall >= self.idle
    }

    /// Time until [`Self::expired`], by whichever clock is further along.
    fn left(&self, now_mono: Instant, now_wall: SystemTime) -> Duration {
        let mono = now_mono.saturating_duration_since(self.last_mono);
        let wall = now_wall.duration_since(self.last_wall).unwrap_or_default();
        self.idle.saturating_sub(mono.max(wall))
    }

    fn touch(&mut self, now_mono: Instant, now_wall: SystemTime) {
        self.last_mono = now_mono;
        self.last_wall = now_wall;
    }
}

#[derive(Default)]
struct Inner {
    vaults: HashMap<VaultRef, Resident>,
    /// Work in progress outside the lock per vault ([`WorkKeys`]).
    work: HashMap<VaultRef, Vec<WorkSlot>>,
    epochs: HashMap<VaultRef, u64>,
    /// Bumped by `lock_all`: a ticket from before it is stale for every vault.
    era: u64,
    /// Last id given to a resident unlock ([`Resident::unlock`]).
    unlocks: u64,
}

impl Inner {
    fn epoch(&self, r: VaultRef) -> u64 {
        // Era in the high bits: lock_all invalidates every ticket at once.
        (self.era << 32) | self.epochs.get(&r).copied().unwrap_or(0)
    }

    fn bump(&mut self, r: VaultRef) {
        *self.epochs.entry(r).or_default() += 1;
    }

    /// Lock one vault in place (its key drops, unlocks in flight go stale,
    /// keys lent to work on it are zeroed).
    fn evict(&mut self, r: VaultRef) -> bool {
        self.bump(r);
        self.revoke_work(|v| v == r);
        self.vaults.remove(&r).is_some()
    }

    /// Lend `keys` to work on `r` outside the lock.
    fn lend(&mut self, r: VaultRef, keys: WorkKeys) -> WorkSlot {
        self.lend_as(r, keys, false)
    }

    fn lend_as(&mut self, r: VaultRef, keys: WorkKeys, candidate: bool) -> WorkSlot {
        let slot = Arc::new(Work {
            revoking: AtomicBool::new(false),
            candidate,
            keys: Mutex::new(Some(keys)),
        });
        let list = self.work.entry(r).or_default();
        // Slots whose work is gone (a dropped candidate, already emptied).
        list.retain(|s| Arc::strong_count(s) > 1);
        list.push(slot.clone());
        slot
    }

    /// Take back what was lent: the keys, unless a lock took them first.
    fn take_back(&mut self, r: VaultRef, slot: &WorkSlot) -> Option<WorkKeys> {
        let list = self.work.get_mut(&r)?;
        let at = list.iter().position(|s| Arc::ptr_eq(s, slot))?;
        list.swap_remove(at);
        if list.is_empty() {
            self.work.remove(&r);
        }
        held(slot).take()
    }

    /// Zero the keys lent for every vault `which` picks.
    fn revoke_work(&mut self, which: impl Fn(VaultRef) -> bool) {
        self.revoke_slots(|r, _| which(r));
    }

    /// Zero the keys of every lent slot `which` picks.
    fn revoke_slots(&mut self, which: impl Fn(VaultRef, &Work) -> bool) {
        let mut gone = Vec::new();
        self.work.retain(|r, list| {
            list.retain(|slot| {
                let pick = which(*r, slot);
                if pick {
                    gone.push(slot.clone());
                }
                !pick
            });
            !list.is_empty()
        });
        // Flag them all first: each work stops at its next row.
        for slot in &gone {
            slot.revoking.store(true, Ordering::Release);
        }
        for slot in gone {
            // Waits for at most one row's decrypt.
            *held(&slot) = None;
        }
    }

    /// An era bump: every ticket goes stale, so every unlock's key goes.
    fn bump_era(&mut self) {
        self.era += 1;
        self.revoke_slots(|_, w| w.candidate);
    }

    /// Lock every vault idle past its timeout.
    fn sweep(&mut self, mono: Instant, wall: SystemTime) -> Vec<VaultRef> {
        let mut expired: Vec<VaultRef> = self
            .vaults
            .iter()
            .filter(|(_, res)| res.expired(mono, wall))
            .map(|(r, _)| *r)
            .collect();
        for r in &expired {
            self.evict(*r);
        }
        expired.sort();
        expired
    }
}

type Hook = std::sync::Arc<dyn Fn(KeyringChange) + Send + Sync>;

/// How long an unlocked vault still has ([`Keyring::idle_left`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleLeft {
    pub left: Duration,
    /// The vault's whole idle limit.
    pub limit: Duration,
}

/// Changes to announce once every lock is released ([`Keyring::emit`]).
pub type Changes = Vec<KeyringChange>;

fn idle_locks(refs: Vec<VaultRef>) -> Changes {
    refs.into_iter()
        .map(|vault| KeyringChange::Locked {
            vault,
            reason: LockReason::Idle,
        })
        .collect()
}

thread_local! {
    /// Events held back on this thread by [`deferring`], with the hook each
    /// one goes to.
    static DEFERRED: std::cell::RefCell<Option<Vec<(Hook, KeyringChange)>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` with every keyring event raised on this thread held back until
/// `f` has returned, so hooks never run under the locks `f` takes (session,
/// cache connection). Nested calls defer to the outermost one.
pub fn deferring<T>(f: impl FnOnce() -> T) -> T {
    let outermost = DEFERRED.with(|d| {
        let mut d = d.borrow_mut();
        if d.is_some() {
            false
        } else {
            *d = Some(Vec::new());
            true
        }
    });
    if !outermost {
        return f();
    }
    /// Delivers the held events when `f` is done (or unwinds).
    struct Flush;
    impl Drop for Flush {
        fn drop(&mut self) {
            let held = DEFERRED.with(|d| d.borrow_mut().take()).unwrap_or_default();
            for (cb, change) in held {
                cb(change);
            }
        }
    }
    let _flush = Flush;
    f()
}

#[derive(Default)]
pub struct Keyring {
    inner: Mutex<Inner>,
    on_change: Mutex<Option<Hook>>,
}

/// Idle timeout from the vault's setting; at least one minute.
fn idle_for(minutes: u32) -> Duration {
    Duration::from_secs(u64::from(minutes.max(1)) * 60)
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    /// Called after every lock and unlock, never with the keyring lock held
    /// (nor, for changes coming from the cache, the cache's).
    pub fn set_on_change(&self, f: impl Fn(KeyringChange) + Send + Sync + 'static) {
        if let Ok(mut slot) = self.on_change.lock() {
            *slot = Some(std::sync::Arc::new(f));
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run `f` on the keyring with every expired vault locked first. Returns
    /// the idle locks for the caller to announce once its locks are released.
    fn live_quiet<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> (T, Changes) {
        let mut inner = self.lock_inner();
        let expired = inner.sweep(Instant::now(), SystemTime::now());
        (f(&mut inner), idle_locks(expired))
    }

    /// [`Self::live_quiet`], announcing the idle locks itself.
    fn live<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        let (out, changes) = self.live_quiet(f);
        self.emit(changes);
        out
    }

    /// Announce changes: now, or when the enclosing [`deferring`] call on
    /// this thread ends. The hook is cloned out first, so it may call back
    /// into the keyring.
    pub fn emit(&self, changes: impl IntoIterator<Item = KeyringChange>) {
        let Some(cb) = self.on_change.lock().ok().and_then(|cb| cb.clone()) else {
            return;
        };
        let changes: Vec<KeyringChange> = changes.into_iter().collect();
        let now = DEFERRED.with(|d| match d.borrow_mut().as_mut() {
            Some(held) => {
                held.extend(changes.iter().map(|c| (cb.clone(), *c)));
                false
            }
            None => true,
        });
        if now {
            for change in changes {
                cb(change);
            }
        }
    }

    /// Start an unlock of `r`. Capture this before deriving the key.
    pub fn begin(&self, r: VaultRef) -> Ticket {
        Ticket {
            vault: r,
            epoch: self.lock_inner().epoch(r),
        }
    }

    /// Make `key` resident for the vault `state` describes, if it opens the
    /// state's verifier and nothing locked the vault since `ticket` was
    /// taken, with its index built from the cached `rows` (of cache
    /// `revision`) before anyone hears of the unlock. An already unlocked
    /// vault is replaced (same vault, fresh key).
    pub fn adopt(
        &self,
        ticket: Ticket,
        state: &VaultState,
        key: LockedKey,
        rows: &[ApiSecret],
        revision: u64,
    ) -> Result<(), UnlockError> {
        let changes = self.adopt_quiet(ticket, state, key, rows, revision)?;
        self.emit(changes);
        Ok(())
    }

    /// [`Self::adopt`] for a caller holding the cache lock: the changes are
    /// announced by the caller once it lets go.
    pub fn adopt_quiet(
        &self,
        ticket: Ticket,
        state: &VaultState,
        key: LockedKey,
        rows: &[ApiSecret],
        revision: u64,
    ) -> Result<Changes, UnlockError> {
        self.adopt_quiet_if(ticket, state, key, rows, revision, || true)
    }

    /// [`Self::adopt_quiet`], inserting the key only if `allowed` still says
    /// yes. It is asked last, under the keyring lock, after the rows are
    /// decrypted and indexed (which takes a while), right before the key
    /// goes in: the OS session check, so a screen that locked meanwhile
    /// (its notification late or lost) never gets a resident key.
    pub fn adopt_quiet_if(
        &self,
        ticket: Ticket,
        state: &VaultState,
        key: LockedKey,
        rows: &[ApiSecret],
        revision: u64,
        allowed: impl FnOnce() -> bool,
    ) -> Result<Changes, UnlockError> {
        let candidate = self.lend_candidate(ticket, key)?;
        self.adopt_candidate_quiet(candidate, state, rows, revision, allowed)
    }

    /// Register a freshly derived `key` for the unlock that took `ticket`,
    /// in the same step that checks the ticket: from here on any lock of the
    /// vault zeroes it ([`Candidate`]). Call it where the key was derived.
    pub fn lend_candidate(&self, ticket: Ticket, key: LockedKey) -> Result<Candidate, UnlockError> {
        let mut inner = self.lock_inner();
        if inner.epoch(ticket.vault) != ticket.epoch {
            return Err(UnlockError::Superseded);
        }
        let slot = inner.lend_as(ticket.vault, WorkKeys { key, team: None }, true);
        Ok(Candidate { ticket, slot })
    }

    /// [`Self::adopt_quiet_if`] for a key already lent as `candidate`: it is
    /// checked, given its team keys and used for the list where it is lent,
    /// so a lock at any point zeroes it.
    pub fn adopt_candidate_quiet(
        &self,
        candidate: Candidate,
        state: &VaultState,
        rows: &[ApiSecret],
        revision: u64,
        allowed: impl FnOnce() -> bool,
    ) -> Result<Changes, UnlockError> {
        let (ticket, work) = (candidate.ticket, &candidate.slot);
        let r = ticket.vault;
        if state.id != r.id || state_kind(state) != r.kind {
            return Err(UnlockError::BadState);
        }
        usable(state)?;
        {
            let Some(mut keys) = borrowed(work) else {
                return Err(UnlockError::Superseded);
            };
            let keys = keys.as_mut().ok_or(UnlockError::Superseded)?;
            if !opens_verifier(keys.key.key(), &state.verifier) {
                return Err(UnlockError::VerifierMismatch);
            }
            // Membership keys that don't open leave nothing readable: no
            // unlock.
            keys.prepare(r, state).map_err(|_| UnlockError::Crypto)?;
        }
        let built = rebuild_index(work, rows);
        let (adopted, mut changes) = self.live_quiet(|inner| {
            let keys = inner.take_back(r, work);
            let (Some(index), Some(WorkKeys { key, team })) = (built, keys) else {
                return Err(UnlockError::Superseded);
            };
            drop(team);
            if inner.epoch(r) != ticket.epoch {
                return Err(UnlockError::Superseded);
            }
            if !allowed() {
                return Err(UnlockError::SessionClosed);
            }
            // A replaced key's work (a rebuild with the old key) ends here.
            inner.revoke_work(|v| v == r);
            inner.unlocks += 1;
            let unlock = inner.unlocks;
            inner.vaults.insert(
                r,
                Resident {
                    key,
                    index: Some(index),
                    revision,
                    access: access_of(state),
                    idle: idle_for(state.auto_lock_minutes),
                    last_mono: Instant::now(),
                    last_wall: SystemTime::now(),
                    unlock,
                },
            );
            Ok(())
        });
        if let Err(e) = adopted {
            // Expired vaults were still locked: announce them.
            self.emit(changes);
            return Err(e);
        }
        changes.push(KeyringChange::Unlocked { vault: r });
        Ok(changes)
    }

    pub fn is_unlocked(&self, r: VaultRef) -> bool {
        self.live(|inner| inner.vaults.contains_key(&r))
    }

    pub fn unlocked(&self) -> Vec<VaultRef> {
        let (refs, changes) = self.unlocked_quiet();
        self.emit(changes);
        refs
    }

    /// [`Self::unlocked`] for a caller holding the cache lock.
    pub fn unlocked_quiet(&self) -> (Vec<VaultRef>, Changes) {
        let (mut refs, changes) = self.live_quiet(|inner| inner.vaults.keys().copied().collect::<Vec<_>>());
        refs.sort();
        (refs, changes)
    }

    /// Borrow the vault's key for one operation. The key is never copied
    /// out; `f` runs under the keyring lock, so keep it short (decrypting a
    /// list is; a network call is not).
    pub fn with_key<T>(&self, r: VaultRef, f: impl FnOnce(&Key32) -> T) -> Option<T> {
        self.live(|inner| inner.vaults.get(&r).map(|res| f(res.key.key())))
    }

    /// The cache changed (sync, list refresh): bring the resident vault up
    /// to `snap` (`None`: the vault is gone), unless it already holds that
    /// revision or a newer one. Locks it (`KeyChanged`) when the key no
    /// longer opens the fresh verifier or the team membership changed;
    /// otherwise picks up the idle setting and rebuilds the decrypted list.
    /// Runs under the keyring lock, so the index lands only in the slot it
    /// was built for. Returns true when it locked.
    pub fn refresh(&self, r: VaultRef, snap: Option<&Snapshot>) -> bool {
        let changes = self.refresh_quiet(r, snap);
        let locked = changes.iter().any(
            |c| matches!(c, KeyringChange::Locked { vault, reason } if *vault == r && *reason != LockReason::Idle),
        );
        self.emit(changes);
        locked
    }

    /// [`Self::refresh`] for the cache, which calls it under its own lock
    /// right after a commit, so no read sees the committed rows before the
    /// keyring does.
    ///
    /// The list is rebuilt without the keyring lock (decrypting every row
    /// takes a while), with keys lent through a slot the keyring registers
    /// for the vault ([`WorkKeys`]): a lock meanwhile (sleep, screen lock)
    /// gets the keyring after at most one row and zeroes them there, and
    /// the rebuild stops. The result goes in only if no lock came between.
    pub fn refresh_quiet(&self, r: VaultRef, snap: Option<&Snapshot>) -> Changes {
        enum Step {
            Done(Option<LockReason>),
            Rebuild(WorkSlot),
        }
        let (step, mut changes) = self.live_quiet(|inner| {
            let Some(res) = inner.vaults.get(&r) else {
                return Step::Done(None);
            };
            let Some(snap) = snap else {
                inner.evict(r);
                return Step::Done(Some(LockReason::Removed));
            };
            if snap.revision <= res.revision {
                return Step::Done(None);
            }
            if !opens_verifier(res.key.key(), &snap.state.verifier) || access_of(&snap.state) != res.access {
                inner.evict(r);
                return Step::Done(Some(LockReason::KeyChanged));
            }
            match WorkKeys::new(LockedKey::copy_of(res.key.key()), r, &snap.state) {
                Ok(keys) => Step::Rebuild(inner.lend(r, keys)),
                // Fresh membership keys that don't open lock it too.
                Err(_) => {
                    inner.evict(r);
                    Step::Done(Some(LockReason::KeyChanged))
                }
            }
        });
        let locked = match step {
            Step::Done(reason) => reason,
            Step::Rebuild(work) => {
                let built = snap.and_then(|snap| Some((snap, rebuild_index(&work, &snap.rows)?)));
                let mut inner = self.lock_inner();
                // Still lent: no lock of this vault since (each rebuild has
                // its own slot, so another refresh never ends this one).
                let current = inner.take_back(r, &work).is_some();
                if let (true, Some((snap, index))) = (current, built) {
                    if let Some(res) = inner.vaults.get_mut(&r) {
                        if snap.revision > res.revision {
                            res.idle = idle_for(snap.state.auto_lock_minutes);
                            res.index = Some(index);
                            res.revision = snap.revision;
                        }
                    }
                }
                None
            }
        };
        if let Some(reason) = locked {
            changes.push(KeyringChange::Locked { vault: r, reason });
        }
        changes
    }

    /// The vault's access narrowed (the cache dropped its rows): lock it and
    /// supersede any unlock of it in flight. For the cache, under its lock.
    pub fn invalidate_quiet(&self, r: VaultRef) -> Changes {
        self.evict_quiet(r, LockReason::KeyChanged)
    }

    /// Lock the vault for `reason` and supersede any unlock of it in
    /// flight, announcing nothing yet. For callers holding the session or
    /// cache lock.
    pub fn evict_quiet(&self, r: VaultRef, reason: LockReason) -> Changes {
        let (was, mut changes) = self.live_quiet(|inner| inner.evict(r));
        if was {
            changes.push(KeyringChange::Locked { vault: r, reason });
        }
        changes
    }

    /// Lock every vault of `kind` and supersede every unlock in flight
    /// (an era bump: other kinds' unlocks in flight are retried by their
    /// caller). For a denial that can't tell which vaults it covers.
    pub fn supersede_kind_quiet(&self, kind: VaultKind, reason: LockReason) -> Changes {
        let mut refs: Vec<VaultRef> = {
            let mut inner = self.lock_inner();
            inner.bump_era();
            inner.revoke_work(|r| r.kind == kind);
            let refs: Vec<VaultRef> = inner.vaults.keys().filter(|r| r.kind == kind).copied().collect();
            for r in &refs {
                inner.vaults.remove(r);
            }
            refs
        };
        refs.sort();
        refs.into_iter()
            .map(|vault| KeyringChange::Locked { vault, reason })
            .collect()
    }

    /// [`Self::lock_all`] for a caller holding the session lock (sign-out
    /// wipers): the changes are announced by the caller once it lets go.
    pub fn lock_all_quiet(&self, reason: LockReason) -> Changes {
        let mut refs: Vec<VaultRef> = {
            let mut inner = self.lock_inner();
            inner.bump_era();
            inner.revoke_work(|_| true);
            inner.vaults.drain().map(|(r, _)| r).collect()
        };
        refs.sort();
        refs.into_iter()
            .map(|vault| KeyringChange::Locked { vault, reason })
            .collect()
    }

    /// Whether an unlock that took `ticket` may still be adopted (nothing
    /// locked the vault since). Checked before queued slow work starts.
    pub fn is_current(&self, ticket: Ticket) -> bool {
        self.lock_inner().epoch(ticket.vault) == ticket.epoch
    }

    /// Read the vault's index. `None` when locked or not built yet.
    pub fn with_index<T>(&self, r: VaultRef, f: impl FnOnce(&VaultIndex) -> T) -> Option<T> {
        self.live(|inner| inner.vaults.get(&r).and_then(|res| res.index.as_ref()).map(f))
    }

    /// Entries of every unlocked vault matching `query` (name, username,
    /// URL host; case- and diacritic-insensitive), at most `limit`. Locked
    /// vaults are skipped; a hit never unlocks anything.
    pub fn search(&self, query: &str, limit: usize) -> Vec<(VaultRef, Item)> {
        let folded = index::fold(query.trim());
        self.live(|inner| {
            let mut refs: Vec<&VaultRef> = inner.vaults.keys().collect();
            refs.sort();
            let mut out = Vec::new();
            for r in refs {
                let Some(idx) = inner.vaults[r].index.as_ref() else {
                    continue;
                };
                for item in idx.items.iter().filter(|i| i.matches(&folded)) {
                    if out.len() == limit {
                        return out;
                    }
                    out.push((*r, item.clone()));
                }
            }
            out
        })
    }

    /// Decrypt one soft row's whole record (detail view) with the resident
    /// key. `None` when locked.
    pub fn open_soft(
        &self,
        r: VaultRef,
        state: &VaultState,
        row: &ApiSecret,
    ) -> Option<Result<murmurvault_core::record::SoftRecord, CryptoError>> {
        self.open_soft_with(r, state, row, |record, _| record)
    }

    /// Decrypt one soft row and use the record while the vault is still
    /// unlocked: `f` runs under the keyring lock, so no lock (idle, screen
    /// lock, sign-out) lands between the decrypt and what `f` does with it
    /// (a clipboard write). Keep `f` short. `None` when locked.
    ///
    /// `f` also gets the unlock the key belongs to ([`Self::unlocked_at`]):
    /// whatever it hands out (a clipboard copy) can be tied to that unlock.
    pub fn open_soft_with<T>(
        &self,
        r: VaultRef,
        state: &VaultState,
        row: &ApiSecret,
        f: impl FnOnce(murmurvault_core::record::SoftRecord, u64) -> T,
    ) -> Option<Result<T, CryptoError>> {
        self.live(|inner| {
            let res = inner.vaults.get(&r)?;
            let unlock = res.unlock;
            Some(
                Opener::new(res.key.key(), r, state)
                    .and_then(|o| o.open_soft(row))
                    .map(|rec| f(rec, unlock)),
            )
        })
    }

    /// Which unlock the vault's resident key came from ([`Self::unlocked_at`],
    /// as handed to [`Self::open_soft_with`]); `None` when locked. Lets a
    /// list shown outside an entry view (the palette) tie a later copy to
    /// the unlock it was shown under.
    pub fn unlock_of(&self, r: VaultRef) -> Option<u64> {
        self.live(|inner| inner.vaults.get(&r).map(|res| res.unlock))
    }

    /// [`Self::with_key`], only while the resident key is still the one from
    /// `unlock`: work begun under one unlock (a quick-unlock enrolment
    /// waiting for Touch ID) never uses the key of a later one.
    pub fn with_key_at<T>(&self, r: VaultRef, unlock: u64, f: impl FnOnce(&Key32) -> T) -> Option<T> {
        self.live(|inner| {
            inner
                .vaults
                .get(&r)
                .filter(|res| res.unlock == unlock)
                .map(|res| f(res.key.key()))
        })
    }

    /// Whether the unlock `unlock` (as handed to [`Self::open_soft_with`])
    /// is still the one resident: false once the vault locked, even if it
    /// was unlocked again since. Locks of other vaults (a kind-wide denial,
    /// which also supersedes every unlock in flight) leave it true.
    pub fn unlocked_at(&self, r: VaultRef, unlock: u64) -> bool {
        self.lock_inner().vaults.get(&r).is_some_and(|res| res.unlock == unlock)
    }

    /// This vault was used from outside the app's windows (auto-type):
    /// its idle timer restarts. A vault already past its timeout locks
    /// instead: activity never revives an expired key.
    pub fn touch(&self, r: VaultRef) {
        self.live(|inner| {
            if let Some(res) = inner.vaults.get_mut(&r) {
                res.touch(Instant::now(), SystemTime::now());
            }
        });
    }

    /// Input in the app: the idle timer of every unlocked vault restarts,
    /// each with its own limit. Vaults already past theirs lock instead, in
    /// the same step, as in [`Self::touch`].
    pub fn touch_all(&self) {
        self.touch_all_at(Instant::now(), SystemTime::now());
    }

    fn touch_all_at(&self, mono: Instant, wall: SystemTime) {
        let expired = {
            let mut inner = self.lock_inner();
            let expired = inner.sweep(mono, wall);
            for res in inner.vaults.values_mut() {
                res.touch(mono, wall);
            }
            expired
        };
        self.emit(idle_locks(expired));
    }

    /// How long until the vault idles out. Asking is not activity: the
    /// timer runs on, and a vault past its limit locks. `None` when locked.
    pub fn idle_left(&self, r: VaultRef) -> Option<IdleLeft> {
        self.idle_left_at(r, Instant::now(), SystemTime::now())
    }

    fn idle_left_at(&self, r: VaultRef, mono: Instant, wall: SystemTime) -> Option<IdleLeft> {
        let (left, expired) = {
            let mut inner = self.lock_inner();
            let expired = inner.sweep(mono, wall);
            let left = inner.vaults.get(&r).map(|res| IdleLeft {
                left: res.left(mono, wall),
                limit: res.idle,
            });
            (left, expired)
        };
        self.emit(idle_locks(expired));
        left
    }

    /// Lock one vault: its key is dropped (zeroed). Also invalidates any
    /// unlock of it still in flight. True if it was unlocked.
    pub fn lock(&self, r: VaultRef, reason: LockReason) -> bool {
        let was = self.lock_inner().evict(r);
        if was {
            self.emit([KeyringChange::Locked { vault: r, reason }]);
        }
        was
    }

    /// Lock everything (screen lock, sleep, quit, sign-out) and invalidate
    /// every unlock in flight.
    pub fn lock_all(&self, reason: LockReason) -> Vec<VaultRef> {
        let changes = self.lock_all_quiet(reason);
        let refs = changes
            .iter()
            .filter_map(|c| match c {
                KeyringChange::Locked { vault, .. } => Some(*vault),
                KeyringChange::Unlocked { .. } => None,
            })
            .collect();
        self.emit(changes);
        refs
    }

    /// Lock every vault idle past its timeout. Call periodically.
    pub fn lock_idle(&self) -> Vec<VaultRef> {
        self.lock_idle_at(Instant::now(), SystemTime::now())
    }

    fn lock_idle_at(&self, mono: Instant, wall: SystemTime) -> Vec<VaultRef> {
        let refs = self.lock_inner().sweep(mono, wall);
        self.emit(idle_locks(refs.clone()));
        refs
    }
}

/// The decrypted list, with the keys lent in `work`, borrowed for one row
/// at a time: `None` once a lock emptied the slot.
fn rebuild_index(work: &WorkSlot, rows: &[ApiSecret]) -> Option<VaultIndex> {
    let mut index = VaultIndex::default();
    for row in rows {
        let keys = borrowed(work)?;
        let item = open_row(keys.as_ref()?, row);
        // Keys and plaintext the decrypt left on this thread's stack go
        // before the keys are let go (a lock may drop them elsewhere).
        crate::locked::wipe_stack();
        drop(keys);
        index.add(item);
    }
    Some(index)
}

/// One row, in its own frame (below the caller's, for its wipe).
#[inline(never)]
fn open_row(keys: &WorkKeys, row: &ApiSecret) -> Result<index::Item, CryptoError> {
    match &keys.team {
        Some(opener) => opener.item(row),
        None => Opener::Private(keys.key.key()).item(row),
    }
}

/// Whether `key` is the key of the vault `state` describes (it opens the
/// verifier): a confirmation that leaves the vault locked.
pub fn is_key_of(state: &VaultState, key: &Key32) -> bool {
    opens_verifier(key, &state.verifier)
}

/// Whether `key` opens the vault's verifier. Opening copies the key into
/// cipher state on the stack: that happens in its own frame, wiped as soon
/// as it returns, before the answer is acted on (a mismatch returns early,
/// a refresh may evict before any `Opener` would wipe).
fn opens_verifier(key: &Key32, verifier: &str) -> bool {
    let opens = opens_verifier_in(key, verifier);
    crate::locked::wipe_stack();
    opens
}

#[inline(never)]
fn opens_verifier_in(key: &Key32, verifier: &str) -> bool {
    private::check_verifier(key, verifier).is_ok()
}

fn state_kind(state: &VaultState) -> VaultKind {
    if state.team.is_some() || state.kind.as_deref() == Some("team") {
        VaultKind::Team
    } else {
        VaultKind::Private
    }
}

/// Refuse states that can't be unlocked on this device.
fn usable(state: &VaultState) -> Result<(), UnlockError> {
    if let Some(team) = &state.team {
        if team.member.status != "active" {
            return Err(UnlockError::MembershipPending);
        }
    }
    Ok(())
}

fn kdf_params(state: &VaultState) -> KdfParams {
    let p = &state.kdf.params;
    KdfParams {
        algo: p.algo.clone(),
        ops: p.ops,
        mem: p.mem,
        alg: p.alg,
    }
}

/// Passphrase → key (Argon2id with the vault's stored params: slow, run it
/// off the UI thread). The passphrase is the UTF-8 the person typed, with
/// no normalisation (web rule).
pub fn derive_with_passphrase(state: &VaultState, passphrase: &[u8]) -> Result<LockedKey, UnlockError> {
    let derived = derive_with_passphrase_in(state, passphrase);
    // The KEK, the unwrapped key and their moves stayed in the frames below.
    crate::locked::wipe_stack();
    derived
}

#[inline(never)]
fn derive_with_passphrase_in(state: &VaultState, passphrase: &[u8]) -> Result<LockedKey, UnlockError> {
    usable(state)?;
    let derived = private::unlock_with_passphrase(
        passphrase,
        &state.kdf.salt,
        &kdf_params(state),
        &state.mk_wrapped_by_passphrase,
        &state.verifier,
    );
    // Copied from where it lies, then zeroed there (`derived` drops in place).
    match &derived {
        Ok(key) => Ok(LockedKey::copy_of(key)),
        Err(CryptoError::Decrypt | CryptoError::Verifier) => Err(UnlockError::PassphraseIncorrect),
        Err(CryptoError::KdfParams | CryptoError::Encoding) => Err(UnlockError::BadState),
        Err(_) => Err(UnlockError::Crypto),
    }
}

/// The PRF salt and credential ids to ask the authenticator for: one tap
/// over every linked passkey, the vault's single salt (web rule).
pub fn passkey_request(state: &VaultState) -> Result<(String, Vec<String>), UnlockError> {
    usable(state)?;
    let first = state.wrappers.first().ok_or(UnlockError::PasskeyNoneLinked)?;
    Ok((
        first.prf_salt.clone(),
        state.wrappers.iter().map(|w| w.credential_id.clone()).collect(),
    ))
}

/// PRF output from the passkey `credential_id` answered with → key.
pub fn derive_with_prf(state: &VaultState, credential_id: &str, prf_output: &[u8]) -> Result<LockedKey, UnlockError> {
    let derived = derive_with_prf_in(state, credential_id, prf_output);
    // As in `derive_with_passphrase`.
    crate::locked::wipe_stack();
    derived
}

#[inline(never)]
fn derive_with_prf_in(state: &VaultState, credential_id: &str, prf_output: &[u8]) -> Result<LockedKey, UnlockError> {
    usable(state)?;
    let wrapper = state
        .wrappers
        .iter()
        .find(|w| w.credential_id == credential_id)
        .ok_or(UnlockError::PasskeyNotLinked)?;
    let derived = private::unlock_with_prf(prf_output, &wrapper.mk_wrapped_by_passkey, &state.verifier);
    // As in `derive_with_passphrase`.
    match &derived {
        Ok(key) => Ok(LockedKey::copy_of(key)),
        Err(CryptoError::Verifier) => Err(UnlockError::VerifierMismatch),
        Err(_) => Err(UnlockError::Crypto),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use murmurvault_client::types::{KdfDto, KdfParamsDto, PasskeyWrapper};
    use murmurvault_core::aead;
    use rand_core::OsRng;

    use super::*;

    /// A vault whose MK is wrapped under passphrase "correct horse" with
    /// the cheapest params the KDF accepts, and under a fake PRF output.
    pub(crate) fn fixture(r: VaultRef) -> (VaultState, Key32, Vec<u8>) {
        let mk = Key32::generate(&mut OsRng);
        let params = KdfParams {
            algo: "argon2id".into(),
            ops: 1,
            mem: 8192,
            alg: murmurvault_core::kdf::ALG_ARGON2ID13,
        };
        let salt = [7u8; 16];
        let kek = murmurvault_core::kdf::derive_kek(b"correct horse", &salt, &params).unwrap();
        let wrapped = aead::wrap(&mut OsRng, &kek, mk.expose(), None);
        let verifier = aead::wrap(&mut OsRng, &mk, private::VERIFIER_PLAINTEXT.as_bytes(), None);
        let prf = vec![9u8; 32];
        let prf_kek =
            murmurvault_core::kdf::derive_kek_from_prf(&prf, murmurvault_core::kdf::PrfPurpose::MasterKey).unwrap();
        let by_passkey = aead::wrap(&mut OsRng, &prf_kek, mk.expose(), None);
        let state = VaultState {
            id: r.id,
            kind: (r.kind == VaultKind::Team).then(|| "team".into()),
            name: Some("Work".into()),
            position: 0,
            top_enabled: false,
            top_secrets_total: 0,
            auto_lock_minutes: 5,
            top_window_seconds: 180,
            top_window_expires_at: None,
            mk_wrapped_by_passphrase: wrapped,
            verifier,
            kdf: KdfDto {
                salt: murmurvault_core::encoding::to_b64(&salt),
                params: KdfParamsDto {
                    algo: params.algo,
                    ops: params.ops,
                    mem: params.mem,
                    alg: params.alg,
                },
            },
            wrappers: vec![PasskeyWrapper {
                id: 1,
                credential_id: "cred-a".into(),
                name: "Mac".into(),
                prf_salt: "salt".into(),
                mk_wrapped_by_passkey: by_passkey,
                tk_wrapped_by_passkey: None,
                has_top_key: false,
            }],
            team: None,
        };
        (state, mk, prf)
    }

    fn copy(k: &Key32) -> Key32 {
        Key32::from_bytes(*k.expose())
    }

    #[test]
    fn passphrase_and_passkey_unlock_the_same_key() {
        let r = VaultRef::private(3);
        let (state, mk, prf) = fixture(r);
        assert_eq!(*derive_with_passphrase(&state, b"correct horse").unwrap().key(), mk);
        assert_eq!(
            derive_with_passphrase(&state, b"wrong").unwrap_err(),
            UnlockError::PassphraseIncorrect
        );
        assert_eq!(*derive_with_prf(&state, "cred-a", &prf).unwrap().key(), mk);
        assert_eq!(
            derive_with_prf(&state, "cred-x", &prf).unwrap_err(),
            UnlockError::PasskeyNotLinked
        );
        let (salt, ids) = passkey_request(&state).unwrap();
        assert_eq!((salt.as_str(), ids), ("salt", vec!["cred-a".to_string()]));
    }

    #[test]
    fn a_session_closed_at_insertion_keeps_the_key_out() {
        let k = Keyring::new();
        let r = VaultRef::private(4);
        let (state, mk, _) = fixture(r);
        let asked = std::cell::Cell::new(false);
        let refused = k.adopt_quiet_if(k.begin(r), &state, LockedKey::new(copy(&mk)), &[], 1, || {
            asked.set(true);
            false
        });
        assert_eq!(refused.unwrap_err(), UnlockError::SessionClosed);
        assert!(asked.get());
        assert!(!k.is_unlocked(r));
        // Open again: the next unlock goes in.
        k.adopt_quiet_if(k.begin(r), &state, LockedKey::new(mk), &[], 1, || true)
            .unwrap();
        assert!(k.is_unlocked(r));
    }

    #[test]
    fn many_vaults_unlock_at_once_and_lock_separately() {
        let k = Keyring::new();
        let changes = Arc::new(Mutex::new(Vec::new()));
        let log = changes.clone();
        k.set_on_change(move |c| log.lock().unwrap().push(c));
        let (a, b) = (VaultRef::private(1), VaultRef::team(1));
        let (sa, ka, _) = fixture(a);
        let (sb, kb, _) = fixture(b);
        k.adopt(k.begin(a), &sa, LockedKey::new(ka), &[], 1).unwrap();
        k.adopt(k.begin(b), &sb, LockedKey::new(kb), &[], 1).unwrap();
        assert_eq!(k.unlocked(), vec![a, b]);
        assert!(k.lock(a, LockReason::Manual));
        assert!(!k.is_unlocked(a));
        assert!(k.with_key(b, |_| ()).is_some());
        assert_eq!(k.lock_all(LockReason::ScreenLocked), vec![b]);
        assert!(k.unlocked().is_empty());
        assert_eq!(
            changes.lock().unwrap().last(),
            Some(&KeyringChange::Locked {
                vault: b,
                reason: LockReason::ScreenLocked
            })
        );
    }

    #[test]
    fn a_lock_during_an_unlock_wins() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let ticket = k.begin(r);
        k.lock(r, LockReason::Manual);
        assert_eq!(
            k.adopt(ticket, &state, LockedKey::new(copy(&mk)), &[], 1).unwrap_err(),
            UnlockError::Superseded
        );
        let ticket = k.begin(r);
        k.lock_all(LockReason::SignedOut);
        assert_eq!(
            k.adopt(ticket, &state, LockedKey::new(copy(&mk)), &[], 1).unwrap_err(),
            UnlockError::Superseded
        );
        // Another vault's lock doesn't disturb this unlock.
        let ticket = k.begin(r);
        k.lock(VaultRef::team(1), LockReason::Manual);
        k.adopt(ticket, &state, LockedKey::new(mk), &[], 1).unwrap();
    }

    #[test]
    fn adopt_checks_the_verifier_and_the_vault() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, _, _) = fixture(r);
        let wrong = Key32::generate(&mut OsRng);
        assert_eq!(
            k.adopt(k.begin(r), &state, LockedKey::new(wrong), &[], 1).unwrap_err(),
            UnlockError::VerifierMismatch
        );
        let (_, mk, _) = fixture(r);
        let other = VaultRef::team(1);
        assert_eq!(
            k.adopt(k.begin(other), &state, LockedKey::new(mk), &[], 1).unwrap_err(),
            UnlockError::BadState
        );
    }

    #[test]
    fn idle_vaults_lock_on_either_clock() {
        let k = Keyring::new();
        let (a, b) = (VaultRef::private(1), VaultRef::private(2));
        let (sa, ka, _) = fixture(a);
        let (mut sb, kb, _) = fixture(b);
        sb.auto_lock_minutes = 30;
        k.adopt(k.begin(a), &sa, LockedKey::new(ka), &[], 1).unwrap();
        k.adopt(k.begin(b), &sb, LockedKey::new(kb), &[], 1).unwrap();
        let (mono, wall) = (Instant::now(), SystemTime::now());
        assert!(k.lock_idle_at(mono, wall).is_empty());
        // Six minutes of wall clock (e.g. asleep): A's 5-minute timer is up.
        assert_eq!(k.lock_idle_at(mono, wall + Duration::from_secs(360)), vec![a]);
        // Monotonic time alone also counts.
        assert_eq!(k.lock_idle_at(mono + Duration::from_secs(1801), wall), vec![b]);
    }

    fn snap(state: &VaultState, rows: &[ApiSecret], revision: u64) -> Snapshot {
        Snapshot {
            state: state.clone(),
            rows: rows.to_vec(),
            revision,
        }
    }

    /// A membership whose keys open with `member_key` (an identity seed
    /// wrapped for it; no vault key, so rows would need their own sealed
    /// keys).
    pub(crate) fn team_details(member_key: &Key32, permission: &str) -> murmurvault_client::types::TeamDetails {
        let seed = Key32::generate(&mut OsRng);
        let wrapped = aead::wrap(
            &mut OsRng,
            member_key,
            seed.expose(),
            Some(&murmurvault_core::team::aad::identity()),
        );
        serde_json::from_value(serde_json::json!({
            "keyVersion": 1, "rekeyRequired": false, "ownerName": "O",
            "member": {"id": 1, "role": "member", "scope": "vault", "permission": permission, "status": "active",
              "identitySeedWrapped": wrapped, "boxPublicKey": null, "signPublicKey": null, "topPublicKey": null,
              "topPublicKeySignature": null, "vaultKeySealed": null, "vaultTopKeySealed": null},
            "can": {"create": false, "edit": false, "delete": false, "manageAccess": false}
        }))
        .unwrap()
    }

    #[test]
    fn a_changed_verifier_locks() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        assert!(!k.refresh(r, Some(&snap(&state, &[], 2))));
        let (other, _, _) = fixture(r);
        // A stale snapshot (older than what the slot holds) changes nothing.
        assert!(!k.refresh(r, Some(&snap(&other, &[], 2))));
        assert!(k.is_unlocked(r));
        assert!(k.refresh(r, Some(&snap(&other, &[], 3))));
        assert!(!k.is_unlocked(r));
    }

    #[test]
    fn the_hook_may_call_back_into_the_keyring() {
        let k = Arc::new(Keyring::new());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (hook_k, log) = (k.clone(), seen.clone());
        k.set_on_change(move |c| {
            if let KeyringChange::Locked { vault, .. } = c {
                log.lock().unwrap().push(hook_k.is_unlocked(vault));
            }
        });
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        k.lock(r, LockReason::Manual);
        assert_eq!(*seen.lock().unwrap(), vec![false]);
    }

    #[test]
    fn deferred_events_go_out_when_the_outer_call_ends() {
        let k = Keyring::new();
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = log.clone();
        k.set_on_change(move |c| seen.lock().unwrap().push(c));
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        deferring(|| {
            k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
            deferring(|| k.lock(r, LockReason::Manual));
            assert!(log.lock().unwrap().is_empty(), "held while the outer call runs");
        });
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                KeyringChange::Unlocked { vault: r },
                KeyringChange::Locked {
                    vault: r,
                    reason: LockReason::Manual
                }
            ]
        );
    }

    #[test]
    fn a_ticket_stops_being_current_once_the_vault_locks() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let t = k.begin(r);
        assert!(k.is_current(t));
        k.lock(r, LockReason::Manual);
        assert!(!k.is_current(t));
        let t = k.begin(r);
        assert!(k.lock_all_quiet(LockReason::SignedOut).is_empty());
        assert!(!k.is_current(t), "lock all supersedes every unlock in flight");
    }

    #[test]
    fn a_membership_whose_keys_dont_open_never_unlocks() {
        let k = Keyring::new();
        let r = VaultRef::team(1);
        let (mut state, mk, _) = fixture(r);
        let other = Key32::generate(&mut OsRng);
        state.team = Some(team_details(&other, "edit"));
        assert_eq!(
            k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap_err(),
            UnlockError::Crypto
        );
        assert!(!k.is_unlocked(r));
    }

    #[test]
    fn a_lock_zeroes_the_keys_of_a_rebuild_in_progress() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        // As a refresh (or an unlock's first list) leaves it while it
        // decrypts outside the keyring lock.
        let work = {
            let mut inner = k.lock_inner();
            let copy = LockedKey::copy_of(inner.vaults[&r].key.key());
            inner.lend(r, WorkKeys::new(copy, r, &state).unwrap())
        };
        let rows = [crate::cache::tests::soft(1, "2026-01-01")];
        assert_eq!(rebuild_index(&work, &rows).unwrap().skipped, 1);
        k.lock(r, LockReason::Sleep);
        assert!(held(&work).is_none(), "the lock zeroed the lent keys");
        assert!(rebuild_index(&work, &rows).is_none(), "and the work stops");
        assert!(k.lock_inner().work.is_empty());
    }

    #[test]
    fn a_lock_zeroes_a_candidate_on_its_way_to_adoption() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let candidate = k.lend_candidate(k.begin(r), LockedKey::new(mk)).unwrap();
        k.lock(r, LockReason::Sleep);
        assert!(held(&candidate.slot).is_none(), "zeroed before adoption");
        assert_eq!(
            k.adopt_candidate_quiet(candidate, &state, &[], 1, || true).unwrap_err(),
            UnlockError::Superseded
        );
        assert!(!k.is_unlocked(r));
    }

    #[test]
    fn a_stale_ticket_never_lends_its_key() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (_, mk, _) = fixture(r);
        let ticket = k.begin(r);
        k.lock(r, LockReason::Sleep);
        assert!(k.lend_candidate(ticket, LockedKey::new(mk)).is_err());
        assert!(k.lock_inner().work.is_empty());
    }

    #[test]
    fn a_kind_wide_denial_zeroes_every_unlocks_key() {
        let k = Keyring::new();
        let p = VaultRef::private(1);
        let (_, mk, _) = fixture(p);
        let candidate = k.lend_candidate(k.begin(p), LockedKey::new(mk)).unwrap();
        k.supersede_kind_quiet(VaultKind::Team, LockReason::Removed);
        assert!(held(&candidate.slot).is_none(), "its ticket went stale with the era");
    }

    #[test]
    fn a_dropped_candidate_is_zeroed_and_pruned() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (_, mk, _) = fixture(r);
        let candidate = k.lend_candidate(k.begin(r), LockedKey::new(copy(&mk))).unwrap();
        let slot = candidate.slot.clone();
        drop(candidate);
        assert!(held(&slot).is_none());
        drop(slot);
        let _next = k.lend_candidate(k.begin(r), LockedKey::new(mk)).unwrap();
        assert_eq!(k.lock_inner().work[&r].len(), 1, "the dropped one's slot went");
    }

    #[test]
    fn a_revoking_slot_stops_the_work_before_its_next_row() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let work = k
            .lock_inner()
            .lend(r, WorkKeys::new(LockedKey::new(mk), r, &state).unwrap());
        let rows = [crate::cache::tests::soft(1, "2026-01-01")];
        work.revoking.store(true, Ordering::Release);
        assert!(held(&work).is_some(), "a lock is still waiting for the keys");
        assert!(rebuild_index(&work, &rows).is_none(), "the work gives way");
    }

    #[test]
    fn a_changed_membership_locks() {
        let k = Keyring::new();
        let r = VaultRef::team(1);
        let (mut state, mk, _) = fixture(r);
        state.team = Some(team_details(&mk, "edit"));
        let mut narrowed = state.team.clone().unwrap();
        narrowed.member.permission = "view".into();
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        assert!(!k.refresh(r, Some(&snap(&state, &[], 2))), "same terms");
        state.team = Some(narrowed);
        assert!(k.refresh(r, Some(&snap(&state, &[], 3))), "narrowed permission");
        assert!(!k.is_unlocked(r));
    }

    #[test]
    fn activity_never_revives_an_expired_vault() {
        let k = Keyring::new();
        let changes = Arc::new(Mutex::new(Vec::new()));
        let log = changes.clone();
        k.set_on_change(move |c| log.lock().unwrap().push(c));
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        // Six minutes pass (asleep) before the periodic sweep runs.
        k.lock_inner().vaults.get_mut(&r).unwrap().last_wall -= Duration::from_secs(360);
        k.touch(r);
        assert!(!k.is_unlocked(r));
        assert!(k.with_key(r, |_| ()).is_none());
        assert_eq!(
            changes.lock().unwrap().last(),
            Some(&KeyringChange::Locked {
                vault: r,
                reason: LockReason::Idle
            })
        );
        // Reads lock it too.
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        k.lock_inner().vaults.get_mut(&r).unwrap().last_wall -= Duration::from_secs(360);
        assert!(k.with_index(r, |_| ()).is_none());
        assert!(k.search("", 10).is_empty());
    }

    #[test]
    fn activity_counts_for_every_vault_but_revives_none() {
        let k = Keyring::new();
        let changes = Arc::new(Mutex::new(Vec::new()));
        let (a, b) = (VaultRef::private(1), VaultRef::private(2));
        let (sa, ka, _) = fixture(a);
        let (mut sb, kb, _) = fixture(b);
        sb.auto_lock_minutes = 30;
        k.adopt(k.begin(a), &sa, LockedKey::new(ka), &[], 1).unwrap();
        k.adopt(k.begin(b), &sb, LockedKey::new(kb), &[], 1).unwrap();
        let log = changes.clone();
        k.set_on_change(move |c| log.lock().unwrap().push(c));
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let at = |secs| (mono + Duration::from_secs(secs), wall + Duration::from_secs(secs));

        // Four minutes in, input: both timers restart, each with its limit.
        let (m, w) = at(240);
        k.touch_all_at(m, w);
        let (m, w) = at(480);
        assert!(k.lock_idle_at(m, w).is_empty(), "A's 5 minutes run from the input");

        // Input after A's limit (5 minutes from the last one) locks A, and
        // only restarts B.
        let (m, w) = at(541);
        k.touch_all_at(m, w);
        assert_eq!(k.lock_inner().vaults.keys().copied().collect::<Vec<_>>(), vec![b]);
        assert_eq!(
            *changes.lock().unwrap(),
            vec![KeyringChange::Locked {
                vault: a,
                reason: LockReason::Idle
            }]
        );
        let (m, w) = at(541 + 1799);
        assert!(k.lock_idle_at(m, w).is_empty());
        let (m, w) = at(541 + 1800);
        assert_eq!(k.lock_idle_at(m, w), vec![b]);
    }

    #[test]
    fn activity_after_sleep_revives_nothing() {
        // Asleep the monotonic clock may stand still: the wall clock decides.
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        k.touch_all_at(Instant::now(), SystemTime::now() + Duration::from_secs(301));
        assert!(!k.is_unlocked(r));
    }

    #[test]
    fn asking_for_the_time_left_is_not_activity() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        assert_eq!(k.idle_left(r), None, "locked");
        let (state, mk, _) = fixture(r);
        k.adopt(k.begin(r), &state, LockedKey::new(mk), &[], 1).unwrap();
        let (mono, wall) = (Instant::now(), SystemTime::now());
        k.touch_all_at(mono, wall);
        let secs = Duration::from_secs;
        let left = |m, w| k.idle_left_at(r, mono + secs(m), wall + secs(w));
        let answer = |l| {
            Some(IdleLeft {
                left: secs(l),
                limit: secs(300),
            })
        };
        assert_eq!(left(100, 100), answer(200));
        // Whichever clock is further along.
        assert_eq!(left(100, 250), answer(50));
        assert_eq!(left(299, 100), answer(1));
        // Asked all along, it still locks at its limit.
        assert_eq!(left(300, 300), None);
        assert!(!k.is_unlocked(r));
    }

    #[test]
    fn pending_memberships_never_unlock() {
        let r = VaultRef::team(1);
        let (mut state, _, _) = fixture(r);
        let team: murmurvault_client::types::TeamDetails = serde_json::from_value(serde_json::json!({
            "keyVersion": 1, "rekeyRequired": false, "ownerName": "O",
            "member": {"id": 1, "role": "member", "scope": "vault", "permission": "view", "status": "pending",
              "identitySeedWrapped": null, "boxPublicKey": null, "signPublicKey": null, "topPublicKey": null,
              "topPublicKeySignature": null, "vaultKeySealed": null, "vaultTopKeySealed": null},
            "can": {"create": false, "edit": false, "delete": false, "manageAccess": false}
        }))
        .unwrap();
        state.team = Some(team);
        assert_eq!(
            derive_with_passphrase(&state, b"correct horse").unwrap_err(),
            UnlockError::MembershipPending
        );
    }

    pub(crate) fn row(mk: &Key32, id: u64, tier: &str, json: serde_json::Value) -> ApiSecret {
        let uid = format!("uid{id}");
        let bytes = serde_json::to_vec(&json).unwrap();
        let payload = if tier == "soft" {
            let c = private::seal_soft_json(&mut OsRng, mk, &uid, &bytes);
            serde_json::json!({"ct": c.ct, "nonce": c.nonce})
        } else {
            let c = private::seal_top_json(&mut OsRng, mk, &uid, &bytes);
            serde_json::json!({"meta": {"ct": c.ct, "nonce": c.nonce}, "hasValue": true})
        };
        serde_json::from_value(serde_json::json!({
            "id": id, "uid": uid, "tier": tier, "payload": payload, "createdAt": null, "updatedAt": null
        }))
        .unwrap()
    }

    #[test]
    fn the_index_decrypts_names_and_dies_with_the_lock() {
        let k = Keyring::new();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let rows = vec![
            row(
                &mk,
                1,
                "soft",
                serde_json::json!({"name": "Bank Łódź", "type": "login",
                "fields": {"username": "ada", "password": "hunter2", "url": "https://Bank.example/login"}}),
            ),
            row(
                &mk,
                2,
                "top",
                serde_json::json!({"name": "Root CA", "type": "secure_note"}),
            ),
            row(
                &mk,
                3,
                "soft",
                serde_json::json!({"name": "Odd", "type": "wallet", "fields": {}}),
            ),
            row(
                &Key32::generate(&mut OsRng),
                4,
                "soft",
                serde_json::json!({"name": "Foreign", "type": "login", "fields": {}}),
            ),
        ];
        let counts = |k: &Keyring| k.with_index(r, |i| (i.items.len(), i.skipped));
        assert!(!k.refresh(r, Some(&snap(&state, &rows, 1))), "locked: nothing to build");
        k.adopt(k.begin(r), &state, LockedKey::new(copy(&mk)), &rows, 5)
            .unwrap();
        assert_eq!(counts(&k), Some((2, 2)), "built on unlock");
        k.refresh(r, Some(&snap(&state, &rows[..1], 4)));
        assert_eq!(
            counts(&k),
            Some((2, 2)),
            "an older revision never replaces a newer list"
        );
        k.refresh(r, Some(&snap(&state, &rows[..1], 6)));
        assert_eq!(counts(&k), Some((1, 0)));
        k.refresh(r, Some(&snap(&state, &rows, 7)));
        assert_eq!(counts(&k), Some((2, 2)));
        let hits = k.search("lodz", 10);
        assert_eq!(hits.len(), 1);
        let item = &hits[0].1;
        assert_eq!(item.username.as_ref().unwrap().expose(), "ada");
        assert_eq!(item.url_host.as_ref().unwrap().expose(), "bank.example");
        assert_eq!(k.search("bank.example", 10).len(), 1);
        assert_eq!(k.search("ROOT", 10)[0].1.tier, crate::index::Tier::Top);
        let rec = k.open_soft(r, &state, &rows[0]).unwrap().unwrap();
        assert_eq!(rec.fields["password"].expose(), "hunter2");
        let unlock = k
            .open_soft_with(r, &state, &rows[0], |_, unlock| unlock)
            .unwrap()
            .unwrap();
        assert!(k.unlocked_at(r, unlock));
        k.lock(r, LockReason::Manual);
        assert!(!k.unlocked_at(r, unlock));
        assert!(k.search("", 10).is_empty());
        assert!(k.with_index(r, |_| ()).is_none());
        assert!(k.open_soft(r, &state, &rows[0]).is_none());
        // Unlocked again: a copy from the earlier unlock is still over.
        k.adopt(k.begin(r), &state, LockedKey::new(copy(&mk)), &rows, 8)
            .unwrap();
        assert!(!k.unlocked_at(r, unlock));
        let again = k
            .open_soft_with(r, &state, &rows[0], |_, unlock| unlock)
            .unwrap()
            .unwrap();
        assert!(k.unlocked_at(r, again));
        // A denial of another kind supersedes unlocks in flight everywhere
        // but leaves this vault's resident unlock (and its copies) alone.
        let other = if r.kind == VaultKind::Team {
            VaultKind::Private
        } else {
            VaultKind::Team
        };
        k.supersede_kind_quiet(other, LockReason::Removed);
        assert!(k.unlocked_at(r, again));
    }
}
