//! Lists and delta sync into the ciphertext cache (plan Q15). Mirrors the
//! mobile app's `useVaults.ts` / `sync.ts`:
//!
//! - `GET vaults` and `GET team-vaults` replace the cached lists; a vault
//!   the server no longer lists loses its cached rows, and the removal hooks
//!   let later modules drop its unlock state and quick-unlock wraps. A 404
//!   on `team-vaults` means the server has team vaults switched off: no team
//!   UI, and any team data held here is dropped like an ended membership.
//! - `GET …/sync?since=cursor` upserts changed rows, drops ids missing from
//!   `live_ids` and stores the cursor verbatim. One sync per vault at a
//!   time; a caller arriving while one runs waits for it and shares its
//!   result. A 404 (vault deleted, access revoked) drops the vault and its
//!   rows at once. Team vaults always sync in full (see `sync_now`).
//! - Answers are ordered by when their request went out: an older answer
//!   never overwrites (or adds, or removes) a vault a newer one wrote.
//! - Every cache write runs through [`Session::with_generation`]: an answer
//!   that arrives after sign-out, a 401 wipe or a new sign-in is dropped
//!   unseen, and can't interleave with the wipe.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use murmurvault_client::types::{ApiTeamVault, ApiVault, VaultKind, VaultRef, VaultSync};
use murmurvault_client::{ApiError, ErrorCode, Session};
use serde::Serialize;

use crate::cache::{Cache, CacheError, TeamList};

/// Why a list refresh or a sync didn't land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// The server or the network said no (the session rules already ran).
    Api(ApiError),
    Cache(CacheError),
    /// The session changed (sign-out, 401, new sign-in) while the request
    /// was out; nothing was written.
    SessionChanged,
}

impl SyncError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Api(e) => e.code.as_str(),
            Self::Cache(e) => e.code(),
            Self::SessionChanged => "E_SESSION_CHANGED",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::Api(e) => e.status,
            _ => 0,
        }
    }
}

impl From<ApiError> for SyncError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl From<CacheError> for SyncError {
    fn from(e: CacheError) -> Self {
        Self::Cache(e)
    }
}

pub type Result<T> = std::result::Result<T, SyncError>;

/// The server side of a sync. [`ApiRemote`] in the app; a fake in tests.
/// Every call names the session generation it is for: a request is only
/// sent with that session's token.
pub trait Remote: Send + Sync + 'static {
    fn vaults(&self, generation: u64) -> impl Future<Output = std::result::Result<Vec<ApiVault>, ApiError>> + Send;
    fn team_vaults(
        &self,
        generation: u64,
    ) -> impl Future<Output = std::result::Result<Vec<ApiTeamVault>, ApiError>> + Send;
    fn sync(
        &self,
        generation: u64,
        id: u64,
        since: Option<String>,
    ) -> impl Future<Output = std::result::Result<VaultSync<ApiVault>, ApiError>> + Send;
    fn team_sync(
        &self,
        generation: u64,
        id: u64,
        since: Option<String>,
    ) -> impl Future<Output = std::result::Result<VaultSync<ApiTeamVault>, ApiError>> + Send;
}

/// `/api/v1` through the session: each request carries the token of the
/// session it was sent for (or isn't sent), and 401 / 423 / 426 apply to
/// that session.
pub struct ApiRemote(pub Arc<Session>);

impl ApiRemote {
    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        generation: u64,
        path: String,
        since: Option<String>,
    ) -> std::result::Result<T, ApiError> {
        let session = &self.0;
        let bearer = match session.credential() {
            Some((g, bearer)) if g == generation => bearer,
            _ => return Err(ApiError::new(murmurvault_client::ErrorCode::SignedOut)),
        };
        let query: Vec<(&str, &str)> = since.as_deref().map(|s| vec![("since", s)]).unwrap_or_default();
        let result = session.api().get_data::<T>(&bearer, &path, &query).await;
        if let Err(e) = &result {
            session.on_error(generation, e);
        }
        result
    }
}

impl Remote for ApiRemote {
    async fn vaults(&self, generation: u64) -> std::result::Result<Vec<ApiVault>, ApiError> {
        self.get(generation, "vaults".into(), None).await
    }

    async fn team_vaults(&self, generation: u64) -> std::result::Result<Vec<ApiTeamVault>, ApiError> {
        self.get(generation, "team-vaults".into(), None).await
    }

    async fn sync(
        &self,
        generation: u64,
        id: u64,
        since: Option<String>,
    ) -> std::result::Result<VaultSync<ApiVault>, ApiError> {
        self.get(generation, format!("vaults/{id}/sync"), since).await
    }

    async fn team_sync(
        &self,
        generation: u64,
        id: u64,
        since: Option<String>,
    ) -> std::result::Result<VaultSync<ApiTeamVault>, ApiError> {
        self.get(generation, format!("team-vaults/{id}/sync"), since).await
    }
}

/// Both lists as the cache holds them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lists {
    pub vaults: Vec<ApiVault>,
    pub team_vaults: Vec<ApiTeamVault>,
    /// False while the server answers 404 on `team-vaults` (or before the
    /// first answer): the app shows no team UI at all.
    pub team_available: bool,
}

/// What changed in the cache, for the UI to re-read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "what", rename_all = "camelCase")]
pub enum Change {
    Lists,
    Vault { vault: VaultRef },
}

type Hook<T> = Arc<dyn Fn(T) + Send + Sync>;

/// One single-flight slot: the async lock serialises runs, `done` counts
/// finished ones, and the lock keeps the latest result with the session
/// generation it ran for, for callers that waited on it.
#[derive(Default)]
struct Slot {
    run: tokio::sync::Mutex<Option<(u64, Result<bool>)>>,
    done: AtomicU64,
}

pub struct Syncer<R: Remote> {
    session: Arc<Session>,
    cache: Arc<Cache>,
    remote: R,
    slots: Mutex<HashMap<VaultRef, Arc<Slot>>>,
    lists: Slot,
    on_removed: Mutex<Vec<Hook<VaultRef>>>,
    on_change: Mutex<Option<Hook<Change>>>,
    /// Orders answers by when their request went out. Every request (list,
    /// sync) takes the next ticket before it's sent; `written` keeps, per
    /// vault, the ticket of the last committed change to it (a list that
    /// changed its row, a sync, a 404 removal, which takes a ticket when it
    /// commits). An answer older than that leaves the vault alone: a list
    /// doesn't update, add or remove it, and a sync writes nothing (rows and
    /// the keys that open them always land together). So a slow list can't
    /// undo a newer sync or bring back a vault a 404 dropped, and a slow
    /// sync can't put back rows from an access scope a newer list ended.
    tickets: AtomicU64,
    written: Mutex<HashMap<VaultRef, u64>>,
    /// Barrier tickets for a whole kind (a denial that couldn't tell which
    /// vaults it covers): no sync older than it lands for that kind.
    kind_barriers: Mutex<HashMap<VaultKind, u64>>,
}

impl<R: Remote> Syncer<R> {
    pub fn new(session: Arc<Session>, cache: Arc<Cache>, remote: R) -> Self {
        Self {
            session,
            cache,
            remote,
            slots: Mutex::new(HashMap::new()),
            lists: Slot::default(),
            on_removed: Mutex::new(Vec::new()),
            on_change: Mutex::new(None),
            tickets: AtomicU64::new(0),
            written: Mutex::new(HashMap::new()),
            kind_barriers: Mutex::new(HashMap::new()),
        }
    }

    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    /// Called (outside every lock) for each vault the server stopped
    /// listing, after its cached rows are gone.
    pub fn add_on_removed(&self, f: impl Fn(VaultRef) + Send + Sync + 'static) {
        if let Ok(mut hooks) = self.on_removed.lock() {
            hooks.push(Arc::new(f));
        }
    }

    pub fn set_on_change(&self, f: impl Fn(Change) + Send + Sync + 'static) {
        if let Ok(mut slot) = self.on_change.lock() {
            *slot = Some(Arc::new(f));
        }
    }

    fn changed(&self, change: Change) {
        // Called outside the registry lock, so a callback may register.
        let cb = self.on_change.lock().ok().and_then(|cb| cb.clone());
        if let Some(cb) = cb {
            cb(change);
        }
    }

    /// Run `f` under the session `generation` (see
    /// [`Session::with_generation`]), with keyring events from the cache
    /// commits it makes delivered only after the session lock is released.
    fn under<T>(&self, generation: u64, f: impl FnOnce() -> T) -> Option<T> {
        crate::keyring::deferring(|| self.session.with_generation(generation, f))
    }

    /// A denial is a barrier as of now for what it covers.
    fn bar(&self, denial: crate::cache::Denial) {
        let ticket = self.ticket();
        self.record(ticket, denial.vaults);
        let mut kinds = self.kind_barriers.lock().unwrap_or_else(|p| p.into_inner());
        for kind in denial.kinds {
            let t = kinds.entry(kind).or_insert(0);
            *t = (*t).max(ticket);
        }
    }

    /// Whether a change newer than `ticket` was committed for `r` (or a
    /// denial barred its whole kind since).
    fn barred(&self, ticket: u64, r: VaultRef) -> bool {
        let kind_bar = self
            .kind_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&r.kind)
            .is_some_and(|&t| t > ticket);
        kind_bar || self.newer_than(ticket).contains(&r)
    }

    /// Take a ticket for a request about to go out.
    fn ticket(&self) -> u64 {
        self.tickets.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Vaults whose cached state came from an answer newer than `ticket`.
    fn newer_than(&self, ticket: u64) -> HashSet<VaultRef> {
        let written = self.written.lock().unwrap_or_else(|p| p.into_inner());
        written.iter().filter(|(_, &t)| t > ticket).map(|(r, _)| *r).collect()
    }

    /// Record that `refs` now hold the answer of `ticket`. Call inside the
    /// cache commit (under the session lock).
    fn record(&self, ticket: u64, refs: impl IntoIterator<Item = VaultRef>) {
        let mut written = self.written.lock().unwrap_or_else(|p| p.into_inner());
        for r in refs {
            let t = written.entry(r).or_insert(0);
            *t = (*t).max(ticket);
        }
    }

    /// The cache owner name of the session at `generation`, if it is
    /// still the current one. Takes the session lock: never call it inside
    /// `with_generation`.
    fn owner(&self, generation: u64) -> Option<String> {
        match self.session.credential() {
            Some((g, bearer)) if g == generation => Some(bearer.fingerprint()),
            _ => None,
        }
    }

    /// Bind the cache to the current session (launch): data held for
    /// anyone else is cleared. No-op when signed out.
    pub fn bind_to_session(&self) -> Result<()> {
        let generation = self.session.generation();
        let Some(owner) = self.owner(generation) else {
            return Ok(());
        };
        let cleared = self
            .under(generation, || self.cache.bind_owner(&owner))
            .ok_or(SyncError::SessionChanged)??;
        if cleared {
            self.changed(Change::Lists);
        }
        Ok(())
    }

    /// The cached lists of the session `owner` names (offline browse: the
    /// last lists seen online). Empty when the cache holds someone else's.
    pub fn lists_for(&self, owner: &str) -> Result<Lists> {
        if self.cache.owner()?.as_deref() != Some(owner) {
            return Ok(Lists::default());
        }
        self.lists()
    }

    /// The cached lists, whoever they belong to (tests, and callers that
    /// checked the owner).
    pub fn lists(&self) -> Result<Lists> {
        let team_vaults = self.cache.team_vaults()?;
        Ok(Lists {
            vaults: self.cache.vaults()?,
            team_available: self.cache.team_available()?.unwrap_or(!team_vaults.is_empty()),
            team_vaults,
        })
    }

    /// Run `work` once for every caller that arrives before it finishes:
    /// a caller that had to wait gets the result of the run that held the
    /// lock instead of starting another, if that run was for the same
    /// session (generation).
    async fn single_flight<F, Fut>(&self, slot: &Slot, work: F) -> Result<bool>
    where
        F: FnOnce(u64) -> Fut,
        Fut: Future<Output = Result<bool>>,
    {
        self.flight(slot, true, work).await
    }

    /// [`Self::single_flight`]; `share` false never takes another run's
    /// result: the work always runs (after any run in progress).
    async fn flight<F, Fut>(&self, slot: &Slot, share: bool, work: F) -> Result<bool>
    where
        F: FnOnce(u64) -> Fut,
        Fut: Future<Output = Result<bool>>,
    {
        let generation = self.session.generation();
        let seen = slot.done.load(Ordering::Acquire);
        let mut last = slot.run.lock().await;
        if share && slot.done.load(Ordering::Acquire) != seen {
            if let Some((g, result)) = last.as_ref() {
                if *g == generation {
                    return result.clone();
                }
            }
        }
        // The flight, its cache reads, its request and its commit all
        // belong to this one generation.
        let result = work(generation).await;
        *last = Some((generation, result.clone()));
        slot.done.fetch_add(1, Ordering::AcqRel);
        result
    }

    /// Refresh both lists from the server into the cache. Returns true when
    /// the lists landed.
    pub async fn refresh_lists(&self) -> Result<bool> {
        self.single_flight(&self.lists, |generation| self.refresh_lists_now(generation))
            .await
    }

    /// An error from a request: `SessionChanged` when the session moved on
    /// (the request may not even have been sent).
    fn failed(&self, generation: u64, e: ApiError) -> SyncError {
        if self.session.generation() != generation {
            SyncError::SessionChanged
        } else {
            SyncError::Api(e)
        }
    }

    async fn refresh_lists_now(&self, generation: u64) -> Result<bool> {
        // A list that contradicted a newer sync's unlock terms left those
        // vaults denied (which answer is newer can't be told): one more
        // round, with a ticket after that sync, settles them.
        for _ in 0..2 {
            let (landed, conflicted) = self.refresh_lists_round(generation).await?;
            if !conflicted {
                return Ok(landed);
            }
        }
        Ok(true)
    }

    /// One list request and its commit. True with whether a vault came out
    /// conflicted.
    async fn refresh_lists_round(&self, generation: u64) -> Result<(bool, bool)> {
        let owner = self.owner(generation).ok_or(SyncError::SessionChanged)?;
        let ticket = self.ticket();
        let (vaults, team) = tokio::join!(self.remote.vaults(generation), self.remote.team_vaults(generation));
        let team = match &team {
            Ok(list) => Ok(TeamList::Rows(list)),
            Err(e) if e.status == 404 => Ok(TeamList::Off),
            Err(e) => Err(e.clone()),
        };
        // Each half stands on its own: whichever answer arrived is applied
        // (removals, narrowed access, team vaults off) rather than keep
        // showing what it revoked; then the other half's error is reported.
        match (vaults, team) {
            (Ok(vaults), Ok(team)) => {
                let conflicted = self.commit_lists(generation, ticket, &owner, Some(&vaults), team)?;
                Ok((true, conflicted))
            }
            (Ok(vaults), Err(e)) => {
                self.commit_lists(generation, ticket, &owner, Some(&vaults), TeamList::Keep)?;
                Err(self.failed(generation, e))
            }
            (Err(e), Ok(TeamList::Off)) => {
                self.team_off(generation)?;
                Err(self.failed(generation, e))
            }
            (Err(e), Ok(team)) => {
                self.commit_lists(generation, ticket, &owner, None, team)?;
                Err(self.failed(generation, e))
            }
            (Err(e), Err(_)) => Err(self.failed(generation, e)),
        }
    }

    /// Write a list answer under the session at `generation`, record its
    /// ticket for what it changed, then fire hooks.
    fn commit_lists(
        &self,
        generation: u64,
        ticket: u64,
        owner: &str,
        vaults: Option<&[ApiVault]>,
        team: TeamList<'_>,
    ) -> Result<bool> {
        let (removed, conflicted) = self
            .under(
                generation,
                || -> std::result::Result<(Vec<VaultRef>, bool), CacheError> {
                    // Vaults with a newer committed change keep it: this list
                    // is older for them.
                    let skip = self.newer_than(ticket);
                    let write = self.cache.write_lists(owner, vaults, team, &skip).inspect_err(|_| {
                        // The answer still stands: what it took away goes (keys
                        // evicted, no unlock) until a write settles it, and no
                        // sync already out may settle it with older rows.
                        self.bar(self.cache.deny_lists(vaults, team));
                    })?;
                    // Only after the commit: a failed write records nothing.
                    self.record(ticket, write.written);
                    // Narrowed access is a barrier as of now: a sync that
                    // started before this commit (it may carry rows and access
                    // from before the narrowing) never lands for these vaults.
                    self.record(self.ticket(), write.narrowed);
                    // Same for removals: no sync already out may bring a removed
                    // vault's rows back.
                    self.record(self.ticket(), write.removed.iter().copied());
                    // And for new unlock terms: a sync already out may carry the
                    // old passphrase wrap, which must not come back.
                    self.record(self.ticket(), write.rekeyed.iter().copied());
                    Ok((write.removed, !write.conflicted.is_empty()))
                },
            )
            .ok_or(SyncError::SessionChanged)??;
        self.removed(&removed);
        self.changed(Change::Lists);
        Ok(conflicted)
    }

    /// The server has team vaults off: drop every team vault (a barrier
    /// ticket at commit, like a 404).
    fn team_off(&self, generation: u64) -> Result<()> {
        let removed = self
            .under(generation, || -> std::result::Result<Vec<VaultRef>, CacheError> {
                let removed = self.cache.drop_team().inspect_err(|_| {
                    self.bar(self.cache.deny_team());
                })?;
                self.record(self.ticket(), removed.iter().copied());
                Ok(removed)
            })
            .ok_or(SyncError::SessionChanged)??;
        self.removed(&removed);
        self.changed(Change::Lists);
        Ok(())
    }

    fn removed(&self, refs: &[VaultRef]) {
        if refs.is_empty() {
            return;
        }
        // Flight slots stay: a request still out for a removed vault keeps
        // its slot, so a re-added vault's sync waits for it.
        // Snapshot, then call outside the registry lock.
        let hooks: Vec<Hook<VaultRef>> = self.on_removed.lock().map(|h| h.clone()).unwrap_or_default();
        for r in refs {
            for hook in &hooks {
                hook(*r);
            }
        }
    }

    fn slot(&self, r: VaultRef) -> Arc<Slot> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        slots.entry(r).or_default().clone()
    }

    /// Delta-sync one vault. Ok(false) when the cache no longer lists it
    /// (removed meanwhile; only a list refresh adds vaults), or when a
    /// newer change to it landed while the request was out, twice.
    pub async fn sync(&self, r: VaultRef) -> Result<bool> {
        let slot = self.slot(r);
        self.single_flight(&slot, |generation| self.sync_now(generation, r))
            .await
    }

    /// [`Self::sync`] whose request goes out after this call: a sync
    /// already out when an entry was written may not have its change, so a
    /// write waits for it and then runs its own.
    pub async fn sync_fresh(&self, r: VaultRef) -> Result<bool> {
        let slot = self.slot(r);
        self.flight(&slot, false, |generation| self.sync_now(generation, r))
            .await
    }

    /// The vault is gone for this account (404: deleted, access ended):
    /// drop it and its rows now, for the session the 404 answered. A 404 is
    /// the server's latest word, so it takes a ticket as it commits: only a
    /// list requested after it can bring the vault back.
    fn forget(&self, generation: u64, r: VaultRef) -> Result<()> {
        let removed = self
            .under(generation, || -> std::result::Result<bool, CacheError> {
                // A barrier even if the removal isn't written: no sync
                // already out may bring the vault back.
                self.record(self.ticket(), [r]);
                let removed = self.cache.remove_vault(r).inspect_err(|_| self.cache.deny_vault(r))?;
                Ok(removed)
            })
            .ok_or(SyncError::SessionChanged)??;
        if removed {
            self.removed(&[r]);
            self.changed(Change::Lists);
        }
        Ok(())
    }

    async fn sync_now(&self, generation: u64, r: VaultRef) -> Result<bool> {
        // A sync that loses to a newer change (usually a list refresh that
        // changed this vault's membership) is dropped whole and asked again
        // once, against the newer state.
        for _ in 0..2 {
            match self.sync_once(generation, r).await? {
                Some(applied) => {
                    if applied {
                        self.changed(Change::Vault { vault: r });
                    }
                    return Ok(applied);
                }
                None => continue,
            }
        }
        Ok(false)
    }

    /// One request + commit. `None` when a newer change to the vault was
    /// committed while the request was out (nothing written).
    async fn sync_once(&self, generation: u64, r: VaultRef) -> Result<Option<bool>> {
        // Read under the flight's session: never another account's cursor.
        // The ticket is taken in the same critical section as the cursor
        // (list commits record their barriers under that lock too): a
        // commit that drops the rows and cursor either comes first (we read
        // no cursor) or bars this sync.
        let held = self
            .under(
                generation,
                || -> std::result::Result<Option<(Option<String>, u64)>, CacheError> {
                    if !self.cache.has_vault(r)? {
                        return Ok(None);
                    }
                    let cursor = self.cache.sync_info(r)?.and_then(|i| i.cursor);
                    Ok(Some((cursor, self.ticket())))
                },
            )
            .ok_or(SyncError::SessionChanged)??;
        let Some((cursor, ticket)) = held else {
            return Ok(Some(false));
        };
        let now = unix_now();
        let not_found = |e: &ApiError| e.status == 404;
        match r.kind {
            VaultKind::Private => {
                let since = cursor;
                let sync = match self.remote.sync(generation, r.id, since).await {
                    Err(e) if not_found(&e) => {
                        self.forget(generation, r)?;
                        return Err(e.into());
                    }
                    other => other.map_err(|e| self.failed(generation, e))?,
                };
                if sync.vault.id != r.id {
                    return Err(ApiError::new(ErrorCode::BadResponse).into());
                }
                self.commit_sync(generation, ticket, r, || self.cache.apply_sync(&sync, now))
            }
            VaultKind::Team => {
                let sync = self.team_full_sync(generation, r).await?;
                self.commit_sync(generation, ticket, r, || self.cache.apply_team_sync(&sync, now))
            }
        }
    }

    /// A full team sync (always: the server's cursor follows entry updates
    /// only, so a grant of an older entry or a changed access scope, a new
    /// key seal/wrap on old rows, would never arrive as a delta), checked
    /// for consistency and asked once more when it isn't.
    ///
    /// The server builds the rows and live ids in one transaction but the
    /// membership's counts outside it; a grant removed in between yields a
    /// revoked row next to the already-lowered count, and once committed
    /// that count would stop later list refreshes from noticing the
    /// change. An answer whose rows don't match its own counts is never
    /// committed.
    async fn team_full_sync(&self, generation: u64, r: VaultRef) -> Result<VaultSync<ApiTeamVault>> {
        for _ in 0..2 {
            let sync = match self.remote.team_sync(generation, r.id, None).await {
                Err(e) if e.status == 404 => {
                    self.forget(generation, r)?;
                    return Err(e.into());
                }
                other => other.map_err(|e| self.failed(generation, e))?,
            };
            if sync.vault.id != r.id {
                return Err(ApiError::new(ErrorCode::BadResponse).into());
            }
            if team_sync_consistent(&sync) {
                return Ok(sync);
            }
        }
        Err(ApiError::new(ErrorCode::BadResponse).into())
    }

    /// Apply a sync answer under the session lock, unless a newer change
    /// to the vault committed meanwhile. Records the ticket only once the
    /// rows actually landed.
    fn commit_sync(
        &self,
        generation: u64,
        ticket: u64,
        r: VaultRef,
        apply: impl FnOnce() -> std::result::Result<bool, CacheError>,
    ) -> Result<Option<bool>> {
        self.under(generation, || -> std::result::Result<Option<bool>, CacheError> {
            if self.barred(ticket, r) {
                return Ok(None);
            }
            // An answer that couldn't be written may have revoked rows or
            // rekeyed the vault: it reads as gone until a write settles it,
            // and that denial is a barrier as of now, so no list asked
            // before it (with the old state and wrap) settles it.
            let applied = apply().inspect_err(|_| {
                self.cache.deny_vault(r);
                self.record(self.ticket(), [r]);
            })?;
            if applied {
                self.record(ticket, [r]);
            }
            Ok(Some(applied))
        })
        .ok_or(SyncError::SessionChanged)?
        .map_err(SyncError::from)
    }
}

/// A full team sync carries every visible row: the rows, the live ids and
/// the membership's counts must all agree.
fn team_sync_consistent(sync: &VaultSync<ApiTeamVault>) -> bool {
    let rows: HashSet<u64> = sync.secrets.iter().map(|s| s.id).collect();
    let live: HashSet<u64> = sync.live_ids.iter().copied().collect();
    let top = sync.secrets.iter().filter(|s| s.tier == "top").count() as u64;
    rows.len() == sync.secrets.len()
        && live.len() == sync.live_ids.len()
        && rows == live
        && sync.live_ids.len() as u64 == sync.vault.secrets_total
        && top == sync.vault.state.top_secrets_total
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use murmurvault_client::session::WipeMarker;
    use murmurvault_client::token_store::{MemoryStore, TokenStore};
    use murmurvault_client::types::ApiSecret;
    use murmurvault_client::{ApiClient, Environment, ErrorCode};

    use super::*;
    use crate::cache::tests::{soft, team_vault, vault};

    /// Answers from a script; counts calls; optionally waits before
    /// answering so tests can interleave.
    #[derive(Default)]
    struct Fake {
        vaults: Mutex<Vec<std::result::Result<Vec<ApiVault>, ApiError>>>,
        team: Mutex<Vec<std::result::Result<Vec<ApiTeamVault>, ApiError>>>,
        syncs: Mutex<Vec<std::result::Result<VaultSync<ApiVault>, ApiError>>>,
        team_syncs: Mutex<Vec<std::result::Result<VaultSync<ApiTeamVault>, ApiError>>>,
        since: Mutex<Vec<Option<String>>>,
        calls: AtomicUsize,
        delay: Mutex<Option<Duration>>,
        /// Extra wait for list answers only.
        list_delay: Mutex<Option<Duration>>,
        /// Extra wait for sync answers only.
        sync_delay: Mutex<Option<Duration>>,
    }

    fn next<T>(q: &Mutex<Vec<std::result::Result<T, ApiError>>>) -> std::result::Result<T, ApiError> {
        let mut q = q.lock().unwrap();
        if q.is_empty() {
            Err(ApiError::new(ErrorCode::Network))
        } else {
            q.remove(0)
        }
    }

    impl Fake {
        async fn sync_pause(&self) {
            self.pause().await;
            let extra = *self.sync_delay.lock().unwrap();
            if let Some(d) = extra {
                tokio::time::sleep(d).await;
            }
        }

        async fn pause(&self) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let delay = *self.delay.lock().unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
        }
    }

    impl Remote for Arc<Fake> {
        async fn vaults(&self, _: u64) -> std::result::Result<Vec<ApiVault>, ApiError> {
            self.pause().await;
            let extra = *self.list_delay.lock().unwrap();
            if let Some(d) = extra {
                tokio::time::sleep(d).await;
            }
            next(&self.vaults)
        }
        async fn team_vaults(&self, _: u64) -> std::result::Result<Vec<ApiTeamVault>, ApiError> {
            next(&self.team)
        }
        async fn sync(
            &self,
            _: u64,
            _: u64,
            since: Option<String>,
        ) -> std::result::Result<VaultSync<ApiVault>, ApiError> {
            self.since.lock().unwrap().push(since);
            self.sync_pause().await;
            next(&self.syncs)
        }
        async fn team_sync(
            &self,
            _: u64,
            _: u64,
            since: Option<String>,
        ) -> std::result::Result<VaultSync<ApiTeamVault>, ApiError> {
            self.since.lock().unwrap().push(since);
            self.sync_pause().await;
            next(&self.team_syncs)
        }
    }

    fn signed_in_session() -> Arc<Session> {
        let store = MemoryStore::default();
        store.save("mvt_test").unwrap();
        let mut marker = std::env::temp_dir();
        marker.push(format!("mv-sync-wipe-{}-{}", std::process::id(), rand_suffix()));
        // Never contacted: the fake remote answers instead.
        let env = Environment::with_origin("https://murmurvault.invalid", "0.1.0").unwrap();
        let session = Arc::new(Session::new(
            Arc::new(ApiClient::new(env).unwrap()),
            Box::new(store),
            WipeMarker::new(marker),
        ));
        session.boot();
        session
    }

    fn rand_suffix() -> u64 {
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::SeqCst)
    }

    fn syncer(fake: &Arc<Fake>) -> (Syncer<Arc<Fake>>, Arc<Session>) {
        murmurvault_client::http::install_default_crypto_provider();
        let session = signed_in_session();
        let cache = Arc::new(Cache::open_in_memory().unwrap());
        (Syncer::new(session.clone(), cache, fake.clone()), session)
    }

    fn vsync(v: ApiVault, secrets: Vec<ApiSecret>, live: Vec<u64>, cursor: &str) -> VaultSync<ApiVault> {
        VaultSync {
            vault: v,
            secrets,
            live_ids: live,
            cursor: Some(cursor.into()),
        }
    }

    fn not_found() -> ApiError {
        ApiError::with_status(ErrorCode::NotFound, 404)
    }

    #[tokio::test]
    async fn lists_land_and_removed_vaults_fire_hooks() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0), vault(2, 1)]), Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(7)]), Err(not_found())];
        let (s, _) = syncer(&fake);
        let removed = Arc::new(Mutex::new(Vec::new()));
        let seen = removed.clone();
        s.add_on_removed(move |r| seen.lock().unwrap().push(r));

        assert!(s.refresh_lists().await.unwrap());
        let lists = s.lists().unwrap();
        assert_eq!(lists.vaults.len(), 2);
        assert_eq!(lists.team_vaults.len(), 1);
        assert!(lists.team_available);

        // Vault 2 deleted; the server switched team vaults off.
        assert!(s.refresh_lists().await.unwrap());
        let lists = s.lists().unwrap();
        assert_eq!(lists.vaults.len(), 1);
        assert!(lists.team_vaults.is_empty());
        assert!(!lists.team_available);
        let mut got = removed.lock().unwrap().clone();
        got.sort();
        assert_eq!(got, vec![VaultRef::private(2), VaultRef::team(7)]);
    }

    #[tokio::test]
    async fn sync_sends_the_stored_cursor_and_applies_the_delta() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![
            Ok(vsync(vault(1, 0), vec![soft(1, "a"), soft(2, "b")], vec![1, 2], "c1")),
            Ok(vsync(vault(1, 0), vec![soft(3, "c")], vec![2, 3], "c2")),
        ];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let r = VaultRef::private(1);
        assert!(s.sync(r).await.unwrap());
        assert!(s.sync(r).await.unwrap());
        assert_eq!(*fake.since.lock().unwrap(), vec![None, Some("c1".to_string())]);
        let ids: Vec<u64> = s.cache().secrets(r).unwrap().iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![3, 2]);
    }

    #[tokio::test]
    async fn concurrent_syncs_share_one_request() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![Ok(vsync(vault(1, 0), vec![soft(1, "a")], vec![1], "c1"))];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let before = fake.calls.load(Ordering::SeqCst);
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(100));
        let r = VaultRef::private(1);
        let (a, b, c) = tokio::join!(s.sync(r), s.sync(r), s.sync(r));
        assert!(a.unwrap() && b.unwrap() && c.unwrap());
        assert_eq!(fake.calls.load(Ordering::SeqCst) - before, 1);
    }

    #[tokio::test]
    async fn a_fresh_sync_after_a_write_never_takes_an_older_answer() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![
            Ok(vsync(vault(1, 0), vec![soft(1, "a")], vec![1], "c1")),
            Ok(vsync(vault(1, 0), vec![soft(2, "b")], vec![1, 2], "c2")),
        ];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let before = fake.calls.load(Ordering::SeqCst);
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(100));
        let r = VaultRef::private(1);
        // A sync was already out when the write landed: the write's own
        // sync waits for it, then asks again.
        let (old, fresh) = tokio::join!(s.sync(r), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.sync_fresh(r).await
        });
        assert!(old.unwrap() && fresh.unwrap());
        assert_eq!(fake.calls.load(Ordering::SeqCst) - before, 2);
        assert_eq!(*fake.since.lock().unwrap(), vec![None, Some("c1".to_string())]);
        let ids: Vec<u64> = s.cache().secrets(r).unwrap().iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![2, 1]);
    }

    #[tokio::test]
    async fn an_answer_after_the_session_changed_is_dropped() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)]), Ok(vec![vault(1, 0), vault(5, 1)])];
        *fake.team.lock().unwrap() = vec![Err(not_found()), Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![Ok(vsync(vault(1, 0), vec![soft(1, "a")], vec![1], "c1"))];
        let (s, session) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(100));
        let r = VaultRef::private(1);
        let (synced, listed, _) = tokio::join!(s.sync(r), s.refresh_lists(), async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            // A relaunch-style reload of the session moves the generation.
            session.boot();
        });
        assert_eq!(synced, Err(SyncError::SessionChanged));
        assert_eq!(listed, Err(SyncError::SessionChanged));
        assert!(s.cache().secrets(r).unwrap().is_empty());
        assert_eq!(s.lists().unwrap().vaults.len(), 1);
        assert!(s.cache().sync_info(r).unwrap().unwrap().cursor.is_none());
    }

    #[tokio::test]
    async fn a_404_sync_drops_the_vault_at_once() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)])];
        *fake.team_syncs.lock().unwrap() = vec![Err(not_found())];
        let (s, _) = syncer(&fake);
        let removed = Arc::new(Mutex::new(Vec::new()));
        let seen = removed.clone();
        s.add_on_removed(move |r| seen.lock().unwrap().push(r));
        s.refresh_lists().await.unwrap();
        let r = VaultRef::team(4);
        assert!(matches!(s.sync(r).await, Err(SyncError::Api(e)) if e.status == 404));
        assert!(s.lists().unwrap().team_vaults.is_empty());
        assert_eq!(*removed.lock().unwrap(), vec![r]);
        // Nothing left to sync, and no list refresh was needed.
        assert_eq!(s.sync(r).await, Ok(false));
        assert!(fake.vaults.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_slow_list_does_not_undo_a_newer_answer() {
        let fake = Arc::new(Fake::default());
        let mut renamed = vault(1, 0);
        renamed.display_name = "Renamed".into();
        // Second list: sent before the syncs, answers after them, and still
        // has vault 2 (since deleted) and vault 1's old name.
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0), vault(2, 1)]), Ok(vec![vault(1, 0), vault(2, 1)])];
        *fake.team.lock().unwrap() = vec![Err(not_found()), Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![Ok(vsync(renamed, vec![], vec![], "c1")), Err(not_found())];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        *fake.list_delay.lock().unwrap() = Some(Duration::from_millis(100));
        let (listed, _) = tokio::join!(s.refresh_lists(), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(s.sync(VaultRef::private(1)).await.unwrap());
            assert!(s.sync(VaultRef::private(2)).await.is_err());
        });
        assert!(listed.unwrap());
        let names: Vec<_> = s.lists().unwrap().vaults.into_iter().map(|v| v.display_name).collect();
        assert_eq!(names, vec!["Renamed"]);
    }

    #[tokio::test]
    async fn a_sync_older_than_a_membership_change_is_dropped_and_asked_again() {
        let fake = Arc::new(Fake::default());
        let mut whole = team_vault(4);
        whole.secrets_total = 3;
        whole.state.top_secrets_total = 0;
        let mut narrowed = team_vault(4);
        narrowed.scope = "selected".into();
        narrowed.secrets_total = 1;
        narrowed.state.top_secrets_total = 0;
        *fake.vaults.lock().unwrap() = vec![Ok(vec![]), Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)]), Ok(vec![narrowed.clone()])];
        let tsync = |v: ApiTeamVault, ids: Vec<u64>| VaultSync {
            vault: v,
            secrets: ids.iter().map(|&i| soft(i, "a")).collect(),
            live_ids: ids,
            cursor: Some("c".into()),
        };
        // First answer: the old (whole-vault) scope; second: selected only.
        *fake.team_syncs.lock().unwrap() = vec![Ok(tsync(whole, vec![1, 2, 3])), Ok(tsync(narrowed, vec![2]))];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        *fake.sync_delay.lock().unwrap() = Some(Duration::from_millis(100));
        let r = VaultRef::team(4);
        let (synced, _) = tokio::join!(s.sync(r), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.refresh_lists().await.unwrap();
        });
        assert!(synced.unwrap());
        let ids: Vec<u64> = s.cache().secrets(r).unwrap().iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![2]);
        assert_eq!(s.cache().team_vault(4).unwrap().unwrap().scope, "selected");
    }

    #[tokio::test]
    async fn narrowing_bars_syncs_already_in_flight_even_for_a_kept_resource() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)])];
        let (s, session) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let r = VaultRef::team(4);
        let (generation, bearer) = session.credential().unwrap();
        let list = s.ticket();
        // A sync committed after the list request went out (so the list
        // keeps its resource), then another asked before the narrowing
        // lands (it may carry the old access and rows).
        s.record(s.ticket(), [r]);
        let old_sync = s.ticket();
        assert!(!s.newer_than(old_sync).contains(&r));
        let mut narrowed = team_vault(4);
        narrowed.scope = "selected".into();
        s.commit_lists(
            generation,
            list,
            &bearer.fingerprint(),
            Some(&[]),
            TeamList::Rows(std::slice::from_ref(&narrowed)),
        )
        .unwrap();
        assert_eq!(
            s.cache().team_vault(4).unwrap().unwrap().scope,
            "vault",
            "resource kept"
        );
        assert!(s.cache().secrets(r).unwrap().is_empty(), "rows dropped");
        assert!(s.newer_than(old_sync).contains(&r), "the older sync can't land");
    }

    #[tokio::test]
    async fn unlock_terms_a_newer_sync_contradicts_bar_syncs_already_out() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Ok(vec![])];
        let (s, session) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let r = VaultRef::private(1);
        let (generation, bearer) = session.credential().unwrap();
        // The list goes out; a sync commits the old terms; the list answers
        // with new ones. Another sync with the old terms is still out.
        let list = s.ticket();
        s.record(s.ticket(), [r]);
        let old_sync = s.ticket();
        let mut rekeyed = vault(1, 0);
        rekeyed.state.verifier = "rekeyed".into();
        let conflicted = s
            .commit_lists(
                generation,
                list,
                &bearer.fingerprint(),
                Some(std::slice::from_ref(&rekeyed)),
                TeamList::Rows(&[]),
            )
            .unwrap();
        assert!(conflicted);
        assert!(s.cache().snapshot(r).unwrap().is_none(), "denied until settled");
        assert!(s.newer_than(old_sync).contains(&r), "the older sync can't land");
    }

    #[tokio::test]
    async fn a_revoked_team_vault_goes_even_when_a_newer_sync_wrote_it() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)])];
        let (s, session) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let r = VaultRef::team(4);
        let (generation, bearer) = session.credential().unwrap();
        // The list goes out; a sync then commits under the old membership;
        // the list answers after the revocation, without the vault.
        let list = s.ticket();
        s.record(s.ticket(), [r]);
        let old_sync = s.ticket();
        s.commit_lists(generation, list, &bearer.fingerprint(), Some(&[]), TeamList::Rows(&[]))
            .unwrap();
        assert!(s.cache().team_vault(4).unwrap().is_none());
        assert!(
            s.newer_than(old_sync).contains(&r),
            "no sync already out brings it back"
        );
    }

    #[tokio::test]
    async fn a_revocation_the_cache_cannot_write_still_hides_the_vault() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)]), Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)]), Ok(vec![])];
        *fake.syncs.lock().unwrap() = vec![Err(not_found())];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        s.cache().fail_changes("team_vaults");
        s.cache().fail_changes("vaults");
        // The team list drops vault 4; the private vault answers 404.
        assert!(s.refresh_lists().await.is_err());
        assert!(s.sync(VaultRef::private(1)).await.is_err());
        let lists = s.lists().unwrap();
        assert!(lists.team_vaults.is_empty());
        assert!(lists.vaults.is_empty());
        assert!(s.cache().snapshot(VaultRef::team(4)).unwrap().is_none());
        assert!(s.cache().snapshot(VaultRef::private(1)).unwrap().is_none());
    }

    #[test]
    fn a_kind_wide_denial_bars_syncs_already_out() {
        let fake = Arc::new(Fake::default());
        let (s, _) = syncer(&fake);
        let r = VaultRef::team(4);
        let old = s.ticket();
        s.bar(crate::cache::Denial {
            vaults: Vec::new(),
            kinds: vec![VaultKind::Team],
        });
        assert!(s.barred(old, r));
        assert!(!s.barred(old, VaultRef::private(4)), "only that kind");
        assert!(!s.barred(s.ticket(), r), "a sync sent after it lands");
    }

    #[tokio::test]
    async fn a_404_drops_the_vault_even_after_a_newer_list() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)]), Ok(vec![vault(1, 0)]), Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(not_found()), Err(not_found()), Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![Err(not_found())];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        *fake.sync_delay.lock().unwrap() = Some(Duration::from_millis(100));
        let r = VaultRef::private(1);
        // The list goes out after the sync and still sees the vault; the
        // sync's 404 (access ended between) arrives last and wins.
        let (synced, listed) = tokio::join!(s.sync(r), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.refresh_lists().await
        });
        assert!(listed.unwrap());
        assert!(matches!(synced, Err(SyncError::Api(e)) if e.status == 404));
        assert!(s.lists().unwrap().vaults.is_empty());
        // A list requested after the 404 is authoritative again.
        *fake.sync_delay.lock().unwrap() = None;
        s.refresh_lists().await.unwrap();
        assert_eq!(s.lists().unwrap().vaults.len(), 1);
    }

    #[tokio::test]
    async fn team_off_drops_team_vaults_even_when_the_private_list_fails() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![
            Ok(vec![vault(1, 0)]),
            Err(ApiError::with_status(ErrorCode::Server, 500)),
        ];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)]), Err(not_found())];
        let (s, _) = syncer(&fake);
        let removed = Arc::new(Mutex::new(Vec::new()));
        let seen = removed.clone();
        s.add_on_removed(move |r| seen.lock().unwrap().push(r));
        s.refresh_lists().await.unwrap();
        assert!(matches!(s.refresh_lists().await, Err(SyncError::Api(e)) if e.status == 500));
        let lists = s.lists().unwrap();
        assert_eq!(lists.vaults.len(), 1, "the private list keeps its last answer");
        assert!(lists.team_vaults.is_empty());
        assert!(!lists.team_available);
        assert_eq!(*removed.lock().unwrap(), vec![VaultRef::team(4)]);
    }

    #[tokio::test]
    async fn a_team_revocation_lands_even_when_the_private_list_fails() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![
            Ok(vec![vault(1, 0)]),
            Err(ApiError::with_status(ErrorCode::Server, 500)),
        ];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4), team_vault(5)]), Ok(vec![team_vault(5)])];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        assert!(s.refresh_lists().await.is_err());
        let lists = s.lists().unwrap();
        assert_eq!(lists.vaults.len(), 1);
        assert_eq!(lists.team_vaults.iter().map(|v| v.id).collect::<Vec<_>>(), vec![5]);
        assert!(lists.team_available);
    }

    #[tokio::test]
    async fn lists_are_bound_to_the_session_that_wrote_them() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(not_found())];
        let (s, session) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let (_, bearer) = session.credential().unwrap();
        assert_eq!(s.lists_for(&bearer.fingerprint()).unwrap().vaults.len(), 1);
        assert!(s.lists_for("someone-else").unwrap().vaults.is_empty());
        s.bind_to_session().unwrap();
        assert_eq!(s.lists().unwrap().vaults.len(), 1, "same session: kept");
    }

    #[tokio::test]
    async fn team_vaults_always_sync_in_full() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)])];
        let mut v = team_vault(4);
        v.secrets_total = 1;
        v.state.top_secrets_total = 0;
        let tsync = |cursor: &str| VaultSync {
            vault: v.clone(),
            secrets: vec![soft(1, "a")],
            live_ids: vec![1],
            cursor: Some(cursor.into()),
        };
        *fake.team_syncs.lock().unwrap() = vec![Ok(tsync("c1")), Ok(tsync("c2"))];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let r = VaultRef::team(4);
        assert!(s.sync(r).await.unwrap());
        assert!(s.sync(r).await.unwrap());
        assert_eq!(*fake.since.lock().unwrap(), vec![None, None]);
        assert_eq!(s.cache().secrets(r).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_waiter_from_a_newer_session_runs_its_own_sync() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![
            Ok(vsync(vault(1, 0), vec![soft(1, "a")], vec![1], "c1")),
            Ok(vsync(vault(1, 0), vec![soft(2, "b")], vec![2], "c2")),
        ];
        let (s, session) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(80));
        let r = VaultRef::private(1);
        let (first, second) = tokio::join!(s.sync(r), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            session.boot();
            s.sync(r).await
        });
        assert_eq!(first, Err(SyncError::SessionChanged));
        assert_eq!(second, Ok(true));
        let ids: Vec<u64> = s.cache().secrets(r).unwrap().iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![2]);
    }

    #[tokio::test]
    async fn a_sync_answer_for_another_vault_is_refused() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0), vault(2, 1)])];
        *fake.team.lock().unwrap() = vec![Err(not_found())];
        *fake.syncs.lock().unwrap() = vec![Ok(vsync(vault(2, 1), vec![soft(1, "a")], vec![1], "c"))];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let err = s.sync(VaultRef::private(1)).await.unwrap_err();
        assert_eq!(err.code(), "E_BAD_RESPONSE");
        assert!(s.cache().secrets(VaultRef::private(2)).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_team_list_error_still_applies_the_private_list() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)]), Ok(vec![])];
        *fake.team.lock().unwrap() = vec![
            Ok(vec![team_vault(4)]),
            Err(ApiError::with_status(ErrorCode::Server, 500)),
        ];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        // The private vault was deleted on the web; the team list fails.
        assert!(matches!(s.refresh_lists().await, Err(SyncError::Api(e)) if e.status == 500));
        let lists = s.lists().unwrap();
        assert!(lists.vaults.is_empty(), "the private answer landed");
        assert_eq!(lists.team_vaults.len(), 1, "team vaults kept as they were");
        assert!(lists.team_available);
    }

    #[tokio::test]
    async fn a_team_sync_whose_rows_disagree_with_its_counts_is_never_committed() {
        let fake = Arc::new(Fake::default());
        let mut v = team_vault(4);
        v.scope = "selected".into();
        v.secrets_total = 1;
        v.state.top_secrets_total = 0;
        *fake.vaults.lock().unwrap() = vec![Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![v.clone()])];
        let tsync = |ids: Vec<u64>| VaultSync {
            vault: v.clone(),
            secrets: ids.iter().map(|&i| soft(i, "a")).collect(),
            live_ids: ids,
            cursor: Some("c".into()),
        };
        // Rows read before a grant was removed, count after: asked again.
        *fake.team_syncs.lock().unwrap() = vec![
            Ok(tsync(vec![1, 2])),
            Ok(tsync(vec![2])),
            Ok(tsync(vec![1, 2])),
            Ok(tsync(vec![1, 2])),
        ];
        let (s, _) = syncer(&fake);
        s.refresh_lists().await.unwrap();
        let r = VaultRef::team(4);
        assert!(s.sync(r).await.unwrap());
        let ids: Vec<u64> = s.cache().secrets(r).unwrap().iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![2]);
        // Twice inconsistent: an error, and the cache keeps what it had.
        assert_eq!(s.sync(r).await.unwrap_err().code(), "E_BAD_RESPONSE");
        let ids: Vec<u64> = s.cache().secrets(r).unwrap().iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![2]);
    }
}
