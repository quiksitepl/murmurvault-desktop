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
//!   result. A 404 (vault deleted, access revoked) refreshes the lists,
//!   which drop the vault.
//! - Every cache write runs through [`Session::with_generation`]: an answer
//!   that arrives after sign-out, a 401 wipe or a new sign-in is dropped
//!   unseen, and can't interleave with the wipe.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use murmurvault_client::types::{ApiTeamVault, ApiVault, VaultKind, VaultRef, VaultSync};
use murmurvault_client::{ApiError, Session};
use serde::Serialize;

use crate::cache::{Cache, CacheError};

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
pub trait Remote: Send + Sync + 'static {
    fn vaults(&self) -> impl Future<Output = std::result::Result<Vec<ApiVault>, ApiError>> + Send;
    fn team_vaults(&self) -> impl Future<Output = std::result::Result<Vec<ApiTeamVault>, ApiError>> + Send;
    fn sync(
        &self,
        id: u64,
        since: Option<String>,
    ) -> impl Future<Output = std::result::Result<VaultSync<ApiVault>, ApiError>> + Send;
    fn team_sync(
        &self,
        id: u64,
        since: Option<String>,
    ) -> impl Future<Output = std::result::Result<VaultSync<ApiTeamVault>, ApiError>> + Send;
}

/// `/api/v1` through the session: each request carries the token of the
/// session it was sent for, and 401 / 423 / 426 apply to that session.
pub struct ApiRemote(pub Arc<Session>);

impl ApiRemote {
    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: String,
        since: Option<String>,
    ) -> std::result::Result<T, ApiError> {
        let api = self.0.api();
        self.0
            .authorized(|bearer| async move {
                let query: Vec<(&str, &str)> = since.as_deref().map(|s| vec![("since", s)]).unwrap_or_default();
                api.get_data::<T>(&bearer, &path, &query).await
            })
            .await
    }
}

impl Remote for ApiRemote {
    async fn vaults(&self) -> std::result::Result<Vec<ApiVault>, ApiError> {
        self.get("vaults".into(), None).await
    }

    async fn team_vaults(&self) -> std::result::Result<Vec<ApiTeamVault>, ApiError> {
        self.get("team-vaults".into(), None).await
    }

    async fn sync(&self, id: u64, since: Option<String>) -> std::result::Result<VaultSync<ApiVault>, ApiError> {
        self.get(format!("vaults/{id}/sync"), since).await
    }

    async fn team_sync(
        &self,
        id: u64,
        since: Option<String>,
    ) -> std::result::Result<VaultSync<ApiTeamVault>, ApiError> {
        self.get(format!("team-vaults/{id}/sync"), since).await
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

type Hook<T> = Box<dyn Fn(T) + Send + Sync>;

/// One vault's single-flight slot: the async lock serialises syncs, `done`
/// counts finished ones and `last` keeps the latest result for callers that
/// waited on it.
#[derive(Default)]
struct Slot {
    run: tokio::sync::Mutex<Option<Result<bool>>>,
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
        }
    }

    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    /// Called (outside every lock) for each vault the server stopped
    /// listing, after its cached rows are gone.
    pub fn add_on_removed(&self, f: impl Fn(VaultRef) + Send + Sync + 'static) {
        if let Ok(mut hooks) = self.on_removed.lock() {
            hooks.push(Box::new(f));
        }
    }

    pub fn set_on_change(&self, f: impl Fn(Change) + Send + Sync + 'static) {
        if let Ok(mut slot) = self.on_change.lock() {
            *slot = Some(Box::new(f));
        }
    }

    fn changed(&self, change: Change) {
        if let Ok(cb) = self.on_change.lock() {
            if let Some(cb) = cb.as_ref() {
                cb(change);
            }
        }
    }

    /// The cached lists (offline browse: the last lists seen online).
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
    /// lock instead of starting another.
    async fn single_flight<F, Fut>(slot: &Slot, work: F) -> Result<bool>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<bool>>,
    {
        let seen = slot.done.load(Ordering::Acquire);
        let mut last = slot.run.lock().await;
        if slot.done.load(Ordering::Acquire) != seen {
            if let Some(result) = last.as_ref() {
                return result.clone();
            }
        }
        let result = work().await;
        *last = Some(result.clone());
        slot.done.fetch_add(1, Ordering::AcqRel);
        result
    }

    /// Refresh both lists from the server into the cache. Returns true when
    /// the lists landed.
    pub async fn refresh_lists(&self) -> Result<bool> {
        Self::single_flight(&self.lists, || self.refresh_lists_now()).await
    }

    async fn refresh_lists_now(&self) -> Result<bool> {
        let generation = self.session.generation();
        let (vaults, team) = tokio::join!(self.remote.vaults(), self.remote.team_vaults());
        let vaults = vaults?;
        let team = match team {
            Ok(list) => Some(list),
            Err(e) if e.status == 404 => None,
            Err(e) => return Err(e.into()),
        };
        let removed = self
            .session
            .with_generation(generation, || -> std::result::Result<Vec<VaultRef>, CacheError> {
                let mut removed = self.cache.write_vaults(&vaults)?;
                removed.extend(self.cache.write_team_vaults(team.as_deref().unwrap_or_default())?);
                self.cache.set_team_available(team.is_some())?;
                Ok(removed)
            })
            .ok_or(SyncError::SessionChanged)??;
        self.removed(&removed);
        self.changed(Change::Lists);
        Ok(true)
    }

    fn removed(&self, refs: &[VaultRef]) {
        if refs.is_empty() {
            return;
        }
        if let Ok(mut slots) = self.slots.lock() {
            for r in refs {
                slots.remove(r);
            }
        }
        if let Ok(hooks) = self.on_removed.lock() {
            for r in refs {
                for hook in hooks.iter() {
                    hook(*r);
                }
            }
        }
    }

    fn slot(&self, r: VaultRef) -> Arc<Slot> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        slots.entry(r).or_default().clone()
    }

    /// Delta-sync one vault. Ok(false) when the cache no longer lists it
    /// (removed meanwhile): only a list refresh adds vaults.
    pub async fn sync(&self, r: VaultRef) -> Result<bool> {
        let slot = self.slot(r);
        let result = Self::single_flight(&slot, || self.sync_now(r)).await;
        if matches!(&result, Err(SyncError::Api(e)) if e.status == 404) {
            // Deleted or access ended: the lists know, and drop it.
            let _ = self.refresh_lists().await;
        }
        result
    }

    async fn sync_now(&self, r: VaultRef) -> Result<bool> {
        if !self.cache.has_vault(r)? {
            return Ok(false);
        }
        let generation = self.session.generation();
        let since = self.cache.sync_info(r)?.and_then(|i| i.cursor);
        let now = unix_now();
        let applied = match r.kind {
            VaultKind::Private => {
                let sync = self.remote.sync(r.id, since).await?;
                if sync.vault.id != r.id {
                    return Err(ApiError::new(murmurvault_client::ErrorCode::BadResponse).into());
                }
                self.session
                    .with_generation(generation, || self.cache.apply_sync(&sync, now))
            }
            VaultKind::Team => {
                let sync = self.remote.team_sync(r.id, since).await?;
                if sync.vault.id != r.id {
                    return Err(ApiError::new(murmurvault_client::ErrorCode::BadResponse).into());
                }
                self.session
                    .with_generation(generation, || self.cache.apply_team_sync(&sync, now))
            }
        }
        .ok_or(SyncError::SessionChanged)??;
        if applied {
            self.changed(Change::Vault { vault: r });
        }
        Ok(applied)
    }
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
        async fn pause(&self) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let delay = *self.delay.lock().unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
        }
    }

    impl Remote for Arc<Fake> {
        async fn vaults(&self) -> std::result::Result<Vec<ApiVault>, ApiError> {
            self.pause().await;
            next(&self.vaults)
        }
        async fn team_vaults(&self) -> std::result::Result<Vec<ApiTeamVault>, ApiError> {
            next(&self.team)
        }
        async fn sync(&self, _: u64, since: Option<String>) -> std::result::Result<VaultSync<ApiVault>, ApiError> {
            self.since.lock().unwrap().push(since);
            self.pause().await;
            next(&self.syncs)
        }
        async fn team_sync(
            &self,
            _: u64,
            since: Option<String>,
        ) -> std::result::Result<VaultSync<ApiTeamVault>, ApiError> {
            self.since.lock().unwrap().push(since);
            self.pause().await;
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
    async fn a_404_sync_refreshes_the_lists_which_drop_the_vault() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![]), Ok(vec![])];
        *fake.team.lock().unwrap() = vec![Ok(vec![team_vault(4)]), Ok(vec![])];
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
        // Nothing left to sync.
        assert_eq!(s.sync(r).await, Ok(false));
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
    async fn list_errors_other_than_team_404_write_nothing() {
        let fake = Arc::new(Fake::default());
        *fake.vaults.lock().unwrap() = vec![Ok(vec![vault(1, 0)])];
        *fake.team.lock().unwrap() = vec![Err(ApiError::with_status(ErrorCode::Server, 500))];
        let (s, _) = syncer(&fake);
        assert!(matches!(s.refresh_lists().await, Err(SyncError::Api(e)) if e.status == 500));
        assert!(s.lists().unwrap().vaults.is_empty());
    }
}
