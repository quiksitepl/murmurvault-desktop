//! The ciphertext cache (plan Q15): exactly what the server sends, nothing
//! decrypted ever lands here. Vault names are server-visible plaintext by
//! design (multi-vault Q3); secret payloads stay sealed under the MK / TK,
//! and top rows hold their meta only. Team entries keep their key material
//! (wrapped or sealed data keys, grantees' public keys): ciphertext and
//! public values only. Mirrors the mobile app's `vaultCache.ts`.
//!
//! One SQLite file per server host in the app data directory, opened with
//! `secure_delete` so deleted rows are overwritten rather than left in free
//! pages.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use murmurvault_client::types::{
    ApiSecret, ApiTeamVault, ApiVault, SecretPayload, VaultKind, VaultRef, VaultState, VaultSync,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::keyring::Keyring;
use crate::quick::vault_label;
use serde::{de::DeserializeOwned, Serialize};

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheError {
    Open,
    Query,
    Corrupt,
}

impl CacheError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Open => "E_CACHE_OPEN",
            Self::Query => "E_CACHE",
            Self::Corrupt => "E_CACHE_CORRUPT",
        }
    }
}

impl From<rusqlite::Error> for CacheError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Query
    }
}

pub type Result<T> = std::result::Result<T, CacheError>;

/// A cached secret row: the sync row as the server sent it.
pub type CachedSecret = ApiSecret;

/// Per-vault sync bookkeeping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncInfo {
    pub cursor: Option<String>,
    /// Unix seconds of the last applied sync.
    pub synced_at: Option<i64>,
}

pub struct Cache {
    conn: Mutex<Connection>,
    /// A checkpoint after deleting rows found the WAL busy: the deleted
    /// bytes may still sit in the `-wal` file. Retried after every write.
    purge_pending: std::sync::atomic::AtomicBool,
    /// Bumped by every write to vault data while it holds the connection,
    /// so a [`Snapshot`] (read under the same lock) knows which writes it
    /// includes: readers that publish derived data (the keyring's
    /// decrypted lists) keep only the newest.
    revision: std::sync::atomic::AtomicU64,
    /// Resident keys to bring up to date in the same critical section as
    /// each commit (see [`Cache::attach_keyring`]).
    keyring: std::sync::OnceLock<std::sync::Arc<Keyring>>,
    /// Server denials the cache couldn't write (see [`Denied`]). Taken
    /// only while holding `conn`.
    denied: Mutex<Denied>,
    /// Where `denied` is kept between runs (next to the cache file); `None`
    /// in memory.
    denied_path: Option<std::path::PathBuf>,
    /// The cache file itself; `None` in memory.
    path: Option<std::path::PathBuf>,
    /// A quarantine marker may be on disk (see [`Cache::quarantine`]): the
    /// next denial file that is saved lifts it.
    quarantined: std::sync::atomic::AtomicBool,
}

/// Vaults whose cached state or rows may still hold what the server took
/// away, because the answer that took it (a list without them, a narrowed
/// membership, team vaults off, a 404, a sync) couldn't be written. They
/// read as gone: no snapshot (so no unlock), not listed, their resident
/// keys evicted. A vault stays here until a committed write discards its
/// old rows and cursor (a list write invalidates it, or removes it) or
/// replaces them (a sync of it commits): re-listing alone never brings
/// back rows from before. Kept in a small file next to the cache (written
/// outside the SQLite transaction that failed), so a restart, even offline,
/// still hides them; a file that can't be read hides every vault until a
/// list write commits. A denial that can't be saved either quarantines the
/// cache ([`Cache::quarantine`]).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
struct Denied {
    tainted: HashSet<VaultRef>,
    /// Every vault of the kind: the cache couldn't even be read to tell
    /// which ones the answer took away.
    private_all: bool,
    team_all: bool,
    /// Vaults a committed sync settled while their kind is denied as a
    /// whole.
    exempt: HashSet<VaultRef>,
}

impl Denied {
    fn denies(&self, r: VaultRef) -> bool {
        self.tainted.contains(&r) || (*self.all(r.kind) && !self.exempt.contains(&r))
    }

    fn deny_kind(&mut self, kind: VaultKind) {
        *self.all_mut(kind) = true;
        self.exempt.retain(|r| r.kind != kind);
    }

    fn settle_kind(&mut self, kind: VaultKind) {
        *self.all_mut(kind) = false;
        self.exempt.retain(|r| r.kind != kind);
    }

    /// A committed sync of `r` replaced its rows.
    fn settle_vault(&mut self, r: VaultRef) {
        self.tainted.remove(&r);
        if *self.all(r.kind) {
            self.exempt.insert(r);
        }
    }

    /// Every vault of both kinds: nothing is known to be safe.
    fn everything() -> Self {
        Self {
            private_all: true,
            team_all: true,
            ..Self::default()
        }
    }

    /// The denials kept at `path`. With a quarantine marker present (or
    /// one that can't be checked), every vault besides.
    fn load(path: &Path, quarantine: &Path) -> Self {
        let mut d = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|_| Self::everything()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(_) => Self::everything(),
        };
        if quarantine.try_exists().unwrap_or(true) {
            d.deny_kind(VaultKind::Private);
            d.deny_kind(VaultKind::Team);
        }
        d
    }

    /// Keep the denials at `path` (none: no file), replaced in one step and
    /// the directory entry synced. Err when that didn't happen.
    fn save(&self, path: &Path) -> std::io::Result<()> {
        if *self == Self::default() {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            return sync_dir(path);
        }
        let json = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        let written = owner_only(&tmp).and_then(|mut f| {
            use std::io::Write;
            f.write_all(&json)?;
            f.sync_all()
        });
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        // Not saved until the directory entry is: a crash could lose the
        // rename.
        sync_dir(path)
    }

    fn all(&self, kind: VaultKind) -> &bool {
        match kind {
            VaultKind::Private => &self.private_all,
            VaultKind::Team => &self.team_all,
        }
    }

    fn all_mut(&mut self, kind: VaultKind) -> &mut bool {
        match kind {
            VaultKind::Private => &mut self.private_all,
            VaultKind::Team => &mut self.team_all,
        }
    }
}

/// Create (or truncate) `path` for writing, owner-only on Unix.
pub(crate) fn owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Flush the directory holding `path`, so a created, renamed or removed
/// entry survives power loss. Unix: fsync on the directory, its error
/// returned. Windows: a directory handle (backup semantics) flushed, best
/// effort (not every volume flushes one), reported as success.
pub(crate) fn sync_dir(path: &Path) -> std::io::Result<()> {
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

/// Which unlocked vaults a commit may affect.
#[derive(Clone, Copy)]
enum Touched {
    All,
    Vault(VaultRef),
}

/// One vault's state and rows as of one cache revision, read together.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub state: VaultState,
    pub rows: Vec<CachedSecret>,
    pub revision: u64,
}

/// Whether a team membership's new resource may allow fewer rows (or
/// other keys) than the old one: its access fields changed, or, for a
/// member with selected entries only, the number of entries it can see
/// changed in either direction (a grant removed, possibly alongside new
/// ones). Then the cached rows are dropped; the next full sync brings back
/// what the member may still hold. A whole-vault member's counts only move
/// with entries created or deleted, which never revoke other rows.
/// Whether what an unlock uses (the passphrase wrap, its KDF, the passkey
/// wraps, the verifier) changed between two vault resources. The cached
/// ones may open with a superseded passphrase or passkey. Unreadable
/// counts as changed. Passkey wraps compare by what opens them (credential,
/// PRF salt, wrapped keys), in any order: a renamed passkey is no change.
fn unlock_terms_changed(old: &str, new: &str) -> bool {
    let terms = |r: &str| {
        let v = serde_json::from_str::<serde_json::Value>(r).ok()?;
        let state = v.get("state")?;
        let wrappers = match state.get("wrappers") {
            Some(serde_json::Value::Array(list)) => {
                let mut keyed: Vec<String> = list
                    .iter()
                    .map(|w| {
                        serde_json::json!([
                            w.get("credentialId"),
                            w.get("prfSalt"),
                            w.get("mkWrappedByPasskey"),
                            w.get("tkWrappedByPasskey"),
                        ])
                        .to_string()
                    })
                    .collect();
                keyed.sort();
                serde_json::json!(keyed)
            }
            other => serde_json::json!(other),
        };
        Some(serde_json::json!([
            state.get("mkWrappedByPassphrase"),
            state.get("kdf"),
            wrappers,
            state.get("verifier"),
        ]))
    };
    match (terms(old), terms(new)) {
        (Some(old), Some(new)) => old != new,
        _ => true,
    }
}

fn team_narrowed(old: &str, new: &str) -> bool {
    let parse = |r: &str| serde_json::from_str::<serde_json::Value>(r).ok();
    let (old, new) = (parse(old), parse(new));
    let field = |v: &Option<serde_json::Value>, f: fn(&serde_json::Value) -> Option<&serde_json::Value>| {
        v.as_ref().and_then(f).cloned()
    };
    let selected = |v: &Option<serde_json::Value>| {
        v.as_ref()
            .and_then(|v| v.get("scope")?.as_str().map(str::to_owned))
            .is_none_or(|s| s != "vault")
    };
    let counts = |v: &Option<serde_json::Value>| {
        (
            field(v, |v| v.get("secrets_total")),
            field(v, |v| v.get("state")?.get("topSecretsTotal")),
        )
    };
    team_access(&old) != team_access(&new) || ((selected(&old) || selected(&new)) && counts(&old) != counts(&new))
}

/// The fields of a team membership that decide which rows the member may
/// hold and with which keys.
fn team_access(resource: &Option<serde_json::Value>) -> Option<serde_json::Value> {
    let v = resource.as_ref()?;
    let team = v.get("state").and_then(|s| s.get("team"));
    Some(serde_json::json!([
        v.get("role"),
        v.get("scope"),
        v.get("permission"),
        v.get("status"),
        team.and_then(|t| t.get("keyVersion")),
        team.and_then(|t| t.get("member")),
    ]))
}

fn tables(kind: VaultKind) -> (&'static str, &'static str) {
    match kind {
        VaultKind::Private => ("vaults", "secrets"),
        VaultKind::Team => ("team_vaults", "team_secrets"),
    }
}

/// Only rows whose payload shape matches their tier are cached: a "top"
/// row must carry meta only, a "soft" row exactly one cipher.
fn well_formed(s: &ApiSecret) -> bool {
    matches!(
        (s.tier.as_str(), &s.payload),
        ("soft", SecretPayload::Soft(_)) | ("top", SecretPayload::Top { .. })
    )
}

/// The team half of a list answer.
#[derive(Debug, Clone, Copy)]
pub enum TeamList<'a> {
    /// The server's team vaults for this member.
    Rows(&'a [ApiTeamVault]),
    /// Team vaults are off on the server (404): every team vault goes.
    Off,
    /// The team list didn't arrive: team vaults stay as they are.
    Keep,
}

/// What a denial covers, for the syncer's barriers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Denial {
    pub vaults: Vec<VaultRef>,
    /// Kinds denied as a whole (the cache couldn't be read).
    pub kinds: Vec<VaultKind>,
}

/// What a list write did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ListWrite {
    /// Vaults dropped with their rows.
    pub removed: Vec<VaultRef>,
    /// Vaults whose row changed (added, moved, new resource, removed).
    pub written: Vec<VaultRef>,
    /// Team vaults whose access narrowed: rows dropped, key locked.
    pub narrowed: Vec<VaultRef>,
    /// Vaults whose unlock terms (passphrase wrap, KDF, passkey wraps,
    /// verifier) this write changed.
    pub rekeyed: Vec<VaultRef>,
    /// Vaults whose unlock terms this answer and a newer sync disagree on:
    /// denied until a fresh answer settles them.
    pub conflicted: Vec<VaultRef>,
}

/// A vault's 30-day passphrase check on this computer (plan Q14).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recall {
    /// When the passphrase was last proved or the question put off (Unix
    /// seconds).
    pub at: Option<i64>,
    pub off: bool,
}

impl Cache {
    /// Open (or create) the cache file. On Unix the file is created
    /// owner-only before SQLite touches it (SQLite gives `-wal` / `-shm`
    /// the main file's mode), and a file still readable by others after
    /// tightening is refused. The caller makes the directory owner-only.
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|_| CacheError::Open)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|_| CacheError::Open)?;
            let mode = std::fs::metadata(path)
                .map_err(|_| CacheError::Open)?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(CacheError::Open);
            }
        }
        let conn = Connection::open(path).map_err(|_| CacheError::Open)?;
        Self::init(conn, Some(path))
    }

    /// The denial file next to the cache at `path` (`<file>-denied`, beside
    /// `-wal` and `-shm`).
    pub fn denied_path_of(path: &Path) -> std::path::PathBuf {
        let mut p = path.as_os_str().to_owned();
        p.push("-denied");
        p.into()
    }

    /// The quarantine marker next to the cache at `path` (see
    /// [`Cache::quarantine`]).
    pub fn quarantine_path_of(path: &Path) -> std::path::PathBuf {
        let mut p = path.as_os_str().to_owned();
        p.push("-quarantine");
        p.into()
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(|_| CacheError::Open)?, None)
    }

    fn init(conn: Connection, path: Option<&Path>) -> Result<Self> {
        let denied_path = path.map(Self::denied_path_of);
        let quarantined = path.is_some_and(|p| Self::quarantine_path_of(p).try_exists().unwrap_or(true));
        let denied = Mutex::new(
            path.map(|p| Denied::load(&Self::denied_path_of(p), &Self::quarantine_path_of(p)))
                .unwrap_or_default(),
        );
        let path = path.map(Path::to_path_buf);
        conn.execute_batch(
            "PRAGMA secure_delete = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS vaults (
               id INTEGER PRIMARY KEY,
               position INTEGER NOT NULL,
               resource TEXT NOT NULL,
               cursor TEXT,
               synced_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS secrets (
               vault_id INTEGER NOT NULL,
               id INTEGER NOT NULL,
               row TEXT NOT NULL,
               created_at TEXT,
               PRIMARY KEY (vault_id, id)
             );
             CREATE TABLE IF NOT EXISTS team_vaults (
               id INTEGER PRIMARY KEY,
               position INTEGER NOT NULL,
               resource TEXT NOT NULL,
               cursor TEXT,
               synced_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS team_secrets (
               vault_id INTEGER NOT NULL,
               id INTEGER NOT NULL,
               row TEXT NOT NULL,
               created_at TEXT,
               PRIMARY KEY (vault_id, id)
             );
             CREATE TABLE IF NOT EXISTS recall (
               vault TEXT PRIMARY KEY,
               at INTEGER,
               off INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS device (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .map_err(|_| CacheError::Open)?;
        let version: Option<i64> = conn
            .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(|_| CacheError::Open)?
            .and_then(|v| v.parse().ok());
        match version {
            None => {
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?1)",
                    [SCHEMA_VERSION.to_string()],
                )
                .map_err(|_| CacheError::Open)?;
            }
            Some(v) if v == SCHEMA_VERSION => {}
            // Newer schema from a later build that was rolled back: it's a
            // cache, so drop it and start over rather than misread it.
            Some(_) => {
                let cache = Self {
                    conn: Mutex::new(conn),
                    purge_pending: std::sync::atomic::AtomicBool::new(false),
                    revision: std::sync::atomic::AtomicU64::new(0),
                    keyring: std::sync::OnceLock::new(),
                    denied,
                    denied_path,
                    path,
                    quarantined: std::sync::atomic::AtomicBool::new(quarantined),
                };
                cache.clear()?;
                cache.lock()?.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?1)",
                    [SCHEMA_VERSION.to_string()],
                )?;
                return Ok(cache);
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            purge_pending: std::sync::atomic::AtomicBool::new(false),
            revision: std::sync::atomic::AtomicU64::new(0),
            keyring: std::sync::OnceLock::new(),
            denied,
            denied_path,
            path,
            quarantined: std::sync::atomic::AtomicBool::new(quarantined),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| CacheError::Query)
    }

    /// The connection for a write to vault data: bumps the revision while
    /// holding it, so no snapshot sees the write without the new revision
    /// (a failed write only costs readers a rebuild).
    fn write(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        let conn = self.lock()?;
        self.revision.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(conn)
    }

    /// Keep `keyring` in step with the cache: after every commit, while
    /// still holding the connection, each affected unlocked vault is
    /// refreshed (or locked: removed, key changed, access narrowed). A read
    /// of the keyring therefore never sees rows older than a commit that
    /// finished; the keyring's events go out after the connection is
    /// released. Unlocks install their key under the same lock
    /// ([`Cache::with_snapshot`]).
    pub fn attach_keyring(&self, keyring: std::sync::Arc<Keyring>) {
        let _ = self.keyring.set(keyring);
    }

    /// After a commit: bring the keyring up to date under the connection
    /// lock (`conn`), then release it and announce what changed.
    fn publish(
        &self,
        conn: std::sync::MutexGuard<'_, Connection>,
        touched: Touched,
        narrowed: &[VaultRef],
        removed: &[VaultRef],
    ) {
        let Some(keyring) = self.keyring.get() else { return };
        let mut changes = Vec::new();
        for r in removed {
            changes.extend(keyring.evict_quiet(*r, crate::LockReason::Removed));
        }
        for r in narrowed {
            changes.extend(keyring.invalidate_quiet(*r));
        }
        let refs = match touched {
            Touched::All => {
                let (refs, idle) = keyring.unlocked_quiet();
                changes.extend(idle);
                refs
            }
            Touched::Vault(r) => vec![r],
        };
        let revision = self.revision.load(std::sync::atomic::Ordering::Acquire);
        for r in refs {
            // An unreadable snapshot locks the vault rather than leave an
            // index the cache can no longer vouch for.
            let snap = self.snapshot_in(&conn, r, revision).ok().flatten();
            changes.extend(keyring.refresh_quiet(r, snap.as_ref()));
        }
        drop(conn);
        keyring.emit(changes);
    }

    /// Run `f` while holding the connection: no commit, nor the keyring
    /// refresh that goes with it, is half done meanwhile. For reads of the
    /// keyring's decrypted lists. Keep `f` short.
    pub fn hold<T>(&self, f: impl FnOnce() -> T) -> Result<T> {
        let _conn = self.lock()?;
        Ok(f())
    }

    /// Run `f` on the vault's snapshot while holding the connection, so no
    /// commit (and its keyring refresh) lands while `f` installs a key
    /// built from it. Keep `f` short; announce keyring changes after.
    pub fn with_snapshot<T>(&self, r: VaultRef, f: impl FnOnce(Option<Snapshot>) -> T) -> Result<T> {
        let conn = self.lock()?;
        let revision = self.revision.load(std::sync::atomic::Ordering::Acquire);
        let snap = self.snapshot_in(&conn, r, revision)?;
        Ok(f(snap))
    }

    /// The vault's unlock state and its rows (newest first), read under one
    /// lock with the revision they belong to. `None` when not held.
    pub fn snapshot(&self, r: VaultRef) -> Result<Option<Snapshot>> {
        let conn = self.lock()?;
        let revision = self.revision.load(std::sync::atomic::Ordering::Acquire);
        self.snapshot_in(&conn, r, revision)
    }

    /// A snapshot read under `conn`: `None` for a vault the server took
    /// away even if its removal isn't written yet ([`Denied`]).
    fn snapshot_in(&self, conn: &Connection, r: VaultRef, revision: u64) -> Result<Option<Snapshot>> {
        if self.is_denied(r) {
            return Ok(None);
        }
        Self::read_snapshot(conn, r, revision)
    }

    fn denied(&self) -> std::sync::MutexGuard<'_, Denied> {
        self.denied.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Change the denials and keep the file in step. Under the connection.
    /// Err when the file couldn't be saved: a denial that grew then holds
    /// for this run only, and the caller quarantines. One that shrank stays
    /// wider on disk, which only hides more.
    fn settle<T>(&self, f: impl FnOnce(&mut Denied) -> T) -> (T, std::io::Result<()>) {
        use std::sync::atomic::Ordering;
        let mut d = self.denied();
        let before = d.clone();
        let out = f(&mut d);
        let quarantined = self.quarantined.load(Ordering::Acquire);
        let mut saved = Ok(());
        if *d != before || quarantined {
            if let Some(path) = &self.denied_path {
                saved = d.save(path);
            }
        }
        // The file now holds every denial of this run: the marker's
        // stand-in is no longer needed.
        if saved.is_ok() && quarantined {
            if let Some(path) = &self.path {
                let marker = Self::quarantine_path_of(path);
                let gone = matches!(std::fs::remove_file(&marker), Ok(())) || !marker.try_exists().unwrap_or(true);
                // Until the removal is durable the marker may come back,
                // which only hides more; try again on the next save.
                if gone && sync_dir(&marker).is_ok() {
                    self.quarantined.store(false, Ordering::Release);
                }
            }
        }
        (out, saved)
    }

    /// [`Cache::settle`] for a committed write that lifts denials. A file
    /// that can't be saved stays wider than memory, which only hides more.
    fn lift(&self, f: impl FnOnce(&mut Denied)) {
        let ((), _) = self.settle(f);
    }

    /// A denial couldn't be saved (a full disk may refuse both the SQLite
    /// write and the denial file): the next start must not read this cache
    /// offline. An empty marker beside it (no data to write) hides every
    /// vault until committed list writes settle each kind, as an unreadable
    /// denial file does. If even that can't be created, on Unix the cache
    /// files are unlinked (this run keeps its open handle), so the next
    /// start begins empty. Where neither works (Windows keeps open files
    /// in place), the denial holds for this run only.
    fn quarantine(&self) {
        use std::sync::atomic::Ordering;
        let Some(path) = &self.path else { return };
        self.quarantined.store(true, Ordering::Release);
        let marked = Self::mark_quarantined(path);
        #[cfg(not(unix))]
        let _ = marked;
        #[cfg(unix)]
        if !marked {
            for suffix in ["", "-wal", "-shm"] {
                let mut p = path.as_os_str().to_owned();
                p.push(suffix);
                let _ = std::fs::remove_file(std::path::PathBuf::from(p));
            }
            let _ = sync_dir(path);
        }
    }

    /// Put a durable quarantine marker beside the cache at `path` (one this
    /// run can't use or remove, e.g. held open by another process): when it
    /// opens again, every vault stays hidden until committed list writes
    /// settle each kind. Only a marker whose directory entry is durable
    /// counts; false if it couldn't be made so.
    pub fn mark_quarantined(path: &Path) -> bool {
        let marker = Self::quarantine_path_of(path);
        owner_only(&marker)
            .and_then(|f| f.sync_all())
            .and_then(|()| sync_dir(&marker))
            .is_ok()
    }

    fn is_denied(&self, r: VaultRef) -> bool {
        self.denied().denies(r)
    }

    /// A list answer that couldn't be written: what the write would have
    /// dropped (vaults it no longer has, team memberships it narrowed)
    /// reads as gone ([`Denied`]). Returns the vaults it covers, for the
    /// caller's sync barrier.
    pub fn deny_lists(&self, private: Option<&[ApiVault]>, team: TeamList<'_>) -> Denial {
        self.deny(|conn, d| {
            let mut out = Denial::default();
            if let Some(list) = private {
                let answer = list.iter().filter_map(|v| Some((v.id, serde_json::to_string(v).ok()?)));
                Self::taint_against(conn, d, VaultKind::Private, answer.collect(), &mut out);
            }
            match team {
                TeamList::Rows(rows) => {
                    let answer = rows.iter().filter_map(|v| Some((v.id, serde_json::to_string(v).ok()?)));
                    Self::taint_against(conn, d, VaultKind::Team, answer.collect(), &mut out);
                }
                TeamList::Off => Self::taint_against(conn, d, VaultKind::Team, Default::default(), &mut out),
                TeamList::Keep => {}
            }
            out
        })
    }

    /// Team vaults went off but the drop couldn't be written.
    pub fn deny_team(&self) -> Denial {
        self.deny_lists(None, TeamList::Off)
    }

    /// An answer about one vault couldn't be written (a 404, a sync that
    /// may have revoked rows): it reads as gone until a write settles it.
    pub fn deny_vault(&self, r: VaultRef) {
        self.deny(|_, d| {
            d.tainted.insert(r);
            Denial {
                vaults: vec![r],
                kinds: Vec::new(),
            }
        });
    }

    /// Taint the cached vaults of `kind` that `answer` (id → resource
    /// JSON) drops or narrows, exactly what a successful write would have
    /// dropped. If the cache can't be read, the whole kind.
    fn taint_against(
        conn: &Connection,
        d: &mut Denied,
        kind: VaultKind,
        answer: std::collections::HashMap<u64, String>,
        out: &mut Denial,
    ) {
        let (vaults, _) = tables(kind);
        let existing = (|| -> Result<Vec<(u64, String)>> {
            let mut stmt = conn.prepare(&format!("SELECT id, resource FROM {vaults}"))?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })();
        let Ok(existing) = existing else {
            d.deny_kind(kind);
            out.kinds.push(kind);
            return;
        };
        for (id, old) in existing {
            let taken = match answer.get(&id) {
                None => true,
                Some(new) => unlock_terms_changed(&old, new) || (kind == VaultKind::Team && team_narrowed(&old, new)),
            };
            if taken {
                let r = VaultRef { kind, id };
                d.tainted.insert(r);
                out.vaults.push(r);
            }
        }
    }

    /// Record a denial, keep it on disk, and evict the keys it covers,
    /// under the connection (taken even if poisoned: this must not fail
    /// open), so no unlock installs from a snapshot read before it. Every
    /// unlock of a denied vault still in flight is superseded, resident or
    /// not, so none outlives the denial even if a sync settles it first.
    fn deny(&self, f: impl FnOnce(&Connection, &mut Denied) -> Denial) -> Denial {
        let conn = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (out, saved) = self.settle(|d| f(&conn, d));
        if saved.is_err() {
            self.quarantine();
        }
        let Some(keyring) = self.keyring.get() else { return out };
        let mut changes = Vec::new();
        for r in &out.vaults {
            changes.extend(keyring.evict_quiet(*r, crate::LockReason::Removed));
        }
        for kind in &out.kinds {
            changes.extend(keyring.supersede_kind_quiet(*kind, crate::LockReason::Removed));
        }
        drop(conn);
        keyring.emit(changes);
        out
    }

    fn read_snapshot(conn: &Connection, r: VaultRef, revision: u64) -> Result<Option<Snapshot>> {
        let (vaults, secrets) = tables(r.kind);
        let json: Option<String> = conn
            .query_row(
                &format!("SELECT resource FROM {vaults} WHERE id = ?1"),
                [r.id as i64],
                |row| row.get(0),
            )
            .optional()?;
        let Some(json) = json else { return Ok(None) };
        let state = match r.kind {
            VaultKind::Private => serde_json::from_str::<ApiVault>(&json).map(|v| v.state),
            VaultKind::Team => serde_json::from_str::<ApiTeamVault>(&json).map(|v| v.state),
        }
        .map_err(|_| CacheError::Corrupt)?;
        let mut stmt = conn.prepare(&format!(
            "SELECT row FROM {secrets} WHERE vault_id = ?1 ORDER BY created_at DESC, id DESC"
        ))?;
        let mut rows = Vec::new();
        for row in stmt.query_map([r.id as i64], |row| row.get::<_, String>(0))? {
            rows.push(serde_json::from_str(&row?).map_err(|_| CacheError::Corrupt)?);
        }
        Ok(Some(Snapshot { state, rows, revision }))
    }

    /// After a commit that deleted rows (revoked access, removed vault),
    /// or when an earlier purge is pending: fold the WAL back so the
    /// deleted bytes don't linger in the `-wal` file. A busy checkpoint
    /// leaves the purge pending for the next write.
    fn purge(&self, conn: &Connection, deleted: bool) {
        use std::sync::atomic::Ordering;
        if !deleted && !self.purge_pending.load(Ordering::Acquire) {
            return;
        }
        let done = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0))
            .is_ok_and(|busy| busy == 0);
        let busy = !done;
        self.purge_pending.store(busy, Ordering::Release);
    }

    /// Which account the cached data belongs to (see
    /// [`Cache::bind_owner`]).
    pub fn owner(&self) -> Result<Option<String>> {
        Ok(self
            .lock()?
            .query_row("SELECT value FROM meta WHERE key = 'owner'", [], |r| r.get(0))
            .optional()?)
    }

    /// Bind the cache to `owner` (a fingerprint of the session's device
    /// token). Data held for anyone else (another account, a build that
    /// never wiped) is cleared first. True when something was cleared.
    pub fn bind_owner(&self, owner: &str) -> Result<bool> {
        if self.owner()?.as_deref() == Some(owner) {
            return Ok(false);
        }
        self.clear()?;
        self.write()?.execute(
            "INSERT INTO meta (key, value) VALUES ('owner', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [owner],
        )?;
        Ok(true)
    }

    fn read_resources<T: DeserializeOwned>(&self, kind: VaultKind) -> Result<Vec<T>> {
        let (vaults, _) = tables(kind);
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!("SELECT resource FROM {vaults} ORDER BY position, id"))?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?).map_err(|_| CacheError::Corrupt)?);
        }
        Ok(out)
    }

    /// Every vault the cache holds, denied ones included: a denial hides a
    /// vault for now, only a list write that drops it removes it. For
    /// device records that must outlive a passing denial (quick unlock).
    pub fn held(&self) -> Result<std::collections::HashSet<VaultRef>> {
        let conn = self.lock()?;
        let mut out = std::collections::HashSet::new();
        for kind in [VaultKind::Private, VaultKind::Team] {
            let (vaults, _) = tables(kind);
            let mut stmt = conn.prepare(&format!("SELECT id FROM {vaults}"))?;
            for id in stmt.query_map([], |r| r.get::<_, i64>(0))? {
                out.insert(VaultRef { kind, id: id? as u64 });
            }
        }
        Ok(out)
    }

    /// Private vaults as last seen online, in the owner's order.
    pub fn vaults(&self) -> Result<Vec<ApiVault>> {
        let mut list: Vec<ApiVault> = self.read_resources(VaultKind::Private)?;
        list.retain(|v| !self.is_denied(VaultRef::private(v.id)));
        Ok(list)
    }

    /// Team memberships as last seen online, in the member's order.
    pub fn team_vaults(&self) -> Result<Vec<ApiTeamVault>> {
        let mut list: Vec<ApiTeamVault> = self.read_resources(VaultKind::Team)?;
        list.retain(|v| !self.is_denied(VaultRef::team(v.id)));
        Ok(list)
    }

    pub fn vault(&self, id: u64) -> Result<Option<ApiVault>> {
        self.resource(VaultRef::private(id))
    }

    pub fn team_vault(&self, id: u64) -> Result<Option<ApiTeamVault>> {
        self.resource(VaultRef::team(id))
    }

    fn resource<T: DeserializeOwned>(&self, r: VaultRef) -> Result<Option<T>> {
        if self.is_denied(r) {
            return Ok(None);
        }
        let (vaults, _) = tables(r.kind);
        let json: Option<String> = self
            .lock()?
            .query_row(
                &format!("SELECT resource FROM {vaults} WHERE id = ?1"),
                [r.id as i64],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|j| serde_json::from_str(&j).map_err(|_| CacheError::Corrupt))
            .transpose()
    }

    /// Whether the vault is held, denied or not: a sync of a denied vault
    /// still runs (its commit settles the denial; a 404 removes it).
    pub fn has_vault(&self, r: VaultRef) -> Result<bool> {
        let (vaults, _) = tables(r.kind);
        Ok(self
            .lock()?
            .query_row(&format!("SELECT 1 FROM {vaults} WHERE id = ?1"), [r.id as i64], |_| {
                Ok(())
            })
            .optional()?
            .is_some())
    }

    /// Drop a team vault's rows and cursor (its next sync starts over).
    fn invalidate(tx: &rusqlite::Transaction<'_>, id: u64) -> Result<()> {
        Self::invalidate_ref(tx, VaultRef::team(id))
    }

    /// Drop a vault's rows and cursor (its resource stays): the next sync
    /// is a full one.
    fn invalidate_ref(tx: &rusqlite::Transaction<'_>, r: VaultRef) -> Result<()> {
        let (vaults, secrets) = tables(r.kind);
        let id = r.id;
        tx.execute(&format!("DELETE FROM {secrets} WHERE vault_id = ?1"), [id as i64])?;
        tx.execute(
            &format!("UPDATE {vaults} SET cursor = NULL, synced_at = NULL WHERE id = ?1"),
            [id as i64],
        )?;
        Ok(())
    }

    /// Replace one kind's list inside `tx`. Vaults gone from the server
    /// lose their cached secrets too, whatever newer answer they hold.
    /// Vaults in `skip` hold a newer answer than this list and are not
    /// updated or added (a team narrowing still drops their rows). Returns
    /// the removed refs, every ref whose row this wrote with a different
    /// value (added, moved, resource changed, removed), and the narrowed.
    /// Written vaults whose unlock terms changed go to `rekeyed`. Skipped
    /// vaults whose unlock terms this answer contradicts go to `rekeyed`
    /// and `conflicted`: which of the two is newer can't be told (the list
    /// was asked first but may have been answered later), so the caller
    /// denies them until a fresh answer settles it.
    fn replace<T: Serialize>(
        tx: &rusqlite::Transaction<'_>,
        kind: VaultKind,
        items: &[(u64, i64, T)],
        skip: &HashSet<VaultRef>,
        rekeyed: &mut Vec<VaultRef>,
        conflicted: &mut Vec<VaultRef>,
    ) -> Result<(Vec<VaultRef>, Vec<VaultRef>, Vec<VaultRef>)> {
        let (vaults, secrets) = tables(kind);
        let mut narrowed = Vec::new();
        let skipped = |id: &u64| skip.contains(&VaultRef { kind, id: *id });
        let keep: HashSet<u64> = items.iter().map(|(id, _, _)| *id).collect();
        let existing: std::collections::HashMap<u64, (i64, String)> = {
            let mut stmt = tx.prepare(&format!("SELECT id, position, resource FROM {vaults}"))?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, (r.get(1)?, r.get(2)?))))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        // A vault the list no longer offers goes even if a newer sync wrote
        // it: that sync may have read the vault just before it was deleted
        // or its membership revoked. Failing closed costs at most a re-sync
        // if it came back meanwhile (the next list brings it).
        let removed: Vec<u64> = existing.keys().copied().filter(|id| !keep.contains(id)).collect();
        for id in &removed {
            tx.execute(&format!("DELETE FROM {secrets} WHERE vault_id = ?1"), [*id as i64])?;
            tx.execute(&format!("DELETE FROM {vaults} WHERE id = ?1"), [*id as i64])?;
        }
        let mut written = Vec::new();
        for (id, _, resource) in items.iter().filter(|(id, _, _)| skipped(id)) {
            let json = serde_json::to_string(resource).map_err(|_| CacheError::Corrupt)?;
            if existing
                .get(id)
                .is_some_and(|(_, old)| unlock_terms_changed(old, &json))
            {
                rekeyed.push(VaultRef { kind, id: *id });
                conflicted.push(VaultRef { kind, id: *id });
            }
        }
        // A vault with a newer committed change keeps its resource, but a
        // narrowing in this answer still drops its rows: the newer change
        // (often a sync that read the old grants) can't vouch for them.
        // The next full sync brings back what the access allows.
        if kind == VaultKind::Team {
            for (id, _, resource) in items.iter().filter(|(id, _, _)| skipped(id)) {
                let json = serde_json::to_string(resource).map_err(|_| CacheError::Corrupt)?;
                if existing.get(id).is_some_and(|(_, old)| team_narrowed(old, &json)) {
                    Self::invalidate(tx, *id)?;
                    narrowed.push(VaultRef { kind, id: *id });
                }
            }
        }
        for (id, position, resource) in items.iter().filter(|(id, _, _)| !skipped(id)) {
            let json = serde_json::to_string(resource).map_err(|_| CacheError::Corrupt)?;
            if existing.get(id).is_some_and(|(p, r)| p == position && *r == json) {
                continue;
            }
            // A team membership whose access changed (scope, permission,
            // keys…): its rows may no longer be the member's to hold.
            // Drop them with the change; the next full sync brings back
            // what the new access allows.
            if existing
                .get(id)
                .is_some_and(|(_, old)| unlock_terms_changed(old, &json))
            {
                rekeyed.push(VaultRef { kind, id: *id });
            }
            if kind == VaultKind::Team {
                if let Some((_, old)) = existing.get(id) {
                    if team_narrowed(old, &json) {
                        Self::invalidate(tx, *id)?;
                        narrowed.push(VaultRef { kind, id: *id });
                    }
                }
            }
            tx.execute(
                &format!(
                    "INSERT INTO {vaults} (id, position, resource) VALUES (?1, ?2, ?3)
                     ON CONFLICT(id) DO UPDATE SET position = excluded.position, resource = excluded.resource"
                ),
                params![*id as i64, position, json],
            )?;
            written.push(VaultRef { kind, id: *id });
        }
        let removed: Vec<VaultRef> = removed.into_iter().map(|id| VaultRef { kind, id }).collect();
        written.extend(removed.iter().copied());
        Ok((removed, written, narrowed))
    }

    /// Write both lists and the team flag in one transaction: either the
    /// whole answer lands or nothing does. `team` is None when the server
    /// has team vaults off (every team vault goes).
    pub fn write_lists(
        &self,
        owner: &str,
        private: Option<&[ApiVault]>,
        team: TeamList<'_>,
        skip: &HashSet<VaultRef>,
    ) -> Result<ListWrite> {
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        // Never mix accounts: rows held for another owner go first.
        let held_by: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = 'owner'", [], |r| r.get(0))
            .optional()?;
        if held_by.as_deref() != Some(owner) {
            for t in ["secrets", "vaults", "team_secrets", "team_vaults"] {
                tx.execute(&format!("DELETE FROM {t}"), [])?;
            }
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('owner', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [owner],
            )?;
        }
        // `None`: the private list didn't arrive; leave private vaults as
        // they are and still apply the team answer.
        let mut rekeyed = Vec::new();
        let mut conflicted = Vec::new();
        let (mut removed, mut written, mut narrowed) = match private {
            Some(private) => {
                let items: Vec<_> = private.iter().map(|v| (v.id, v.position, v)).collect();
                Self::replace(&tx, VaultKind::Private, &items, skip, &mut rekeyed, &mut conflicted)?
            }
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        let available = match team {
            TeamList::Rows(rows) => {
                let items: Vec<_> = rows.iter().map(|v| (v.id, v.position, v)).collect();
                Some((
                    Self::replace(&tx, VaultKind::Team, &items, skip, &mut rekeyed, &mut conflicted)?,
                    true,
                ))
            }
            // Team vaults switched off: every team vault goes, newer
            // answers or not (a sync can't outrank the feature being off).
            TeamList::Off => Some((
                Self::replace::<ApiTeamVault>(
                    &tx,
                    VaultKind::Team,
                    &[],
                    &HashSet::new(),
                    &mut rekeyed,
                    &mut conflicted,
                )?,
                false,
            )),
            TeamList::Keep => None,
        };
        if let Some(((team_removed, team_written, team_narrowed), available)) = available {
            removed.extend(team_removed);
            written.extend(team_written);
            narrowed.extend(team_narrowed);
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('team_available', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [if available { "1" } else { "0" }],
            )?;
        }
        // Denied vaults this answer covers and keeps: their old rows and
        // cursor go in this same transaction, whatever the answer says of
        // them, so nothing from before the denial comes back.
        let covered: Vec<VaultKind> = private
            .map(|_| VaultKind::Private)
            .into_iter()
            .chain(matches!(team, TeamList::Rows(_) | TeamList::Off).then_some(VaultKind::Team))
            .collect();
        // A denial that came after this list was asked for (its barrier
        // puts the vault in `skip`) isn't settled by it: the list is older
        // for that vault and proves no access. It stays denied, rows and
        // all, until a newer answer settles or removes it.
        let (settled, held_back): (Vec<VaultRef>, Vec<VaultRef>) = {
            let d = self.denied();
            let mut held = Vec::new();
            for &kind in &covered {
                let (vaults, _) = tables(kind);
                let mut stmt = tx.prepare(&format!("SELECT id FROM {vaults}"))?;
                let ids = stmt.query_map([], |r| r.get::<_, i64>(0))?;
                for id in ids {
                    let r = VaultRef { kind, id: id? as u64 };
                    if d.denies(r) {
                        held.push(r);
                    }
                }
            }
            held.into_iter().partition(|r| !skip.contains(r))
        };
        for r in &settled {
            Self::invalidate_ref(&tx, *r)?;
            if !narrowed.contains(r) {
                narrowed.push(*r);
            }
        }
        tx.commit()?;
        let ((), saved) = self.settle(|d| {
            for r in settled.iter().chain(&removed) {
                d.tainted.remove(r);
            }
            for kind in covered {
                d.settle_kind(kind);
            }
            // Kept denied by name, also those only a whole-kind denial held.
            d.tainted.extend(held_back);
            // Unlock terms this answer and a newer sync disagree on: no
            // unlock with either until a fresh answer settles them.
            d.tainted.extend(conflicted.iter().copied());
        });
        if saved.is_err() && !conflicted.is_empty() {
            self.quarantine();
        }
        self.purge(&conn, true);
        // A conflicted vault now reads as gone (denied), but it wasn't
        // removed: its key goes as `KeyChanged`, like any other change of
        // unlock terms, not `Removed`.
        let keyed: Vec<VaultRef> = narrowed
            .iter()
            .chain(conflicted.iter().filter(|r| !narrowed.contains(r)))
            .copied()
            .collect();
        self.publish(conn, Touched::All, &keyed, &removed);
        Ok(ListWrite {
            removed,
            written,
            narrowed,
            rekeyed,
            conflicted,
        })
    }

    /// Team vaults are off (team list 404): drop every team vault with its
    /// rows. Returns the dropped refs.
    pub fn drop_team(&self) -> Result<Vec<VaultRef>> {
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        let (removed, _, _) = Self::replace::<ApiTeamVault>(
            &tx,
            VaultKind::Team,
            &[],
            &HashSet::new(),
            &mut Vec::new(),
            &mut Vec::new(),
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('team_available', '0')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )?;
        tx.commit()?;
        self.lift(|d| {
            d.settle_kind(VaultKind::Team);
            d.tainted.retain(|r| r.kind != VaultKind::Team);
        });
        self.purge(&conn, !removed.is_empty());
        self.publish(conn, Touched::All, &[], &removed);
        Ok(removed)
    }

    /// Make every update or delete in `table` fail, like a full disk
    /// (tests).
    #[cfg(test)]
    pub(crate) fn fail_changes(&self, table: &str) {
        self.lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fail_d_{table} BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'disk'); END;
                 CREATE TEMP TRIGGER fail_u_{table} BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, 'disk'); END;"
            ))
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn allow_changes(&self, table: &str) {
        self.lock()
            .unwrap()
            .execute_batch(&format!("DROP TRIGGER fail_d_{table}; DROP TRIGGER fail_u_{table};"))
            .unwrap();
    }

    /// One kind's list on its own (tests).
    #[cfg(test)]
    pub fn write_vaults(&self, list: &[ApiVault], skip: &HashSet<VaultRef>) -> Result<Vec<VaultRef>> {
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        let items: Vec<_> = list.iter().map(|v| (v.id, v.position, v)).collect();
        let (removed, _, narrowed) =
            Self::replace(&tx, VaultKind::Private, &items, skip, &mut Vec::new(), &mut Vec::new())?;
        tx.commit()?;
        self.publish(conn, Touched::All, &narrowed, &removed);
        Ok(removed)
    }

    #[cfg(test)]
    pub fn write_team_vaults(&self, list: &[ApiTeamVault], skip: &HashSet<VaultRef>) -> Result<Vec<VaultRef>> {
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        let items: Vec<_> = list.iter().map(|v| (v.id, v.position, v)).collect();
        let (removed, _, narrowed) =
            Self::replace(&tx, VaultKind::Team, &items, skip, &mut Vec::new(), &mut Vec::new())?;
        tx.commit()?;
        self.publish(conn, Touched::All, &narrowed, &removed);
        Ok(removed)
    }

    /// Drop one vault and its rows (404 on sync). True if it was held.
    pub fn remove_vault(&self, r: VaultRef) -> Result<bool> {
        let (vaults, secrets) = tables(r.kind);
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        tx.execute(&format!("DELETE FROM {secrets} WHERE vault_id = ?1"), [r.id as i64])?;
        let n = tx.execute(&format!("DELETE FROM {vaults} WHERE id = ?1"), [r.id as i64])?;
        tx.commit()?;
        self.lift(|d| {
            d.tainted.remove(&r);
            d.exempt.remove(&r);
        });
        self.purge(&conn, true);
        // Locked, and unlocks of it in flight superseded, in this commit: a
        // vault that comes back (a fresh list, a new unlock) is never hit by
        // a late lock of the removed one.
        self.publish(conn, Touched::Vault(r), &[], &[r]);
        Ok(n > 0)
    }

    pub fn sync_info(&self, r: VaultRef) -> Result<Option<SyncInfo>> {
        let (vaults, _) = tables(r.kind);
        Ok(self
            .lock()?
            .query_row(
                &format!("SELECT cursor, synced_at FROM {vaults} WHERE id = ?1"),
                [r.id as i64],
                |row| {
                    Ok(SyncInfo {
                        cursor: row.get(0)?,
                        synced_at: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Apply one delta sync: upsert changed rows by id (the cursor is held
    /// back 60 s, so re-sent rows are normal), drop every id missing from
    /// `live_ids`, store the cursor exactly as returned. One transaction, so
    /// the cache never holds half a sync. Returns false (and writes
    /// nothing) for a vault the list no longer holds: only the list adds
    /// vaults, so a late sync can't bring a removed vault back. The
    /// resource (membership, keys) and the rows it opens land together.
    fn apply<T: Serialize>(&self, r: VaultRef, position: i64, sync: &VaultSync<T>, now: i64) -> Result<bool> {
        let (resource, rows, live_ids, cursor) = (&sync.vault, &sync.secrets, &sync.live_ids, sync.cursor.as_deref());
        let (vaults, secrets) = tables(r.kind);
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        let present = tx
            .query_row(&format!("SELECT 1 FROM {vaults} WHERE id = ?1"), [r.id as i64], |_| {
                Ok(())
            })
            .optional()?
            .is_some();
        if !present {
            return Ok(false);
        }
        let json = serde_json::to_string(resource).map_err(|_| CacheError::Corrupt)?;
        let mut deleted = false;
        tx.execute(
            &format!("UPDATE {vaults} SET position = ?2, resource = ?3 WHERE id = ?1"),
            params![r.id as i64, position, json],
        )?;
        for s in rows {
            if !well_formed(s) {
                // Not stored, and whatever was held under that id goes: an
                // older copy (another tier, older keys) must not outlive the
                // server's newer answer for it.
                tx.execute(
                    &format!("DELETE FROM {secrets} WHERE vault_id = ?1 AND id = ?2"),
                    params![r.id as i64, s.id as i64],
                )?;
                deleted = true;
                continue;
            }
            let row = serde_json::to_string(s).map_err(|_| CacheError::Corrupt)?;
            tx.execute(
                &format!(
                    "INSERT INTO {secrets} (vault_id, id, row, created_at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(vault_id, id) DO UPDATE SET row = excluded.row, created_at = excluded.created_at"
                ),
                params![r.id as i64, s.id as i64, row, s.created_at],
            )?;
        }
        let live: HashSet<u64> = live_ids.iter().copied().collect();
        let held: Vec<u64> = {
            let mut stmt = tx.prepare(&format!("SELECT id FROM {secrets} WHERE vault_id = ?1"))?;
            let ids = stmt.query_map([r.id as i64], |row| row.get::<_, i64>(0))?;
            ids.collect::<std::result::Result<Vec<_>, _>>()?
                .into_iter()
                .map(|i| i as u64)
                .collect()
        };
        for id in held.into_iter().filter(|id| !live.contains(id)) {
            tx.execute(
                &format!("DELETE FROM {secrets} WHERE vault_id = ?1 AND id = ?2"),
                params![r.id as i64, id as i64],
            )?;
            deleted = true;
        }
        tx.execute(
            &format!("UPDATE {vaults} SET cursor = ?2, synced_at = ?3 WHERE id = ?1"),
            params![r.id as i64, cursor, now],
        )?;
        tx.commit()?;
        // A committed sync replaces the vault's state and rows (live ids
        // drop whatever it no longer offers): it settles a denial.
        self.lift(|d| d.settle_vault(r));
        self.purge(&conn, deleted);
        self.publish(conn, Touched::Vault(r), &[], &[]);
        Ok(true)
    }

    pub fn apply_sync(&self, sync: &VaultSync<ApiVault>, now: i64) -> Result<bool> {
        self.apply(VaultRef::private(sync.vault.id), sync.vault.position, sync, now)
    }

    /// A team sync also refreshes the membership (key version, sealed vault
    /// key, permissions), so entries and the keys that open them land
    /// together.
    pub fn apply_team_sync(&self, sync: &VaultSync<ApiTeamVault>, now: i64) -> Result<bool> {
        self.apply(VaultRef::team(sync.vault.id), sync.vault.position, sync, now)
    }

    /// Newest first with an id tiebreak, like the web list.
    pub fn secrets(&self, r: VaultRef) -> Result<Vec<CachedSecret>> {
        let (_, secrets) = tables(r.kind);
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT row FROM {secrets} WHERE vault_id = ?1 ORDER BY created_at DESC, id DESC"
        ))?;
        let rows = stmt.query_map([r.id as i64], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?).map_err(|_| CacheError::Corrupt)?);
        }
        Ok(out)
    }

    pub fn secret(&self, r: VaultRef, id: u64) -> Result<Option<CachedSecret>> {
        let (_, secrets) = tables(r.kind);
        let json: Option<String> = self
            .lock()?
            .query_row(
                &format!("SELECT row FROM {secrets} WHERE vault_id = ?1 AND id = ?2"),
                params![r.id as i64, id as i64],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|j| serde_json::from_str(&j).map_err(|_| CacheError::Corrupt))
            .transpose()
    }

    /// Whether the server offered team vaults at the last list refresh
    /// (`None` before the first one).
    pub fn team_available(&self) -> Result<Option<bool>> {
        let value: Option<String> = self
            .lock()?
            .query_row("SELECT value FROM meta WHERE key = 'team_available'", [], |r| r.get(0))
            .optional()?;
        Ok(value.map(|v| v == "1"))
    }

    pub fn set_team_available(&self, available: bool) -> Result<()> {
        self.write()?.execute(
            "INSERT INTO meta (key, value) VALUES ('team_available', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [if available { "1" } else { "0" }],
        )?;
        Ok(())
    }

    /// Account wipe: every vault, entry and cursor. Device preferences in
    /// `device` stay (language, clipboard timer…).
    pub fn clear(&self) -> Result<()> {
        let mut conn = self.write()?;
        let tx = conn.transaction()?;
        for t in ["secrets", "vaults", "team_secrets", "team_vaults"] {
            tx.execute(&format!("DELETE FROM {t}"), [])?;
        }
        tx.execute("DELETE FROM meta WHERE key = 'team_available'", [])?;
        tx.execute("DELETE FROM recall", [])?;
        tx.commit()?;
        self.lift(|d| *d = Denied::default());
        // Fold the WAL back so deleted pages don't linger in the -wal file.
        // A busy checkpoint (a reader holding an old snapshot) leaves them
        // there, so the wipe counts as failed and is retried.
        let busy = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0));
        self.publish(conn, Touched::All, &[], &[]);
        if busy? != 0 {
            return Err(CacheError::Query);
        }
        Ok(())
    }

    /// The passphrase check of `r` ([`Recall`]); the default when nothing is
    /// stored.
    pub fn recall(&self, r: VaultRef) -> Result<Recall> {
        Ok(self
            .lock()?
            .query_row("SELECT at, off FROM recall WHERE vault = ?1", [vault_label(r)], |row| {
                Ok(Recall {
                    at: row.get(0)?,
                    off: row.get(1)?,
                })
            })
            .optional()?
            .unwrap_or_default())
    }

    /// Not vault data: snapshots and their revision stay as they are.
    pub fn set_recall_at(&self, r: VaultRef, at: i64) -> Result<()> {
        self.lock()?.execute(
            "INSERT INTO recall (vault, at) VALUES (?1, ?2)
             ON CONFLICT(vault) DO UPDATE SET at = excluded.at",
            params![vault_label(r), at],
        )?;
        Ok(())
    }

    pub fn set_recall_off(&self, r: VaultRef, off: bool) -> Result<()> {
        self.lock()?.execute(
            "INSERT INTO recall (vault, off) VALUES (?1, ?2)
             ON CONFLICT(vault) DO UPDATE SET off = excluded.off",
            params![vault_label(r), off],
        )?;
        Ok(())
    }

    /// Device preference (not account data; survives sign-out).
    pub fn device_pref(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()?
            .query_row("SELECT value FROM device WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_device_pref(&self, key: &str, value: Option<&str>) -> Result<()> {
        let conn = self.lock()?;
        match value {
            Some(v) => conn.execute(
                "INSERT INTO device (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [key, v],
            )?,
            None => conn.execute("DELETE FROM device WHERE key = ?1", [key])?,
        };
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use murmurvault_core::keys::Key32;
    use serde_json::json;

    use super::*;

    pub fn state(id: u64, team: bool) -> serde_json::Value {
        let mut s = json!({
            "id": id, "name": "Work", "position": 0, "topEnabled": true, "topSecretsTotal": 1,
            "autoLockMinutes": 10, "topWindowSeconds": 180, "topWindowExpiresAt": null,
            "mkWrappedByPassphrase": "w", "verifier": "v",
            "kdf": {"salt": "s", "params": {"algo": "argon2id13", "ops": 3, "mem": 268435456, "alg": 2}},
            "wrappers": []
        });
        if team {
            s["kind"] = "team".into();
            s["team"] = json!({
                "keyVersion": 2, "rekeyRequired": false, "ownerName": "Owner",
                "member": {"id": 5, "role": "member", "scope": "vault", "permission": "edit", "status": "active",
                  "identitySeedWrapped": "i", "boxPublicKey": "b", "signPublicKey": "g", "topPublicKey": null,
                  "topPublicKeySignature": null, "vaultKeySealed": "k", "vaultTopKeySealed": null},
                "can": {"create": true, "edit": true, "delete": true, "manageAccess": false}
            });
        }
        s
    }

    pub fn vault(id: u64, position: i64) -> ApiVault {
        serde_json::from_value(json!({
            "id": id, "name": null, "display_name": format!("Vault {id}"), "position": position,
            "secrets_total": 0, "state": state(id, false)
        }))
        .unwrap()
    }

    pub fn team_vault(id: u64) -> ApiTeamVault {
        serde_json::from_value(json!({
            "id": id, "name": "Shared", "display_name": "Shared", "owner_name": "Owner", "role": "member",
            "scope": "vault", "permission": "edit", "status": "active", "position": 0, "secrets_total": 0,
            "state": state(id, true)
        }))
        .unwrap()
    }

    pub fn soft(id: u64, created: &str) -> ApiSecret {
        serde_json::from_value(json!({
            "id": id, "uid": format!("u{id}"), "tier": "soft", "payload": {"ct": "c", "nonce": "n"},
            "createdAt": created, "updatedAt": created
        }))
        .unwrap()
    }

    fn sync(v: ApiVault, secrets: Vec<ApiSecret>, live: Vec<u64>, cursor: Option<&str>) -> VaultSync<ApiVault> {
        VaultSync {
            vault: v,
            secrets,
            live_ids: live,
            cursor: cursor.map(str::to_string),
        }
    }

    #[test]
    fn lists_keep_order_and_drop_removed_vaults_with_their_rows() {
        let c = Cache::open_in_memory().unwrap();
        assert!(c
            .write_vaults(&[vault(2, 1), vault(1, 0)], &HashSet::new())
            .unwrap()
            .is_empty());
        assert_eq!(c.vaults().unwrap().iter().map(|v| v.id).collect::<Vec<_>>(), vec![1, 2]);
        assert!(c
            .apply_sync(
                &sync(vault(2, 1), vec![soft(10, "2026-01-01")], vec![10], Some("c1")),
                5
            )
            .unwrap());
        let removed = c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        assert_eq!(removed, vec![VaultRef::private(2)]);
        assert!(c.secrets(VaultRef::private(2)).unwrap().is_empty());
        // Same id as a team vault is a different vault.
        c.write_team_vaults(&[team_vault(1)], &HashSet::new()).unwrap();
        assert_eq!(c.vaults().unwrap().len(), 1);
        assert_eq!(c.team_vaults().unwrap().len(), 1);
    }

    #[test]
    fn delta_upserts_drops_dead_ids_and_stores_cursor() {
        let c = Cache::open_in_memory().unwrap();
        c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        let r = VaultRef::private(1);
        c.apply_sync(
            &sync(
                vault(1, 0),
                vec![soft(1, "2026-01-01"), soft(2, "2026-01-02")],
                vec![1, 2],
                Some("c1"),
            ),
            10,
        )
        .unwrap();
        assert_eq!(
            c.secrets(r).unwrap().iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![2, 1]
        );
        // Row 1 deleted on the server, row 3 added, row 2 re-sent.
        c.apply_sync(
            &sync(
                vault(1, 0),
                vec![soft(2, "2026-01-02"), soft(3, "2026-01-03")],
                vec![2, 3],
                Some("c2"),
            ),
            20,
        )
        .unwrap();
        assert_eq!(
            c.secrets(r).unwrap().iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![3, 2]
        );
        assert_eq!(
            c.sync_info(r).unwrap().unwrap(),
            SyncInfo {
                cursor: Some("c2".into()),
                synced_at: Some(20)
            }
        );
        assert!(c.secret(r, 3).unwrap().is_some());
        assert!(c.secret(r, 1).unwrap().is_none());
    }

    #[test]
    fn late_sync_for_a_removed_vault_writes_nothing() {
        let c = Cache::open_in_memory().unwrap();
        assert!(!c
            .apply_sync(&sync(vault(9, 0), vec![soft(1, "x")], vec![1], None), 1)
            .unwrap());
        assert!(c.vaults().unwrap().is_empty());
        assert!(c.secrets(VaultRef::private(9)).unwrap().is_empty());
    }

    #[test]
    fn mismatched_tier_and_payload_rows_are_skipped() {
        let c = Cache::open_in_memory().unwrap();
        c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        let mut bad = soft(1, "x");
        bad.tier = "top".into();
        c.apply_sync(&sync(vault(1, 0), vec![bad, soft(2, "y")], vec![1, 2], None), 1)
            .unwrap();
        assert_eq!(c.secrets(VaultRef::private(1)).unwrap().len(), 1);
        // An invalid update of a held row drops the older copy too.
        c.apply_sync(&sync(vault(1, 0), vec![soft(1, "x")], vec![1, 2], None), 2)
            .unwrap();
        assert_eq!(c.secrets(VaultRef::private(1)).unwrap().len(), 2);
        let mut bad = soft(1, "x");
        bad.tier = "top".into();
        c.apply_sync(&sync(vault(1, 0), vec![bad], vec![1, 2], None), 3)
            .unwrap();
        let held: Vec<u64> = c.secrets(VaultRef::private(1)).unwrap().iter().map(|s| s.id).collect();
        assert_eq!(held, vec![2]);
    }

    #[test]
    fn list_writes_are_whole_and_report_changes() {
        let c = Cache::open_in_memory().unwrap();
        let none = HashSet::new();
        let w = c
            .write_lists(
                "me",
                Some(&[vault(1, 0), vault(2, 1)]),
                TeamList::Rows(&[team_vault(4)]),
                &none,
            )
            .unwrap();
        assert!(w.removed.is_empty());
        assert_eq!(w.written.len(), 3);
        assert_eq!(c.team_available().unwrap(), Some(true));
        // Same answer again: nothing written.
        let w = c
            .write_lists(
                "me",
                Some(&[vault(1, 0), vault(2, 1)]),
                TeamList::Rows(&[team_vault(4)]),
                &none,
            )
            .unwrap();
        assert_eq!(w, ListWrite::default());
        // A newer sync of vault 2 committed before this older list lands.
        c.apply_sync(&sync(vault(2, 1), vec![soft(7, "x")], vec![7], None), 1)
            .unwrap();
        // Vault 1 renamed, vault 2 gone: it goes with its rows even though
        // a newer change holds it (that sync may have read it just before
        // it was deleted). Team vaults off.
        let mut renamed = vault(1, 0);
        renamed.display_name = "Renamed".into();
        let skip = HashSet::from([VaultRef::private(2)]);
        let w = c.write_lists("me", Some(&[renamed]), TeamList::Off, &skip).unwrap();
        assert_eq!(w.removed, vec![VaultRef::private(2), VaultRef::team(4)]);
        assert_eq!(
            w.written,
            vec![VaultRef::private(1), VaultRef::private(2), VaultRef::team(4)]
        );
        assert_eq!(c.vaults().unwrap().len(), 1);
        assert!(c.secrets(VaultRef::private(2)).unwrap().is_empty());
        assert_eq!(c.team_available().unwrap(), Some(false));
        // A late sync can't bring it back; removing it again is a no-op.
        assert!(!c
            .apply_sync(&sync(vault(2, 1), vec![soft(7, "x")], vec![7], None), 1)
            .unwrap());
        assert!(!c.remove_vault(VaultRef::private(2)).unwrap());
    }

    #[test]
    fn data_of_another_owner_is_never_mixed_in() {
        let c = Cache::open_in_memory().unwrap();
        let none = HashSet::new();
        c.write_lists("a", Some(&[vault(1, 0)]), TeamList::Off, &none).unwrap();
        c.apply_sync(&sync(vault(1, 0), vec![soft(1, "x")], vec![1], None), 1)
            .unwrap();
        assert!(!c.bind_owner("a").unwrap());
        assert_eq!(c.vaults().unwrap().len(), 1);
        // Another session: everything held for "a" goes first.
        assert!(c.bind_owner("b").unwrap());
        assert!(c.vaults().unwrap().is_empty());
        assert!(c.secrets(VaultRef::private(1)).unwrap().is_empty());
        c.write_lists("a", Some(&[vault(1, 0)]), TeamList::Off, &none).unwrap();
        c.apply_sync(&sync(vault(1, 0), vec![soft(1, "x")], vec![1], None), 1)
            .unwrap();
        let w = c.write_lists("b", Some(&[vault(2, 0)]), TeamList::Off, &none).unwrap();
        assert!(
            w.removed.is_empty(),
            "a's vault was cleared, not reported as b's removal"
        );
        assert_eq!(c.vaults().unwrap().iter().map(|v| v.id).collect::<Vec<_>>(), vec![2]);
        assert!(c.secrets(VaultRef::private(1)).unwrap().is_empty());
        assert_eq!(c.owner().unwrap().as_deref(), Some("b"));
    }

    #[test]
    fn a_team_access_change_drops_the_rows_it_held() {
        let c = Cache::open_in_memory().unwrap();
        let none = HashSet::new();
        let synced = |c: &Cache, v: &ApiTeamVault| {
            let tsync = VaultSync {
                vault: v.clone(),
                secrets: vec![soft(1, "a"), soft(2, "b")],
                live_ids: vec![1, 2],
                cursor: Some("c".into()),
            };
            c.write_lists("me", Some(&[]), TeamList::Rows(std::slice::from_ref(v)), &none)
                .unwrap();
            c.apply_team_sync(&tsync, 1).unwrap();
            assert_eq!(c.secrets(VaultRef::team(4)).unwrap().len(), 2);
        };
        let rows = |c: &Cache| c.secrets(VaultRef::team(4)).unwrap().len();
        let mut whole = team_vault(4);
        whole.secrets_total = 2;
        synced(&c, &whole);
        // A rename keeps the rows ...
        let mut renamed = whole.clone();
        renamed.display_name = "Renamed".into();
        c.write_lists("me", Some(&[]), TeamList::Rows(&[renamed.clone()]), &none)
            .unwrap();
        assert_eq!(rows(&c), 2);
        // ... so do entries created or deleted for a whole-vault member ...
        let mut more = renamed.clone();
        more.secrets_total = 3;
        c.write_lists("me", Some(&[]), TeamList::Rows(&[more]), &none).unwrap();
        assert_eq!(rows(&c), 2, "whole vault, count up: rows kept");
        // ... a changed scope drops them (and the cursor) at once ...
        let mut selected = renamed;
        selected.scope = "selected".into();
        c.write_lists("me", Some(&[]), TeamList::Rows(&[selected.clone()]), &none)
            .unwrap();
        assert_eq!(rows(&c), 0);
        assert!(c.sync_info(VaultRef::team(4)).unwrap().unwrap().cursor.is_none());
        // ... and for selected entries, any count change drops them: one
        // grant fewer, or one removed while two were added.
        for total in [1, 3] {
            synced(&c, &selected);
            let mut changed = selected.clone();
            changed.secrets_total = total;
            c.write_lists("me", Some(&[]), TeamList::Rows(&[changed]), &none)
                .unwrap();
            assert_eq!(rows(&c), 0, "selected, count {total}: rows dropped");
        }
        synced(&c, &selected);
        let mut top = selected.clone();
        top.state.top_secrets_total += 1;
        c.write_lists("me", Some(&[]), TeamList::Rows(&[top]), &none).unwrap();
        assert_eq!(rows(&c), 0, "selected, top count changed: rows dropped");
        // A narrowing still lands for a vault a newer sync changed: the
        // resource stays, the rows go.
        synced(&c, &selected);
        let mut fewer = selected.clone();
        fewer.secrets_total = 1;
        let skip = HashSet::from([VaultRef::team(4)]);
        let w = c.write_lists("me", Some(&[]), TeamList::Rows(&[fewer]), &skip).unwrap();
        assert!(w.written.is_empty());
        assert_eq!(rows(&c), 0, "skipped but narrowed: rows dropped");
        assert_eq!(c.team_vault(4).unwrap().unwrap().secrets_total, selected.secrets_total);
        // A skipped vault whose answer doesn't narrow keeps its rows.
        synced(&c, &selected);
        let mut renamed = selected.clone();
        renamed.display_name = "Again".into();
        c.write_lists("me", Some(&[]), TeamList::Rows(&[renamed]), &skip)
            .unwrap();
        assert_eq!(rows(&c), 2);
        // A missing team answer leaves team vaults alone.
        synced(&c, &selected);
        let w = c.write_lists("me", Some(&[]), TeamList::Keep, &none).unwrap();
        assert!(w.removed.is_empty() && w.written.is_empty());
        assert_eq!(rows(&c), 2);
        // Team vaults off: every team vault goes, skip set or not.
        let skip = HashSet::from([VaultRef::team(4)]);
        let w = c.write_lists("me", Some(&[]), TeamList::Off, &skip).unwrap();
        assert_eq!(w.removed, vec![VaultRef::team(4)]);
        c.write_lists("me", Some(&[]), TeamList::Rows(&[team_vault(5)]), &none)
            .unwrap();
        assert_eq!(c.drop_team().unwrap(), vec![VaultRef::team(5)]);
        assert_eq!(c.team_available().unwrap(), Some(false));
    }

    #[test]
    fn snapshots_carry_the_revision_of_the_writes_they_include() {
        let c = Cache::open_in_memory().unwrap();
        let r = VaultRef::private(1);
        assert!(c.snapshot(r).unwrap().is_none());
        c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        let first = c.snapshot(r).unwrap().unwrap();
        assert!(first.rows.is_empty());
        assert_eq!(first.state.id, 1);
        // Reads and device prefs don't move it.
        c.secrets(r).unwrap();
        c.set_device_pref("locale", Some("pl")).unwrap();
        assert_eq!(c.snapshot(r).unwrap().unwrap().revision, first.revision);
        c.apply_sync(
            &sync(vault(1, 0), vec![soft(10, "2026-01-01")], vec![10], Some("c1")),
            1,
        )
        .unwrap();
        let second = c.snapshot(r).unwrap().unwrap();
        assert!(second.revision > first.revision);
        assert_eq!(second.rows.iter().map(|s| s.id).collect::<Vec<_>>(), vec![10]);
        c.remove_vault(r).unwrap();
        assert!(c.snapshot(r).unwrap().is_none());
    }

    #[test]
    fn commits_reach_the_keyring_before_they_return() {
        use crate::keyring::tests::{fixture, row};
        use crate::locked::LockedKey;

        let c = Cache::open_in_memory().unwrap();
        let k = std::sync::Arc::new(Keyring::new());
        c.attach_keyring(k.clone());
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let mut v = vault(1, 0);
        v.state = state;
        c.write_vaults(std::slice::from_ref(&v), &HashSet::new()).unwrap();
        let key = LockedKey::new(Key32::from_bytes(*mk.expose()));
        let changes = c
            .with_snapshot(r, |s| {
                let s = s.unwrap();
                k.adopt_quiet(k.begin(r), &s.state, key, &s.rows, s.revision)
            })
            .unwrap()
            .unwrap();
        k.emit(changes);
        let items = || k.with_index(r, |i| i.items.len()).unwrap();
        assert_eq!(items(), 0);
        let entry = row(&mk, 10, "soft", json!({"name": "Bank", "type": "login", "fields": {}}));
        c.apply_sync(&sync(v.clone(), vec![entry], vec![10], Some("c1")), 1)
            .unwrap();
        assert_eq!(items(), 1, "visible as soon as the commit returns");
        c.apply_sync(&sync(v.clone(), vec![], vec![], Some("c2")), 2).unwrap();
        assert_eq!(items(), 0, "a deleted entry is gone as soon as the commit returns");
        let pending = k.begin(r);
        c.remove_vault(r).unwrap();
        assert!(!k.is_unlocked(r), "a removed vault locks with the commit");
        assert!(!k.is_current(pending), "and unlocks of it in flight are superseded");
    }

    #[test]
    fn narrowed_team_access_locks_even_when_the_resource_is_kept() {
        use crate::keyring::tests::{fixture, team_details};
        use crate::locked::LockedKey;

        let c = Cache::open_in_memory().unwrap();
        let k = std::sync::Arc::new(Keyring::new());
        c.attach_keyring(k.clone());
        let r = VaultRef::team(4);
        let (mut state, mk, _) = fixture(r);
        state.team = Some(team_details(&mk, "edit"));
        let mut tv = team_vault(4);
        tv.state = state;
        c.write_team_vaults(std::slice::from_ref(&tv), &HashSet::new()).unwrap();
        let s = c.snapshot(r).unwrap().unwrap();
        let copy = Key32::from_bytes(*mk.expose());
        k.adopt(k.begin(r), &s.state, LockedKey::new(mk), &s.rows, s.revision)
            .unwrap();
        let pending = k.begin(r);
        // A newer sync already wrote this vault (skipped by the list), but the
        // list narrows its scope: the rows go, and so does the key.
        let mut narrowed = tv.clone();
        narrowed.scope = "selected".into();
        c.write_team_vaults(&[narrowed], &HashSet::from([r])).unwrap();
        assert!(!k.is_unlocked(r));
        assert_eq!(
            k.adopt(pending, &tv.state, LockedKey::new(copy), &[], 99).unwrap_err(),
            crate::UnlockError::Superseded,
            "an unlock in flight is superseded"
        );
    }

    #[test]
    fn a_changed_passphrase_the_cache_cannot_write_hides_the_vault() {
        let c = Cache::open_in_memory().unwrap();
        c.bind_owner("o").unwrap();
        let none = HashSet::new();
        let v = vault(1, 0);
        c.write_lists("o", Some(std::slice::from_ref(&v)), TeamList::Keep, &none)
            .unwrap();
        let r = VaultRef::private(1);
        // A rename alone changes nothing an unlock uses.
        let mut renamed = v.clone();
        renamed.display_name = "Other".into();
        c.deny_lists(Some(std::slice::from_ref(&renamed)), TeamList::Keep);
        assert!(c.snapshot(r).unwrap().is_some());
        // A new passphrase (wrap and verifier) the cache couldn't store: the
        // old wrap must not open the vault meanwhile.
        let mut rekeyed = v.clone();
        rekeyed.state.verifier = "rekeyed".into();
        c.deny_lists(Some(std::slice::from_ref(&rekeyed)), TeamList::Keep);
        assert!(c.snapshot(r).unwrap().is_none());
        c.write_lists("o", Some(std::slice::from_ref(&rekeyed)), TeamList::Keep, &none)
            .unwrap();
        assert_eq!(c.snapshot(r).unwrap().unwrap().state.verifier, "rekeyed");
    }

    #[test]
    fn passkey_wraps_compare_by_what_opens_them() {
        let with = |wrappers: serde_json::Value| {
            serde_json::json!({"state": {"verifier": "v", "kdf": null, "mkWrappedByPassphrase": "w", "wrappers": wrappers}})
                .to_string()
        };
        let a = serde_json::json!({"id": 1, "credentialId": "a", "name": "Mac", "prfSalt": "s", "mkWrappedByPasskey": "m", "tkWrappedByPasskey": null, "hasTopKey": false});
        let b = serde_json::json!({"id": 2, "credentialId": "b", "name": "Phone", "prfSalt": "t", "mkWrappedByPasskey": "n", "tkWrappedByPasskey": null, "hasTopKey": false});
        let mut renamed = a.clone();
        renamed["name"] = "Laptop".into();
        let old = with(serde_json::json!([a, b]));
        assert!(
            !unlock_terms_changed(&old, &with(serde_json::json!([b, renamed]))),
            "order and names"
        );
        let mut rewrapped = a.clone();
        rewrapped["mkWrappedByPasskey"] = "m2".into();
        assert!(unlock_terms_changed(&old, &with(serde_json::json!([rewrapped, b]))));
        assert!(
            unlock_terms_changed(&old, &with(serde_json::json!([a]))),
            "a passkey gone"
        );
    }

    #[test]
    fn unlock_terms_a_newer_sync_contradicts_hide_the_vault_until_settled() {
        let c = Cache::open_in_memory().unwrap();
        c.bind_owner("o").unwrap();
        let none = HashSet::new();
        let v = vault(1, 0);
        c.write_lists("o", Some(std::slice::from_ref(&v)), TeamList::Keep, &none)
            .unwrap();
        let r = VaultRef::private(1);
        let skip: HashSet<VaultRef> = [r].into();
        // A sync committed after this list was asked for: the list's other
        // terms don't overwrite it, and a rename alone hides nothing.
        let mut renamed = v.clone();
        renamed.display_name = "Other".into();
        let write = c
            .write_lists("o", Some(std::slice::from_ref(&renamed)), TeamList::Keep, &skip)
            .unwrap();
        assert!(write.rekeyed.is_empty());
        assert!(c.snapshot(r).unwrap().is_some());
        // New unlock terms in the list, the old ones in the sync's row: which
        // is newer can't be told, so neither unlocks, and a barrier is due.
        let mut rekeyed = v.clone();
        rekeyed.state.verifier = "rekeyed".into();
        let write = c
            .write_lists("o", Some(std::slice::from_ref(&rekeyed)), TeamList::Keep, &skip)
            .unwrap();
        assert_eq!(write.rekeyed, vec![r]);
        assert!(c.snapshot(r).unwrap().is_none());
        // A fresh list settles it.
        c.write_lists("o", Some(std::slice::from_ref(&rekeyed)), TeamList::Keep, &none)
            .unwrap();
        assert_eq!(c.snapshot(r).unwrap().unwrap().state.verifier, "rekeyed");
    }

    #[test]
    fn held_vaults_include_denied_ones_until_a_list_drops_them() {
        let c = Cache::open_in_memory().unwrap();
        c.bind_owner("o").unwrap();
        let none = HashSet::new();
        c.write_lists("o", Some(&[vault(1, 0), vault(2, 1)]), TeamList::Keep, &none)
            .unwrap();
        c.deny_vault(VaultRef::private(2));
        assert_eq!(c.vaults().unwrap().len(), 1, "denied: not listed");
        assert_eq!(c.held().unwrap(), [VaultRef::private(1), VaultRef::private(2)].into());
        c.write_lists("o", Some(&[vault(1, 0)]), TeamList::Keep, &none).unwrap();
        assert_eq!(c.held().unwrap(), [VaultRef::private(1)].into());
    }

    #[test]
    fn a_conflict_locks_its_vault_as_a_key_change_not_a_removal() {
        use crate::keyring::tests::fixture;
        use crate::keyring::KeyringChange;
        use crate::locked::LockedKey;

        let c = Cache::open_in_memory().unwrap();
        let k = std::sync::Arc::new(Keyring::new());
        c.attach_keyring(k.clone());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        k.set_on_change(move |change| log.lock().unwrap().push(change));
        c.bind_owner("o").unwrap();
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let mut v = vault(1, 0);
        v.state = state;
        let none = HashSet::new();
        c.write_lists("o", Some(std::slice::from_ref(&v)), TeamList::Keep, &none)
            .unwrap();
        let snap = c.snapshot(r).unwrap().unwrap();
        k.adopt(
            k.begin(r),
            &snap.state,
            LockedKey::new(Key32::from_bytes(*mk.expose())),
            &snap.rows,
            snap.revision,
        )
        .unwrap();
        // New unlock terms in a list that a newer sync (the skip) contradicts.
        let mut rekeyed = v.clone();
        rekeyed.state.verifier = "rekeyed".into();
        let skip: HashSet<VaultRef> = [r].into();
        let write = c
            .write_lists("o", Some(std::slice::from_ref(&rekeyed)), TeamList::Keep, &skip)
            .unwrap();
        assert_eq!(write.conflicted, vec![r]);
        assert!(!k.is_unlocked(r));
        assert_eq!(
            seen.lock().unwrap().last(),
            Some(&KeyringChange::Locked {
                vault: r,
                reason: crate::LockReason::KeyChanged
            })
        );
    }

    #[test]
    fn a_revocation_the_cache_cannot_write_hides_the_vault_until_its_rows_are_replaced() {
        use crate::keyring::tests::{fixture, team_details};
        use crate::locked::LockedKey;

        let c = Cache::open_in_memory().unwrap();
        let k = std::sync::Arc::new(Keyring::new());
        c.attach_keyring(k.clone());
        c.bind_owner("o").unwrap();
        let r = VaultRef::team(4);
        let (mut state, mk, _) = fixture(r);
        state.team = Some(team_details(&mk, "edit"));
        let mut tv = team_vault(4);
        tv.state = state;
        let none = HashSet::new();
        c.write_lists("o", None, TeamList::Rows(std::slice::from_ref(&tv)), &none)
            .unwrap();
        let held = VaultSync {
            vault: tv.clone(),
            secrets: vec![soft(1, "a"), soft(2, "b")],
            live_ids: vec![1, 2],
            cursor: Some("c".into()),
        };
        c.apply_team_sync(&held, 1).unwrap();
        let s = c.snapshot(r).unwrap().unwrap();
        let copy = || Key32::from_bytes(*mk.expose());
        k.adopt(k.begin(r), &s.state, LockedKey::new(copy()), &s.rows, s.revision)
            .unwrap();
        let pending = k.begin(r);

        // The list still offers the vault but narrows the membership; the
        // disk refuses the write.
        let mut narrowed = tv.clone();
        narrowed.scope = "selected".into();
        c.fail_changes("team_vaults");
        assert!(c
            .write_lists("o", None, TeamList::Rows(std::slice::from_ref(&narrowed)), &none)
            .is_err());
        assert_eq!(
            c.deny_lists(None, TeamList::Rows(std::slice::from_ref(&narrowed))),
            Denial {
                vaults: vec![r],
                kinds: Vec::new()
            }
        );
        assert!(!k.is_unlocked(r), "the key goes");
        assert!(c.snapshot(r).unwrap().is_none(), "nothing to unlock from");
        assert!(c.with_snapshot(r, |s| s.is_none()).unwrap());
        assert!(c.team_vaults().unwrap().is_empty());
        assert!(c.has_vault(r).unwrap(), "a sync may still settle it");
        assert_eq!(
            k.adopt(pending, &tv.state, LockedKey::new(copy()), &s.rows, 99)
                .unwrap_err(),
            crate::UnlockError::Superseded,
            "an unlock in flight is superseded"
        );
        // A later failed list that offers the old terms again settles nothing.
        assert!(c
            .write_lists("o", None, TeamList::Rows(std::slice::from_ref(&tv)), &none)
            .is_err());
        c.deny_lists(None, TeamList::Rows(std::slice::from_ref(&tv)));
        assert!(c.snapshot(r).unwrap().is_none());
        // A list that commits settles it, and the rows from before go with
        // it: only a sync brings back what the membership allows now.
        c.allow_changes("team_vaults");
        c.write_lists("o", None, TeamList::Rows(std::slice::from_ref(&tv)), &none)
            .unwrap();
        let back = c.snapshot(r).unwrap().unwrap();
        assert!(back.rows.is_empty());
        assert!(c.sync_info(r).unwrap().unwrap().cursor.is_none());

        // A sync whose commit fails hides it again; a sync that commits
        // settles it.
        c.apply_team_sync(&held, 2).unwrap();
        c.deny_vault(r);
        assert!(c.snapshot(r).unwrap().is_none());
        c.apply_team_sync(&held, 3).unwrap();
        assert_eq!(c.snapshot(r).unwrap().unwrap().rows.len(), 2);

        // A 404 whose delete fails hides it until a removal commits or a
        // newer answer settles it. A list asked before the 404 (its barrier
        // skips the vault) proves nothing: the vault stays hidden, with its
        // passphrase wrap out of reach.
        c.fail_changes("team_vaults");
        assert!(c.remove_vault(r).is_err());
        c.deny_vault(r);
        assert!(c.snapshot(r).unwrap().is_none());
        c.allow_changes("team_vaults");
        c.write_lists(
            "o",
            None,
            TeamList::Rows(std::slice::from_ref(&tv)),
            &HashSet::from([r]),
        )
        .unwrap();
        assert!(c.snapshot(r).unwrap().is_none(), "an older list keeps the denial");
        // A whole-kind denial too (the cache unreadable when it came, so no
        // vault named): the older list settles the kind, not this vault.
        {
            let mut d = c.denied();
            d.tainted.clear();
            d.deny_kind(VaultKind::Team);
        }
        assert!(c.snapshot(r).unwrap().is_none(), "denied with its kind");
        c.write_lists(
            "o",
            None,
            TeamList::Rows(std::slice::from_ref(&tv)),
            &HashSet::from([r]),
        )
        .unwrap();
        assert!(c.snapshot(r).unwrap().is_none(), "still denied by name");
        // A list asked after the 404 settles it, without its old rows.
        c.write_lists("o", None, TeamList::Rows(std::slice::from_ref(&tv)), &none)
            .unwrap();
        assert!(
            c.snapshot(r).unwrap().unwrap().rows.is_empty(),
            "settled without its old rows"
        );
        assert!(c.remove_vault(r).unwrap());
        assert!(c.snapshot(r).unwrap().is_none());
    }

    #[test]
    fn the_passphrase_check_is_per_vault_and_goes_with_the_account() {
        let c = Cache::open_in_memory().unwrap();
        c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        let (private, team) = (VaultRef::private(1), VaultRef::team(1));
        let revision = c.snapshot(private).unwrap().unwrap().revision;
        assert_eq!(c.recall(private).unwrap(), Recall::default());
        c.set_recall_at(private, 100).unwrap();
        c.set_recall_off(private, true).unwrap();
        c.set_recall_at(private, 200).unwrap();
        let set = Recall {
            at: Some(200),
            off: true,
        };
        assert_eq!(c.recall(private).unwrap(), set, "the time leaves the switch alone");
        assert_eq!(c.recall(team).unwrap(), Recall::default(), "same id, another vault");
        c.set_recall_off(team, true).unwrap();
        assert_eq!(c.recall(team).unwrap(), Recall { at: None, off: true });
        assert_eq!(c.snapshot(private).unwrap().unwrap().revision, revision);
        c.clear().unwrap();
        assert_eq!(c.recall(private).unwrap(), Recall::default());
    }

    #[test]
    fn clear_keeps_device_prefs() {
        let c = Cache::open_in_memory().unwrap();
        c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        c.write_team_vaults(&[team_vault(1)], &HashSet::new()).unwrap();
        c.set_device_pref("locale", Some("pl")).unwrap();
        c.set_team_available(true).unwrap();
        assert_eq!(c.team_available().unwrap(), Some(true));
        c.clear().unwrap();
        assert_eq!(c.team_available().unwrap(), None);
        assert!(c.vaults().unwrap().is_empty());
        assert!(c.team_vaults().unwrap().is_empty());
        assert_eq!(c.device_pref("locale").unwrap().as_deref(), Some("pl"));
        c.set_device_pref("locale", None).unwrap();
        assert!(c.device_pref("locale").unwrap().is_none());
    }

    #[test]
    fn a_denial_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("mv-denied-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("cache.sqlite");
        let denied = Cache::denied_path_of(&p);
        let r = VaultRef::team(4);
        {
            let c = Cache::open(&p).unwrap();
            c.bind_owner("o").unwrap();
            c.write_lists(
                "o",
                None,
                TeamList::Rows(&[team_vault(4), team_vault(5)]),
                &HashSet::new(),
            )
            .unwrap();
            c.deny_vault(r);
        }
        {
            // Offline restart: still hidden.
            let c = Cache::open(&p).unwrap();
            assert!(c.snapshot(r).unwrap().is_none());
            assert!(c.snapshot(VaultRef::team(5)).unwrap().is_some());
        }
        // A denial file that can't be read trusts nothing.
        std::fs::write(&denied, b"not json").unwrap();
        {
            let c = Cache::open(&p).unwrap();
            assert!(c.snapshot(VaultRef::team(5)).unwrap().is_none());
            assert!(c.vaults().unwrap().is_empty() && c.team_vaults().unwrap().is_empty());
            // A committed list settles it, and the file goes once nothing is denied.
            c.write_lists("o", Some(&[]), TeamList::Rows(&[team_vault(5)]), &HashSet::new())
                .unwrap();
            assert!(c.snapshot(VaultRef::team(5)).unwrap().is_some());
            assert!(!denied.exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cache with team vaults 4 and 5 listed, in a fresh directory.
    fn cache_with_two_team_vaults(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mv-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("cache.sqlite");
        let c = Cache::open(&p).unwrap();
        c.bind_owner("o").unwrap();
        c.write_lists(
            "o",
            None,
            TeamList::Rows(&[team_vault(4), team_vault(5)]),
            &HashSet::new(),
        )
        .unwrap();
        (dir, p)
    }

    #[test]
    fn a_denial_that_cannot_be_saved_quarantines_the_cache() {
        let (dir, p) = cache_with_two_team_vaults("quarantine");
        let denied = Cache::denied_path_of(&p);
        let marker = Cache::quarantine_path_of(&p);
        let r = VaultRef::team(4);
        {
            let c = Cache::open(&p).unwrap();
            // The denial file can't be written.
            std::fs::create_dir(&denied).unwrap();
            c.deny_vault(r);
            assert!(c.snapshot(r).unwrap().is_none(), "denied for this run");
            assert!(marker.exists());
        }
        std::fs::remove_dir(&denied).unwrap();
        {
            // Offline restart: nothing is readable until the lists commit.
            let c = Cache::open(&p).unwrap();
            assert!(c.snapshot(VaultRef::team(5)).unwrap().is_none());
            assert!(c.vaults().unwrap().is_empty() && c.team_vaults().unwrap().is_empty());
            c.write_lists("o", Some(&[]), TeamList::Rows(&[team_vault(5)]), &HashSet::new())
                .unwrap();
            assert!(c.snapshot(VaultRef::team(5)).unwrap().is_some());
            assert!(c.snapshot(r).unwrap().is_none());
            assert!(!marker.exists(), "lifted once the denials are saved");
        }
        assert!(Cache::open(&p).unwrap().snapshot(VaultRef::team(5)).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_denial_with_no_room_for_a_marker_leaves_no_cache_behind() {
        let (dir, p) = cache_with_two_team_vaults("quarantine-unlink");
        let r = VaultRef::team(4);
        {
            let c = Cache::open(&p).unwrap();
            // Neither the denial file nor the marker can be written.
            std::fs::create_dir(Cache::denied_path_of(&p)).unwrap();
            std::fs::create_dir(Cache::quarantine_path_of(&p)).unwrap();
            c.deny_vault(r);
            assert!(c.snapshot(r).unwrap().is_none());
            assert!(!p.exists(), "cache unlinked");
            // This run keeps working on its open handle.
            assert!(c.snapshot(VaultRef::team(5)).unwrap().is_some());
        }
        std::fs::remove_dir(Cache::denied_path_of(&p)).unwrap();
        std::fs::remove_dir(Cache::quarantine_path_of(&p)).unwrap();
        let c = Cache::open(&p).unwrap();
        assert!(c.snapshot(r).unwrap().is_none());
        assert!(c.team_vaults().unwrap().is_empty(), "the next start begins empty");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_kind_wide_denial_supersedes_unlocks_and_a_sync_settles_its_vault() {
        use crate::keyring::tests::fixture;

        let c = Cache::open_in_memory().unwrap();
        let k = std::sync::Arc::new(Keyring::new());
        c.attach_keyring(k.clone());
        c.bind_owner("o").unwrap();
        c.write_lists(
            "o",
            None,
            TeamList::Rows(&[team_vault(4), team_vault(5)]),
            &HashSet::new(),
        )
        .unwrap();
        let r = VaultRef::team(4);
        let (state, mk, _) = fixture(r);
        let pending = k.begin(r);
        // The cache couldn't tell which team vaults an answer took away.
        c.deny(|_, d| {
            d.deny_kind(VaultKind::Team);
            Denial {
                vaults: Vec::new(),
                kinds: vec![VaultKind::Team],
            }
        });
        assert!(c.snapshot(r).unwrap().is_none());
        assert!(c.team_vaults().unwrap().is_empty());
        assert_eq!(
            k.adopt(pending, &state, crate::locked::LockedKey::new(mk), &[], 1)
                .unwrap_err(),
            crate::UnlockError::Superseded,
            "an unlock in flight of a vault not yet resident is superseded too"
        );
        // A sync of vault 4 that commits settles that vault only.
        let fresh = VaultSync {
            vault: team_vault(4),
            secrets: vec![soft(1, "a")],
            live_ids: vec![1],
            cursor: None,
        };
        c.apply_team_sync(&fresh, 1).unwrap();
        assert!(c.snapshot(r).unwrap().is_some());
        assert!(c.snapshot(VaultRef::team(5)).unwrap().is_none());
    }

    #[test]
    fn file_cache_survives_reopen_and_is_private() {
        let mut p = std::env::temp_dir();
        p.push(format!("mv-cache-test-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&p);
        {
            let c = Cache::open(&p).unwrap();
            c.write_vaults(&[vault(1, 0)], &HashSet::new()).unwrap();
        }
        let c = Cache::open(&p).unwrap();
        assert_eq!(c.vaults().unwrap().len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(c);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", p.display()));
        }
    }
}
