//! Quick unlock (plan Q14): opt-in per vault per device. A secret only the
//! OS can produce after Touch ID or Windows Hello (macOS: Secure Enclave
//! ECDH; Windows: a Hello signature over a stored challenge) becomes,
//! through HKDF-SHA256 ([`murmurvault_core::quick_unlock`]), the key that
//! wraps the vault key on this device.
//!
//! What is kept here is a small owner-only file of enrolments: per vault,
//! the OS key's name, what it is used with (the peer public key or the
//! challenge) and the wrapped vault key. None of it opens anything without
//! the OS key, which never leaves the Secure Enclave or the TPM. The file
//! belongs to one signed-in session (the token fingerprint, `owner`): a
//! sign-out drops every enrolment and deletes the OS keys, and a file left
//! by another session reads as empty. Until each key's deletion is
//! confirmed its name stays in the file as `doomed`
//! (`{token fingerprint}.{vault}.{nonce}`: a truncated hash of a revoked
//! token and a vault id, no secret), for a retry at the next start.
//!
//! An enrolment is dropped when it can't open its vault any more: the OS
//! key is gone (new fingerprints enrolled, Hello PIN reset), the wrap
//! doesn't open, or the key it gives doesn't open the vault's verifier
//! (the vault re-keyed or re-created on the web; a passphrase change alone
//! keeps the key, so the enrolment keeps working).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use murmurvault_client::types::{VaultKind, VaultRef};
use murmurvault_core::keys::Key32;
use murmurvault_core::quick_unlock::{self, Source};
use murmurvault_core::{aead, CryptoError};
use serde::{Deserialize, Serialize};

use crate::cache::{owner_only, sync_dir};
use crate::locked::{wipe_stack, LockedKey};
use crate::UnlockError;

/// One vault's quick unlock on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Enrolment {
    pub vault: VaultRef,
    /// [`Source::label`] of the OS secret.
    pub source: String,
    /// The OS key's name ([`key_name`]).
    pub key_name: String,
    /// What the OS key is used with, base64url: the peer public key (macOS,
    /// X9.63) or the signed challenge (Windows). Not secret.
    pub material: String,
    /// The vault key, wrapped by the key derived from the OS secret.
    pub wrapped: String,
}

impl Enrolment {
    pub fn source(&self) -> Option<Source> {
        source_of(&self.source)
    }
}

/// The source a stored label names.
pub fn source_of(label: &str) -> Option<Source> {
    [Source::MacSecureEnclaveEcdh, Source::WindowsHelloSignature]
        .into_iter()
        .find(|s| s.label() == label)
}

/// `private-3` / `team-7`: the vault in HKDF `info`, AAD and key names.
pub fn vault_label(r: VaultRef) -> String {
    let kind = match r.kind {
        VaultKind::Private => "private",
        VaultKind::Team => "team",
    };
    format!("{kind}-{}", r.id)
}

/// A new OS key name for an enrolment of `r` in `owner`'s session. Random
/// per enrolment: a key being deleted (a failed or replaced enrolment, off
/// the caller's thread) never shares a name with the one replacing it.
pub fn key_name(owner: &str, r: VaultRef) -> String {
    use rand_core::RngCore;
    let mut nonce = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    format!("{owner}.{}.{nonce}", vault_label(r))
}

fn aad(source: Source, owner: &str, r: VaultRef) -> Vec<u8> {
    format!("mv-qu:v1:wrap:{}:{owner}:{}", source.label(), vault_label(r)).into_bytes()
}

/// Wrap the vault key `key` under the key derived from the OS `secret`.
/// The derived key and its copies stay in frames wiped before this returns.
pub fn wrap(secret: &[u8], source: Source, owner: &str, r: VaultRef, key: &Key32) -> Result<String, UnlockError> {
    let wrapped = wrap_in(secret, source, owner, r, key);
    wipe_stack();
    wrapped
}

#[inline(never)]
fn wrap_in(secret: &[u8], source: Source, owner: &str, r: VaultRef, key: &Key32) -> Result<String, UnlockError> {
    let kek = quick_unlock::derive_key(secret, source, owner, &vault_label(r)).map_err(|_| UnlockError::Crypto)?;
    Ok(aead::wrap(
        &mut rand_core::OsRng,
        &kek,
        key.expose(),
        Some(&aad(source, owner, r)),
    ))
}

/// The OS `secret` → the vault key `e` wraps, on its own locked page.
/// `QuickStale` when the wrap doesn't open with it.
pub fn derive_with_quick(secret: &[u8], e: &Enrolment, owner: &str) -> Result<LockedKey, UnlockError> {
    let derived = derive_in(secret, e, owner);
    wipe_stack();
    derived
}

#[inline(never)]
fn derive_in(secret: &[u8], e: &Enrolment, owner: &str) -> Result<LockedKey, UnlockError> {
    let source = e.source().ok_or(UnlockError::QuickStale)?;
    let kek =
        quick_unlock::derive_key(secret, source, owner, &vault_label(e.vault)).map_err(|_| UnlockError::Crypto)?;
    let key = aead::unwrap_key(&kek, &e.wrapped, Some(&aad(source, owner, e.vault)));
    match &key {
        Ok(key) => Ok(LockedKey::copy_of(key)),
        Err(CryptoError::Decrypt | CryptoError::Encoding | CryptoError::KeyLength) => Err(UnlockError::QuickStale),
        Err(_) => Err(UnlockError::Crypto),
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    owner: String,
    entries: Vec<Enrolment>,
    /// OS key names that may exist without an enrolment and are to be
    /// deleted: a key being created (until `put` stores it), and keys of
    /// dropped enrolments (until their deletion is confirmed). Kept so a
    /// crash or a failed delete never loses a name: Windows Hello can't list
    /// an app's keys, so a lost name is a key left behind.
    #[serde(default)]
    doomed: Vec<String>,
}

impl Book {
    fn doom(&mut self, names: impl IntoIterator<Item = String>) {
        for n in names {
            if !self.doomed.contains(&n) {
                self.doomed.push(n);
            }
        }
    }
}

/// The enrolments file. Every change rewrites it whole (temp file, fsync,
/// rename, directory sync), owner-only.
pub struct QuickStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl QuickStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The whole book; an unreadable file reads as empty (its enrolments
    /// can't be used, and a wipe still removes it).
    fn read(&self) -> Book {
        std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn write(&self, book: &Book) -> std::io::Result<()> {
        if book.entries.is_empty() && book.doomed.is_empty() {
            return remove(&self.path);
        }
        let json = serde_json::to_vec(book).map_err(std::io::Error::other)?;
        let tmp = with_suffix(&self.path, ".tmp");
        {
            use std::io::Write;
            let mut f = owner_only(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        sync_dir(&self.path)
    }

    /// `owner`'s enrolments.
    pub fn list(&self, owner: &str) -> Vec<Enrolment> {
        let _g = self.guard();
        let book = self.read();
        if book.owner == owner {
            book.entries
        } else {
            Vec::new()
        }
    }

    pub fn get(&self, owner: &str, r: VaultRef) -> Option<Enrolment> {
        self.list(owner).into_iter().find(|e| e.vault == r)
    }

    /// Add or replace `e` for `owner`. Returns what it displaced (the
    /// vault's previous enrolment, or every enrolment of another session)
    /// for the caller to delete their OS keys.
    pub fn put(&self, owner: &str, e: Enrolment) -> std::io::Result<Vec<Enrolment>> {
        let _g = self.guard();
        let mut book = self.read();
        let mut displaced = Vec::new();
        if book.owner != owner {
            displaced = std::mem::take(&mut book.entries);
            book.owner = owner.to_string();
        }
        let (gone, kept): (Vec<_>, Vec<_>) = book.entries.into_iter().partition(|x| x.vault == e.vault);
        displaced.extend(gone.into_iter().filter(|x| x.key_name != e.key_name));
        book.entries = kept;
        book.doom(displaced.iter().map(|x| x.key_name.clone()));
        book.doomed.retain(|n| *n != e.key_name);
        book.entries.push(e);
        self.write(&book)?;
        Ok(displaced)
    }

    /// Note `name` before its OS key is created: until [`Self::put`] stores
    /// an enrolment with it, it is a key to delete.
    pub fn reserve(&self, name: &str) -> std::io::Result<()> {
        let _g = self.guard();
        let mut book = self.read();
        book.doom([name.to_string()]);
        self.write(&book)
    }

    /// Drop whatever uses OS key `name` (an enrolment stored by a `put` that
    /// reported a failure) and note the key for deletion.
    pub fn abandon(&self, name: &str) -> std::io::Result<()> {
        let _g = self.guard();
        let mut book = self.read();
        book.entries.retain(|e| e.key_name != name);
        book.doom([name.to_string()]);
        self.write(&book)
    }

    /// The OS keys waiting to be deleted (left by a crash or a failed
    /// delete), for a retry.
    pub fn doomed(&self) -> Vec<String> {
        let _g = self.guard();
        self.read().doomed
    }

    /// `names`' OS keys are deleted: forget them.
    pub fn deleted(&self, names: &[String]) -> std::io::Result<()> {
        let _g = self.guard();
        let mut book = self.read();
        let before = book.doomed.len();
        book.doomed.retain(|n| !names.contains(n));
        if book.doomed.len() == before {
            return Ok(());
        }
        self.write(&book)
    }

    /// Drop `owner`'s enrolments that `drop` picks. Returns them.
    pub fn remove_where(&self, owner: &str, drop: impl Fn(&Enrolment) -> bool) -> std::io::Result<Vec<Enrolment>> {
        let _g = self.guard();
        let mut book = self.read();
        if book.owner != owner {
            return Ok(Vec::new());
        }
        let (gone, kept): (Vec<_>, Vec<_>) = book.entries.into_iter().partition(|e| drop(e));
        if gone.is_empty() {
            return Ok(gone);
        }
        book.entries = kept;
        book.doom(gone.iter().map(|e| e.key_name.clone()));
        self.write(&book)?;
        Ok(gone)
    }

    pub fn remove(&self, owner: &str, r: VaultRef) -> std::io::Result<Vec<Enrolment>> {
        self.remove_where(owner, |e| e.vault == r)
    }

    /// Account wipe: every enrolment, of any session, goes. Their OS key
    /// names (and the doomed ones) stay in the file as doomed until
    /// [`Self::deleted`] confirms them, so a failed or interrupted delete
    /// is retried at the next start; with none, the file goes. Returns the
    /// names and how the write went.
    pub fn wipe(&self) -> (Vec<String>, std::io::Result<()>) {
        let _g = self.guard();
        let book = self.read();
        let mut names: Vec<String> = book.entries.into_iter().map(|e| e.key_name).collect();
        names.extend(book.doomed);
        let left = Book {
            doomed: names.clone(),
            ..Book::default()
        };
        // A book that can't be rewritten (disk full) is removed instead: the
        // enrolments must go, even if their names then can't be retried.
        let written = self.write(&left).or_else(|_| remove(&self.path));
        let _ = remove(&with_suffix(&self.path, ".tmp"));
        (names, written)
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => sync_dir(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrolment(owner: &str, r: VaultRef, key: &Key32, secret: &[u8]) -> Enrolment {
        Enrolment {
            vault: r,
            source: Source::MacSecureEnclaveEcdh.label().into(),
            key_name: key_name(owner, r),
            material: "peer".into(),
            wrapped: wrap(secret, Source::MacSecureEnclaveEcdh, owner, r, key).unwrap(),
        }
    }

    #[test]
    fn the_wrap_opens_only_with_its_secret_owner_and_vault() {
        let key = Key32::from_bytes([5; 32]);
        let secret = [1u8; 32];
        let r = VaultRef::private(3);
        let e = enrolment("o1", r, &key, &secret);
        assert_eq!(derive_with_quick(&secret, &e, "o1").unwrap().key(), &key);
        assert_eq!(
            derive_with_quick(&[2u8; 32], &e, "o1").unwrap_err(),
            UnlockError::QuickStale
        );
        assert_eq!(
            derive_with_quick(&secret, &e, "o2").unwrap_err(),
            UnlockError::QuickStale
        );
        let moved = Enrolment {
            vault: VaultRef::team(3),
            ..e.clone()
        };
        assert_eq!(
            derive_with_quick(&secret, &moved, "o1").unwrap_err(),
            UnlockError::QuickStale
        );
        let other_source = Enrolment {
            source: Source::WindowsHelloSignature.label().into(),
            ..e.clone()
        };
        assert_eq!(
            derive_with_quick(&secret, &other_source, "o1").unwrap_err(),
            UnlockError::QuickStale
        );
        let unknown = Enrolment {
            source: "nope".into(),
            ..e
        };
        assert_eq!(
            derive_with_quick(&secret, &unknown, "o1").unwrap_err(),
            UnlockError::QuickStale
        );
        // A device secret too short for the KDF is refused outright.
        assert!(wrap(&[1u8; 16], Source::MacSecureEnclaveEcdh, "o1", r, &key).is_err());
    }

    fn temp_store(name: &str) -> (QuickStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mv-quick-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("quick.json");
        (QuickStore::new(&path), dir)
    }

    #[test]
    fn the_store_keeps_one_session_and_one_enrolment_per_vault() {
        let (store, dir) = temp_store("store");
        let key = Key32::from_bytes([5; 32]);
        let (a, b) = (VaultRef::private(1), VaultRef::team(1));
        assert!(store.list("o1").is_empty());
        assert!(store.put("o1", enrolment("o1", a, &key, &[1; 32])).unwrap().is_empty());
        assert!(store.put("o1", enrolment("o1", b, &key, &[1; 32])).unwrap().is_empty());
        // Same vault again: replaced; the old OS key (another name) is handed
        // back for deletion.
        let first = store.get("o1", a).unwrap().key_name;
        let replaced = store.put("o1", enrolment("o1", a, &key, &[2; 32])).unwrap();
        assert_eq!(replaced.len(), 1);
        assert_eq!(replaced[0].key_name, first);
        assert_ne!(store.get("o1", a).unwrap().key_name, first, "a new name per enrolment");
        assert_eq!(store.list("o1").len(), 2);
        assert!(store.list("o2").is_empty(), "another session sees nothing");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("quick.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "owner-only");
        }
        // Another session's first enrolment displaces the old book.
        let displaced = store.put("o2", enrolment("o2", a, &key, &[1; 32])).unwrap();
        assert_eq!(displaced.len(), 2);
        assert!(store.list("o1").is_empty());
        assert_eq!(store.remove("o1", a).unwrap().len(), 0, "not this session's");
        assert_eq!(store.remove("o2", a).unwrap().len(), 1);
        // Every dropped enrolment's key waits in the book until deleted.
        let doomed = store.doomed();
        assert_eq!(doomed.len(), 4, "replaced, two displaced, removed");
        store.deleted(&doomed).unwrap();
        assert!(!dir.join("quick.json").exists(), "an empty book is no file");
        store.put("o2", enrolment("o2", b, &key, &[1; 32])).unwrap();
        let (wiped, removed) = store.wipe();
        removed.unwrap();
        assert_eq!(wiped.len(), 1);
        assert!(store.list("o2").is_empty(), "no enrolment survives a wipe");
        assert_eq!(store.doomed(), wiped, "its key waits to be deleted");
        store.deleted(&wiped).unwrap();
        assert!(!dir.join("quick.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_name_is_kept_until_stored_or_deleted() {
        let (store, dir) = temp_store("doomed");
        let key = Key32::from_bytes([5; 32]);
        let a = VaultRef::private(1);
        // Reserved before the OS key exists: a crash here leaves the name.
        let e = enrolment("o1", a, &key, &[1; 32]);
        store.reserve(&e.key_name).unwrap();
        assert_eq!(store.doomed(), vec![e.key_name.clone()]);
        assert!(store.list("o1").is_empty());
        // Stored: no longer doomed.
        let name = e.key_name.clone();
        store.put("o1", e).unwrap();
        assert!(store.doomed().is_empty());
        // A put that reported a failure after writing: abandoned, doomed.
        store.abandon(&name).unwrap();
        assert!(store.list("o1").is_empty());
        assert_eq!(store.doomed(), vec![name.clone()]);
        // A sign-out names it too, even with no enrolment left.
        let (wiped, removed) = store.wipe();
        removed.unwrap();
        assert_eq!(wiped, vec![name]);
        store.deleted(&wiped).unwrap();
        assert!(!dir.join("quick.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_book_reads_as_empty_and_still_wipes() {
        let (store, dir) = temp_store("corrupt");
        std::fs::write(dir.join("quick.json"), b"{not json").unwrap();
        assert!(store.list("o1").is_empty());
        let (wiped, removed) = store.wipe();
        assert!(wiped.is_empty() && removed.is_ok());
        assert!(!dir.join("quick.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
