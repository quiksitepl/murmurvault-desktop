//! One entry of an unlocked vault: its detail, the explicit reveal of a
//! secret field, and sensitive copy (plan Q10, Q16).
//!
//! What reaches the webview: the entry's name and type, the values of the
//! fields the web shows unmasked (username, URL, notes), and a secret
//! field's value only on an explicit reveal of that one field. Copy never
//! routes the value through the webview: Rust decrypts it and writes the
//! clipboard with the OS's sensitive markers, then clears it after the
//! delay set in Settings (or when the vault locks) if the clipboard still
//! holds it.
//!
//! Every read names the entry revision the view shows (an opaque digest of
//! the encrypted row, `index::row_revision`); a row that changed since
//! (synced edit) answers `E_CHANGED`, so a copy never
//! takes a value other than the one on screen. The decrypt and what follows
//! (the clipboard write) run under the signed-in session and the keyring
//! lock: a lock or sign-out lands before or after, never in between.

use murmurvault_client::types::VaultRef;
use murmurvault_core::record::{SecretString, SoftRecord};
use murmurvault_vault::index::Tier;
use murmurvault_vault::UnlockError;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

use crate::account::CommandError;
use crate::vaults::Vaults;

pub(crate) use murmurvault_vault::index::fields_of;

fn error(code: &'static str) -> CommandError {
    CommandError {
        code,
        status: 0,
        message: None,
    }
}

/// Decrypt soft row `id` at `revision` with the vault's resident key and
/// hand the record to `f`, all under the signed-in session and the keyring
/// lock. `E_LOCKED` when the vault is locked or the session ended;
/// `E_CHANGED` when the row is no longer at `revision`. A top row gives
/// what its reveal opened ([`crate::top`]) while the vault's reveal window
/// is open under this unlock, else `E_TOP_SECRET`.
///
/// Not activity: an open entry is read again after every background sync,
/// which would keep its vault unlocked with nobody there. The input that
/// asks for a read already counts (`crate::unlock::vaults_touch`).
fn with_record<T>(
    vaults: &Vaults,
    vault: VaultRef,
    id: u64,
    revision: &str,
    f: impl FnOnce(SoftRecord, u64) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    read_record(vaults, vault, id, revision, |record, unlock, _| f(record, unlock))
}

/// [`with_record`], also giving `f` a revealed top entry's reveal (the
/// seconds left in its window, and which reveal it is; `None` for a soft
/// entry).
fn read_record<T>(
    vaults: &Vaults,
    vault: VaultRef,
    id: u64,
    revision: &str,
    f: impl FnOnce(SoftRecord, u64, Option<crate::top::TopRead>) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let locked = || CommandError::from(UnlockError::Superseded);
    let (generation, _) = vaults.session.credential().ok_or_else(locked)?;
    let read = |snap: Option<murmurvault_vault::cache::Snapshot>| {
        // The OS session, asked under the locks right before decrypting: a
        // screen lock whose notice hasn't locked the keyring yet answers
        // nothing.
        if !crate::lock_triggers::ready() {
            return Err(locked());
        }
        // State and row from one read, under the cache lock: the row is
        // opened with the keys of its own revision, and no commit (with
        // its keyring refresh) lands in between.
        let snap = snap.ok_or_else(locked)?;
        let row = snap
            .rows
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| error("E_NOT_FOUND"))?;
        if murmurvault_vault::index::row_revision(row) != revision {
            return Err(error("E_CHANGED"));
        }
        if row.tier != "soft" {
            let unlock = vaults.keyring.unlock_of(vault).ok_or_else(locked)?;
            let (record, read) =
                crate::top::revealed(vault, unlock, id, revision).ok_or_else(|| error("E_TOP_SECRET"))?;
            // Under the keyring lock on that unlock, like a soft read.
            let out = vaults
                .keyring
                .with_key_at(vault, unlock, |_| f(record, unlock, Some(read)))
                .ok_or_else(locked)??;
            return Ok(out);
        }
        let out = vaults
            .keyring
            .open_soft_with(vault, &snap.state, row, |record, unlock| f(record, unlock, None))
            .ok_or_else(locked)?
            .map_err(|_| UnlockError::Crypto)??;
        Ok(out)
    };
    // Keyring events (an idle lock found on the way) go out once the
    // session and cache locks are released.
    murmurvault_vault::keyring::deferring(|| {
        vaults
            .session
            .with_access(generation, || {
                vaults
                    .syncer
                    .cache()
                    .with_snapshot(vault, read)
                    .map_err(|_| error("E_CACHE"))?
            })
            .unwrap_or_else(|| Err(locked()))
    })
}

/// The named field of a record, if the type has it.
fn field<'a>(record: &'a SoftRecord, name: &str) -> Result<(Option<&'a SecretString>, bool), CommandError> {
    let (_, secret) = fields_of(&record.kind)
        .iter()
        .find(|(key, _)| *key == name)
        .ok_or_else(|| error("E_VALIDATION"))?;
    Ok((record.fields.get(name).filter(|v| !v.expose().is_empty()), *secret))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldView {
    pub key: &'static str,
    /// Masked like on the web: its value arrives only on reveal.
    pub secret: bool,
    pub empty: bool,
    /// Unmasked fields only. Zeroed when the response drops (the IPC
    /// serializes its own copy for the webview).
    pub value: Option<SecretString>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    pub id: u64,
    pub tier: Tier,
    #[serde(rename = "type")]
    pub kind: String,
    /// Zeroed when the response drops, like the values.
    pub name: SecretString,
    pub revision: String,
    /// The unlock these fields were read under (soft entries): a copy asked
    /// from this view happens only under that same unlock.
    pub unlock: Option<u64>,
    /// A soft entry's, or a revealed top entry's; else empty.
    pub fields: Vec<FieldView>,
    /// A revealed top entry: seconds left until its reveal window closes.
    pub revealed_for: Option<u64>,
}

/// The fields of `record` as the view shows them.
fn field_views(record: &SoftRecord) -> Vec<FieldView> {
    fields_of(&record.kind)
        .iter()
        .map(|&(key, secret)| {
            let value = record.fields.get(key).filter(|v| !v.expose().is_empty());
            FieldView {
                key,
                secret,
                empty: value.is_none(),
                value: if secret { None } else { value.cloned() },
            }
        })
        .collect()
}

/// An entry's detail at `revision`: unmasked fields with values, secret
/// fields as "present or empty" only. Off the main thread: it waits for
/// the session and cache locks, which a sync holds while it commits.
#[tauri::command(async)]
pub fn vault_entry(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
) -> Result<EntryView, CommandError> {
    let item = crate::unlock::decrypted_read(&vaults, |keyring| {
        keyring.with_index(vault, |idx| idx.items.iter().find(|i| i.id == id).cloned())
    })
    .flatten()
    .ok_or(UnlockError::Superseded)?
    .ok_or_else(|| error("E_NOT_FOUND"))?;
    if item.revision != revision {
        return Err(error("E_CHANGED"));
    }
    if item.tier == Tier::Top {
        // Revealed: read like a soft entry, under the same locks.
        let revealed = read_record(&vaults, vault, id, &revision, |record, unlock, read| {
            Ok(EntryView {
                id,
                tier: Tier::Top,
                kind: record.kind.clone(),
                name: record.name.clone(),
                revision: revision.clone(),
                unlock: Some(unlock),
                fields: field_views(&record),
                revealed_for: read.map(|r| r.left),
            })
        });
        return match revealed {
            Err(e) if e.code == "E_TOP_SECRET" => Ok(EntryView {
                id,
                tier: Tier::Top,
                kind: item.kind.clone(),
                name: item.name.clone(),
                revision,
                unlock: None,
                fields: Vec::new(),
                revealed_for: None,
            }),
            other => other,
        };
    }
    // The view is built under the vault locks: the record (masked values
    // included) is dropped, and zeroized, before a lock can finish.
    with_record(&vaults, vault, id, &revision, |record, unlock| {
        Ok(EntryView {
            id,
            tier: Tier::Soft,
            kind: record.kind.clone(),
            name: record.name.clone(),
            revision: revision.clone(),
            unlock: Some(unlock),
            fields: field_views(&record),
            revealed_for: None,
        })
    })
}

/// Explicit reveal of one secret field: its value, for display only.
/// `unlock` is the entry view's (`EntryView::unlock`): a reveal asked from
/// a view of an earlier unlock is refused, like a copy. Off the main
/// thread, like [`vault_entry`].
#[tauri::command(async)]
pub fn vault_entry_reveal(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
    field: String,
) -> Result<SecretString, CommandError> {
    // Zeroed when the response drops, once the IPC has serialized it.
    with_record(&vaults, vault, id, &revision, |record, now| {
        if now != unlock {
            return Err(CommandError::from(UnlockError::Superseded));
        }
        let (value, _) = self::field(&record, &field)?;
        Ok(value.cloned().unwrap_or_else(|| SecretString::new(String::new())))
    })
}

/// What auto-type types for an entry (plan Q12).
pub(crate) enum Typed {
    /// A login: username and password (either may be empty).
    Login(SecretString, SecretString),
    /// Any other type: its main (first secret) value, one line.
    Value(SecretString),
}

/// An entry's values for auto-type, read under the session, cache and
/// keyring locks like a copy: the row must still be at `revision` (a top row revealed),
/// and under `unlock` (the unlock it was matched or shown under). A login
/// gives its username and password (empty fields come back empty); another
/// type its main value, which must be one non-empty line (several lines,
/// like recovery codes or a note, are copied, not typed). The values never
/// leave Rust and are wiped when dropped. Also gives a top row's reveal
/// ticket (whether it is top is read from the cached row, not the caller's
/// word): typing it stops when that reveal ends.
pub(crate) fn typed_values(
    vaults: &Vaults,
    vault: VaultRef,
    id: u64,
    revision: &str,
    unlock: u64,
) -> Result<(Typed, Option<u64>), CommandError> {
    read_record(vaults, vault, id, revision, |record, now, read| {
        let top = read.map(|r| r.ticket);
        if now != unlock {
            return Err(CommandError::from(UnlockError::Superseded));
        }
        let value = |name| -> Result<SecretString, CommandError> {
            let (value, _) = field(&record, name)?;
            Ok(value.cloned().unwrap_or_else(|| SecretString::new(String::new())))
        };
        if record.kind == "login" {
            return Ok((Typed::Login(value("username")?, value("password")?), top));
        }
        let (main, _) = fields_of(&record.kind)
            .iter()
            .find(|(_, secret)| *secret)
            .ok_or_else(|| error("E_VALIDATION"))?;
        let main = value(main)?;
        if main.expose().is_empty() {
            return Err(error("E_NOTHING_TO_TYPE"));
        }
        if main.expose().contains(['\n', '\r']) {
            return Err(error("E_MULTILINE"));
        }
        Ok((Typed::Value(main), top))
    })
}

/// A copy stopped after it had already cleared the clipboard.
pub const CLIPBOARD_CLEARED_EVENT: &str = "clipboard-cleared";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copied {
    /// Seconds until the clipboard is cleared (if it still holds the value).
    pub clear_after_secs: u64,
}

/// Copy one field to the clipboard as sensitive, without the value
/// passing through the webview. `E_NOTHING_TO_COPY` for an empty field.
///
/// `unlock` is the one the entry view was read under (`EntryView::unlock`):
/// a copy asked from a view of an earlier unlock never happens, even if the
/// vault was unlocked again since and the row is unchanged.
///
/// Off the main thread (`async`), in three steps:
/// 1. Under the session, cache and keyring locks, the row is checked (still
///    under `unlock`, same revision, field not empty, a value the clipboard
///    can hold). A copy that can't happen leaves the clipboard alone.
/// 2. With no lock held, the clipboard is taken. That may wait for a clear
///    in progress and for the clipboard itself. Once it is ours but before
///    it is emptied, the step 1 check runs again (under the locks, released
///    before emptying, which may wait for the previous owner's
///    `WM_DESTROYCLIPBOARD`): a copy that went stale during the wait (a
///    lock, an edit or deletion by a sync) leaves the clipboard as it was.
/// 3. Under the locks again, the row is read fresh and must still be under
///    `unlock`: a lock (and any re-unlock) during the wait ends the copy.
///    The value is written, published and recorded, tied to that unlock,
///    so a lock of it either comes first (nothing published) or finds the
///    record and clears the write (`clipboard::clear_from`).
///
/// A copy that stops after step 2 empties what it took once the locks are
/// released.
#[tauri::command(async)]
pub fn vault_entry_copy<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
    field: String,
) -> Result<Copied, CommandError> {
    copy_field(&app, &vaults, vault, id, &revision, unlock, &|| true, |record| {
        fields_of(&record.kind)
            .iter()
            .find(|(key, _)| *key == field)
            .map(|(key, _)| *key)
            .ok_or_else(|| error("E_VALIDATION"))
    })
}

/// In-app V (plan Q9): type the entry into the window that was in front
/// before MurmurVault (`auto_type::from_main`). Values are read and typed in
/// Rust under `unlock`, as for the chord.
#[tauri::command]
pub fn vault_entry_autotype<R: Runtime>(
    app: AppHandle<R>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
) -> Result<(), CommandError> {
    crate::auto_type::from_main(
        &app,
        crate::auto_type::Candidate {
            vault,
            unlock,
            id,
            revision,
        },
    )
}

/// In-app U (plan Q9): open a login's URL in the default browser. Read in
/// Rust under `unlock` like a copy; only `http(s)` URLs without credentials
/// open (`E_URL`), an empty field is `E_NOTHING_TO_COPY`.
#[tauri::command(async)]
pub fn vault_entry_open_url(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
    unlock: u64,
) -> Result<(), CommandError> {
    let url = with_record(&vaults, vault, id, &revision, |record, now| {
        if now != unlock {
            return Err(CommandError::from(UnlockError::Superseded));
        }
        let (value, _) = field(&record, "url")?;
        let value = value.ok_or_else(|| error("E_NOTHING_TO_COPY"))?;
        crate::native::site_url(value.expose()).ok_or_else(|| error("E_URL"))
    })?;
    crate::native::open_site(&url).map_err(|()| error("E_URL"))
}

/// The copy behind [`vault_entry_copy`] (see there for the three steps),
/// also used by the palette. `unlock` is the one the list or view asking
/// was read under: a copy under any other unlock never happens. `pick`
/// names the field to copy from the decrypted record (`E_VALIDATION` when
/// the type has no such field). `still_wanted` is asked with every check,
/// under the locks: false (the palette closed meanwhile) ends the copy with
/// `E_SUPERSEDED`, the clipboard untouched unless it was already taken.
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_field<R: Runtime>(
    app: &AppHandle<R>,
    vaults: &Vaults,
    vault: VaultRef,
    id: u64,
    revision: &str,
    unlock: u64,
    still_wanted: &dyn Fn() -> bool,
    pick: impl Fn(&SoftRecord) -> Result<&'static str, CommandError>,
) -> Result<Copied, CommandError> {
    let window = app.get_webview_window("main");
    // Read once: a change in Settings applies to the next copy.
    let clear_after_secs = app
        .try_state::<crate::settings::Settings>()
        .map_or(crate::settings::CLIPBOARD_DEFAULT, |s| s.clipboard_clear_secs());
    let same_unlock = |now: u64| {
        if now != unlock {
            return Err(CommandError::from(UnlockError::Superseded));
        }
        if !still_wanted() {
            return Err(error(crate::clipboard::E_SUPERSEDED));
        }
        Ok(())
    };
    // Whether the copy can still happen: same unlock (not the view of an
    // earlier one), still wanted, same revision, field not empty, a value
    // the clipboard can hold.
    let check = || {
        with_record(vaults, vault, id, revision, |record, now| {
            same_unlock(now)?;
            let (value, _) = self::field(&record, pick(&record)?)?;
            let value = value.ok_or_else(|| error("E_NOTHING_TO_COPY"))?;
            if !crate::clipboard::can_hold(value.expose()) {
                return Err(error("E_CLIPBOARD"));
            }
            Ok(())
        })
    };
    check()?;
    // Asked again once the clipboard is ours, before anything on it
    // changes; why it refused is kept for the answer.
    let refused = std::cell::RefCell::new(None);
    let mut copy = crate::clipboard::stage(window.as_ref(), || match check() {
        Ok(()) => true,
        Err(e) => {
            *refused.borrow_mut() = Some(e);
            false
        }
    })
    .map_err(|e| match refused.take() {
        Some(why) if e == crate::clipboard::E_SUPERSEDED => why,
        _ => error("E_CLIPBOARD"),
    })?;
    let published = with_record(vaults, vault, id, revision, |record, now| {
        // Locked (and maybe unlocked again) while the clipboard was taken.
        same_unlock(now)?;
        let (value, _) = self::field(&record, pick(&record)?)?;
        let value = value.ok_or_else(|| error("E_NOTHING_TO_COPY"))?;
        copy.publish(
            SecretString::new(value.expose().to_string()),
            clear_after_secs,
            Some((vault, now)),
        )
        .map_err(|_| error("E_CLIPBOARD"))
    });
    // Emptying it can wait for the previous owner, so a lock or an edit can
    // land meanwhile and stop the copy after the clipboard was cleared: say
    // so rather than only why it stopped.
    let cleared = published.is_err() && copy.cleared_previous();
    // Locks released: an unpublished copy may now be emptied.
    drop(copy);
    if cleared {
        // The view that asked may be gone by now (a lock unmounts it): the
        // app says it, not only the answer.
        let _ = app.emit(CLIPBOARD_CLEARED_EVENT, ());
        return Err(error("E_CLIPBOARD_CLEARED"));
    }
    published?;
    Ok(Copied { clear_after_secs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_lists_match_the_web() {
        assert_eq!(
            fields_of("login"),
            &[
                ("username", false),
                ("password", true),
                ("url", false),
                ("notes", false)
            ]
        );
        // Every value the web masks stays masked here.
        for kind in murmurvault_vault::index::SECRET_TYPES {
            assert!(fields_of(kind).iter().any(|(_, secret)| *secret), "{kind}");
        }
        assert!(fields_of("unknown").is_empty());
    }

    #[test]
    fn only_the_types_fields_can_be_read() {
        let mut fields = murmurvault_core::record::Fields::new();
        fields.insert("password".into(), SecretString::new("pw".into()));
        fields.insert("extra".into(), SecretString::new("x".into()));
        fields.insert("username".into(), SecretString::new(String::new()));
        let record = SoftRecord {
            name: SecretString::new("GitHub".into()),
            kind: "login".into(),
            fields,
        };
        let (value, secret) = field(&record, "password").unwrap();
        assert_eq!(value.map(SecretString::expose), Some("pw"));
        assert!(secret);
        assert_eq!(field(&record, "extra").unwrap_err().code, "E_VALIDATION");
        // Empty counts as absent.
        assert!(field(&record, "username").unwrap().0.is_none());
    }
}
