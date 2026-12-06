//! One entry of an unlocked vault: its detail, the explicit reveal of a
//! secret field, and sensitive copy (plan Q10, Q16).
//!
//! What reaches the webview: the entry's name and type, the values of the
//! fields the web shows unmasked (username, URL, notes), and a secret
//! field's value only on an explicit reveal of that one field. Copy never
//! routes the value through the webview: Rust decrypts it and writes the
//! clipboard with the OS's sensitive markers, then clears it after
//! `CLIPBOARD_CLEAR_SECS` (or when the vault locks) if the clipboard still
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
use tauri::{AppHandle, Manager, Runtime, State};

use crate::account::CommandError;
use crate::vaults::Vaults;

/// Auto-clear after a copy (plan Q16 default; a setting later).
pub const CLIPBOARD_CLEAR_SECS: u64 = 30;

/// The fields of each secret type, in the web's order (murmurvault
/// `resources/js/vault/secretTypes.ts`), and whether the web masks them.
fn fields_of(kind: &str) -> &'static [(&'static str, bool)] {
    match kind {
        "api_key" => &[("value", true), ("notes", false)],
        "login" => &[
            ("username", false),
            ("password", true),
            ("url", false),
            ("notes", false),
        ],
        "recovery_codes" => &[("codes", true)],
        "secure_note" => &[("body", true)],
        _ => &[],
    }
}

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
/// `E_CHANGED` when the row is no longer at `revision`; `E_TOP_SECRET` for
/// a top row (values need a reveal on the web for now).
fn with_record<T>(
    vaults: &Vaults,
    vault: VaultRef,
    id: u64,
    revision: &str,
    f: impl FnOnce(SoftRecord, u64) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let locked = || CommandError::from(UnlockError::Superseded);
    let (generation, _) = vaults.session.credential().ok_or_else(locked)?;
    let read = |snap: Option<murmurvault_vault::cache::Snapshot>| {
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
            return Err(error("E_TOP_SECRET"));
        }
        let out = vaults
            .keyring
            .open_soft_with(vault, &snap.state, row, f)
            .ok_or_else(locked)?
            .map_err(|_| UnlockError::Crypto)??;
        vaults.keyring.touch(vault);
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
    /// Unmasked fields only.
    pub value: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    pub id: u64,
    pub tier: Tier,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub revision: String,
    /// Soft entries only; a top entry's fields stay sealed.
    pub fields: Vec<FieldView>,
}

/// An entry's detail at `revision`: unmasked fields with values, secret
/// fields as "present or empty" only.
#[tauri::command]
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
        return Ok(EntryView {
            id,
            tier: Tier::Top,
            kind: item.kind.clone(),
            name: item.name.expose().to_string(),
            revision,
            fields: Vec::new(),
        });
    }
    let record = with_record(&vaults, vault, id, &revision, |record, _| Ok(record))?;
    let fields = fields_of(&record.kind)
        .iter()
        .map(|&(key, secret)| {
            let value = record.fields.get(key).filter(|v| !v.expose().is_empty());
            FieldView {
                key,
                secret,
                empty: value.is_none(),
                value: if secret {
                    None
                } else {
                    value.map(|v| v.expose().to_string())
                },
            }
        })
        .collect();
    Ok(EntryView {
        id,
        tier: Tier::Soft,
        kind: record.kind.clone(),
        name: record.name.expose().to_string(),
        revision,
        fields,
    })
}

/// Explicit reveal of one secret field: its value, for display only.
#[tauri::command]
pub fn vault_entry_reveal(
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
    field: String,
) -> Result<String, CommandError> {
    with_record(&vaults, vault, id, &revision, |record, _| {
        let (value, _) = self::field(&record, &field)?;
        Ok(value.map(|v| v.expose().to_string()).unwrap_or_default())
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copied {
    /// Seconds until the clipboard is cleared (if it still holds the value).
    pub clear_after_secs: u64,
}

/// Copy one field to the clipboard as sensitive, without the value
/// passing through the webview. `E_NOTHING_TO_COPY` for an empty field.
///
/// Off the main thread (`async`), and the clipboard is written with no
/// session, cache or keyring lock held: writing waits for the previous
/// owner (`WM_DESTROYCLIPBOARD` on Windows) and for a clear in progress. The
/// value is read under the locks, written, then the row is read again under
/// them: still unlocked under the same unlock and at the same revision, the
/// write is recorded there, tied to this unlock, so the lock that ends it
/// clears it (`clipboard::clear_from`). Otherwise it is cleared at once.
#[tauri::command(async)]
pub fn vault_entry_copy<R: Runtime>(
    app: AppHandle<R>,
    vaults: State<'_, Vaults>,
    vault: VaultRef,
    id: u64,
    revision: String,
    field: String,
) -> Result<Copied, CommandError> {
    let window = app.get_webview_window("main");
    let (text, unlock) = with_record(&vaults, vault, id, &revision, |record, unlock| {
        let (value, _) = self::field(&record, &field)?;
        let value = value.ok_or_else(|| error("E_NOTHING_TO_COPY"))?;
        Ok((SecretString::new(value.expose().to_string()), unlock))
    })?;
    let written = crate::clipboard::write(window.as_ref(), text).map_err(|_| error("E_CLIPBOARD"))?;
    let mut written = Some(written);
    let kept = with_record(&vaults, vault, id, &revision, |_, now| {
        if now != unlock {
            // Locked and unlocked again meanwhile: not this unlock's copy.
            return Err(CommandError::from(UnlockError::Superseded));
        }
        if let Some(w) = written.take() {
            w.keep(CLIPBOARD_CLEAR_SECS, Some((vault, unlock)));
        }
        Ok(())
    });
    if let Some(w) = written.take() {
        w.discard();
    }
    kept?;
    Ok(Copied {
        clear_after_secs: CLIPBOARD_CLEAR_SECS,
    })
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
