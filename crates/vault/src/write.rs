//! The bodies of entry writes (plan Q23: soft create, edit and delete),
//! built exactly like the web's `useSecrets` / `useTeamSecrets` and the
//! mobile app's `secretWrites.ts`. Only ciphertext, wrapped keys and ids
//! leave this module; the server validates them again
//! (`Api\V1\StoreSecretRequest`, `StoreTeamSecretRequest`,
//! `UpdateSecretRequest`, `TeamVault\UpdateTeamSecretRequest`).
//!
//! - Private vault: a soft record `{name, type, fields}` is sealed under the
//!   MK with AAD `"{uid}:soft"`; a top entry is only renamed here (its meta
//!   `{name, type}` under the MK, AAD `"{uid}:top"`; the value is never
//!   sent).
//! - Team vault: every entry has its own data key. A create wraps a new one
//!   with the current vault key (a stale key version answers 409). A
//!   member's edit keeps the entry's key, so every holder still opens it; the
//!   OWNER's edit rotates it, wrapping the new key for the vault and sealing
//!   it to each grantee the row lists (a changed grant list answers 409). A
//!   top entry is renamed under its data key and keeps its keys.
//! - What a member may do is the server's `team.can`, checked here first.
//!
//! An edit starts from the record as decrypted now ([`Opener::open_doc`]):
//! type, unknown fields and unknown top-level keys survive it unchanged, and
//! a record this client could only show with repairs is refused.

use murmurvault_client::types::{ApiSecret, CipherDto, VaultState};
use murmurvault_core::encoding::to_b64;
use murmurvault_core::keys::Key32;
use murmurvault_core::record::{self, Fields, RecordDoc, SecretString};
use murmurvault_core::team::{self, context};
use murmurvault_core::{private, Cipher, CryptoError};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::index::{fields_of, Opener, Tier, SECRET_TYPES};

/// `config('vault.max_secret_blob_chars')`: the longest `ct` the server takes.
pub const MAX_SECRET_BLOB_CHARS: usize = 65_536;
/// `StoreSecretRequest`: `uid` is at most 32 characters.
pub const MAX_UID_CHARS: usize = 32;

/// Why a write body could not be built. Nothing was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// The member's `team.can` doesn't allow it.
    NotAllowed,
    /// The write needs the shared vault key, which this member doesn't hold.
    NoVaultKey,
    /// No key opens this entry for the member.
    NoEntryKey,
    /// The record can't be edited safely here (unknown type, text only
    /// shown with repairs, a shape this client doesn't read).
    Unsupported,
    /// Sealed, it would be longer than the server takes.
    TooLong,
    /// The name is empty.
    NameRequired,
    /// A field the type doesn't have, a missing field, a bad uid or type.
    Invalid,
    Crypto,
}

impl WriteError {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotAllowed => "E_TEAM_NOT_ALLOWED",
            Self::NoVaultKey => "E_TEAM_NO_VAULT_KEY",
            Self::NoEntryKey => "E_TEAM_NO_ENTRY_KEY",
            Self::Unsupported => "E_RECORD_UNSUPPORTED",
            Self::TooLong => "E_TOO_LONG",
            Self::NameRequired => "E_NAME_REQUIRED",
            Self::Invalid => "E_VALIDATION",
            Self::Crypto => "E_CRYPTO",
        }
    }
}

impl From<CryptoError> for WriteError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::NoKey => Self::NoEntryKey,
            CryptoError::Record => Self::Unsupported,
            _ => Self::Crypto,
        }
    }
}

pub type Result<T> = std::result::Result<T, WriteError>;

/// What the edit form sends: the name and every field of the type.
#[derive(Debug, Deserialize)]
pub struct Draft {
    pub name: SecretString,
    #[serde(default)]
    pub fields: Fields,
}

/// One field of the edit form, with its value (plan Q10: plaintext enters
/// the webview in the edit form).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FormField {
    pub key: &'static str,
    /// Masked like on the web until the person shows it.
    pub secret: bool,
    pub value: SecretString,
}

/// An entry as the edit form shows it. A top entry has no fields (only its
/// name can change here).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EditForm {
    pub tier: Tier,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: SecretString,
    pub fields: Vec<FormField>,
}

/// `POST vaults/{vault}/secrets` and `POST team-vaults/{teamVault}/secrets`.
#[derive(Debug, Serialize)]
pub struct StoreBody {
    pub uid: String,
    pub tier: &'static str,
    pub payload: StorePayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrapped: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u64>,
}

/// `PUT …/secrets/{secret}`.
#[derive(Debug, Serialize)]
pub struct UpdateBody {
    pub payload: UpdatePayload,
    /// Team owner's edit of a soft entry: the rotated data key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyRotation>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum StorePayload {
    /// The whole soft record.
    Soft(CipherDto),
    /// A Private vault's top entry: meta `{name, type}` under the MK, the
    /// fields object under the TK, both with AAD `"{uid}:top"`.
    Top { meta: CipherDto, value: CipherDto },
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum UpdatePayload {
    /// The whole soft record, re-sealed.
    Soft(CipherDto),
    /// A top entry's rename: its meta only (`payload.value` is never sent).
    Top { meta: CipherDto },
}

#[derive(Debug, Serialize)]
pub struct KeyRotation {
    pub key_wrapped: String,
    pub key_version: u64,
    pub grants: Vec<Grant>,
}

#[derive(Debug, Serialize)]
pub struct Grant {
    pub member_id: u64,
    pub key_sealed: String,
}

/// A new entry's uid, as the web makes it: base64url of 16 random bytes.
pub fn new_uid<R: RngCore + CryptoRng>(rng: &mut R) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    to_b64(&bytes)
}

/// A uid this client could have made (base64url, at most 32 characters).
/// A create retried after a timeout resends the same one, so a POST that
/// did land is answered "uid taken" instead of saving a twin.
pub fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_UID_CHARS
        && uid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Clone, Copy)]
enum Action {
    Create,
    Edit,
    Delete,
}

/// Whether the member may do `action` (always, in a Private vault).
fn allowed(state: &VaultState, action: Action) -> Result<()> {
    let Some(team) = &state.team else {
        return Ok(());
    };
    let can = match action {
        Action::Create => team.can.create,
        Action::Edit => team.can.edit,
        Action::Delete => team.can.delete,
    };
    can.then_some(()).ok_or(WriteError::NotAllowed)
}

/// May this member edit entries of the vault?
pub fn may_edit(state: &VaultState) -> Result<()> {
    allowed(state, Action::Edit)
}

/// May this member delete entries of the vault?
pub fn may_delete(state: &VaultState) -> Result<()> {
    allowed(state, Action::Delete)
}

fn dto(c: Cipher) -> Result<CipherDto> {
    if c.ct.len() > MAX_SECRET_BLOB_CHARS {
        return Err(WriteError::TooLong);
    }
    Ok(CipherDto {
        ct: c.ct,
        nonce: c.nonce,
    })
}

/// The name as saved: trimmed (like the web and mobile forms), not empty.
fn name_of(draft: &Draft) -> Result<SecretString> {
    let trimmed = draft.name.expose().trim();
    if trimmed.is_empty() {
        return Err(WriteError::NameRequired);
    }
    Ok(SecretString::new(trimmed.to_string()))
}

/// The draft's values for `kind`'s fields over `base`: the draft must name
/// exactly the type's fields (the form sends every one, '' when empty);
/// any other key already in `base` stays as it is.
fn merged_fields(kind: &str, draft: &Draft, mut base: Fields) -> Result<Fields> {
    let keys = fields_of(kind);
    if keys.is_empty() {
        return Err(WriteError::Unsupported);
    }
    if draft.fields.len() != keys.len() || keys.iter().any(|(key, _)| !draft.fields.contains_key(*key)) {
        return Err(WriteError::Invalid);
    }
    for (key, _) in keys {
        base.insert((*key).to_string(), draft.fields[*key].clone());
    }
    Ok(base)
}

/// The edit form of `row`: its name, and for a soft entry every field of
/// its type with its value ('' when absent). Fields of other keys are not
/// shown; an edit keeps them.
pub fn edit_form(opener: &Opener<'_>, state: &VaultState, row: &ApiSecret) -> Result<EditForm> {
    may_edit(state)?;
    let doc = opener.open_doc(row)?;
    if !SECRET_TYPES.contains(&doc.kind.as_str()) {
        return Err(WriteError::Unsupported);
    }
    let tier = if row.tier == "top" { Tier::Top } else { Tier::Soft };
    let fields = match (tier, &doc.fields) {
        (Tier::Top, _) => Vec::new(),
        (Tier::Soft, Some(values)) => fields_of(&doc.kind)
            .iter()
            .map(|&(key, secret)| FormField {
                key,
                secret,
                value: values
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| SecretString::new(String::new())),
            })
            .collect(),
        (Tier::Soft, None) => return Err(WriteError::Unsupported),
    };
    Ok(EditForm {
        tier,
        kind: doc.kind.clone(),
        name: doc.name.clone(),
        fields,
    })
}

/// A new soft entry of type `kind` with id `uid`.
pub fn create_body<R: RngCore + CryptoRng>(
    rng: &mut R,
    opener: &Opener<'_>,
    state: &VaultState,
    uid: &str,
    kind: &str,
    draft: &Draft,
) -> Result<StoreBody> {
    allowed(state, Action::Create)?;
    if !valid_uid(uid) || !SECRET_TYPES.contains(&kind) {
        return Err(WriteError::Invalid);
    }
    let fields = merged_fields(kind, draft, Fields::new())?;
    let record = RecordDoc::new(name_of(draft)?, kind.to_string(), Some(fields));
    let json = record::to_json(&record).map_err(|_| WriteError::Crypto)?;
    match opener {
        Opener::Private(mk) => Ok(StoreBody {
            uid: uid.to_string(),
            tier: "soft",
            payload: StorePayload::Soft(dto(private::seal_soft_json(rng, mk, uid, &json))?),
            key_wrapped: None,
            key_version: None,
        }),
        Opener::Team(ctx) => {
            let vault_key = ctx.vault_key.as_ref().ok_or(WriteError::NoVaultKey)?;
            let dek = Key32::generate(rng);
            let payload = dto(team::seal_soft(rng, &dek, ctx.vault_id, uid, &json))?;
            Ok(StoreBody {
                uid: uid.to_string(),
                tier: "soft",
                payload: StorePayload::Soft(payload),
                key_wrapped: Some(team::wrap_data_key(
                    rng,
                    vault_key,
                    &dek,
                    ctx.vault_id,
                    uid,
                    ctx.key_version,
                )),
                key_version: Some(ctx.key_version),
            })
        }
    }
}

/// A new top entry of type `kind` in a Private vault (plan Q23, behind the
/// server's `top_create` feature): the meta `{name, type}` under the MK,
/// the type's fields under the TK (`top_key`, unwrapped by a passkey for
/// this one write), as the web's `useSecrets` and mobile's
/// `createTopSecret` seal them. Team vaults take no top create from the
/// API.
pub fn create_top_body<R: RngCore + CryptoRng>(
    rng: &mut R,
    opener: &Opener<'_>,
    state: &VaultState,
    top_key: &Key32,
    uid: &str,
    kind: &str,
    draft: &Draft,
) -> Result<StoreBody> {
    let Opener::Private(mk) = opener else {
        return Err(WriteError::NotAllowed);
    };
    if !state.top_enabled {
        return Err(WriteError::NotAllowed);
    }
    if !valid_uid(uid) || !SECRET_TYPES.contains(&kind) {
        return Err(WriteError::Invalid);
    }
    let fields = merged_fields(kind, draft, Fields::new())?;
    let meta = RecordDoc::new(name_of(draft)?, kind.to_string(), None);
    let meta_json = record::to_json(&meta).map_err(|_| WriteError::Crypto)?;
    let value_json = record::to_json(&fields).map_err(|_| WriteError::Crypto)?;
    Ok(StoreBody {
        uid: uid.to_string(),
        tier: "top",
        payload: StorePayload::Top {
            meta: dto(private::seal_top_json(rng, mk, uid, &meta_json))?,
            value: dto(private::seal_top_json(rng, top_key, uid, &value_json))?,
        },
        key_wrapped: None,
        key_version: None,
    })
}

/// What `row` holds next to a draft: the same content (a write of it that
/// landed while its answer was lost), the same type with other values, or
/// another type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    Draft,
    Other,
    OtherType,
}

/// Compare `row` with `draft` saved as a `kind` entry (a create; `None`
/// for an edit, which keeps the row's type): the name (trimmed, as saved),
/// and for a soft entry each of the type's fields, an absent field counting
/// as ''. Fields of other keys don't count: an edit keeps them. A top entry
/// compares by name only (its value is never edited).
pub fn holds(opener: &Opener<'_>, row: &ApiSecret, kind: Option<&str>, draft: &Draft) -> Result<Holds> {
    let doc = opener.open_doc(row)?;
    if kind.is_some_and(|k| k != doc.kind) {
        return Ok(Holds::OtherType);
    }
    if doc.name.expose() != name_of(draft)?.expose() {
        return Ok(Holds::Other);
    }
    if row.tier == "top" {
        return Ok(Holds::Draft);
    }
    let Some(fields) = doc.fields.as_ref() else {
        return Ok(Holds::Other);
    };
    fn value<'a>(f: &'a Fields, key: &str) -> &'a str {
        f.get(key).map_or("", |v| v.expose())
    }
    let same = fields_of(&doc.kind)
        .iter()
        .all(|(key, _)| value(fields, key) == value(&draft.fields, key));
    Ok(if same { Holds::Draft } else { Holds::Other })
}

/// An edit of `row` (as cached now): a soft entry gets the draft's name and
/// fields over its current record; a top entry only the draft's name.
pub fn update_body<R: RngCore + CryptoRng>(
    rng: &mut R,
    opener: &Opener<'_>,
    state: &VaultState,
    row: &ApiSecret,
    draft: &Draft,
) -> Result<UpdateBody> {
    may_edit(state)?;
    let mut doc = opener.open_doc(row)?;
    if !SECRET_TYPES.contains(&doc.kind.as_str()) {
        return Err(WriteError::Unsupported);
    }
    doc.name = name_of(draft)?;
    if row.tier == "top" {
        let json = record::to_json(&doc).map_err(|_| WriteError::Crypto)?;
        let meta = match opener {
            Opener::Private(mk) => private::seal_top_json(rng, mk, &row.uid, &json),
            Opener::Team(ctx) => {
                let dek = Opener::data_key(ctx, row)?;
                team::seal_top_meta(rng, &dek, ctx.vault_id, &row.uid, &json)
            }
        };
        return Ok(UpdateBody {
            payload: UpdatePayload::Top { meta: dto(meta)? },
            key: None,
        });
    }
    let base = doc.fields.take().ok_or(WriteError::Unsupported)?;
    doc.fields = Some(merged_fields(&doc.kind, draft, base)?);
    let json = record::to_json(&doc).map_err(|_| WriteError::Crypto)?;
    let ctx = match opener {
        Opener::Private(mk) => {
            return Ok(UpdateBody {
                payload: UpdatePayload::Soft(dto(private::seal_soft_json(rng, mk, &row.uid, &json))?),
                key: None,
            })
        }
        Opener::Team(ctx) => ctx,
    };
    let owner = state.team.as_ref().is_some_and(|t| t.member.role == "owner");
    if !owner {
        let dek = Opener::data_key(ctx, row)?;
        return Ok(UpdateBody {
            payload: UpdatePayload::Soft(dto(team::seal_soft(rng, &dek, ctx.vault_id, &row.uid, &json))?),
            key: None,
        });
    }
    // The owner's edit rotates the data key: after a removal, the changed
    // value is no longer readable with the key the removed person had.
    let vault_key = ctx.vault_key.as_ref().ok_or(WriteError::NoVaultKey)?;
    let dek = Key32::generate(rng);
    let payload = dto(team::seal_soft(rng, &dek, ctx.vault_id, &row.uid, &json))?;
    let grants = row
        .team
        .grantees
        .iter()
        .map(|g| {
            Ok(Grant {
                member_id: g.member_id,
                key_sealed: team::seal_key(rng, &dek, &context::secret(ctx.vault_id, &row.uid), &g.box_public_key)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(UpdateBody {
        payload: UpdatePayload::Soft(payload),
        key: Some(KeyRotation {
            key_wrapped: team::wrap_data_key(rng, vault_key, &dek, ctx.vault_id, &row.uid, ctx.key_version),
            key_version: ctx.key_version,
            grants,
        }),
    })
}

#[cfg(test)]
mod tests {
    use murmurvault_client::types::{Grantee, SecretPayload, VaultRef};
    use murmurvault_core::aead;
    use murmurvault_core::team::{aad, derive_identity, open_sealed_key};
    use rand_core::OsRng;

    use super::*;
    use crate::keyring::tests::{fixture, row};

    fn draft(name: &str, fields: &[(&str, &str)]) -> Draft {
        Draft {
            name: SecretString::new(name.into()),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_string(), SecretString::new((*v).into())))
                .collect(),
        }
    }

    fn login(name: &str, password: &str) -> Draft {
        draft(
            name,
            &[("username", "ada"), ("password", password), ("url", ""), ("notes", "")],
        )
    }

    /// An object's keys, sorted (serde_json's map order depends on features).
    fn keys(v: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    fn soft(p: &StorePayload) -> &CipherDto {
        match p {
            StorePayload::Soft(c) => c,
            StorePayload::Top { .. } => panic!("soft payload expected"),
        }
    }

    fn cipher(c: &CipherDto) -> Cipher {
        Cipher {
            ct: c.ct.clone(),
            nonce: c.nonce.clone(),
        }
    }

    /// A stored row made from a create body (what the server keeps).
    fn stored(id: u64, body: &StoreBody, keys: murmurvault_client::types::TeamSecretKeys) -> ApiSecret {
        ApiSecret {
            id,
            uid: body.uid.clone(),
            tier: "soft".into(),
            payload: SecretPayload::Soft(soft(&body.payload).clone()),
            created_at: None,
            updated_at: None,
            team: keys,
        }
    }

    #[test]
    fn a_private_create_seals_the_whole_record_like_the_web() {
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let opener = Opener::new(&mk, r, &state).unwrap();
        let uid = new_uid(&mut OsRng);
        assert_eq!(uid.len(), 22);
        assert!(valid_uid(&uid));
        let body = create_body(&mut OsRng, &opener, &state, &uid, "login", &login("  GitHub ", "pw")).unwrap();
        let json = serde_json::to_value(&body).unwrap();
        // Exactly the StoreSecretRequest shape: no team keys.
        assert_eq!(keys(&json), ["payload", "tier", "uid"]);
        let record = private::open_soft(&mk, &uid, &cipher(soft(&body.payload))).unwrap();
        assert_eq!(record.name.expose(), "GitHub");
        assert_eq!(record.kind, "login");
        let fields: Vec<_> = record.fields.iter().map(|(k, v)| (k.as_str(), v.expose())).collect();
        assert_eq!(
            fields,
            [("notes", ""), ("password", "pw"), ("url", ""), ("username", "ada")]
        );
    }

    #[test]
    fn a_create_refuses_what_the_server_would() {
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let opener = Opener::new(&mk, r, &state).unwrap();
        let ok = login("n", "p");
        let err =
            |uid: &str, kind: &str, d: &Draft| create_body(&mut OsRng, &opener, &state, uid, kind, d).unwrap_err();
        assert_eq!(err("u", "login", &login("   ", "p")), WriteError::NameRequired);
        assert_eq!(err("u", "wifi", &ok), WriteError::Invalid);
        assert_eq!(err("", "login", &ok), WriteError::Invalid);
        assert_eq!(err("a/b", "login", &ok), WriteError::Invalid);
        assert_eq!(err(&"a".repeat(33), "login", &ok), WriteError::Invalid);
        // Every field of the type, nothing else.
        assert_eq!(
            err("u", "login", &draft("n", &[("password", "p")])),
            WriteError::Invalid
        );
        assert_eq!(
            err("u", "secure_note", &draft("n", &[("body", "b"), ("extra", "x")])),
            WriteError::Invalid
        );
        // Longer than the server's blob cap once sealed.
        let big = "x".repeat(MAX_SECRET_BLOB_CHARS);
        assert_eq!(
            err("u", "secure_note", &draft("n", &[("body", &big)])),
            WriteError::TooLong
        );
        // Just under it fits.
        let fits = "x".repeat(MAX_SECRET_BLOB_CHARS * 3 / 4 - 16 - 80);
        assert!(create_body(
            &mut OsRng,
            &opener,
            &state,
            "u",
            "secure_note",
            &draft("n", &[("body", &fits)])
        )
        .is_ok());
    }

    #[test]
    fn a_private_edit_keeps_what_it_does_not_know() {
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let opener = Opener::new(&mk, r, &state).unwrap();
        let original = row(
            &mk,
            7,
            "soft",
            serde_json::json!({
                "name": "Old", "type": "login", "later": [1],
                "fields": {"username": "u", "password": "old", "url": "", "notes": "", "totp": "seed"}
            }),
        );
        let form = edit_form(&opener, &state, &original).unwrap();
        assert_eq!(form.name.expose(), "Old");
        let keys: Vec<_> = form
            .fields
            .iter()
            .map(|f| (f.key, f.secret, f.value.expose()))
            .collect();
        assert_eq!(
            keys,
            [
                ("username", false, "u"),
                ("password", true, "old"),
                ("url", false, ""),
                ("notes", false, "")
            ]
        );
        let body = update_body(&mut OsRng, &opener, &state, &original, &login("New", "new")).unwrap();
        assert!(body.key.is_none());
        let UpdatePayload::Soft(payload) = &body.payload else {
            panic!("soft payload expected");
        };
        let doc = private::open_soft_doc(&mk, &original.uid, &cipher(payload)).unwrap();
        assert_eq!(
            serde_json::to_value(&doc).unwrap(),
            serde_json::json!({
                "name": "New", "type": "login", "later": [1],
                "fields": {"username": "ada", "password": "new", "url": "", "notes": "", "totp": "seed"}
            })
        );
        // The type can't change: the record's own type's fields are required.
        assert_eq!(
            update_body(&mut OsRng, &opener, &state, &original, &draft("New", &[("body", "b")])).unwrap_err(),
            WriteError::Invalid
        );
    }

    #[test]
    fn a_row_is_recognised_as_holding_a_draft() {
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let opener = Opener::new(&mk, r, &state).unwrap();
        let stored = row(
            &mk,
            7,
            "soft",
            serde_json::json!({
                "name": "GitHub", "type": "login",
                "fields": {"username": "ada", "password": "pw", "totp": "seed"}
            }),
        );
        // Absent fields count as '', other keys don't count, the name is trimmed.
        assert_eq!(
            holds(&opener, &stored, Some("login"), &login(" GitHub ", "pw")),
            Ok(Holds::Draft)
        );
        assert_eq!(holds(&opener, &stored, None, &login("GitHub", "pw")), Ok(Holds::Draft));
        assert_eq!(
            holds(&opener, &stored, Some("login"), &login("GitHub", "other")),
            Ok(Holds::Other)
        );
        assert_eq!(holds(&opener, &stored, None, &login("Other", "pw")), Ok(Holds::Other));
        assert_eq!(
            holds(&opener, &stored, Some("note"), &draft("GitHub", &[("body", "b")])),
            Ok(Holds::OtherType)
        );
    }

    #[test]
    fn an_edit_checks_the_content_not_the_keys() {
        use crate::index::{content_revision, row_revision};
        let r = VaultRef::private(1);
        let (_, mk, _) = fixture(r);
        let original = row(
            &mk,
            7,
            "soft",
            serde_json::json!({"name": "A", "type": "note", "fields": {"body": "b"}}),
        );
        let mut rekeyed = original.clone();
        rekeyed.team.key_version = Some(2);
        rekeyed.updated_at = Some("later".into());
        assert_ne!(row_revision(&rekeyed), row_revision(&original));
        assert_eq!(content_revision(&rekeyed), content_revision(&original));
        let edited = row(
            &mk,
            7,
            "soft",
            serde_json::json!({"name": "A", "type": "note", "fields": {"body": "c"}}),
        );
        assert_ne!(content_revision(&edited), content_revision(&original));
    }

    #[test]
    fn a_top_entry_is_only_renamed() {
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let opener = Opener::new(&mk, r, &state).unwrap();
        let top = row(&mk, 8, "top", serde_json::json!({"name": "Bank", "type": "login"}));
        let form = edit_form(&opener, &state, &top).unwrap();
        assert_eq!(form.tier, Tier::Top);
        assert!(form.fields.is_empty());
        let body = update_body(&mut OsRng, &opener, &state, &top, &draft("Bank 2", &[])).unwrap();
        let json = serde_json::to_value(&body).unwrap();
        // `payload.meta` only: the value is never sent.
        assert_eq!(keys(&json["payload"]), ["meta"]);
        let UpdatePayload::Top { meta } = &body.payload else {
            panic!("top payload expected");
        };
        let doc = private::open_top_meta_doc(&mk, &top.uid, &cipher(meta)).unwrap();
        assert_eq!(
            serde_json::to_value(&doc).unwrap(),
            serde_json::json!({"name": "Bank 2", "type": "login"})
        );
    }

    #[test]
    fn a_record_shown_only_with_repairs_is_not_edited() {
        let r = VaultRef::private(1);
        let (state, mk, _) = fixture(r);
        let opener = Opener::new(&mk, r, &state).unwrap();
        // JSON.stringify of a lone surrogate, as the web writes it.
        let json = br#"{"name":"x\ud800","type":"secure_note","fields":{"body":"b"}}"#;
        let c = private::seal_soft_json(&mut OsRng, &mk, "uidx", json);
        let broken = ApiSecret {
            id: 9,
            uid: "uidx".into(),
            tier: "soft".into(),
            payload: SecretPayload::Soft(CipherDto {
                ct: c.ct,
                nonce: c.nonce,
            }),
            created_at: None,
            updated_at: None,
            team: Default::default(),
        };
        // The list can show it (repaired)...
        assert!(opener.item(&broken).is_ok());
        // ...but an edit would write the repair back.
        assert_eq!(
            edit_form(&opener, &state, &broken).unwrap_err(),
            WriteError::Unsupported
        );
        assert_eq!(
            update_body(&mut OsRng, &opener, &state, &broken, &draft("n", &[("body", "b")])).unwrap_err(),
            WriteError::Unsupported
        );
    }

    /// A team vault this member opens with `member_key`: its identity and
    /// the vault key sealed to it, with `role` and `can` as given.
    fn team_state(
        member_key: &Key32,
        vault_key: &Key32,
        role: &str,
        can: (bool, bool, bool),
    ) -> (VaultState, murmurvault_core::team::Identity) {
        let r = VaultRef::team(4);
        let (mut state, _, _) = fixture(r);
        let seed = Key32::generate(&mut OsRng);
        let identity = derive_identity(&seed);
        let box_pk = to_b64(identity.box_keys.public_key());
        let seed_wrapped = aead::wrap(&mut OsRng, member_key, seed.expose(), Some(&aad::identity()));
        let sealed = team::seal_key(&mut OsRng, vault_key, &context::vault(4, 3), &box_pk).unwrap();
        state.team = Some(
            serde_json::from_value(serde_json::json!({
                "keyVersion": 3, "rekeyRequired": false, "ownerName": "O",
                "member": {"id": 11, "role": role, "scope": "vault", "permission": "edit", "status": "active",
                  "identitySeedWrapped": seed_wrapped, "boxPublicKey": box_pk, "signPublicKey": null,
                  "topPublicKey": null, "topPublicKeySignature": null, "vaultKeySealed": sealed,
                  "vaultTopKeySealed": null},
                "can": {"create": can.0, "edit": can.1, "delete": can.2, "manageAccess": role == "owner"}
            }))
            .unwrap(),
        );
        (state, identity)
    }

    #[test]
    fn a_team_create_wraps_a_new_data_key_with_the_current_vault_key() {
        let r = VaultRef::team(4);
        let (member_key, vault_key) = (Key32::generate(&mut OsRng), Key32::generate(&mut OsRng));
        let (state, _) = team_state(&member_key, &vault_key, "member", (true, true, true));
        let opener = Opener::new(&member_key, r, &state).unwrap();
        let body = create_body(
            &mut OsRng,
            &opener,
            &state,
            "uidt",
            "api_key",
            &draft("K", &[("value", "v"), ("notes", "")]),
        )
        .unwrap();
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(keys(&json), ["key_version", "key_wrapped", "payload", "tier", "uid"]);
        assert_eq!(body.key_version, Some(3));
        let dek = aead::unwrap_key(
            &vault_key,
            body.key_wrapped.as_deref().unwrap(),
            Some(&aad::key(4, "uidt", 3)),
        )
        .unwrap();
        let record = team::open_soft(&dek, 4, "uidt", &cipher(soft(&body.payload))).unwrap();
        assert_eq!(record.fields["value"].expose(), "v");

        // `team.can.create` false: nothing is built.
        let (viewer, _) = team_state(&member_key, &vault_key, "member", (false, false, false));
        let opener = Opener::new(&member_key, r, &viewer).unwrap();
        assert_eq!(
            create_body(
                &mut OsRng,
                &opener,
                &viewer,
                "u",
                "api_key",
                &draft("K", &[("value", "v"), ("notes", "")])
            )
            .unwrap_err(),
            WriteError::NotAllowed
        );
        assert_eq!(may_delete(&viewer).unwrap_err(), WriteError::NotAllowed);
        assert_eq!(may_edit(&viewer).unwrap_err(), WriteError::NotAllowed);
    }

    #[test]
    fn a_member_edit_keeps_the_key_and_an_owner_edit_rotates_it() {
        let r = VaultRef::team(4);
        let (member_key, vault_key) = (Key32::generate(&mut OsRng), Key32::generate(&mut OsRng));
        let (member_state, _) = team_state(&member_key, &vault_key, "member", (true, true, true));
        let member = Opener::new(&member_key, r, &member_state).unwrap();
        let created = create_body(
            &mut OsRng,
            &member,
            &member_state,
            "uide",
            "secure_note",
            &draft("N", &[("body", "b")]),
        )
        .unwrap();
        // A grantee holding its own sealed copy (listed to the owner only).
        let grantee = derive_identity(&Key32::generate(&mut OsRng));
        let entry_keys = murmurvault_client::types::TeamSecretKeys {
            key_version: Some(3),
            key_wrapped: created.key_wrapped.clone(),
            key_sealed: None,
            grantees: vec![Grantee {
                member_id: 21,
                box_public_key: to_b64(grantee.box_keys.public_key()),
            }],
        };
        let original = stored(5, &created, entry_keys);

        let edited = update_body(
            &mut OsRng,
            &member,
            &member_state,
            &original,
            &draft("N2", &[("body", "b2")]),
        )
        .unwrap();
        assert!(edited.key.is_none());
        let UpdatePayload::Soft(payload) = &edited.payload else {
            panic!("soft payload expected");
        };
        let old_dek = aead::unwrap_key(
            &vault_key,
            created.key_wrapped.as_deref().unwrap(),
            Some(&aad::key(4, "uide", 3)),
        )
        .unwrap();
        assert_eq!(
            team::open_soft(&old_dek, 4, "uide", &cipher(payload))
                .unwrap()
                .name
                .expose(),
            "N2"
        );

        let (owner_state, _) = team_state(&member_key, &vault_key, "owner", (true, true, true));
        let owner = Opener::new(&member_key, r, &owner_state).unwrap();
        let rotated = update_body(
            &mut OsRng,
            &owner,
            &owner_state,
            &original,
            &draft("N3", &[("body", "b3")]),
        )
        .unwrap();
        let key = rotated.key.as_ref().unwrap();
        assert_eq!(key.key_version, 3);
        let new_dek = aead::unwrap_key(&vault_key, &key.key_wrapped, Some(&aad::key(4, "uide", 3))).unwrap();
        assert_ne!(new_dek, old_dek);
        let UpdatePayload::Soft(payload) = &rotated.payload else {
            panic!("soft payload expected");
        };
        assert!(team::open_soft(&old_dek, 4, "uide", &cipher(payload)).is_err());
        assert_eq!(
            team::open_soft(&new_dek, 4, "uide", &cipher(payload))
                .unwrap()
                .name
                .expose(),
            "N3"
        );
        // Every grantee gets the new key, sealed to them for this entry.
        assert_eq!(key.grants.len(), 1);
        assert_eq!(key.grants[0].member_id, 21);
        let opened = open_sealed_key(
            &key.grants[0].key_sealed,
            &context::secret(4, "uide"),
            &grantee.box_keys,
        )
        .unwrap();
        assert_eq!(opened, new_dek);
        let json = serde_json::to_value(&rotated).unwrap();
        assert_eq!(keys(&json["key"]), ["grants", "key_version", "key_wrapped"]);
    }
}
