//! Top entries (plan Q6, Q23): which passkeys hold the top key, and opening
//! a released value.
//!
//! The list serves a top entry's meta only (name and type, under the
//! vault's key like a soft entry). Its value is released by the server
//! after an emailed code (a reveal window, per vault and device token), as
//! ciphertext only: the key that opens it comes from a passkey's PRF here,
//! is used for one value and dropped.
//!
//! - Private vault: the passkey's PRF (subkey 2) unwraps the TK; the value
//!   is the fields object under the TK, AAD `"{uid}:top"`.
//! - Team vault: the PRF unwraps the member's top seed instead. The value
//!   key comes from the vault top key (entire-vault members) or is sealed
//!   to the member's top keypair (selected entries), as the release says
//!   ([`team::open_top_value`]).
//!
//! One assertion covers every passkey holding the top key, with the first
//! holder's PRF salt (the vault has one; web and mobile rule).

use murmurvault_client::types::{ApiSecret, PasskeyWrapper, TopValue, VaultState};
use murmurvault_core::keys::Key32;
use murmurvault_core::record::SoftRecord;
use murmurvault_core::{private, team, CryptoError};

use crate::index::Opener;

/// Why a top value could not be opened (or a passkey not asked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopError {
    /// No passkey linked to the vault holds the top key.
    NoHolder,
    /// The passkey that answered doesn't hold it.
    NotHolder,
    /// Team: the owner hasn't given this member top-secret access.
    NotShared,
    Crypto,
}

impl TopError {
    pub fn code(self) -> &'static str {
        match self {
            Self::NoHolder => "E_NO_TOP_KEY_HOLDER",
            Self::NotHolder => "E_PASSKEY_NO_TOP_KEY",
            Self::NotShared => "E_TEAM_TOP_NOT_SHARED",
            Self::Crypto => "E_CRYPTO",
        }
    }
}

impl From<CryptoError> for TopError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::NoKey => Self::NotShared,
            _ => Self::Crypto,
        }
    }
}

fn present(blob: Option<&str>) -> Option<&str> {
    blob.filter(|b| !b.is_empty())
}

/// The passkeys holding the vault's top key (a team member's top seed).
pub fn holders(state: &VaultState) -> impl Iterator<Item = &PasskeyWrapper> {
    state
        .wrappers
        .iter()
        .filter(|w| present(w.tk_wrapped_by_passkey.as_deref()).is_some())
}

/// The assertion to ask for: the first holder's PRF salt and every
/// holder's credential id (base64url, as served).
pub fn request(state: &VaultState) -> Result<(String, Vec<String>), TopError> {
    let mut holders = holders(state).peekable();
    let salt = holders.peek().ok_or(TopError::NoHolder)?.prf_salt.clone();
    Ok((salt, holders.map(|w| w.credential_id.clone()).collect()))
}

/// A team entire-vault member whose owner hasn't sealed the vault top key
/// to them yet has no way to any top value (the server answers 409).
/// Private vaults and selected-entry members: true (a selected entry's key
/// comes sealed with its release).
pub fn shared(state: &VaultState) -> bool {
    state
        .team
        .as_ref()
        .is_none_or(|t| t.member.scope != "vault" || present(t.member.vault_top_key_sealed.as_deref()).is_some())
}

/// The top key (Private: the TK; team: the member's top seed) from the PRF
/// output `prf` of passkey `credential_id`. The caller drops it after one
/// write or one value.
pub fn top_key(state: &VaultState, credential_id: &str, prf: &[u8]) -> Result<Key32, TopError> {
    let holder = holders(state)
        .find(|w| w.credential_id == credential_id)
        .ok_or(TopError::NotHolder)?;
    let wrapped = holder.tk_wrapped_by_passkey.as_deref().ok_or(TopError::NotHolder)?;
    Ok(private::unwrap_top_key(prf, wrapped)?)
}

/// The record of top entry `row` with its released `value`: name and type
/// from the meta, the fields from the value, opened with `top_key`
/// ([`top_key`]).
pub fn open(
    opener: &Opener<'_>,
    state: &VaultState,
    row: &ApiSecret,
    top_key: &Key32,
    value: &TopValue,
) -> Result<SoftRecord, TopError> {
    if row.tier != "top" {
        return Err(TopError::Crypto);
    }
    // The meta opens with the entry key every listed row has: a failure
    // here is not about top access.
    let item = opener.item(row).map_err(|_| TopError::Crypto)?;
    let cipher = Opener::cipher(&value.value);
    let fields = match opener {
        Opener::Private(_) => private::open_top_value(top_key, &row.uid, &cipher)?,
        Opener::Team(ctx) => {
            let sealed = state
                .team
                .as_ref()
                .and_then(|t| t.member.vault_top_key_sealed.as_deref());
            team::open_top_value(
                top_key,
                ctx.vault_id,
                ctx.key_version,
                sealed,
                &row.uid,
                team::TopRelease {
                    value: &cipher,
                    top_key_wrapped: value.top_key_wrapped.as_deref(),
                    top_key_sealed: value.top_key_sealed.as_deref(),
                    key_version: value.key_version,
                },
            )?
        }
    };
    Ok(SoftRecord {
        name: item.name.clone(),
        kind: item.kind.clone(),
        fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::tests::{fixture, team_details};
    use crate::write::{create_top_body, Draft, StorePayload};
    use murmurvault_client::types::{SecretPayload, TeamSecretKeys, VaultRef};
    use murmurvault_core::aead;
    use murmurvault_core::kdf::{derive_kek_from_prf, PrfPurpose};
    use murmurvault_core::record::SecretString;
    use rand_core::OsRng;

    fn with_top_key(state: &mut VaultState, prf: &[u8]) -> Key32 {
        let tk = Key32::generate(&mut OsRng);
        let kek = derive_kek_from_prf(prf, PrfPurpose::TopKey).unwrap();
        state.wrappers[0].tk_wrapped_by_passkey = Some(aead::wrap(&mut OsRng, &kek, tk.expose(), None));
        state.wrappers[0].has_top_key = true;
        state.top_enabled = true;
        tk
    }

    #[test]
    fn only_passkeys_holding_the_top_key_are_asked() {
        let (mut state, _, prf) = fixture(VaultRef::private(1));
        assert_eq!(request(&state), Err(TopError::NoHolder));
        // Served empty: no top key either.
        let mut other = state.wrappers[0].clone();
        other.credential_id = "cred-b".into();
        other.prf_salt = "other".into();
        other.tk_wrapped_by_passkey = Some(String::new());
        state.wrappers.push(other);
        let tk = with_top_key(&mut state, &prf);
        assert_eq!(request(&state), Ok(("salt".into(), vec!["cred-a".into()])));
        assert_eq!(top_key(&state, "cred-a", &prf).unwrap(), tk);
        assert_eq!(top_key(&state, "cred-b", &prf).unwrap_err(), TopError::NotHolder);
        assert_eq!(top_key(&state, "cred-a", &[1u8; 32]).unwrap_err(), TopError::Crypto);
    }

    #[test]
    fn a_top_entry_created_here_opens_with_its_released_value() {
        let r = VaultRef::private(1);
        let (mut state, mk, prf) = fixture(r);
        let tk = with_top_key(&mut state, &prf);
        let opener = Opener::new(&mk, r, &state).unwrap();
        let draft = Draft {
            name: SecretString::new("Bank".into()),
            fields: [("username", "ada"), ("password", "pw"), ("url", ""), ("notes", "")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), SecretString::new(v.into())))
                .collect(),
        };
        let uid = "AAAAAAAAAAAAAAAAAAAAAA";
        let body = create_top_body(&mut OsRng, &opener, &state, &tk, uid, "login", &draft).unwrap();
        assert_eq!(body.tier, "top");
        let StorePayload::Top { meta, value } = body.payload else {
            panic!("top payload expected");
        };
        let row = ApiSecret {
            id: 3,
            uid: uid.into(),
            tier: "top".into(),
            payload: SecretPayload::Top { meta, has_value: true },
            created_at: None,
            updated_at: None,
            team: TeamSecretKeys::default(),
        };
        let released = TopValue {
            value,
            top_key_wrapped: None,
            top_key_sealed: None,
            key_version: None,
        };
        let key = top_key(&state, "cred-a", &prf).unwrap();
        let record = open(&opener, &state, &row, &key, &released).unwrap();
        assert_eq!(record.name.expose(), "Bank");
        assert_eq!(record.kind, "login");
        assert_eq!(record.fields["password"].expose(), "pw");
        // The value is under the TK, not the MK.
        assert_eq!(
            open(&opener, &state, &row, &mk, &released).unwrap_err(),
            TopError::Crypto
        );
        // Not without top entries enabled, and never for a team vault.
        state.top_enabled = false;
        assert!(create_top_body(&mut OsRng, &opener, &state, &tk, uid, "login", &draft).is_err());
    }

    #[test]
    fn an_entire_vault_member_needs_the_vault_top_key() {
        let r = VaultRef::team(4);
        let (mut state, mk, _) = fixture(r);
        assert!(shared(&state), "no team details: nothing to share");
        let mut team = team_details(&mk, "view");
        team.member.scope = "vault".into();
        team.member.vault_top_key_sealed = None;
        state.team = Some(team.clone());
        assert!(!shared(&state));
        team.member.vault_top_key_sealed = Some("sealed".into());
        state.team = Some(team.clone());
        assert!(shared(&state));
        team.member.scope = "selected".into();
        team.member.vault_top_key_sealed = None;
        state.team = Some(team);
        assert!(shared(&state));
    }
}
