//! Mirrors of the `/api/v1` resources the client reads. Field names are
//! byte-identical to the server (snake_case; web structures embedded
//! camelCase). The server pins these with exact-shape Pest tests.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// MeResource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub id: u64,
    pub name: String,
    pub email: String,
    pub locale: Option<String>,
    pub has_passkeys: bool,
    /// Server capabilities (additive; absent on older servers).
    #[serde(default)]
    pub features: Vec<String>,
}

/// SecurityEventResource: one row of the account's activity trail. Labels
/// are the client's job; `event` is a stable machine name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: u64,
    pub event: String,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub meta: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// A page of `security-activity` (Laravel's paginator, 20 per page).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ActivityPage {
    pub data: Vec<SecurityEvent>,
    pub meta: PageMeta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct PageMeta {
    pub current_page: u32,
    pub last_page: u32,
}

/// MobileDeviceResource (desktop tokens use the same resource).
#[derive(Debug, Clone, Deserialize)]
pub struct Device {
    pub id: u64,
    pub name: String,
    pub platform: Option<String>,
}

/// IssuedDeviceTokenResource. The only response carrying a plaintext token.
#[derive(Deserialize)]
pub struct IssuedToken {
    pub token: Zeroizing<String>,
    pub token_type: String,
    pub device: Device,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token_type", &self.token_type)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

/// IssueTokenRequest body.
#[derive(Serialize)]
pub(crate) struct IssueTokenBody<'a> {
    pub code: &'a str,
    pub code_verifier: &'a str,
    pub device_name: &'a str,
    pub platform: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn me_tolerates_missing_features() {
        let me: Me =
            serde_json::from_str(r#"{"id":1,"name":"A","email":"a@example.com","locale":null,"has_passkeys":true}"#)
                .unwrap();
        assert!(me.features.is_empty());
    }

    #[test]
    fn issued_token_debug_hides_token() {
        let t: IssuedToken = serde_json::from_str(
            r#"{"token":"mvt_secret","token_type":"Bearer","device":{"id":3,"name":"Mac","platform":"macos","created_at":null,"last_used_at":null}}"#,
        )
        .unwrap();
        assert!(!format!("{t:?}").contains("mvt_secret"));
        assert_eq!(t.token.as_str(), "mvt_secret");
    }
}

/// A vault-like id pair. Private and team vault ids are not assumed
/// distinct, so every vault is addressed by kind + id (mobile `VaultRef`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VaultRef {
    pub kind: VaultKind,
    pub id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultKind {
    Private,
    Team,
}

impl VaultRef {
    pub fn private(id: u64) -> Self {
        Self {
            kind: VaultKind::Private,
            id,
        }
    }
    pub fn team(id: u64) -> Self {
        Self {
            kind: VaultKind::Team,
            id,
        }
    }
}

/// KDF parameters as the web stores them per vault. The server validates
/// them with Laravel's `integer` rule, which also passes numeric strings,
/// and stores the array as sent: accept both shapes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParamsDto {
    pub algo: String,
    #[serde(deserialize_with = "lenient_u64")]
    pub ops: u64,
    #[serde(deserialize_with = "lenient_u64")]
    pub mem: u64,
    #[serde(deserialize_with = "lenient_u32")]
    pub alg: u32,
}

/// A JSON number, or a string of ASCII digits.
fn lenient_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum N {
        Num(u64),
        Str(String),
    }
    match N::deserialize(d)? {
        N::Num(n) => Ok(n),
        N::Str(s) if !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(serde::de::Error::custom)
        }
        N::Str(_) => Err(serde::de::Error::custom("not an integer")),
    }
}

fn lenient_u32<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    u32::try_from(lenient_u64(d)?).map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfDto {
    pub salt: String,
    pub params: KdfParamsDto,
}

/// BuildVaultClientState wrapper entry (camelCase, web shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyWrapper {
    pub id: u64,
    pub credential_id: String,
    pub name: String,
    pub prf_salt: String,
    pub mk_wrapped_by_passkey: String,
    /// Private: the TK wrapped by this passkey. Team: the member's top seed.
    pub tk_wrapped_by_passkey: Option<String>,
    pub has_top_key: bool,
}

/// BuildVaultClientState / BuildTeamVaultClientState: what an unlock needs.
/// Ciphertext and public values only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultState {
    pub id: u64,
    /// `"team"` for a team vault; absent for a Private one.
    #[serde(default)]
    pub kind: Option<String>,
    pub name: Option<String>,
    pub position: i64,
    pub top_enabled: bool,
    pub top_secrets_total: u64,
    pub auto_lock_minutes: u32,
    pub top_window_seconds: u32,
    pub top_window_expires_at: Option<String>,
    pub mk_wrapped_by_passphrase: String,
    pub verifier: String,
    pub kdf: KdfDto,
    pub wrappers: Vec<PasskeyWrapper>,
    #[serde(default)]
    pub team: Option<TeamDetails>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamDetails {
    pub key_version: u64,
    pub rekey_required: bool,
    pub owner_name: String,
    pub member: TeamMember,
    pub can: TeamCan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMember {
    pub id: u64,
    pub role: String,
    pub scope: String,
    pub permission: String,
    pub status: String,
    pub identity_seed_wrapped: Option<String>,
    pub box_public_key: Option<String>,
    pub sign_public_key: Option<String>,
    pub top_public_key: Option<String>,
    pub top_public_key_signature: Option<String>,
    pub vault_key_sealed: Option<String>,
    pub vault_top_key_sealed: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCan {
    pub create: bool,
    pub edit: bool,
    pub delete: bool,
    pub manage_access: bool,
}

/// VaultResource (Private).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiVault {
    pub id: u64,
    pub name: Option<String>,
    pub display_name: String,
    pub position: i64,
    pub secrets_total: u64,
    pub state: VaultState,
}

/// TeamVaultResource: one membership as the signed-in member sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiTeamVault {
    pub id: u64,
    pub name: Option<String>,
    pub display_name: String,
    pub owner_name: String,
    pub role: String,
    pub scope: String,
    pub permission: String,
    /// `pending` memberships never unlock (owner has not confirmed yet).
    pub status: String,
    pub position: i64,
    pub secrets_total: u64,
    pub state: VaultState,
}

/// `{ct, nonce}` base64url ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherDto {
    pub ct: String,
    pub nonce: String,
}

/// A secret row's payload: soft = one cipher; top = meta only (the value
/// is released by the reveal ceremony).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SecretPayload {
    Top {
        meta: CipherDto,
        #[serde(rename = "hasValue", default)]
        has_value: bool,
    },
    Soft(CipherDto),
}

/// `POST …/reveal/verify`: the reveal window opened for this device token.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RevealWindow {
    pub window_expires_at: String,
}

/// `POST …/secrets/{secret}/reveal`: a top entry's value, still sealed
/// (TopSecretValueResource; a team vault's TeamTopSecretValueResource adds
/// the member's way to the value key).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TopValue {
    pub value: CipherDto,
    #[serde(default)]
    pub top_key_wrapped: Option<String>,
    #[serde(default)]
    pub top_key_sealed: Option<String>,
    #[serde(default)]
    pub key_version: Option<u64>,
}

/// BuildSecretClientPayload (+ BuildTeamSecretClientPayload's key fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiSecret {
    pub id: u64,
    pub uid: String,
    pub tier: String,
    pub payload: SecretPayload,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    /// Team only: this member's way to the entry's data key (all empty in
    /// a Private vault).
    #[serde(flatten, default)]
    pub team: TeamSecretKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamSecretKeys {
    pub key_version: Option<u64>,
    pub key_wrapped: Option<String>,
    pub key_sealed: Option<String>,
    #[serde(default)]
    pub grantees: Vec<Grantee>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grantee {
    pub member_id: u64,
    pub box_public_key: String,
}

/// VaultSyncResource / TeamVaultSyncResource.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultSync<V> {
    #[serde(alias = "team_vault")]
    pub vault: V,
    pub secrets: Vec<ApiSecret>,
    pub live_ids: Vec<u64>,
    /// Send back verbatim as `since`; null for an empty vault.
    pub cursor: Option<String>,
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    pub(crate) fn state_json(id: u64, team: bool) -> serde_json::Value {
        let mut s = serde_json::json!({
            "id": id, "name": "Work", "position": 0, "topEnabled": true, "topSecretsTotal": 1,
            "autoLockMinutes": 10, "topWindowSeconds": 180, "topWindowExpiresAt": null,
            "mkWrappedByPassphrase": "w", "verifier": "v",
            "kdf": {"salt": "s", "params": {"algo": "argon2id13", "ops": 3, "mem": 268435456, "alg": 2}},
            "wrappers": [{"id": 1, "credentialId": "c", "name": "Mac", "prfSalt": "p", "mkWrappedByPasskey": "m", "tkWrappedByPasskey": null, "hasTopKey": false}]
        });
        if team {
            s["kind"] = "team".into();
            s["team"] = serde_json::json!({
                "keyVersion": 2, "rekeyRequired": false, "ownerName": "Owner",
                "member": {"id": 5, "role": "member", "scope": "vault", "permission": "edit", "status": "active",
                  "identitySeedWrapped": "i", "boxPublicKey": "b", "signPublicKey": "g", "topPublicKey": null,
                  "topPublicKeySignature": null, "vaultKeySealed": "k", "vaultTopKeySealed": null},
                "can": {"create": true, "edit": true, "delete": true, "manageAccess": false}
            });
        }
        s
    }

    #[test]
    fn parses_web_shapes() {
        let v: ApiVault = serde_json::from_value(serde_json::json!({
            "id": 3, "name": null, "display_name": "Vault 3", "position": 1, "secrets_total": 2,
            "state": state_json(3, false)
        }))
        .unwrap();
        assert_eq!(v.state.kdf.params.mem, 268_435_456);
        assert!(v.state.team.is_none());

        let t: ApiTeamVault = serde_json::from_value(serde_json::json!({
            "id": 3, "name": "Shared", "display_name": "Shared", "owner_name": "Owner", "role": "member",
            "scope": "vault", "permission": "edit", "status": "active", "position": 0, "secrets_total": 1,
            "state": state_json(3, true)
        }))
        .unwrap();
        assert_eq!(t.state.team.unwrap().member.id, 5);

        let soft: ApiSecret = serde_json::from_value(serde_json::json!({
            "id": 1, "uid": "u", "tier": "soft", "payload": {"ct": "c", "nonce": "n"},
            "createdAt": null, "updatedAt": "2026-01-01T00:00:00+00:00"
        }))
        .unwrap();
        assert!(matches!(soft.payload, SecretPayload::Soft(_)));
        assert_eq!(soft.team, TeamSecretKeys::default());

        let top: ApiSecret = serde_json::from_value(serde_json::json!({
            "id": 2, "uid": "u2", "tier": "top", "payload": {"meta": {"ct": "c", "nonce": "n"}, "hasValue": true},
            "createdAt": null, "updatedAt": null,
            "keyVersion": 2, "keyWrapped": "kw", "keySealed": null, "grantees": []
        }))
        .unwrap();
        assert!(matches!(top.payload, SecretPayload::Top { has_value: true, .. }));
        assert_eq!(top.team.key_wrapped.as_deref(), Some("kw"));

        let sync: VaultSync<ApiTeamVault> = serde_json::from_value(serde_json::json!({
            "team_vault": {
                "id": 3, "name": "Shared", "display_name": "Shared", "owner_name": "Owner", "role": "member",
                "scope": "vault", "permission": "edit", "status": "active", "position": 0, "secrets_total": 0,
                "state": state_json(3, true)
            },
            "secrets": [], "live_ids": [], "cursor": null
        }))
        .unwrap();
        assert!(sync.cursor.is_none());
    }

    #[test]
    fn kdf_numbers_may_arrive_as_strings() {
        let p: KdfParamsDto =
            serde_json::from_str(r#"{"algo":"argon2id13","ops":"3","mem":"268435456","alg":2}"#).unwrap();
        assert_eq!((p.ops, p.mem, p.alg), (3, 268_435_456, 2));
        assert!(serde_json::from_str::<KdfParamsDto>(r#"{"algo":"a","ops":"3x","mem":1,"alg":2}"#).is_err());
        assert!(serde_json::from_str::<KdfParamsDto>(r#"{"algo":"a","ops":-1,"mem":1,"alg":2}"#).is_err());
    }

    #[test]
    fn a_top_payload_with_a_value_is_never_read_as_soft() {
        // A server bug that leaked `value` into a sync row must not turn the
        // row into something else: it still parses as Top (meta only).
        let top: SecretPayload = serde_json::from_value(serde_json::json!({
            "meta": {"ct": "c", "nonce": "n"}, "value": {"ct": "x", "nonce": "y"}
        }))
        .unwrap();
        assert!(matches!(top, SecretPayload::Top { .. }));
    }
}
