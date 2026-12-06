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
