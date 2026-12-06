//! Which server this build talks to, and how it identifies itself.

use url::Url;

pub const PRODUCTION_ORIGIN: &str = "https://murmurvault.com";
pub const STAGING_ORIGIN: &str = "https://staging.murmurvault.com";

/// The OS value for `X-App-Platform` and the token's `platform`.
pub const fn platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else {
        "windows"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// `https://host` without a trailing slash. Passkey rpId = its host.
    web_origin: Url,
    app_version: String,
}

impl Environment {
    /// Dev bundles (`….dev` identifier) talk to staging, every other build to
    /// production (plan Q18). The bundle identifier is part of the signed
    /// app, and the dev identifier's keychain group and associated domain
    /// are the staging ones, so the two always move together.
    pub fn for_identifier(identifier: &str, app_version: &str) -> Self {
        let origin = if identifier.ends_with(".dev") {
            STAGING_ORIGIN
        } else {
            PRODUCTION_ORIGIN
        };
        Self::new(Url::parse(origin).expect("static origin"), app_version)
    }

    /// Any `https` origin (debug overrides and tests). Paths, queries and
    /// credentials are rejected so the API base can't be smuggled elsewhere.
    pub fn with_origin(origin: &str, app_version: &str) -> Option<Self> {
        let url = Url::parse(origin).ok()?;
        let plain = url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(url.path(), "" | "/");
        let allowed_scheme = url.scheme() == "https" || (cfg!(test) && url.scheme() == "http");
        (plain && allowed_scheme && url.host_str().is_some()).then(|| Self::new(url, app_version))
    }

    fn new(mut web_origin: Url, app_version: &str) -> Self {
        web_origin.set_path("");
        Self {
            web_origin,
            app_version: app_version.to_string(),
        }
    }

    pub fn web_origin(&self) -> &Url {
        &self.web_origin
    }

    pub fn host(&self) -> &str {
        self.web_origin.host_str().unwrap_or_default()
    }

    /// Names this server's per-device slots (keychain account, wipe marker,
    /// cache file). Production and staging keep their host name (what the
    /// keychain entries of a shipped build are called); every other origin
    /// (debug overrides, tests) gets `origin-` + a hash of the full origin.
    /// The two formats can't meet: neither fixed name starts with
    /// `origin-`, and no host gets its name used verbatim, so no host can
    /// alias another origin's slot. Both are safe in file names on both OSes.
    pub fn slot(&self) -> String {
        for named in [PRODUCTION_ORIGIN, STAGING_ORIGIN] {
            if Url::parse(named).is_ok_and(|u| u == self.web_origin) {
                return self.host().to_string();
            }
        }
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(self.web_origin.as_str().as_bytes());
        let hex: String = digest[..10].iter().map(|b| format!("{b:02x}")).collect();
        format!("origin-{hex}")
    }

    /// `https://host/api/v1/{path}`.
    pub fn api_url(&self, path: &str) -> Url {
        let mut url = self.web_origin.clone();
        url.set_path(&format!("/api/v1/{}", path.trim_start_matches('/')));
        url
    }

    /// A page on the web app (e.g. `/app/authorize`, `/vaults/create`).
    pub fn web_url(&self, path: &str) -> Url {
        let mut url = self.web_origin.clone();
        url.set_path(path);
        url
    }

    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    pub fn is_staging(&self) -> bool {
        self.web_origin.as_str().trim_end_matches('/') == STAGING_ORIGIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_picks_server() {
        let dev = Environment::for_identifier("com.murmurvault.desktop.dev", "0.1.0");
        assert_eq!(dev.host(), "staging.murmurvault.com");
        assert!(dev.is_staging());
        let rel = Environment::for_identifier("com.murmurvault.desktop", "0.1.0");
        assert_eq!(rel.host(), "murmurvault.com");
        assert_eq!(rel.slot(), "murmurvault.com");
        assert_eq!(dev.slot(), "staging.murmurvault.com");
        let slot = |o: &str| Environment::with_origin(o, "1").unwrap().slot();
        assert_eq!(slot("https://murmurvault.com:443/"), "murmurvault.com");
        assert_eq!(slot("https://staging.murmurvault.com"), "staging.murmurvault.com");
        let ported = slot("https://murmurvault.test:8443");
        assert!(ported.starts_with("origin-") && ported.len() == 27, "{ported}");
        assert_ne!(ported, slot("https://murmurvault.test:8444"));
        // A host named like a hashed slot is hashed too, so it can't take
        // the slot of the origin that hash belongs to.
        assert_ne!(slot(&format!("https://{ported}")), ported);
        assert!(slot(&format!("https://{ported}")).starts_with("origin-"));
        // Production on another port is another server.
        assert!(slot("https://murmurvault.com:8443").starts_with("origin-"));
        // No ':' or '[' for Windows file names.
        for o in [
            "https://[::1]:8443",
            "https://127.0.0.1",
            "https://a_b.test",
            "https://murmurvault.test",
        ] {
            let s = slot(o);
            assert!(
                s.starts_with("origin-") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "{s}"
            );
        }
    }

    #[test]
    fn overrides_are_plain_origins() {
        assert!(Environment::with_origin("https://murmurvault.test", "1").is_some());
        assert!(Environment::with_origin("https://murmurvault.test/", "1").is_some());
        assert!(Environment::with_origin("https://murmurvault.test/x", "1").is_none());
        assert!(Environment::with_origin("https://u:p@murmurvault.test", "1").is_none());
        assert!(Environment::with_origin("ftp://murmurvault.test", "1").is_none());
        assert!(Environment::with_origin("https://a.test?x=1", "1").is_none());
    }
}
