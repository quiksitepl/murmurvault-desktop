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
    /// cache file): the host, plus `_port` for a non-default port, so two
    /// services on one host never share a token. Production and staging keep
    /// their plain host names. Safe in file names on both OSes.
    pub fn slot(&self) -> String {
        match self.web_origin.port() {
            Some(port) => format!("{}_{port}", self.host()),
            None => self.host().to_string(),
        }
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
        let local = Environment::with_origin("https://murmurvault.test:8443", "1").unwrap();
        assert_eq!(local.slot(), "murmurvault.test_8443");
        assert_eq!(
            Environment::with_origin("https://murmurvault.test:443", "1")
                .unwrap()
                .slot(),
            "murmurvault.test"
        );
        assert_eq!(
            rel.api_url("vaults/3/sync").as_str(),
            "https://murmurvault.com/api/v1/vaults/3/sync"
        );
        assert_eq!(
            rel.web_url("/app/authorize").as_str(),
            "https://murmurvault.com/app/authorize"
        );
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
