//! Account session commands: browser sign-in, sign-out, status, language.
//! The device token stays in Rust (`murmurvault-client`); the webview gets
//! the session status and the signed-in account's profile only.

use std::sync::Arc;

use murmurvault_client::loopback::Pages;
use murmurvault_client::session::{Status, WipeMarker};
use murmurvault_client::{token_store, ApiClient, ApiError, Environment, Session};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

/// Event carrying the new [`Status`] after every change.
pub const SESSION_EVENT: &str = "session-changed";

/// Languages the app ships (plan Q17); the web supports the same set.
pub const LOCALES: [&str; 3] = ["en", "pl", "de"];

pub struct Account {
    pub session: Arc<Session>,
    /// Names this device's files for this server and credential backend
    /// (wipe marker; the cache in a later PR): the server slot, plus a
    /// suffix for a debug build on the login keychain, so builds with
    /// different keychains never share a pending wipe.
    pub local_slot: String,
}

/// What a failed command returns to the webview: a stable code, the HTTP
/// status, and the server's localized message for display (never logged).
#[derive(Debug, Serialize)]
pub struct CommandError {
    pub code: &'static str,
    pub status: u16,
    pub message: Option<String>,
}

impl From<ApiError> for CommandError {
    fn from(e: ApiError) -> Self {
        Self {
            code: e.code.as_str(),
            status: e.status,
            message: e.server_message().map(str::to_string),
        }
    }
}

impl From<murmurvault_client::ErrorCode> for CommandError {
    fn from(code: murmurvault_client::ErrorCode) -> Self {
        ApiError::new(code).into()
    }
}

/// The server this build talks to: staging for `.dev` bundles, production
/// otherwise. Debug builds may point elsewhere with
/// `MURMURVAULT_WEB_ORIGIN=https://…` (e.g. a local web checkout).
fn environment<R: Runtime>(app: &AppHandle<R>) -> Environment {
    let version = app.package_info().version.to_string();
    #[cfg(debug_assertions)]
    if let Some(env) = std::env::var("MURMURVAULT_WEB_ORIGIN")
        .ok()
        .and_then(|o| Environment::with_origin(&o, &version))
    {
        return env;
    }
    Environment::for_identifier(&app.config().identifier, &version)
}

/// Build the session at startup: token from the OS store, finish any
/// interrupted wipe, refresh the profile in the background.
pub fn init<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    murmurvault_client::http::install_default_crypto_provider();
    let env = environment(app);
    // Windows: an MSIX package's AppData is virtualized (private to the
    // package) while Credential Manager is not, so a packaged and an
    // unpackaged build of the same identifier would share a token but not
    // its wipe marker or instance lock. The unpackaged one gets its own
    // credential too, so each build's files and token belong together.
    let server_slot = if crate::native::runs_unpackaged() {
        format!("{}.unpackaged", env.slot())
    } else {
        env.slot()
    };
    let store = token_store::os_store(&app.config().identifier, &server_slot);
    let local_slot = match store.backend() {
        "legacy-keychain" => format!("{server_slot}.login-keychain"),
        _ => server_slot,
    };
    let data_dir = app
        .path()
        // Local, not roaming (Windows): the token is per machine, so its
        // wipe marker must be too; a roaming or redirected AppData would
        // let another PC finish (and clear) this PC's pending wipe.
        .app_local_data_dir()
        .map_err(|_| CommandError::from(murmurvault_client::ErrorCode::Wipe))?;
    let marker = WipeMarker::new(data_dir.join(format!("wipe-pending@{local_slot}")))
        // The installation's own record of its token: a token the OS store
        // kept through an app reset or reinstall is wiped, not restored.
        .with_token_record(data_dir.join(format!("token-record@{local_slot}")))
        .with_revoke_flag(data_dir.join(format!("revoke-pending@{local_slot}")))
        // A freeze or a refused version outlives a restart (offline too).
        .with_restrictions(
            data_dir.join(format!("frozen@{local_slot}")),
            data_dir.join(format!("upgrade-required@{local_slot}")),
        );
    let api = Arc::new(ApiClient::new(env)?);
    let session = Arc::new(Session::new(api, store, marker));

    let handle = app.clone();
    session.set_on_change(move |status| {
        let _ = handle.emit(SESSION_EVENT, status);
        crate::unlock::on_session_change(&handle, status);
        crate::settings::on_session_change(&handle, status);
    });
    #[cfg(feature = "probe")]
    if std::env::var_os("MURMURVAULT_PROBE_TOKEN_STORE").is_some() {
        crate::probe_log::append("token_store", &probe_token_store(&app.config().identifier));
    }
    app.manage(Account { session, local_slot });
    Ok(())
}

/// Second half of start-up, after every wiper is registered
/// ([`crate::vaults::init`]): load the token, finish a pending wipe, and
/// refresh the profile when signed in.
pub fn boot<R: Runtime>(app: &AppHandle<R>) {
    let session = app.state::<Account>().session.clone();
    let status = session.boot();
    crate::probe_log::append(
        "session_boot",
        &serde_json::json!({ "state": status.state, "server": status.server }),
    );
    if status.state == murmurvault_client::session::State::SignedIn {
        tauri::async_runtime::spawn(async move {
            let _ = session.refresh_me().await;
        });
    }
}

/// Probe builds: a save/load/delete round trip through the real OS store
/// under a throwaway account (checks the keychain entitlement in a signed
/// build). Logs codes only.
#[cfg(feature = "probe")]
fn probe_token_store(identifier: &str) -> serde_json::Value {
    let store = token_store::os_store(identifier, "probe.invalid");
    let step = |r: Result<(), ApiError>| r.map(|_| "ok").unwrap_or_else(|e| e.code.as_str());
    let save = step(store.save("mvt_probe"));
    let load = match store.load() {
        Ok(Some(t)) if t.as_str() == "mvt_probe" => "ok",
        Ok(_) => "MISMATCH",
        Err(e) => e.code.as_str(),
    };
    let delete = step(store.delete());
    let gone = matches!(store.load(), Ok(None));
    serde_json::json!({ "backend": store.backend(), "save": save, "load": load, "delete": delete, "gone": gone })
}

#[tauri::command]
pub fn session_status(account: State<'_, Account>) -> Status {
    account.session.status()
}

/// Opens the default browser on the web's sign-in + consent page and waits
/// for the loopback callback (up to 10 minutes). Calling it again restarts
/// the attempt.
#[tauri::command]
pub async fn sign_in<R: Runtime>(
    app: AppHandle<R>,
    account: State<'_, Account>,
    pages: Option<SignInPages>,
) -> Result<Status, CommandError> {
    let session = account.session.clone();
    let pages = pages.map(Pages::from).unwrap_or_default();
    let name = crate::native::device_name();
    let status = session.sign_in(pages, &name, crate::native::open_url).await?;
    if status.state == murmurvault_client::session::State::SignedIn {
        crate::vaults::refresh_in_background(&app);
    }
    Ok(status)
}

#[tauri::command]
pub fn sign_in_cancel(account: State<'_, Account>) {
    account.session.cancel_sign_in();
}

#[tauri::command]
pub async fn sign_out(account: State<'_, Account>) -> Result<Status, CommandError> {
    let session = account.session.clone();
    Ok(session.sign_out().await)
}

#[tauri::command]
pub async fn session_refresh(account: State<'_, Account>) -> Result<Status, CommandError> {
    let session = account.session.clone();
    session.refresh_me().await?;
    Ok(session.status())
}

/// The UI language, sent as `Accept-Language` so server messages and the
/// server's emails follow it.
#[tauri::command]
pub fn set_locale(account: State<'_, Account>, locale: String) -> Result<(), CommandError> {
    if !LOCALES.contains(&locale.as_str()) {
        return Err(murmurvault_client::ErrorCode::Validation.into());
    }
    account.session.api().set_locale(&locale);
    Ok(())
}

/// Pages of this build's own server the app links to ("Manage on web",
/// account deletion, create a vault). A fixed set: the webview can't open
/// arbitrary routes (e.g. `/app/authorize` with its own parameters) in the
/// signed-in system browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(tag = "page", rename_all = "camelCase")]
pub enum WebPage {
    Home,
    VaultsCreate,
    Vault { id: u64 },
    VaultSettings { id: u64 },
    TeamVaultsCreate,
    TeamVault { id: u64 },
    TeamVaultSettings { id: u64 },
    TeamVaultAccess { id: u64 },
    Settings,
    SettingsAuthentication,
    SecurityActivity,
    AccountDeletion,
    Privacy,
}

impl WebPage {
    fn path(self) -> String {
        match self {
            Self::Home => "/".into(),
            Self::VaultsCreate => "/vaults/create".into(),
            Self::Vault { id } => format!("/vaults/{id}"),
            Self::VaultSettings { id } => format!("/vaults/{id}/settings"),
            Self::TeamVaultsCreate => "/team-vaults/create".into(),
            Self::TeamVault { id } => format!("/team-vaults/{id}"),
            Self::TeamVaultSettings { id } => format!("/team-vaults/{id}/settings"),
            Self::TeamVaultAccess { id } => format!("/team-vaults/{id}/access"),
            Self::Settings => "/settings/profile".into(),
            Self::SettingsAuthentication => "/settings/authentication".into(),
            Self::SecurityActivity => "/settings/security-activity".into(),
            Self::AccountDeletion => "/account/deletion".into(),
            Self::Privacy => "/privacy".into(),
        }
    }

    pub fn url(self, env: &Environment) -> url::Url {
        env.web_url(&self.path())
    }
}

#[tauri::command]
pub fn open_web(account: State<'_, Account>, page: WebPage) -> Result<(), CommandError> {
    let url = page.url(account.session.api().env());
    crate::native::open_url(&url).map_err(|_| murmurvault_client::ErrorCode::AuthBrowser.into())
}

/// Localized texts for the browser page after the redirect (from the UI's
/// dictionary).
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInPages {
    lang: String,
    success_title: String,
    success_body: String,
    denied_title: String,
    denied_body: String,
    invalid_title: String,
    invalid_body: String,
}

impl From<SignInPages> for Pages {
    fn from(p: SignInPages) -> Self {
        let cap = |s: String| s.chars().take(300).collect::<String>();
        Pages {
            lang: if LOCALES.contains(&p.lang.as_str()) {
                p.lang
            } else {
                "en".into()
            },
            success_title: cap(p.success_title),
            success_body: cap(p.success_body),
            denied_title: cap(p.denied_title),
            denied_body: cap(p.denied_body),
            invalid_title: cap(p.invalid_title),
            invalid_body: cap(p.invalid_body),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_pages_are_fixed_routes_on_this_server() {
        let env = Environment::for_identifier("com.murmurvault.desktop.dev", "0.1.0");
        assert_eq!(
            WebPage::VaultsCreate.url(&env).as_str(),
            "https://staging.murmurvault.com/vaults/create"
        );
        assert_eq!(
            WebPage::TeamVaultAccess { id: 7 }.url(&env).as_str(),
            "https://staging.murmurvault.com/team-vaults/7/access"
        );
        let page: WebPage = serde_json::from_value(serde_json::json!({"page": "vaultSettings", "id": 3})).unwrap();
        assert_eq!(page, WebPage::VaultSettings { id: 3 });
        assert!(serde_json::from_value::<WebPage>(serde_json::json!({"page": "appAuthorize"})).is_err());
        assert!(serde_json::from_value::<WebPage>(serde_json::json!("/app/authorize")).is_err());
    }
}
