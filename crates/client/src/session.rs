//! The device session: one Sanctum token per device, in the OS store,
//! mirrored in the API client for request headers. Mirrors the mobile app's
//! `session.ts`:
//!
//! * signed-in state survives offline launches; `GET me` refreshes it when
//!   the server is reachable;
//! * 401 on an authenticated call ends the session and wipes every piece of
//!   account data on this device (token revoked on the web, password
//!   changed);
//! * 423 `account_pending_deletion` freezes the UI with a link to the web;
//! * 426 `upgrade_required` blocks the UI until the app is updated;
//! * a wipe writes a marker first and removes it only after every wiper
//!   succeeded, so a wipe that dies half-way is finished on the next launch;
//! * every wipe bumps an epoch: work started before it (a sync in flight)
//!   checks the epoch before writing and drops its result.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::error::{ApiError, ErrorCode, Result};
use crate::http::ApiClient;
use crate::loopback::{Callback, Listener, Pages};
use crate::token_store::TokenStore;
use crate::types::{IssueTokenBody, IssuedToken, Me};
use crate::{env, pkce};

/// How long the app waits for the browser to come back. The person may
/// have to sign in on the web first (password, 2FA, passkey).
pub const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    SignedOut,
    SignedIn,
}

/// Why the last session ended, for a one-line notice on the sign-in screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SignedOutReason {
    /// The server answered 401: the token was revoked or deleted.
    Revoked,
    /// Explicit sign-out while the server could not be reached: the token
    /// may still be live; the person should revoke the device on the web.
    RemoteRevokeFailed,
}

/// What the UI sees. Never contains the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: State,
    pub me: Option<Me>,
    /// 423: the account is scheduled for deletion on the web (ISO date).
    pub frozen_until: Option<String>,
    /// 426: this version is below the server minimum.
    pub upgrade_required: bool,
    pub signed_out_reason: Option<SignedOutReason>,
    /// The server host this build talks to.
    pub server: String,
    pub signing_in: bool,
}

type Wiper = Box<dyn Fn() -> std::result::Result<(), ()> + Send + Sync>;
type Listener_ = Box<dyn Fn(&Status) + Send + Sync>;

/// Device-scoped marker file (outside every wiped store).
pub struct WipeMarker(PathBuf);

impl WipeMarker {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }
    fn set(&self) -> std::io::Result<()> {
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&self.0, b"1")
    }
    fn clear(&self) -> std::io::Result<()> {
        match std::fs::remove_file(&self.0) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
    fn is_set(&self) -> bool {
        self.0.exists()
    }
}

pub struct Session {
    api: Arc<ApiClient>,
    store: Box<dyn TokenStore>,
    marker: WipeMarker,
    wipers: Mutex<Vec<(&'static str, Wiper)>>,
    status: Mutex<Status>,
    on_change: Mutex<Option<Listener_>>,
    epoch: AtomicU64,
    /// Cancels the running sign-in attempt; `attempt` identifies the
    /// current one so a superseded attempt can't commit its token.
    sign_in: Mutex<Option<(u64, oneshot::Sender<()>)>>,
    attempt: AtomicU64,
    /// Serialises session endings (401 storms, sign-out during a 401).
    ending: tokio::sync::Mutex<()>,
}

impl Session {
    pub fn new(api: Arc<ApiClient>, store: Box<dyn TokenStore>, marker: WipeMarker) -> Self {
        let server = api.env().host().to_string();
        Self {
            api,
            store,
            marker,
            wipers: Mutex::new(Vec::new()),
            status: Mutex::new(Status {
                state: State::SignedOut,
                me: None,
                frozen_until: None,
                upgrade_required: false,
                signed_out_reason: None,
                server,
                signing_in: false,
            }),
            on_change: Mutex::new(None),
            epoch: AtomicU64::new(0),
            sign_in: Mutex::new(None),
            attempt: AtomicU64::new(0),
            ending: tokio::sync::Mutex::new(()),
        }
    }

    pub fn api(&self) -> &Arc<ApiClient> {
        &self.api
    }

    /// Called with the new status after every change (the shell emits it to
    /// the webview).
    pub fn set_on_change(&self, f: impl Fn(&Status) + Send + Sync + 'static) {
        if let Ok(mut slot) = self.on_change.lock() {
            *slot = Some(Box::new(f));
        }
    }

    /// Register account data to delete on sign-out / 401 (the token itself
    /// is always deleted first). Later layers add the cache and the
    /// quick-unlock wraps.
    pub fn add_wiper(
        &self,
        name: &'static str,
        wiper: impl Fn() -> std::result::Result<(), ()> + Send + Sync + 'static,
    ) {
        if let Ok(mut w) = self.wipers.lock() {
            w.push((name, Box::new(wiper)));
        }
    }

    /// Increments on every wipe. Capture it before slow work, compare before
    /// writing the result.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> Status {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }

    pub fn is_signed_in(&self) -> bool {
        self.status().state == State::SignedIn
    }

    fn update(&self, f: impl FnOnce(&mut Status)) {
        let snapshot = {
            let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
            let before = s.clone();
            f(&mut s);
            (*s != before).then(|| s.clone())
        };
        if let Some(status) = snapshot {
            if let Ok(cb) = self.on_change.lock() {
                if let Some(cb) = cb.as_ref() {
                    cb(&status);
                }
            }
        }
    }

    /// Launch: finish an interrupted wipe, then load the token. Offline
    /// launches stay signed in; call [`Session::refresh_me`] afterwards.
    pub fn boot(&self) -> Status {
        if self.marker.is_set() {
            let _ = self.wipe_local();
        }
        let token = if self.marker.is_set() {
            None
        } else {
            match self.store.load() {
                Ok(t) => t,
                Err(_) => {
                    // Keychain unreadable: start signed out rather than hang.
                    let _ = self.wipe_local();
                    None
                }
            }
        };
        let signed_in = token.is_some();
        self.api.set_token(token);
        self.update(|s| {
            s.state = if signed_in { State::SignedIn } else { State::SignedOut };
        });
        self.status()
    }

    /// Run an authenticated call and apply the session rules to its error.
    pub async fn guard<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(e) = &result {
            self.on_error(e).await;
        }
        result
    }

    async fn on_error(&self, e: &ApiError) {
        match e.code {
            // Status 0 means "no token in the client": nothing to revoke.
            ErrorCode::Unauthenticated if e.status == 401 => {
                if self.is_signed_in() {
                    self.end_session(Some(SignedOutReason::Revoked)).await;
                }
            }
            ErrorCode::AccountPendingDeletion => {
                let until = e.deletion_scheduled_at().map(str::to_string).unwrap_or_default();
                self.update(|s| s.frozen_until = Some(until));
            }
            ErrorCode::UpgradeRequired => self.update(|s| s.upgrade_required = true),
            _ => {}
        }
    }

    pub async fn refresh_me(&self) -> Result<Me> {
        if !self.api.has_token() {
            return Err(ApiError::new(ErrorCode::SignedOut));
        }
        let epoch = self.epoch();
        let me: Me = self.guard(self.api.get_data("me", &[]).await).await?;
        if self.epoch() == epoch {
            let m = me.clone();
            self.update(|s| {
                s.me = Some(m);
                s.frozen_until = None;
            });
        }
        Ok(me)
    }

    /// Browser sign-in (plan Q13). `open` launches the default browser on
    /// the authorize URL. Starting a new attempt cancels the previous one.
    pub async fn sign_in(
        &self,
        pages: Pages,
        device_name: &str,
        open: impl FnOnce(&url::Url) -> std::result::Result<(), ()>,
    ) -> Result<Status> {
        if self.is_signed_in() {
            return Ok(self.status());
        }
        let id = self.attempt.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel_tx, cancel_rx) = oneshot::channel();
        if let Ok(mut slot) = self.sign_in.lock() {
            if let Some((_, previous)) = slot.replace((id, cancel_tx)) {
                let _ = previous.send(());
            }
        }
        self.update(|s| {
            s.signing_in = true;
            s.signed_out_reason = None;
        });
        let result = self.run_sign_in(id, pages, device_name, open, cancel_rx).await;
        if self.finish_attempt(id) {
            self.update(|s| s.signing_in = false);
        }
        result.map(|_| self.status())
    }

    /// Cancel a running sign-in (the person closed the dialog).
    pub fn cancel_sign_in(&self) {
        if let Ok(mut slot) = self.sign_in.lock() {
            if let Some((_, tx)) = slot.take() {
                let _ = tx.send(());
            }
        }
        self.update(|s| s.signing_in = false);
    }

    /// True when `id` was still the current attempt (and clears it).
    fn finish_attempt(&self, id: u64) -> bool {
        let Ok(mut slot) = self.sign_in.lock() else {
            return false;
        };
        if slot.as_ref().is_some_and(|(current, _)| *current == id) {
            *slot = None;
            true
        } else {
            false
        }
    }

    fn is_current_attempt(&self, id: u64) -> bool {
        self.sign_in
            .lock()
            .map(|s| s.as_ref().is_some_and(|(current, _)| *current == id))
            .unwrap_or(false)
    }

    async fn run_sign_in(
        &self,
        id: u64,
        pages: Pages,
        device_name: &str,
        open: impl FnOnce(&url::Url) -> std::result::Result<(), ()>,
        cancel: oneshot::Receiver<()>,
    ) -> Result<Status> {
        let listener = Listener::bind().await?;
        let verifier = pkce::new_verifier();
        let state = pkce::new_state();
        let mut url = self.api.env().web_url("/app/authorize");
        url.query_pairs_mut()
            .append_pair("code_challenge", &pkce::challenge_for(&verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("client", "desktop")
            .append_pair("port", &listener.port().to_string());
        open(&url).map_err(|_| ApiError::new(ErrorCode::AuthBrowser))?;

        let callback = tokio::select! {
            cb = tokio::time::timeout(SIGN_IN_TIMEOUT, listener.wait(state, pages)) => {
                cb.map_err(|_| ApiError::new(ErrorCode::AuthTimeout))?
            }
            _ = cancel => return Err(ApiError::new(ErrorCode::AuthCancelled)),
        };
        let code: Zeroizing<String> = match callback {
            Callback::Code(code) => code,
            Callback::Denied => return Err(ApiError::new(ErrorCode::AuthDenied)),
            Callback::Failed => return Err(ApiError::new(ErrorCode::AuthBrowser)),
        };
        if !self.is_current_attempt(id) {
            return Err(ApiError::new(ErrorCode::AuthCancelled));
        }

        let issued: IssuedToken = self
            .api
            .post_anonymous_data(
                "auth/token",
                &IssueTokenBody {
                    code: &code,
                    code_verifier: &verifier,
                    device_name,
                    platform: env::platform(),
                },
            )
            .await?;
        // Commit under the attempt lock: a cancel or sign-out that starts
        // now waits for it (and then sees the token), one that ran first has
        // already cleared the slot and this attempt drops its token.
        let committed = {
            let slot = self.sign_in.lock().unwrap_or_else(|p| p.into_inner());
            if !slot.as_ref().is_some_and(|(current, _)| *current == id) {
                Err(ErrorCode::AuthCancelled)
            } else if self.store.save(&issued.token).is_err() {
                Err(ErrorCode::TokenStore)
            } else {
                // A completed sign-in supersedes a half-finished wipe.
                let _ = self.marker.clear();
                self.api.set_token(Some(issued.token.clone()));
                Ok(())
            }
        };
        if let Err(code) = committed {
            // The fresh token is orphaned on the server (it would show in
            // Settings → Devices); revoke it best effort.
            self.revoke_orphan(&issued.token).await;
            return Err(ApiError::new(code));
        }
        self.update(|s| {
            s.state = State::SignedIn;
            s.me = None;
            s.frozen_until = None;
            s.upgrade_required = false;
            s.signed_out_reason = None;
        });
        let _ = self.refresh_me().await;
        Ok(self.status())
    }

    async fn revoke_orphan(&self, token: &Zeroizing<String>) {
        let api = match ApiClient::new(self.api.env().clone()) {
            Ok(api) => api,
            Err(_) => return,
        };
        api.set_token(Some(token.clone()));
        let _ = api.send_empty(http::Method::DELETE, "auth/token").await;
    }

    /// Revoke this device's token on the server, then clear every piece of
    /// local account data. Local data goes even when the server can't be
    /// reached; the status then says so.
    pub async fn sign_out(&self) -> Status {
        self.cancel_sign_in();
        let mut reason = None;
        if self.api.has_token() {
            if let Err(e) = self.api.send_empty(http::Method::DELETE, "auth/token").await {
                // 401: already dead, which is what we wanted.
                if e.status != 401 {
                    reason = Some(SignedOutReason::RemoteRevokeFailed);
                }
            }
        }
        self.end_session(reason).await;
        self.status()
    }

    async fn end_session(&self, reason: Option<SignedOutReason>) {
        let _guard = self.ending.lock().await;
        self.api.set_token(None);
        let _ = self.wipe_local();
        self.update(|s| {
            s.state = State::SignedOut;
            s.me = None;
            s.frozen_until = None;
            s.signing_in = false;
            s.signed_out_reason = reason;
        });
    }

    /// Marker → epoch bump → token → registered wipers → marker cleared
    /// only if everything succeeded.
    fn wipe_local(&self) -> std::result::Result<(), ApiError> {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        // If even the marker can't be written, still try to delete.
        let marker_ok = self.marker.set().is_ok();
        let mut ok = self.store.delete().is_ok();
        if let Ok(wipers) = self.wipers.lock() {
            for (_, wipe) in wipers.iter() {
                ok &= wipe().is_ok();
            }
        }
        if ok && marker_ok {
            let _ = self.marker.clear();
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::Wipe))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::http::tests::MockServer;
    use crate::token_store::MemoryStore;

    fn temp_marker() -> (WipeMarker, PathBuf) {
        let mut p = std::env::temp_dir();
        p.push(format!("mv-wipe-{}-{}", std::process::id(), pkce::new_state()));
        (WipeMarker::new(p.clone()), p)
    }

    fn session(server: &MockServer) -> (Session, PathBuf) {
        let (marker, path) = temp_marker();
        let s = Session::new(Arc::new(server.client()), Box::new(MemoryStore::default()), marker);
        (s, path)
    }

    fn me_json() -> String {
        json!({"data": {"id": 1, "name": "A", "email": "a@example.com", "locale": "pl", "has_passkeys": true, "features": ["top_create"]}}).to_string()
    }

    /// Plays the browser: parses the authorize URL and calls the loopback.
    fn browser(query: &str) -> impl FnOnce(&url::Url) -> std::result::Result<(), ()> {
        let extra = query.to_string();
        move |url: &url::Url| {
            assert_eq!(url.path(), "/app/authorize");
            let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(q["client"], "desktop");
            assert_eq!(q["code_challenge_method"], "S256");
            assert_eq!(q["code_challenge"].len(), 43);
            let port: u16 = q["port"].parse().unwrap();
            let state = q["state"].clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let req = format!("GET /callback?{extra}&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
                s.write_all(req.as_bytes()).await.unwrap();
                let mut out = Vec::new();
                let _ = s.read_to_end(&mut out).await;
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn sign_in_redeems_stores_and_loads_me() {
        let token = json!({"data": {"token": "mvt_new", "token_type": "Bearer", "device": {"id": 9, "name": "Mac", "platform": "macos"}}});
        let server = MockServer::start(vec![(201, "", token.to_string()), (200, "", me_json())]).await;
        let (s, _) = session(&server);
        let changes = Arc::new(AtomicUsize::new(0));
        let c = changes.clone();
        s.set_on_change(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        });
        let status = s
            .sign_in(Pages::default(), "Mac", browser("code=thecode"))
            .await
            .unwrap();
        assert_eq!(status.state, State::SignedIn);
        assert_eq!(status.me.unwrap().email, "a@example.com");
        assert!(!status.signing_in);
        assert!(changes.load(Ordering::SeqCst) >= 2);
        assert_eq!(s.store.load().unwrap().unwrap().as_str(), "mvt_new");

        let reqs = server.requests.lock().await;
        let body = reqs[0].split("\r\n\r\n").nth(1).unwrap();
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["code"], "thecode");
        assert_eq!(body["platform"], env::platform());
        assert_eq!(body["device_name"], "Mac");
        assert_eq!(body["code_verifier"].as_str().unwrap().len(), 43);
        assert!(reqs[1].contains("authorization: Bearer mvt_new") || reqs[1].contains("Authorization: Bearer mvt_new"));
    }

    #[tokio::test]
    async fn denied_and_invalid_grant() {
        let server = MockServer::start(vec![(400, "", json!({"error": "invalid_grant"}).to_string())]).await;
        let (s, _) = session(&server);
        let e = s
            .sign_in(Pages::default(), "Mac", browser("error=access_denied"))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthDenied);
        let e = s.sign_in(Pages::default(), "Mac", browser("code=x")).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthInvalidGrant);
        assert_eq!(s.status().state, State::SignedOut);
        assert!(s.store.load().unwrap().is_none());
    }

    #[tokio::test]
    async fn cancel_ends_the_attempt() {
        let server = MockServer::start(vec![]).await;
        let (s, _) = session(&server);
        let s = Arc::new(s);
        let s2 = s.clone();
        let run = tokio::spawn(async move { s2.sign_in(Pages::default(), "Mac", |_| Ok(())).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(s.status().signing_in);
        s.cancel_sign_in();
        let e = run.await.unwrap().unwrap_err();
        assert_eq!(e.code, ErrorCode::AuthCancelled);
        assert!(!s.status().signing_in);
    }

    #[tokio::test]
    async fn unauthorized_ends_session_and_runs_wipers() {
        let server = MockServer::start(vec![(401, "", "{}".into())]).await;
        let (s, marker) = session(&server);
        s.store.save("mvt_old").unwrap();
        let wiped = Arc::new(AtomicUsize::new(0));
        let w = wiped.clone();
        s.add_wiper("cache", move || {
            w.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(s.boot().state, State::SignedIn);
        let epoch = s.epoch();
        let e = s.refresh_me().await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthenticated);
        let st = s.status();
        assert_eq!(st.state, State::SignedOut);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::Revoked));
        assert_eq!(wiped.load(Ordering::SeqCst), 1);
        assert!(s.epoch() > epoch);
        assert!(s.store.load().unwrap().is_none());
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn frozen_and_upgrade_flags() {
        let server = MockServer::start(vec![
            (
                423,
                "",
                json!({"error": "account_pending_deletion", "deletion_scheduled_at": "2027-01-02T00:00:00Z"})
                    .to_string(),
            ),
            (426, "", json!({"error": "upgrade_required"}).to_string()),
            (200, "", me_json()),
        ])
        .await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        s.refresh_me().await.unwrap_err();
        assert_eq!(s.status().frozen_until.as_deref(), Some("2027-01-02T00:00:00Z"));
        s.refresh_me().await.unwrap_err();
        assert!(s.status().upgrade_required);
        s.refresh_me().await.unwrap();
        assert!(s.status().frozen_until.is_none());
        assert_eq!(s.status().state, State::SignedIn);
    }

    #[tokio::test]
    async fn sign_out_offline_still_wipes_and_says_so() {
        let server = MockServer::start(vec![(503, "", "{}".into())]).await;
        let (s, _) = session(&server);
        s.store.save("t").unwrap();
        s.boot();
        let st = s.sign_out().await;
        assert_eq!(st.state, State::SignedOut);
        assert_eq!(st.signed_out_reason, Some(SignedOutReason::RemoteRevokeFailed));
        assert!(s.store.load().unwrap().is_none());
    }

    #[tokio::test]
    async fn failed_wipe_is_finished_on_next_boot() {
        let server = MockServer::start(vec![(204, "", String::new())]).await;
        let (marker, path) = temp_marker();
        let store = Arc::new(MemoryStore::default());
        struct Shared(Arc<MemoryStore>);
        impl TokenStore for Shared {
            fn load(&self) -> Result<Option<Zeroizing<String>>> {
                self.0.load()
            }
            fn save(&self, t: &str) -> Result<()> {
                self.0.save(t)
            }
            fn delete(&self) -> Result<()> {
                self.0.delete()
            }
        }
        let s = Session::new(Arc::new(server.client()), Box::new(Shared(store.clone())), marker);
        store.save("t").unwrap();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = fail.clone();
        s.add_wiper("cache", move || if f.load(Ordering::SeqCst) { Err(()) } else { Ok(()) });
        s.boot();
        s.sign_out().await;
        assert!(path.exists(), "marker survives a failed wipe");
        // A token that reappears (e.g. restored) is ignored while marked.
        store.save("stale").unwrap();
        fail.store(false, Ordering::SeqCst);
        let st = s.boot();
        assert_eq!(st.state, State::SignedOut);
        assert!(!path.exists());
        assert!(store.load().unwrap().is_none());
    }
}
