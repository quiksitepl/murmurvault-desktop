//! MurmurVault `/api/v1` client for the desktop app. No Tauri dependency,
//! so everything here is unit-testable on any host.
//!
//! * [`http`]: JSON over HTTPS (reqwest + rustls with the OS verifier).
//!   Rust is the app's only HTTP client (plan Q18).
//! * [`loopback`] + [`pkce`]: RFC 8252 loopback sign-in (plan Q13).
//! * [`token_store`]: the device token in the macOS data-protection
//!   keychain / Windows Credential Manager.
//! * [`session`]: sign-in, sign-out, the 401/423/426 rules and the
//!   marker-guarded account wipe (mirrors the mobile app).

pub mod device_name;
pub mod env;
pub mod error;
pub mod http;
pub mod loopback;
pub mod pkce;
pub mod session;
pub mod token_store;
pub mod types;

pub use env::Environment;
pub use error::{ApiError, ErrorCode, Result};
pub use http::{ApiClient, Bearer, ReportClient};
pub use session::Session;
