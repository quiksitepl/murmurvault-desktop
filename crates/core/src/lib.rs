//! MurmurVault vault crypto for the desktop app.
//!
//! This crate is the Rust port of the web client's libsodium code
//! (`resources/js/vault/crypto/**` in the web repo). The golden vectors in
//! `tests/fixtures` are the contract: every function here must produce and
//! accept exactly the bytes the web client does. Divergence is a bug.
//!
//! * [`private`]: Private vaults (master key, top key, soft and top payloads).
//! * [`quick_unlock`]: Desktop-only quick-unlock key (HKDF-SHA256 over a
//!   Secure Enclave ECDH / Windows Hello secret).
//! * [`team`]: Team vaults, format "t1" (member keys, identities, sealed
//!   boxes, per-entry data keys).
//!
//! Raw keys only ever live in [`Key32`] / [`SecretBytes`], which zero their
//! memory on drop and never print their contents. The crate has no Tauri
//! dependency so it is unit-testable on any host.

#![forbid(unsafe_code)]

pub mod aead;
pub mod encoding;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod private;
pub mod quick_unlock;
pub mod record;
pub mod team;

pub use aead::Cipher;
pub use error::CryptoError;
pub use kdf::{KdfParams, PrfPurpose};
pub use keys::{Key32, SecretBytes};

/// Result alias for every fallible operation in this crate.
pub type Result<T> = std::result::Result<T, CryptoError>;
