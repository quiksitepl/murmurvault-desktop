//! Vault data on this device: the ciphertext cache and the delta sync that
//! fills it. Decryption, unlock and the in-memory index land in later
//! milestones' modules; nothing here ever sees plaintext secrets.

pub mod cache;
pub mod sync;

pub use cache::{Cache, CacheError};
pub use sync::{ApiRemote, Lists, Remote, SyncError, Syncer};
