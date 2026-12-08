//! Vault data on this device: the ciphertext cache, the delta sync that
//! fills it, and the resident keys of unlocked vaults.

pub mod cache;
pub mod index;
pub mod keyring;
pub mod locked;
pub mod quick;
pub mod sync;
pub mod top;
pub mod write;

pub use cache::{Cache, CacheError};
pub use keyring::{Keyring, LockReason, UnlockError};
pub use sync::{ApiRemote, Lists, Remote, SyncError, Syncer};
