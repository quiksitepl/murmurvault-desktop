//! Decrypted JSON records. Field values and names are secrets; they live in
//! zeroizing strings. Key order is not part of the contract.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keys::SecretBytes;
use crate::{CryptoError, Result};

/// A string that is zeroed on drop and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// A secret's fields (`SecretFields` on the web): `value`, `username`,
/// `password`, `url`, `codes`, `body`, `notes`, ...
pub type Fields = BTreeMap<String, SecretString>;

/// Private soft payload / team soft payload: `{name, type, fields}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftRecord {
    pub name: SecretString,
    #[serde(rename = "type")]
    pub kind: String,
    pub fields: Fields,
}

/// Top meta (private and team): `{name, type}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopMeta {
    pub name: SecretString,
    #[serde(rename = "type")]
    pub kind: String,
}

/// Parses a decrypted UTF-8 JSON payload. The plaintext buffer is zeroed when
/// the caller drops it.
///
/// Known limit (M1): serde_json's scratch buffer for strings with escapes is
/// not zeroed, and unknown top-level keys are dropped (M3 must preserve them
/// before editing).
pub fn parse<T: DeserializeOwned>(plaintext: &SecretBytes) -> Result<T> {
    serde_json::from_slice(plaintext.expose()).map_err(|_| CryptoError::Record)
}

/// Serialises a record to the UTF-8 JSON bytes that get encrypted.
pub fn to_json<T: Serialize>(record: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(record)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Record)
}
