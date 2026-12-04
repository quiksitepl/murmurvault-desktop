//! base64url WITHOUT padding (RFC 4648 §5), the encoding of every binary
//! value the server stores (libsodium `URLSAFE_NO_PADDING`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::{CryptoError, Result};

pub fn to_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict decode: rejects padding, the standard alphabet, whitespace and
/// non-canonical trailing bits, as libsodium's `sodium_base642bin` does.
pub fn from_b64(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).map_err(|_| CryptoError::Encoding)
}

/// Decodes a value that must be exactly `N` bytes long.
pub fn from_b64_array<const N: usize>(value: &str) -> Result<[u8; N]> {
    from_b64(value)?.try_into().map_err(|_| CryptoError::Encoding)
}
