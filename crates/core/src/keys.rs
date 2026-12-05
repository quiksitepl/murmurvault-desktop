use std::fmt;

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Result};

/// Length of every symmetric key, KEK, seed and PRF output in the formats.
pub const KEY_LEN: usize = 32;

/// A 32-byte secret (MK, TK, KEK, member key, seed, data key, PRF output).
///
/// Zeroed on drop, never `Clone`, and `Debug` prints no bytes. Callers read
/// the bytes through [`Key32::expose`] for the shortest possible time.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key32([u8; KEY_LEN]);

impl Key32 {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies a 32-byte slice; any other length is [`CryptoError::KeyLength`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let array: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::KeyLength)?;
        Ok(Self(array))
    }

    /// A fresh random key, like libsodium `crypto_aead_xchacha20poly1305_ietf_keygen`.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl PartialEq for Key32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Key32 {}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

/// Variable-length decrypted bytes (record plaintext, unwrapped verifier).
/// Zeroed on drop; `Debug` prints only the length.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Moves the bytes into a [`Key32`] (the original buffer is zeroed).
    pub fn into_key(self) -> Result<Key32> {
        Key32::from_slice(&self.0)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes redacted>)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_contains_key_bytes() {
        let key = Key32::from_bytes([0xAB; KEY_LEN]);
        let bytes = SecretBytes::new(vec![0xCD; 5]);
        assert_eq!(format!("{key:?}"), "Key32(<redacted>)");
        assert_eq!(format!("{bytes:?}"), "SecretBytes(<5 bytes redacted>)");
    }

    #[test]
    fn equality_is_by_value() {
        assert_eq!(Key32::from_bytes([1; KEY_LEN]), Key32::from_bytes([1; KEY_LEN]));
        assert_ne!(Key32::from_bytes([1; KEY_LEN]), Key32::from_bytes([2; KEY_LEN]));
        assert_eq!(Key32::from_slice(&[0; 31]).unwrap_err(), CryptoError::KeyLength);
    }
}
