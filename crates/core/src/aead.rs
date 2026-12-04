//! XChaCha20-Poly1305-IETF (libsodium `crypto_aead_xchacha20poly1305_ietf`):
//! 32-byte key, 24-byte random nonce, 16-byte tag appended to the ciphertext.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::encoding::{from_b64, to_b64};
use crate::keys::{Key32, SecretBytes};
use crate::{CryptoError, Result};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// A secret payload cipher as stored: `ct` = base64url(ciphertext ∥ tag),
/// `nonce` = base64url(24-byte nonce).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cipher {
    pub ct: String,
    pub nonce: String,
}

fn cipher_for(key: &Key32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.expose().into())
}

fn encrypt_raw(key: &Key32, nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    cipher_for(key)
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        // Only fails for plaintexts beyond 256 GiB.
        .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory input")
}

fn decrypt_raw(key: &Key32, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<SecretBytes> {
    if nonce.len() != NONCE_LEN || ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Decrypt);
    }
    cipher_for(key)
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map(SecretBytes::new)
        .map_err(|_| CryptoError::Decrypt)
}

fn random_nonce<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    nonce
}

/// Web `encrypt(key, plaintext, aad)`. An absent AAD and an empty AAD are the
/// same thing to libsodium (adlen 0), so `None` == `Some(b"")`.
pub fn encrypt<R: RngCore + CryptoRng>(rng: &mut R, key: &Key32, plaintext: &[u8], aad: Option<&[u8]>) -> Cipher {
    let nonce = random_nonce(rng);
    let ct = encrypt_raw(key, &nonce, plaintext, aad.unwrap_or_default());
    Cipher {
        ct: to_b64(&ct),
        nonce: to_b64(&nonce),
    }
}

/// Web `decrypt(key, cipher, aad)`: authenticates and returns the plaintext.
pub fn decrypt(key: &Key32, cipher: &Cipher, aad: Option<&[u8]>) -> Result<SecretBytes> {
    let nonce = from_b64(&cipher.nonce)?;
    let ct = from_b64(&cipher.ct)?;
    decrypt_raw(key, &nonce, &ct, aad.unwrap_or_default())
}

/// Web `wrapKey(kek, key, aad)`: one base64url string of nonce ∥ ciphertext ∥ tag.
/// Private-vault wraps pass no AAD; only team (t1) wraps bind one.
pub fn wrap<R: RngCore + CryptoRng>(rng: &mut R, kek: &Key32, secret: &[u8], aad: Option<&[u8]>) -> String {
    let nonce = random_nonce(rng);
    let ct = encrypt_raw(kek, &nonce, secret, aad.unwrap_or_default());
    let mut combined = Vec::with_capacity(NONCE_LEN + ct.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ct);
    to_b64(&combined)
}

/// Web `unwrapKey(kek, wrapped, aad)` for any plaintext length (the verifier
/// is 23 bytes). Fails with [`CryptoError::Decrypt`] on the wrong KEK.
pub fn unwrap(kek: &Key32, wrapped: &str, aad: Option<&[u8]>) -> Result<SecretBytes> {
    let combined = from_b64(wrapped)?;
    if combined.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Decrypt);
    }
    let (nonce, ct) = combined.split_at(NONCE_LEN);
    decrypt_raw(kek, nonce, ct, aad.unwrap_or_default())
}

/// [`unwrap`] for a wrapped 32-byte key.
pub fn unwrap_key(kek: &Key32, wrapped: &str, aad: Option<&[u8]>) -> Result<Key32> {
    unwrap(kek, wrapped, aad)?.into_key()
}
