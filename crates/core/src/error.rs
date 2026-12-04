/// Failures carry a stable code and never any data (plan Q18: nothing secret
/// in logs or crash reports).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Not valid base64url (no padding) or a wrong length.
    #[error("E_ENCODING")]
    Encoding,
    /// Authentication failed: wrong key, wrong AAD, or tampered ciphertext.
    /// This is also how a wrong passphrase shows up.
    #[error("E_DECRYPT")]
    Decrypt,
    /// Stored Argon2 parameters outside what this client accepts.
    #[error("E_KDF_PARAMS")]
    KdfParams,
    /// Argon2 failed (most likely out of memory).
    #[error("E_KDF")]
    Kdf,
    /// A key or PRF output had the wrong length.
    #[error("E_KEY_LENGTH")]
    KeyLength,
    /// The master key unwrapped but the verifier did not match.
    #[error("E_VERIFIER")]
    Verifier,
    /// A sealed box opened but did not hold what the caller expected.
    #[error("E_SEAL_CONTEXT")]
    SealContext,
    /// A decrypted payload was not the expected JSON record.
    #[error("E_RECORD")]
    Record,
    /// The member holds no key for this entry (team vaults).
    #[error("E_NO_KEY")]
    NoKey,
    /// A public key of small order (X25519) was rejected, as libsodium does.
    #[error("E_WEAK_KEY")]
    WeakKey,
}

impl CryptoError {
    /// The stable code, identical to the `Display` output.
    pub fn code(self) -> &'static str {
        match self {
            Self::Encoding => "E_ENCODING",
            Self::Decrypt => "E_DECRYPT",
            Self::KdfParams => "E_KDF_PARAMS",
            Self::Kdf => "E_KDF",
            Self::KeyLength => "E_KEY_LENGTH",
            Self::Verifier => "E_VERIFIER",
            Self::SealContext => "E_SEAL_CONTEXT",
            Self::Record => "E_RECORD",
            Self::NoKey => "E_NO_KEY",
            Self::WeakKey => "E_WEAK_KEY",
        }
    }
}
