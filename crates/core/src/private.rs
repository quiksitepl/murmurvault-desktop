//! Private vault format (web `resources/js/vault/crypto/index.ts` and the
//! composables that build payloads).
//!
//! * MK wrapped by the Argon2id passphrase KEK and by each passkey's PRF KEK
//!   (subkey 1); TK wrapped only by PRF KEKs (subkey 2). Wraps carry no AAD.
//! * `verifier` = MK-wrapped `"murmurvault.verifier.v1"`.
//! * Soft payload: one cipher under the MK, AAD `"{uid}:soft"`, JSON
//!   `{name, type, fields}`.
//! * Top payload: `meta` under the MK and `value` under the TK, both with AAD
//!   `"{uid}:top"`.

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

use crate::aead::{self, Cipher};
use crate::encoding::from_b64;
use crate::kdf::{derive_kek, derive_kek_from_prf, KdfParams, PrfPurpose};
use crate::keys::Key32;
use crate::record::{self, Fields, RecordDoc, SoftRecord, TopMeta};
use crate::{CryptoError, Result};

/// Plaintext sealed under the master key as the wrong-passphrase detector.
pub const VERIFIER_PLAINTEXT: &str = "murmurvault.verifier.v1";

/// Secret tier; part of the AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Soft,
    Top,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Top => "top",
        }
    }
}

/// Web `aadFor(uid, tier)`: UTF-8 of `"{uid}:{tier}"`, with the stored
/// base64url uid used verbatim (not decoded).
pub fn aad_for(uid: &str, tier: Tier) -> Vec<u8> {
    format!("{uid}:{}", tier.as_str()).into_bytes()
}

/// Checks `verifier` against an unwrapped master key (or team member key).
pub fn check_verifier(master_key: &Key32, verifier: &str) -> Result<()> {
    let plaintext = aead::unwrap(master_key, verifier, None).map_err(|_| CryptoError::Verifier)?;
    // The web compares TextDecoder output, which drops a leading BOM.
    let actual = record::strip_bom(plaintext.expose());
    let expected = VERIFIER_PLAINTEXT.as_bytes();
    if actual.len() == expected.len() && bool::from(actual.ct_eq(expected)) {
        Ok(())
    } else {
        Err(CryptoError::Verifier)
    }
}

/// Passphrase unlock: Argon2id KEK from the stored salt + params, unwrap the
/// MK, then confirm it with the verifier. A wrong passphrase is
/// [`CryptoError::Decrypt`].
pub fn unlock_with_passphrase(
    passphrase: &[u8],
    kdf_salt: &str,
    kdf_params: &KdfParams,
    mk_wrapped_by_passphrase: &str,
    verifier: &str,
) -> Result<Key32> {
    let salt = from_b64(kdf_salt)?;
    let kek = derive_kek(passphrase, &salt, kdf_params)?;
    let mk = aead::unwrap_key(&kek, mk_wrapped_by_passphrase, None)?;
    check_verifier(&mk, verifier)?;
    Ok(mk)
}

/// Passkey unlock: PRF output → KEK (subkey 1) → MK, confirmed by the verifier.
pub fn unlock_with_prf(prf_output: &[u8], mk_wrapped_by_passkey: &str, verifier: &str) -> Result<Key32> {
    let kek = derive_kek_from_prf(prf_output, PrfPurpose::MasterKey)?;
    let mk = aead::unwrap_key(&kek, mk_wrapped_by_passkey, None)?;
    check_verifier(&mk, verifier)?;
    Ok(mk)
}

/// Top key from a PRF output (subkey 2). The TK is never cached: the caller
/// decrypts one value and drops it.
pub fn unwrap_top_key(prf_output: &[u8], tk_wrapped_by_passkey: &str) -> Result<Key32> {
    let kek = derive_kek_from_prf(prf_output, PrfPurpose::TopKey)?;
    aead::unwrap_key(&kek, tk_wrapped_by_passkey, None)
}

/// Decrypts a soft payload under the MK.
pub fn open_soft(master_key: &Key32, uid: &str, payload: &Cipher) -> Result<SoftRecord> {
    let plaintext = aead::decrypt(master_key, payload, Some(&aad_for(uid, Tier::Soft)))?;
    record::parse(&plaintext)
}

/// Decrypts a top secret's `meta` under the MK.
pub fn open_top_meta(master_key: &Key32, uid: &str, meta: &Cipher) -> Result<TopMeta> {
    let plaintext = aead::decrypt(master_key, meta, Some(&aad_for(uid, Tier::Top)))?;
    record::parse(&plaintext)
}

/// [`open_soft`] for an edit: every key kept, nothing repaired
/// ([`record::parse_doc`]).
pub fn open_soft_doc(master_key: &Key32, uid: &str, payload: &Cipher) -> Result<RecordDoc> {
    let plaintext = aead::decrypt(master_key, payload, Some(&aad_for(uid, Tier::Soft)))?;
    record::parse_doc(&plaintext)
}

/// [`open_top_meta`] for a rename: every key kept, nothing repaired.
pub fn open_top_meta_doc(master_key: &Key32, uid: &str, meta: &Cipher) -> Result<RecordDoc> {
    let plaintext = aead::decrypt(master_key, meta, Some(&aad_for(uid, Tier::Top)))?;
    record::parse_doc(&plaintext)
}

/// Decrypts a released top `value` under the TK.
pub fn open_top_value(top_key: &Key32, uid: &str, value: &Cipher) -> Result<Fields> {
    let plaintext = aead::decrypt(top_key, value, Some(&aad_for(uid, Tier::Top)))?;
    record::parse(&plaintext)
}

/// Web `sealRecord` for a soft payload, from already-serialised JSON bytes.
pub fn seal_soft_json<R: RngCore + CryptoRng>(rng: &mut R, master_key: &Key32, uid: &str, json: &[u8]) -> Cipher {
    aead::encrypt(rng, master_key, json, Some(&aad_for(uid, Tier::Soft)))
}

/// Web `sealRecord` for top meta (under the MK) or value (under the TK).
pub fn seal_top_json<R: RngCore + CryptoRng>(rng: &mut R, key: &Key32, uid: &str, json: &[u8]) -> Cipher {
    aead::encrypt(rng, key, json, Some(&aad_for(uid, Tier::Top)))
}
