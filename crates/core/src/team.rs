//! Team vault format "t1" (web `resources/js/vault/crypto/team.ts` and
//! `resources/js/vault/teamKeys.ts`).
//!
//! Every member has a member key (MemK) handled exactly like a Private
//! vault's MK. MemK wraps an identity seed that derives an X25519 box keypair
//! and an Ed25519 signing keypair. Each entry has a data key (DEK) and a top
//! entry also a value key (TDEK). Entire-vault members open the vault key (VK)
//! and vault top key (VTK) from sealed boxes; selected members get each
//! DEK/TDEK sealed to them directly.

use blake2::digest::consts::{U16, U24};
use blake2::{Blake2b, Digest};
use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::XSalsa20Poly1305;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, Cipher};
use crate::encoding::{from_b64, from_b64_array, to_b64};
use crate::kdf::kdf_derive;
use crate::keys::{Key32, KEY_LEN};
use crate::record::{self, Fields, RecordDoc, SoftRecord, TopMeta};
use crate::{CryptoError, Result};

pub const TEAM_FORMAT: &str = "t1";

/// `crypto_kdf` context of the identity derivations (exactly 8 bytes).
pub const IDENTITY_KDF_CONTEXT: &[u8; 8] = b"mvteam01";
const BOX_SUBKEY_ID: u64 = 1;
const SIGN_SUBKEY_ID: u64 = 2;
const TOP_SUBKEY_ID: u64 = 3;

const FINGERPRINT_DOMAIN: &[u8] = b"mv-team-fp:v1";

/// `crypto_box_PUBLICKEYBYTES`.
pub const PUBLIC_KEY_LEN: usize = 32;
/// `crypto_box_SEALBYTES` = ephemeral public key + MAC.
pub const SEAL_OVERHEAD: usize = PUBLIC_KEY_LEN + 16;

/// Additional data for every AEAD in the team format (web `teamAad`).
pub mod aad {
    pub fn key(vault_id: u64, uid: &str, key_version: u64) -> Vec<u8> {
        format!("t1:{vault_id}:{uid}:key:{key_version}").into_bytes()
    }
    pub fn top_key(vault_id: u64, uid: &str, key_version: u64) -> Vec<u8> {
        format!("t1:{vault_id}:{uid}:top-key:{key_version}").into_bytes()
    }
    pub fn soft(vault_id: u64, uid: &str) -> Vec<u8> {
        format!("t1:{vault_id}:{uid}:soft").into_bytes()
    }
    pub fn top_meta(vault_id: u64, uid: &str) -> Vec<u8> {
        format!("t1:{vault_id}:{uid}:top-meta").into_bytes()
    }
    pub fn top_value(vault_id: u64, uid: &str) -> Vec<u8> {
        format!("t1:{vault_id}:{uid}:top-value").into_bytes()
    }
    pub fn identity() -> Vec<u8> {
        b"t1:identity".to_vec()
    }
}

/// What a sealed box must say it holds (web `sealContext`).
pub mod context {
    pub fn vault(vault_id: u64, key_version: u64) -> String {
        format!("t1:vault:{vault_id}:{key_version}")
    }
    pub fn vault_top(vault_id: u64, key_version: u64) -> String {
        format!("t1:vault-top:{vault_id}:{key_version}")
    }
    pub fn secret(vault_id: u64, uid: &str) -> String {
        format!("t1:secret:{vault_id}:{uid}")
    }
    pub fn secret_top(vault_id: u64, uid: &str) -> String {
        format!("t1:secret-top:{vault_id}:{uid}")
    }
}

/// An X25519 keypair as libsodium `crypto_box_seed_keypair` builds it: the
/// secret key is the first 32 bytes of SHA-512(seed), unclamped; clamping
/// happens inside the scalar multiplication.
pub struct BoxKeyPair {
    public: [u8; PUBLIC_KEY_LEN],
    secret: Key32,
}

impl BoxKeyPair {
    /// `crypto_box_seed_keypair(seed)`.
    pub fn from_seed(seed: &Key32) -> Self {
        let mut hash = Sha512::digest(seed.expose());
        let secret = Key32::from_slice(&hash[..KEY_LEN]).expect("SHA-512 output is 64 bytes");
        hash.as_mut_slice().zeroize();
        let public = MontgomeryPoint::mul_base_clamped(*secret.expose()).to_bytes();
        Self { public, secret }
    }

    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }
}

/// A member identity: box keypair (receives sealed keys) and Ed25519 signing
/// key (vouches for the top public key). Both zero on drop.
pub struct Identity {
    pub box_keys: BoxKeyPair,
    /// Private: callers sign through [`Identity::sign_top_public_key`] so no
    /// copies of the signing key leave this struct.
    sign: SigningKey,
}

impl Identity {
    pub fn sign_public_key(&self) -> [u8; 32] {
        self.sign.verifying_key().to_bytes()
    }

    /// Web `signTopPublicKey`: Ed25519 detached signature, base64url.
    pub fn sign_top_public_key(&self, vault_id: u64, member_id: u64, top_pk: &[u8]) -> String {
        let signature: Signature = self.sign.sign(&top_key_signature_message(vault_id, member_id, top_pk));
        to_b64(&signature.to_bytes())
    }
}

/// Web `deriveIdentityKeys(seed)`.
pub fn derive_identity(seed: &Key32) -> Identity {
    let box_seed = kdf_derive(seed, BOX_SUBKEY_ID, IDENTITY_KDF_CONTEXT);
    let sign_seed = kdf_derive(seed, SIGN_SUBKEY_ID, IDENTITY_KDF_CONTEXT);
    Identity {
        box_keys: BoxKeyPair::from_seed(&box_seed),
        // crypto_sign_seed_keypair(seed) == Ed25519 secret key from the 32-byte seed.
        sign: SigningKey::from_bytes(sign_seed.expose()),
    }
}

/// Web `openIdentity(memberKey, identitySeedWrapped)`.
pub fn open_identity(member_key: &Key32, identity_seed_wrapped: &str) -> Result<Identity> {
    let seed = aead::unwrap_key(member_key, identity_seed_wrapped, Some(&aad::identity()))?;
    Ok(derive_identity(&seed))
}

/// Web `topKeyPairFromSeed(seed)`: the member's top-tier X25519 keypair. The
/// seed is what passkeys wrap (PRF purpose TopKey); never the passphrase.
pub fn top_key_pair_from_seed(top_seed: &Key32) -> BoxKeyPair {
    let pair_seed = kdf_derive(top_seed, TOP_SUBKEY_ID, IDENTITY_KDF_CONTEXT);
    BoxKeyPair::from_seed(&pair_seed)
}

/// libsodium `crypto_box_beforenm`: X25519 (RFC 7748, clamped scalar), then
/// HSalsa20 with a zero input. Rejects an all-zero shared secret (small-order
/// public key) exactly where libsodium's `crypto_scalarmult` returns -1.
fn box_beforenm(public_key: &[u8; PUBLIC_KEY_LEN], secret: &Key32) -> Result<XSalsa20Poly1305> {
    let shared = Zeroizing::new(MontgomeryPoint(*public_key).mul_clamped(*secret.expose()).to_bytes());
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::WeakKey);
    }
    let mut key = salsa20::hsalsa::<salsa20::cipher::consts::U10>((&*shared).into(), &Default::default());
    let cipher = XSalsa20Poly1305::new(&key);
    key.as_mut_slice().zeroize();
    Ok(cipher)
}

/// Sealed-box nonce: BLAKE2b-192(ephemeral_pk ∥ recipient_pk).
fn seal_nonce(ephemeral_pk: &[u8], recipient_pk: &[u8]) -> crypto_secretbox::Nonce {
    let mut hasher = Blake2b::<U24>::new();
    hasher.update(ephemeral_pk);
    hasher.update(recipient_pk);
    crypto_secretbox::Nonce::clone_from_slice(&hasher.finalize())
}

/// Web `sealBytes`: a standard `crypto_box_seal` box, with the ephemeral key
/// built by `crypto_box_seed_keypair` from 32 random bytes (one RNG draw, the
/// same as the web generator, so golden vectors reproduce byte for byte).
fn seal_bytes<R: RngCore + CryptoRng>(
    rng: &mut R,
    message: &[u8],
    recipient_pk: &[u8; PUBLIC_KEY_LEN],
) -> Result<Vec<u8>> {
    let ephemeral_seed = Key32::generate(rng);
    let ephemeral = BoxKeyPair::from_seed(&ephemeral_seed);
    let nonce = seal_nonce(ephemeral.public_key(), recipient_pk);
    let ciphertext = box_beforenm(recipient_pk, &ephemeral.secret)?
        .encrypt(&nonce, message)
        .map_err(|_| CryptoError::Decrypt)?;
    let mut out = Vec::with_capacity(PUBLIC_KEY_LEN + ciphertext.len());
    out.extend_from_slice(ephemeral.public_key());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// libsodium `crypto_box_seal_open`.
fn open_sealed_bytes(sealed: &[u8], recipient: &BoxKeyPair) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(CryptoError::Decrypt);
    }
    let (ephemeral_pk, ciphertext) = sealed.split_at(PUBLIC_KEY_LEN);
    let ephemeral_pk: [u8; PUBLIC_KEY_LEN] = ephemeral_pk.try_into().expect("split at 32");
    let nonce = seal_nonce(&ephemeral_pk, recipient.public_key());
    box_beforenm(&ephemeral_pk, &recipient.secret)?
        .decrypt(&nonce, ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// Web `sealKey(key, context, recipientPublicKey)`: plaintext = key ∥ UTF-8
/// context, so a box replayed under another vault, entry or key version fails
/// to open as what the caller expects.
pub fn seal_key<R: RngCore + CryptoRng>(
    rng: &mut R,
    key: &Key32,
    context: &str,
    recipient_pk_b64: &str,
) -> Result<String> {
    let recipient: [u8; PUBLIC_KEY_LEN] = from_b64_array(recipient_pk_b64)?;
    let mut message = Zeroizing::new(Vec::with_capacity(KEY_LEN + context.len()));
    message.extend_from_slice(key.expose());
    message.extend_from_slice(context.as_bytes());
    Ok(to_b64(&seal_bytes(rng, &message, &recipient)?))
}

/// Web `openSealedKey(sealed, context, recipient)`: rejects unless the box
/// holds exactly 32 key bytes followed by `context`.
pub fn open_sealed_key(sealed_b64: &str, context: &str, recipient: &BoxKeyPair) -> Result<Key32> {
    let opened = open_sealed_bytes(&from_b64(sealed_b64)?, recipient)?;
    let expected = context.as_bytes();
    if opened.len() != KEY_LEN + expected.len() || !bool::from(opened[KEY_LEN..].ct_eq(expected)) {
        return Err(CryptoError::SealContext);
    }
    Key32::from_slice(&opened[..KEY_LEN])
}

fn top_key_signature_message(vault_id: u64, member_id: u64, top_pk: &[u8]) -> Vec<u8> {
    let mut message = format!("t1:top-key:{vault_id}:{member_id}:").into_bytes();
    message.extend_from_slice(top_pk);
    message
}

/// An Ed25519 public key as libsodium's `crypto_sign_verify_detached`
/// accepts it: y (sign bit cleared) must be < p, as in `ge25519_is_canonical`
/// (dalek alone would also decode non-canonical encodings), and the point must
/// not be of small order.
fn parse_sign_public_key(b64: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = from_b64_array(b64)?;
    let y_at_least_p = bytes[31] & 0x7f == 0x7f && bytes[1..31].iter().all(|b| *b == 0xff) && bytes[0] >= 0xed;
    if y_at_least_p {
        return Err(CryptoError::Encoding);
    }
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::Encoding)?;
    if key.is_weak() {
        return Err(CryptoError::WeakKey);
    }
    Ok(key)
}

/// Web `verifyTopPublicKey`. Checked before sealing anything to a top public
/// key. Uses strict verification (rejects small-order keys and non-canonical
/// signatures, like libsodium). Any decoding problem is `false`.
pub fn verify_top_public_key(
    sign_pk_b64: &str,
    vault_id: u64,
    member_id: u64,
    top_pk_b64: &str,
    signature_b64: &str,
) -> bool {
    let verify = || -> Result<bool> {
        let sign_pk = parse_sign_public_key(sign_pk_b64)?;
        let signature = Signature::from_bytes(&from_b64_array(signature_b64)?);
        let top_pk = from_b64(top_pk_b64)?;
        Ok(sign_pk
            .verify_strict(&top_key_signature_message(vault_id, member_id, &top_pk), &signature)
            .is_ok())
    };
    verify().unwrap_or(false)
}

/// Web `keyFingerprint`: five groups of four digits from BLAKE2b-128 over
/// the domain and both public keys.
pub fn key_fingerprint(sign_pk_b64: &str, box_pk_b64: &str) -> Result<String> {
    let mut hasher = Blake2b::<U16>::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(from_b64(sign_pk_b64)?);
    hasher.update(from_b64(box_pk_b64)?);
    let hash = hasher.finalize();
    let groups: Vec<String> = (0..5)
        .map(|i| {
            let value = (u32::from(hash[i * 3]) << 16) | (u32::from(hash[i * 3 + 1]) << 8) | u32::from(hash[i * 3 + 2]);
            format!("{:04}", value % 10_000)
        })
        .collect();
    Ok(groups.join(" "))
}

/// The web tests key blobs for truthiness, so an empty string counts as
/// absent there. Normalise the same way before choosing an access path.
fn present(blob: Option<&str>) -> Option<&str> {
    blob.filter(|b| !b.is_empty())
}

/// A member's keys for one operation (web `TeamKeyContext`). Zeroed on drop.
pub struct TeamKeyContext {
    pub vault_id: u64,
    pub key_version: u64,
    pub identity: Identity,
    /// The shared vault key; `None` for selected-secret members.
    pub vault_key: Option<Key32>,
}

/// How the member was given access (web `member.scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberScope {
    /// Entire vault: holds a sealed vault key.
    Vault,
    /// Selected secrets only: holds per-entry sealed keys.
    Selected,
}

/// Web `openTeamKeys(memberKey, vault)`.
pub fn open_team_keys(
    member_key: &Key32,
    vault_id: u64,
    key_version: u64,
    scope: MemberScope,
    identity_seed_wrapped: &str,
    vault_key_sealed: Option<&str>,
) -> Result<TeamKeyContext> {
    let identity = open_identity(member_key, identity_seed_wrapped)?;
    let vault_key = match (scope, present(vault_key_sealed)) {
        (MemberScope::Vault, Some(sealed)) => Some(open_sealed_key(
            sealed,
            &context::vault(vault_id, key_version),
            &identity.box_keys,
        )?),
        _ => None,
    };
    Ok(TeamKeyContext {
        vault_id,
        key_version,
        identity,
        vault_key,
    })
}

/// An entry's key material as served (web `TeamSecretKeys`).
#[derive(Debug, Clone, Copy)]
pub struct EntryKeys<'a> {
    pub uid: &'a str,
    pub key_version: Option<u64>,
    pub key_wrapped: Option<&'a str>,
    pub key_sealed: Option<&'a str>,
}

/// Web `secretKeyFor(ctx, secret)`: the member's own sealed copy first, else
/// via the vault key.
pub fn secret_key_for(ctx: &TeamKeyContext, entry: EntryKeys<'_>) -> Result<Key32> {
    if let Some(sealed) = present(entry.key_sealed) {
        return open_sealed_key(
            sealed,
            &context::secret(ctx.vault_id, entry.uid),
            &ctx.identity.box_keys,
        );
    }
    if let (Some(wrapped), Some(vault_key)) = (present(entry.key_wrapped), ctx.vault_key.as_ref()) {
        let key_version = entry.key_version.unwrap_or(ctx.key_version);
        return aead::unwrap_key(
            vault_key,
            wrapped,
            Some(&aad::key(ctx.vault_id, entry.uid, key_version)),
        );
    }
    Err(CryptoError::NoKey)
}

/// Team soft payload under the entry data key.
pub fn open_soft(data_key: &Key32, vault_id: u64, uid: &str, payload: &Cipher) -> Result<SoftRecord> {
    let plaintext = aead::decrypt(data_key, payload, Some(&aad::soft(vault_id, uid)))?;
    record::parse(&plaintext)
}

/// Team top meta under the entry data key.
pub fn open_top_meta(data_key: &Key32, vault_id: u64, uid: &str, meta: &Cipher) -> Result<TopMeta> {
    let plaintext = aead::decrypt(data_key, meta, Some(&aad::top_meta(vault_id, uid)))?;
    record::parse(&plaintext)
}

/// [`open_soft`] for an edit: every key kept, nothing repaired
/// ([`record::parse_doc`]).
pub fn open_soft_doc(data_key: &Key32, vault_id: u64, uid: &str, payload: &Cipher) -> Result<RecordDoc> {
    let plaintext = aead::decrypt(data_key, payload, Some(&aad::soft(vault_id, uid)))?;
    record::parse_doc(&plaintext)
}

/// [`open_top_meta`] for a rename: every key kept, nothing repaired.
pub fn open_top_meta_doc(data_key: &Key32, vault_id: u64, uid: &str, meta: &Cipher) -> Result<RecordDoc> {
    let plaintext = aead::decrypt(data_key, meta, Some(&aad::top_meta(vault_id, uid)))?;
    record::parse_doc(&plaintext)
}

/// Web `sealRecord(dek, record, teamAad.soft(vaultId, uid))`: a soft
/// entry's payload under its data key, from already-serialised JSON.
pub fn seal_soft<R: RngCore + CryptoRng>(
    rng: &mut R,
    data_key: &Key32,
    vault_id: u64,
    uid: &str,
    json: &[u8],
) -> Cipher {
    aead::encrypt(rng, data_key, json, Some(&aad::soft(vault_id, uid)))
}

/// Web `sealRecord(dek, meta, teamAad.topMeta(vaultId, uid))`: a top
/// entry's renamed meta under its data key.
pub fn seal_top_meta<R: RngCore + CryptoRng>(
    rng: &mut R,
    data_key: &Key32,
    vault_id: u64,
    uid: &str,
    json: &[u8],
) -> Cipher {
    aead::encrypt(rng, data_key, json, Some(&aad::top_meta(vault_id, uid)))
}

/// Web `wrapKey(vaultKey, dek, teamAad.key(vaultId, uid, keyVersion))`: an
/// entry's data key for every entire-vault member (`key_wrapped`).
pub fn wrap_data_key<R: RngCore + CryptoRng>(
    rng: &mut R,
    vault_key: &Key32,
    data_key: &Key32,
    vault_id: u64,
    uid: &str,
    key_version: u64,
) -> String {
    aead::wrap(
        rng,
        vault_key,
        data_key.expose(),
        Some(&aad::key(vault_id, uid, key_version)),
    )
}

/// Web `openVaultTopKey(topSeed, vault)`.
pub fn open_vault_top_key(
    top_seed: &Key32,
    vault_id: u64,
    key_version: u64,
    vault_top_key_sealed: Option<&str>,
) -> Result<Key32> {
    let sealed = present(vault_top_key_sealed).ok_or(CryptoError::NoKey)?;
    let top_pair = top_key_pair_from_seed(top_seed);
    open_sealed_key(sealed, &context::vault_top(vault_id, key_version), &top_pair)
}

/// A released top value (web `TeamTopRelease`).
#[derive(Debug, Clone, Copy)]
pub struct TopRelease<'a> {
    pub value: &'a Cipher,
    pub top_key_wrapped: Option<&'a str>,
    pub top_key_sealed: Option<&'a str>,
    pub key_version: Option<u64>,
}

/// Web `openTeamTopValue(topSeed, vault, uid, release)`.
pub fn open_top_value(
    top_seed: &Key32,
    vault_id: u64,
    vault_key_version: u64,
    vault_top_key_sealed: Option<&str>,
    uid: &str,
    release: TopRelease<'_>,
) -> Result<Fields> {
    let value_key = if let Some(wrapped) = present(release.top_key_wrapped) {
        let vault_top_key = open_vault_top_key(top_seed, vault_id, vault_key_version, vault_top_key_sealed)?;
        let key_version = release.key_version.unwrap_or(vault_key_version);
        aead::unwrap_key(&vault_top_key, wrapped, Some(&aad::top_key(vault_id, uid, key_version)))?
    } else if let Some(sealed) = present(release.top_key_sealed) {
        let top_pair = top_key_pair_from_seed(top_seed);
        open_sealed_key(sealed, &context::secret_top(vault_id, uid), &top_pair)?
    } else {
        return Err(CryptoError::NoKey);
    };
    let plaintext = aead::decrypt(&value_key, release.value, Some(&aad::top_value(vault_id, uid)))?;
    record::parse(&plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LE encoding of p + y0: a non-canonical y that libsodium rejects.
    fn non_canonical(y0: u8) -> [u8; 32] {
        let mut b = [0xffu8; 32];
        b[0] = 0xed + y0;
        b[31] = 0x7f;
        b
    }

    #[test]
    fn non_canonical_signing_keys_are_rejected_before_decoding() {
        for y0 in 0..19 {
            assert_eq!(
                parse_sign_public_key(&to_b64(&non_canonical(y0))).unwrap_err(),
                CryptoError::Encoding,
                "y0 = {y0}"
            );
        }
        // Sign bit set does not make it canonical.
        let mut with_sign = non_canonical(2);
        with_sign[31] |= 0x80;
        assert_eq!(
            parse_sign_public_key(&to_b64(&with_sign)).unwrap_err(),
            CryptoError::Encoding
        );
    }

    #[test]
    fn small_order_signing_keys_are_rejected() {
        // y = 1: the identity point.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            parse_sign_public_key(&to_b64(&identity)).unwrap_err(),
            CryptoError::WeakKey
        );
    }

    #[test]
    fn empty_blobs_count_as_absent() {
        assert_eq!(present(Some("")), None);
        assert_eq!(present(Some("x")), Some("x"));
        assert_eq!(present(None), None);
    }
}
