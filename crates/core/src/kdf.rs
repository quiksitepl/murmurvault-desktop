//! Key derivation: Argon2id for passphrases, libsodium `crypto_kdf` (keyed
//! BLAKE2b, NOT HKDF) for PRF outputs and team identity seeds.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::digest::consts::U32;
use blake2::digest::Mac;
use blake2::Blake2bMac;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{Key32, KEY_LEN};
use crate::{CryptoError, Result};

/// `crypto_pwhash_SALTBYTES`.
pub const SALT_LEN: usize = 16;
/// `crypto_pwhash_ALG_ARGON2ID13`: the only algorithm the web ever writes.
pub const ALG_ARGON2ID13: u32 = 2;
/// Bounds on stored params, identical to the mobile client's. They stop a
/// malicious server from pinning the CPU or exhausting memory; real vaults use
/// MODERATE (ops 3, 256 MiB).
pub const MIN_OPS: u64 = 1;
pub const MAX_OPS: u64 = 16;
/// `crypto_pwhash_MEMLIMIT_MIN`.
pub const MIN_MEM: u64 = 8192;
/// 1 GiB: far above any vault's stored params.
pub const MAX_MEM: u64 = 1 << 30;

/// Context of the passkey (PRF) wrapping keys, `crypto_kdf_CONTEXTBYTES` = 8.
pub const PRF_KDF_CONTEXT: &[u8; 8] = b"vaultkdf";

/// Argon2id parameters, persisted per vault (web `KdfParams`). `mem` is in
/// bytes, as libsodium takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algo: String,
    pub ops: u64,
    pub mem: u64,
    pub alg: u32,
}

impl KdfParams {
    /// libsodium MODERATE, the web default (config/vault.php).
    pub fn moderate() -> Self {
        Self {
            algo: "argon2id".into(),
            ops: 3,
            mem: 268_435_456,
            alg: ALG_ARGON2ID13,
        }
    }
}

/// Web `deriveKek(passphrase, salt, params)` = libsodium
/// `crypto_pwhash(32, passphrase, salt, ops, mem, alg)`.
///
/// `passphrase` is the UTF-8 bytes of what the person typed, with NO Unicode
/// normalisation (the web passes the JS string through TextEncoder). Always
/// pass the vault's stored params.
pub fn derive_kek(passphrase: &[u8], salt: &[u8], params: &KdfParams) -> Result<Key32> {
    if params.alg != ALG_ARGON2ID13
        || salt.len() != SALT_LEN
        || !(MIN_OPS..=MAX_OPS).contains(&params.ops)
        || !(MIN_MEM..=MAX_MEM).contains(&params.mem)
    {
        return Err(CryptoError::KdfParams);
    }
    // libsodium: m_cost = memlimit / 1024 (KiB, floored), one lane, v1.3.
    let m_cost = u32::try_from(params.mem / 1024).map_err(|_| CryptoError::KdfParams)?;
    let t_cost = u32::try_from(params.ops).map_err(|_| CryptoError::KdfParams)?;
    let argon_params = Params::new(m_cost, t_cost, 1, Some(KEY_LEN)).map_err(|_| CryptoError::KdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    // Allocate the block memory ourselves so an allocator refusal is an error
    // the UI can explain ("use a passkey") instead of a process abort. This
    // does not cover an overcommitting OS killing the process when the pages
    // are touched; the app runs one derivation at a time (M1 enforces that).
    let mut blocks: Vec<Block> = Vec::new();
    blocks
        .try_reserve_exact(argon.params().block_count())
        .map_err(|_| CryptoError::Kdf)?;
    blocks.resize(argon.params().block_count(), Block::default());

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let result = argon.hash_password_into_with_memory(passphrase, salt, out.as_mut(), &mut blocks);
    blocks.iter_mut().for_each(Zeroize::zeroize);
    result.map_err(|_| CryptoError::Kdf)?;
    Ok(Key32::from_bytes(*out))
}

/// libsodium `crypto_kdf_derive_from_key(32, subkey_id, ctx, key)`:
/// BLAKE2b-256 keyed with `key`, salt = LE64(subkey_id) ∥ 0⁸, personal =
/// ctx ∥ 0⁸, empty message.
pub fn kdf_derive(key: &Key32, subkey_id: u64, context: &[u8; 8]) -> Key32 {
    let mut salt = [0u8; 16];
    salt[..8].copy_from_slice(&subkey_id.to_le_bytes());
    let mut personal = [0u8; 16];
    personal[..8].copy_from_slice(context);
    let mac = <Blake2bMac<U32> as Mac>::finalize(
        Blake2bMac::<U32>::new_with_salt_and_personal(Some(key.expose()), &salt, &personal)
            .expect("32-byte key and 16-byte salt/personal are valid for BLAKE2b"),
    );
    let mut bytes = mac.into_bytes();
    let key = Key32::from_slice(&bytes).expect("BLAKE2b-256 output is 32 bytes");
    bytes.as_mut_slice().zeroize();
    key
}

/// Which wrapping key a PRF output derives (web `PrfPurpose`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrfPurpose {
    /// Subkey 1: wraps the master key (team: member key).
    MasterKey,
    /// Subkey 2: wraps the top key (team: member top seed).
    TopKey,
}

impl PrfPurpose {
    fn subkey_id(self) -> u64 {
        match self {
            Self::MasterKey => 1,
            Self::TopKey => 2,
        }
    }
}

/// Web `deriveKekFromPrf(prfOutput, purpose)`. The PRF output must be exactly
/// 32 bytes, as libsodium's `crypto_kdf_KEYBYTES` requires.
pub fn derive_kek_from_prf(prf_output: &[u8], purpose: PrfPurpose) -> Result<Key32> {
    let prf = Key32::from_slice(prf_output)?;
    Ok(kdf_derive(&prf, purpose.subkey_id(), PRF_KDF_CONTEXT))
}
