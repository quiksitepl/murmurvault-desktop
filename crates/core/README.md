# murmurvault-core

Vault crypto for the MurmurVault desktop app, ported from the web client's
libsodium code (`resources/js/vault/crypto/**` in the web repo). No Tauri
dependency; `cargo test -p murmurvault-core` runs everywhere.

| Piece | Construction |
|---|---|
| Passphrase KEK | Argon2id v1.3, stored per-vault `kdf_params` (`mem` in bytes, floored to KiB), 1 lane, 32-byte output |
| Passkey KEK | libsodium `crypto_kdf_derive_from_key` (keyed BLAKE2b, context `vaultkdf`, subkey 1 = MK, 2 = TK). Not HKDF. |
| AEAD | XChaCha20-Poly1305-IETF, 24-byte random nonce |
| Wrapped key | base64url(nonce ∥ ct ∥ tag), no AAD (private) / `t1:…` AAD (team) |
| Payload AAD | `"{uid}:soft"`, `"{uid}:top"`; team `t1:{vault}:{uid}:…` |
| Team identity | `crypto_kdf` context `mvteam01` (1 box, 2 sign, 3 top) → `crypto_box_seed_keypair` / Ed25519 |
| Sealed keys | standard `crypto_box_seal` boxes, plaintext = key ∥ context, context checked in constant time |

All of it is pure Rust (RustCrypto + dalek, with their `zeroize` features on
so BLAKE2b/SHA-512/Poly1305 state is wiped). Keys live in `Key32` /
`SecretBytes`, which zero on drop and redact `Debug`; record JSON is built in
a writer that wipes every buffer it outgrows.

Decoding follows the web's `TextDecoder` + `JSON.parse`: a leading BOM is
ignored, and lone UTF-16 surrogate escapes become U+FFFD (a Rust `String`
cannot hold them). Empty key blobs count as absent, like JS truthiness.
Ed25519 public keys must be canonical and not small-order, as in libsodium.

Known limits for M1: no `mlock`/`VirtualLock` yet; serde_json's parse scratch
buffer is not wiped; unknown record keys are dropped (M3 must keep them);
stack temporaries inside dependencies are not wiped.

## Golden vectors

`tests/fixtures/*.json` are vendored byte for byte from the web repo and pinned
by sha256 (`tests/fixtures/SOURCE` names the commit). The tests:

- decrypt every private and team case (passphrase → KEK → MK → verifier, PRF →
  MK/TK, soft/top payloads, member key, identity, fingerprint, top-key
  signature, sealed vault keys, both access paths, rekey);
- re-run the web generators with the same seeded RNG
  (`randombytes_buf_deterministic` = ChaCha20-IETF, nonce `LibsodiumDRG`) and
  check that every stored byte, including sealed boxes and signatures, comes
  out identical. That proves the encrypt paths, not just decryption.

Never edit a fixture by hand. When the web bumps `VECTORS_VERSION` or
`TEAM_VECTORS_VERSION`, copy the new file, update its `.sha256` and `SOURCE`.
