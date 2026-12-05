#!/usr/bin/env python3
"""Independent generator for quick-unlock-vectors.json (Python stdlib only).

Desktop-only KDF, see crates/core/src/quick_unlock.rs. Deterministic: device
secrets are SHA-256 / SHA-512 chains of fixed labels, not real keys.
Regenerate with:  python3 -I gen_quick_unlock_vectors.py > quick-unlock-vectors.json
then refresh the .sha256 file.
"""
import hashlib
import hmac
import json

SALT = b"murmurvault/desktop/quick-unlock/v1"
SOURCES = {"macos-se-ecdh-p256": "MacSecureEnclaveEcdh", "windows-hello-rsa": "WindowsHelloSignature"}


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def secret(label: str, size: int) -> bytes:
    out, block = b"", label.encode()
    while len(out) < size:
        block = hashlib.sha512(block).digest()
        out += block
    return out[:size]


cases = []
for n, (label, size) in enumerate([("se-ecdh", 32), ("hello-rsa2048", 256), ("se-ecdh-2", 32), ("hello-rsa3072", 384)]):
    s = secret(f"mv-qu-test:{label}", size)
    for source in SOURCES:
        for user_id, vault_id in [("1", "1"), ("42", "9f1c2d3e-4b5a-6789-8abc-def012345678"), ("8d9e", "12")]:
            info = f"mv-qu:v1:{source}:{user_id}:{vault_id}".encode()
            cases.append({
                "source": SOURCES[source],
                "user_id": user_id,
                "vault_id": vault_id,
                "secret_hex": s.hex(),
                "info": info.decode(),
                "key_hex": hkdf(SALT, s, info, 32).hex(),
            })

print(json.dumps({"salt": SALT.decode(), "algorithm": "HKDF-SHA256", "length": 32, "cases": cases}, indent=2))
