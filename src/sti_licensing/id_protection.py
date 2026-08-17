"""StiLicenseIdProtection port: salt||iv||hmac||ciphertext blobs with
PBKDF2-SHA1 (10,000 iterations) and TWO SEQUENTIAL GetBytes(32) calls
(aes key first, then hmac key -- not one 64-byte call)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

from .crypto import CryptographicError, aes_cbc_decrypt, aes_cbc_encrypt

SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32
HMAC_SIZE = 32
ITERATIONS = 10_000

# StiLicenseIdProtection.ResolveScope(): the deobfuscated default password
# (byte table XOR (i*31+75)^(i*2)).
DEFAULT_SCOPE = "pl5349_lid_a3f1c84e9d27"


def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    # Rfc2898DeriveBytes(password, salt, 10000, SHA1):
    # GetBytes(32) then GetBytes(32) -> continued PBKDF2 stream.
    stream = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt,
                                 ITERATIONS, dklen=64)
    return stream[:32], stream[32:]


def protect(plaintext: str, password: str = DEFAULT_SCOPE,
            *, salt: bytes | None = None, iv: bytes | None = None) -> str:
    if plaintext is None:
        raise ValueError("plaintext required")
    if not password:
        raise ValueError("Password must be provided.")
    salt = salt if salt is not None else os.urandom(SALT_SIZE)
    iv = iv if iv is not None else os.urandom(IV_SIZE)
    aes_key, hmac_key = _derive_keys(password, salt)
    ct = aes_cbc_encrypt(aes_key, iv, plaintext.encode("utf-8"))
    tag = hmac.new(hmac_key, salt + iv + ct, hashlib.sha256).digest()
    return base64.b64encode(salt + iv + tag + ct).decode("ascii")


def unprotect(blob: str, password: str = DEFAULT_SCOPE) -> str | None:
    if not blob or not password:
        return None
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception:
        return None
    if len(raw) < 64:
        return None
    salt, iv = raw[:16], raw[16:32]
    tag, ct = raw[32:64], raw[64:]
    try:
        aes_key, hmac_key = _derive_keys(password, salt)
        expected = hmac.new(hmac_key, salt + iv + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            return None
        return aes_cbc_decrypt(aes_key, iv, ct).decode("utf-8")
    except Exception:
        return None
