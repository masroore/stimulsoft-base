"""Crypto layer: StiCryptHelper, PasswordDeriveBytes, trial blob envelope.

Port of Stimulsoft.Base.Licenses.StiCryptHelper and the envelope parts of
StiTrialLicenseKey (Encrypt/Decrypt/DeriveKeys/ComputeTag/Serialize/
Deserialize). All parameters byte-faithful to the 2026.3.2 assembly:

  full keys : Aes.Create() -> CBC / PKCS7 / 128-bit key / zero IV, with
              key = new PasswordDeriveBytes(stik, null).GetBytes(16)
              (PBKDF1-SHA1 iterated 100 times; exact for <= 20 bytes).
  trial keys: "STIT1:" + base64( 01 00 00 00 | salt(16) | iv(16) |
              AES-256-CBC ct | HMAC-SHA256 tag(32) ) where enc/mac keys are
              PBKDF2-SHA256(stik, salt, 100000).GetBytes(64) split 32/32
              and the tag covers aad+salt+iv+ct with aad = "STIT1:" + ver.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# StiLicenseObject.CreateStik() -- obfuscation password for full keys.
FULL_STIK = "rXtk" + "xg№g" + "3o9P" + "@9Bf" + "Nt#vu"
# StiCryptHelper.CreateStik() -- its own default when no password is given.
HELPER_STIK = "fheu" + "r89f" + "hsod" + "ifjs" + "04ej" + "fdsz" + "ifhv" + "8urg"
# StiTrialLicenseKey.Stik
TRIAL_STIK = "tR1Al" + "-S3cR3T+" + "St!mUls0ft." + "K3y/2026"

TRIAL_PREFIX = "STIT1:"
TRIAL_BLOB_VERSION = 1
TRIAL_PBKDF2_ITERATIONS = 100_000
TRIAL_HEADER_SIZE = 4      # version byte + reserved byte + reserved short
TRIAL_SALT_SIZE = 16
TRIAL_IV_SIZE = 16
TRIAL_TAG_SIZE = 32
TRIAL_MIN_BLOB = 84


class CryptographicError(Exception):
    """Mirrors System.Security.Cryptography.CryptographicException."""


def password_derive_bytes(password: str, length: int = 16,
                          encoding: str = "utf-8") -> bytes:
    """System.Security.Cryptography.PasswordDeriveBytes(password, salt=None)
    with SHA1 and the default 100 iterations, GetBytes(length).

    .NET's PBKDF1 extension is the plain iterated digest for the first
    block (<= hash size, 20 bytes for SHA1), which is all the license
    code ever requests (16 bytes)."""
    if not 1 <= length <= 20:
        raise ValueError("PBKDF1 shortcut only valid for <=20 bytes")
    digest = hashlib.sha1(password.encode(encoding)).digest()
    for _ in range(99):
        digest = hashlib.sha1(digest).digest()
    return digest[:length]


def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % 16:
        raise CryptographicError("bad block length after AES decrypt")
    pad_len = data[-1]
    if not 1 <= pad_len <= 16 or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise CryptographicError("bad PKCS7 padding after AES decrypt")
    return data[:-pad_len]


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(_pkcs7_pad(data)) + enc.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        raise CryptographicError("data not a multiple of the block length")
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return _pkcs7_unpad(dec.update(data) + dec.finalize())


# ---------------------------------------------------------------------------
# StiCryptHelper (full-key container)
# ---------------------------------------------------------------------------
def sti_crypt_helper_encrypt(data: bytes, password: str) -> bytes:
    key = password_derive_bytes(password, 16)
    return aes_cbc_encrypt(key, bytes(16), data)


def sti_crypt_helper_decrypt(data: bytes, password: str) -> bytes:
    if len(data) % 16:
        raise CryptographicError("data not a multiple of the block length")
    key = password_derive_bytes(password, 16)
    return aes_cbc_decrypt(key, bytes(16), data)


def from_base64_string(text: str) -> bytes:
    """Convert.FromBase64String parity: ASCII whitespace tolerated,
    any other non-alphabet character is fatal."""
    compact = re.sub(r"[ \t\r\n]+", "", text)
    return base64.b64decode(compact, validate=True)


def to_base64_string(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# ---------------------------------------------------------------------------
# StiLicenseObject container API (full keys)
# ---------------------------------------------------------------------------
def encrypt_to_string(json_bytes: bytes, stik: str = FULL_STIK) -> str:
    return to_base64_string(sti_crypt_helper_encrypt(json_bytes, stik))


def decrypt_from_string(key_text: str, stik: str = FULL_STIK) -> bytes:
    return sti_crypt_helper_decrypt(from_base64_string(key_text), stik)


# ---------------------------------------------------------------------------
# Trial blob envelope (StiTrialLicenseKey internals)
# ---------------------------------------------------------------------------
def _derive_keys(salt: bytes) -> tuple[bytes, bytes]:
    keys = hashlib.pbkdf2_hmac("sha256", TRIAL_STIK.encode(), salt,
                               TRIAL_PBKDF2_ITERATIONS, dklen=64)
    return keys[:32], keys[32:]


def _build_aad(version: int) -> bytes:
    return TRIAL_PREFIX.encode("ascii") + bytes([version])


def _compute_tag(mac_key: bytes, *chunks: bytes) -> bytes:
    return hmac.new(mac_key, b"".join(chunks), hashlib.sha256).digest()


def trial_serialize(json_bytes: bytes, *, salt: bytes | None = None,
                    iv: bytes | None = None, version: int = TRIAL_BLOB_VERSION,
                    ) -> str:
    salt = salt if salt is not None else os.urandom(TRIAL_SALT_SIZE)
    iv = iv if iv is not None else os.urandom(TRIAL_IV_SIZE)
    enc_key, mac_key = _derive_keys(salt)
    ct = aes_cbc_encrypt(enc_key, iv, json_bytes)
    aad = _build_aad(version)
    tag = _compute_tag(mac_key, aad, salt, iv, ct)
    header = struct.pack("<BBh", version, 0, 0)  # Write(1); Write(0); Write((short)0)
    return TRIAL_PREFIX + to_base64_string(header + salt + iv + ct + tag)


def trial_deserialize(prefixed: str) -> tuple[bytes, int]:
    """Returns (plaintext_json_bytes, version). Raises CryptographicError on
    any structural or authentication failure, like the .NET parser."""
    if not prefixed.startswith(TRIAL_PREFIX):
        raise CryptographicError("not a trial key string")
    blob = from_base64_string(prefixed[len(TRIAL_PREFIX):])
    if len(blob) < TRIAL_MIN_BLOB:
        raise CryptographicError("Trial blob is malformed.")
    version = blob[0]
    if version != TRIAL_BLOB_VERSION:
        raise CryptographicError(f"Unsupported trial blob version: {version}")
    salt = blob[TRIAL_HEADER_SIZE:TRIAL_HEADER_SIZE + TRIAL_SALT_SIZE]
    iv = blob[TRIAL_HEADER_SIZE + TRIAL_SALT_SIZE:
              TRIAL_HEADER_SIZE + TRIAL_SALT_SIZE + TRIAL_IV_SIZE]
    ct_with_tag = blob[TRIAL_HEADER_SIZE + TRIAL_SALT_SIZE + TRIAL_IV_SIZE:]
    if len(ct_with_tag) < 48:
        raise CryptographicError("Trial blob is too short.")
    ct, tag = ct_with_tag[:-TRIAL_TAG_SIZE], ct_with_tag[-TRIAL_TAG_SIZE:]
    enc_key, mac_key = _derive_keys(salt)
    expected = _compute_tag(mac_key, _build_aad(version), salt, iv, ct)
    if not hmac.compare_digest(expected, tag):
        raise CryptographicError("Trial blob authentication failed.")
    return aes_cbc_decrypt(enc_key, iv, ct), version
