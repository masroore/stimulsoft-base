#!/usr/bin/env python3
"""Read-only inspector for Stimulsoft license keys (Reports.Engine 2026.3.x format).

Decodes an existing StiLicense.Key string, reconstructs the signed payload
("check bytes"), and verifies the embedded RSA signature against the public
moduli hardcoded in Stimulsoft.Base.dll. It cannot create keys; it only
reports facts about keys you already have.

Usage:
    python3 sti_key_inspector.py <keyfile | key string>
    python3 sti_key_inspector.py key.txt --build-date 2026-03-01

Formats handled:
    - Full license keys: Base64 -> AES-128-CBC (static obfuscation password,
      .NET PasswordDeriveBytes SHA1/100) -> signed JSON.
    - Trial keys: "STIT1:" prefix -> versioned blob (salt/iv/AES-256-CBC +
      HMAC-SHA256, PBKDF2-SHA256 100k) -> signed JSON.

Requires: cryptography (pip install cryptography)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac as hmac_mod
import json
import re
import struct
import sys
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ---------------------------------------------------------------------------
# Constants extracted from Stimulsoft.Base.dll (public material only).
# The AES "passwords" are shipped inside the DLL and serve as obfuscation;
# authenticity is proven solely by the RSA signature.
# ---------------------------------------------------------------------------

FULL_KEY_PASSWORD = "rXtk" + "xg№g" + "3o9P" + "@9Bf" + "Nt#vu"

FULL_RSA_MODULI = {
    # signature length -> (modulus b64, hash name)
    512: (
        "y42jdVPc7Yu5E04O+OT6mxLrv1RpLsm3icCeK99Amx5D8bEzziHZd8FJgShNptedlMfPIWKpb+PIa8QFBpibZaU+F+sOv/jRXUqv6AlZ53sH9fecMmLO0fxnVjruY7OAwhq9ari/CNUWZjGBYsndkm9t3tvj3pffNB1m1khGln3EpstGTad68bMgRoatmP8LMSZuRtWNaLWpBruInc3Yh4m4cZjBXBIuK9Pk+e1N714dvLaiWUv6eeXcwcH+0Jf5oS8CqXwKjA9cKYfw2LkTtGcS67oEAwA+bI3fExvMcfpcDZ/lZ0balbIQhQhoh9gK5ivVvAKeHnByjU2ef9zkSZFBY8YFY6PnTu1u2L1Ec2lRdGrd86QxU/Wqz/V4FTM/dDajZeP1i1tCbyRUBT9JU/WENiEZ8jtAOC3YVuW6u6WGg03dJIk+KZQoWA44GlQwut+IASG9yMLLniEHhK9cKZI46CWEGa0MFYXQNK0rpYBE67WLqzJ6sojOkQhuDNSnLpa2koUC1OOg3SGMSAncmG5Lqe6zJBPXywD3sidSE9MiMbY9UtrV9V3OpKeeilFHiy2zgg1DzKMoTb3cQZrF1Ot9zAUYtZLqa2atQqw/yB4AObl7va9IqbEjaHcWK7WELTTd7dq3eD64+R/4TWtcDt8Jpc0oMuoiFLOsLS6/qOk=",
        "SHA256",
    ),
    128: (
        "iyWINuM1TmfC9bdSA3uVpBG6cAoOakVOt+juHTCw/gxz/wQ9YZ+Dd9vzlMTFde6HAWD9DC1IvshHeyJSp8p4H3qXUKSC8n4oIn4KbrcxyLTy17l8Qpi0E3M+CI9zQEPXA6Y1Tg+8GVtJNVziSmitzZddpMFVr+6q8CRi5sQTiTs=",
        "SHA1",
    ),
}

TRIAL_PREFIX = "STIT1:"
TRIAL_STIK = "tR1Al" + "-S3cR3T+" + "St!mUls0ft." + "K3y/2026"
TRIAL_PBKDF2_ITERATIONS = 100_000
TRIAL_RSA_MODULUS_B64 = (
    "rTHByuWQCdtPsOe8KZuhQ/gwycyFPwRKJd8aIPvok2X/KnXv5qLtIzhK61jp/tYBILTe80qenRJ4eGEAvpWnzBtwfUhrCT4UZX6Z3AqKnDbEhhrulZPbJx1CJrSnRA+Y/5/i4At+rnkSiIKRkOC92S09WHl+YRg08cBJh5fdUUl5IzBfzkztcrwpGT7YxcZCNSxSRpzrHLsPV+7rEhgsGrigX2H0vlddWrt17JCShP9W4suvg4ylENSTXJWcf+3Fzveysdsk36EXG+Gyl0F+zoz+8ZYBidhGauuFdTTLzMdbWaNAGYezjkCyrazIsu6efmp/Ripc/eKRZRgXDdAbbQ=="
)

PRODUCT_IDENTS = {
    1: "Ultimate", 2: "Net", 3: "Wpf", 4: "Web", 5: "Silverlight", 6: "Js",
    7: "Java", 8: "Php", 9: "NetCore", 10: "Uwp", 11: "Flex", 12: "BIDesigner",
    13: "DbsJs", 14: "DbsWin", 15: "DbsWeb", 16: "BIDesktop", 17: "BIServer",
    18: "BICloud", 20: "CloudReports", 21: "CloudDashboards", 22: "Angular",
    23: "DbsAngular", 24: "DbsPhp", 25: "FormsWin", 26: "FormsWeb",
    27: "FormsJs", 28: "FormsPhp", 29: "AppsWin", 30: "AppsWeb",
}
NET_FRAMEWORK_IDENTS = {
    1, 2, 3, 4, 5, 12, 14, 15, 16, 17, 18, 20, 21, 22, 23, 29, 30, 33, 34,
}  # mirrors StiLicenseProductNetExt.IsNetFrameworkAvailable (+CloudApps=33,34 guessed-safe extras excluded)

MS_DATE_RE = re.compile(r"^/Date\((\d+)([+-]\d{4})?\)/$")


class InspectionError(Exception):
    pass


# ---------------------------------------------------------------------------
# .NET PasswordDeriveBytes(password, salt=None): PBKDF1, SHA1, 100 iterations.
# Only used with GetBytes(16) (<= SHA1 block size), where plain PBKDF1 is exact.
# ---------------------------------------------------------------------------
def dotnet_password_derive_bytes(password: str, length: int = 16, encoding: str = "utf-8") -> bytes:
    if length > 20:
        raise InspectionError("PBKDF1 shortcut only valid for <=20 bytes")
    digest = hashlib.sha1(password.encode(encoding)).digest()
    for _ in range(99):  # 100 iterations total
        digest = hashlib.sha1(digest).digest()
    return digest[:length]


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(data) + dec.finalize()
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > 16:
        raise InspectionError("bad PKCS7 padding after AES decrypt")
    return padded[:-pad_len]


# ---------------------------------------------------------------------------
# Json.NET Indented-format emitter (2-space indent, CRLF, "key": value,
# MS-date strings get \/-escaped). Used for self-validating round-trips:
# we re-emit the full JSON and require byte equality with the decrypted
# payload; only then is the signature check meaningful.
# ---------------------------------------------------------------------------
def _escape_json_string(value: str) -> str:
    out = []
    for ch in value:
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _escape_jsonnet_string(value: str) -> str:
    escaped = _escape_json_string(value)
    # Json.NET backslash-escapes '/' only inside Date tokens
    if MS_DATE_RE.match(value):
        escaped = escaped.replace("/", "\\/")
    return escaped


def _emit_jsonnet(value, indent: int, out: list) -> None:
    pad = "  " * indent
    if isinstance(value, dict):
        if not value:
            out.append("{}")
            return
        out.append("{")
        items = list(value.items())
        for idx, (k, v) in enumerate(items):
            out.append(f'\r\n{pad}  "{k}": ')
            _emit_jsonnet(v, indent + 1, out)
            if idx < len(items) - 1:
                out.append(",")
        out.append(f"\r\n{pad}}}")
    elif isinstance(value, list):
        if not value:
            out.append("[]")
            return
        out.append("[")
        for idx, item in enumerate(value):
            out.append(f"\r\n{pad}  ")
            _emit_jsonnet(item, indent + 1, out)
            if idx < len(value) - 1:
                out.append(",")
        out.append(f"\r\n{pad}]")
    elif isinstance(value, str):
        out.append(_escape_jsonnet_string(value))
    elif isinstance(value, bool):
        out.append("true" if value else "false")
    elif value is None:
        out.append("null")
    elif isinstance(value, (int, float)):
        out.append(repr(value))
    else:
        raise InspectionError(f"unsupported type: {type(value)}")


def emit_jsonnet(obj) -> str:
    out: list = []
    _emit_jsonnet(obj, 0, out)
    return "".join(out)


def parse_ms_date(value: str):
    m = MS_DATE_RE.match(value)
    if not m:
        return None
    ms = int(m.group(1))
    try:
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)
    except OverflowError:
        return None


def unescape_dates(text: str) -> str:
    return text.replace("\\/Date(", "/Date(").replace(")\\/", ")/")


def rsa_verify(modulus_b64: str, hash_name: str, data: bytes, signature: bytes) -> bool:
    n = int.from_bytes(base64.b64decode(modulus_b64), "big")
    pub = rsa.RSAPublicNumbers(65537, n).public_key()
    algo = hashes.SHA256() if hash_name == "SHA256" else hashes.SHA1()
    try:
        pub.verify(signature, data, asym_padding.PKCS1v15(), algo)
        return True
    except Exception:
        return False


def _reconstruct_check_bytes(obj: dict, original_json_text: str):
    """Round-trip self-check, then re-emit without Signature."""
    rt = emit_jsonnet(obj)
    roundtrip_ok = rt.encode("utf-8") == original_json_text.encode("utf-8")
    stripped = {k: v for k, v in obj.items() if k != "Signature" and v is not None}
    return emit_jsonnet(stripped).encode("utf-8"), roundtrip_ok


# ---------------------------------------------------------------------------
def inspect_full_key(key_text: str, build_date: datetime | None) -> int:
    print("Detected: FULL license key (StiLicense.Key)")
    raw = base64.b64decode(key_text)

    plaintext = None
    for enc in ("utf-8", "utf-16-le"):  # PasswordDeriveBytes encoding quirk fallback
        try:
            aes_key = dotnet_password_derive_bytes(FULL_KEY_PASSWORD, 16, enc)
            plaintext = aes_cbc_decrypt(aes_key, bytes(16), raw)
            break
        except Exception:
            continue
    if plaintext is None:
        raise InspectionError("AES unwrap failed: not a Stimulsoft license blob (or unsupported password encoding)")

    json_text = plaintext.decode("utf-8")
    obj = json.loads(unescape_dates(json_text), object_pairs_hook=dict)
    print("\n-- Claims --")
    for k, v in obj.items():
        if k == "Signature":
            continue
        if k in ("ProductLogo", "ProductFavIcon") and isinstance(v, str):
            print(f"  {k}: <{len(v)} base64 chars>")
        elif isinstance(v, str) and (d := parse_ms_date(v)):
            print(f"  {k}: {d.isoformat()}")
        elif k == "Products" and isinstance(v, list):
            print("  Products:")
            for p in v:
                exp = parse_ms_date(p.get("ExpirationDate", "")) if isinstance(p, dict) else None
                ident = p.get("Ident") if isinstance(p, dict) else None
                name = PRODUCT_IDENTS.get(ident, f"Unknown({ident})")
                print(f"    - {name:<16} expires {exp.date() if exp else '?'}")
        else:
            print(f"  {k}: {v}")

    signature_b64 = obj.get("Signature")
    if not signature_b64:
        print("\nSignature: MISSING -> treated as unlicensed by the engine")
        return 1
    signature = base64.b64decode(signature_b64)
    profile = FULL_RSA_MODULI.get(len(signature))
    if profile is None:
        print(f"\nSignature: {len(signature)} bytes (unknown profile; expected 128 or 512)")
        return 1

    check_bytes, roundtrip_ok = _reconstruct_check_bytes(obj, json_text)
    print(f"\nSigned payload reconstruction: {'byte-exact' if roundtrip_ok else 'MISMATCH (signature verdict unreliable)'}")
    if roundtrip_ok:
        ok = rsa_verify(profile[0], profile[1], check_bytes, signature)
        print(f"RSA signature ({profile[1]}, {len(signature) * 8}-bit key): {'VALID' if ok else 'INVALID'}")
    else:
        ok = False

    # Entitlement mirror: StiLicenseKeyValidator.IsValidOnNetFramework
    if build_date:
        products = obj.get("Products") or []
        covered = [
            p for p in products
            if isinstance(p, dict)
            and p.get("Ident") in NET_FRAMEWORK_IDENTS
            and (parse_ms_date(p.get("ExpirationDate", "")) or datetime.min.replace(tzinfo=timezone.utc)) > build_date
        ]
        verdict = "covers" if covered else "does NOT cover"
        print(f"Entitlement vs build {build_date.date()}: {verdict} this .NET Framework library version")
    print("\nNotes: username blacklist (Maps/data) not included in this check;")
    print("the engine also re-verifies the signature at export time.")
    return 0 if ok else 1


def inspect_trial_key(key_text: str) -> int:
    print("Detected: TRIAL license key (STIT1:)")
    blob = base64.b64decode(key_text[len(TRIAL_PREFIX):])
    if len(blob) < 84:
        raise InspectionError("trial blob malformed (too short)")
    version = blob[0]
    salt, iv = blob[4:20], blob[20:36]
    ct = blob[36:-32]
    tag = blob[-32:]
    print(f"  blob version: {version}, salt: {salt.hex()[:16]}..., iv: {iv.hex()[:16]}...")

    keys = hashlib.pbkdf2_hmac("sha256", TRIAL_STIK.encode(), salt, TRIAL_PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = keys[:32], keys[32:]
    aad = b"STIT1:" + bytes([version])

    expected = hmac_mod.new(mac_key, aad + salt + iv + ct, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(expected, tag):
        raise InspectionError("HMAC-SHA256 authentication failed -> blob tampered or wrong STIK")
    print("  HMAC-SHA256 tag: VALID")

    json_text = aes_cbc_decrypt(enc_key, iv, ct).decode("utf-8")
    obj = json.loads(unescape_dates(json_text), object_pairs_hook=dict)
    print("\n-- Claims --")
    start = parse_ms_date(obj.get("StartDate", ""))
    end = parse_ms_date(obj.get("EndDate", ""))
    print(f"  UserName: {obj.get('UserName')}")
    print(f"  StartDate: {start.isoformat() if start else '?'}")
    print(f"  EndDate:   {end.isoformat() if end else '?'}")

    signature = base64.b64decode(obj.get("Signature", "")) if obj.get("Signature") else b""
    check_bytes, roundtrip_ok = _reconstruct_check_bytes(obj, json_text)
    print(f"\nSigned payload reconstruction: {'byte-exact' if roundtrip_ok else 'MISMATCH'}")
    ok = roundtrip_ok and rsa_verify(TRIAL_RSA_MODULUS_B64, "SHA256", check_bytes, signature)
    print(f"RSA signature (SHA256, 2048-bit): {'VALID' if ok else 'INVALID'}")

    now = datetime.now(timezone.utc)
    if start and end:
        period_ok = start < end and start <= now + timedelta(days=7)
        if now >= end:
            phase = "Expired"
        elif (end - now) <= timedelta(days=15):
            phase = "Reminder"
        else:
            phase = "Silent"
        print(f"Period checks (start<end, start<=now+7d): {'OK' if period_ok else 'FAIL'}; phase: {phase}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect an existing Stimulsoft license key")
    ap.add_argument("key", help="key string, or path to a file containing it")
    ap.add_argument("--build-date", help="library build date YYYY-MM-DD for entitlement check")
    args = ap.parse_args()

    try:
        with open(args.key, "r", encoding="utf-8") as fh:
            key_text = fh.read().strip()
    except (OSError, UnicodeDecodeError):
        key_text = args.key.strip()

    build_date = None
    if args.build_date:
        build_date = datetime.strptime(args.build_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)

    try:
        if key_text.startswith(TRIAL_PREFIX):
            return inspect_trial_key(key_text)
        return inspect_full_key(key_text, build_date)
    except InspectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: unparseable key ({exc})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
