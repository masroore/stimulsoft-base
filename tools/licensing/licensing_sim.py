#!/usr/bin/env python3
"""Byte-faithful simulation of the Stimulsoft license-key pipeline (educational).

Re-implements the exact container format, JSON encoding and signature scheme
used by Stimulsoft.Base 2026.3.x, anchored to RSA keypairs this script
generates itself. Keys minted here are structurally identical to vendor keys,
but their signatures cannot verify against the moduli hardcoded in the real
assembly, so nothing produced here is accepted by a genuine Stimulsoft engine.

Pipeline (mirrors the assembly):
    creation : claims -> Json.NET-style indented JSON (2-space indent, CRLF,
               PascalCase, /Date(ms)/ MS dates) in the canonical typed
               property order of StiLicenseKey / StiTrialLicenseKey ->
               RSA PKCS#1v15/SHA-256 over the typed view minus Signature
               (GetCheckBytes) -> full key: AES-128-CBC with the DLL's
               static obfuscation password (PasswordDeriveBytes
               PBKDF1-SHA1 x100, zero IV) -> base64; trial key: "STIT1:" +
               versioned blob (salt/iv/AES-256-CBC + HMAC-SHA256 tag,
               PBKDF2-SHA256 100k over the DLL's STIK)
    validate : unwrap with the same static secrets -> parse -> re-emit the
               JSON byte-exactly (round-trip self-check) -> verify the RSA
               signature against THIS script's own anchors -> UserName gate
               (empty or Maps.data-blacklisted names are rejected; pass
               --dll to extract the blacklist) -> entitlement anchored on
               StiVersion.Created (2026-08-11) & trial-phase checks mirroring
               StiTrialLicenseValidator / StiTrialState

Commands:
    init                  generate the sim RSA anchors (4096-bit full, 2048-bit trial)
    make                  create a full license key
    maketrial             create sample trial keys for testing
    verify KEY            validate a license string end to end
    demo                  full lifecycle demonstration

Format primitives (passwords, JSON emitter, product tables) are imported from
sti_key_inspector.py so both tools share one source of truth.

Requires: cryptography (pip install cryptography)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac as hmac_mod
import json
import math
import os
import struct
import sys
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from sti_key_inspector import (
    FULL_KEY_PASSWORD,
    NET_FRAMEWORK_IDENTS,
    PRODUCT_IDENTS,
    STI_VERSION_CREATED,
    TRIAL_PBKDF2_ITERATIONS,
    TRIAL_PREFIX,
    TRIAL_STIK,
    aes_cbc_decrypt,
    dotnet_password_derive_bytes,
    emit_jsonnet,
    extract_blacklist_from_dll,
    normalize_full_key,
    normalize_trial_key,
    parse_ms_date,
    strict_b64decode,
    unescape_dates,
)

FULL_PRIV_PATH = "sim_vendor_private.pem"
FULL_PUB_PATH = "sim_vendor_public.pem"
TRIAL_PRIV_PATH = "sim_trial_private.pem"
TRIAL_PUB_PATH = "sim_trial_public.pem"

# Engine writes: version byte 1, one reserved byte and one reserved short
# (all zero) -> 01 00 00 00, then salt(16) iv(16) ct tag(32).
TRIAL_BLOB_VERSION = 1

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
TODAY = datetime.now(timezone.utc)
# Entitlement anchor: mirrors StiVersion.Created, the build date hardcoded
# in Stimulsoft.Base 2026.3.2 (ExpirationDate > Created gates every check).
# Overridable per-run with --build-date.
SIM_LIB_BUILD_DATE = STI_VERSION_CREATED


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return strict_b64decode(text)  # Convert.FromBase64String parity


def ms_date(dt: datetime) -> str:
    """Claim value as a Json.NET Microsoft date: /Date(unix_millis)/."""
    ms = int((dt - EPOCH) / timedelta(milliseconds=1))
    return f"/Date({ms})/"


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    data = data + bytes([pad_len]) * pad_len
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def full_aes_key() -> bytes:
    # Same derivation the assembly uses: PasswordDeriveBytes(password, salt=None)
    # -> PBKDF1-SHA1, 100 iterations, first 16 bytes.
    return dotnet_password_derive_bytes(FULL_KEY_PASSWORD, 16, "utf-8")


def wrap_full(json_bytes: bytes) -> str:
    return b64e(aes_cbc_encrypt(full_aes_key(), bytes(16), json_bytes))


def unwrap_full(key_text: str) -> bytes:
    return aes_cbc_decrypt(full_aes_key(), bytes(16), b64d(key_text))


def wrap_trial(json_bytes: bytes) -> str:
    salt = os.urandom(16)
    keys = hashlib.pbkdf2_hmac("sha256", TRIAL_STIK.encode(), salt,
                               TRIAL_PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = keys[:32], keys[32:]
    iv = os.urandom(16)
    ct = aes_cbc_encrypt(enc_key, iv, json_bytes)
    header = struct.pack("<I", TRIAL_BLOB_VERSION)
    aad = TRIAL_PREFIX.encode() + bytes([TRIAL_BLOB_VERSION])
    tag = hmac_mod.new(mac_key, aad + salt + iv + ct, hashlib.sha256).digest()
    return TRIAL_PREFIX + b64e(header + salt + iv + ct + tag)


def unwrap_trial(key_text: str) -> bytes:
    blob = b64d(key_text[len(TRIAL_PREFIX):])
    if len(blob) < 84:
        raise ValueError("trial blob malformed (too short)")
    version = blob[0]
    salt, iv = blob[4:20], blob[20:36]
    ct, tag = blob[36:-32], blob[-32:]
    keys = hashlib.pbkdf2_hmac("sha256", TRIAL_STIK.encode(), salt,
                               TRIAL_PBKDF2_ITERATIONS, dklen=64)
    enc_key, mac_key = keys[:32], keys[32:]
    aad = TRIAL_PREFIX.encode() + bytes([version])
    expected = hmac_mod.new(mac_key, aad + salt + iv + ct, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(expected, tag):
        raise ValueError("HMAC-SHA256 authentication failed")
    return aes_cbc_decrypt(enc_key, iv, ct)


def load_priv(path: str):
    with open(path, "rb") as fh:
        return serialization.load_pem_private_key(fh.read(), password=None)


def load_pub(path: str):
    with open(path, "rb") as fh:
        return serialization.load_pem_public_key(fh.read())


def require_anchors() -> None:
    missing = [p for p in (FULL_PRIV_PATH, FULL_PUB_PATH,
                           TRIAL_PRIV_PATH, TRIAL_PUB_PATH) if not os.path.exists(p)]
    if missing:
        sys.exit(f"sim RSA anchors missing ({', '.join(missing)}); "
                 f"run: python3 licensing_sim.py init")


def sign(priv, payload: bytes) -> bytes:
    return priv.sign(payload, asym_padding.PKCS1v15(), hashes.SHA256())


def check_signature(pub, payload: bytes, signature: bytes) -> bool:
    try:
        pub.verify(signature, payload, asym_padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


def check_bytes(claims: dict, trial: bool = False) -> bytes:
    """Signed payload: the engine's GetCheckBytes -- the typed property view
    (JsonProperty order, nulls dropped, .NET defaults filled) minus Signature."""
    normalizer = normalize_trial_key if trial else normalize_full_key
    return emit_jsonnet(normalizer(claims, drop_signature=True)).encode("utf-8")


# ---------------------------------------------------------------------------
def cmd_init(_args) -> None:
    # Key sizes mirror the vendor profiles so signature lengths select the
    # same verification path: full = 4096-bit, trial = 2048-bit.
    pairs = [
        (rsa.generate_private_key(public_exponent=65537, key_size=4096),
         FULL_PRIV_PATH, FULL_PUB_PATH),
        (rsa.generate_private_key(public_exponent=65537, key_size=2048),
         TRIAL_PRIV_PATH, TRIAL_PUB_PATH),
    ]
    for priv, priv_path, pub_path in pairs:
        with open(priv_path, "wb") as fh:
            fh.write(priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
        with open(pub_path, "wb") as fh:
            fh.write(priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"wrote {priv_path} and {pub_path}")


def cmd_make(args) -> None:
    require_anchors()
    name_to_ident = {name: ident for ident, name in PRODUCT_IDENTS.items()}
    unknown = [p for p in args.products if p not in name_to_ident]
    if unknown:
        sys.exit(f"unknown product(s) {unknown}; "
                 f"choose from: {', '.join(sorted(name_to_ident))}")
    expires = TODAY + timedelta(days=args.days)
    # Canonical typed layout (StiLicenseKey): ActivationDate(Order=1, the
    # constructor always sets DateTime.Today), Signature(2), Owner(3),
    # UserName(4), Products(5) with ExpirationDate before Ident (declaration
    # order on StiLicenseProduct). Nulls are dropped on serialization.
    claims = {
        "ActivationDate": ms_date(TODAY),
        "Owner": args.owner,
        "UserName": args.user,
        "Products": [
            {"ExpirationDate": ms_date(expires), "Ident": name_to_ident[p]}
            for p in args.products
        ],
    }
    signed = dict(claims)
    signed["Signature"] = b64e(sign(load_priv(FULL_PRIV_PATH), check_bytes(claims)))
    print(wrap_full(emit_jsonnet(normalize_full_key(signed)).encode("utf-8")))


def cmd_maketrial(args) -> None:
    require_anchors()
    priv = load_priv(TRIAL_PRIV_PATH)
    scenarios = [
        ("fresh      (30d left, Silent  )", 30),
        ("reminder   (10d left, Reminder)", 10),
        ("last-day   ( 1d left, Reminder)", 1),
        ("expired    (overdue,  Expired )", -5),
    ]
    print("# Sample trial keys for testing the validator\n")
    for label, days in scenarios[: args.count or len(scenarios)]:
        claims = {
            "UserName": f"trial-{days:+d}d@example.com",
            "StartDate": ms_date(TODAY + timedelta(days=days - 30)),
            "EndDate": ms_date(TODAY + timedelta(days=days)),
        }
        body = normalize_trial_key({**claims, "Signature": b64e(sign(priv, check_bytes(claims, trial=True)))})
        print(f"## {label}")
        print(wrap_trial(emit_jsonnet(body).encode("utf-8")))
        print()


def print_claims(claims: dict) -> None:
    print("-- Claims --")
    for k, v in claims.items():
        if k == "Signature":
            continue
        if k == "Products" and isinstance(v, list):
            print("  Products:")
            for p in v:
                exp = parse_ms_date(p.get("ExpirationDate", "")) if isinstance(p, dict) else None
                ident = p.get("Ident") if isinstance(p, dict) else None
                name = PRODUCT_IDENTS.get(ident, f"Unknown({ident})")
                print(f"    - {name:<16} expires {exp.date() if exp else '?'}")
        elif isinstance(v, str) and (d := parse_ms_date(v)):
            print(f"  {k}: {d.isoformat()}")
        else:
            print(f"  {k}: {v}")


def _report(claims: dict, json_text: str, build_date: datetime) -> int:
    print_claims(claims)
    roundtrip_ok = emit_jsonnet(claims).encode("utf-8") == json_text.encode("utf-8")
    print(f"\nSigned payload reconstruction: "
          f"{'byte-exact' if roundtrip_ok else 'MISMATCH (signature verdict unreliable)'}")

    trial_track = claims.get("StartDate") is not None or claims.get("EndDate") is not None
    ok = False
    signature = b64d(claims["Signature"]) if claims.get("Signature") else b""
    if roundtrip_ok and signature:
        if len(signature) == 512:
            pub, label = load_pub(FULL_PUB_PATH), "full anchor (4096-bit)"
        elif len(signature) == 256:
            pub, label = load_pub(TRIAL_PUB_PATH), "trial anchor (2048-bit)"
        else:
            pub, label = None, f"no {len(signature) * 8}-bit sim anchor"
        if pub is not None:
            ok = check_signature(pub, check_bytes(claims, trial=trial_track), signature)
            print(f"RSA signature (PKCS1v15, SHA-256, {label}): "
                  f"{'VALID' if ok else 'INVALID'}")
        else:
            print(f"RSA signature: {len(signature)} bytes, {label}")

    if trial_track:  # StiTrialLicenseValidator + StiTrialState mirror
        start = parse_ms_date(claims.get("StartDate", ""))
        end = parse_ms_date(claims.get("EndDate", ""))
        period_ok = bool(start and end) and start < end and start <= TODAY + timedelta(days=7)
        if start and end:
            if TODAY >= end:
                phase, days_left = "Expired", 0  # GetDaysLeft clamps to 0
            else:
                days_left = math.ceil((end - TODAY).total_seconds() / 86400)
                phase = "Reminder" if (end - TODAY) <= timedelta(days=15) else "Silent"
            print(f"Period sanity: {'OK' if period_ok else 'FAIL'}; "
                  f"phase: {phase} ({days_left}d left)")
        else:
            phase = "Unknown"
            print("Period sanity: FAIL (missing/unparseable dates)")
        if phase == "Expired":
            print("Export decision: REPLACE ALL PAGES with red 'trial over' text")
        else:
            print("Export decision: allow, draw diagonal DEMO watermark")
        return 0 if (ok and period_ok and phase != "Expired") else 1

    # full track: UserName gate (StiLicense.IsValidUserName mirror)
    user_name = claims.get("UserName")
    user_ok = isinstance(user_name, str) and bool(user_name.strip())
    if not user_ok:
        print("UserName check: EMPTY -> the engine rejects this key")
    elif sim_blacklist is not None:
        digest = hashlib.md5(user_name.strip().lower().encode("utf-8")).hexdigest()
        blacklisted = digest in sim_blacklist
        print(f"UserName check: MD5 {digest} "
              f"{'BLACKLISTED' if blacklisted else 'not blacklisted'}")
        user_ok = not blacklisted
    else:
        print("UserName check: present (blacklist only checked with --dll)")

    # entitlement mirror: IsValidOnNetFramework (ExpirationDate > build date)
    entitled = [
        PRODUCT_IDENTS.get(p["Ident"], f"Unknown({p['Ident']})")
        for p in claims.get("Products", [])
        if isinstance(p, dict) and p.get("Ident") in NET_FRAMEWORK_IDENTS
        and (parse_ms_date(p.get("ExpirationDate", ""))
             or datetime.min.replace(tzinfo=timezone.utc)) > build_date
    ]
    print(f"Entitlement vs build {build_date.date()}: {entitled or 'NONE'}")
    print("Export decision:", "clean output" if (ok and user_ok and entitled)
          else "draw diagonal DEMO watermark")
    return 0 if (ok and user_ok and entitled) else 1


# Optional Maps.data blacklist, loaded by verify --dll (engine gate mirror).
sim_blacklist: set[str] | None = None


def cmd_verify(args) -> int:
    global sim_blacklist
    require_anchors()
    if args.dll:
        sim_blacklist = extract_blacklist_from_dll(args.dll)
        print(f"-- Maps.data username blacklist: {len(sim_blacklist)} MD5 entries loaded --")
    text = args.key.strip()
    try:
        json_bytes = unwrap_trial(text) if text.startswith(TRIAL_PREFIX) else unwrap_full(text)
    except Exception as exc:
        print(f"error: unparseable key ({exc})", file=sys.stderr)
        return 2
    json_text = json_bytes.decode("utf-8")
    claims = json.loads(unescape_dates(json_text), object_pairs_hook=dict)
    build_date = (datetime.strptime(args.build_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                  if args.build_date else SIM_LIB_BUILD_DATE)
    return _report(claims, json_text, build_date)


def cmd_demo(_args) -> None:
    print("== 1. sim RSA anchors (full 4096-bit, trial 2048-bit) ==")
    cmd_init(_args)
    print("\n== 2. mint a full license (30-day 'Net' subscription, canonical form) ==")
    claims = {
        "ActivationDate": ms_date(TODAY),
        "Owner": "ACME",
        "UserName": "dev@acme.test",
        "Products": [{"ExpirationDate": ms_date(TODAY + timedelta(days=30)), "Ident": 2}],
    }
    signed = dict(claims)
    signed["Signature"] = b64e(sign(load_priv(FULL_PRIV_PATH), check_bytes(claims)))
    key = wrap_full(emit_jsonnet(normalize_full_key(signed)).encode("utf-8"))
    print(key[:80] + "...")
    print("\n== 3. verify it ==")
    json_text = unwrap_full(key).decode("utf-8")
    parsed = json.loads(unescape_dates(json_text), object_pairs_hook=dict)
    rc1 = _report(parsed, json_text, SIM_LIB_BUILD_DATE)
    print("\n== 4. tamper with it ==")
    tampered = dict(parsed)
    tampered["Products"] = [{"ExpirationDate": ms_date(TODAY + timedelta(days=3650)),
                             "Ident": 2}]
    forged_ok = check_signature(load_pub(FULL_PUB_PATH), check_bytes(tampered),
                                b64d(tampered["Signature"]))
    print(f"forged 10-year expiry passes signature: {forged_ok}")
    print("\n== 5. cross-check with the read-only inspector ==")
    print("python3 sti_key_inspector.py <keyfile>")
    print("  expected: parses, byte-exact reconstruction, canonical typed form,")
    print("  RSA INVALID vs vendor moduli (sim anchor, as designed)")
    print(f"\ndemo done (exit codes: license ok={rc1 == 0}, forgery rejected={not forged_ok})")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in [("init", cmd_init), ("demo", cmd_demo)]:
        sub.add_parser(name).set_defaults(fn=fn)
    p = sub.add_parser("make")
    p.add_argument("--owner", default="Example Corp")
    p.add_argument("--user", default="dev@example.com")
    p.add_argument("--products", nargs="+", default=["Net"])
    p.add_argument("--days", type=int, default=365)
    p.set_defaults(fn=cmd_make)
    p = sub.add_parser("maketrial", help="print sample trial keys for testing")
    p.add_argument("--count", type=int, default=0)
    p.set_defaults(fn=cmd_maketrial)
    p = sub.add_parser("verify")
    p.add_argument("key")
    p.add_argument("--build-date")
    p.add_argument("--dll", metavar="ASSEMBLY",
                   help="extract the Maps.data MD5 blacklist from this "
                        "Stimulsoft.Base.dll for the UserName gate")
    p.set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    rc = args.fn(args)
    if isinstance(rc, int):
        sys.exit(rc)


if __name__ == "__main__":
    main()
