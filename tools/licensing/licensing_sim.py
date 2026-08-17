#!/usr/bin/env python3
"""Generic software-licensing scheme simulation (educational).

Implements the same architecture observed in commercial licensing systems,
with keys this script generates itself. Nothing here is compatible with any
real vendor product.

Pipeline:
    creation : claims JSON -> canonical bytes -> RSA sign (PKCS1v15/SHA256)
               -> AES-256-GCM wrap (PBKDF2 master password) -> base64 string
    validate : base64 -> unwrap -> parse -> verify signature against the
               vendor public key -> entitlement & expiry checks
    trial    : "TRIAL:" prefixed blob with start/end dates, signed the same
               way, plus a Silent/Reminder/Expired phase clock

Commands:
    init                  generate a vendor RSA keypair (vendor_key.pem files)
    make                  create a product license
    maketrial             create sample trial keys for testing
    verify KEY            validate a license string end to end
    demo                  full lifecycle demonstration

Requires: cryptography (pip install cryptography)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

TRIAL_PREFIX = "TRIAL:"
PRIV_PATH = "sim_vendor_private.pem"
PUB_PATH = "sim_vendor_public.pem"

TODAY = datetime.now(timezone.utc)
# Simulated "build date" of the library being licensed. Entitlement mirrors
# the subscription model: only library builds older than this are covered.
SIM_LIB_BUILD_DATE = TODAY - timedelta(days=30)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def canonical(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")


def wrap(payload: bytes, password: str) -> str:
    salt = os.urandom(16)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 200_000).derive(password.encode())
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, payload, None)
    return b64e(salt + nonce + ct)


def unwrap(blob_text: str, password: str) -> bytes:
    blob = b64d(blob_text)
    salt, nonce, ct = blob[:16], blob[16:28], blob[28:]
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 200_000).derive(password.encode())
    return AESGCM(key).decrypt(nonce, ct, None)


def load_keys():
    if not (os.path.exists(PRIV_PATH) and os.path.exists(PUB_PATH)):
        sys.exit("vendor keypair missing; run: python3 licensing_sim.py init")
    with open(PRIV_PATH, "rb") as fh:
        priv = serialization.load_pem_private_key(fh.read(), password=None)
    return priv, priv.public_key()


def sign(priv, payload: bytes) -> str:
    return b64e(priv.sign(payload, asym_padding.PKCS1v15(), hashes.SHA256()))


def check_signature(pub, payload: bytes, signature_b64: str) -> bool:
    try:
        pub.verify(b64d(signature_b64), payload,
                   asym_padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def iso(days_from_now: int) -> str:
    return (TODAY + timedelta(days=days_from_now)).date().isoformat()


# ---------------------------------------------------------------------------
def cmd_init(_args) -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(PRIV_PATH, "wb") as fh:
        fh.write(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
    with open(PUB_PATH, "wb") as fh:
        fh.write(priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"wrote {PRIV_PATH} and {PUB_PATH}")


def cmd_make(args) -> None:
    priv, _ = load_keys()
    claims = {
        "owner": args.owner,
        "userName": args.user,
        "issued": iso(0),
        "products": [
            {"ident": p, "expirationDate": iso(args.days)} for p in args.products
        ],
    }
    body = dict(claims)
    body["signature"] = sign(priv, canonical(claims))
    print(wrap(canonical(body), args.password))


def cmd_maketrial(args) -> None:
    priv, _ = load_keys()
    scenarios = [
        ("fresh      (30d left, Silent  )", 30),
        ("reminder   (10d left, Reminder)", 10),
        ("last-day   ( 1d left, Reminder)", 1),
        ("expired    (overdue,  Expired )", -5),
    ]
    print("# Sample trial keys for testing the validator\n")
    for label, days in scenarios[:args.count or len(scenarios)]:
        claims = {
            "userName": f"trial-{days:+d}d@example.com",
            "startDate": iso(days - 30),
            "endDate": iso(days),
        }
        body = dict(claims)
        body["signature"] = sign(priv, canonical(claims))
        key = TRIAL_PREFIX + wrap(canonical(body), args.password)
        print(f"## {label}")
        print(key)
        print()


def _report(claims: dict, build_date: datetime) -> int:
    print("-- Claims --")
    for k, v in claims.items():
        print(f"  {k}: {v}")
    _, pub = load_keys()
    unsigned = {k: v for k, v in claims.items() if k != "signature"}
    ok = check_signature(pub, canonical(unsigned), claims.get("signature", ""))
    print(f"RSA signature (SHA256, 2048-bit): {'VALID' if ok else 'INVALID'}")

    if "endDate" in claims and "startDate" in claims:  # trial track
        end = datetime.fromisoformat(claims["endDate"]).replace(tzinfo=timezone.utc)
        start = datetime.fromisoformat(claims["startDate"]).replace(tzinfo=timezone.utc)
        period_ok = start < end and start <= TODAY + timedelta(days=7)
        left = (end - TODAY).days
        phase = "Expired" if left < 0 else ("Reminder" if left <= 15 else "Silent")
        print(f"Period sanity: {'OK' if period_ok else 'FAIL'}; phase: {phase} ({left}d left)")
        if phase == "Expired":
            print("Export decision: REPLACE ALL PAGES with red 'trial over' text")
        else:
            print("Export decision: allow, draw diagonal DEMO watermark")
        return 0 if (ok and period_ok and phase != "Expired") else 1

    # product track
    now = TODAY
    entitled = [
        p["ident"] for p in claims.get("products", [])
        if datetime.fromisoformat(p["expirationDate"]).replace(tzinfo=timezone.utc) > build_date
    ]
    print(f"Entitlement vs build {build_date.date()}: {entitled or 'NONE'}")
    print("Export decision:", "clean output" if (ok and entitled)
          else "draw diagonal DEMO watermark")
    return 0 if (ok and entitled) else 1


def cmd_verify(args) -> int:
    text = args.key.strip()
    password = args.password
    if text.startswith(TRIAL_PREFIX):
        text = text[len(TRIAL_PREFIX):]
    claims = json.loads(unwrap(text, password))
    build_date = (datetime.strptime(args.build_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                  if args.build_date else SIM_LIB_BUILD_DATE)
    return _report(claims, build_date)


def cmd_demo(args) -> None:
    print("== 1. vendor keypair ==")
    cmd_init(args)
    print("\n== 2. mint a product license (30-day subscription) ==")
    priv, pub = load_keys()
    claims = {"owner": "ACME", "userName": "dev@acme.test", "issued": iso(0),
              "products": [{"ident": "Net", "expirationDate": iso(30)}]}
    body = dict(claims)
    body["signature"] = sign(priv, canonical(claims))
    key = wrap(canonical(body), args.password)
    print(key[:80] + "...")
    print("\n== 3. verify it ==")
    parsed = json.loads(unwrap(key, args.password))
    rc1 = _report(parsed, SIM_LIB_BUILD_DATE)
    print("\n== 4. tamper with it ==")
    tampered = dict(parsed)
    tampered["products"] = [{"ident": "Net", "expirationDate": iso(3650)}]
    unsigned = {k: v for k, v in tampered.items() if k != "signature"}
    forged_ok = check_signature(pub, canonical(unsigned), tampered["signature"])
    print(f"forged 10-year expiry passes signature: {forged_ok}")
    print(f"\ndemo done (exit codes: license ok={rc1 == 0}, forgery rejected={not forged_ok})")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in [("init", cmd_init), ("demo", cmd_demo)]:
        p = sub.add_parser(name)
        p.add_argument("--password", default="sim-master-password")
        p.set_defaults(fn=fn)
    p = sub.add_parser("make")
    p.add_argument("--owner", default="Example Corp")
    p.add_argument("--user", default="dev@example.com")
    p.add_argument("--products", nargs="+", default=["Net"])
    p.add_argument("--days", type=int, default=365)
    p.add_argument("--password", default="sim-master-password")
    p.set_defaults(fn=cmd_make)
    p = sub.add_parser("maketrial", help="print sample trial keys for testing")
    p.add_argument("--count", type=int, default=0)
    p.add_argument("--password", default="sim-master-password")
    p.set_defaults(fn=cmd_maketrial)
    p = sub.add_parser("verify")
    p.add_argument("key")
    p.add_argument("--build-date")
    p.add_argument("--password", default="sim-master-password")
    p.set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    rc = args.fn(args)
    if isinstance(rc, int):
        sys.exit(rc)


if __name__ == "__main__":
    main()
