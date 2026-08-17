"""Command-line analyzer: `python -m sti_licensing <keyfile | key>`.

Reports the same facts the engine derives: parsed claims, canonical
re-serialization, GetCheckBytes digest, RSA signature status, UserName
gate, entitlement and trial phase. Optionally extracts verification
material from a Stimulsoft.Base.dll.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import sys

from . import blacklist as blacklist_mod
from . import validators
from .crypto import TRIAL_PREFIX, CryptographicError
from .models import StiLicenseKey, StiTrialLicenseKey


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _show_full(key_text: str, bl: set[str] | None,
               build_date_ms: int) -> int:
    print("Detected: FULL license key (StiLicense.Key)")
    try:
        key = StiLicenseKey.get(key_text)
    except Exception as exc:
        print(f"parse: FAILED ({type(exc).__name__}: {exc})")
        return 2
    if key is None:
        print("parse: null (whitespace input)")
        return 2
    print("\n-- Claims (typed view) --")
    print(f"  ActivationDate: {key.activation_date.ms} ({key.activation_date.to_datetime().isoformat()})")
    print(f"  Owner: {key.owner!r}")
    print(f"  UserName: {key.user_name!r}")
    for p in key.products or []:
        from .products import STI_PRODUCT_IDENT_NAMES
        pname = STI_PRODUCT_IDENT_NAMES.get(p.ident, f"Unknown({p.ident})")
        print(f"  Product: {pname:<16} expires {p.expiration_date.to_datetime().date()}")
    if key.start_date:
        print(f"  StartDate: {key.start_date.to_datetime().isoformat()}")
    if key.end_date:
        print(f"  EndDate: {key.end_date.to_datetime().isoformat()}")
    if key.plan_id is not None:
        print(f"  PlanId: {key.plan_id}")

    canonical = key.save_to_bytes()
    print(f"\nSaveToString (canonical typed serialization): {_sha256(canonical)}")
    print(f"GetCheckBytes: {_sha256(key.get_check_bytes())}")
    try:
        sig = key.get_signature_bytes()
    except Exception as exc:
        print(f"Signature bytes: FAILED to decode ({exc})")
        return 1
    print(f"Signature: {len(sig)} bytes")
    print(f"RSA signature (vendor moduli): "
          f"{'VALID' if validators.is_valid_license_key(key) else 'INVALID'}")
    print(f"UserName gate: "
          f"{'OK' if validators.is_valid_user_name(key.user_name, bl) else 'REJECTED'}")
    print(f"IsValidOnNetFramework: {validators.is_valid_on_net_framework(key)}")
    print(f"IsValidOnAnyPlatform: {validators.is_valid_on_any_platform(key)}")
    print(f"IsTrial: {validators.is_trial(key)}")
    return 0


def _show_trial(key_text: str) -> int:
    print("Detected: TRIAL license key (STIT1:)")
    try:
        key = StiTrialLicenseKey.parse(key_text)
    except CryptographicError as exc:
        print(f"parse: FAILED ({exc})")
        return 2
    if key is None:
        print("parse: null (whitespace input)")
        return 2
    print("\n-- Claims (typed view) --")
    print(f"  UserName: {key.user_name!r}")
    print(f"  StartDate: {key.start_date.to_datetime().isoformat()}")
    print(f"  EndDate: {key.end_date.to_datetime().isoformat()}")
    canonical = key.save_to_bytes()
    print(f"\nSaveToString: {_sha256(canonical)}")
    print(f"GetCheckBytes: {_sha256(key.get_check_bytes())}")
    sig = key.get_signature_bytes() if key.signature else b""
    print(f"Signature: {len(sig)} bytes")
    print(f"IsValidPeriod: {validators.trial_is_valid_period(key)}")
    print(f"IsValidSignature: {validators.trial_is_valid_signature(key)}")
    print(f"Phase: {validators.trial_get_phase(key)} "
          f"({validators.trial_get_days_left(key)}d left)")
    print(f"IsActive: {key.is_active}  IsExpired: {key.is_expired}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m sti_licensing",
        description="Analyze a Stimulsoft license key with the ported engine")
    ap.add_argument("key", nargs="?", help="key string or path to a key file")
    ap.add_argument("--dll", metavar="ASSEMBLY",
                    help="Stimulsoft.Base.dll to extract the Maps.data "
                         "username blacklist from")
    args = ap.parse_args(argv)
    if not args.key and not args.dll:
        ap.error("key is required unless --dll is given")

    bl: set[str] | None = None
    if args.dll:
        bl = blacklist_mod.extract_blacklist_from_dll(args.dll)
        print(f"-- Maps.data blacklist: {len(bl)} entries loaded from {args.dll} --")
        if not args.key:
            return 0

    try:
        with open(args.key, "r", encoding="utf-8") as fh:
            key_text = fh.read().strip()
    except (OSError, UnicodeDecodeError):
        key_text = args.key.strip()

    if key_text.startswith(TRIAL_PREFIX):
        return _show_trial(key_text)
    return _show_full(key_text, bl, 0)


if __name__ == "__main__":
    sys.exit(main())
