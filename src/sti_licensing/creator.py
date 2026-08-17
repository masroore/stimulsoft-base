"""License creator on top of the sti_licensing engine port.

Mints license keys that are byte-faithful to the Stimulsoft.Base format
(canonical typed serialization, GetCheckBytes signing, container envelopes)
but signed by locally generated RSA anchors instead of the vendor's private
keys. The real assembly parses keys produced here and then rejects them at
the RSA verification step against its hardcoded vendor moduli -- by design,
this tool cannot create anything the genuine engine would accept; it exists
to generate test vectors and study the pipeline end to end.

Anchor profiles mirror the vendor's (selected by signature length):

    full   : RSA-4096, PKCS#1v15 + SHA-256  -> 512-byte signatures
    legacy : RSA-1024, PKCS#1v15 + SHA-1    -> 128-byte signatures
    trial  : RSA-2048, PKCS#1v15 + SHA-256  -> 256-byte signatures

Usage:
    PYTHONPATH=src python -m sti_licensing.creator init [--legacy]
    PYTHONPATH=src python -m sti_licensing.creator make [options]
    PYTHONPATH=src python -m sti_licensing.creator make-trial [options]
    PYTHONPATH=src python -m sti_licensing.creator verify KEY [options]
    PYTHONPATH=src python -m sti_licensing.creator show KEY
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_lib

from . import validators
from .crypto import decrypt_from_string
from .jsonnet import MSDate, UNIX_EPOCH, dumps
from .models import StiLicenseKey, StiLicenseProduct, StiTrialLicenseKey
from .products import (
    STI_PLAN_IDENT_VALUES,
    STI_PRODUCT_IDENT_VALUES,
    STI_VERSION_CREATED,
)

DAY_MS = 86_400_000
DEFAULT_ANCHOR_DIR = "sti_anchors"


def _now_ms() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1000)


def _ms_of(date_iso: str) -> int:
    dt = datetime.strptime(date_iso, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return int((dt - UNIX_EPOCH).total_seconds() * 1000)


# ---------------------------------------------------------------------------
# Anchors
# ---------------------------------------------------------------------------
class Anchor:
    """One local RSA trust anchor with the engine's hash mapping."""

    def __init__(self, name: str, bits: int, priv: rsa_lib.RSAPrivateKey):
        self.name = name
        self.bits = bits
        self.priv = priv

    @property
    def hash_name(self) -> str:
        # StiLicense.IsValidLicenseKey: 512-byte sigs verify with SHA-256
        # (4096-bit), 128-byte with SHA-1 (1024-bit legacy profile).
        return "SHA1" if self.bits == 1024 else "SHA256"

    def sign(self, data: bytes) -> bytes:
        algo = hashes.SHA256() if self.hash_name == "SHA256" else hashes.SHA1()
        return self.priv.sign(data, asym_padding.PKCS1v15(), algo)

    def verify(self, data: bytes, signature: bytes) -> bool:
        algo = hashes.SHA256() if self.hash_name == "SHA256" else hashes.SHA1()
        pub = self.priv.public_key()
        try:
            pub.verify(signature, data, asym_padding.PKCS1v15(), algo)
            return True
        except Exception:
            return False

    @property
    def signature_len(self) -> int:
        return self.priv.key_size // 8

    def save(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        priv_path = directory / f"{self.name}_private.pem"
        pub_path = directory / f"{self.name}_public.pem"
        priv_path.write_bytes(self.priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        pub_path.write_bytes(self.priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"wrote {priv_path} and {pub_path}")

    @staticmethod
    def load(directory: Path, name: str) -> "Anchor":
        priv_path = directory / f"{name}_private.pem"
        if not priv_path.exists():
            raise SystemExit(
                f"anchor {name!r} missing ({priv_path}); run: "
                f"python -m sti_licensing.creator init")
        priv = serialization.load_pem_private_key(
            priv_path.read_bytes(), password=None)
        return Anchor(name, priv.key_size, priv)

    @staticmethod
    def generate(name: str, bits: int) -> "Anchor":
        return Anchor(name, bits, rsa_lib.generate_private_key(65537, bits))


class Anchors:
    """The local trust-anchor set stored in a directory."""

    def __init__(self, directory: Path):
        self.directory = directory

    def full(self) -> Anchor:
        return Anchor.load(self.directory, "full")

    def legacy(self) -> Anchor:
        return Anchor.load(self.directory, "legacy")

    def trial(self) -> Anchor:
        return Anchor.load(self.directory, "trial")

    def init(self, with_legacy: bool = False) -> None:
        Anchor.generate("full", 4096).save(self.directory)
        Anchor.generate("trial", 2048).save(self.directory)
        if with_legacy:
            Anchor.generate("legacy", 1024).save(self.directory)
        print(f"anchors directory: {self.directory}")

    def by_signature_len(self, sig_len: int) -> tuple[Anchor, str] | None:
        """Mirror the engine's length switch to pick the local anchor."""
        if sig_len == 512:
            return self.full(), "full (4096-bit, SHA-256)"
        if sig_len == 256:
            return self.trial(), "trial (2048-bit, SHA-256)"
        if sig_len == 128:
            try:
                return self.legacy(), "legacy (1024-bit, SHA-1)"
            except SystemExit:
                return None
        return None


# ---------------------------------------------------------------------------
# Minting
# ---------------------------------------------------------------------------
def _resolve_product(token: str) -> int:
    if token in STI_PRODUCT_IDENT_VALUES:
        return STI_PRODUCT_IDENT_VALUES[token]
    try:
        value = int(token, 10)
    except ValueError:
        raise SystemExit(
            f"unknown product {token!r}; choose a name or number from: "
            f"{', '.join(sorted(STI_PRODUCT_IDENT_VALUES))}") from None
    return value


def mint_full_key(anchor: Anchor, *, owner: str, user_name: str,
                  products: list[tuple[int, int]], activation_ms: int | None = None,
                  extras: dict | None = None) -> StiLicenseKey:
    """Build a canonical StiLicenseKey and sign its GetCheckBytes."""
    model = StiLicenseKey()
    model.owner = owner
    model.user_name = user_name
    if activation_ms is not None:
        model.activation_date = MSDate(activation_ms)
    model.products = [StiLicenseProduct(MSDate(expiry_ms), ident)
                      for ident, expiry_ms in products]
    for attr, value in (extras or {}).items():
        setattr(model, attr, value)
    model.signature = base64.b64encode(
        anchor.sign(model.get_check_bytes())).decode("ascii")
    return model


def mint_trial_key(anchor: Anchor, *, user_name: str,
                   start_ms: int, end_ms: int) -> StiTrialLicenseKey:
    model = StiTrialLicenseKey()
    model.user_name = user_name
    model.start_date = MSDate(start_ms)
    model.end_date = MSDate(end_ms)
    model.signature = base64.b64encode(
        anchor.sign(model.get_check_bytes())).decode("ascii")
    return model


# ---------------------------------------------------------------------------
# Verification (local anchors + vendor cross-check)
# ---------------------------------------------------------------------------
def verify_full_key(key_text: str, anchors: Anchors,
                    blacklist: set[str] | None = None,
                    build_date_ms: int | None = None) -> int:
    try:
        plaintext = decrypt_from_string(key_text)
        model = StiLicenseKey.load_from_string(
            plaintext.decode("utf-8-sig"))
    except Exception as exc:
        print(f"parse: FAILED ({type(exc).__name__}: {exc})")
        return 2

    canonical_ok = model.save_to_string().encode("utf-8") == plaintext
    print("-- Claims (typed view) --")
    print(f"  ActivationDate: {model.activation_date.to_datetime().isoformat()}")
    print(f"  Owner: {model.owner!r}")
    print(f"  UserName: {model.user_name!r}")
    for p in model.products or []:
        from .products import STI_PRODUCT_IDENT_NAMES
        name = STI_PRODUCT_IDENT_NAMES.get(p.ident, f"Unknown({p.ident})")
        print(f"  Product: {name:<16} expires {p.expiration_date.to_datetime().date()}")
    print(f"\nCanonical typed serialization: "
          f"{'byte-exact' if canonical_ok else 'MISMATCH'}")
    if not canonical_ok:
        print("  (the key's JSON is not in engine-canonical form; signature "
              "checks below still follow the engine's normalization)")

    try:
        sig = model.get_signature_bytes()
    except Exception:
        print("Signature: MISSING/undecodable -> engine treats as unlicensed")
        return 1
    print(f"Signature: {len(sig)} bytes")

    match = anchors.by_signature_len(len(sig))
    if match is None:
        print(f"Local anchor: none for {len(sig)}-byte signatures")
        local_ok = False
    else:
        anchor, label = match
        local_ok = anchor.verify(model.get_check_bytes(), sig)
        print(f"Local anchor {label}: {'VALID' if local_ok else 'INVALID'}")
    vendor_ok = validators.is_valid_license_key(model)
    print(f"Vendor moduli (engine verdict): "
          f"{'VALID' if vendor_ok else 'INVALID'}"
          f"{' (expected: locally-anchored key)' if not vendor_ok and local_ok else ''}")

    if blacklist is None:
        user_ok = bool(model.user_name and model.user_name.strip())
        print("UserName gate: " + (
            "present (blacklist not loaded; pass --dll to check)"
            if user_ok else "EMPTY -> the engine rejects this key"))
    else:
        user_ok = validators.is_valid_user_name(model.user_name, blacklist)
        print("UserName gate: " + ("OK" if user_ok
                                   else "REJECTED (empty or blacklisted)"))

    anchor_ms = build_date_ms if build_date_ms is not None else _created_ms()
    entitled = model.products is not None and any(
        p.expiration_date.ms > anchor_ms
        and p.ident in validators.NET_FRAMEWORK_IDENTS
        for p in model.products)
    print(f"Entitlement vs build {_ms_to_date(anchor_ms)}: "
          f"{'covers .NET Framework builds' if entitled else 'NONE'}")
    print(f"IsValidOnAnyPlatform: {validators.is_valid_on_any_platform(model)}")
    usable = local_ok and user_ok
    print("Overall (local anchor):", "VALID license" if usable else "INVALID")
    return 0 if usable else 1


def verify_trial_key(key_text: str, anchors: Anchors) -> int:
    try:
        model = StiTrialLicenseKey.parse(key_text)
    except Exception as exc:
        print(f"parse: FAILED ({type(exc).__name__}: {exc})")
        return 2
    if model is None:
        print("parse: null (whitespace input)")
        return 2
    print("-- Claims (typed view) --")
    print(f"  UserName: {model.user_name!r}")
    print(f"  StartDate: {model.start_date.to_datetime().isoformat()}")
    print(f"  EndDate:   {model.end_date.to_datetime().isoformat()}")

    try:
        sig = model.get_signature_bytes()
    except Exception:
        print("\nSignature: MISSING -> engine rejects")
        return 1
    print(f"\nSignature: {len(sig)} bytes")
    match = anchors.by_signature_len(len(sig))
    if match is None:
        print(f"Local anchor: none for {len(sig)}-byte signatures")
        local_ok = False
    else:
        anchor, label = match
        local_ok = anchor.verify(model.get_check_bytes(), sig)
        print(f"Local anchor {label}: {'VALID' if local_ok else 'INVALID'}")
    print(f"Vendor trial modulus: "
          f"{'VALID' if validators.trial_is_valid_signature(model) else 'INVALID'}")

    period_ok = validators.trial_is_valid_period(model)
    phase = validators.trial_get_phase(model)
    days_left = validators.trial_get_days_left(model)
    print(f"Period validity: {'OK' if period_ok else 'FAIL'}; "
          f"phase: {phase} ({days_left}d left)")
    usable = local_ok and period_ok and phase != "Expired"
    print("Overall (local anchor):",
          "VALID trial" if usable else "INVALID/EXPIRED")
    return 0 if usable else 1


def _created_ms() -> int:
    return int((STI_VERSION_CREATED - UNIX_EPOCH).total_seconds() * 1000)


def _ms_to_date(ms: int) -> str:
    return (UNIX_EPOCH + timedelta(milliseconds=ms)).date().isoformat()


def show_key(key_text: str) -> int:
    if key_text.startswith("STIT1:"):
        try:
            model = StiTrialLicenseKey.parse(key_text)
        except Exception as exc:
            print(f"parse: FAILED ({exc})")
            return 2
        print(json.dumps({
            "UserName": model.user_name,
            "StartDate": model.start_date.to_datetime().isoformat(),
            "EndDate": model.end_date.to_datetime().isoformat(),
        }, indent=2))
        return 0
    try:
        plaintext = decrypt_from_string(key_text)
        print(plaintext.decode("utf-8"))
        return 0
    except Exception as exc:
        print(f"parse: FAILED ({exc})")
        return 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    anchor_parent = argparse.ArgumentParser(add_help=False)
    anchor_parent.add_argument("--anchors", default=argparse.SUPPRESS,
                               metavar="DIR",
                               help=f"anchor directory (default: "
                                    f"./{DEFAULT_ANCHOR_DIR})")
    ap = argparse.ArgumentParser(
        prog="python -m sti_licensing.creator",
        description="Mint license keys signed by local RSA anchors "
                    "(format-faithful; the real engine rejects them by "
                    "signature, by design)")
    ap.add_argument("--anchors", default=DEFAULT_ANCHOR_DIR, metavar="DIR",
                    help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="generate the local RSA anchors",
                       parents=[anchor_parent])
    p.add_argument("--legacy", action="store_true",
                   help="also generate the 1024-bit SHA-1 legacy anchor")

    p = sub.add_parser("make", help="mint a full license key",
                       parents=[anchor_parent])
    p.add_argument("--owner", default="Example Corp")
    p.add_argument("--user", default="dev@example.com")
    p.add_argument("--products", nargs="+", default=["Net"],
                   help="product names or ident numbers (default: Net)")
    p.add_argument("--days", type=int, default=365,
                   help="days until expiry (default: 365)")
    p.add_argument("--expires", metavar="YYYY-MM-DD",
                   help="explicit expiry date (overrides --days)")
    p.add_argument("--activation", metavar="YYYY-MM-DD",
                   help="explicit ActivationDate (default: today)")
    p.add_argument("--legacy", action="store_true",
                   help="sign with the 1024-bit SHA-1 anchor")
    p.add_argument("--device-id")
    p.add_argument("--plan-id", help="plan name (e.g. CloudTeam) or number")
    p.add_argument("--product-name")
    p.add_argument("--product-description")
    p.add_argument("--product-url")
    p.add_argument("--logo", metavar="FILE",
                   help="file to embed as ProductLogo (base64 in the key)")
    p.add_argument("--start", metavar="YYYY-MM-DD",
                   help="optional StartDate claim")
    p.add_argument("--end", metavar="YYYY-MM-DD",
                   help="optional EndDate claim")
    p.add_argument("--out", metavar="FILE", help="also write the key to FILE")

    p = sub.add_parser("make-trial", help="mint a STIT1: trial key",
                       parents=[anchor_parent])
    p.add_argument("--user", default="trial@example.com")
    p.add_argument("--days", type=int, default=30,
                   help="trial length in days (default: 30)")
    p.add_argument("--start-days-ago", type=int, default=0,
                   help="StartDate offset into the past (default: 0)")
    p.add_argument("--out", metavar="FILE", help="also write the key to FILE")

    p = sub.add_parser("verify", help="verify a key against local anchors",
                       parents=[anchor_parent])
    p.add_argument("key", help="key string or path to a key file")
    p.add_argument("--dll", metavar="ASSEMBLY",
                   help="extract the Maps.data blacklist for the UserName gate")
    p.add_argument("--build-date", metavar="YYYY-MM-DD",
                   help=f"entitlement build date (default: StiVersion.Created "
                        f"= {STI_VERSION_CREATED.date().isoformat()})")

    p = sub.add_parser("show", help="print a key's decrypted claims",
                       parents=[anchor_parent])
    p.add_argument("key", help="key string or path to a key file")

    args = ap.parse_args(argv)
    anchors = Anchors(Path(getattr(args, "anchors", DEFAULT_ANCHOR_DIR)))

    if args.cmd == "init":
        anchors.init(with_legacy=args.legacy)
        return 0

    if args.cmd == "make":
        anchor = anchors.legacy() if args.legacy else anchors.full()
        expiry_ms = (_ms_of(args.expires) if args.expires
                     else _now_ms() + args.days * DAY_MS)
        products = [(_resolve_product(t), expiry_ms) for t in args.products]
        extras: dict = {}
        if args.device_id:
            extras["device_id"] = args.device_id
        if args.plan_id:
            extras["plan_id"] = _resolve_plan(args.plan_id)
        if args.product_name:
            extras["product_name"] = args.product_name
        if args.product_description:
            extras["product_description"] = args.product_description
        if args.product_url:
            extras["product_url"] = args.product_url
        if args.logo:
            extras["product_logo"] = Path(args.logo).read_bytes()
        if args.start:
            extras["start_date"] = MSDate(_ms_of(args.start))
        if args.end:
            extras["end_date"] = MSDate(_ms_of(args.end))
        model = mint_full_key(
            anchor, owner=args.owner, user_name=args.user,
            products=products,
            activation_ms=_ms_of(args.activation) if args.activation else None,
            extras=extras or None)
        key = model.encrypt_to_string()
        print(key)
        if args.out:
            Path(args.out).write_text(key + "\n")
            print(f"# also written to {args.out}", file=sys.stderr)
        return 0

    if args.cmd == "make-trial":
        now = _now_ms()
        model = mint_trial_key(
            anchors.trial(), user_name=args.user,
            start_ms=now - args.start_days_ago * DAY_MS,
            end_ms=now + args.days * DAY_MS)
        key = model.to_trial_string()
        print(key)
        if args.out:
            Path(args.out).write_text(key + "\n")
            print(f"# also written to {args.out}", file=sys.stderr)
        return 0

    key_text = _read_key_arg(args.key)
    if args.cmd == "show":
        return show_key(key_text)

    # verify
    blacklist = None
    if getattr(args, "dll", None):
        from .blacklist import extract_blacklist_from_dll
        blacklist = extract_blacklist_from_dll(args.dll)
        print(f"-- Maps.data blacklist: {len(blacklist)} entries loaded --")
    build_date_ms = (_ms_of(args.build_date) if getattr(args, "build_date", None)
                     else None)
    if key_text.startswith("STIT1:"):
        return verify_trial_key(key_text, anchors)
    return verify_full_key(key_text, anchors, blacklist, build_date_ms)


def _resolve_plan(token: str) -> int:
    if token in STI_PLAN_IDENT_VALUES:
        return STI_PLAN_IDENT_VALUES[token]
    try:
        return int(token, 10)
    except ValueError:
        raise SystemExit(f"unknown plan {token!r}; choose from: "
                         f"{', '.join(sorted(STI_PLAN_IDENT_VALUES))}") from None


def _read_key_arg(key: str) -> str:
    try:
        return Path(key).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return key.strip()


if __name__ == "__main__":
    sys.exit(main())
