"""Differential test harness: Python port vs. the real .NET assembly.

Builds a corpus of license keys (canonical, non-canonical, tampered and
outright malformed), runs each through BOTH this package and the
StiDiffRunner host (which calls into the genuine Stimulsoft.Base.dll,
including its internal validators via reflection), and compares:

  - parse outcomes (ok / null / failure presence),
  - SaveToString: the typed canonical re-serialization, byte-for-byte,
  - GetCheckBytes: the signed payload derivation, byte-for-byte,
  - signature / username / entitlement / trial-period verdicts,
  - trial phase and days-left,
  - container crypto both directions (python-encrypt -> .NET-decrypt and
    .NET-encrypt -> python-decrypt),
  - RSA PKCS#1v15 verification parity (python-signed, .NET-verified),
  - StiLicenseIdProtection protect/unprotect round-trips.

Usage:
    PYTHONPATH=src python -m sti_licensing.diff [--dll PATH] [--verbose]

Requires the StiDiffRunner project built once:
    dotnet build src/sti_diff_runner/StiDiffRunner.csproj
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_lib

from . import blacklist as blacklist_mod
from . import validators
from .crypto import (
    FULL_STIK,
    HELPER_STIK,
    encrypt_to_string,
    sti_crypt_helper_decrypt,
    sti_crypt_helper_encrypt,
    trial_serialize,
)
from .id_protection import protect as id_protect
from .id_protection import unprotect as id_unprotect
from .jsonnet import MSDate, dumps
from .models import StiLicenseKey, StiLicenseProduct, StiTrialLicenseKey
from .products import STI_VERSION_CREATED

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DLL = (Path.home() / ".nuget/packages/stimulsoft.reports.engine/"
               "2026.3.2/lib/net10.0/Stimulsoft.Base.dll")
DEFAULT_RUNNER = (REPO_ROOT / "src/sti_diff_runner/bin/Debug/net10.0/"
                  "StiDiffRunner.dll")

DAY_MS = 86_400_000


def _now_ms() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1000)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


# ---------------------------------------------------------------------------
# Runner process
# ---------------------------------------------------------------------------
class Runner:
    def __init__(self, runner_path: Path):
        if not runner_path.exists():
            raise SystemExit(
                f"runner not built: {runner_path}\n"
                f"build it once with: dotnet build "
                f"{REPO_ROOT / 'src/sti_diff_runner/StiDiffRunner.csproj'}")
        self.proc = subprocess.Popen(
            ["dotnet", str(runner_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1)

    def run(self, commands: list[dict]) -> list[dict]:
        for cmd in commands:
            self.proc.stdin.write(json.dumps(cmd) + "\n")
        self.proc.stdin.close()
        results = []
        for _ in commands:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read()
                raise RuntimeError(f"runner died: {err}")
            results.append(json.loads(line))
        return results

    def close(self) -> None:
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


# ---------------------------------------------------------------------------
# Python-side analysis mirroring the runner fields
# ---------------------------------------------------------------------------
def py_analyze_full(key_text: str, bl: set[str]) -> dict:
    try:
        key = StiLicenseKey.get(key_text)
    except Exception as ex:
        return {"parseOk": False, "failed": True, "exPy": type(ex).__name__}
    if key is None:
        return {"parseOk": False, "nullKey": True}
    out: dict = {"parseOk": True}
    out["saveToString"] = b64(key.save_to_bytes())
    out["checkBytes"] = b64(key.get_check_bytes())
    try:
        out["signatureLen"] = len(key.get_signature_bytes())
    except Exception:
        out["signatureError"] = True
    out["signatureValid"] = validators.is_valid_license_key(key)
    out["userNameValid"] = validators.is_valid_user_name(key.user_name, bl)
    out["validOnNetFramework"] = validators.is_valid_on_net_framework(key)
    out["validOnWebFramework"] = validators.is_valid_on_web_framework(key)
    out["validOnAnyPlatform"] = validators.is_valid_on_any_platform(key)
    out["isTrial"] = validators.is_trial(key)
    return out


def py_analyze_trial(key_text: str) -> dict:
    try:
        key = StiTrialLicenseKey.parse(key_text)
    except Exception as ex:
        return {"parseOk": False, "failed": True, "exPy": type(ex).__name__}
    if key is None:
        return {"parseOk": False, "nullKey": True}
    out: dict = {"parseOk": True}
    out["saveToString"] = b64(key.save_to_bytes())
    out["checkBytes"] = b64(key.get_check_bytes())
    try:
        out["signatureLen"] = len(key.get_signature_bytes())
    except Exception:
        out["signatureError"] = True
    out["periodValid"] = validators.trial_is_valid_period(key)
    out["signatureValid"] = validators.trial_is_valid_signature(key)
    out["isActive"] = key.is_active
    out["isExpired"] = key.is_expired
    if validators.trial_is_valid(key):
        out["phase"] = validators.trial_get_phase(key)
        out["daysLeft"] = validators.trial_get_days_left(key)
    else:
        out["setFailed"] = True
    return out


# ---------------------------------------------------------------------------
# Vector construction
# ---------------------------------------------------------------------------
class Anchors:
    def __init__(self):
        self.full4096 = rsa_lib.generate_private_key(65537, 4096)
        self.full1024 = rsa_lib.generate_private_key(65537, 1024)
        self.trial2048 = rsa_lib.generate_private_key(65537, 2048)

    def sign(self, priv, data: bytes, hash_name: str) -> bytes:
        algo = hashes.SHA256() if hash_name == "SHA256" else hashes.SHA1()
        return priv.sign(data, asym_padding.PKCS1v15(), algo)

    def modulus_b64(self, priv) -> str:
        pub = priv.public_key().public_numbers()
        return b64(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big"))


def signed_trial_key(anchor, user: str, start_ms: int, end_ms: int) -> str:
    model = StiTrialLicenseKey()
    model.user_name = user
    model.start_date = MSDate(start_ms)
    model.end_date = MSDate(end_ms)
    sig = Anchors_sign(anchor, model.get_check_bytes(), "SHA256")
    model.signature = b64(sig)
    return model.to_trial_string()


def Anchors_sign(anchor, data: bytes, hash_name: str) -> bytes:
    algo = hashes.SHA256() if hash_name == "SHA256" else hashes.SHA1()
    return anchor.sign(data, asym_padding.PKCS1v15(), algo)


def raw_full_key(json_text: str) -> str:
    """Wrap hand-crafted (non-canonical) JSON into a full-key container."""
    return encrypt_to_string(json_text.encode("utf-8"))


def signed_trial_key(anchor, user: str, start_ms: int, end_ms: int) -> str:
    model = StiTrialLicenseKey()
    model.user_name = user
    model.start_date = MSDate(start_ms)
    model.end_date = MSDate(end_ms)
    sig = Anchors_sign(anchor, model.get_check_bytes(), "SHA256")
    model.signature = b64(sig)
    return model.to_trial_string()


def raw_trial_key(json_text: str) -> str:
    return trial_serialize(json_text.encode("utf-8"))


def build_vectors(a: Anchors) -> list[tuple[str, str, str]]:
    """Returns (label, kind, payload) tuples; kind: full | trial | cmd."""
    now = _now_ms()
    vectors: list[tuple[str, str, str]] = []

    def full(label, **fields):
        model = StiLicenseKey()
        model.owner = "Example Corp"
        model.user_name = "dev@example.com"
        model.products = [StiLicenseProduct(MSDate(now + 365 * DAY_MS), 2)]
        for attr, value in fields.items():
            setattr(model, attr, value)
        sig = Anchors_sign(a.full4096, model.get_check_bytes(), "SHA256")
        model.signature = b64(sig)
        vectors.append((label, "full", model.encrypt_to_string()))

    # -- canonical full keys ------------------------------------------------
    full("full/canonical-net")
    full("full/canonical-ultimate+python",
         products=[StiLicenseProduct(MSDate(now + 60 * DAY_MS), 1),
                   StiLicenseProduct(MSDate(now + 90 * DAY_MS), 36)])
    full("full/multi-product",
         products=[StiLicenseProduct(MSDate(now + 30 * DAY_MS), 4),
                   StiLicenseProduct(MSDate(now + 30 * DAY_MS), 6),
                   StiLicenseProduct(MSDate(now + 30 * DAY_MS), 27)])
    full("full/unicode-claims",
         owner="Ünïcode Øyvind 干键 ✓", user_name="usërnäme@example.tld")
    full("full/control-chars",
         owner="back\bformfeed\funit\x01tab\tnew\rline",
         user_name="dev@example.com")
    full("full/empty-owner-user", owner="", user_name="")
    full("full/blank-username", user_name="   ")
    full("full/with-logo",
         product_logo=bytes(range(256)),
         product_fav_icon=b"\x89PNG\r\n\x1a\nrest",
         device_id="device-123",
         product_name="Stimulsoft Reports",
         product_description="A report generator",
         product_url="https://example.com")
    full("full/plan-server-license", plan_id=103)
    full("full/start-end-dates",
         start_date=MSDate(now - DAY_MS), end_date=MSDate(now + 365 * DAY_MS))
    full("full/expiry-equals-created",
         products=[StiLicenseProduct(MSDate(_created_ms()), 2)])
    full("full/expiry-created-plus-1ms",
         products=[StiLicenseProduct(MSDate(_created_ms() + 1), 2)])
    full("full/expiry-dotnet-default",
         products=[StiLicenseProduct(MSDate.dotnet_default(), 2)])

    # legacy 1024-bit / SHA-1 profile
    model = StiLicenseKey()
    model.owner = "Legacy"
    model.user_name = "legacy@example.com"
    model.products = [StiLicenseProduct(MSDate(now + 365 * DAY_MS), 2)]
    model.signature = b64(Anchors_sign(a.full1024, model.get_check_bytes(), "SHA1"))
    vectors.append(("full/legacy-1024-sha1", "full", model.encrypt_to_string()))

    # tampered after signing
    model = StiLicenseKey()
    model.owner = "Tamper"
    model.user_name = "dev@example.com"
    model.products = [StiLicenseProduct(MSDate(now + 30 * DAY_MS), 2)]
    model.signature = b64(Anchors_sign(a.full4096, model.get_check_bytes(), "SHA256"))
    key_text = model.encrypt_to_string()
    parsed = StiLicenseKey.get(key_text)
    parsed.products = [StiLicenseProduct(MSDate(now + 3650 * DAY_MS), 2)]
    vectors.append(("full/tampered-10y", "full", parsed.encrypt_to_string()))

    # -- non-canonical raw JSON containers ----------------------------------
    now_s = f"/Date({now})/"
    exp = f"/Date({now + 365 * DAY_MS})/"

    def raw(label: str, claims: dict) -> None:
        vectors.append((label, "full", raw_full_key(dumps(claims))))

    raw("full/raw-numeric-ident", {
        "ActivationDate": now_s, "Signature": b64(b"0" * 512),
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"ExpirationDate": exp, "Ident": 2}]})
    raw("full/raw-string-ident", {
        "ActivationDate": now_s,
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"ExpirationDate": exp, "Ident": "Net"}]})
    raw("full/raw-unknown-ident", {
        "ActivationDate": now_s,
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"ExpirationDate": exp, "Ident": 99}]})
    raw("full/raw-missing-activation", {
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"ExpirationDate": exp, "Ident": 2}]})
    raw("full/raw-product-missing-expiry", {
        "ActivationDate": now_s,
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"Ident": 2}]})
    raw("full/raw-offset-date", {
        "ActivationDate": f"/Date({now}+0530)/",
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"ExpirationDate": exp, "Ident": 2}]})
    raw("full/raw-extra-member", {
        "ActivationDate": now_s, "Extra": "x",
        "Owner": "Raw", "UserName": "raw@example.com",
        "Products": [{"ExpirationDate": exp, "Ident": 2}]})
    raw("full/raw-bad-signature-b64", {
        "ActivationDate": now_s, "Signature": "!!!",
        "Owner": "Raw", "UserName": "raw@example.com"})
    raw("full/raw-missing-signature", {
        "ActivationDate": now_s,
        "Owner": "Raw", "UserName": "raw@example.com"})

    # -- malformed containers -------------------------------------------------
    vectors.append(("full/malformed-not-base64", "full", "not base64 !!"))
    vectors.append(("full/malformed-odd-length", "full",
                    base64.b64encode(b"\x00" * 29).decode()))  # 29 bytes, not %16
    vectors.append(("full/malformed-empty", "full", ""))
    vectors.append(("full/malformed-whitespace", "full", "   \t  "))

    # -- trial keys -----------------------------------------------------------
    def trial(label, user, start_off_days, end_off_days):
        vectors.append((label, "trial", signed_trial_key(
            a.trial2048, user, now + int(start_off_days * DAY_MS),
            now + int(end_off_days * DAY_MS))))

    trial("trial/silent", "fresh@example.com", -30, 30)
    trial("trial/reminder", "rem@example.com", -20, 10)
    trial("trial/last-day", "last@example.com", -29, 0.4)
    trial("trial/expired", "old@example.com", -35, -5)
    trial("trial/period-start-too-future", "future@example.com", 10, 40)
    trial("trial/period-start-equals-end", "zero@example.com", -5, -5)
    trial("trial/unicode-user", "üsèr@example.tld", -30, 30)

    def raw_t(label: str, claims: dict) -> None:
        vectors.append((label, "trial", raw_trial_key(dumps(claims))))

    raw_t("trial/raw-missing-start", {
        "UserName": "raw@x", "EndDate": f"/Date({now + 30 * DAY_MS})/"})
    raw_t("trial/raw-missing-username", {
        "StartDate": f"/Date({now - DAY_MS})/",
        "EndDate": f"/Date({now + 30 * DAY_MS})/"})
    raw_t("trial/raw-offset-dates", {
        "UserName": "off@x",
        "StartDate": f"/Date({now - 30 * DAY_MS}-0500)/",
        "EndDate": f"/Date({now + 20 * DAY_MS}-0500)/"})

    # tampered HMAC: flip a tag byte
    key = signed_trial_key(a.trial2048, "tamper@example.com", now - 30 * DAY_MS,
                           now + 30 * DAY_MS)
    blob = bytearray(base64.b64decode(key[len("STIT1:"):]))
    blob[-1] ^= 0xFF
    vectors.append(("trial/tampered-tag", "trial",
                    "STIT1:" + base64.b64encode(bytes(blob)).decode()))

    # version byte 2
    key = signed_trial_key(a.trial2048, "v2@example.com", now - 30 * DAY_MS,
                           now + 30 * DAY_MS)
    blob = bytearray(base64.b64decode(key[len("STIT1:"):]))
    blob[0] = 2
    vectors.append(("trial/version-2", "trial",
                    "STIT1:" + base64.b64encode(bytes(blob)).decode()))

    vectors.append(("trial/truncated", "trial", "STIT1:" + base64.b64encode(
        b"\x01\x00\x00\x00" + b"\x11" * 40).decode()))
    vectors.append(("trial/garbage", "trial", "STIT1:!!!not-base64!!!"))
    vectors.append(("trial/empty", "trial", ""))

    return vectors


def _created_ms() -> int:
    from .jsonnet import UNIX_EPOCH
    return int((STI_VERSION_CREATED - UNIX_EPOCH).total_seconds() * 1000)


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------
FULL_FIELDS = ["saveToString", "checkBytes", "signatureLen",
               "signatureValid", "userNameValid", "validOnNetFramework",
               "validOnWebFramework", "validOnAnyPlatform", "isTrial"]
TRIAL_FIELDS = ["saveToString", "checkBytes", "signatureLen", "periodValid",
                "signatureValid", "isActive", "isExpired", "phase"]


def compare(label: str, py: dict, net: dict, fields: list[str]) -> list[str]:
    problems = []
    if bool(py.get("parseOk")) != bool(net.get("parseOk")):
        problems.append(f"parseOk: py={py.get('parseOk')} net={net.get('parseOk')} "
                        f"(py ex: {py.get('exPy')}, net ex: {net.get('exType')})")
        return problems
    if not py.get("parseOk"):
        py_failed = bool(py.get("failed")) or bool(py.get("nullKey"))
        net_failed = bool(net.get("failed")) or bool(net.get("nullKey")) \
            or bool(net.get("exType")) or bool(net.get("nullKey"))
        if not net_failed and not net.get("parseOk"):
            problems.append(f"both failed to parse but shapes differ: "
                            f"py={py} net-keys={sorted(net)}")
        return problems
    for field in fields:
        if field == "signatureLen" and (py.get("signatureError")
                                        or net.get("signatureError")):
            if bool(py.get("signatureError")) != bool(net.get("signatureError")):
                problems.append(f"signatureError: py={py.get('signatureError')} "
                                f"net={net.get('signatureError')}")
            continue
        pv, nv = py.get(field), net.get(field)
        if pv != nv:
            problems.append(f"{field}: py={pv!r} net={nv!r}")
    if ("daysLeft" in py) != ("daysLeft" in net):
        if not (py.get("setFailed") and net.get("setFailed")):
            problems.append(f"daysLeft presence: py={'daysLeft' in py} "
                            f"net={'daysLeft' in net}")
    elif "daysLeft" in py and abs(py["daysLeft"] - net["daysLeft"]) > 1:
        problems.append(f"daysLeft: py={py['daysLeft']} net={net['daysLeft']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dll", default=str(DEFAULT_DLL),
                    help="Stimulsoft.Base.dll for blacklist extraction")
    ap.add_argument("--runner", default=str(DEFAULT_RUNNER))
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args(argv)

    dll = args.dll or os.environ.get("STI_DLL", str(DEFAULT_DLL))
    if not Path(dll).exists():
        raise SystemExit(f"Stimulsoft.Base.dll not found: {dll}")
    bl = blacklist_mod.extract_blacklist_from_dll(dll)
    print(f"blacklist entries: {len(bl)}  (from {dll})")

    anchors = Anchors()
    vectors = build_vectors(anchors)
    runner = Runner(Path(args.runner))
    try:
        commands: list[dict] = [{"id": -1, "cmd": "ping"}]
        for i, (label, kind, payload) in enumerate(vectors):
            cmd = "analyze-trial" if kind == "trial" else "analyze-full"
            commands.append({"id": i, "cmd": cmd, "key": payload})
        crypto_cmds, crypto_expect = build_crypto_vectors(anchors)
        commands.extend(crypto_cmds)
        results = runner.run(commands)
    finally:
        runner.close()

    ping = results[0]
    print(f"runner assembly: {ping.get('assembly')}")

    failures = 0
    by_id = {r.get("id"): r for r in results}
    for i, (label, kind, payload) in enumerate(vectors):
        net = by_id[i]
        if kind == "trial":
            py = py_analyze_trial(payload)
            problems = compare(label, py, net, TRIAL_FIELDS)
        else:
            py = py_analyze_full(payload, bl)
            problems = compare(label, py, net, FULL_FIELDS)
        status = "OK " if not problems else "DIFF"
        if problems:
            failures += 1
        print(f"  [{status}] {label}")
        for p in problems:
            print(f"         - {p}")
        if args.verbose:
            print(f"         py={json.dumps(py, sort_keys=True)[:400]}")
            print(f"         net={json.dumps(net, sort_keys=True)[:400]}")

    crypto_failures = check_crypto_vectors(crypto_expect, by_id, base_id=10_000)
    failures += crypto_failures

    print(f"\n{len(vectors)} key vectors + "
          f"{len(crypto_expect)} crypto vectors, {failures} mismatch(es)")
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# Container / RSA / IdProtection differential vectors
# ---------------------------------------------------------------------------
def build_crypto_vectors(a: Anchors) -> tuple[list[dict], list[tuple]]:
    commands: list[dict] = []
    expectations: list[tuple] = []  # (label, checker(net_result) -> problems)
    idx = 10_000

    # python-encrypt -> .NET-decrypt (both stiks, several lengths incl. 0)
    for stik_name, stik in (("full", FULL_STIK), ("helper", HELPER_STIK)):
        for n in (0, 1, 15, 16, 17, 100, 1000):
            plaintext = bytes((i * 7 + n) % 256 for i in range(n))
            blob = sti_crypt_helper_encrypt(plaintext, stik)
            commands.append({"id": idx, "cmd": "crypt-decrypt",
                             "b64": b64(blob), "password": stik})
            expectations.append((
                f"crypto/py-encrypt->net-decrypt/{stik_name}/{n}b",
                lambda net, pt=b64(plaintext): []
                if net.get("plainB64") == pt
                else [f"plaintext mismatch ({len(net.get('plainB64', ''))} b64 chars)"]))
            idx += 1

    # .NET-encrypt -> python-decrypt
    for n in (0, 5, 32, 129):
        plaintext = bytes((i * 13 + 5) % 256 for i in range(n))
        commands.append({"id": idx, "cmd": "crypt-encrypt",
                         "textB64": b64(plaintext), "password": FULL_STIK})
        expectations.append((
            f"crypto/net-encrypt->py-decrypt/{n}b",
            lambda net, pt=plaintext: _check_net_encrypt(net, pt)))
        idx += 1

    # RSA: python signs with its anchors, .NET verifies
    data = b"differential check bytes payload \x00\x01\x02"
    for name, priv, hash_name in (
            ("4096/SHA256", a.full4096, "SHA256"),
            ("1024/SHA1", a.full1024, "SHA1"),
            ("2048/SHA256", a.trial2048, "SHA256")):
        algo = hashes.SHA256() if hash_name == "SHA256" else hashes.SHA1()
        sig = priv.sign(data, asym_padding.PKCS1v15(), algo)
        commands.append({"id": idx, "cmd": "rsa-verify", "dataB64": b64(data),
                         "sigB64": b64(sig), "modulusB64": a.modulus_b64(priv),
                         "hash": hash_name})
        expectations.append((
            f"crypto/rsa-net-verify/{name}",
            lambda net: [] if net.get("valid") is True else ["expected valid=True"]))
        idx += 1
    bad_sig = bytearray(priv.sign(data, asym_padding.PKCS1v15(), hashes.SHA256()))
    bad_sig[10] ^= 0x55
    commands.append({"id": idx, "cmd": "rsa-verify", "dataB64": b64(data),
                     "sigB64": b64(bytes(bad_sig)),
                     "modulusB64": a.modulus_b64(a.full4096), "hash": "SHA256"})
    expectations.append(("crypto/rsa-net-verify/corrupted",
                         lambda net: [] if net.get("valid") is False
                         else ["expected valid=False"]))
    idx += 1

    # IdProtection: python-protect -> .NET-unprotect; .NET-protect -> python-unprotect
    blob = id_protect("2026-08-18", "diff-password")
    commands.append({"id": idx, "cmd": "id-unprotect", "blob": blob,
                     "password": "diff-password"})
    expectations.append(("crypto/id-py-protect->net-unprotect",
                         lambda net: [] if net.get("text") == "2026-08-18"
                         else [f"got {net.get('text')!r}"]))
    idx += 1
    commands.append({"id": idx, "cmd": "id-protect", "text": "2026-08-19",
                     "password": "diff-password-2"})
    expectations.append(("crypto/id-net-protect->py-unprotect", None))  # checked after
    expectations[-1] = ("crypto/id-net-protect->py-unprotect", "PENDING")
    idx += 1
    return commands, expectations


def _check_net_encrypt(net: dict, plaintext: bytes) -> list[str]:
    if "b64" not in net:
        return [f"encrypt failed: {net.get('error')}: {net.get('message')}"]
    try:
        got = sti_crypt_helper_decrypt(unb64(net["b64"]), FULL_STIK)
    except Exception as ex:
        return [f"python decrypt failed: {ex}"]
    return [] if got == plaintext else ["round-trip plaintext mismatch"]


def check_crypto_vectors(expectations: list, by_id: dict, base_id: int) -> int:
    failures = 0
    # The .NET id-protect result needs python unprotect; resolve it here.
    for i, (label, checker) in enumerate(expectations):
        net = by_id.get(base_id + i)
        if net is None:
            print(f"  [DIFF] {label}: missing runner result")
            failures += 1
            continue
        if checker == "PENDING":
            blob = net.get("blob")
            text = id_unprotect(blob, "diff-password-2") if blob else None
            problems = [] if text == "2026-08-19" else [f"python unprotect got {text!r}"]
        elif callable(checker):
            problems = checker(net)
        else:
            problems = [f"bad checker for {label}"]
        status = "OK " if not problems else "DIFF"
        if problems:
            failures += 1
        print(f"  [{status}] {label}")
        for p in problems:
            print(f"         - {p}")
    return failures


if __name__ == "__main__":
    sys.exit(main())
