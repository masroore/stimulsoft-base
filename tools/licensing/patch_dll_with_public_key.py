#!/usr/bin/env python3
"""Patch a Stimulsoft.Base.dll with a replacement RSA public key (educational).

Stimulsoft.Base embeds the vendor's RSA *verification* public moduli as
base64 string literals in the .NET metadata #US heap (stored UTF-16LE). This
tool locates those literals and rewrites them in place with a modulus you
supply (normally one of this repo's own sim anchors, e.g. from
`licensing_sim.py init`). After patching, the assembly verifies license
signatures against YOUR keypair instead of the vendor's, so locally-signed
keys are accepted.

Each modulus is stored as a fixed-length base64 string whose length derives
from the modulus byte length; because a replacement modulus of the same byte
length serializes to the same base64 length, the rewrite is a pure in-place
overwrite that preserves every metadata offset, length prefix and blob
layout. No recompilation or relayout is involved.

Warnings / scope (education only):
  - Only the *modulus* is swapped. The base64 alphabet is ASCII so the .NET
    string literal stays valid; metadata CRC/strong-name are untouched by
    this overwrite.
  - The tool replaces every embedded modulus that has the SAME byte length as
    the key you supply. The DLL carries three profiles: 4096-bit (full-key),
    1024-bit (full-key, SHA-1) and 2048-bit (trial). Own a profile fully by
    supplying a key of the matching size; run once per profile to own all.
  - Nothing here creates a forge against genuine vendor assemblies; it only
    re-anchors a LOCAL copy of the library to keys this repo generated.

Usage:
    python3 patch_dll_with_public_key.py --dll Stimulsoft.Base.dll --pub sim_vendor_public.pem
    python3 patch_dll_with_public_key.py --dll in.dll --modulus-b64 <b64> --output out.dll
    python3 patch_dll_with_public_key.py --dll in.dll --list     # inspect only

Requires: cryptography (pip install cryptography)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import shutil
import sys

from cryptography.hazmat.primitives import serialization

# --- scan heuristics (kept in lockstep with sti_key_inspector.py) ----------
UTF16_ASCII_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){16,}")
B64_RUN = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
VALID_MODULUS_BYTES = (128, 256, 512)


def fingerprint(modulus_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(modulus_b64)).hexdigest()[:16]


def _is_plausible_modulus(raw: bytes) -> bool:
    if len(raw) not in VALID_MODULUS_BYTES:
        return False
    n = int.from_bytes(raw, "big")
    if not (raw[0] & 0x80 and raw[-1] & 1):
        return False  # not a full-length odd integer
    return not any(n % p == 0 for p in SMALL_PRIMES)


def locate_moduli(data: bytes) -> list[dict]:
    """Return every embedded base64 candidate that decodes to a plausible RSA
    modulus, with its byte range and base64 text."""
    found: list[dict] = []
    for run in UTF16_ASCII_RUN.finditer(data):
        run_start = run.start()
        text = run.group().decode("utf-16-le")
        for bm in B64_RUN.finditer(text):
            b64 = bm.group()
            try:
                raw = base64.b64decode(b64)
            except Exception:
                continue
            if not _is_plausible_modulus(raw):
                continue
            start = run_start + 2 * bm.start()
            end = run_start + 2 * bm.end()
            found.append({
                "start": start, "end": end, "b64": b64, "raw": raw,
            })
    # dedupe by byte range (a literal appears once in a single run)
    seen: set = set()
    deduped = []
    for hit in found:
        key = (hit["start"], hit["end"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(hit)
    return deduped


def modulus_from_public_key(pem_bytes: bytes | None, modulus_b64: str | None) -> bytes:
    """Return the raw big-endian modulus bytes from either a PEM public key
    or a pre-encoded base64 modulus."""
    if modulus_b64 is None and pem_bytes is None:
        sys.exit("error: provide --pub (PEM public key) or --modulus-b64")
    if modulus_b64:
        raw = base64.b64decode(modulus_b64)
    else:
        pub = serialization.load_pem_public_key(pem_bytes)
        raw = (pub.public_numbers().n).to_bytes((pub.key_size + 7) // 8, "big")
    if not _is_plausible_modulus(raw):
        sys.exit(f"error: key decodes to {len(raw)} bytes "
                 f"(expected any of {VALID_MODULUS_BYTES}); not a usable RSA "
                 f"verification modulus")
    return raw


def replace_modulus(data: bytes, new_raw: bytes, hits: list[dict], *, length: int) -> bytes:
    """Overwrite every literal of the given modulus byte-length with the new
    modulus. Byte length must be preserved (same base64 length)."""
    new_b64 = base64.b64encode(new_raw).decode("ascii")
    out = bytearray(data)
    replaced = 0
    for hit in hits:
        if len(hit["raw"]) != length:
            continue
        old_len = hit["end"] - hit["start"]
        new_len = len(new_b64) * 2  # UTF-16LE
        if new_len != old_len:
            sys.exit(f"error: literal at {hit['start']} is {old_len} bytes but "
                     f"new key needs {new_len} bytes; cannot patch this profile")
        if hit["b64"] == new_b64:
            print(f"  at {hit['start']:>9}  fp {fingerprint(hit['b64'])}  "
                  f"already set to target (skip)")
            continue
        out[hit["start"]:hit["end"]] = new_b64.encode("utf-16-le")
        print(f"  at {hit['start']:>9}  fp {fingerprint(hit['b64'])}  "
              f"-> fp {fingerprint(new_b64)}")
        replaced += 1
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Rewrite the RSA verification moduli embedded in a "
                    "Stimulsoft.Base.dll with your own public key",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dll", required=True, metavar="ASSEMBLY")
    ap.add_argument("--pub", metavar="PEM",
                    help="path to a PEM public key (SPKI/PKCS1) whose modulus "
                         "should become the library's verification key")
    ap.add_argument("--modulus-b64", metavar="B64",
                    help="a raw base64-encoded modulus instead of --pub")
    ap.add_argument("--output", metavar="PATH",
                    help="write the patched assembly here; default rewrites "
                         "--dll in place (backup created)")
    ap.add_argument("--list", action="store_true",
                    help="inspect the embedded moduli and exit (no write)")
    args = ap.parse_args()

    try:
        with open(args.dll, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        sys.exit(f"error: cannot read {args.dll}: {exc}")

    hits = locate_moduli(data)
    if not hits:
        sys.exit("error: no plausible RSA verification moduli found in "
                 f"{args.dll} (is this a supported Stimulsoft.Base build?)")

    print(f"-- embedded RSA verification moduli in {args.dll} --")
    by_len: dict[int, list[dict]] = {}
    for hit in hits:
        length = len(hit["raw"])
        by_len.setdefault(length, []).append(hit)
        print(f"  {length * 8:>5}-bit  fp {fingerprint(hit['b64'])}  "
              f"bytes {hit['start']}-{hit['end']}")

    if args.list:
        print("\n(list mode: no changes written)")
        return 0

    if args.pub:
        try:
            with open(args.pub, "rb") as fh:
                pem_bytes = fh.read()
        except OSError as exc:
            sys.exit(f"error: cannot read {args.pub}: {exc}")
    else:
        pem_bytes = None
    new_raw = modulus_from_public_key(pem_bytes, args.modulus_b64)
    length = len(new_raw)
    print(f"\nInstalling {length * 8}-bit modulus "
          f"(fp {fingerprint(base64.b64encode(new_raw).decode())}) into "
          f"the {length * 8}-bit profile...")
    if length not in by_len:
        sys.exit(f"error: no embedded {length * 8}-bit modulus found "
                 f"(available: {', '.join(str(k * 8) for k in by_len)})")

    patched = replace_modulus(data, new_raw, hits, length=length)

    if patched == data:
        print("Nothing changed (target key already active)")
        return 0

    dest = args.output or args.dll
    if not args.output:
        shutil.copy2(args.dll, args.dll + ".bak")
        print(f"\nBackup: {args.dll}.bak")
    try:
        with open(dest, "wb") as fh:
            fh.write(patched)
    except OSError as exc:
        sys.exit(f"error: cannot write {dest}: {exc}")
    print(f"\nWrote patched assembly -> {dest}")

    # verification pass on the freshly written file
    verify_hits = locate_moduli(patched)
    target_fp = fingerprint(base64.b64encode(new_raw).decode())
    present = any(fingerprint(h["b64"]) == target_fp for h in verify_hits
                  if len(h["raw"]) == length)
    stale = [h["b64"] for h in verify_hits if len(h["raw"]) == length
             and fingerprint(h["b64"]) != target_fp]
    print(f"Verify: target {length * 8}-bit modulus present: {present}; "
          f"stale {length * 8}-bit literals remaining: {len(stale)}")
    return 0 if (present and not stale) else 1


if __name__ == "__main__":
    sys.exit(main())
