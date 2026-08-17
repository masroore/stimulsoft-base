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
from cryptography.hazmat.primitives.asymmetric import rsa

from . import blacklist as blacklist_mod
from . import validators
from .crypto import FULL_STIK, MS_EPOCH_RE if False else None  # noqa
