"""Maps.data username blacklist (StiLicense.LoadMapHashes).

The assembly embeds the resource Stimulsoft.Base.Resources.Maps.data: one
lowercase-hex MD5 per line. StiLicense.IsValidUserName rejects a key whose
MD5(UserName.Trim().ToLowerInvariant()) appears in that set."""
from __future__ import annotations

import re

RESOURCE_NAME = "Stimulsoft.Base.Resources.Maps.data"

# Long runs of 32-hex-char lines inside the raw assembly locate the
# resource without a full CLI metadata parse (same approach the key
# inspector uses for the RSA moduli).
_HEX32_RUN = re.compile(rb"(?:[0-9a-f]{32}\r?\n){20,}[0-9a-f]{32}")


def extract_blacklist_from_dll(dll_path: str) -> set[str]:
    with open(dll_path, "rb") as fh:
        data = fh.read()
    found: set[str] = set()
    for run in _HEX32_RUN.finditer(data):
        found.update(run.group().decode("ascii").split())
    return found


def blacklist_from_resource_text(text: str) -> set[str]:
    return {line.strip() for line in text.splitlines() if line.strip()}
