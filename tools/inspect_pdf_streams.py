#!/usr/bin/env python3
"""Debug helper: dump decompressed PDF streams to inspect content."""
import re
import sys
import zlib

path = sys.argv[1]
data = open(path, "rb").read()
for m in re.finditer(rb"(\d+) 0 obj(.*?)endobj", data, re.S):
    num = m.group(1).decode()
    body = m.group(2)
    if b"stream" not in body:
        continue
    idx = body.index(b"stream")
    hdr = body[:idx].decode("latin-1").replace("\n", " | ")
    st = body[idx + 6:].lstrip(b"\r\n")
    st = st[: st.rfind(b"endstream")]
    try:
        dec = zlib.decompress(st)
    except Exception:
        dec = b"<non-deflate>"
    print(f"=== obj {num} :: {hdr[:200]}")
    print(dec.decode("latin-1")[:6000])
    print()
