#!/usr/bin/env python3
"""Report PDF page order, size and content size, flagging blank pages.

A page whose content stream inflates to almost nothing carries no marks, which is
what a stray default template page looks like.

Usage: python tools/pdf_pages.py <file.pdf>
"""
import re
import sys
import zlib

BLANK_THRESHOLD = 20  # inflated bytes; an empty page stream is a handful of bytes


def inflate(data: bytes) -> bytes:
    try:
        return zlib.decompress(data)
    except zlib.error:
        return b""


def main(path: str) -> int:
    raw = open(path, "rb").read()
    objects = {}
    for match in re.finditer(rb"(\d+)\s+0\s+obj(.*?)endobj", raw, re.S):
        objects[int(match.group(1))] = match.group(2)

    def unescape(obj: bytes) -> bytes:
        """Return the stream payload, inflating it when it is Flate-encoded."""
        start = obj.find(b"stream")
        if start < 0:
            return b""
        start += len(b"stream")
        while start < len(obj) and obj[start] in (13, 10):
            start += 1
        end = obj.find(b"endstream", start)
        payload = obj[start:end] if end >= 0 else obj[start:]
        return inflate(payload) or payload

    pages = []
    for number, body in objects.items():
        if not re.search(rb"/Type\s*/Page\b", body):
            continue
        box = re.search(rb"/MediaBox\s*\[([^\]]*)\]", body)
        media = b" ".join(box.group(1).split()).decode() if box else "inherited"
        content = re.search(rb"/Contents\s+(\d+)\s+0\s+R", body)
        size = len(unescape(objects[int(content.group(1))])) if content else 0
        pages.append((number, media, size))

    # Object numbers follow document order for pages written sequentially.
    pages.sort(key=lambda p: p[0])
    print(f"{path}: {len(pages)} page(s)")
    blank = 0
    for index, (number, media, size) in enumerate(pages, start=1):
        is_blank = size < BLANK_THRESHOLD
        blank += is_blank
        print(
            f"  page {index}: obj={number} media=[{media}] "
            f"content={size}B {'<-- BLANK' if is_blank else ''}"
        )
    if blank:
        print(f"  BLANK PAGES: {blank}")
    return 1 if blank else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
