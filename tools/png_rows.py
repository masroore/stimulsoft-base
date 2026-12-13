#!/usr/bin/env python3
"""Group the text rows of a rendered page into horizontal bands.

Useful for checking layout: bands that touch or overlap mean components collide,
which is what happens when a bare component is mixed with a band flow.

Usage: python tools/png_rows.py <image.png> [--dark 100]
"""
import sys

from PIL import Image

DARK = 100      # channel value below which a pixel counts as ink
MIN_ROW = 2     # ignore rows with fewer ink pixels than this (antialiasing noise)


def main(path: str, dark: int = DARK) -> int:
    image = Image.open(path).convert("RGB")
    width, height = image.size
    pixels = image.load()

    inked = []
    for y in range(height):
        count = 0
        for x in range(width):
            r, g, b = pixels[x, y]
            if r < dark and g < dark and b < dark:
                count += 1
                if count >= MIN_ROW:
                    break
        inked.append(count >= MIN_ROW)

    bands = []
    start = None
    for y, has_ink in enumerate(inked):
        if has_ink and start is None:
            start = y
        elif not has_ink and start is not None:
            bands.append((start, y - 1))
            start = None
    if start is not None:
        bands.append((start, height - 1))

    print(f"{path}: {width}x{height}, {len(bands)} text band(s)")
    for index, (top, bottom) in enumerate(bands, start=1):
        print(f"  band {index}: y {top}..{bottom} (height {bottom - top + 1}px)")

    overlaps = 0
    for (a_top, a_bottom), (b_top, b_bottom) in zip(bands, bands[1:]):
        if b_top <= a_bottom + 1:
            overlaps += 1
            print(f"  OVERLAP/TOUCH between y{a_top}..{a_bottom} and y{b_top}..{b_bottom}")
    if overlaps:
        print(f"  colliding bands: {overlaps}")
    return 1 if overlaps else 0


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    dark = DARK
    for a in sys.argv[1:]:
        if a.startswith("--dark"):
            dark = int(a.split("=", 1)[1]) if "=" in a else DARK
    sys.exit(main(args[0], dark))
