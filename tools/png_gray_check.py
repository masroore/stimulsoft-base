import sys
from PIL import Image

path = sys.argv[1]
img = Image.open(path).convert("RGBA")
w, h = img.size
px = img.load()
print(f"{path}: {w}x{h}")

from collections import Counter
c = Counter()
for y in range(0, h, 2):
    for x in range(0, w, 2):
        c[px[x, y]] += 1
print("top colors:", c.most_common(8))

# Watermark gray: Color.FromArgb(64,100,100,100) blended over white => ~ (216,216,216)
def near(p, t, tol=6):
    return all(abs(p[i] - t[i]) <= tol for i in range(3))

hits = [(x, y) for y in range(h) for x in range(0, w, 1) if near(px[x, y], (216, 216, 216))]
print("gray(216) pixel count:", len(hits))
if hits:
    xs = [p[0] for p in hits]; ys = [p[1] for p in hits]
    print(f"  bbox x[{min(xs)}..{max(xs)}] y[{min(ys)}..{max(ys)}]")
