import sys
from PIL import Image

a = Image.open(sys.argv[1]).convert("RGBA")
b = Image.open(sys.argv[2]).convert("RGBA")
w, h = a.size
pa, pb = a.load(), b.load()

def dark(img, p):
    out = set()
    for y in range(h):
        for x in range(w):
            r, g, bb, al = p[x, y]
            if r < 100 and g < 100 and bb < 100:
                out.add((x, y))
    return out

da, db = dark(a, pa), dark(b, pb)
print(f"size {w}x{h}")
print(f"dark pixels A(baseline)={len(da)} B(fixed)={len(db)}")
print(f"lost dark pixels (in A not B)={len(da - db)}")
print(f"added dark pixels (in B not A)={len(db - da)}")

if da - db:
    xs = [p[0] for p in (da - db)]; ys = [p[1] for p in (da - db)]
    print(f"  lost bbox x[{min(xs)}..{max(xs)}] y[{min(ys)}..{max(ys)}]")

# any pixel that differs at all
diff = sum(1 for y in range(h) for x in range(w) if pa[x, y] != pb[x, y])
print("differing pixels:", diff)
