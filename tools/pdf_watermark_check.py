import re, sys, zlib

sys.stdout.reconfigure(errors="replace")
path = sys.argv[1]
data = open(path, "rb").read()

objs = list(re.finditer(rb"(\d+) 0 obj(.*?)endobj", data, re.S))
print(f"file={path} bytes={len(data)} objects={len(objs)}")
markers = 0
for m in objs:
    num = int(m.group(1))
    body = m.group(2)
    sm = re.search(rb"stream\r?\n(.*?)\r?\nendstream", body, re.S)
    if not sm:
        head = body[:120].replace(b"\r", b" ").replace(b"\n", b" ")
        print(f"obj {num}: {head[:110]!r}")
        continue
    raw = sm.group(1)
    try:
        dec = zlib.decompress(raw)
    except Exception:
        dec = raw
    text = dec.decode("latin-1")
    wm = "1 J 1 j 20 w" in text
    if wm:
        markers += 1
    print(f"obj {num}: stream raw={len(raw)} dec={len(dec)} watermark={wm}")
    if len(sys.argv) > 2:
        print("    " + " | ".join(text.splitlines()[:14]))
print("WATERMARK_MARKERS =", markers)
