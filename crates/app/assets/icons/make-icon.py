"""Draws the Super SNMP icon (no dependencies) as a 1024px PNG: a dark rounded
tile with the four face-button colours in a diamond, joined like a small network."""
import math, struct, sys, zlib
N = 1024
def mix(a, b, t): return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))
def cov(d): return max(0.0, min(1.0, 0.5 - d))          # 1px anti-aliased edge
def rrect(x, y, cx, cy, hw, hh, r):
    qx, qy = abs(x - cx) - hw + r, abs(y - cy) - hh + r
    return math.hypot(max(qx, 0), max(qy, 0)) + min(max(qx, qy), 0) - r
def seg(x, y, a, b):
    ax, ay, bx, by = *a, *b
    t = max(0, min(1, ((x-ax)*(bx-ax) + (y-ay)*(by-ay)) / ((bx-ax)**2 + (by-ay)**2)))
    return math.hypot(x - (ax + t*(bx-ax)), y - (ay + t*(by-ay)))
C = 512
R = 190
nodes = [((C, C - R), (0xe8, 0x5d, 0x5d)), ((C + R, C), (0xe9, 0xc0, 0x4c)), ((C, C + R), (0x4f, 0xc0, 0x7f)), ((C - R, C), (0x5a, 0x9c, 0xf0))]
top, bot, line, hub = (0x34, 0x30, 0x52), (0x18, 0x18, 0x20), (0x8f, 0x82, 0xf0), (0xe4, 0xe4, 0xee)
rows = []
for y in range(N):
    row = bytearray()
    for x in range(N):
        px, py = x + 0.5, y + 0.5
        a = cov(rrect(px, py, C, C, 412, 412, 185))
        if a <= 0:
            row += b"\0\0\0\0"; continue
        col = mix(top, bot, (py - 100) / 824)
        edge = cov(abs(rrect(px, py, C, C, 410, 410, 183)) - 2.0)
        col = mix(col, line, 0.35 * edge)
        d = min(seg(px, py, (C, C), n[0]) for n in nodes)
        col = mix(col, line, 0.9 * cov(d - 9))
        for (nx, ny), c in nodes:
            dd = math.hypot(px - nx, py - ny)
            col = mix(col, bot, cov(dd - 104))
            col = mix(col, c, cov(dd - 90))
            col = mix(col, (255, 255, 255), 0.22 * cov(math.hypot(px - nx + 26, py - ny + 28) - 34))
        dh = math.hypot(px - C, py - C)
        col = mix(col, bot, cov(dh - 52)); col = mix(col, hub, cov(dh - 40))
        row += bytes((int(col[0] + .5), int(col[1] + .5), int(col[2] + .5), int(a * 255 + .5)))
    rows.append(b"\0" + bytes(row))
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", N, N, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))
