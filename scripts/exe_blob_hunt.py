#!/usr/bin/env python3
"""Entropy map + blob hunting for JevilSample.exe"""
import math, pefile, sys

path = "/home/z/my-project/upload/JevilSample.exe"
pe = pefile.PE(path)

def entropy(b):
    if not b: return 0.0
    counts = [0]*256
    for x in b: counts[x] += 1
    e = 0.0
    for c in counts:
        if c:
            p = c/len(b)
            e -= p*math.log2(p)
    return e

CH = 4096
data = open(path, "rb").read()
print("chunk-entropy map (file offset, section, entropy):")
sec_ranges = [(s.Name.decode().strip('\x00'), s.PointerToRawData, s.PointerToRawData+s.SizeOfRawData) for s in pe.sections]
hotspots = []
for off in range(0, len(data), CH):
    ch = data[off:off+CH]
    e = entropy(ch)
    sec = next((n for n, s0, s1 in sec_ranges if s0 <= off < s1), "header/overlay")
    if e > 7.2:
        hotspots.append((off, sec, e, ch[:8].hex()))
        print(f"  off=0x{off:06x} sec={sec:8s} H={e:.2f} head={ch[:8].hex()}")
if not hotspots:
    print("  none > 7.2")

print("\nsection entropies:")
for s in pe.sections:
    print(f"  {s.Name.decode().strip(chr(0)):10s} H={s.get_entropy():.3f} raw=0x{s.PointerToRawData:x} size=0x{s.SizeOfRawData:x}")

# search for 'hostcon', 'https', 'JVR2' in raw
for pat in (b"hostcon", b"https", b"JVR2", b"cafebabe", b"PK\x03\x04", b"MZ"):
    idx = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0: break
        idx.append(i); start = i+1
        if len(idx) > 10: break
    print(f"pattern {pat!r}: offsets {[hex(i) for i in idx]}")
