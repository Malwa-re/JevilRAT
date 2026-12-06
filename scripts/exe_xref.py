#!/usr/bin/env python3
"""Locate key strings -> RVAs, find xrefs in .text, dump surrounding code."""
import pefile, capstone, re, sys

path = "/home/z/my-project/upload/JevilSample.exe"
pe = pefile.PE(path)
imgbase = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.startswith(b".text"))
rdata = next(s for s in pe.sections if s.Name.startswith(b".rdata"))
data = open(path, "rb").read()

def off2rva(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None

targets = {}
for pat in [b"ok alive f=%lx", b"ok exit:%lx f=%lx", b'{"stage":"exe","event":"%s","detail":"%s"}',
            b"stager\x00", b"container\x00", b"WinHttpOpen\x00", b"WinHttpCrackUrl\x00",
            b"api-ms-win-", b"ext-ms-", b"LoadLibraryA\x00", b"CreateThread\x00",
            b"CreateFileMappingW\x00", b"MapViewOfFile\x00"]:
    i = data.find(pat)
    if i >= 0:
        rva = off2rva(i)
        targets[pat.decode(errors="replace").rstrip("\x00")] = rva
        print(f"str {pat!r:60s} off=0x{i:06x} rva=0x{rva:x} va=0x{imgbase+rva:x}")

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = text.get_data()
base = imgbase + text.VirtualAddress

# collect lea rip-relative targets
xrefs = {}
for ins in md.disasm(code, base):
    if ins.mnemonic == "lea":
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                tgt = op.mem.disp + ins.address + ins.size
                xrefs.setdefault(tgt, []).append((ins.address, ins.mnemonic + " " + ins.op_str))

print("\n--- xrefs to target strings ---")
for name, rva in targets.items():
    va = imgbase + rva
    hits = xrefs.get(va, [])
    print(f"{name!r}: {len(hits)} xrefs")
    for a, s in hits[:6]:
        print(f"    0x{a:x}: {s}")

# hotspot region rva
hot_off = 0x18000
hot_rva = off2rva(hot_off)
print(f"\nhotspot off=0x{hot_off:x} -> rva=0x{hot_rva:x} va=0x{imgbase+hot_rva:x}")
hits = xrefs.get(imgbase+hot_rva, [])
print(f"xrefs to hotspot head: {len(hits)}")
for a, s in hits[:10]:
    print(f"    0x{a:x}: {s}")
# also check nearby pointers inside rdata (pointer table to hotspot)
raw_rdata = rdata.get_data()
rdata_base_off = rdata.PointerToRawData
va_hot = imgbase + hot_rva
needle = va_hot.to_bytes(8, "little")
i = raw_rdata.find(needle)
while i >= 0:
    rva_i = off2rva(rdata_base_off + i)
    print(f"  pointer to hotspot at rdata rva 0x{rva_i:x} (va 0x{imgbase+rva_i:x})")
    i = raw_rdata.find(needle, i+1)
