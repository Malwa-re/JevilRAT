#!/usr/bin/env python3
"""Full annotated disassembly of custom code region of JevilSample.exe"""
import pefile, capstone

path = "/home/z/my-project/upload/JevilSample.exe"
pe = pefile.PE(path)
imgbase = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.startswith(b".text"))
code = text.get_data()
base = imgbase + text.VirtualAddress

# string table for annotation
data = open(path, "rb").read()
strmap = {}
cur = b""
start = 0
for i, b in enumerate(data):
    if 32 <= b < 127:
        if not cur: start = i
        cur += bytes([b])
    else:
        if len(cur) >= 4:
            # rva
            for s in pe.sections:
                if s.PointerToRawData <= start < s.PointerToRawData + s.SizeOfRawData:
                    rva = s.VirtualAddress + (start - s.PointerToRawData)
                    strmap[imgbase + rva] = cur.decode()
        cur = b""

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

STOP = 0x140003000  # custom code likely ends before CRT init
out = []
for ins in md.disasm(code, base):
    if ins.address >= STOP:
        break
    ann = ""
    # rip-relative comment
    for op in ins.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            tgt = op.mem.disp + ins.address + ins.size
            if tgt in strmap:
                ann = f'  ; "{strmap[tgt][:60]}"'
            else:
                ann = f"  ; 0x{tgt:x}"
    out.append(f"0x{ins.address:08x}  {ins.mnemonic:8s} {ins.op_str}{ann}")

open("/home/z/my-project/work/exe_disasm.txt", "w").write("\n".join(out))
print(f"wrote {len(out)} instructions to exe_disasm.txt")
