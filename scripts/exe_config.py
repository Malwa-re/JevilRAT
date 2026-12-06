#!/usr/bin/env python3
"""Extract and decrypt the 5-string config embedded in JevilSample.exe.
RVA 0x13688 = 16-byte XOR key; RVA 0x136a0 = 314 ciphertext bytes."""
import pefile

pe = pefile.PE("/home/z/my-project/upload/JevilSample.exe")
def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            return s.PointerToRawData + (rva - s.VirtualAddress)
data = open("/home/z/my-project/upload/JevilSample.exe", "rb").read()

key = data[rva2off(0x13688):rva2off(0x13688)+16]
ct  = data[rva2off(0x136a0):rva2off(0x136a0)+0x13a]
print("[+] XOR key (16 B):", key.hex())
print("[+] ciphertext (314 B) sha:", __import__("hashlib").sha256(ct).hexdigest()[:16])

plain = bytes(b ^ key[i & 0xF] for i, b in enumerate(ct))
strings = plain.split(b"\x00")
print(f"[+] decrypted config, {len(strings)-1 if strings[-1]==b'' else len(strings)} strings:")
for i, s in enumerate(strings):
    if s == b"" and i == len(strings)-1:
        continue
    try:
        print(f"  cfg[{i}] ({len(s):3d} B) = {s.decode()!r}")
    except UnicodeDecodeError:
        print(f"  cfg[{i}] ({len(s):3d} B) = {s!r} (not utf-8)")
open("/home/z/my-project/work/exe_config_decrypted.txt","wb").write(plain)
print("[+] saved to work/exe_config_decrypted.txt")
