#!/usr/bin/env python3
"""Decrypt the second-stage payload hidden in fabric.mod.json
custom.loom.checksum_7deb54 of JevilRATSample.jar.

Algorithm recovered from MixinExperienceOrb.decodeMeta (CFR):
  raw = json-unescape(value of custom.loom.checksum_7deb54) -> bytes ISO-8859-1
  for i in range(len(raw)):
      if i % 32 == 0:
          block = SHA256( key_utf8 || BE32(i) )   # 32-byte keystream block
      plain[i] = raw[i] ^ block[i % 32]
  length = BE32(plain[0:4]); payload = plain[4:4+length]
"""
import json, hashlib, struct, sys, pathlib

KEY = b"checksum_7deb54"

def main():
    src = pathlib.Path("/home/z/my-project/work/jar/fabric.mod.json")
    data = json.loads(src.read_bytes().decode("utf-8"))
    blob = data["custom"]["loom"]["checksum_7deb54"]
    cipher = blob.encode("latin-1")
    print(f"[+] cipher blob: {len(cipher)} bytes")

    plain = bytearray(len(cipher))
    block = b"\x00" * 32
    for i in range(len(cipher)):
        if (i & 0x1F) == 0:
            block = hashlib.sha256(KEY + struct.pack(">I", i)).digest()
        plain[i] = cipher[i] ^ block[i & 0x1F]

    length = struct.unpack(">I", bytes(plain[:4]))[0]
    print(f"[+] declared payload length: {length} (buffer {len(plain)})")
    if length < 0 or length > len(plain) - 4:
        print("[!] bad length, dumping raw plaintext anyway")
        payload = bytes(plain[4:])
    else:
        payload = bytes(plain[4:4 + length])

    out = pathlib.Path("/home/z/my-project/work/stage2_payload.bin")
    out.write_bytes(payload)
    print(f"[+] payload written: {out} ({len(payload)} bytes)")
    print(f"[+] magic: {payload[:16].hex()}")
    # quick type sniff
    if payload[:4] == b"\xca\xfe\xba\xbe":
        print("[!] TYPE: Java class file")
    elif payload[:2] == b"PK":
        print("[!] TYPE: ZIP/JAR")
    else:
        print(f"[!] TYPE: unknown, ascii head = {payload[:32]!r}")

if __name__ == "__main__":
    main()
