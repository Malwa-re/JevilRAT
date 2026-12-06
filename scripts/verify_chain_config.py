#!/usr/bin/env python3
"""Decode + verify the JVR2 config returned by the Polygon contract."""
import json, pathlib

raw = json.loads(pathlib.Path("/home/z/my-project/work/contract_resp.json").read_text())
data = bytes.fromhex(raw["result"][2:])
print(f"[+] contract payload: {len(data)} bytes")
print(f"[+] magic: {data[:4]!r}")

epoch = int.from_bytes(data[4:12], "big")
issued = int.from_bytes(data[12:20], "big")
body = data[20:-64]
sig = data[-64:]
print(f"[+] epoch={epoch}  issued={issued} ({__import__('datetime').datetime.fromtimestamp(issued, __import__('datetime').UTC)} UTC)")
print(f"[+] JSON body ({len(body)} B):")
cfg = json.loads(body.decode())
print(json.dumps(cfg, indent=2))
print(f"[+] ECDSA signature (r||s raw): {sig.hex()}")

# verify with the P-256 pubkey hardcoded in MixinExperienceOrb$Impl
pub_hex = "4757896ff617661d11fec8adb65b706a99529621fed692b046e1bc30ad478a2a4f10415dbb6ea424cf15ecb30b4299bb49b30815e5d78cd8d7d098a0a6c9a2aa"
try:
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes
    x = int(pub_hex[:64], 16); y = int(pub_hex[64:], 16)
    pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    r = int.from_bytes(sig[:32], "big"); s = int.from_bytes(sig[32:], "big")
    sig_der = utils.encode_dss_signature(r, s)
    pub.verify(sig_der, body, ec.ECDSA(hashes.SHA256()))
    print("[+] ECDSA P-256 SIGNATURE: VALID (signed by the hardcoded campaign key)")
except Exception as e:
    print(f"[!] verification: {e}")

pathlib.Path("/home/z/my-project/work/chain_config.json").write_text(json.dumps(cfg, indent=2))
