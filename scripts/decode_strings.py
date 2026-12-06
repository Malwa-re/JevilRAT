#!/usr/bin/env python3
"""Decode the h() string obfuscation from MixinExperienceOrb$Impl:
hex-decode, then byte[i] ^= (i*31+7) & 0xFF"""
import sys

def h(s):
    b = bytes.fromhex(s)
    return bytes((b[i] ^ ((i * 31 + 7) & 0xFF)) for i in range(len(b))).decode("utf-8", "replace")

vals = {
    "HTTPS":    "6f523114f098eecf",
    "HTTP":     "6f523114b98dee",
    "LOOP4":    "3614724ab38cf1cece",
    "LOOPNAME": "6b492605efcaae938b",
    "LOOP6":    "5c1c7f55de",
    "UA":       "4a493f0defcea0cfca300d7c53cdd0b69379422753dce5f0de3e037c50aafea18930117f43fa97f4f6de5c4c2b16fcefb2945e5d275da483f8c03e1a6b42c2e093ab4908630ee8cbdafeba79583116b197959d665c3f14bf9efddc221b6459a697e6b665452313e9b08beecb35096f",
}
for k, v in vals.items():
    print(f"{k:9s} = {h(v)!r}")

print()
print("asset URL     = https://assets.hostcon.st/1n2j6si_7OUGmwuAISYkXd_Q/ozucl0k5jn63i4bn")
print("report URL    = https://c2.hostcon.st/1n2j6si_7OUGmwuAISYkXd_Q/6lpakyvfydki2he")
print("contract      = 0xed3709dcacaa14f58d7cc613bac846ea0e28f907")
pub = "4757896ff617661d11fec8adb65b706a99529621fed692b046e1bc30ad478a2a4f10415dbb6ea424cf15ecb30b4299bb49b30815e5d78cd8d7d098a0a6c9a2aa"
print(f"ECDSA P-256 pubkey (uncompressed x||y, {len(pub)//2} bytes): {pub}")
