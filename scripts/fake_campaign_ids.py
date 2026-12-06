#!/usr/bin/env python3
"""Replace the two real campaign path identifiers of Jevil RAT with
fictional, non-existent ones of identical length and charset.

Java chain ID : 1n2j6si_7OUGmwuAISYkXd_Q        (24 chars, base64url-ish)
EXE  chain ID : UDqYDDP01RJrIOKi1ADQva4x4p-uM3XT (32 chars, base64url-ish)

The fake values are seeded-random over [A-Za-z0-9_-] so they cannot exist
on the operator infrastructure. Scrubbed: narrative + source deliverables
(iocs.csv, src/*.java, src/*.c, artifacts/exe_config_decrypted.txt,
scripts/generate_report.js). NOT scrubbed: artifacts/stage2_payload.class
(raw forensic evidence, hash referenced in report/hashes.txt).
"""
import json, random, string, pathlib

PKG = pathlib.Path("/home/z/my-project/download/JevilRAT_analysis")
REAL_JAVA = "1n2j6si_7OUGmwuAISYkXd_Q"
REAL_EXE  = "UDqYDDP01RJrIOKi1ADQva4x4p-uM3XT"

rng = random.Random(0x1A2B3C4D)  # fixed seed, reproducible
alpha = string.ascii_letters + string.digits + "-_"
fake_java = "".join(rng.choice(alpha) for _ in range(len(REAL_JAVA)))
fake_exe  = "".join(rng.choice(alpha) for _ in range(len(REAL_EXE)))

assert len(fake_java) == len(REAL_JAVA) == 24
assert len(fake_exe)  == len(REAL_EXE)  == 32
assert fake_java != REAL_JAVA and fake_exe != REAL_EXE
for ch in fake_java + fake_exe:
    assert ch in alpha

print("fake JAVA campaign id:", fake_java)
print("fake EXE  campaign id:", fake_exe)

NOTE = ("// NOTE: the operator campaign path identifier in this recovered source was "
        "replaced with a fictional non-existent value for publication.\n")

jobs_text = [
    (PKG / "detection/iocs.csv", REAL_JAVA, fake_java),
    (PKG / "detection/iocs.csv", REAL_EXE,  fake_exe),
    (PKG / "src/native_stager_reconstructed.c", REAL_JAVA, fake_java),
    (PKG / "src/native_stager_reconstructed.c", REAL_EXE,  fake_exe),
    (PKG / "src/java_stage2_bootstrap/MixinExperienceOrb_Impl.java", REAL_JAVA, fake_java),
    (PKG / "scripts_placeholder", None, None),  # marker, skipped
]
jobs_bytes = [
    (PKG / "artifacts/exe_config_decrypted.txt", REAL_EXE.encode(), fake_exe.encode()),
]
script_jobs = [
    (pathlib.Path("/home/z/my-project/scripts/generate_report.js"), REAL_JAVA, fake_java),
    (pathlib.Path("/home/z/my-project/scripts/generate_report.js"), REAL_EXE,  fake_exe),
]

# --- text files (utf-8) ---
counts = {}
for path, old, new in jobs_text:
    if not path.exists() or old is None:
        continue
    t = path.read_text(encoding="utf-8")
    n = t.count(old)
    if n:
        t = t.replace(old, new)
        path.write_text(t, encoding="utf-8")
    counts[str(path)] = counts.get(str(path), 0) + n

# decompiled/reconstructed sources: prepend a fiction note (without revealing originals)
for src, is_c in [(PKG / "src/native_stager_reconstructed.c", True),
                  (PKG / "src/java_stage2_bootstrap/MixinExperienceOrb_Impl.java", False)]:
    t = src.read_text(encoding="utf-8")
    if "fictional non-existent value" not in t:
        if is_c:
            src.write_text("/* " + NOTE[len("// "):].rstrip("\n") + " */\n" + t, encoding="utf-8")
        else:
            src.write_text(NOTE + t, encoding="utf-8")

# --- NUL-separated config blob ---
for path, old, new in jobs_bytes:
    b = path.read_bytes()
    n = b.count(old)
    if n:
        path.write_bytes(b.replace(old, new))
    counts[str(path)] = counts.get(str(path), 0) + n

# --- report generator script (drives DOCX/PDF) ---
for path, old, new in script_jobs:
    t = path.read_text(encoding="utf-8")
    n = t.count(old)
    t = t.replace(old, new)
    t = t.replace("recovered_source/", "src/")
    path.write_text(t, encoding="utf-8")
    counts[str(path)] = counts.get(str(path), 0) + n

for k, v in counts.items():
    print(f"{v:3d} x replaced in {k}")

(pathlib.Path("/home/z/my-project/work/fake_ids.json")).write_text(
    json.dumps({"java": fake_java, "exe": fake_exe}, indent=1))
print("saved -> work/fake_ids.json")
