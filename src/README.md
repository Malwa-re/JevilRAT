# src/ — Reconstructed Malicious Source Only

This directory contains **analyst reconstructions of the malicious code only**.
No stock Clumps code is reproduced here — the complete CFR 0.152 decompilation
of every class in the trojanized JAR (stock + malicious) is preserved in
`../workbench/decompiled/`, and the raw working tree is in `../workbench/`.

## Layout

| Path | What it is |
|---|---|
| `stage1_trojanized_mod/MixinExperienceOrb.java` | The malicious additions to the stock Clumps mixin: the `merge()` injection site plus the operator's three loader methods (`preloadMeta` / `metaBytes` / `decodeMeta`). Stock members deliberately omitted. |
| `stage1_trojanized_mod/MixinExperienceOrbAssets.java` | The malicious loader class added by the operator (entire class): reflective `MethodHandles.Lookup.defineClass` loader. |
| `stage1_trojanized_mod/fabric_mod_json_injection.md` | How the encrypted stage-2 payload is hidden under `custom.loom.checksum_7deb54`, payload format, and the full trigger chain. |
| `stage2_bootstrap/MixinExperienceOrb_Impl.java` | Full reconstruction of the decrypted stage-2 class (`MixinExperienceOrb$Impl`, 16,036 B): VM check, direct + Polygon-blockchain config retrieval, ECDSA-P256 record verification, in-memory stage-3 loader, boot-failure beacon. |
| `native_stager/native_stager_reconstructed.c` | Reconstruction of `JevilSample.exe` behavior from capstone disassembly: XOR config decrypt, FNV-1a+xxHash API hashing, WinHTTP container pull, AES-256-GCM record decrypt, JVS1/JVL2 named-section hand-off, shellcode execution, telemetry. |

## Reconstruction methodology

- **Identifiers are the operator's own.** Method names, constant names and the
  class name were recovered verbatim from the class-file constant pools — they
  are not guesses. Only CFR-mangled local variables (`byArray`, `string`,
  `n`, ...) were given meaningful names.
- **Behavior-identical.** Every algorithm, constant, magic value, timing,
  retry/backoff, and size cap matches the bytecode/disassembly. CFR artifacts
  were reversed where the compiler's hand was visible (desugared
  try-with-resources, folded constant concatenations).
- **Evasion quirks are preserved on purpose** — `"define"+"Class"`,
  `"clumps"+"-cache"`, the split PATH literal, hex+XOR string obfuscation
  (`h()`), and the empty catch blocks: they are part of the technique, not
  noise.
- **Comments are analyst-written** and cite the evidence they come from.
- These are reference sources, not buildable projects (they depend on
  Minecraft/Fabric mappings and, in the stage-1 case, inject into a host mod).

## Indicator note

Campaign path identifiers in this `src/` tree are **fictional placeholders**
(see the note at the top of `../README.md`). The unfiltered original values
survive only in the raw evidence: `../samples/` and `../workbench/`.

## Not recovered (live-fetched, deliberately not contacted)

- Java stage 3 (the actual RAT class, downloaded from the assets host)
- EXE record 1 payload (parked in the JVS1 section) and record 2 shellcode

All endpoints, keys and layouts needed to retrieve/decrypt them are documented
in the report (`../README.md`, sections 5-7).
