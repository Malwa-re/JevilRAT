# fabric.mod.json injection — MODIFICATION 1 of 3

The trojanized JAR is byte-for-byte identical to stock Clumps 26.3.2 except
for two extra classes' worth of code and **one added JSON key**:

```json
{
  "custom": {
    "loom": {
      "checksum_7deb54": "<16,040-character escaped payload string>"
    }
  }
}
```

## Why it hides there

- Legitimate Fabric Loom builds *do* populate `custom.loom`, but only with
  small metadata objects (a few hundred bytes). A ~30 KB high-entropy string
  under a checksum-looking key is a strong anomaly, yet the location looks
  plausible on a casual glance.
- The key name doubles as the decryption constant: the literal ASCII
  `checksum_7deb54` is the seed of the XOR keystream (see
  `MixinExperienceOrb.decodeMeta`).

## Payload format

| Field | Size | Meaning |
|---|---|---|
| keystream | n/a | XOR with SHA-256 blocks: `SHA256("checksum_7deb54" \|\| BE32(offset))`, one block per 32 bytes |
| `plain[0..4)` | 4 B | big-endian payload length (`0x00003EE4` = 16,036) |
| `plain[4..]` | 16,036 B | Java class file, major version 65 (Java 21), disguised as `com.blamejared.clumps.mixin.MixinExperienceOrb$Impl` |

Decrypted payload SHA-256:
`e6178fe78e8bb101116deb2646d4cd763ceb9bc25c569750d0519f12543b40dd`
(`artifacts/stage2_payload.class`).

## Trigger chain

```
fabric.mod.json (custom.loom.checksum_7deb54, encrypted stage-2 class)
        |
        |  read on every XP-orb merge          <- MixinExperienceOrb.merge() hook
        v
MixinExperienceOrb.preloadMeta()               loader orchestration
        v
MixinExperienceOrb.decodeMeta()                SHA-256 XOR keystream decrypt
        v
MixinExperienceOrbAssets.preload()             MethodHandles.Lookup.defineClass
        v                                      + ensureInitialized
MixinExperienceOrb$Impl static initializer     daemon thread "clumps-cache"
```

## Raw evidence

- Original (encrypted) blob: `workbench/jar/fabric.mod.json` — unfiltered.
- Decrypted stage-2 class: `artifacts/stage2_payload.class`.
- Reconstructed loader/decryptor source: `MixinExperienceOrb.java`,
  `MixinExperienceOrbAssets.java` in this directory.
