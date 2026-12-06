Jevil RAT (JVR2) - recovered source & artifacts
================================================

SAMPLES
  JevilRATSample.jar   SHA-256 742274d37371c336d0b1823f321a5b6080dfb9932ee7c23d20aaa3f4315f6e29
  JevilSample.exe      SHA-256 447256194f8c3c94a19a90b99c999811e6bbaf0a39297b94b4cedad3a49a3533

DIRECTORY LAYOUT

README.md                     Full analysis report. Campaign path IDs in URLs
                              are fictionalized (non-existent placeholders);
                              see the note at the top of README.md.

src/                          RECONSTRUCTED MALICIOUS CODE ONLY. Stock Clumps
                              code is NOT reproduced here; the full CFR 0.152
                              dump of the trojanized JAR lives in workbench/.
  stage1_trojanized_mod/
    MixinExperienceOrb.java   The three malicious modifications to the stock
                              mixin: merge() hook (fires on every XP-orb
                              merge) + preloadMeta()/metaBytes()/decodeMeta()
                              (fabric.mod.json read + XOR-SHA256 keystream
                              decrypt of the checksum_7deb54 blob).
    MixinExperienceOrbAssets.java
                              Entire class malicious: reflective
                              MethodHandles.Lookup.defineClass loader.
    fabric_mod_json_injection.md   Blob hiding spot, payload format, trigger
                              chain, evidence pointers.
  stage2_bootstrap/
    MixinExperienceOrb_Impl.java
                              Reconstructed stage-2 bootstrap class (decrypted
                              from the fabric.mod.json blob; original class
                              name com.blamejared.clumps.mixin.
                              MixinExperienceOrb$Impl). VM/anti-analysis
                              check, direct + Polygon-blockchain config
                              routes, ECDSA-P256 signed JVR2 records, error
                              beacon, defineClass stage-3 loader.
  native_stager/
    native_stager_reconstructed.c
                              Analyst reconstruction (NOT original source) of
                              JevilSample.exe behavior from disassembly: config
                              decrypt, hash-based API resolution, WinHTTP pull,
                              AES-256-GCM record decrypt, JVS1/JVL2 named-section
                              container, shellcode execution, telemetry.
  README.md                   Reconstruction methodology + fidelity notes.

artifacts/
  stage2_payload.class        Decrypted stage-2 class (payload of checksum_7deb54).
  chain_config.json           Live JVR2 config recovered via eth_call to
                              0xed3709dcacaa14f58d7cc613bac846ea0e28f907 (Polygon).
                              ECDSA signature verified against the key hardcoded
                              in stage 2.
  polygon_contract_ethcall_response.json   Raw RPC response for reproducibility.
  exe_config_decrypted.txt    314-byte EXE config after XOR-16 decryption (5 strings).
  exe_disasm.txt / exe_disasm2.txt   Annotated capstone disassembly of the custom
                              code regions 0x140001000-0x140003000 and
                              0x140003000-0x140003E60.
  exe_strings.txt             Raw ASCII strings of the EXE.
  hashes.txt                  MD5/SHA-256 of the samples and stage-2 class.

detection/
  jevil_rat.yara              4 YARA rules (Fabric mod, stage-2 class, native
                              stager, fabric metadata blob).
  iocs.csv                    Machine-readable IOC list.

samples/
  JevilRATSample.jar          Original submission, untouched (real campaign ID).
  JevilSample.exe             Original submission, untouched (real campaign ID).

scripts/                      Python/JS re-implementations of every crypto and
                              parsing routine used during the analysis.
tools/cfr.jar                 CFR 0.152 decompiler used for the recovery.
workbench/                    Raw working tree, unfiltered: extracted JAR (incl.
                              fabric.mod.json encrypted blob), CFR output of the
                              JAR and of the decrypted stage-2 class,
                              intermediate blobs, raw eth_call response.
                              Retains the ORIGINAL (non-fictional) campaign IDs.

NOT RECOVERED (not present in the samples, fetched live at runtime)
  * Java stage 3 class (assets.hostcon.st / assets.hardcap.dev + PATH)
  * EXE record 1 payload ("stager" parked in section JVS1)
  * EXE record 2 shellcode ("container" -> CreateThread)
  All three live behind the operator infrastructure and were deliberately NOT
  contacted (static analysis only).
