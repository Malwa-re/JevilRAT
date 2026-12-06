# Jevil RAT (JVR2) — Static Analysis & Source Recovery

**Trojanized Minecraft mod + native shellcode stager, blockchain-backed C2**

- **Samples:** `JevilRATSample.jar` / `JevilSample.exe`
- **Method:** static analysis only — no sample execution, no C2 contact
- **Analysis date:** 2026-12-06
- **Classification:** For defensive use

> **Note on fictionalized identifiers.** The two operator campaign path
> identifiers that appear in URLs throughout this report — the 24-character
> `M4uSO1T3j1GZ4GrCRYRATGfR` (Java chain) and the 32-character
> `7LcIJjJpF4hpIH6kODvlHRjvbEbprp6S` (native chain) — are **fictional,
> non-existent placeholders** substituted before publication. Every URL
> carrying them is intentionally non-resolvable. All other indicators
> (domains, contract address, keys, hashes, magics) are genuine. The raw
> binary evidence in `artifacts/stage2_payload.class` was deliberately left
> untouched and still embeds the original constants. The original samples
> (`samples/`) and the raw working tree (`workbench/`) likewise retain all
> original values — only the report narrative is fictionalized.

---

## 1. Executive Summary

Two related samples were submitted for static analysis: a Java archive (`JevilRATSample.jar`) and a Windows executable (`JevilSample.exe`). Both are components of a single operation, referred to here as Jevil RAT (internal name JVR2), that uses trojanized Minecraft modding as a delivery channel against a young gaming audience, plus a native fallback stager for Windows hosts. This report documents the full static recovery of the second stage from the JAR, the reconstruction of the native stager logic from the EXE, and the recovery of live campaign configuration from the Polygon blockchain, which the operator signs with a hardcoded ECDSA key.

The JAR masquerades as Clumps, a legitimate and popular Minecraft Fabric mod, and is byte-for-byte identical to the original except for three surgical modifications: an encrypted Java class hidden inside the mod metadata (`fabric.mod.json`, under the key `checksum_7deb54`), three loader methods grafted into an existing mixin class, and one additional loader class. The hidden class is decrypted with a SHA-256 keystream keyed on the literal string `checksum_7deb54` and defined in memory through `MethodHandles.Lookup.defineClass`, a stealthier alternative to `ClassLoader.defineClass`. The trigger is gameplay itself: the loader runs when two experience orbs merge in the game world, which happens constantly during normal play.

The recovered stage 2 checks the host for virtualization (MAC OUI fingerprints of VirtualBox, QEMU/KVM, Xen and Parallels plus adapter driver strings), sleeps 2.5 seconds, and downloads a stage 3 Java class over HTTPS from assets.hostcon.st. If the direct endpoint is unreachable, it falls back to a configuration stored on the Polygon blockchain: an eth_call to contract `0xed3709dcacaa14f58d7cc613bac846ea0e28f907` returns a record with magic JVR2, JSON metadata and a 64-byte ECDSA P-256 signature over the record. During this analysis the contract was read through public RPC endpoints; the returned config (epoch 3, issued 2026-11-29) verified cryptographically against the key hardcoded in the sample and revealed a second infrastructure set, c2/assets.hardcap.dev. Failures are beaconed to `https://c2.hostcon.st/M4uSO1T3j1GZ4GrCRYRATGfR/6lpakyvfydki2he` as JSON of the form `{"stage":"boot","detail":...}`.

`JevilSample.exe` is a 145 KB native x64 stager (MSVC, GUI subsystem, built 2026-11-30) with no plaintext indicators. It decrypts a 314-byte five-string configuration XORed with a 16-byte key stored in .rdata, resolves every Win32 API through FNV-1a hashing (seed 0x6B4EB4E2) with an xxHash32 finalizer and a custom PEB walk, pulls a container from c2.hostcon.st over WinHTTP, decrypts two AES-256-GCM records embedded in the container, parks the first decrypted payload inside a named shared section (`Local\{BE4A22DA-19D8-404C-BBE0-6B3D77ABC49B}.s`) as a JVS1 container, and executes the second decrypted payload as shellcode in a new thread. Telemetry is POSTed as `{"stage":"exe","event":...}` to the C2 base URL. The actual RAT payloads (Java stage 3, the EXE stager and container payloads) are not embedded in either sample; they live behind the operator infrastructure and were deliberately not contacted, per the static-only scope.

## 2. Samples, Environment and Method

| Field | JevilRATSample.jar | JevilSample.exe |
|---|---|---|
| SHA-256 | `742274d37371c336d0b1823f321a5b6080dfb9932ee7c23d20aaa3f4315f6e29` | `447256194f8c3c94a19a90b99c999811e6bbaf0a39297b94b4cedad3a49a3533` |
| MD5 | `1ac614c2846ab560472ad67cacaa3b17` | `14df846711493a4fadae0818294f9b0c` |
| Size | 44,297 bytes | 145,408 bytes |
| Type | ZIP/JAR (Fabric mod) | PE32+ x64, GUI, MSVC |
| Compile time | zip timestamps zeroed (1980) | 2026-11-30 11:40:42 UTC |
| Masquerade | Clumps Minecraft mod 26.3.2 | Runtime Host / Runtime Components |

Analysis was strictly static: archive inspection, CFR 0.152 decompilation of all Java classes, a Python re-implementation of every crypto routine recovered from the bytecode, capstone-based disassembly of the custom code regions of the EXE (0x140001000 through 0x140003E60), and a read-only eth_call against the campaign contract through public Polygon RPC endpoints. No sample was executed and no operator-owned server was contacted. The only external request made was the blockchain read, which touches neutral public infrastructure and is how the malware itself retrieves its configuration.

## 3. Infection Chain Overview

The operation exposes two delivery vectors that converge on the same infrastructure. The primary vector is the trojanized Minecraft mod, presumably distributed through the channels Minecraft players trust (mod listing sites, Discord links, YouTube tutorials). The secondary vector, `JevilSample.exe`, is a native stager that can operate on hosts without a Java runtime.

| Stage | Java chain (JAR) | Native chain (EXE) |
|---|---|---|
| Delivery | Trojanized Clumps Fabric mod loaded by a Minecraft server/client | JevilSample.exe run on Windows |
| Stage 1 | fabric.mod.json blob decrypted (SHA-256 XOR keystream), class defined via MethodHandles | 314-byte config XORed with 16-byte .rdata key; APIs resolved by hash |
| Anti-analysis | VM MAC OUI + driver check (VBox/QEMU/Xen/Parallels, virtio/vmxnet/Hyper-V) | None observed in custom code |
| Config | Direct HTTPS or Polygon contract (JVR2, ECDSA-signed) | Static XOR config embedded in binary |
| Stage 2 payload | CAFEBABE class fetched from assets host, defineClass + forced init | Two AES-256-GCM records: payload 1 parked in named section JVS1, payload 2 run as shellcode |
| Beaconing | POST boot failures to `c2.hostcon.st/.../6lpakyvfydki2he` | POST `{"stage":"exe"}` events to the C2 base URL; console prints `ok alive`/`ok exit` |

Naming in the report follows strings recovered from the binaries: the blockchain config magic is JVR2, the native section container is JVS1 with an inner JVL2 record, and the telemetry JSON uses stage values boot and exe.

## 4. Stage 1: Trojanized Minecraft Mod (JevilRATSample.jar)

### 4.1 Disguise

The archive presents itself as Clumps version 26.3.2 by Jaredlll08, a widely used Fabric mod that groups Minecraft experience orbs. The manifest, fabric.mod.json, mixin configuration, icon and pack.mcmeta are all consistent with a genuine build (built with Fabric Loom 1.18.1 on Java 25.0.1, targeting Minecraft 26.3). Seventeen classes decompile cleanly, and all of them except the mixin below are unmodified stock Clumps code. The JAR carries no appended data and the icon is a valid PNG. The entrypoints array in fabric.mod.json is empty, which matches the original mod, so the malicious code does not surface through any conventional mod entry point.

### 4.2 The three modifications

- **fabric.mod.json:** a 16,040-character JSON string was added at `custom.loom.checksum_7deb54`. Legitimate Loom builds do populate custom.loom, but with small metadata objects; a ~30 KB high-entropy value is a strong anomaly and is the encrypted stage-2 class (16,036 bytes after decryption, Java class file, major version 65).
- **com.blamejared.clumps.mixin.MixinExperienceOrb:** three private static methods were added (preloadMeta, metaBytes, decodeMeta) and a single call to `preloadMeta()` was injected at the beginning of the `merge()` injector, so decryption and class definition fire whenever two experience orbs merge in a world.
- **com.blamejared.clumps.mixin.MixinExperienceOrbAssets:** a new package-private helper class whose `preload(byte[])` method defines the decrypted bytes as a class using `MethodHandles.Lookup.findVirtual(lookup, "define"+"Class", ...)` and then force-initializes it with `ensureInitialized`, running the embedded static initializer. The string defineClass is split into two concatenations, an obvious evasion tweak against naive string scans.

### 4.3 Decryption routine (decodeMeta)

`decodeMeta` locates the JSON key `"checksum_7deb54":"`, unescapes the value using a hand-rolled JSON escape parser, converts it to bytes as ISO-8859-1, and XOR-decrypts it with a keystream generated in 32-byte blocks. Block i (block index = byte offset / 32) is SHA-256 of the ASCII key `checksum_7deb54` concatenated with the big-endian 32-bit byte offset at the block boundary. The first four decrypted bytes are a big-endian length field; the payload follows. The entire routine was re-implemented in Python and reproduces the payload byte-for-byte (SHA-256 `e6178fe78e8bb101116deb2646d4cd763ceb9bc25c569750d0519f12543b40dd`).

```text
keystream_block(n) = SHA256( b'checksum_7deb54' || BE32(n) )        # n = byte offset
plain[i] = cipher[i] ^ keystream_block(i // 32)[i % 32]
payload = plain[4 : 4 + BE32(plain[0:4])]                           # 16,036 bytes
```

The stage-2 class is disguised as `com.blamejared.clumps.mixin.MixinExperienceOrb$Impl`, an inner class of the legitimate mixin, and its static initializer starts a daemon thread named `clumps-cache` at minimum priority (1) that runs the bootstrap logic. Exceptions in the whole chain are swallowed silently; the mod keeps working normally regardless, which keeps the trojan invisible until the payload succeeds.

## 5. Stage 2: Java Bootstrap Class (recovered in full)

The decrypted class decompiles to roughly 580 lines of clean Java (delivered with this package as the reconstruction `src/stage2_bootstrap/MixinExperienceOrb_Impl.java`). Its behavior divides into host assessment, configuration retrieval, record validation, stage-3 loading and failure beaconing.

### 5.1 Anti-analysis

The first check, `guest()`, enumerates network interfaces and classifies each up interface by (a) MAC OUI: 08:00:27 (VirtualBox), 52:54:00 (QEMU/KVM), 00:16:3e (Xen), 00:1c:42 (Parallels); (b) driver/display-name keywords: virtio, pro/1000 mt (VMware), vmxnet, vmware accelerated, hyper-v network adapter, xen net device, bhyve; (c) noise interfaces to ignore: loopback, bluetooth, wi-fi direct, wan miniport, host-only, terminated. If at least one interface is VM-fingerprinted and no interface is real (vmCount > 0 and realCount == 0), the thread exits silently. This is a classic all-interfaces-are-virtual abort, tolerant of hosts that merely have a virtual adapter alongside physical NICs.

### 5.2 Configuration retrieval

After a 2.5-second delay, `fetch()` tries the direct asset URL first, then the blockchain route. Both routes must return a Java class (magic CAFEBABE, at most 4 MiB), which is then defined in memory via `MethodHandles.Lookup.defineClass` and initialized with `Class.forName(name, true, loader)`, executing its static constructor as stage 3.

| Purpose | Indicator |
|---|---|
| Direct stage-3 fetch | `https://assets.hostcon.st/M4uSO1T3j1GZ4GrCRYRATGfR/ozucl0k5jn63i4bn` |
| Boot-failure beacon (POST) | `https://c2.hostcon.st/M4uSO1T3j1GZ4GrCRYRATGfR/6lpakyvfydki2he` |
| Blockchain config contract | `0xed3709dcacaa14f58d7cc613bac846ea0e28f907` (Polygon, chain 137) |
| RPC endpoints (7, hardcoded + config) | polygon.drpc.org, polygon-bor-rpc.publicnode.com, 1rpc.io/matic, polygon.gateway.tenderly.co, rpc-mainnet.matic.quiknode.pro, polygon-bor-rpc.blockreq.com, polygon-mainnet.rpc.thyme.sh |
| User-Agent (all requests) | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36` |

The blockchain route issues the exact request the malware would make: `eth_call` with empty data to the contract at latest block. The result is hex-encoded data parsed by `parse()`: magic JVR2, a 64-bit epoch, a 64-bit issued timestamp, a UTF-8 JSON body, and a trailing 64-byte raw ECDSA signature (r||s). Verification uses secp256r1 with SHA256withECDSA against a 64-byte uncompressed public key hardcoded as four 32-byte hex constants. Timestamp sanity is enforced: issued may not be more than 24 hours in the future and the record may not be expired by more than 30 days. The JSON must contain epoch and issued values matching the header, plus an assets array of base URLs which are filtered by `clean()`: only https:// or http://127.0.0.1 / localhost / [::1] prefixes, no whitespace or angle brackets, length at most 192. The stage-3 URL is then each asset base concatenated with the hardcoded path `/M4uSO1T3j1GZ4GrCRYRATGfR/ozucl0k5jn63i4bn`.

### 5.3 Live blockchain configuration (recovered and verified)

An eth_call to the contract during this analysis (2026-12-06) returned a live, signed record. The signature was verified as valid against the hardcoded P-256 key, proving the operator controls both the contract and the key baked into distributed samples. The configuration rotates through epochs; epoch 3 was issued on 2026-11-29 04:46:28 UTC with not_after 1811479588 (mid-2027).

```json
{
  "epoch": 3,
  "issued": 1795927588,               // 2026-11-29 04:46:28 UTC
  "not_after": 1811479588,
  "c2":     ["https://c2.hostcon.st", "https://c2.hardcap.dev"],
  "assets": ["https://assets.hostcon.st", "https://assets.hardcap.dev"],
  "ddr": { "chain_id": 137, "contract": "0xED3709dC...F907", "rpc": [7 endpoints] }
}
```

The ddr (decentralized disaster recovery) block makes the scheme self-healing: the signed config itself carries the contract address and RPC list, so an updated sample generation can move the config to a new contract without recompiling older clients that still trust the same ECDSA key. Infrastructure redundancy is explicit: two asset hosts and two C2 hosts (hostcon.st primary, hardcap.dev secondary).

## 6. Native Stager: JevilSample.exe

### 6.1 Overview

The EXE is a compact MSVC x64 GUI binary whose custom code occupies about 11 KB (0x140001000-0x140002C48 plus helpers to 0x140003E60); the rest is CRT. There is exactly one statically imported DLL (KERNEL32) and a thin set of imports; everything operational (WinHTTP, ucrtbase, memory and thread APIs) is resolved at runtime. Version info claims Runtime Components / Runtime Host, copyright 2026, with a five-icon resource set to look legitimate. Two strings, `ok alive f=%lx` and `ok exit:%lx f=%lx`, print hosting diagnostics to the console, and the JSON template `{"stage":"exe","event":"%s","detail":"%s"}` is the telemetry format.

### 6.2 Embedded configuration

Function 0x140003468 decrypts a 314-byte blob at RVA 0x136A0 by XORing it with a 16-byte key at RVA 0x13688 (index = byte offset mod 16), splits the plaintext on NUL bytes and requires exactly five strings; failure logs the event cfg and exits. The recovered configuration:

| Slot | Value | Role |
|---|---|---|
| cfg[0] | `https://c2.hostcon.st/7LcIJjJpF4hpIH6kODvlHRjvbEbprp6S/conqezimmeoz` | Telemetry POST target and base for /pull |
| cfg[1] | `https://c2.hostcon.st` | Origin string copied into the JVS1 section container |
| cfg[2] | `Local\{BE4A22DA-19D8-404C-BBE0-6B3D77ABC49B}.s` | Name of the shared section handed to the payload |
| cfg[3] | Mozilla/5.0 ... Chrome/131.0.0.0 Safari/537.36 | WinHTTP user agent (identical to the Java sample) |
| cfg[4] | `65fab0606e8cabbf1e1573a6da2f5e9ce1e0b91296436caa7dc6dcc2815c4b5f` | Hex-encoded AES-256 key (32 bytes) for record decryption |

### 6.3 Hash-based API resolution

Function 0x140001B80 resolves APIs by name hash. DLL names are stored as word-stride strings (KERNEL32.DLL literal at RVA 0x13368) and located by walking the PEB InMemoryOrderModuleList and hashing each module name; exports are matched by hashing each export name and skipping api-ms-win- and ext-ms- forwarder entries. The hash pipeline is FNV-1a over the lowercased name with seed 0x6B4EB4E2, followed by an xxHash32-style finalizer (multiply by 0x7FEB352D, shift 15, multiply by 0x846CA68B, shift 16, with the corresponding xors). winhttp.dll and ucrtbase.dll are loaded from immediate-constructed strings through the resolved LoadLibraryA, and `__stdio_common_vsnprintf_s` is fetched from ucrtbase to back a small printf wrapper.

### 6.4 Pull and container parsing

The worker thread (started from 0x14000103C) first builds the pull URL by truncating cfg[0] at its last slash and appending pull, yielding `https://c2.hostcon.st/7LcIJjJpF4hpIH6kODvlHRjvbEbprp6S/pull`. The HTTP GET core (0x1400016F4) uses WinHTTP with UA cfg[3], timeouts 8000/8000/15000/25000 ms, WINHTTP_FLAG_SECURE when the cracked URL scheme is https, requires HTTP 200, and accumulates the body in a heap buffer that doubles from 64 KiB up to a hard cap of 8 MiB. The response is parsed as a two-record container: a little-endian u32 length prefix for record 1 (which must be at least 0x45 bytes), a type byte that must equal 3, then the same pattern for record 2. Record pointers and lengths are stored in the context structure for the staging step.

### 6.5 AES-256-GCM record decryption

Function 0x140001368 decrypts one type-3 record. The cryptographic primitives are hand-rolled but standard: a complete AES core (S-box at 0x1400137C0 area, key expansion at 0x1400037CC, 14-round encryption confirming AES-256) and a GF(2^128) multiply implementing GHASH. The record layout is:

```text
rec[0]          = 3                    (record type)
rec[1 .. 13)    = 12-byte IV           -> J0 = IV || BE32(1)
rec[13 .. 53)   = 40-byte aux field    (not consumed by the client; server-side metadata)
rec[53 .. N-16) = ciphertext (AES-256-CTR, keystream blocks start at counter 2)
rec[N-16 .. N)  = 16-byte tag = GHASH_H(len-block) ^ E_K(J0), H = E_K(0^16)
```

The tag check is compare-only (no plaintext release on mismatch), the output buffer is allocated with VirtualAlloc, and the decrypted size is capped at 2 MiB (0x200000) by the caller. The key is the hex-decoded cfg[4] value. Decryption failure logs the events stager (record 1) or container (record 2) with the telemetry error code.

### 6.6 JVS1 section hand-off and execution

Function 0x140002D5C assembles a container named JVS1 inside a page-file-backed section created with `CreateFileMappingW` using the cfg[2] name (PAGE_READWRITE, size up to 32 MiB) and maps it. The layout is a 32-byte header (JVS1, version 1, sizes), the decrypted record-1 payload at offset 0x20, a nested JVL2 record (magic, type 2, the first 52 bytes of record 2, then the verbatim ciphertext and tag tail of record 2), and the cfg[1] origin string. The design intent is a hand-off: the second decrypted payload, executed in-process, can open the named section and consume the parked payload plus metadata without those bytes ever touching disk. Execution itself (0x140002B24) is textbook shellcode hosting: VirtualAlloc RW, copy, VirtualProtect to PAGE_EXECUTE_READWRITE, CreateThread with the shellcode address as the start routine.

### 6.7 Watchdog, hosting loop and telemetry

A watchdog thread (0x140002964) posts telemetry `{"stage":"exe","event":"enter","detail":"start"}`, waits up to 180 seconds on an event, then posts `{"stage":"exe","event":"exit","detail":...}` with the last status buffer maintained by the local logger (events cfg, enter, exit, pull, res, exec, stager, stage, container; failures append ` err=<n>`). The main loop waits on the shellcode thread in 4-second slices, printing `ok alive f=%lx` per timeout and `ok exit:%lx f=%lx` on thread exit, and keeps hosting while the payload thread is alive. Cleanup frees the buffers and finally jumps through the resolved ExitProcess pointer.

## 7. Second Stages Not Present in the Samples

Three payloads are fetched live and were intentionally not retrieved, because fetching them would require contacting operator infrastructure, which conflicts with the static-only scope:

- **Java stage 3:** a CAFEBABE class from the assets host path `/M4uSO1T3j1GZ4GrCRYRATGfR/ozucl0k5jn63i4bn` (asset base rotates via the blockchain config). It is defined and initialized in-process, so its static constructor is the actual Java RAT.
- **EXE record 1 payload:** parked in section JVS1 (`Local\{BE4A22DA-19D8-404C-BBE0-6B3D77ABC49B}.s`); likely the primary native implant consumed by the record-2 shellcode.
- **EXE record 2 payload:** the shellcode that runs in a thread and brokers the hand-off.

If dynamic collection is later acceptable, the pull and asset endpoints above, plus the contract address, are sufficient to replay the delivery chain in a controlled environment; the keys needed to decrypt any captured records are all in this report (`checksum_7deb54` for the JAR blob, cfg[4] for EXE records, the P-256 key for config verification).

## 8. Technique Mapping (MITRE ATT&CK)

| Tactic | Technique | Evidence |
|---|---|---|
| Defense Evasion | T1027 Obfuscated Files or Information | SHA-256 XOR keystream blob in fabric.mod.json; XOR config; define+Class split; hash-based APIs |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | decodeMeta keystream decrypt; AES-256-GCM record decrypt |
| Defense Evasion | T1497 Virtualization/Sandbox Evasion | MAC OUI and driver fingerprinting in stage 2 |
| Defense Evasion | T1127 Trusted Developer Utilities / in-memory exec | MethodHandles.Lookup.defineClass for stage 2 and 3 |
| Execution | T1204 User Execution | Player installs a fake Minecraft mod |
| Execution | T1106 Native API / T1059-style shellcode | VirtualAlloc + VirtualProtect + CreateThread shellcode hosting |
| Command and Control | T1105 Ingress Tool Transfer | Stage-3 class and record payloads fetched over HTTPS |
| Command and Control | T1480/T1102-style resilient C2 | Signed config from Polygon smart contract across 7 public RPCs; dual infra hostcon.st/hardcap.dev |
| Command and Control | T1071.1 Application Layer Protocol (HTTP) | WinHTTP GET/POST with Chrome UA and JSON telemetry |
| Discovery | T1016 Network System Configuration Discovery | NetworkInterface enumeration for VM detection |

## 9. Indicators of Compromise

The list below is machine-readable in `detection/iocs.csv`; YARA rules covering all three components are in `detection/jevil_rat.yara`. Campaign path IDs are fictionalized (see note at top); binary artifact `artifacts/stage2_payload.class` retains original evidence values.

| Type | Indicator |
|---|---|
| SHA-256 | `742274d37371c336d0b1823f321a5b6080dfb9932ee7c23d20aaa3f4315f6e29` (JevilRATSample.jar) |
| SHA-256 | `447256194f8c3c94a19a90b99c999811e6bbaf0a39297b94b4cedad3a49a3533` (JevilSample.exe) |
| SHA-256 | `e6178fe78e8bb101116deb2646d4cd763ceb9bc25c569750d0519f12543b40dd` (decrypted stage-2 class) |
| Domain | hostcon.st (c2. / assets.); hardcap.dev (c2. / assets.) |
| URL | `https://assets.hostcon.st/M4uSO1T3j1GZ4GrCRYRATGfR/ozucl0k5jn63i4bn` |
| URL | `https://c2.hostcon.st/M4uSO1T3j1GZ4GrCRYRATGfR/6lpakyvfydki2he` (boot beacon) |
| URL | `https://c2.hostcon.st/7LcIJjJpF4hpIH6kODvlHRjvbEbprp6S/pull` (EXE container) |
| URL | `https://c2.hostcon.st/7LcIJjJpF4hpIH6kODvlHRjvbEbprp6S/conqezimmeoz` (EXE telemetry) |
| Contract | `0xed3709dcacaa14f58d7cc613bac846ea0e28f907` (Polygon chain 137, live, epoch 3) |
| ECDSA key | `4757896ff617661d11fec8adb65b706a99529621fed692b046e1bc30ad478a2a4f10415dbb6ea424cf15ecb30b4299bb49b30815e5d78cd8d7d098a0a6c9a2aa` |
| String | `checksum_7deb54` (blob key, both XOR keystream key and JSON marker) |
| String | JVR2 / JVS1 / JVL2 container magics |
| String | `clumps-cache` (stage-2 daemon thread name) |
| Section name | `Local\{BE4A22DA-19D8-404C-BBE0-6B3D77ABC49B}.s` |
| API-hash seed | `0x6B4EB4E2` (FNV-1a, EXE) |
| AES key seed | `65fab0606e8cabbf1e1573a6da2f5e9ce1e0b91296436caa7dc6dcc2815c4b5f` (EXE cfg[4]) |
| User-Agent | Chrome/131.0.0.0 Safari/537.36 UA pinned by both samples |

## 10. Detection Guidance and Recommendations

- Hunt `fabric.mod.json` files containing a `custom.loom.checksum_7deb54` string (or any custom.loom value longer than a few hundred characters). The packaged YARA rule `JevilRAT_Fabric_Metadata_Blob` matches this cheaply and can run over archives.
- Flag JARs that concatenate the string defineClass at runtime ("define"+"Class") inside a mixin package, and JARs that read their own fabric.mod.json from code rather than the loader.
- Network: alert on POST JSON bodies with keys stage and event to unknown hosts, on GET requests to hostcon.st or hardcap.dev, and on hosts resolving those domains plus issuing eth_call to 0xed3709...f907. The pinned Chrome/131 UA with no other browser traffic is a useful anomaly.
- Endpoint: named sections with pattern `Local\{GUID}.s` created by unsigned GUI binaries; JVS1 magic in memory; FNV seed 0x6B4EB4E2 in code; AES S-box + GF(2^128) multiply in a small MSVC GUI binary.
- Minecraft community defenses: verify mods against the official CurseForge/Modrinth project (Clumps project id and signature); treat "performance mod" JARs from Discord/YouTube links as untrusted. Because the payload only triggers on XP-orb merge events, a mod can look completely inert in static sandboxes that never run the game.
- Blockchain monitoring: watch the config contract for new epochs; each update exposes the current C2/asset sets at zero infrastructure cost to defenders.

## Package Contents

```
JevilRAT_analysis/
├── README.md                     this report
├── README.txt                    quick package map + hashes
├── JevilRAT_Analysis_Report.pdf / .docx   formatted report (same content)
├── src/                          reconstructed MALICIOUS source only (no stock
│   │                             Clumps code; full CFR dump in workbench/)
│   ├── stage1_trojanized_mod/    merge() hook + loader/decryptor methods,
│   │                             defineClass loader class, blob injection notes
│   ├── stage2_bootstrap/         reconstructed stage-2 class (MixinExperienceOrb$Impl)
│   └── native_stager/            reconstructed native stager (from disassembly)
├── artifacts/                    decrypted stage-2 payload (.class), decrypted EXE
│                                 config, live chain config + raw eth_call response,
│                                 annotated disassembly, strings, hashes
├── detection/                    YARA rules + machine-readable IOC list
├── samples/                      the two original submissions (JAR + EXE, untouched)
├── scripts/                      Python/JS re-implementations of every crypto and
│                                 parsing routine used during the analysis
├── tools/                        CFR 0.152 decompiler used for the recovery
└── workbench/                    raw working tree, unfiltered: extracted JAR
                                  contents (incl. fabric.mod.json with the
                                  encrypted stage-2 blob), CFR output of the JAR
                                  and of the decrypted stage-2 class, intermediate
                                  blobs, raw eth_call response. Retains the
                                  ORIGINAL (non-fictional) campaign identifiers.
```

The stage-2 class artifact and all crypto re-implementations are included so every value in this report can be reproduced offline.
