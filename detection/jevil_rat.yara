/*
    Jevil RAT (JVR2) - static detection rules
    Recovered from: JevilRATSample.jar + embedded stage 2 + JevilSample.exe
    Only byte sequences observed in the analyzed samples are used.
*/

// ---------- Java: trojanized Clumps mod (stage 1 loader logic) ----------
rule JevilRAT_Fabric_Mod_Loader
{
    meta:
        family      = "JevilRAT/JVR2"
        description = "Trojanized Minecraft 'Clumps' Fabric mod - encrypted stage 2 in fabric.mod.json custom.loom.checksum_7deb54"
        reference   = "MixinExperienceOrb.decodeMeta / preloadMeta"
        severity    = "high"

    strings:
        $checksum_key = "checksum_7deb54" ascii
        $meta_read    = "/fabric.mod.json" ascii
        $define_class = "define" concat "Class" ascii    // "define"+"Class" split trick
        $mixin_load   = "MixinExperienceOrbAssets" ascii
        $clumps_id    = "\"id\": \"clumps\"" ascii

    condition:
        uint32(0) == 0x04034B50 and              // ZIP/JAR magic
        $checksum_key and $meta_read and $define_class and
        $mixin_load and $clumps_id
}

// ---------- Java: stage 2 bootstrap class (embedded or standalone) ----------
rule JevilRAT_Stage2_Bootstrap
{
    meta:
        family      = "JevilRAT/JVR2"
        description = "Bootstrap: VM OUI check + JVR2 config over Polygon eth_call + defineClass stage 3"
        severity    = "high"

    strings:
        $magic_jvr2  = { 4A 56 52 32 }                  // "JVR2"
        $contract    = "ed3709dcacaa14f58d7cc613bac846ea0e28f907" ascii nocase
        $eth_call    = "eth_call" ascii
        $rpc_drpc    = "polygon.drpc.org" ascii
        $assets      = "assets.hostcon.st" ascii
        $c2_hostcon  = "c2.hostcon.st" ascii
        $boot_json   = "{\"stage\":\"boot\"" ascii
        $secp        = "secp256r1" ascii
        $ecdsa       = "SHA256withECDSA" ascii
        $mac_vbox    = { 08 00 27 }                     // VirtualBox OUI test
        $mac_qemu    = { 52 54 00 }                     // QEMU/KVM OUI test

    condition:
        uint32(0) == 0xCAFEBABE and
        3 of ($contract, $eth_call, $rpc_drpc, $assets, $c2_hostcon,
              $boot_json, $secp, $ecdsa, $magic_jvr2) and
        any of ($mac_vbox, $mac_qemu)
}

// ---------- Win32: native stager ----------
rule JevilRAT_Native_Stager
{
    meta:
        family      = "JevilRAT/JVR2"
        description = "Native shellcode stager: XOR config, AES-256-GCM records, JVS1/JVL2 named section, WinHTTP pull"
        severity    = "high"

    strings:
        $jvs1      = { 4A 56 53 31 }                    // "JVS1"
        $jvl2      = { 4A 56 4C 32 }                    // "JVL2"
        $telemetry = "{\"stage\":\"exe\",\"event\":\"%s\",\"detail\":\"%s\"}" ascii
        $ok_alive  = "ok alive f=%lx" ascii
        $ok_exit   = "ok exit:%lx f=%lx" ascii
        $section   = "{BE4A22DA-19D8-404C-BBE0-6B3D77ABC49B}.s" ascii
        $pull      = "pull" ascii
        $fnv       = { B4 E4 4E 6B }                    // FNV seed 0x6B4EB4E2
        $aes_box   = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 } // AES S-box head
        $xxh_mul   = "2D 35 EB 7F"                      // 0x7FEB352D finalizer
        $ua        = "Chrome/131.0.0.0 Safari/537.36" ascii

    condition:
        uint16(0) == 0x5A4D and
        5 of ($jvs1, $jvl2, $telemetry, $ok_alive, $ok_exit, $section,
              $pull, $fnv, $aes_box, $xxh_mul, $ua)
}

// ---------- Fabric package marker (JS/JSON-side triage) ----------
rule JevilRAT_Fabric_Metadata_Blob
{
    meta:
        family      = "JevilRAT/JVR2"
        description = "fabric.mod.json carrying the checksum_7deb54 payload blob (matches packaging step)"
        severity    = "high"

    strings:
        $key  = "checksum_7deb54" ascii
        $loom = "\"custom\": {\"loom\":" ascii

    condition:
        filesize > 10000 and filesize < 100000000 and
        $key and $loom
}
