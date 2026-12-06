/*
    Jevil MaaS  -  Windows stager / dropper family
    -------------------------------------------------------------------------
    These are simply the stager builds/samples provided; no versioning is
    implied.

    Standalone stager build: 44,032 bytes
        SHA-256 2c8a81897b8608fa7cfe69350ea9892758e60dca342c2af429262194a63949e0
      Embedded byte-for-byte as RT_RCDATA resource ID 2001 inside the following
      droppers:

        JevilStandalone.exe
        JevilBundledWithAppClaudeSetup.exe
        JevilBundledWithAppMCBE.DLL.exe
        JevilBundledWithAppsTelegramSe.exe

    Standalone stager build: "skibidi"
        abaa6664c7d4fecb0dd6a7726463ed77990e455f5b008b4108cde7b09f1d1f11  20,142,080 bytes
        8a2877cb2d4a332f7643742706f390795b960bab7e4aebeabeb3a3f441e7c594   4,739,072 bytes
      This is a standalone Jevil stager EXE.  The bundle samples wrap it with a
      legitimate host application and store the stager as RT_RCDATA resource
      2001:

        7z-bundled.exe
        citronhwid-bundled.exe
        citronv2-bundled.exe
        firefoxinstaller-bundled.exe

      Each bundle also carries the clean host app as RT_RCDATA 2002.

    Recovered configuration (static, XOR-decoded from .rdata of the 44 KB build):
        C2 base      https://c2.hostcon.st
        POST path    WqYZ4KS3-pSKN6UV1RWmChDeUMAhGHPoK4B-ew/8sujgom61zo7el
        Mutex        Local\{BE4A22DA-19D8-404C-BBE0-6B3D77ABC49B}.s
        AES-256 key  65fab0606e8cabbf1e1573a6da2f5e9ce1e0b91296436caa7dc6dcc2815c4b5
                     (64 hex chars; interpretation confirmed by key schedule)

    Detection rationale
    -------------------
    * The stager's own telemetry format strings are literal, stable and highly
      unusual.  All provided stager builds carry all three:
          {"stage":"exe","event":"%s","detail":"%s"}
          ok alive f=%lx
          ok exit:%lx f=%lx
    * The 44 KB build also has the manifest assembly name
      RuntimeComponents.JevilStandalone (description "Runtime Host").
    * The skibidi build dynamically resolves WinHttp* and carries the plain
      string "stager"; it does NOT contain the RuntimeComponents manifest name,
      the lowercase "winhttp"/"ucrtbase" strings, or the 44 KB build's manifest.
    * Bundled droppers contain the whole stager as an RCDATA resource, so the
      same strings appear inside the outer PE.  One rule therefore catches the
      standalone stagers and all carriers.

    Deliberately NOT used: icon, filename, version info, manifest display
    name, any other metadata, or sample hashes.  The actor can change all of
    them between builds.  The rule keys only on stager content plus the MZ
    header.  The hashes in this file are IOC comments, not conditions.
*/

rule Jevil_EXE_Stager_Family
{
    meta:
        description = "Jevil MaaS Windows stager / app-bundled dropper (telemetry-JSON PE stager)"
        family      = "Jevil MaaS - Windows stager"
        author      = "apfiz"
        date        = "2026-12-06"
        yarahub_uuid                 = "6de017fd-71d7-4cb6-9377-d043c40d6d69"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "22c1d54345dab50b95a965fa64fb7812"
        severity    = "high"
        confidence  = "high"
        sample_stager_44k = "2c8a81897b8608fa7cfe69350ea9892758e60dca342c2af429262194a63949e0"
        sample_stager_skibidi = "abaa6664c7d4fecb0dd6a7726463ed77990e455f5b008b4108cde7b09f1d1f11"
        sample_stager_skibidi_small = "8a2877cb2d4a332f7643742706f390795b960bab7e4aebeabeb3a3f441e7c594"
        c2          = "https://c2.hostcon.st"
        reference   = "skibidi standalone stager embedded as RT_RCDATA 2001; bundle samples also RT_RCDATA 2002 = legit host app"

    strings:
        $mz = { 4D 5A }

        /* structural stager strings - present in all provided stager builds */
        $telemetry = "{\"stage\":\"exe\",\"event\":\"%s\",\"detail\":\"%s\"}" ascii
        $alive     = "ok alive f=%lx" ascii
        $exit      = "ok exit:%lx f=%lx" ascii
        $stager    = "stager" ascii

        /* 44 KB build manifest identity */
        $manifest  = "RuntimeComponents.JevilStandalone" ascii

        /* 44 KB build dynamically resolved runtime plumbing */
        $winhttp   = "winhttp" ascii
        $ucrtbase  = "ucrtbase" ascii

        /* skibidi build's statically visible WinHTTP import name */
        $winhttp_api = "WinHttpOpen" ascii

    condition:
        $mz at 0 and
        $telemetry and $alive and $exit and
        (
            $manifest or
            (all of ($winhttp, $ucrtbase, $stager)) or
            ($stager and $winhttp_api)
        )
}
