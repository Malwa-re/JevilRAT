/*
    Jevil MaaS  -  injected Minecraft "cracked client" JAR family
    -------------------------------------------------------------------------
    This ruleset covers the Jevil-injected client JAR samples provided, which
    use two observed carrier layouts.  They are simply different builds/samples;
    no versioning is implied.

    iCCP-PNG carrier layout
        d39e07b7392bfe8dc2c7bb87dd92461383ed6d292514c4ed0c822fc7e22032ad
        f3e11d273f7ab792200a37c3c9df9a0e30af79b3277261b660ad497993c0777e
        a13194cee88af9a81751b8ad5860bec26919d07a43171b3006b4cb0a38991ef2
        383b7a31c045a5049fe1d134b35fed1c8e9e999c22b9415d44802417551a4c2a
      Adds one *Assets.class loader stub and a paired PNG whose iCCP chunk
      inflates to a decoy ICC profile.

    fabric.mod.json carrier layout
        41818353b59699c0e1edbf201aa02b780f7d09212133bbb031f7370c9d5c2102
        75f7418ae68bd1d4104aa59828549a507cc0305b0c0a3139fd82eb53202e8aaa
        fd31f51184695d2fa6b8029011c062cab8801c29e81f412f2581b3dfc61e784c
        119652e60518474546f101b0ee10b79f9e3c3660d617094a1793ecd1b2a5aaa4
        31135cb4aa171f5504dc64b354400b734936cfe5a0706525ae882afbdbc722ad
        bc1b23f8391098288d7ac494e28c5107d3b8ebb6b20aba6f4f107d821db89d05
      Adds one *Assets.class stub, patches the client main class, and hides an
      encrypted Java $Impl class inside fabric.mod.json under
      custom.loom.<random_key>.  The ~16 KB value is a Latin-1 string of JSON
      \uXXXX escapes; it decrypts to a 4-byte length prefix + CAFEBABE class.

      The value is XORed with a SHA-256 keystream keyed by the field NAME:

          plain[i] = cipher[i] ^ SHA256(key_utf8 || i_be32)[i & 31]

      The keystream block is recomputed whenever (i & 31) == 0.  YARA cannot
      loop a hash keystream, so the bulk scanner (scan.py) performs this
      decryption in memory and then applies Jevil_JAR_Impl_Payload to the
      recovered class.  Jevil_JAR_Fabric_Loom_Carrier detects the carrier JSON
      itself after the JAR is unpacked.

    Rule layout
    -----------
    Jevil_JAR_Injected_Assets_Loader  iCCP-PNG raw .jar (ZIP member names are
                                      stored uncompressed, so they match)
    Jevil_JAR_Injected_Stub_Members   fabric.mod.json raw .jar, exact *Assets names
    Jevil_JAR_Assets_Loader_Stub      extracted *Assets.class (content-based,
                                      survives a member rename)
    Jevil_JAR_Impl_Payload            decrypted $Impl class (content-based)
    Jevil_JAR_Fabric_Loom_Carrier     extracted fabric.mod.json carrier
    Jevil_JAR_Actor_Markers           extracted .class (actor branding)

    Tuning notes / false-positive safety
    ------------------------------------
    * Detection is content/structure based only.  The sample hashes listed at
      the top of this file are IOC metadata, not rule conditions.
    * Raw-JAR rules key on the injected class member names, which live in the
      ZIP local headers.  The names are exact and unusual.
    * The bytecode stub rule requires BOTH unusual descriptors, not just the
      relatively common ensureInitialized / findVirtual tokens.
    * The $Impl rule requires boot-stage telemetry + Java HttpClient + the
      hostcon C2 fragment, not just a class header.
    * The carrier rule requires custom.loom plus a very high count of \\u00
      escapes.  Clean fabric.mod.json files in the sample set contain at most
      six, while the injected carriers contain ~1,900-2,030.
*/

rule Jevil_JAR_Injected_Assets_Loader
{
    meta:
        description      = "Jevil MaaS injected client JAR (iCCP-PNG carrier): *Assets classloader stub plus its paired PNG iCCP carrier"
        family           = "Jevil MaaS - cracked Minecraft client injector"
        author           = "apfiz"
        date             = "2026-12-06"
        yarahub_uuid                 = "678dade9-399d-4828-be81-1c36b3b13c83"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "cf69274b82ebb8221278e1e996a7e8e1"
        severity         = "high"
        confidence       = "high"
        sample_bloom     = "d39e07b7392bfe8dc2c7bb87dd92461383ed6d292514c4ed0c822fc7e22032ad"
        sample_clumps    = "f3e11d273f7ab792200a37c3c9df9a0e30af79b3277261b660ad497993c0777e"
        sample_krypton   = "a13194cee88af9a81751b8ad5860bec26919d07a43171b3006b4cb0a38991ef2"
        sample_larp      = "383b7a31c045a5049fe1d134b35fed1c8e9e999c22b9415d44802417551a4c2a"
        reference        = "RT_RCDATA 2001 stager family; C2 c2.hostcon.st"

    strings:
        /* ZIP local-file-header magic at file offset 0 */
        $zip = { 50 4B 03 04 }

        /* injected class-loader stub member names (stored in the ZIP headers) */
        $cls_bloom   = "net/caffeinemc/mods/lithium/lattice/bundle/pipeline/RenderControllerAssets.class" ascii
        $cls_clumps  = "com/blamejared/clumps/mixin/MixinExperienceOrbAssets.class" ascii
        $cls_krypton = "dev/krypton/diddy/DiddyEntrypointAssets.class" ascii
        $cls_larp    = "com/larpclient/LarpClientAssets.class" ascii

        /* paired PNG carrier member names */
        $png_bloom   = "assets/clumps/bloom_logo.png" ascii
        $png_clumps  = "assets/clumps/icon.png" ascii
        $png_krypton = "assets/krloader/icon_atlas.png" ascii
        $png_larp    = "assets/larpclient/textures/gui/larp_background.png" ascii

    condition:
        $zip at 0 and
        (
            ($cls_bloom   and $png_bloom)   or
            ($cls_clumps  and $png_clumps)  or
            ($cls_krypton and $png_krypton) or
            ($cls_larp    and $png_larp)
        )
}


rule Jevil_JAR_Injected_Stub_Members
{
    meta:
        description = "Jevil MaaS injected client JAR (fabric.mod.json carrier): exact injected *Assets loader stub member"
        family      = "Jevil MaaS - cracked Minecraft client injector"
        author      = "static analysis"
        date        = "2026-12-06"
        yarahub_uuid                 = "cbfafa6a-c329-4c18-bc0a-b5eac3f6e391"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "3cc5dd2f2587f4f15c6a947844bc0ffe"
        severity    = "high"
        confidence  = "high"
        sample_67   = "41818353b59699c0e1edbf201aa02b780f7d09212133bbb031f7370c9d5c2102"
        sample_aoba = "75f7418ae68bd1d4104aa59828549a507cc0305b0c0a3139fd82eb53202e8aaa"
        sample_clutch = "fd31f51184695d2fa6b8029011c062cab8801c29e81f412f2581b3dfc61e784c"
        sample_lumi = "119652e60518474546f101b0ee10b79f9e3c3660d617094a1793ecd1b2a5aaa4"
        sample_nova = "31135cb4aa171f5504dc64b354400b734936cfe5a0706525ae882afbdbc722ad"
        sample_nyrex = "bc1b23f8391098288d7ac494e28c5107d3b8ebb6b20aba6f4f107d821db89d05"
        reference   = "one added *Assets.class + patched client main + custom.loom payload in fabric.mod.json"

    strings:
        $zip = { 50 4B 03 04 }

        $cls_67     = "dev/sixseven/SixSevenClientAssets.class" ascii
        $cls_aoba   = "net/aoba/AobaAssets.class" ascii
        $cls_clutch = "dev/clutch/ClutchClientAssets.class" ascii
        $cls_lumi   = "Yuki/lumiclient/LumiClientAssets.class" ascii
        $cls_nova   = "aWAssets.class" ascii
        $cls_nyrex  = "dev/nyrex/MainAssets.class" ascii

    condition:
        $zip at 0 and any of ($cls_*)
}


rule Jevil_JAR_Assets_Loader_Stub
{
    meta:
        description = "Jevil MaaS *Assets.preload decoy classloader stub (extracted Java class file)"
        family      = "Jevil MaaS - cracked Minecraft client injector"
        author      = "static analysis"
        date        = "2026-12-06"
        yarahub_uuid                 = "b7f06d7c-f78a-43de-b005-b2221cb3c530"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "1fc01970c79bfa3b88767c47cc639d8f"
        severity    = "high"
        confidence  = "high"

    strings:
        $cafebabe = { CA FE BA BE }

        $ensure = "ensureInitialized" ascii
        $findv  = "findVirtual" ascii
        $lookup = "java/lang/invoke/MethodHandles$Lookup" ascii

        /* (MethodHandles$Lookup, byte[]) -> Class ; unique to the stub */
        $desc   = "(Ljava/lang/invoke/MethodHandles$Lookup;[B)Ljava/lang/Class;" ascii

        /* (Class, Class) -> MethodType ; used to build the virtual call site */
        $mdesc  = "(Ljava/lang/Class;Ljava/lang/Class;)Ljava/lang/invoke/MethodType;" ascii
        $mtype  = "java/lang/invoke/MethodType" ascii

    condition:
        $cafebabe at 0 and
        $ensure and $findv and $lookup and $desc and $mdesc and $mtype
}


rule Jevil_JAR_Impl_Payload
{
    meta:
        description = "Decrypted Jevil Java $Impl payload recovered from the custom.loom carrier (extracted Java class file)"
        family      = "Jevil MaaS - cracked Minecraft client injector"
        author      = "static analysis"
        date        = "2026-12-06"
        yarahub_uuid                 = "d339124b-db25-4472-a07e-1b9ffbc5c450"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "d6091bba13a0c939db1398b597c10fde"
        severity    = "high"
        confidence  = "high"
        reference   = "SHA-256 keystream XOR keyed by custom.loom field name"

    strings:
        $cafebabe = { CA FE BA BE }

        /* boot-stage telemetry sent by the Java payload */
        $boot  = "{\"stage\":\"boot\",\"detail\":\"" ascii

        /* the payload uses java.net.http to reach the actor infrastructure */
        $http  = "java/net/http/HttpClient" ascii

        /* C2 fragments; either one is enough, and hostcon.st is the known infra */
        $host_assets = "assets.hostcon.st" ascii
        $host_c2     = "c2.hostcon.st" ascii

    condition:
        $cafebabe at 0 and
        $boot and $http and
        any of ($host_*)
}


rule Jevil_JAR_Fabric_Loom_Carrier
{
    meta:
        description = "Jevil MaaS fabric.mod.json custom.loom payload carrier (extracted JSON member)"
        family      = "Jevil MaaS - cracked Minecraft client injector"
        author      = "static analysis"
        date        = "2026-12-06"
        yarahub_uuid                 = "fe825aeb-ae6b-4b65-8c47-b0594c6e72fd"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "f77a6928796f414280f386c751311405"
        severity    = "medium"
        confidence  = "high"
        reference   = "custom.loom.<random_key> holds ~16 KB of \\uXXXX-escaped ciphertext"

    strings:
        $custom = "\"custom\":" ascii
        $loom   = "\"loom\":" ascii
        $esc    = { 5C 75 30 30 }   /* literal \u00 */

    condition:
        $custom and $loom and #esc > 500
}


rule Jevil_JAR_Actor_Markers
{
    meta:
        description = "Actor branding markers from the Jevil cracked-client JARs (extracted Java class); informational, not required for injection detection"
        family      = "Jevil MaaS - cracked Minecraft client injector"
        author      = "static analysis"
        date        = "2026-12-06"
        yarahub_uuid                 = "9d616cb8-5bb7-4621-a6c7-ffabe1a17a13"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "85a6d8e6fdb5b97d866fe86a5e8864c8"
        severity    = "low"
        confidence  = "medium"
        note        = "The XOR key s3v3n_v31l_67c!ent_x0r_k3y_9E3779B1 is deliberately NOT used here: it is a client deobfuscation key that also appears in the clean 67/Lumi rt/Deobf classes."

    strings:
        $cafebabe = { CA FE BA BE }
        $m_telegram = "t.me/cr4ckcentral" ascii
        $m_648k     = "Cracked by 648k.exe" ascii
        $m_dexter   = "CrackedByDexter" ascii

    condition:
        $cafebabe at 0 and any of ($m_telegram, $m_648k, $m_dexter)
}
