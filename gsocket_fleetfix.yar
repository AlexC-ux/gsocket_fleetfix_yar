/*
   gsocket / gs-netcat + attacker "fleet-fix" kit — YARA rules
   ---------------------------------------------------------------------------
   Purpose : detect the gs-netcat reverse-tunnel agent, its official deploy
             script, the attacker's cron-driven reverse-tunnel manager and
             the "fleet-fix" panel/web-shell glue used to run gs-netcat.
   Author  : Unknown
   Date    : 2026-12-17
   Version : 1.0
   License : MIT
   TLP     : WHITE
   YARA    : >= 4.0 (no external modules, no hash module required)
   Usage   : yara -r gsocket_fleetfix.yar <path>
             yarac gsocket_fleetfix.yar /dev/null   # syntax check
   Notes   : gs-netcat, reverse_ssh and ttyd are legitimate dual-use tools.
             Rule 1/2 are tool/hygiene rules (high recall, may hit benign
             gsocket deployments); rule 3/4 are attacker-kit rules.
             Rule 4 requires two attacker-kit markers or the two unique
             gs-shell.sh strings, so a lone "panel.key" is not enough.
*/

rule Linux_Tool_GSocket_gs_netcat
{
    meta:
        author        = "Unknown"
        date          = "2026-12-17"
        version       = "1.0"
        description   = "gs-netcat / gsocket reverse-tunnelling agent (ELF). Dual-use C2 tool."
        reference     = "https://github.com/hackerschoice/gsocket"
        reference2    = "https://www.gsocket.io/deploy/"
        license       = "MIT"
        tlp           = "WHITE"
        category      = "tool"
        mitre         = "T1071,T1090,T1572"
        hash          = "3e6030556981cb0fb52f1cf6a532974284eaf1a213bfce8c47af76a644ca6bf7"
        yarahub_uuid                 = "cd54fdd1-7ad6-44dd-a51c-9cf8eccc8f07"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "c88cb8c5538cea56ead599e320095cfa"

    strings:
        $name1  = "gs-netcat" ascii wide
        $name2  = "gsocket" ascii wide nocase

        $usage1 = "Usage: gs-netcat" ascii
        $url1   = "gsocket.io" ascii
        $url2   = "github.com/hackerschoice/gsocket" ascii

        $env1   = "GS_HOST" ascii
        $env2   = "GS_PORT" ascii
        $env3   = "GS_SECRET" ascii
        $env4   = "GS_ARGS" ascii
        $env5   = "GS_SECRET_FROM_FILE" ascii
        $env6   = "GS_NOCERTCHECK" ascii
        $cfg1   = ".gsocket" ascii

    condition:
        uint32(0) == 0x464c457f and          // ELF
        filesize < 20MB and
        $name1 and
        (
            ( $name2 and 2 of ($env*) ) or
            $cfg1 or
            any of ($usage*) or
            any of ($url*)
        )
}

rule Linux_Script_GSocket_Deploy
{
    meta:
        author        = "Unknown"
        date          = "2026-12-17"
        version       = "1.0"
        description   = "gsocket.io deploy script (bash): installs and persists gs-netcat reverse shell (cron/systemd)."
        reference     = "https://www.gsocket.io/x"
        license       = "MIT"
        tlp           = "WHITE"
        category      = "installer"
        hash          = "b154f1752b25e9c827eec45451b236cd70f2ed364d3a0d5dcf0c9aa620f9e78a"
        observed_sha256 = "b154f1752b25e9c827eec45451b236cd70f2ed364d3a0d5dcf0c9aa620f9e78a"
        yarahub_uuid                 = "7f3c2a9e-5b14-4d6e-9a21-0c8f5e2b7d43"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "a8c65841e79b8eb42e431a437f092c66"

    strings:
        $hdr  = "Install and start a permanent gs-netcat reverse login shell" ascii
        $s1   = "gsocket.io" ascii
        $s2   = "gs-netcat" ascii
        $s3   = "GS_PREFIX" ascii
        $s4   = "GS_USELOCAL" ascii
        $s5   = "GS_OSARCH" ascii
        $s6   = "GS_DSTDIR" ascii
        $s7   = "GS_SECRET" ascii
        $s8   = "GS_UNDO" ascii
        $s9   = "gs-netcat_mini-linux" ascii
        $s10  = "GS_HOST" ascii

    condition:
        filesize < 2MB and
        not (uint32(0) == 0x464c457f) and
        $hdr and
        $s1 and $s2 and
        2 of ($s3,$s4,$s5,$s6,$s7,$s8,$s9,$s10)
}

rule Linux_Script_ReverseTunnel_Kit
{
    meta:
        author        = "Unknown"
        date          = "2026-12-17"
        version       = "1.0"
        description   = "Cron-driven reverse-SSH/autossh tunnel manager (run.sh): state files under /run/reverse-tunnels.*, C2_IP/REMOTE_USER/BIND_ADDRESS knobs."
        reference     = "local IR sample: /root/.fleet-fix/run.sh (cron * * * * * /root/run.sh start)"
        license       = "MIT"
        tlp           = "WHITE"
        category      = "persistence"
        mitre         = "T1021.004,T1053.003,T1543"
        hash          = "40b277e44b05da262798029ba8dece080da88bfecad2c6c42b11b358dd9d6e50"
        observed_sha256 = "40b277e44b05da262798029ba8dece080da88bfecad2c6c42b11b358dd9d6e50"
        yarahub_uuid                 = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "72229d6c9a3da24474c16079accd623d"

    strings:
        $a1 = "reverse-tunnels.state" ascii
        $a2 = "reverse-tunnels.health" ascii
        $a3 = "reverse-tunnels.lock" ascii
        $a4 = "reverse-tunnels.log" ascii

        $b1 = "C2_IP=" ascii
        $b2 = "REMOTE_USER=" ascii
        $b3 = "BIND_ADDRESS=" ascii
        $b4 = "USE_AUTOSSH" ascii
        $b5 = "CHILDLESS_AFTER" ascii
        $b6 = "autossh -M 0" ascii

    condition:
        filesize < 1MB and
        not (uint32(0) == 0x464c457f) and
        2 of ($a*) and
        2 of ($b*)
}

rule Linux_Kit_FleetFix_GSocket_Panel
{
    meta:
        author        = "Unknown"
        date          = "2026-12-17"
        version       = "1.0"
        description   = "Attacker fleet-fix kit: Python panel/WebShell glue, gs-shell.sh ttyd wrapper, panel.key/ilogs/cmdout artifacts tied to gsocket C2."
        reference     = "observed: /root/.fleet-fix/{webhook-capture.py,gs-shell.sh,panel.key}, /root/run.sh, go.sh"
        license       = "MIT"
        tlp           = "WHITE"
        category      = "backdoor"
        mitre         = "T1105,T1059.004,T1136,T1071"
        hash          = "538789da7d5a23929694a00a3eeb45558b12a7c561f5ef301b73d5ab78807ab8"
        observed_sha256_gs_shell = "538789da7d5a23929694a00a3eeb45558b12a7c561f5ef301b73d5ab78807ab8"
        observed_sha256_go_sh   = "84635cec8c896f6e4cc0bca5af84aad545ec3851393297e31377bc191328a1b5"
        yarahub_uuid                 = "9e4b6c2a-1d7f-4b8e-b3a5-6f0c2d9e7a14"
        yarahub_license              = "CC0 1.0"
        yarahub_rule_matching_tlp    = "TLP:WHITE"
        yarahub_rule_sharing_tlp     = "TLP:WHITE"
        yarahub_reference_md5        = "ed8bcfeea37b7da3e7c76de28352dacb"

    strings:
        // attacker-kit file/content markers
        $kit1  = "fleet-fix" ascii
        $kit2  = "webhook-capture.py" ascii
        $kit3  = "gs-shell.sh" ascii
        $kit4  = "gsrndgs" ascii
        $kit5  = "panel.key" ascii
        $kit6  = "usage: /gshell/?arg=" ascii
        $kit7  = "HOSTNAME MISMATCH" ascii
        $kit8  = "patch-panel.py" ascii
        $kit9  = "cmdout.jsonl" ascii
        $kit10 = "forbidden (bad panel key)" ascii
        $kit11 = "gs-shell.service" ascii
        $kit12 = "ilogs" ascii

        // attacker infrastructure
        $infra1 = "213.183.54.19" ascii
        $infra2 = "89.19.180.17" ascii
        $infra3 = "holdeum.space" ascii
        $infra4 = "archx86.us" ascii
        $infra5 = "holdcum.space" ascii

        // gsocket tool linkage
        $tool1 = "gs-netcat" ascii
        $tool2 = "GS_SECRET" ascii
        $tool3 = "GS_HOST" ascii
        $tool4 = "GS_PORT" ascii

    condition:
        filesize < 5MB and
        not (uint32(0) == 0x464c457f) and
        (
            ( 2 of ($kit*) and ( any of ($infra*) or any of ($tool*) ) ) or
            any of ($kit6,$kit7)
        )
}
