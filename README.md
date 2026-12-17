# GSocket and fleet-fix detection and Linux incident response

[Scan files with YARA](#usage) · [Diagnose and clean a Linux host](#live-linux-response-with-rescuesh)

The repository includes four YARA rules and a standalone Bash script for live Linux incident response.

YARA rules to detect the **gs-netcat / gsocket** reverse-tunnelling agent, its deploy script, the attacker's cron-driven reverse-SSH tunnel manager (`run.sh`) and the **"fleet-fix"** panel/web-shell glue used to launch and manage gs-netcat.

- **Version:** 1.0 (README rev. 1.3, 2026-12-18)
- **Date:** 2026-12-17
- **Author:** Unknown
- **Rule license:** MIT (rule meta) / **CC0 1.0** (`yarahub_license`)
- **TLP:** WHITE
- **YARA:** >= 4.0 (no external modules; metadata `hash` is informational only)
- **Published on YARAify / YARAhub:** yes, 2026-12-17 (4 rules, status `Hunting`)

> gs-netcat, reverse_ssh, ttyd and transfer.sh are legitimate dual-use tools.
> Rules 1–2 are tool/hygiene rules (high recall, may match benign gsocket deployments);
> rules 3–4 are attacker-kit rules tied to observed infrastructure.

---

## Repository layout

| Path | Purpose |
|---|---|
| `gsocket_fleetfix.yar` | All four rules in one file — for local scanning (`yara -r`) |
| `yarahub/linux_tool_gsocket_gs_netcat.yar` | YARAify upload #1 (one rule per file, ASCII) |
| `yarahub/linux_script_gsocket_deploy.yar` | YARAify upload #2 |
| `yarahub/linux_script_reverse_tunnel_kit.yar` | YARAify upload #3 |
| `yarahub/linux_kit_fleetfix_gsocket_panel.yar` | YARAify upload #4 |
| [`rescue.sh`](./rescue.sh) | Live Linux diagnosis and targeted cleanup with console and file logging |
| `README.md` | Documentation |

> YARAify accepts **one YARA rule per file** and only **ASCII text** files.
> The original `gsocket_fleetfix.yar` is kept unchanged (all four rules);
> the `yarahub/` copies are the per-rule ASCII splits used for submission.

---

## Live Linux response with `rescue.sh`

[`rescue.sh`](./rescue.sh) checks a running Linux host for persistence associated with the observed GSocket, Orban (reverse SSH), and SSH-IT deployment. It uses its own checks, including 12 SHA-256 hashes. It runs independently of YARA. A YARA match alone never triggers cleanup.

> [!WARNING]
> Isolate the host at the network boundary and preserve a snapshot before cleanup. Use a trusted console. Cleanup can disconnect an active SSH session. Review the diagnostic output for authorized deployments before running `clean`.

### 1. Diagnose

Review the script on a trusted machine and copy it to `/root/rescue.sh`. Run as root with Bash 4.4 or later.

```bash
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /bin/bash -p /root/rescue.sh diagnose
```

This writes a private log and leaves the inspected files, services, and processes unchanged. Check the results for:

- GSocket binaries, associated secrets, and startup entries in systemd, cron, and shell profiles.
- Orban (`.ob`), its command wrapper (`.ob.arm`), the watchdog (`.swd`), and the keepalive script (`.gs-keep.sh`).
- SSH-IT shell hooks, `ptyspy` binaries, and possible credential logs.
- Mounts obscuring process directories under `/proc` and TCP connections to `213.183.54.19`.

### 2. Clean

```bash
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /bin/bash -p /root/rescue.sh clean
```

**Changes begin immediately.** The script removes matching mounts over numeric PID directories only when they refer to the same device and inode as `/dev/shm`. It attempts to stop matched services and processes, backs up files before editing or removing them, and removes recognized startup lines. It waits **65 seconds** and scans again to catch persistence that reappears on a one-minute schedule. Check the final `SUMMARY` after `RESCAN`.

### Logs and exit codes

Each run prints its log path on the first line and writes the same status messages to the console and `/var/log/ir-linux.XXXXXXXX/run.log`. Cleanup may also create a `manifest` and numbered `.bin` backups in that directory. Treat these as sensitive evidence. They can contain credentials and executable malware.

| Exit | Meaning |
|---|---|
| `0` | No remaining `MATCH` or `REVIEW` findings in the checked locations. Informational `TRACE` entries may remain. |
| `1` | Matches or items requiring manual review remain. |
| `2` | An error occurred or the run was incomplete. Earlier changes may still be in effect. |

### Requirements and limits

The script expects Linux `/proc`, GNU coreutils, Bash, awk, grep, cmp, and util-linux tools. Some checks and actions require `ss`, `crontab`, `setpriv`, or `systemctl`. This workflow requires neither Python nor YARA.

Coverage is limited to the implemented indicators. The script does not block traffic, revoke credentials, or automatically remove every file matched by the YARA rules. The 65-second check cannot rule out daily jobs or delayed reinfection. A compromised host can also hide evidence from local tools.

After suspected credential theft, revoke exposed keys and sessions from a trusted device, rotate affected secrets, and investigate downstream SSH destinations. If an attacker had root access, rebuild from a trusted image before returning the host to service.

### Validation

An isolated Linux test found 21 indicators and reported zero remaining matches after the 65-second rescan. The test used inert sample files, simulated processes, a real user crontab, and a simulated systemd interface. Live malware was never executed. This test does not establish recovery on a compromised production host.

---

## Rules

| # | Rule | Targets | Category | Confidence | YARAify |
|---|---|---|---|---|---|
| 1 | `Linux_Tool_GSocket_gs_netcat` | `gs-netcat` / `gsocket` ELF binary | tool | medium (dual-use) | [search](https://yaraify.abuse.ch/search/yara/Linux_Tool_GSocket_gs_netcat/) |
| 2 | `Linux_Script_GSocket_Deploy` | gsocket.io deploy script (`go.sh` / `gs_x`) | installer | medium-high | [search](https://yaraify.abuse.ch/search/yara/Linux_Script_GSocket_Deploy/) |
| 3 | `Linux_Script_ReverseTunnel_Kit` | `run.sh` reverse-SSH/autossh tunnel manager | persistence | high | [search](https://yaraify.abuse.ch/search/yara/Linux_Script_ReverseTunnel_Kit/) |
| 4 | `Linux_Kit_FleetFix_GSocket_Panel` | `fleet-fix` panel / WebShell kit files | backdoor | high | [search](https://yaraify.abuse.ch/search/yara/Linux_Kit_FleetFix_GSocket_Panel/) |

### 1. `Linux_Tool_GSocket_gs_netcat`

Matches an ELF file (< 20 MB) that contains `"gs-netcat"` and at least one of:

- `"gsocket"` **and** 2 of `GS_HOST`, `GS_PORT`, `GS_SECRET`, `GS_ARGS`, `GS_SECRET_FROM_FILE`, `GS_NOCERTCHECK`;
- `".gsocket"`;
- `"Usage: gs-netcat"`;
- `"gsocket.io"` or `github.com/hackerschoice/gsocket`.

Verified on `gsn.in` (x86_64-alpine, ELF 64-bit static, 4,097,872 bytes; `gs-netcat` renamed) from `gsnetcat-cloud-main` — MD5 `c88cb8c5538cea56ead599e320095cfa`.

### 2. `Linux_Script_GSocket_Deploy`

Matches the bash deploy script (not ELF, < 2 MB) containing the header
`"Install and start a permanent gs-netcat reverse login shell"`, plus `gsocket.io`, `gs-netcat`, and at least 2 of:
`GS_PREFIX`, `GS_USELOCAL`, `GS_OSARCH`, `GS_DSTDIR`, `GS_SECRET`, `GS_UNDO`, `gs-netcat_mini-linux`, `GS_HOST`.

### 3. `Linux_Script_ReverseTunnel_Kit`

Matches the cron-driven tunnel manager `run.sh` (not ELF, < 1 MB) with:

- at least 2 of `reverse-tunnels.state`, `reverse-tunnels.health`, `reverse-tunnels.lock`, `reverse-tunnels.log`;
- at least 2 of `C2_IP=`, `REMOTE_USER=`, `BIND_ADDRESS=`, `USE_AUTOSSH`, `CHILDLESS_AFTER`, `autossh -M 0`.

### 4. `Linux_Kit_FleetFix_GSocket_Panel`

Matches attacker-kit files (not ELF, < 5 MB) when either:

- at least 2 kit markers (`fleet-fix`, `webhook-capture.py`, `gs-shell.sh`, `gsrndgs`, `panel.key`, `patch-panel.py`, `cmdout.jsonl`, `forbidden (bad panel key)`, `gs-shell.service`, `ilogs`, …) **and** an infrastructure marker (`213.183.54.19`, `89.19.180.17`, `holdeum.space`, `archx86.us`, `holdcum.space`) **or** a gsocket marker (`gs-netcat`, `GS_SECRET`, `GS_HOST`, `GS_PORT`);
- **or** one of the two unique `gs-shell.sh` strings: `usage: /gshell/?arg=` or `HOSTNAME MISMATCH`.

---

## YARAify publication

The status and match counts below are a snapshot from 2026-12-17.

All four rules are deployed on YARAify (Hunting) since **2026-12-17 20:17 UTC**.

| Rule | YARAify file | `yarahub_uuid` | `yarahub_reference_md5` | Status | Matches |
|---|---|---|---|---|---|
| [`Linux_Tool_GSocket_gs_netcat`](https://yaraify.abuse.ch/search/yara/Linux_Tool_GSocket_gs_netcat/) | `yarahub/linux_tool_gsocket_gs_netcat.yar` | `cd54fdd1-7ad6-44dd-a51c-9cf8eccc8f07` | `c88cb8c5538cea56ead599e320095cfa` | Hunting | 0 / never |
| [`Linux_Script_GSocket_Deploy`](https://yaraify.abuse.ch/search/yara/Linux_Script_GSocket_Deploy/) | `yarahub/linux_script_gsocket_deploy.yar` | `7f3c2a9e-5b14-4d6e-9a21-0c8f5e2b7d43` | `a8c65841e79b8eb42e431a437f092c66` | Hunting | **1** (2026-12-17 20:18:56) |
| [`Linux_Script_ReverseTunnel_Kit`](https://yaraify.abuse.ch/search/yara/Linux_Script_ReverseTunnel_Kit/) | `yarahub/linux_script_reverse_tunnel_kit.yar` | `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | `72229d6c9a3da24474c16079accd623d` | Hunting | 0 / never |
| [`Linux_Kit_FleetFix_GSocket_Panel`](https://yaraify.abuse.ch/search/yara/Linux_Kit_FleetFix_GSocket_Panel/) | `yarahub/linux_kit_fleetfix_gsocket_panel.yar` | `9e4b6c2a-1d7f-4b8e-b3a5-6f0c2d9e7a14` | `ed8bcfeea37b7da3e7c76de28352dacb` | Hunting | 0 / never |

### Public rule searches on YARAify

- `Linux_Tool_GSocket_gs_netcat` — <https://yaraify.abuse.ch/search/yara/Linux_Tool_GSocket_gs_netcat/>
- `Linux_Script_GSocket_Deploy` — <https://yaraify.abuse.ch/search/yara/Linux_Script_GSocket_Deploy/>
- `Linux_Script_ReverseTunnel_Kit` — <https://yaraify.abuse.ch/search/yara/Linux_Script_ReverseTunnel_Kit/>
- `Linux_Kit_FleetFix_GSocket_Panel` — <https://yaraify.abuse.ch/search/yara/Linux_Kit_FleetFix_GSocket_Panel/>

### Confirmed public match

`Linux_Script_GSocket_Deploy` matched a third-party sample in the YARAify corpus
(not one of our local hashes):

- Sample: <https://yaraify.abuse.ch/sample/04aa5bca5a8f13e9dc33753b853fdefb3705c7a9c32201560714660f68c20b03/>
- SHA-256: `04aa5bca5a8f13e9dc33753b853fdefb3705c7a9c32201560714660f68c20b03`
- Public rule search: <https://yaraify.abuse.ch/search/yara/Linux_Script_GSocket_Deploy/>

That file contains the gsocket.io deploy-script markers — i.e. another copy/variant of the `gsocket.io/x` installer — confirming the rule works on real-world samples.

### Required `yarahub_*` metadata present in every rule

```yara
date                         = "2026-12-17"
yarahub_uuid                 = "<uuid4>"
yarahub_license              = "CC0 1.0"
yarahub_rule_matching_tlp    = "TLP:WHITE"
yarahub_rule_sharing_tlp     = "TLP:WHITE"
yarahub_reference_md5        = "<md5 of a matching sample>"
```

`yarahub_rule_matching_tlp` / `yarahub_rule_sharing_tlp` = `TLP:WHITE` means both the rule and its matches are publicly visible on YARAify/YARAhub and via the YARAify API.

---

## Usage

```bash
# scan a directory recursively with the combined file
for target in /root /tmp /usr/local/bin; do
  yara -r gsocket_fleetfix.yar "$target"
done

# or with a single YARAify-split rule
yara yarahub/linux_script_gsocket_deploy.yar suspicious.bin

# scan a single file
yara gsocket_fleetfix.yar suspicious.bin

# syntax / compile check
yarac gsocket_fleetfix.yar /dev/null
```

### Wazuh integration (example)

```xml
<localfile>
  <log_format>full_command</log_format>
  <command>yara -r /opt/yara/gsocket_fleetfix.yar /usr/local/bin</command>
  <frequency>300</frequency>
</localfile>
```

Add FIM (`syscheck`) realtime on `/root/.ssh`, `/etc/cron*`, `/etc/systemd/system`, `/root`, `/tmp`, `/usr/local/bin` and alert on any match.

---

## Indicators referenced by the rules

### Infrastructure

| Indicator | Role |
|---|---|
| `213.183.54.19` | C2: gs-relay 443, panel 8081 (BaseHTTP Python), ttyd 8082 (root RCE), nginx 8080/8443 |
| `89.19.180.17` | Second panel (8081) + gs-relay (443), mirror 8080 |
| `holdeum.space` (`157.228.140.83`) | transfer.sh storage (8082), reverse_ssh 443 |
| `archx86.us` | Hostname of `89.19.180.17` |
| `holdcum.space` | Old domain from IR scripts (NXDOMAIN) |

### Sample hashes

| Sample | SHA-256 | MD5 |
|---|---|---|
| `gsn.in` (gs-netcat ELF, x86_64-alpine) | `3e6030556981cb0fb52f1cf6a532974284eaf1a213bfce8c47af76a644ca6bf7` | `c88cb8c5538cea56ead599e320095cfa` |
| `gs_x` (gsocket.io deploy script) | `b154f1752b25e9c827eec45451b236cd70f2ed364d3a0d5dcf0c9aa620f9e78a` | `a8c65841e79b8eb42e431a437f092c66` |
| `run.sh` (reverse-tunnel manager) | `40b277e44b05da262798029ba8dece080da88bfecad2c6c42b11b358dd9d6e50` | `72229d6c9a3da24474c16079accd623d` |
| `gs-shell.sh` (ttyd wrapper) | `538789da7d5a23929694a00a3eeb45558b12a7c561f5ef301b73d5ab78807ab8` | `ed8bcfeea37b7da3e7c76de28352dacb` |
| `go.sh` (kit v33) | `84635cec8c896f6e4cc0bca5af84aad545ec3851393297e31377bc191328a1b5` | `03b1b250da54389b9f74b7bc4b3137db` |
| `webhook-capture.py` (panel) | — | `2d040050b4c3df90ff236f38f77634dd` |
| `patch-panel.py` | — | `b4215fc2c5979607321ce63442f87346` |

### MITRE ATT&CK

- T1071 — Application Layer Protocol (Web/HTTP panel, gs-relay)
- T1090 — Proxy
- T1572 — Protocol Tunneling
- T1105 — Ingress Tool Transfer
- T1059.004 — Unix Shell
- T1136 — Create Account
- T1021.004 — SSH
- T1053.003 — Cron
- T1543 — Create or Modify System Process

---

## False positives / tuning

- **Rules 1–2:** any legitimate gsocket/gs-netcat deployment matches. Suppress on hosts where it is sanctioned.
- **Rule 4** requires two kit markers (or the unique `gs-shell.sh` strings), so a lone `panel.key` or `ilogs` is not enough. `panel.key` and `ilogs` are generic — combine with infra/tool markers.
- `wide` is only meaningful for Windows binaries; harmless on Linux.
- `hash` in `meta` is informational and does not affect matching. Rule 1 now carries the real SHA-256 of the observed `gsn.in` sample (`3e6030…`).

---

## YARA rule testing

- Compiles on YARA **2.0.0 – 4.5.5** and yarax **0.9.0 – 1.17.0** (verified).
- YARAify uses YARA **4.2.1** — compatible.
- Lint: `OK` (required metadata present, hashes added).
- YARAify submission: four single-rule ASCII files, all deployed `Hunting`.
- Recommended: run against a clean corpus (`/usr/bin`, `/usr/lib`) to confirm low FP before production.

---

## References

- gsocket project — <https://github.com/hackerschoice/gsocket>
- gsocket deploy — <https://www.gsocket.io/deploy/> / <https://www.gsocket.io/x>
- reverse_ssh — <https://github.com/NHAS/reverse_ssh>
- ttyd 1.7.7 (path-prefix bug, PR #1585) — <https://github.com/tsl0922/ttyd>
- transfer.sh — <https://github.com/dutchcoders/transfer.sh>
- YARAify / YARAhub — <https://yaraify.abuse.ch/>

---

## YARA rule licensing and sharing

- **License:** MIT (rule meta `license`); YARAhub sharing license: **CC0 1.0** (`yarahub_license`)
- **TLP:** WHITE — free to share and incorporate into detection rulesets
- Attribution appreciated: *"gsocket / fleet-fix YARA rules (v1.0, 2026-12-17)"*

