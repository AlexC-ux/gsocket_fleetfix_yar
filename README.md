# gsocket / gs-netcat + "fleet-fix" — YARA rules

YARA rules to detect the **gs-netcat / gsocket** reverse-tunnelling agent, its deploy script, the attacker's cron-driven reverse-SSH tunnel manager (`run.sh`) and the **"fleet-fix"** panel/web-shell glue used to launch and manage gs-netcat.

- **Version:** 1.0
- **Date:** 2026-12-17
- **Author:** Unknown
- **License:** MIT
- **TLP:** WHITE
- **YARA:** >= 4.0 (no external modules; `hash` metadata is informational only)

> gs-netcat, reverse_ssh, ttyd and transfer.sh are legitimate dual-use tools.
> Rules 1–2 are tool/hygiene rules (high recall, may match benign gsocket deployments);
> rules 3–4 are attacker-kit rules tied to observed infrastructure.

---

## Files

| File | Purpose |
|---|---|
| `gsocket_fleetfix.yar` | Four YARA rules (this repo) |
| `README.md` | Documentation |

---

## Rules

| # | Rule | Targets | Category | Confidence |
|---|---|---|---|---|
| 1 | `Linux_Tool_GSocket_gs_netcat` | `gs-netcat` / `gsocket` ELF binary | tool | medium (dual-use) |
| 2 | `Linux_Script_GSocket_Deploy` | gsocket.io deploy script (`go.sh` / `gs_x`) | installer | medium-high |
| 3 | `Linux_Script_ReverseTunnel_Kit` | `run.sh` reverse-SSH/autossh tunnel manager | persistence | high |
| 4 | `Linux_Kit_FleetFix_GSocket_Panel` | `fleet-fix` panel / WebShell kit files | backdoor | high |

### 1. `Linux_Tool_GSocket_gs_netcat`

Matches an ELF file (< 20 MB) that contains `"gs-netcat"` and at least one of:

- `"gsocket"` **and** 2 of `GS_HOST`, `GS_PORT`, `GS_SECRET`, `GS_ARGS`, `GS_SECRET_FROM_FILE`, `GS_NOCERTCHECK`;
- `".gsocket"`;
- `"Usage: gs-netcat"`;
- `"gsocket.io"` or `github.com/hackerschoice/gsocket`.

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

## Usage

```bash
# scan a directory recursively
yara -r gsocket_fleetfix.yar /root /tmp /usr/local/bin

# scan a single file
yara gsocket_fleetfix.yar suspicious.bin

# syntax / compile check
yarac gsocket_fleetfix.yar /dev/null
```

### Wazuh integration (example)

```xml
<localfile>
  <log_format>full_command</log_format>
  <command>yara -r /opt/yara/gsocket_fleetfix.yar /tmp /usr/local/bin /root 2>/dev/null</command>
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

### Sample hashes (SHA-256)

| Sample | SHA-256 |
|---|---|
| `gs_x` (gsocket.io deploy script) | `b154f1752b25e9c827eec45451b236cd70f2ed364d3a0d5dcf0c9aa620f9e78a` |
| `run.sh` (reverse-tunnel manager) | `40b277e44b05da262798029ba8dece080da88bfecad2c6c42b11b358dd9d6e50` |
| `gs-shell.sh` (ttyd wrapper) | `538789da7d5a23929694a00a3eeb45558b12a7c561f5ef301b73d5ab78807ab8` |
| `go.sh` (kit v33) | `84635cec8c896f6e4cc0bca5af84aad545ec3851393297e31377bc191328a1b5` |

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
- `hash` in `meta` is informational and does not affect matching. Rule 1 uses `N/A` because no `gs-netcat` sample was available; replace with the real SHA-256 when obtained.

---

## Testing

- Compiles on YARA **2.0.0 – 4.5.5** and yarax **0.9.0 – 1.17.0** (verified).
- Lint: `OK` (required metadata present, warning for hashes addressed).
- Recommended: run against a clean corpus (`/usr/bin`, `/usr/lib`) to confirm low FP before production.

---

## References

- gsocket project — <https://github.com/hackerschoice/gsocket>
- gsocket deploy — <https://www.gsocket.io/deploy/> / <https://www.gsocket.io/x>
- reverse_ssh — <https://github.com/NHAS/reverse_ssh>
- transfer.sh — <https://github.com/dutchcoders/transfer.sh>

---

## License & sharing

- **License:** MIT
- **TLP:** WHITE — free to share and incorporate into detection rulesets
- Attribution appreciated: *"gsocket / fleet-fix YARA rules (v1.0, 2026-12-17)"*
