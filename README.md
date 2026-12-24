# mac-diagnostics

![CI](https://github.com/docdyhr/mac-diagnostics/actions/workflows/ci.yml/badge.svg)
[![PyPI](https://img.shields.io/pypi/v/mac-diagnostics-mcp)](https://pypi.org/project/mac-diagnostics-mcp/)

macOS diagnostic shell scripts — sleep/wake, crashes, battery, disk,
network, security, backups, storage, Wi-Fi — plus an MCP server that
exposes them to AI agents (Claude Desktop, Claude Code, Cursor, VS Code).

## Quickstart

```bash
uvx mac-diagnostics-mcp   # runs the MCP server on stdio, zero install
```

Point your client at it — Claude Desktop
(`~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mac-diagnostics": {
      "command": "uvx",
      "args": ["mac-diagnostics-mcp"]
    }
  }
}
```

- **Claude Code**: `claude mcp add mac-diagnostics -- uvx mac-diagnostics-mcp`
- **Cursor**: same `mcpServers` JSON in `~/.cursor/mcp.json`
- **VS Code**: same JSON in `~/Library/Application Support/Code/User/mcp.json`

Then ask your agent: *"Run a quick health check on my Mac."*

## Scripts

All scripts live in `mac_diagnostics_mcp/scripts/` and run standalone —
no Python required:

- `mac-quick-health.sh` — fast overview: CPU, memory, disk, network, sleep blockers, battery, crashes, startup items, thermal state.
- `mac-sleep-investigate.sh` — sleep blockers, wake reasons, dark wakes, always-awake processes.
- `mac-cpu-memory.sh` — CPU usage, memory pressure, swap, thermal throttling.
- `mac-disk-health.sh` — free space on the boot data volume, SMART status, Time Machine state.
- `mac-network.sh` — layered interface/link/IP, ICMP, DNS, TCP 443 and HTTPS connectivity, routes, listening ports, DNS-tamper/proxy/ARP checks.
- `mac-network-addons.sh` — third-party network/security add-ons (Little Snitch, LuLu, KnockKnock, Mac Monitor, dnscrypt-proxy), plus system extensions stuck waiting to uninstall on reboot or loaded in two versions.
- `mac-mail.sh` — why Mail cannot reach its servers: Connection Doctor logs (never connected / TLS failed / login rejected / OK), port, TLS and DNS probes with hard timeouts, local port-block detection, network filters. Prints no log content.
- `mac-crashes.sh` — crash/hang trends: repeat offenders, panics, OOM kills, hang reports (.ips/.diag and legacy .crash).
- `mac-battery.sh` — battery health, cycle count, charging state and history.
- `mac-startup-items.sh` — launch agents/daemons, startup services, persistence code-signing spot-check (`--assess`); login items with `--login-items` (raises an Automation prompt).
- `mac-security.sh` — FileVault, SIP, Gatekeeper, XProtect, firewall, sharing services, account hygiene, persistence spot-check.
- `mac-backup.sh` — Time Machine configuration and latest-backup age, snapshots, a mounted destination's reachability and free space, and third-party backup product presence; no mount is attempted and restoreability is not assessed.
- `mac-storage.sh` — what fills the disk: data-volume usage, local snapshots, heavyweight directories (Xcode, simulators, Docker, caches, iOS backups) and the top level of the home folder, sized in parallel under one time budget, in decimal GB as Finder shows them; app containers and privacy-protected home folders (Desktop, Documents, Library, …) with `--deep`.
- `mac-wifi.sh` — Wi-Fi RSSI, noise, SNR, channel, transmit rate.
- `mac-software-update.sh` — pending macOS updates, auto-update settings, XProtect age.

Developer environment:

- `mac-mcp-servers.sh` — audit MCP server configs across AI clients: types, path health, arguments (shown only when plainly harmless; credentials reported by position and kind), Claude Desktop extensions, and each Desktop server's last launch from Claude Desktop's logs (status only, no log text); env values redacted.
- `mac-node-packages.sh` — Node.js/Bun installations, global packages, available updates.
- `mac-node-update.sh` — apply npm/Bun updates (`--include-mcp-venvs` for Python MCP venvs).

Network reachability is layer-specific: ICMP loss alone never proves a general
outage. `mac-network.sh` cross-checks TCP 443 and HTTPS, reports curl failures
explicitly, and reserves connectivity CRIT for corroborated transport failure.

Backup findings are method-specific: no Time Machine destination does not rule
out other backup products. `mac-backup.sh` treats third-party detection as
installation evidence only and does not infer restoreability from backup age.

### Machine-readable findings

Every report ends with one-line findings an agent can parse
deterministically:

```
FINDING:WARN:disk: boot data volume is 92% full
FINDING:INFO:network: HTTPS request to apple.com succeeded (HTTP 200)
```

Severity is `INFO` / `WARN` / `CRIT`. An optional `[suggest: tool(args)]`
escalation hint names the recommended follow-up tool.

Findings are computed from normalized `KEY: value` lines, never from the
echoed command text: every `$ <command>` line in the report is excluded
before matching, so a fallback string inside a command cannot trigger a
finding on its own. In `--stdout` mode (what the MCP server uses) each command
is echoed as a one-line summary, e.g. `$ bash -c <inline script, 28 lines>`;
set `MAC_DIAG_FULL_COMMANDS=1` to get the full command text back. Reports
written to a folder always carry it.

### Per-check coverage

The shared command runner also emits additive coverage markers:

```
CHECK:OK:run_disk_free_space
CHECK:UNKNOWN:run_wifi_probe: command exited 1
CHECK:SKIPPED:run_deep_logs: no trigger; use --deep to force
```

The MCP server lifts these into `checks` and summarizes them in `coverage`
(`total` / `ok` / `issue` / `unknown` / `skipped`). An `ok` check means its
collection command ran — it is not a health verdict; findings carry severity.
`unknown` means the probe did not produce evidence — because its command
failed, or because it ran and could not read what it was after (a `tmutil`
call refused for lack of Full Disk Access is `unknown`, not `ok`). When a CHECK-aware report
has no usable `ok` or `issue` checks, status is `incomplete` unless a WARN/CRIT
finding takes precedence, and the run is not recorded as a baseline. Mixed
usable and unknown checks retain normal severity status. Reports without
CHECK markers keep their legacy status behavior.

### Conditional-depth checks

Expensive `log show` checks run only when a cheap trigger fires (active
sleep blocker, crash or OOM reports inside the window, memory pressure,
thermal pressure) or `--deep` is passed. In the sleep script an unreadable
`pmset` trigger input also runs them: unread is not "no trigger". Skips are listed as `SKIPPED: ...` lines — a clean machine's
crash report takes well under a second.

## Tools

The server exposes 20 tools. Each diagnostic tool returns `status`
(`ok`/`info`/`warn`/`crit`/`incomplete`/`error`), a machine-readable
`findings` list, per-probe `checks` plus a `coverage` summary, and the prose
`report` (or pass `include_report: false` for low-token multi-tool sweeps).
`backup_audit` and `storage_breakdown` also return `metrics`: their
normalized values (destination, last-backup age, snapshot count, percent
full, measured MB, …) as a small dict that is present with or without the
report. Check findings first; read the report for detail. `incomplete` means the script
hit its timeout or output cap, or a CHECK-aware run produced no usable probe
evidence; `error` means it exited non-zero. Partial reports and any findings
already produced are returned (`timed_out` / `truncated` / `failed` say which).

Every read-only tool accepts `compare_last: true` — diffs findings
against the previous run and adds a `delta` key
(`new`/`resolved`/`changed`/`status_change`). Run history lives in
`~/.local/state/mac-diagnostics/`; see
[docs/baselines-design.md](docs/baselines-design.md).

| Tool | Description | Mutates? |
|---|---|---|
| `triage` | Map a symptom in plain language to an ordered tool plan | no |
| `diagnostic_history` | Inspect stored multi-run baseline history for trend analysis | no |
| `quick_health_check` | Fast 30-second overview | no |
| `investigate_sleep` | Sleep blockers, wake reasons | no |
| `investigate_cpu_memory` | CPU usage, memory pressure | no |
| `investigate_disk` | SMART status, free space | no |
| `investigate_network` | Connectivity, DNS, routing, DNS-tamper checks | no |
| `check_network_addons` | Third-party tools (Little Snitch, KnockKnock, …): presence, state, conflicts, stuck system extensions | no |
| `investigate_mail` | Why Mail cannot reach its servers: Connection Doctor logs, port/TLS/DNS probes, local port blocks | no |
| `investigate_crashes` | App crash/hang trends, panics, OOM kills | no |
| `investigate_battery` | Battery health, cycle count | no |
| `investigate_startup_items` | Launch agents and daemons, with code-signing assessment | no |
| `security_audit` | FileVault, SIP, firewall, sharing, persistence spot-check | no |
| `backup_audit` | Time Machine freshness, mounted destination/free space, third-party presence (`deep` forces a bounded failure-event scan); restoreability not assessed | no |
| `storage_breakdown` | What is consuming the boot data volume: heavyweight directories and the home folder's top level, with how much of the used space that explains (`deep` adds app containers and privacy-protected home folders) | no |
| `wifi_quality` | Wi-Fi RSSI, noise, SNR, channel, Tx rate | no |
| `check_software_updates` | Pending macOS updates, auto-update settings, XProtect age | no |
| `list_mcp_servers` | Audit MCP configs across AI clients: path health, credentials in arguments, Claude Desktop extensions, last launch per server from Claude Desktop's logs | no |
| `inspect_node_packages` | Node/Bun ecosystem audit and update report | no |
| `update_node_packages` | Apply npm/bun updates (dry-run by default) | **only with `apply=true`** |

All read-only tools carry `readOnlyHint` annotations so clients can
auto-approve them safely. `quick_health_check`, `investigate_network`,
`investigate_mail`, `check_software_updates`, `inspect_node_packages`, and
`update_node_packages` also set `openWorldHint` — they contact public hosts
(ping, DNS, HTTPS, mail servers, Apple's update catalog, or package
registries).

`investigate_mail` reads Mail's Connection Doctor logs, which hold
credentials and mail content. It returns host names, ports, timestamps,
counts and reply codes only — never a log line. The log folder is inside
Mail's app container, so the first call can raise a macOS privacy prompt;
`probe: false` analyses the logs without contacting any host. Its probes run
as `nc`/`openssl`, which a per-app firewall may treat differently from Mail:
with Little Snitch or LuLu active, a block that only the probes see is a
WARN; without one, or when Mail's own log confirms it, it is CRIT. A log
older than a day is history: a block seen only there is a WARN too. TLS
probes verify the certificate chain, and the host name only where the
system `openssl` supports it.

### Mutation guard

`update_node_packages(apply=true)` modifies the system (`brew upgrade`,
`npm update -g`, `pip install --upgrade`) and is refused unless the
server was started with `MAC_DIAG_ALLOW_MUTATIONS=1`:

```json
{
  "mcpServers": {
    "mac-diagnostics": {
      "command": "uvx",
      "args": ["mac-diagnostics-mcp"],
      "env": { "MAC_DIAG_ALLOW_MUTATIONS": "1" }
    }
  }
}
```

Without it the tool returns a structured refusal — a prompt-injected or
over-eager agent cannot run upgrades. `mac-node-update.sh --apply` checks
the same variable itself, so the guard also holds when the script is run
directly. An apply run works inside one time budget (135s, under the
runner's 150s cap): a step that would not fit is skipped and reported, and
Homebrew's auto-update is disabled for the run.

### Workflow prompts

Guided multi-tool workflows shipped with the server: `diagnose_slow_mac`,
`investigate_sleep_issues`, `weekly_maintenance`, `security_review`, and
`pre_travel_check`.

## Example prompts

**System overview**
- "Run a quick health check on my Mac."

**Symptoms → plan**
- "My battery drains overnight — what should we check?" *(uses `triage`)*

**Change since last time**
- "Run the health check and tell me what changed since last week." *(uses `compare_last`)*

**Sleep & wake**
- "Investigate why my Mac isn't sleeping."
- "Check for sleep issues from the last 48 hours." *(uses `since` param)*

**CPU & memory**
- "Diagnose high CPU and memory pressure."
- "Check CPU and memory from the last 2 hours." *(uses `since` param)*

**Disk & storage**
- "Check my disk health and free space."
- "Show verbose disk info including all partitions." *(uses `verbose` param)*
- "My disk is full — what is taking up the space?"

**Network & Wi-Fi**
- "Test my network connectivity and DNS."
- "Is my Wi-Fi signal any good?"

**Crashes**
- "Show recent app crashes and panics."
- "List crashes from the last 48 hours." *(uses `since` param)*

**Battery** *(MacBook only)*
- "Check my battery health and cycle count."

**Startup items**
- "List everything that launches at startup."

**Security**
- "Run a security audit of this Mac."
- "Are any of my startup items unsigned?"

**Backups**
- "When did my last Time Machine backup finish?"

**Software updates**
- "Are my macOS updates up to date?"

**MCP server audit**
- "Audit my MCP server configuration across all AI clients."

**Node / Bun packages**
- "Audit my Node.js and Bun global packages."
- "Check for npm and Bun package updates (dry-run)."
- "Apply npm and Bun updates, including Python MCP venvs." *(uses `apply` + `include_mcp_venvs` params; requires the mutation guard)*

## Usage (standalone scripts)

```bash
./mac_diagnostics_mcp/scripts/mac-sleep-investigate.sh --since 24h
./mac_diagnostics_mcp/scripts/mac-quick-health.sh
./mac_diagnostics_mcp/scripts/mac-startup-items.sh
./mac_diagnostics_mcp/scripts/mac-crashes.sh --since 48h
./mac_diagnostics_mcp/scripts/mac-battery.sh
./mac_diagnostics_mcp/scripts/mac-cpu-memory.sh --since 2h
./mac_diagnostics_mcp/scripts/mac-disk-health.sh
./mac_diagnostics_mcp/scripts/mac-network.sh
./mac_diagnostics_mcp/scripts/mac-network-addons.sh
./mac_diagnostics_mcp/scripts/mac-mail.sh
./mac_diagnostics_mcp/scripts/mac-mail.sh --no-probe --hosts imap.example.com:993,smtp.example.com
./mac_diagnostics_mcp/scripts/mac-security.sh
./mac_diagnostics_mcp/scripts/mac-backup.sh
./mac_diagnostics_mcp/scripts/mac-storage.sh
./mac_diagnostics_mcp/scripts/mac-wifi.sh
./mac_diagnostics_mcp/scripts/mac-software-update.sh

# Developer environment tools
./mac_diagnostics_mcp/scripts/mac-mcp-servers.sh --stdout
./mac_diagnostics_mcp/scripts/mac-node-packages.sh --stdout
./mac_diagnostics_mcp/scripts/mac-node-update.sh --stdout                        # dry-run
MAC_DIAG_ALLOW_MUTATIONS=1 ./mac_diagnostics_mcp/scripts/mac-node-update.sh --stdout --apply                # apply updates
MAC_DIAG_ALLOW_MUTATIONS=1 ./mac_diagnostics_mcp/scripts/mac-node-update.sh --stdout --apply --include-mcp-venvs
```

By default each script writes a timestamped report folder on your
Desktop; with `--stdout` (the mode the MCP server uses) it uses an
ephemeral temp dir that is cleaned up automatically on exit. Use
`--out PATH` to choose a persistent folder explicitly.

## Development

```bash
python -m pip install -e ".[dev]"
mac-diagnostics-mcp        # runs the server from the checkout
```

For development, point your client at the venv console script:
`"/path/to/mac-diagnostics/.venv/bin/mac-diagnostics-mcp"`.

Checks:

```bash
bash -n mac_diagnostics_mcp/scripts/*.sh
shellcheck --shell=bash mac_diagnostics_mcp/scripts/*.sh
ruff check mac_diagnostics_mcp/ tests/
ruff format --check mac_diagnostics_mcp/ tests/
pytest
```

Releases are tagged (`vX.Y.Z`) and published via GitHub release — the
`publish.yml` workflow uploads to PyPI automatically (OIDC trusted
publishing, no tokens).

## Requirements

- macOS with an APFS boot volume (Catalina or later). CI runs on
  GitHub's `macos-latest`; older releases are expected to work but are
  not tested. Newer tools are used when present (`xprotect version` on
  macOS 15+) with a fallback otherwise.
- Bash: the system `/bin/bash` (3.2). The scripts and every shell they start run under it, never a `bash` found on `PATH` (timeouts use `/usr/bin/timeout` when present, else `timeout` or `gtimeout` on `PATH`, else `/usr/bin/perl`)
- Standard macOS tools: `pmset`, `log`, `launchctl`, `system_profiler`, `ioreg`, `notifyutil`; `osascript` only for `--login-items`
- `python3` (Command Line Tools or Homebrew) for parsing MCP client configs in `mac-mcp-servers.sh`; without it the script reports the gap instead of failing
- Python ≥ 3.11 and `fastmcp>=4.2.11,<5` — MCP server only

Some commands return partial output depending on macOS privacy settings.

On macOS 27.3 the ARP table and the system-wide list of TCP sockets were seen
to be withheld from a command when one of its ancestor processes is an
ad-hoc-signed program; the cause is not established. A Python installed by uv
or Homebrew can be one (it was on the Mac where this was found). When such a
Python runs the MCP server, `investigate_network` reports the gateway MAC,
duplicate MACs and listening ports as `unknown`, and `security_audit` reports
that sharing services were not assessed, on every run. The routing table and
the `netstat` fallback of the established-connections section of
`investigate_network` are incomplete there too, without saying so. On the Mac
where this was found (macOS 27.3), the ARP table and the listening ports were
read when no ad-hoc-signed program was among the scripts' ancestors: from a
shell started by Apple's or developer-signed programs, as
`mac_diagnostics_mcp/scripts/mac-network.sh --stdout` or
`/bin/bash mac_diagnostics_mcp/scripts/mac-network.sh --stdout`, even with
Homebrew's bash first on `PATH`. Started as `/opt/homebrew/bin/bash <script>`,
Homebrew's bash is that ancestor and the same values are `unknown`.

## Privacy note

Reports can include hostnames, usernames, process names, installed
services, and log excerpts. Review report output before sharing it
outside your machine. Process listings show executable names only, never
command-line arguments (which often carry tokens), and MCP server configs
are shown with env values and secret-looking arguments (`--api-key …`,
`NAME=value`, URL credentials and query strings) redacted.

## License

MIT
