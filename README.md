# mac-diagnostics

![CI](https://github.com/docdyhr/mac-diagnostics/actions/workflows/ci.yml/badge.svg)

Small macOS diagnostic shell scripts for collecting sleep/wake, startup item, crash, and battery reports.

## Scripts

- `scripts/mac-sleep-investigate.sh` — investigate sleep blockers, wake reasons, dark wakes, login/logout events, and likely always-awake processes.
- `scripts/mac-startup-items.sh` — inventory launch agents, launch daemons, login items, and common startup services.
- `scripts/mac-crashes.sh` — collect recent app crash reports, system panic listings, crash-related unified log entries, OOM/jetsam events, and watchdog kills.
- `scripts/mac-battery.sh` — inspect battery health, cycle count, charging state, thermal state, and recent charging events.
- `scripts/mac-cpu-memory.sh` — inspect CPU usage, memory pressure, swap usage, thermal throttling, and related log events.
- `scripts/mac-disk-health.sh` — inspect free space, disk details, SMART status, storage profiler data, large home directories, and Time Machine state.
- `scripts/mac-network.sh` — inspect network services, interfaces, routes, DNS, connectivity, Wi-Fi state, established connections, listening ports, and HTTP latency.
- `scripts/mac-quick-health.sh` — fast overview across CPU, memory, disk, network, sleep blockers, battery, crashes, startup items, and thermal state.

**Developer environment tooling:**

- `scripts/mac-mcp-servers.sh` — audit all Claude Desktop MCP servers: type classification (python-venv / npx / uvx / docker / ssh), path health checks, and env var key names (values redacted).
- `scripts/mac-node-packages.sh` — audit Node.js and Bun ecosystem: detect all Node installations, list npm global packages per prefix, show Bun tools in `~/.bun/bin`, and report available updates.
- `scripts/mac-node-update.sh` — show or apply updates for global npm and Bun packages; with `--include-mcp-venvs` also audits/upgrades pip packages in Python venv MCP servers.

## MCP server

This repo includes a small FastMCP server exposing the scripts as tools.

```bash
python -m pip install -e .
python mcp/server.py
```

The MCP server wraps scripts from `scripts/` and returns the generated report text.
It exposes 11 tools in total:

| Tool | Description |
|---|---|
| `quick_health_check` | Fast 30-second overview |
| `investigate_sleep` | Sleep blockers, wake reasons |
| `investigate_cpu_memory` | CPU usage, memory pressure |
| `investigate_disk` | SMART status, free space |
| `investigate_network` | Connectivity, DNS, routing |
| `investigate_crashes` | App crashes, panics, OOM kills |
| `investigate_battery` | Battery health, cycle count |
| `investigate_startup_items` | Launch agents and daemons |
| `list_mcp_servers` | Audit Claude Desktop MCP server config |
| `inspect_node_packages` | Node/Bun ecosystem audit and update report |
| `update_node_packages` | Apply npm/bun updates (dry-run by default) |

## Claude Desktop examples

With the MCP server running and configured in Claude Desktop, you can ask:

**System overview**
- "Run a quick health check on my Mac."

**Sleep & wake**
- "Investigate why my Mac isn't sleeping."
- "Check for sleep issues from the last 48 hours." *(uses `since` param)*

**CPU & memory**
- "Diagnose high CPU and memory pressure."
- "Check CPU and memory from the last 2 hours." *(uses `since` param)*

**Disk**
- "Check my disk health and free space."
- "Show verbose disk info including all partitions." *(uses `verbose` param)*

**Network**
- "Test my network connectivity and DNS."

**Crashes**
- "Show recent app crashes and panics."
- "List crashes from the last 48 hours." *(uses `since` param)*

**Battery** *(MacBook only)*
- "Check my battery health and cycle count."

**Startup items**
- "List everything that launches at startup."

**MCP server audit**
- "Audit my Claude Desktop MCP server configuration."

**Node / Bun packages**
- "Audit my Node.js and Bun global packages."
- "Check for npm and Bun package updates (dry-run)."
- "Apply npm and Bun updates, including Python MCP venvs." *(uses `apply` + `include_mcp_venvs` params)*

## Usage

Run a script directly:

```bash
./scripts/mac-sleep-investigate.sh --since 24h
./scripts/mac-quick-health.sh
./scripts/mac-startup-items.sh
./scripts/mac-crashes.sh --since 48h
./scripts/mac-battery.sh
./scripts/mac-cpu-memory.sh --since 2h
./scripts/mac-disk-health.sh
./scripts/mac-network.sh

# Developer environment tools
./scripts/mac-mcp-servers.sh --stdout
./scripts/mac-node-packages.sh --stdout
./scripts/mac-node-update.sh --stdout                        # dry-run
./scripts/mac-node-update.sh --stdout --apply                # apply updates
./scripts/mac-node-update.sh --stdout --apply --include-mcp-venvs  # also update Python venvs
```

By default, each script writes a timestamped report folder on your Desktop.

Use `--out` to choose a report folder:

```bash
./scripts/mac-sleep-investigate.sh --since 24h --out ~/Desktop/sleep-report
```

Most scripts support `--stdout` to print the finished report after writing it:

```bash
./scripts/mac-crashes.sh --since 24h --stdout
```

## Requirements

- macOS
- Bash
- GNU `timeout` available as `timeout` in `PATH` (for example via Homebrew `coreutils` on this machine)
- Standard macOS tools used by the scripts, such as `pmset`, `log`, `launchctl`, `system_profiler`, `ioreg`, and `osascript`

Some commands may require additional macOS permissions or may return partial output depending on privacy settings and whether they are run with elevated privileges.

## Development checks

```bash
bash -n scripts/*.sh
shellcheck scripts/*.sh
```

## Privacy note

Generated reports can include hostnames, usernames, process names, launch agents, installed services, device/power state, and excerpts from macOS logs. Review report output before sharing it outside your machine.
