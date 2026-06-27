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

There is also a top-level `mac-sleep-investigate.sh` kept for convenience/backwards compatibility.

## MCP server

This repo includes a small FastMCP server exposing the scripts as tools.

```bash
python -m pip install -e .
python mcp/server.py
```

The MCP server wraps scripts from `scripts/` and returns the generated report text.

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
bash -n mac-sleep-investigate.sh scripts/*.sh
shellcheck mac-sleep-investigate.sh scripts/*.sh
```

## Privacy note

Generated reports can include hostnames, usernames, process names, launch agents, installed services, device/power state, and excerpts from macOS logs. Review report output before sharing it outside your machine.
