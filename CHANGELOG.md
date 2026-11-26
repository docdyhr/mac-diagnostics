# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed
- **Persistence spot-check: root-only helpers no longer WARN as "unsigned"** —
  binaries readable only by root (e.g. `/Library/PrivilegedHelperTools/*`)
  made `codesign -v` fail with permission denied and were misreported as
  WARN "unsigned binary". They now get a distinct `UNREADABLE` status with
  an INFO finding advising `sudo codesign -v`, and the all-clear INFO
  finding only fires when nothing is unsigned, temp-pathed or unverifiable.

## [0.6.1] — 2026-11-26

### Added
- **`check_network_addons`: Endpoint Security monitors** — Mac Monitor
  detection (app version; `macmonitor status` works without sudo; WARN
  when the app is installed but its Security Extension is not active,
  i.e. no live ES telemetry) and Apple `eslogger` availability
  (built into macOS 13+; event-type count; bounded manual capture
  commands, since streaming requires root).

## [0.6.0] — 2026-11-26

### Fixed
- **`investigate_network` packet-loss findings never fired** — the grep
  window (`-A3`) was too small; the loss line sits ~10 lines below the
  ping section title, so both the CRIT "no outbound connectivity" and the
  INFO "connectivity OK" findings could never trigger. Pre-existing bug.

### Added
- **`check_network_addons` MCP tool** (`mac-network-addons.sh`) — third-party
  network/security tool integrations, cleanly separated from the native
  checks: feature-detected inventory (Little Snitch, LuLu, KnockKnock,
  Netiquette, TaskExplorer, BlockBlock, ReiKey, OverSight, DNSMonitor,
  Wireshark, osquery, dnscrypt-proxy, mitmproxy), Little Snitch daemon and
  version, network-extension state (WARN when installed but not filtering),
  Endpoint Security (BPF) extension state, root-gated CLI data reported
  with the manual sudo command (the script never sudo's), dnscrypt-proxy
  local-resolver probe, and a WARN when multiple DNS-encryption paths are
  active at once (they silently bypass each other). The KnockKnock
  persistence scan (~30s, needs Full Disk Access) and osquery snapshot are
  gated behind `deep=True`; absent tools are skipped explicitly.
- **`investigate_network` DNS-tamper and interception checks** — native
  macOS tools only: cross-resolver answer comparison (default resolver vs
  1.1.1.1, disjoint IP sets → WARN), macOS resolver stack (`dscacheutil`)
  vs direct `dig` divergence detection, manual vs DHCP vs effective DNS
  config comparison, `/etc/hosts` non-default entries (WARN on well-known
  domain overrides), system proxy/PAC detection via `scutil --proxy`,
  configuration-profile inventory, ARP duplicate-MAC detection and gateway
  MAC identity (diffable via `compare_last`), process-attributed
  ESTABLISHED connections via `lsof`, user processes holding port-53
  sockets, and third-party system-extension inventory. Third-party
  integrations (Little Snitch, KnockKnock, …) are deliberately kept out
  of this script and will live in a separate add-ons tool.

## [0.5.0] — 2026-11-22

### Added
- **`check_software_updates` MCP tool** (`mac-software-update.sh`; PRD item
  10) — software-update status: `softwareupdate -l` pending-update list
  (60s budget; security/Safari-labeled pending updates → CRIT, others WARN),
  automatic-update preference reads (checking disabled or critical-update
  installation disabled → WARN), XProtect definition age (WARN >14 days),
  and last successful update-check age (WARN >7 days). Never installs
  anything.
- `triage` gains an update family (`update` / `updates` / `upgrade` /
  `patch`) routing to `check_software_updates` then `security_audit`.
- **`pre_travel_check` workflow prompt** (PRD item 13) — guided
  pre-travel sequence: backup freshness first (the safety net if the
  machine is lost or stolen), then theft exposure via `security_audit`
  (FileVault, autologin, guest account, firewall), pending security
  updates before untrusted networks, battery health, and storage
  headroom — summarized as a go / fix-before-you-go list.

### Changed
- **`investigate_crashes` crash/hang trend analysis** (PRD item 12) — a
  cheap file scan now always runs over the `--since` window: per-app
  crash counts (>=3 in the window → WARN repeat offender), kernel panics
  (CRIT only inside the window; older on-disk panics demoted to INFO),
  JetsamEvent memory-pressure kill files as OOM evidence (WARN), and
  Microstackshots `.diag` hang reports (>=3 per app → WARN). File globs
  modernized — `.ips` and hang `.diag` count alongside legacy
  `.crash`/`.panic`, so current macOS systems no longer report "no crash
  reports on disk" while report files exist. The log-depth gate now also
  triggers on `.ips`-only systems, and the log-grep OOM finding fires
  only when no JetsamEvent files were found (no double reporting).

## [0.4.0] — 2026-11-21

### Added
- **`backup_audit` MCP tool** (`mac-backup.sh`; PRD 0.4.0 item 7) — Time
  Machine health: destination configured (CRIT if none), automatic backups
  enabled, last successful backup age (WARN >3 days, CRIT >7 days), backup
  currently running, local snapshot count (suggests `storage_breakdown`).
- **`storage_breakdown` MCP tool** (`mac-storage.sh`; PRD 0.4.0 item 8) —
  answers "disk full of what?": overall usage, purgeable GB, local
  snapshots, and bounded per-directory `du` of the classic heavyweight
  directories (>=10 GB → WARN, >=5 GB → INFO). Each `du` has its own 8s
  timeout so one slow directory degrades to "unknown" instead of eating the
  whole report.
- **`wifi_quality` MCP tool** (`mac-wifi.sh`; PRD 0.4.0 item 9) — Wi-Fi
  link quality: RSSI (WARN < -70 dBm), noise, SNR (WARN < 15 dB), channel,
  transmit rate. SSID presence is reported as yes/no — network names are
  identifying and findings don't need them.
- **`triage` MCP tool** (PRD 0.4.0 item 6) — maps a symptom in plain
  language ("battery drains overnight", "Mac feels slow") to an ordered
  diagnostic tool plan. Deterministic keyword routing in
  `mac_diagnostics_mcp/triage.py`: 10 symptom families (slow, battery,
  sleep, crash, disk, backup, wifi, network, security, startup), first
  route to claim a tool wins, unknown symptoms fall back to
  `quick_health_check`. Runs nothing itself. Tests assert every route names
  a registered tool, so a renamed tool can't silently break routing.

### Changed
- `investigate_disk` disk-full findings now suggest `storage_breakdown`
  (the "full of what?" tool) instead of nothing.
- `triage` disk route leads with `storage_breakdown`; wifi keywords route
  to `wifi_quality` before `investigate_network`; new backup family routes
  to `backup_audit`.
- **Baselines & diffs** (PRD 0.4.0 item 5; design: docs/baselines-design.md).
  Every server-side run now records its findings to
  `~/.local/state/mac-diagnostics/<script>.jsonl` (XDG state home,
  `MAC_DIAG_STATE_DIR` override; dir 0700, files 0600; append-only, pruned
  at 100→50 records; failures never break a run). All read-only tools accept
  `compare_last: bool = False`; with a baseline present the result gains a
  `delta` key — `new` / `resolved` / `changed` (number-masked identity, so
  "92% full" → "96% full" diffs as *changed* with both values) /
  `status_change` / `params_mismatch`. Scripts are untouched: all state
  logic lives in `mac_diagnostics_mcp/state.py` and `runner.py`.
- `weekly_maintenance` prompt now calls `quick_health_check` with
  `compare_last=True` and reports changes first.

## [0.3.0] — 2026-11-20

### Added
- **Startup-items assessment** (PRD 0.3.0 item 4). `mac-startup-items.sh`
  gains `--assess`: a code-signing spot-check of third-party persistence
  items (unsigned binaries and temp-path programs → WARN; unsigned scripts
  → INFO). The MCP tool `investigate_startup_items(assess=True)` enables it
  by default; plain CLI runs skip it with a visible `SKIPPED:` line
  (`SKIP_FORCE_HINT` in `lib-findings.sh` lets a script name its own
  override flag). The check lives in the new shared `lib-assess.sh`, also
  used by `mac-security.sh`.
- **`security_audit` MCP tool** (`mac-security.sh`; PRD 0.3.0 item 3) — a
  read-only audit of macOS baseline security controls: FileVault (CRIT if
  off), SIP (CRIT if disabled), Gatekeeper, XProtect version, application
  firewall state/stealth, sharing services via listening TCP ports (SSH,
  VNC, ARD, AFP), account hygiene (automatic login, guest account,
  screensaver password, admin users), and a code-signing spot-check of
  third-party persistence items (unsigned binaries and temp-path programs
  get WARN with a suggestion to run `investigate_startup_items`; scripts
  like .sh are expected-unsigned INFO, not WARN). All checks are cheap
  (seconds, no `log show`), and every finding parses only normalized
  `KEY: value` report lines, never prose.
- **`security_review` workflow prompt** — chains `security_audit` →
  `investigate_startup_items` → `list_mcp_servers` with instructions to
  treat WARNs as configuration choices to confirm, not automatic problems.
- **Conditional-depth checks** (PRD 0.3.0 item 2). The expensive unified-log
  (`log show`) checks in `mac-sleep-investigate.sh` (4 checks),
  `mac-crashes.sh` (5 checks), and `mac-cpu-memory.sh` (2 checks) now run
  only when a cheap trigger fires — or when the caller passes `--deep`
  (exposed as `deep: bool = False` on the `investigate_sleep`,
  `investigate_crashes`, and `investigate_cpu_memory` MCP tools). Triggers:
  active sleep blocker / explicit `--until` window / >20 recent wakes
  (sleep); crash or panic reports on disk (crashes); memory free <30%, swap
  >1 GB, or active thermal throttling (cpu-memory). Skipped checks are never
  silent: each is listed as `SKIPPED: <check> (no trigger; use --deep to
  force)` in a report section, plus an INFO finding noting how many checks
  were skipped and how to force them.
- **Escalation hints in findings** (PRD 0.3.0 item 1). A finding can now carry
  a follow-up tool suggestion:
  `FINDING:WARN:disk: / is 92% full [suggest: investigate_disk(verbose=true)]`.
  `finding()` in `lib-findings.sh` takes an optional `--suggest "tool(args)"`
  first argument; `runner.extract_findings()` lifts it into a structured
  `suggestion` key on the finding dict (absent when there is no hint —
  backward compatible). Suggestions are hints, never obligations; the agent
  decides whether to follow them.
- Hints wired into the highest-value paths: every WARN/CRIT finding in
  `mac-quick-health.sh` now points at its deep-dive tool
  (`investigate_disk(verbose=true)`, `investigate_cpu_memory(since=1h)`,
  `investigate_network`, `investigate_crashes`, `investigate_sleep`);
  `mac-sleep-investigate.sh` sleep-blocker warnings suggest
  `investigate_battery`; the OOM/jetsam warning in `mac-crashes.sh` suggests
  `investigate_cpu_memory(since=1h)`.
- `tests/test_server.py::TestSuggestionHints` — scans all scripts and asserts
  every `--suggest` hint names a registered MCP tool, so a renamed or removed
  tool can't silently break the escalation chain.

## [0.2.0] — 2026-11-16

### Changed
- **Package renamed `mcp/` → `mac_diagnostics_mcp/`**, and the scripts moved
  inside it (`mac_diagnostics_mcp/scripts/`). The old `mcp` package shadowed
  the official `mcp` SDK whenever the repo root was on `sys.path`, breaking
  `fastmcp` imports (e.g. under pytest). The server is now a proper package
  with a console entry point: `mac-diagnostics-mcp`. Scripts ship inside the
  wheel, so `uvx mac-diagnostics-mcp` works without a repo checkout.
- **MCP tools return structured output.** Each tool now returns a dict with
  `status` (`ok`/`info`/`warn`/`crit`), a machine-readable `findings` list,
  `timed_out` / `truncated` flags, and the full prose `report` — agents can
  react to findings deterministically instead of parsing report text.
- **`--stdout` mode no longer writes report folders to `~/Desktop`.** Scripts
  default to a `mktemp -d` dir when invoked with `--stdout` (i.e. by the MCP
  server); the Desktop default only applies to interactive use, and `--out`
  still always wins. Progress chatter moved to stderr so tool output is just
  the report.
- `list_mcp_servers` / `mac-mcp-servers.sh` no longer exits early when the
  Claude Desktop config is missing, and now also detects MCP configs for
  Claude Code, Cursor, VS Code, and Windsurf.
- `CLAUDE.md` slimmed to a pointer; project guidance now lives in
  `AGENTS.md` (cross-agent standard).

### Added
- **Machine-readable findings.** Every report ends with a
  `Machine-readable findings` section (`FINDING:<SEVERITY>:<domain>: msg`,
  via `scripts/lib-findings.sh`), lifted into structured tool output by
  `runner.extract_findings()`.
- **MCP tool annotations**: all read-only tools carry
  `readOnlyHint=True, destructiveHint=False` so clients can auto-approve
  them; `update_node_packages` is annotated destructive.
- **Mutation guard**: `update_node_packages(apply=True)` is refused unless
  the server was started with `MAC_DIAG_ALLOW_MUTATIONS=1`.
- **MCP prompts**: `diagnose_slow_mac`, `investigate_sleep_issues`, and
  `weekly_maintenance` encode the multi-tool workflows.
- `tests/test_server.py` — in-process client tests covering tool
  registration, annotations, prompts, and the mutation guard.
- CI smoke job on macOS that actually runs every script with `--stdout` and
  asserts a report header and the findings section.

### Fixed
- `investigate_sleep` (and every other MCP diagnostic tool) could hang for
  the full 4-minute client timeout with no result. Root causes:
  - `mcp/runner.py`'s own subprocess timeout was 240 s — identical to the
    MCP client's call timeout — leaving zero margin to actually return a
    result before the client gave up. Lowered to 90 s
    (`SCRIPT_TIMEOUT_SECS`), and the post-kill `communicate()` is now
    itself timeout-bounded so a hung grandchild process can't cause a
    second hang.
  - Every diagnostic script ran its ~10-14 checks (`pmset`, `log show`,
    etc.) sequentially, each individually bounded by `timeout`, but with
    no bound on the *sum* — worst case ran 3-9 minutes even though no
    single command ever hung. All eight scripts now run their checks
    concurrently (`run()` backgrounds each job, `collect_jobs` waits and
    reassembles the report in order), bounding total wall time to the
    slowest single check instead of their sum.
  - `mac-sleep-investigate.sh --until` produced a `log show --start/--end`
    call using the documented "YYYY-MM-DD HH:MM" format, which `log show`
    silently fails to parse (it requires seconds). Timestamps are now
    normalized to `HH:MM:SS` before being passed to `log show`.
  - Uncapped `log show` output (multi-MB on a busy log) could blow past
    the runner's 500 KB truncation cap before reaching the useful
    sections. Every check's output is now capped at 400 lines.

### Added
- `list_mcp_servers` MCP tool — audits all Claude Desktop MCP servers from
  `claude_desktop_config.json`: classifies each by type (python-venv / npx / uvx /
  docker / ssh), health-checks paths on disk, and lists env var key names with
  values redacted.
- `inspect_node_packages` MCP tool — full Node.js and Bun ecosystem audit:
  detects all Node installations (Homebrew, Claude Code/Hermes, others), lists
  global npm packages using the correct Homebrew prefix (bypassing Zed/tool
  prefix overrides), shows Bun global tools in `~/.bun/bin`, and reports
  available updates via `npm outdated -g`.
- `update_node_packages` MCP tool — shows or applies updates for global npm and
  Bun packages. Dry-run by default; `apply=True` runs `brew upgrade bun` and
  `npm update -g` with a before/after diff. `include_mcp_venvs=True` also audits
  (and optionally upgrades) `pip` packages in every Python venv MCP server.
- Three new diagnostic scripts: `scripts/mac-mcp-servers.sh`,
  `scripts/mac-node-packages.sh`, `scripts/mac-node-update.sh`.

## [0.1.0] — 2026-06-27

### Added
- Eight macOS diagnostic scripts: sleep, battery, CPU/memory, disk, network,
  crashes, startup items, quick health overview.
- FastMCP server (`mcp/server.py`) exposing all scripts as MCP tools with a
  240 s timeout and 500 KB output cap.
- Top-level `mac-sleep-investigate.sh` for backwards-compatible invocation.

[Unreleased]: https://github.com/docdyhr/mac-diagnostics/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/docdyhr/mac-diagnostics/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/docdyhr/mac-diagnostics/releases/tag/v0.1.0
