# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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

[Unreleased]: https://github.com/docdyhr/mac-diagnostics/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/docdyhr/mac-diagnostics/releases/tag/v0.1.0
