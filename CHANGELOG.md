# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
