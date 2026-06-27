# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] — 2026-06-27

### Added
- Eight macOS diagnostic scripts: sleep, battery, CPU/memory, disk, network,
  crashes, startup items, quick health overview.
- FastMCP server (`mcp/server.py`) exposing all scripts as MCP tools with a
  240 s timeout and 500 KB output cap.
- Top-level `mac-sleep-investigate.sh` for backwards-compatible invocation.

[0.1.0]: https://github.com/docdyhr/mac-diagnostics/releases/tag/v0.1.0
