#!/usr/bin/env bash
# lib-findings.sh — machine-readable findings for agent consumers.
#
# A finding is a single line in the report:
#
#   FINDING:<SEVERITY>:<domain>: <free-text message> [suggest: <tool>(<args>)]
#
# SEVERITY: INFO (observation) | WARN (worth attention) | CRIT (act now).
# <domain> is a short lowercase tag like "disk", "memory", "sleep".
#
# The MCP server lifts these lines out of the report into structured tool
# output, so an agent can react to them deterministically instead of parsing
# the prose report. Keep messages on one line and free of colons at the start.
#
# Escalation hints: `finding --suggest "tool(args)" SEVERITY domain "msg"`
# appends "[suggest: tool(args)]" to the line. The MCP server lifts it into a
# structured "suggestion" field on the finding. A suggestion is a hint, never
# an obligation — the agent decides whether to follow it. Only reference
# registered MCP tools with valid parameters (tests/test_server.py enforces
# the tool names).

finding() {
  local suggest=""
  if [[ "${1:-}" == "--suggest" ]]; then
    suggest="$2"
    shift 2
  fi
  local severity="$1" domain="$2"
  shift 2
  if [[ -n "$suggest" ]]; then
    echo "FINDING:${severity}:${domain}: $* [suggest: ${suggest}]"
  else
    echo "FINDING:${severity}:${domain}: $*"
  fi
}
