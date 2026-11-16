#!/usr/bin/env bash
# lib-findings.sh — machine-readable findings for agent consumers.
#
# A finding is a single line in the report:
#
#   FINDING:<SEVERITY>:<domain>: <free-text message>
#
# SEVERITY: INFO (observation) | WARN (worth attention) | CRIT (act now).
# <domain> is a short lowercase tag like "disk", "memory", "sleep".
#
# The MCP server lifts these lines out of the report into structured tool
# output, so an agent can react to them deterministically instead of parsing
# the prose report. Keep messages on one line and free of colons at the start.

finding() {
  local severity="$1" domain="$2"
  shift 2
  echo "FINDING:${severity}:${domain}: $*"
}
