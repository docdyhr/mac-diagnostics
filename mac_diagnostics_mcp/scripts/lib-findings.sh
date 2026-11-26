#!/usr/bin/env bash
# lib-findings.sh — machine-readable findings for agent consumers.
#
# Force C locale so numbers, percentages, decimal separators, and dates format
# deterministically across all user locales (e.g. avoiding UTF-8 NBSP in
# `97 %` or comma decimals in `1024,00M` on European macOS setups).
export LC_ALL=C
export LANG=C

# Ensure standard macOS tool directories are on PATH when invoked from GUI MCP
# clients (Claude Desktop, Cursor, Windsurf) that inherit launchd's minimal PATH.
for _diag_dir in /opt/homebrew/bin /opt/homebrew/sbin /usr/local/bin /usr/local/sbin "$HOME/.local/bin" "$HOME/.bun/bin"; do
  if [[ -d "$_diag_dir" && ":$PATH:" != *":$_diag_dir:"* ]]; then
    PATH="$PATH:$_diag_dir"
  fi
done
export PATH
unset _diag_dir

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

# Conditional-depth checks. Expensive checks (e.g. `log show`) should only run
# when a cheap trigger fired or the caller passed --deep. When a check is
# skipped, record it with skip_check and print_skipped_checks emits visible
# SKIPPED: lines in the report — skipping is never silent, and each line names
# the override so an agent can force the full run. The override flag defaults
# to --deep; a script may set SKIP_FORCE_HINT (e.g. "--assess") after sourcing.
SKIP_FORCE_HINT="${SKIP_FORCE_HINT:---deep}"
SKIPPED_CHECKS=()

skip_check() {
  SKIPPED_CHECKS+=("$1")
  echo "Skipped (no trigger; ${SKIP_FORCE_HINT} forces): $1" >&2
}

# Prints the skipped-checks section. Requires the script's section() helper.
print_skipped_checks() {
  ((${#SKIPPED_CHECKS[@]} == 0)) && return 0
  local c
  section "Skipped checks (no trigger; re-run with ${SKIP_FORCE_HINT} to force)"
  for c in "${SKIPPED_CHECKS[@]}"; do
    echo "SKIPPED: $c (no trigger; use ${SKIP_FORCE_HINT} to force)"
  done
}
