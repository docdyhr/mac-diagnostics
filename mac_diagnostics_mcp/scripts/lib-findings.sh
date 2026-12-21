#!/bin/bash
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
  # Flatten control chars/newlines and neutralize any literal "[suggest:" in the
  # message body so untrusted fields from any script can never break the
  # single-line contract or smuggle an escalation hint.
  local msg="$*"
  msg=$(printf '%s' "$msg" | LC_ALL=C tr '\r\n\t' '   ')
  msg="${msg//\[suggest:/(suggest:}"
  if [[ -n "$suggest" ]]; then
    echo "FINDING:${severity}:${domain}: ${msg} [suggest: ${suggest}]"
  else
    echo "FINDING:${severity}:${domain}: ${msg}"
  fi
}

# Extract the first integer (optionally signed) from a normalized `^KEY: N` line.
get_metric_int() {
  local key="$1" report_file="$2"
  grep -oE "^${key}: -?[0-9]+" "$report_file" | awk '{print $2}' | head -1 || true
}

# Extract the first value from a normalized `^KEY: value` line.
get_metric_val() {
  local key="$1" report_file="$2"
  grep -oE "^${key}: .+" "$report_file" | head -1 | cut -d' ' -f2- || true
}

# Shared findings for checks that several scripts run. Each takes the report
# file and an optional suggest hint ("" for none).
_finding_maybe_suggest() {
  local suggest="$1"
  shift
  if [[ -n "$suggest" ]]; then
    finding --suggest "$suggest" "$@"
  else
    finding "$@"
  fi
}

# Memory free % (memory_pressure) and swap used (sysctl vm.swapusage).
emit_memory_findings() {
  local report_file="$1" suggest="${2:-}"
  local mem_free_pct swap_used
  mem_free_pct=$(grep -oE 'free percentage:[[:space:]]+[0-9]+%' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  # A script that marks a figure unread printed it, if at all, from a failed
  # tool: it is not an answer.
  grep -q '^MEMORY_FREE_PCT: unknown$' "$report_file" && mem_free_pct=""
  if [[ "$mem_free_pct" =~ ^[0-9]+$ ]]; then
    if (( mem_free_pct < 10 )); then
      _finding_maybe_suggest "$suggest" CRIT memory "system-wide memory free is ${mem_free_pct}% — severe memory pressure"
    elif (( mem_free_pct < 30 )); then
      _finding_maybe_suggest "$suggest" WARN memory "system-wide memory free is ${mem_free_pct}%"
    else
      finding INFO memory "system-wide memory free is ${mem_free_pct}%"
    fi
  fi
  swap_used=$(grep -oE 'vm.swapusage:.*used = [0-9]+([.][0-9]+)?M' "$report_file" | grep -oE 'used = [0-9]+' | grep -oE '[0-9]+' | head -1 || true)
  grep -q '^SWAP_USED: unknown$' "$report_file" && swap_used=""
  if [[ "$swap_used" =~ ^[0-9]+$ ]] && (( swap_used > 1024 )); then
    _finding_maybe_suggest "$suggest" WARN memory "swap in use: ${swap_used} MB"
  fi
  local unread=""
  grep -q '^MEMORY_FREE_PCT: unknown$' "$report_file" && unread="memory pressure"
  if grep -q '^SWAP_USED: unknown$' "$report_file"; then
    unread="${unread:+$unread and }swap usage"
  fi
  if [[ -n "$unread" ]]; then
    finding WARN memory "${unread} could not be read — not assessed"
  fi
}

# Intel CPU_Speed_Limit and the thermal-pressure level (THERMAL_STATE_CMD).
emit_thermal_findings() {
  local report_file="$1" suggest="${2:-}"
  local cpu_limit pressure
  cpu_limit=$(grep -oE 'CPU_Speed_Limit[[:space:]]*=[[:space:]]*[0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$cpu_limit" =~ ^[0-9]+$ ]] && (( cpu_limit < 100 )); then
    _finding_maybe_suggest "$suggest" WARN thermal "CPU speed limited to ${cpu_limit}% — thermal throttling in effect"
  fi
  pressure=$(get_metric_val THERMAL_PRESSURE "$report_file")
  case "$pressure" in
    heavy|trapping|sleeping)
      _finding_maybe_suggest "$suggest" WARN thermal "thermal pressure is ${pressure} — the system is throttling performance" ;;
    moderate)
      finding INFO thermal "thermal pressure is moderate" ;;
  esac
}

# Untrusted text (plist labels and program paths are attacker-controllable)
# made safe to embed in a finding: control characters and shell
# metacharacters become "?", so a crafted path can never smuggle a command
# into text an agent might copy into a shell. Square brackets go too: a path
# ending in "[suggest: tool(args)]" would otherwise be parsed by the runner
# as this finding's escalation hint.
sanitize_finding_text() {
  printf '%s' "$1" | LC_ALL=C tr -c '[:alnum:] ._/+@,:(){}~=-' '?'
}

# Persistence spot-check results (ITEM_STATUS|name|program|STATUS lines from
# lib-assess.sh), shared by mac-security.sh and mac-startup-items.sh.
# Usage: emit_persistence_findings <report> [suggest]
emit_persistence_findings() {
  local report_file="$1" suggest="${2:-}"
  local unsigned adhoc adhoc_brew unreadable missing temp_path scripts_n capped
  unsigned=$(grep -c '^ITEM_STATUS|.*|UNSIGNED$' "$report_file" || true)
  adhoc=$(grep -c '^ITEM_STATUS|.*|ADHOC$' "$report_file" || true)
  adhoc_brew=$(grep -c '^ITEM_STATUS|.*|ADHOC-BREW$' "$report_file" || true)
  unreadable=$(grep -c '^ITEM_STATUS|.*|UNREADABLE$' "$report_file" || true)
  missing=$(grep -c '^ITEM_STATUS|.*|MISSING$' "$report_file" || true)
  temp_path=$(grep -c '^ITEM_STATUS|.*|TEMP-PATH$' "$report_file" || true)
  scripts_n=$(grep -c '^ITEM_STATUS|.*|SCRIPT$' "$report_file" || true)
  capped=$(grep -c '|CAPPED-AT-100$' "$report_file" || true)

  if (( scripts_n > 0 )); then
    finding INFO startup "${scripts_n} persistence item(s) run scripts (expected to be unsigned; verify target paths in report)"
  fi
  if (( adhoc_brew > 0 )); then
    finding INFO startup "${adhoc_brew} Homebrew persistence binary(ies) use linker ad-hoc signatures (expected for brew services)"
  fi

  _persistence_items "$report_file" UNSIGNED "$suggest" WARN "unsigned binary in persistence item %s: %s"
  (( unsigned > 5 )) && finding WARN startup "...and $((unsigned - 5)) more unsigned persistence item(s) — see report"
  _persistence_items "$report_file" ADHOC "$suggest" WARN "ad-hoc signed or self-signed binary (no Apple / Developer ID authority) in persistence item %s: %s"
  (( adhoc > 5 )) && finding WARN startup "...and $((adhoc - 5)) more ad-hoc or self-signed persistence item(s) — see report"
  _persistence_items "$report_file" UNREADABLE "" INFO "cannot verify signature of root-only persistence item %s: %s (an admin can check it with codesign -v)"
  (( unreadable > 5 )) && finding INFO startup "...and $((unreadable - 5)) more unverifiable persistence item(s) — see report"
  _persistence_items "$report_file" TEMP-PATH "$suggest" WARN "persistence item %s runs from a temp path: %s"

  if (( missing > 0 )); then
    finding INFO startup "${missing} persistence item(s) point at missing binaries or scripts (stale entries)"
  fi
  if (( capped > 0 )); then
    finding INFO startup "persistence assessment capped at 100 items — see full plist listing via investigate_startup_items"
  fi
  if (( unsigned == 0 && adhoc == 0 && temp_path == 0 && unreadable == 0 && capped == 0 )); then
    finding INFO startup "all checked third-party persistence items are signed and in sane locations"
  fi
  return 0
}

# Up to five findings for one ITEM_STATUS class.
_persistence_items() {
  local report_file="$1" status="$2" suggest="$3" severity="$4" fmt="$5"
  local line name prog msg
  while IFS= read -r line; do
    name=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f2)")
    prog=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f3)")
    # shellcheck disable=SC2059  # fmt is a fixed template from this file
    msg=$(printf "$fmt" "$name" "$prog")
    _finding_maybe_suggest "$suggest" "$severity" startup "$msg"
  done < <(grep "^ITEM_STATUS|.*|${status}\$" "$report_file" | head -5)
}

# XProtect definition versions (XPROTECT_ACTIVE_VERSION / _LEGACY_VERSION
# markers from XPROTECT_VERSIONS_CMD in lib-common.sh), shared by
# mac-security.sh and mac-software-update.sh. The active copy is what
# XProtect scans with; the legacy bundle only stands in when there is none.
# A legacy bundle newer than the active copy means the iCloud update is
# behind what softwareupdate already delivered.
# Usage: emit_xprotect_findings <report> [suggest]
emit_xprotect_findings() {
  local report_file="$1" suggest="${2:-}"
  local active legacy
  active=$(get_metric_int XPROTECT_ACTIVE_VERSION "$report_file")
  legacy=$(get_metric_int XPROTECT_LEGACY_VERSION "$report_file")
  if [[ "$active" =~ ^[0-9]+$ ]]; then
    finding INFO security "XProtect definitions version: ${active} (the active copy XProtect scans with)"
    if [[ "$legacy" =~ ^[0-9]+$ ]] && (( legacy > active )); then
      _finding_maybe_suggest "$suggest" WARN security "XProtect is scanning with definitions ${active}, older than the ${legacy} that Software Update installed in the legacy bundle — its iCloud update has not caught up; the legacy copy is only used when the active one is missing"
    fi
  elif [[ "$legacy" =~ ^[0-9]+$ ]]; then
    finding INFO security "XProtect definitions version: ${legacy} (legacy bundle; the active copy could not be read, so this may not be what XProtect scans with)"
  elif grep -qE '^XPROTECT_(ACTIVE|LEGACY)_VERSION: ' "$report_file"; then
    # The check ran but read neither copy: say so rather than go quiet.
    finding INFO security "XProtect definitions version: unknown (neither copy could be read)"
  fi
  return 0
}

# Stuck system extensions (SYSEXT_PENDING / SYSEXT_DUP / UPTIME_DAYS markers
# from sysext_markers in lib-common.sh), shared by mac-network-addons.sh and
# mac-mail.sh. An uninstall that waits for a reboot only completes when the
# Mac restarts, so the advice sharpens once it has been up a while.
# Usage: emit_sysext_findings <report> [suggest]
SYSEXT_RESTART_AFTER_DAYS=2
emit_sysext_findings() {
  local report_file="$1" suggest="${2:-}"
  local line bundle ver state detail days advice
  days=$(get_metric_int UPTIME_DAYS "$report_file")
  if [[ "$days" =~ ^[0-9]+$ ]] && (( days >= SYSEXT_RESTART_AFTER_DAYS )); then
    advice="the Mac has been up ${days} days, restart it to complete the uninstall"
  else
    advice="restart the Mac to complete the uninstall"
  fi
  while IFS= read -r line; do
    bundle=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f2)")
    ver=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f3)")
    state=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f4)")
    _finding_maybe_suggest "$suggest" WARN sysext "system extension ${bundle} ${ver} is stuck in state '${state}' — ${advice}"
  done < <(grep '^SYSEXT_PENDING|' "$report_file" | head -5)
  while IFS= read -r line; do
    bundle=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f2)")
    detail=$(sanitize_finding_text "$(echo "$line" | cut -d'|' -f3-)")
    _finding_maybe_suggest "$suggest" WARN sysext "system extension ${bundle} is loaded in two versions: ${detail} — an old and a new filter side by side can block or stall connections"
  done < <(grep '^SYSEXT_DUP|' "$report_file" | head -5)
  return 0
}

# Conditional-depth checks. Expensive checks (e.g. `log show`) should only run
# when a cheap trigger fired or the caller passed --deep. When a check is
# skipped, record it with skip_check and print_skipped_checks emits visible
# SKIPPED: lines in the report — skipping is never silent, and each line names
# the override so an agent can force the full run. The override flag defaults
# to --deep; a script may set SKIP_FORCE_HINT (e.g. "--assess") after sourcing.
SKIP_FORCE_HINT="${SKIP_FORCE_HINT:---deep}"
SKIPPED_CHECKS=()
SKIPPED_REASONS=()

# Usage: skip_check <check name> [reason]
# The reason defaults to "no trigger". Give the real one when a check is
# skipped for another cause (e.g. "no Time Machine destination configured"),
# so the SKIPPED line and the CHECK:SKIPPED reason do not blame a trigger.
skip_check() {
  local reason="${2:-no trigger}"
  SKIPPED_CHECKS+=("$1")
  SKIPPED_REASONS+=("$reason")
  echo "Skipped (${reason}; ${SKIP_FORCE_HINT} forces): $1" >&2
}

# Prints the skipped-checks section. Requires the script's section() helper.
print_skipped_checks() {
  ((${#SKIPPED_CHECKS[@]} == 0)) && return 0
  local i c reason
  section "Skipped checks (re-run with ${SKIP_FORCE_HINT} to force)"
  for i in "${!SKIPPED_CHECKS[@]}"; do
    c="${SKIPPED_CHECKS[$i]}"
    reason="${SKIPPED_REASONS[$i]}"
    echo "SKIPPED: $c (${reason}; use ${SKIP_FORCE_HINT} to force)"
    check_result SKIPPED "run_$c" "${reason}; use ${SKIP_FORCE_HINT} to force"
  done
}
