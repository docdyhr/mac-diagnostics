#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# The optional assessment here is forced by --assess, not --deep.
SKIP_FORCE_HINT="--assess"
ASSESS=0
LOGIN_ITEMS=0

usage() {
  cat <<EOF
mac-startup-items.sh

Investigate macOS launch agents, daemons, and login items.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder (default: timestamped on Desktop)
  --stdout       Print report to stdout when done (used by MCP server)
  --assess       Also code-signing spot-check third-party persistence items
  --login-items  Also list login items via System Events (raises a macOS
                 Automation permission prompt the first time)
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --assess) ASSESS=1; shift ;;
    --login-items) LOGIN_ITEMS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

emit_findings() {
  local report_file="$1"

  if grep -q '^SKIPPED: Persistence items: code-signing spot-check' "$report_file"; then
    finding INFO startup "persistence code-signing spot-check skipped — re-run with assess=true to include it"
  fi

  local third_party user_agents sys_daemons
  third_party=$(get_metric_int THIRD_PARTY_LOADED "$report_file")
  if [[ "$third_party" =~ ^[0-9]+$ ]]; then
    finding INFO startup "${third_party} non-Apple launch services currently loaded"
  elif grep -q '^THIRD_PARTY_LOADED: unknown' "$report_file"; then
    finding WARN startup "loaded launch services could not be listed — launchctl list failed"
  fi

  user_agents=$(get_metric_int USER_AGENTS_COUNT "$report_file")
  sys_daemons=$(get_metric_int SYS_DAEMONS_COUNT "$report_file")
  if [[ "$user_agents" =~ ^[0-9]+$ && "$sys_daemons" =~ ^[0-9]+$ ]]; then
    finding INFO startup "${user_agents} user LaunchAgents, ${sys_daemons} system LaunchDaemons installed"
    if (( sys_daemons > 10 )); then
      finding WARN startup "${sys_daemons} system LaunchDaemons is a lot — review what needs root at boot"
    fi
  fi

  # Assessment results (present when --assess ran).
  if grep -q '^ITEM_STATUS|' "$report_file"; then
    emit_persistence_findings "$report_file"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Non-Apple launchctl entries are third-party services loaded at login.
2. Check ~/Library/LaunchAgents for user-specific agents:
   plutil -p ~/Library/LaunchAgents/<name>.plist
3. Login items (System Events / Background Task Management):
   Manage in System Settings -> General -> Login Items & Extensions
4. To disable a user LaunchAgent cleanly:
   launchctl bootout gui/\$(id -u) ~/Library/LaunchAgents/<name>.plist

EOF
}

check_findings_fixture
init_report "mac-startup-items" "macOS Startup Items Diagnostic Report"

# shellcheck disable=SC2016
run "Startup inventory counts" \
  /bin/bash -c '
    # A failed `launchctl list` is not "0 loaded": the count stays unknown.
    tp=unknown
    if ll=$(launchctl list 2>/dev/null); then
      tp=$(printf "%s\n" "$ll" | awk "NR > 1 && \$3 !~ /(^|\\.)com\\.apple\\./" | wc -l | tr -d " ")
    fi
    ua=$(find "$HOME/Library/LaunchAgents" -maxdepth 1 -type f -name "*.plist" 2>/dev/null | wc -l | tr -d " ")
    sa=$(find /Library/LaunchAgents -maxdepth 1 -type f -name "*.plist" 2>/dev/null | wc -l | tr -d " ")
    sd=$(find /Library/LaunchDaemons -maxdepth 1 -type f -name "*.plist" 2>/dev/null | wc -l | tr -d " ")
    echo "THIRD_PARTY_LOADED: ${tp:-0}"
    echo "USER_AGENTS_COUNT: ${ua:-0}"
    echo "SYS_AGENTS_COUNT: ${sa:-0}"
    echo "SYS_DAEMONS_COUNT: ${sd:-0}"
    if [[ "$tp" == "unknown" ]]; then
      echo "CHECK_STATE: unknown launchctl list could not be read"
    fi
  '

run "All running launchctl services" launchctl list

run "Non-Apple launch services (loaded)" \
  /bin/bash -c "$NON_APPLE_LAUNCHCTL_CMD"

run "User LaunchAgents (files)" \
  /bin/bash -c "find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort | grep . || echo 'None'"

run "System LaunchAgents (files)" \
  /bin/bash -c "find /Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort | grep . || echo 'None'"

run "System LaunchDaemons (files)" \
  /bin/bash -c "find /Library/LaunchDaemons -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort | grep . || echo 'None'"

# Asking System Events raises a macOS Automation permission prompt and then
# blocks until the timeout when nobody answers it, so it runs only on request
# (its own flag: --assess is on by default in the MCP tool).
if (( LOGIN_ITEMS )); then
  run --timeout 15 "Login items (System Events)" \
    osascript -e 'tell application "System Events" to get name of every login item'
else
  echo "LOGIN_ITEMS: not listed — pass --login-items (login_items=true) to query System Events (may raise an Automation prompt)" > "$JOBS_DIR/login-items.txt"
  append_job_section "Login items (System Events)" "(not queried)" "$JOBS_DIR/login-items.txt"
fi

run "Startup system profiler" \
  system_profiler SPStartupItemDataType

run "Processes often responsible for keeping Macs awake" \
  /bin/bash -c "$KEEP_AWAKE_PS_CMD"

if (( ASSESS )); then
  run --timeout 60 "Persistence items: code-signing spot-check" \
    /bin/bash "$SCRIPT_DIR/lib-assess.sh"
else
  skip_check "Persistence items: code-signing spot-check"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
