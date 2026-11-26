#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# The optional assessment here is forced by --assess, not --deep.
SKIP_FORCE_HINT="--assess"
ASSESS=0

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
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --assess) ASSESS=1; shift ;;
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
  third_party=$(grep -oE '^THIRD_PARTY_LOADED: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  [[ "$third_party" =~ ^[0-9]+$ ]] && finding INFO startup "${third_party} non-Apple launch services currently loaded"

  user_agents=$(grep -oE '^USER_AGENTS_COUNT: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  sys_daemons=$(grep -oE '^SYS_DAEMONS_COUNT: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$user_agents" =~ ^[0-9]+$ && "$sys_daemons" =~ ^[0-9]+$ ]]; then
    finding INFO startup "${user_agents} user LaunchAgents, ${sys_daemons} system LaunchDaemons installed"
    if (( sys_daemons > 10 )); then
      finding WARN startup "${sys_daemons} system LaunchDaemons is a lot — review what needs root at boot"
    fi
  fi

  # Assessment results (present when --assess ran).
  if grep -q '^ITEM_STATUS|' "$report_file"; then
    local unsigned adhoc adhoc_brew unreadable temp_path missing scripts_n capped line name prog
    unsigned=$(grep -c '|UNSIGNED$' "$report_file" || true)
    adhoc=$(grep -c '|ADHOC$' "$report_file" || true)
    adhoc_brew=$(grep -c '|ADHOC-BREW$' "$report_file" || true)
    unreadable=$(grep -c '|UNREADABLE$' "$report_file" || true)
    temp_path=$(grep -c '|TEMP-PATH$' "$report_file" || true)
    missing=$(grep -c '|MISSING$' "$report_file" || true)
    scripts_n=$(grep -c '|SCRIPT$' "$report_file" || true)
    capped=$(grep -c '|CAPPED-AT-100$' "$report_file" || true)

    if (( scripts_n > 0 )); then
      finding INFO startup "${scripts_n} persistence item(s) run scripts (expected to be unsigned; verify target paths in report)"
    fi
    if (( adhoc_brew > 0 )); then
      finding INFO startup "${adhoc_brew} Homebrew persistence binary(ies) use linker ad-hoc signatures (expected for brew services)"
    fi
    if (( unsigned > 0 )); then
      while IFS= read -r line; do
        name=$(echo "$line" | cut -d'|' -f2)
        prog=$(echo "$line" | cut -d'|' -f3)
        finding WARN startup "unsigned binary in persistence item $name: $prog"
      done < <(grep '|UNSIGNED$' "$report_file" | head -5)
      (( unsigned > 5 )) && finding WARN startup "...and $((unsigned - 5)) more unsigned persistence item(s) — see report"
    fi
    if (( adhoc > 0 )); then
      while IFS= read -r line; do
        name=$(echo "$line" | cut -d'|' -f2)
        prog=$(echo "$line" | cut -d'|' -f3)
        finding WARN startup "ad-hoc signed binary (no Apple/Developer ID authority) in persistence item $name: $prog"
      done < <(grep '|ADHOC$' "$report_file" | head -5)
      (( adhoc > 5 )) && finding WARN startup "...and $((adhoc - 5)) more ad-hoc signed persistence item(s) — see report"
    fi
    if (( unreadable > 0 )); then
      while IFS= read -r line; do
        name=$(echo "$line" | cut -d'|' -f2)
        prog=$(echo "$line" | cut -d'|' -f3)
        finding INFO startup "cannot verify signature of root-only persistence item $name: $prog (verify with: sudo codesign -v \"$prog\")"
      done < <(grep '|UNREADABLE$' "$report_file" | head -5)
      (( unreadable > 5 )) && finding INFO startup "...and $((unreadable - 5)) more unverifiable persistence item(s) — see report"
    fi
    if (( temp_path > 0 )); then
      while IFS= read -r line; do
        name=$(echo "$line" | cut -d'|' -f2)
        prog=$(echo "$line" | cut -d'|' -f3)
        finding WARN startup "persistence item $name runs from a temp path: $prog"
      done < <(grep '|TEMP-PATH$' "$report_file" | head -5)
    fi
    if (( missing > 0 )); then
      finding INFO startup "${missing} persistence item(s) point at missing binaries or scripts (stale entries)"
    fi
    if (( unsigned == 0 && adhoc == 0 && temp_path == 0 && unreadable == 0 && capped == 0 )); then
      finding INFO startup "all checked third-party persistence items are signed and in sane locations"
    fi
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
  bash -c '
    tp=$(launchctl list 2>/dev/null | grep -viE "com\.apple|^PID|^-" | grep -c . || true)
    ua=$(find "$HOME/Library/LaunchAgents" -maxdepth 1 -type f -name "*.plist" 2>/dev/null | wc -l | tr -d " ")
    sa=$(find /Library/LaunchAgents -maxdepth 1 -type f -name "*.plist" 2>/dev/null | wc -l | tr -d " ")
    sd=$(find /Library/LaunchDaemons -maxdepth 1 -type f -name "*.plist" 2>/dev/null | wc -l | tr -d " ")
    echo "THIRD_PARTY_LOADED: ${tp:-0}"
    echo "USER_AGENTS_COUNT: ${ua:-0}"
    echo "SYS_AGENTS_COUNT: ${sa:-0}"
    echo "SYS_DAEMONS_COUNT: ${sd:-0}"
  '

run "All running launchctl services" launchctl list

run "Non-Apple user services" \
  bash -c "launchctl list | grep -viE 'com\\.apple|^PID|^-' | sort"

run "User LaunchAgents (files)" \
  bash -c "find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort || echo 'None'"

run "System LaunchAgents (files)" \
  bash -c "find /Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort || echo 'None'"

run "System LaunchDaemons (files)" \
  bash -c "find /Library/LaunchDaemons -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort || echo 'None'"

run "Login items (System Events)" \
  osascript -e 'tell application "System Events" to get name of every login item'

run "Startup system profiler" \
  system_profiler SPStartupItemDataType

run "Processes often responsible for keeping Macs awake" \
  bash -c "ps aux | grep -Ei 'docker|ollama|lm studio|lms|chrome|brave|firefox|zed|code|backup|rsync|tailscale|parallels|vmware|utm|zoom|teams|spotify|node|python|mcp' | grep -v grep || echo 'None found'"

if (( ASSESS )); then
  run --timeout 60 "Persistence items: code-signing spot-check" \
    bash "$SCRIPT_DIR/lib-assess.sh"
else
  skip_check "Persistence items: code-signing spot-check"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
