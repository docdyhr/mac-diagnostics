#!/usr/bin/env bash
set -euo pipefail

SINCE="12h"
UNTIL=""
STDOUT_MODE=0
OUTDIR="$HOME/Desktop/mac-sleep-investigation-$(date +%Y%m%d-%H%M%S)"
VERBOSE=0

usage() {
  cat <<EOF
mac-sleep-investigate.sh

Investigate why macOS did not sleep or auto logout.

Usage:
  $0 [options]

Options:
  --since "12h"                         Default: 12h
  --since "2026-05-21 22:00"            Start time
  --until "2026-05-22 08:00"            End time
  --out ~/Desktop/report-folder          Output folder
  --stdout                               Print report to stdout when done (used by MCP server)
  --verbose                              More log output
  -h, --help                             Show help

Examples:
  $0 --since 24h
  $0 --since "2026-05-21 22:00" --until "2026-05-22 08:00"
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --since)
      SINCE="$2"; shift 2 ;;
    --until)
      UNTIL="$2"; shift 2 ;;
    --out)
      OUTDIR="$2"; shift 2 ;;
    --stdout)
      STDOUT_MODE=1; shift ;;
    --verbose)
      VERBOSE=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown option: $1"
      usage
      exit 1 ;;
  esac
done

mkdir -p "$OUTDIR"

REPORT="$OUTDIR/report.txt"

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

run() {
  local title="$1"
  shift

  echo "Running: $title"

  {
    section "$title"
    echo "\$ $*"
    echo
    timeout 45 "$@" 2>&1 || echo "Command timed out or failed: $*"
  } | tee -a "$REPORT" >/dev/null
}

echo "Writing report to:"
echo "$REPORT"
echo

{
  echo "macOS Sleep / Wake Investigation Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo "Since: $SINCE"
  [[ -n "$UNTIL" ]] && echo "Until: $UNTIL"
  echo
  sw_vers
} > "$REPORT"

run "Current sleep blockers: pmset assertions" pmset -g assertions
run "Power settings: pmset -g" pmset -g
run "Scheduled power events" pmset -g sched
run "Thermal / power state" pmset -g thermlog

run "Recent pmset sleep/wake/prevent/failure log" \
  bash -c "pmset -g log | grep -Ei 'sleep|wake|darkwake|prevent|failure|assertion|logout' | tail -300"

if [[ -n "$UNTIL" ]]; then
  LOG_TIME_ARGS=(--start "$SINCE" --end "$UNTIL")
else
  LOG_TIME_ARGS=(--last "$SINCE")
fi

run "Wake reasons from unified log" \
  log show "${LOG_TIME_ARGS[@]}" --style syslog \
  --predicate 'eventMessage CONTAINS[c] "Wake reason"'

run "Sleep / wake / darkwake events from unified log" \
  log show "${LOG_TIME_ARGS[@]}" --style syslog \
  --predicate 'eventMessage CONTAINS[c] "Entering Sleep" OR eventMessage CONTAINS[c] "Wake" OR eventMessage CONTAINS[c] "DarkWake" OR eventMessage CONTAINS[c] "SleepService"'

run "Powerd assertions from unified log" \
  log show "${LOG_TIME_ARGS[@]}" --style syslog \
  --predicate 'process == "powerd" AND (eventMessage CONTAINS[c] "assertion" OR eventMessage CONTAINS[c] "prevent" OR eventMessage CONTAINS[c] "sleep")'

run "Login / logout related events" \
  log show "${LOG_TIME_ARGS[@]}" --style syslog \
  --predicate 'eventMessage CONTAINS[c] "logout" OR eventMessage CONTAINS[c] "loginwindow" OR process == "loginwindow"'

run "Non-Apple launch agents" \
  bash -c "launchctl list | grep -viE 'com\\.apple|^PID|^-' | sort"

run "User LaunchAgents" \
  bash -c "find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort"

run "System LaunchDaemons, non-Apple obvious candidates" \
  bash -c "find /Library/LaunchDaemons /Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort"

run "Processes often responsible for keeping Macs awake" \
  bash -c "ps aux | grep -Ei 'docker|ollama|lm studio|lms|chrome|brave|firefox|zed|code|backup|rsync|tailscale|parallels|vmware|utm|zoom|teams|spotify|vlc|plex|node|python|mcp' | grep -v grep"

if [[ "$VERBOSE" -eq 1 ]]; then
  run "Verbose pmset log tail" pmset -g log
fi

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. First inspect:
   pmset -g assertions

   Look for:
   - PreventUserIdleSystemSleep
   - PreventSystemSleep
   - PreventUserIdleDisplaySleep

2. Then inspect wake reasons:
   - XDCI / USB / OHC / EHC: often USB devices or hubs
   - EC.DarkPME: often network, Bluetooth, or peripheral wake
   - RTC: scheduled wake
   - ARPT / WiFi: network-related wake
   - powerd assertions: software prevented sleep

3. Likely suspects:
   - Docker Desktop
   - LM Studio / Ollama / local AI servers
   - Chrome/Brave media tabs
   - backup/sync tools
   - USB hubs, audio interfaces, webcams
   - remote access tools
   - launch agents

4. For a live test, run:
   pmset -g assertionslog

5. To reset power settings:
   sudo pmset restoredefaults

EOF

[[ "$STDOUT_MODE" -eq 1 ]] && cat "$REPORT"
echo "Done."
echo "Report saved to:"
echo "$REPORT"
