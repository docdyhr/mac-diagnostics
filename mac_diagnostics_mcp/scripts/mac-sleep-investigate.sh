#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

SINCE="12h"
UNTIL=""
VERBOSE=0
DEEP=0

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
  --out ~/Desktop/report-folder         Output folder
  --stdout                              Print report to stdout when done (used by MCP server)
  --verbose                             More log output
  --deep                                Force expensive checks (log show) even without a trigger
  -h, --help                            Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --since) SINCE="$2"; shift 2 ;;
    --until) UNTIL="$2"; shift 2 ;;
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --deep) DEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

emit_findings() {
  local report_file="$1"

  local skipped_n
  skipped_n=$(grep -c '^SKIPPED: ' "$report_file" || true)
  if (( skipped_n > 0 )); then
    finding INFO sleep "${skipped_n} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  local blockers=0 assertion
  for assertion in PreventUserIdleSystemSleep PreventSystemSleep PreventUserIdleDisplaySleep; do
    if grep -qE "${assertion}[[:space:]]+1" "$report_file"; then
      finding --suggest "investigate_battery" WARN sleep "${assertion} is active — something is keeping the Mac awake"
      blockers=$((blockers + 1))
    fi
  done
  if (( blockers == 0 )); then
    finding INFO sleep "no active sleep-prevention assertions right now"
  fi

  local wakes
  wakes=$(grep -c 'Wake reason:' "$report_file" || true)
  if [[ "$wakes" =~ ^[0-9]+$ ]] && (( wakes > 0 )); then
    finding INFO sleep "${wakes} wake-reason event(s) in the ${SINCE} window"
  fi

  if grep -qiE 'pid [0-9]+\(caffeinate\)' "$report_file"; then
    finding INFO sleep "caffeinate holds an active power assertion — a process explicitly requested wakefulness"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Inspect pmset -g assertions first:
   - PreventUserIdleSystemSleep / PreventSystemSleep / PreventUserIdleDisplaySleep
   - Note WHICH PID and process name holds the assertion.
2. Common wake reasons:
   - XDCI / USB / OHC / EHC: USB peripherals, hubs, audio interfaces
   - EC.DarkPME / ARPT / WiFi: Wake for network access / Power Nap
   - RTC: scheduled wake events
3. Prefer targeted fixes (quitting the offending app, unplugging a noisy hub,
   disabling Wake for network access) over resetting all pmset defaults.

EOF
}

normalize_log_time() {
  local t="$1"
  if [[ "$t" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}$ ]]; then
    echo "${t}:00"
  else
    echo "$t"
  fi
}

check_findings_fixture
init_report "mac-sleep-investigation" "macOS Sleep / Wake Investigation Report" \
  "Since: $SINCE" \
  "${UNTIL:+Until: $UNTIL}"

# Capture `pmset -g assertions` and `pmset -g log` once in parallel: both feed
# the conditional-depth gate AND populate the report sections without running
# multi-MB `pmset -g log` two or three times.
ASSERTIONS_RAW="$JOBS_DIR/assertions.raw"
PMSET_LOG_RAW="$JOBS_DIR/pmset-log.raw"
( run_with_timeout 10 pmset -g assertions >"$ASSERTIONS_RAW" 2>&1 || true ) &
_pid_assert=$!
( run_with_timeout 20 pmset -g log >"$PMSET_LOG_RAW" 2>&1 || true ) &
_pid_pmlog=$!
wait "$_pid_assert" "$_pid_pmlog" 2>/dev/null || true

append_job_section "Current sleep blockers: pmset assertions" "pmset -g assertions" "$ASSERTIONS_RAW"
run "Power settings: pmset -g" pmset -g
run "Scheduled power events" pmset -g sched
run "Thermal / power state" pmset -g thermlog

PMSET_FILTERED="$JOBS_DIR/pmset-filtered.raw"
grep -Ei 'sleep|wake|darkwake|prevent|failure|assertion|logout' "$PMSET_LOG_RAW" | tail -300 > "$PMSET_FILTERED" || true
append_job_section "Recent pmset sleep/wake/prevent/failure log" \
  "pmset -g log | grep -Ei 'sleep|wake|darkwake|prevent|failure|assertion|logout' | tail -300" \
  "$PMSET_FILTERED"

if [[ -n "$UNTIL" ]]; then
  LOG_TIME_ARGS=(--start "$(normalize_log_time "$SINCE")" --end "$(normalize_log_time "$UNTIL")")
else
  LOG_TIME_ARGS=(--last "$SINCE")
fi

blockers_now=$(grep -cE '(PreventUserIdleSystemSleep|PreventSystemSleep|PreventUserIdleDisplaySleep)[[:space:]]+1' "$ASSERTIONS_RAW" || true)
recent_wakes=$(grep -c 'Wake reason' "$PMSET_LOG_RAW" || true)
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
[[ -n "$UNTIL" ]] && RUN_LOG_SHOW=1
(( blockers_now > 0 )) && RUN_LOG_SHOW=1
if [[ "$recent_wakes" =~ ^[0-9]+$ ]] && (( recent_wakes > 20 )); then
  RUN_LOG_SHOW=1
fi
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (blockers_now=$blockers_now recent_wakes=$recent_wakes deep=$DEEP)" >&2

if (( RUN_LOG_SHOW )); then
  run --timeout 35 "Wake reasons from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "Wake reason"'

  run --timeout 35 "Sleep / wake / darkwake events from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "Entering Sleep" OR eventMessage CONTAINS[c] "Wake" OR eventMessage CONTAINS[c] "DarkWake" OR eventMessage CONTAINS[c] "SleepService"'

  run --timeout 35 "Powerd assertions from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "powerd" AND (eventMessage CONTAINS[c] "assertion" OR eventMessage CONTAINS[c] "prevent" OR eventMessage CONTAINS[c] "sleep")'

  run --timeout 35 "Login / logout related events" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "logout" OR eventMessage CONTAINS[c] "loginwindow" OR process == "loginwindow"'
else
  skip_check "Wake reasons from unified log"
  skip_check "Sleep / wake / darkwake events from unified log"
  skip_check "Powerd assertions from unified log"
  skip_check "Login / logout related events"
fi

run "Non-Apple launch agents" \
  bash -c "launchctl list | grep -viE 'com\\.apple|^PID|^-' | sort"

run "User LaunchAgents" \
  bash -c "find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort"

run "System LaunchDaemons, non-Apple obvious candidates" \
  bash -c "find /Library/LaunchDaemons /Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort"

run "Processes often responsible for keeping Macs awake" \
  bash -c "ps aux | grep -Ei 'docker|ollama|lm studio|lms|chrome|brave|firefox|zed|code|backup|rsync|tailscale|parallels|vmware|utm|zoom|teams|spotify|vlc|plex|node|python|mcp' | grep -v grep || true"

if [[ "$VERBOSE" -eq 1 ]]; then
  append_job_section "Verbose pmset log tail" "pmset -g log" "$PMSET_LOG_RAW"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
