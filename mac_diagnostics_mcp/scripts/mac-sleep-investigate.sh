#!/bin/bash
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
      finding --suggest "investigate_startup_items" WARN sleep "${assertion} is active — something is keeping the Mac awake"
      blockers=$((blockers + 1))
    fi
  done
  if grep -q '^ASSERTIONS_STATE: unknown' "$report_file"; then
    finding WARN sleep "sleep-prevention assertions could not be read — pmset failed, timed out or returned nothing"
  elif (( blockers == 0 )); then
    finding INFO sleep "no active sleep-prevention assertions right now"
  fi
  if grep -q '^WAKE_EVENTS_IN_WINDOW: unknown' "$report_file"; then
    finding WARN sleep "wake events could not be counted — pmset -g log failed, timed out or returned nothing"
  fi

  local wakes
  wakes=$(get_metric_int WAKE_EVENTS_IN_WINDOW "$report_file")
  if [[ "$wakes" =~ ^[0-9]+$ ]] && (( wakes > 0 )); then
    finding INFO sleep "${wakes} wake / darkwake event(s) in the requested window"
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

check_findings_fixture
init_report "mac-sleep-investigation" "macOS Sleep / Wake Investigation Report" \
  "Since: $SINCE" \
  "${UNTIL:+Until: $UNTIL}"

# Capture `pmset -g assertions` and `pmset -g log` once in parallel: both feed
# the conditional-depth gate AND populate the report sections without running
# multi-MB `pmset -g log` two or three times.
ASSERTIONS_RAW="$JOBS_DIR/assertions.raw"
PMSET_LOG_RAW="$JOBS_DIR/pmset-log.raw"
# Each capture records its exit status: a pmset that failed or timed out left
# an empty file, which read as "no assertions" and "0 wakes".
ASSERTIONS_RC_FILE="$JOBS_DIR/assertions.rc"
PMSET_LOG_RC_FILE="$JOBS_DIR/pmset-log.rc"
( rc=0; run_with_timeout 10 pmset -g assertions >"$ASSERTIONS_RAW" 2>&1 || rc=$?; echo "$rc" >"$ASSERTIONS_RC_FILE" ) &
_pid_assert=$!
( rc=0; run_with_timeout 20 pmset -g log >"$PMSET_LOG_RAW" 2>&1 || rc=$?; echo "$rc" >"$PMSET_LOG_RC_FILE" ) &
_pid_pmlog=$!
wait "$_pid_assert" "$_pid_pmlog" 2>/dev/null || true
ASSERTIONS_RC=$(cat "$ASSERTIONS_RC_FILE" 2>/dev/null || echo 1)
PMSET_LOG_RC=$(cat "$PMSET_LOG_RC_FILE" 2>/dev/null || echo 1)
[[ "$ASSERTIONS_RC" =~ ^[0-9]+$ ]] || ASSERTIONS_RC=1
[[ "$PMSET_LOG_RC" =~ ^[0-9]+$ ]] || PMSET_LOG_RC=1

# pmset always prints something for both, so no output is not an answer either.
ASSERTIONS_READ=0
PMSET_LOG_READ=0
if (( ASSERTIONS_RC == 0 )) && [[ -s "$ASSERTIONS_RAW" ]]; then ASSERTIONS_READ=1; fi
if (( PMSET_LOG_RC == 0 )) && [[ -s "$PMSET_LOG_RAW" ]]; then PMSET_LOG_READ=1; fi

# These two sections are pre-computed, so they carry their own check line.
ASSERTIONS_SECTION="$JOBS_DIR/assertions.section"
{
  cat "$ASSERTIONS_RAW" 2>/dev/null || true
  # A capture cut off mid-line (timeout) must not swallow the marker below.
  if [[ -s "$ASSERTIONS_RAW" && -n "$(tail -c 1 "$ASSERTIONS_RAW" 2>/dev/null)" ]]; then echo; fi
  if (( ASSERTIONS_READ )); then
    echo "ASSERTIONS_STATE: ok"
    check_result OK "run_Current sleep blockers: pmset assertions"
  else
    echo "ASSERTIONS_STATE: unknown"
    check_result UNKNOWN "run_Current sleep blockers: pmset assertions" \
      "pmset -g assertions failed, timed out or returned nothing (exit $ASSERTIONS_RC)"
  fi
} > "$ASSERTIONS_SECTION"
append_job_section "Current sleep blockers: pmset assertions" "pmset -g assertions" "$ASSERTIONS_SECTION"
run "Power settings: pmset -g" pmset -g
run "Scheduled power events" pmset -g sched
run "Thermal / power state" /bin/bash -c "$THERMAL_STATE_CMD"

PMSET_FILTERED="$JOBS_DIR/pmset-filtered.raw"
grep -Ei 'sleep|wake|darkwake|prevent|failure|assertion|logout' "$PMSET_LOG_RAW" | tail -300 > "$PMSET_FILTERED" || true
append_job_section "Recent pmset sleep/wake/prevent/failure log" \
  "pmset -g log | grep -Ei 'sleep|wake|darkwake|prevent|failure|assertion|logout' | tail -300" \
  "$PMSET_FILTERED"

set_log_time_args "$SINCE" "$UNTIL"

# Wake / DarkWake lines inside the window. pmset log lines start with a local
# "YYYY-MM-DD HH:MM:SS +ZZZZ" stamp, so a lexical compare against normalized
# bounds is exact. ("Wake reason" never appears in pmset -g log, and "Wake
# Requests" lines are scheduling, not wakes.)
WINDOW_START=$(window_start_timestamp "$SINCE")
if [[ -n "$UNTIL" ]]; then
  WINDOW_END=$(window_start_timestamp "$UNTIL")
else
  WINDOW_END="9999-12-31 23:59:59"
fi
if (( PMSET_LOG_READ )); then
  recent_wakes=$(awk -v s="$WINDOW_START" -v e="$WINDOW_END" '
    $4 ~ /^(Wake|DarkWake)$/ && /(Wake|DarkWake) from/ { t = $1 " " $2; if (t >= s && t <= e) n++ }
    END { print n + 0 }' "$PMSET_LOG_RAW" 2>/dev/null || echo unknown)
else
  recent_wakes=unknown
fi
WAKES_FILE="$JOBS_DIR/wakes.raw"
{
  echo "Window: $WINDOW_START .. $WINDOW_END"
  echo "WAKE_EVENTS_IN_WINDOW: $recent_wakes"
  if [[ "$recent_wakes" =~ ^[0-9]+$ ]]; then
    check_result OK "run_Wake events in window (pmset log)"
  else
    check_result UNKNOWN "run_Wake events in window (pmset log)" \
      "pmset -g log failed, timed out or returned nothing (exit $PMSET_LOG_RC)"
  fi
} > "$WAKES_FILE"
append_job_section "Wake events in window (pmset log)" \
  "pmset -g log | count Wake/DarkWake lines in window" "$WAKES_FILE"

blockers_now=$(grep -cE '(PreventUserIdleSystemSleep|PreventSystemSleep|PreventUserIdleDisplaySleep)[[:space:]]+1' "$ASSERTIONS_RAW" || true)
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
[[ -n "$UNTIL" ]] && RUN_LOG_SHOW=1
(( blockers_now > 0 )) && RUN_LOG_SHOW=1
if [[ "$recent_wakes" =~ ^[0-9]+$ ]] && (( recent_wakes > 20 )); then
  RUN_LOG_SHOW=1
fi
# The gate reads the two pmset captures. One that could not be read is not
# "no trigger": the unified log is then the remaining source, so it is read.
if (( ! ASSERTIONS_READ )) || [[ ! "$recent_wakes" =~ ^[0-9]+$ ]]; then
  RUN_LOG_SHOW=1
fi
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (blockers_now=$blockers_now recent_wakes=$recent_wakes deep=$DEEP assertions_read=$ASSERTIONS_READ)" >&2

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

run "Non-Apple launch services (loaded)" \
  /bin/bash -c "$NON_APPLE_LAUNCHCTL_CMD"

run "User LaunchAgents" \
  /bin/bash -c "find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort"

run "System LaunchDaemons, non-Apple obvious candidates" \
  /bin/bash -c "find /Library/LaunchDaemons /Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort"

run "Processes often responsible for keeping Macs awake" \
  /bin/bash -c "$KEEP_AWAKE_PS_CMD"

if [[ "$VERBOSE" -eq 1 ]]; then
  append_job_section "Verbose pmset log tail" "pmset -g log" "$PMSET_LOG_RAW"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
