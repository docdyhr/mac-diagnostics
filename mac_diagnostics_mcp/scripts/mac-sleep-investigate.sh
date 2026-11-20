#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

SINCE="12h"
UNTIL=""
STDOUT_MODE=0
OUTDIR=""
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
  --out ~/Desktop/report-folder          Output folder
  --stdout                               Print report to stdout when done (used by MCP server)
  --verbose                              More log output
  --deep                                 Force expensive checks (log show) even without a trigger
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
    --deep)
      DEEP=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown option: $1"
      usage
      exit 1 ;;
  esac
done

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-sleep-investigation.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-sleep-investigation-$(date +%Y%m%d-%H%M%S)"
  fi
fi


mkdir -p "$OUTDIR"

REPORT="$OUTDIR/report.txt"

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

JOBS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-diag-jobs.XXXXXX")
trap 'rm -rf "$JOBS_DIR"' EXIT
JOB_FILES=()
JOB_PIDS=()

# Runs each check concurrently in the background instead of sequentially —
# a handful of `log show`/`pmset -g log` calls at 30-45s each add up to
# minutes if run one after another, which blows past the MCP client's
# ~240s call timeout. Running them in parallel bounds total wall time to
# the slowest single command instead of the sum of all of them.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *"log show"*|*"pmset -g log"*) timeout_secs=35 ;;
  esac

  local outfile="$JOBS_DIR/${#JOB_FILES[@]}.txt"
  JOB_FILES+=("$outfile")

  echo "Running: $title" >&2

  {
    section "$title"
    echo "\$ $*"
    echo
    timeout "$timeout_secs" "$@" 2>&1 | tail -n 400 || echo "Command timed out or failed: $*"
  } > "$outfile" &
  JOB_PIDS+=("$!")
}

collect_jobs() {
  local pid
  for pid in "${JOB_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  local f
  for f in "${JOB_FILES[@]}"; do
    cat "$f" >> "$REPORT"
  done
}

echo "Writing report to: $REPORT" >&2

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

# `log show --start/--end` requires seconds ("YYYY-MM-DD HH:MM:SS") and
# silently fails to parse "YYYY-MM-DD HH:MM" — accept the shorter form
# since --since/--until are documented as "2026-05-21 22:00" style.
normalize_log_time() {
  local t="$1"
  if [[ "$t" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}$ ]]; then
    echo "${t}:00"
  else
    echo "$t"
  fi
}

if [[ -n "$UNTIL" ]]; then
  LOG_TIME_ARGS=(--start "$(normalize_log_time "$SINCE")" --end "$(normalize_log_time "$UNTIL")")
else
  LOG_TIME_ARGS=(--last "$SINCE")
fi

# Conditional depth: the four `log show` checks below are the expensive part
# of this script (~35s budget each). Run them only when a cheap trigger fired
# or --deep was passed; otherwise record them as SKIPPED in the report so the
# gap is visible and can be forced open.
# Gate probes run inline, so each is bounded by `timeout` — an unbounded
# probe can hang (observed: pmset -g thermlog under a restricted session).
blockers_now=$(timeout 10 pmset -g assertions 2>/dev/null | grep -cE '(PreventUserIdleSystemSleep|PreventSystemSleep|PreventUserIdleDisplaySleep)[[:space:]]+1' || true)
recent_wakes=$(timeout 15 pmset -g log 2>/dev/null | grep -c 'Wake reason' || true)
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
# An explicit --until window means a targeted incident: always run the logs.
[[ -n "$UNTIL" ]] && RUN_LOG_SHOW=1
(( blockers_now > 0 )) && RUN_LOG_SHOW=1
if [[ "$recent_wakes" =~ ^[0-9]+$ ]] && (( recent_wakes > 20 )); then
  RUN_LOG_SHOW=1
fi
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (blockers_now=$blockers_now recent_wakes=$recent_wakes deep=$DEEP)" >&2

if (( RUN_LOG_SHOW )); then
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
  bash -c "ps aux | grep -Ei 'docker|ollama|lm studio|lms|chrome|brave|firefox|zed|code|backup|rsync|tailscale|parallels|vmware|utm|zoom|teams|spotify|vlc|plex|node|python|mcp' | grep -v grep"

if [[ "$VERBOSE" -eq 1 ]]; then
  run "Verbose pmset log tail" pmset -g log
fi

collect_jobs

print_skipped_checks >> "$REPORT"

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if ((${#SKIPPED_CHECKS[@]} > 0)); then
    finding INFO sleep "${#SKIPPED_CHECKS[@]} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  blockers=0
  for assertion in PreventUserIdleSystemSleep PreventSystemSleep PreventUserIdleDisplaySleep; do
    if grep -qE "${assertion}[[:space:]]+1" "$REPORT"; then
      finding --suggest "investigate_battery" WARN sleep "${assertion} is active — something is keeping the Mac awake"
      blockers=$((blockers + 1))
    fi
  done
  if (( blockers == 0 )); then
    finding INFO sleep "no active sleep-prevention assertions right now"
  fi

  wakes=$(grep -c 'Wake reason:' "$REPORT" || true)
  if [[ "$wakes" =~ ^[0-9]+$ ]] && (( wakes > 0 )); then
    finding INFO sleep "${wakes} wake-reason event(s) in the ${SINCE} window"
  fi

  if grep -qiE 'caffeinate|PreventUserIdleSystemSleep' "$REPORT" && grep -qi 'caffeinate' "$REPORT"; then
    finding INFO sleep "caffeinate appears in the assertions — a process requested wakefulness"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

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

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
