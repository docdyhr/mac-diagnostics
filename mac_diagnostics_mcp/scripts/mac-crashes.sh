#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
SINCE="24h"
OUTDIR=""
DEEP=0

usage() {
  cat <<EOF
mac-crashes.sh

Investigate recent macOS application crashes and system panics.

Usage:
  $0 [options]

Options:
  --since "24h"    How far back to look (default: 24h)
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  --deep           Force expensive checks (log show) even without a trigger
  -h, --help       Show help

Examples:
  $0 --since 48h
  $0 --since "2026-05-21 10:00"
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --since) SINCE="$2"; shift 2 ;;
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --deep) DEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-crashes.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-crashes-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently instead of sequentially — several
# `log show` calls at up to 45s each add up to minutes if run one after
# another, which blows past the MCP client's ~240s call timeout. Running
# them in parallel bounds total wall time to the slowest single command.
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
  echo "macOS Crash / Panic Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo "Since: $SINCE"
  echo
  sw_vers
} > "$REPORT"

LOG_TIME_ARGS=(--last "$SINCE")

run "Recent user app crash reports (file listing)" \
  bash -c "find ~/Library/Logs/DiagnosticReports -maxdepth 1 -name '*.crash' -print 2>/dev/null | sort -r | head -20 || echo 'None found'"

run "Recent system crash/panic reports" \
  bash -c "find /Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.panic' -o -name '*.crash' \) -print 2>/dev/null | sort -r | head -20 || echo 'None or no access'"

run "Most recent user crash reports (first 40 lines each)" \
  bash -c "find ~/Library/Logs/DiagnosticReports -maxdepth 1 -name '*.crash' -print 2>/dev/null | sort -r | head -3 | while read f; do echo \"--- \$f ---\"; head -40 \"\$f\"; echo; done || echo 'No recent crashes'"

# Conditional depth: the five `log show` checks are the expensive part of
# this script (~35s budget each). Run them only when crash/panic artifacts
# exist on disk or --deep was passed; otherwise record them as SKIPPED in the
# report so the gap is visible and can be forced open.
# Gate probes run inline, so each is bounded by `timeout` — an unbounded
# probe can hang (observed: pmset -g thermlog under a restricted session).
user_crash_count=$(timeout 10 find ~/Library/Logs/DiagnosticReports -maxdepth 1 -name '*.crash' 2>/dev/null | wc -l | tr -d ' ')
sys_crash_count=$(timeout 10 find /Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.panic' -o -name '*.crash' \) -print 2>/dev/null | wc -l | tr -d ' ')
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
(( user_crash_count > 0 )) && RUN_LOG_SHOW=1
(( sys_crash_count > 0 )) && RUN_LOG_SHOW=1
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (user_crashes=$user_crash_count sys_crashes=$sys_crash_count deep=$DEEP)" >&2

if (( RUN_LOG_SHOW )); then
  run "Crash / exception events from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "crashed" OR eventMessage CONTAINS[c] "Exception Type" OR eventMessage CONTAINS[c] "SIGABRT" OR eventMessage CONTAINS[c] "SIGSEGV"'

  run "ReportCrash activity" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "ReportCrash"'

  run "Out-of-memory kills (jetsam / OOM)" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "jetsam" OR eventMessage CONTAINS[c] "killed" OR process == "jetsam"'

  run "Kernel panics from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "kernel" AND eventMessage CONTAINS[c] "panic"'

  run "Watchdog kills" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "watchdog" OR eventMessage CONTAINS[c] "Watchdog"'
else
  skip_check "Crash / exception events from unified log"
  skip_check "ReportCrash activity"
  skip_check "Out-of-memory kills (jetsam / OOM)"
  skip_check "Kernel panics from unified log"
  skip_check "Watchdog kills"
fi

collect_jobs

print_skipped_checks >> "$REPORT"

# Machine-readable findings for agent consumers.
FINDINGS=$(
  section "Machine-readable findings"

  if ((${#SKIPPED_CHECKS[@]} > 0)); then
    finding INFO crashes "${#SKIPPED_CHECKS[@]} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  user_crashes=$(find ~/Library/Logs/DiagnosticReports -maxdepth 1 -name '*.crash' 2>/dev/null | wc -l | tr -d ' ')
  if (( user_crashes >= 10 )); then
    finding WARN crashes "${user_crashes} app crash reports in ~/Library/Logs/DiagnosticReports"
  elif (( user_crashes > 0 )); then
    finding INFO crashes "${user_crashes} app crash report(s) on disk"
  else
    finding INFO crashes "no app crash reports on disk"
  fi

  panics=$(find /Library/Logs/DiagnosticReports -maxdepth 1 -name '*.panic' 2>/dev/null | wc -l | tr -d ' ')
  if (( panics > 0 )); then
    finding CRIT crashes "${panics} kernel panic report(s) in /Library/Logs/DiagnosticReports"
  fi

  # Exclude SKIPPED lines — their check titles contain "jetsam"/"out of
  # memory" and would otherwise self-trigger this finding.
  if grep -iE 'jetsam|out of memory' "$REPORT" | grep -qv '^SKIPPED:'; then
    finding --suggest "investigate_cpu_memory(since=1h)" WARN memory "OOM/jetsam activity found in the log window — check memory pressure"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. .crash files contain symbolicated stack traces — key fields:
   - Process: which app crashed
   - Exception Type: EXC_BAD_ACCESS, SIGABRT, EXC_CRASH (SIGKILL), etc.
   - Crashed Thread: look at its backtrace

2. Common exception types:
   - EXC_BAD_ACCESS (SIGSEGV/SIGBUS): null pointer or memory corruption
   - SIGABRT:           assertion failure or deliberate abort
   - EXC_CRASH (SIGKILL): killed by OS — memory pressure, thermal, or watchdog
   - EXC_RESOURCE:     exceeded CPU/memory/file-descriptor limits

3. Jetsam / OOM kills:
   - Process killed because system was low on memory
   - Run mac-cpu-memory.sh to check memory pressure history

4. Kernel panics (.panic files):
   - GPU or USB driver crashes
   - Hardware issues (bad RAM, failing SSD, bad kext)
   - View full panic details in Console.app

5. Watchdog kills:
   - App failed to respond within deadline
   - Often I/O stalls or deadlocks

6. For live crash monitoring:
   Console.app → Crash Reports

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
