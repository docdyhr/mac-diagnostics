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

# --- crash / hang trend scan ----------------------------------------------
# File-artifact trends in the --since window: per-app crash counts, kernel
# panics, memory-pressure kills, and app hang reports. Modern macOS writes
# .ips (JSON) crash reports, JetsamEvent-*.ips kill reports, and
# Microstackshots .diag hang reports — a legacy *.crash-only glob sees
# nothing on current systems. All parsing is filename + mtime based
# (bash 3.2-safe: no associative arrays); the only content read is a
# 15-line header peek to classify .diag files. The findings block parses
# only the normalized KEY: lines emitted here.

# Convert --since to an epoch cutoff: Nm/Nh/Nd relative or an absolute
# "YYYY-MM-DD[ HH:MM]". Prints 0 when the value cannot be parsed.
since_epoch() {
  local s="$1"
  if [[ "$s" =~ ^([0-9]+)([mhd])$ ]]; then
    local n="${BASH_REMATCH[1]}" unit="${BASH_REMATCH[2]}"
    local secs=$((n * 60))
    [[ "$unit" == "h" ]] && secs=$((n * 3600))
    [[ "$unit" == "d" ]] && secs=$((n * 86400))
    echo $(( $(date +%s) - secs ))
  elif [[ "$s" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2} ]]; then
    date -j -f "%Y-%m-%d %H:%M" "$s" "+%s" 2>/dev/null \
      || date -j -f "%Y-%m-%d" "$s" "+%s" 2>/dev/null \
      || echo 0
  else
    echo 0
  fi
}

trend_scan() {
  local cutoff="$1"
  local dirs=(
    "$HOME/Library/Logs/DiagnosticReports"
    "$HOME/Library/Logs/DiagnosticReports/Retired"
    "/Library/Logs/DiagnosticReports"
    "/Library/Logs/DiagnosticReports/Retired"
  )
  local names="$JOBS_DIR/trend-names.txt"
  local hangs="$JOBS_DIR/trend-hangs.txt"
  : > "$names"; : > "$hangs"
  local crash_total=0 panic_total=0 oom_total=0

  local dir f base name mtime
  for dir in "${dirs[@]}"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r f; do
      mtime=$(stat -f %m "$f" 2>/dev/null || echo 0)
      (( cutoff > 0 && mtime < cutoff )) && continue
      base=$(basename "$f")
      # ExcUserFault_Foo-*.ips is Foo killed on a resource limit — count it
      # under the process name so faults and plain crashes merge into one
      # repeat-offender signal.
      base="${base#ExcUserFault_}"
      case "$base" in
        JetsamEvent-*.ips) oom_total=$((oom_total + 1)) ;;
        Kernel-*.ips|*.panic) panic_total=$((panic_total + 1)) ;;
        *.ips)
          name="${base%-????-??-??-??????.ips}"
          echo "$name" >> "$names"; crash_total=$((crash_total + 1)) ;;
        *.crash)
          name="${base%_????-??-??-??????_*.crash}"
          name="${name%-????-??-??-??????.crash}"
          echo "$name" >> "$names"; crash_total=$((crash_total + 1)) ;;
        *_????-??-??-??????_*.diag)
          # Only Microstackshots reports are app hangs; the rest (SFA-*,
          # DiagnosticRequest, trial trackers) is system noise.
          if head -15 "$f" 2>/dev/null | grep -q Microstackshots; then
            name="${base%_????-??-??-??????_*.diag}"
            echo "$name" >> "$hangs"
          fi ;;
      esac
    done < <(find "$dir" -maxdepth 1 -type f \
      \( -name '*.ips' -o -name '*.crash' -o -name '*.panic' -o -name '*.diag' \) \
      2>/dev/null)
  done

  echo "WINDOW_SINCE: $SINCE"
  if (( cutoff > 0 )); then echo "WINDOW_VALID: 1"; else echo "WINDOW_VALID: 0"; fi
  echo "APP_CRASH_TOTAL: $crash_total"
  sort "$names" | uniq -c | sort -rn | head -10 | while read -r n app; do
    [[ -n "$app" ]] && echo "APP_CRASH: $app count=$n"
  done
  echo "PANIC_WINDOW_COUNT: $panic_total"
  # Named OOM_EVENTS so the log-grep OOM finding (which matches the literal
  # word "jetsam") does not self-trigger on this line.
  echo "OOM_EVENTS: $oom_total"
  echo "HANG_TOTAL: $(wc -l < "$hangs" | tr -d ' ')"
  sort "$hangs" | uniq -c | sort -rn | head -10 | while read -r n app; do
    [[ -n "$app" ]] && echo "HANG: $app count=$n"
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
  bash -c "find ~/Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.crash' -o -name '*.ips' \) -print 2>/dev/null | sort -r | head -20 || echo 'None found'"

run "Recent system crash/panic reports" \
  bash -c "find /Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.panic' -o -name '*.crash' -o -name 'Kernel-*.ips' \) -print 2>/dev/null | sort -r | head -20 || echo 'None or no access'"

# .ips payloads are single-line JSON blobs that can run to megabytes, so
# cap the excerpt width per line as well as the line count.
run "Most recent user crash reports (first 40 lines each)" \
  bash -c "find ~/Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.crash' -o -name '*.ips' \) -print 2>/dev/null | sort -r | head -3 | while read f; do echo \"--- \$f ---\"; head -40 \"\$f\" | cut -c1-500; echo; done || echo 'No recent crashes'"

# Conditional depth: the five `log show` checks are the expensive part of
# this script (~35s budget each). Run them only when crash/panic artifacts
# exist on disk or --deep was passed; otherwise record them as SKIPPED in the
# report so the gap is visible and can be forced open.
# Gate probes run inline, so each is bounded by `timeout` — an unbounded
# probe can hang (observed: pmset -g thermlog under a restricted session).
user_crash_count=$(timeout 10 find ~/Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.crash' -o -name '*.ips' \) 2>/dev/null | wc -l | tr -d ' ')
sys_crash_count=$(timeout 10 find /Library/Logs/DiagnosticReports -maxdepth 1 \( -name '*.panic' -o -name '*.crash' -o -name '*.ips' \) -print 2>/dev/null | wc -l | tr -d ' ')
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
(( user_crash_count > 0 )) && RUN_LOG_SHOW=1
(( sys_crash_count > 0 )) && RUN_LOG_SHOW=1
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (user_crashes=$user_crash_count sys_crashes=$sys_crash_count deep=$DEEP)" >&2

# File-artifact trend scan. Cheap (name/mtime parsing plus 15-line header
# peeks on .diag candidates), so it always runs — gate or no gate — and it
# runs while the listing jobs above are still in flight.
CUTOFF=$(since_epoch "$SINCE")
{
  section "Crash and hang trends (window: $SINCE)"
  trend_scan "$CUTOFF"
} >> "$REPORT"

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

# Machine-readable findings for agent consumers. The trend findings parse
# only the normalized KEY: lines from the trend section, never the prose.
FINDINGS=$(
  section "Machine-readable findings"

  if ((${#SKIPPED_CHECKS[@]} > 0)); then
    finding INFO crashes "${#SKIPPED_CHECKS[@]} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  if grep -q '^WINDOW_VALID: 0' "$REPORT"; then
    finding INFO crashes "could not parse window '$SINCE' — trend counts cover all reports on disk"
  fi

  app_total=$(grep -oE '^APP_CRASH_TOTAL: [0-9]+' "$REPORT" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$app_total" =~ ^[0-9]+$ ]]; then
    if (( app_total == 0 )); then
      finding INFO crashes "no app crash reports in the last $SINCE"
    else
      finding INFO crashes "${app_total} app crash report(s) in the last $SINCE"
    fi
  fi
  while IFS= read -r line; do
    n="${line##* count=}"
    app="${line#APP_CRASH: }"; app="${app% count=*}"
    if [[ "$n" =~ ^[0-9]+$ ]] && (( n >= 3 )); then
      finding WARN crashes "${app} crashed ${n} times in the last ${SINCE} — repeat offender"
    fi
  done < <(grep '^APP_CRASH: ' "$REPORT" || true)

  # Panics are CRIT only inside the window; an old .panic still on disk is
  # context, not an active emergency.
  pwin=$(grep -oE '^PANIC_WINDOW_COUNT: [0-9]+' "$REPORT" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$pwin" =~ ^[0-9]+$ ]] && (( pwin > 0 )); then
    finding CRIT crashes "${pwin} kernel panic report(s) in the last ${SINCE}"
  else
    panics=$(find /Library/Logs/DiagnosticReports -maxdepth 1 -name '*.panic' 2>/dev/null | wc -l | tr -d ' ')
    if (( panics > 0 )); then
      finding INFO crashes "${panics} older kernel panic report(s) on disk, none in the last ${SINCE}"
    fi
  fi

  oom=$(grep -oE '^OOM_EVENTS: [0-9]+' "$REPORT" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$oom" =~ ^[0-9]+$ ]] && (( oom > 0 )); then
    finding --suggest "investigate_cpu_memory(since=1h)" WARN memory "${oom} memory-pressure kill report(s) (JetsamEvent files) in the last ${SINCE}"
  fi

  htotal=$(grep -oE '^HANG_TOTAL: [0-9]+' "$REPORT" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$htotal" =~ ^[0-9]+$ ]] && (( htotal > 0 )); then
    finding INFO crashes "${htotal} app hang report(s) (Microstackshots) in the last ${SINCE}"
    while IFS= read -r line; do
      n="${line##* count=}"
      app="${line#HANG: }"; app="${app% count=*}"
      if [[ "$n" =~ ^[0-9]+$ ]] && (( n >= 3 )); then
        finding WARN crashes "${app} hung ${n} times in the last ${SINCE} — repeated hangs"
      fi
    done < <(grep '^HANG: ' "$REPORT" || true)
  fi

  # Log-only OOM evidence — fires only when no JetsamEvent files were
  # found above, so the two OOM findings never double-report one cause.
  # Excludes SKIPPED lines: their check titles contain "jetsam"/"out of
  # memory" and would otherwise self-trigger this finding.
  if [[ "${oom:-0}" == "0" ]] && grep -iE 'jetsam|out of memory' "$REPORT" | grep -qv '^SKIPPED:'; then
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
   - JetsamEvent-*.ips files are the on-disk evidence — one per kill
   - Run mac-cpu-memory.sh to check memory pressure history

4. Kernel panics (.panic files):
   - GPU or USB driver crashes
   - Hardware issues (bad RAM, failing SSD, bad kext)
   - View full panic details in Console.app

5. Watchdog kills:
   - App failed to respond within deadline
   - Often I/O stalls or deadlocks

6. Trends (the --since window):
   - One app crashing repeatedly → suspect that app (update or reinstall)
   - Crashes spread across many apps → suspect the system (RAM, SSD, OS)
   - .diag Microstackshots reports are hangs (an unresponsive app being
     sampled), not crashes — repeated hangs deserve the same scrutiny

7. For live crash monitoring:
   Console.app → Crash Reports

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
