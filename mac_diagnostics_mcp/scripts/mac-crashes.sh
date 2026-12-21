#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

SINCE="24h"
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

since_epoch() {
  local s
  s=$(normalize_timestamp "$1")
  if [[ "$s" =~ ^([0-9]+)([smhd])$ ]]; then
    local n="${BASH_REMATCH[1]}" unit="${BASH_REMATCH[2]}"
    local secs="$n"
    [[ "$unit" == "m" ]] && secs=$((n * 60))
    [[ "$unit" == "h" ]] && secs=$((n * 3600))
    [[ "$unit" == "d" ]] && secs=$((n * 86400))
    echo $(( $(date +%s) - secs ))
  elif [[ "$s" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2} ]]; then
    date -j -f "%Y-%m-%d %H:%M:%S" "$s" "+%s" 2>/dev/null \
      || date -j -f "%Y-%m-%d %H:%M" "$s" "+%s" 2>/dev/null \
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
  local crash_total=0 panic_total=0 older_panics=0 oom_total=0 fault_total=0 all_disk_artifacts=0

  local dir f base name mtime event_line
  for dir in "${dirs[@]}"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r f; do
      base=$(basename "$f")
      case "$base" in
        *.ips|*.crash|*.panic) all_disk_artifacts=$((all_disk_artifacts + 1)) ;;
      esac
      mtime=$(stat -f %m "$f" 2>/dev/null || echo 0)
      if (( cutoff > 0 && mtime < cutoff )); then
        case "$base" in
          Kernel-*.ips|panic-*.ips|*.panic) older_panics=$((older_panics + 1)) ;;
        esac
        continue
      fi
      case "$base" in
        # Non-fatal guard / resource faults: the process kept running.
        ExcUserFault_*) fault_total=$((fault_total + 1)) ;;
        JetsamEvent-*.ips) oom_total=$((oom_total + 1)) ;;
        # Apple Silicon (Monterey+) writes panic-full-*.ips / panic-base-*.ips.
        Kernel-*.ips|panic-*.ips|*.panic) panic_total=$((panic_total + 1)) ;;
        *.ips)
          name="${base%-????-??-??-??????*.ips}"
          echo "$name" >> "$names"; crash_total=$((crash_total + 1)) ;;
        *.crash)
          name="${base%_????-??-??-??????_*.crash}"
          name="${name%-????-??-??-??????.crash}"
          echo "$name" >> "$names"; crash_total=$((crash_total + 1)) ;;
        *_????-??-??-??????_*.diag)
          # Microstackshot .diag files also cover CPU-usage and disk-write
          # resource reports; only "Event: hang" is a hang.
          event_line=$(grep -m1 -E '^Event:' "$f" 2>/dev/null || true)
          if [[ "$event_line" =~ ^Event:[[:space:]]+hang ]]; then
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
  echo "DISK_ARTIFACTS_TOTAL: $all_disk_artifacts"
  echo "APP_CRASH_TOTAL: $crash_total"
  sort "$names" | uniq -c | sort -rn | awk 'NR <= 10 && NF >= 2 { n=$1; $1=""; sub(/^ +/, ""); print "APP_CRASH: " $0 " count=" n }'
  echo "PANIC_WINDOW_COUNT: $panic_total"
  echo "OLDER_PANICS_ON_DISK: $older_panics"
  echo "OOM_EVENTS: $oom_total"
  echo "NONFATAL_FAULTS: $fault_total"
  echo "HANG_TOTAL: $(wc -l < "$hangs" | tr -d ' ')"
  sort "$hangs" | uniq -c | sort -rn | awk 'NR <= 10 && NF >= 2 { n=$1; $1=""; sub(/^ +/, ""); print "HANG: " $0 " count=" n }'
}

emit_findings() {
  local report_file="$1"

  local skipped_n
  skipped_n=$(grep -c '^SKIPPED: ' "$report_file" || true)
  if (( skipped_n > 0 )); then
    finding INFO crashes "${skipped_n} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  if grep -q '^WINDOW_VALID: 0' "$report_file"; then
    finding INFO crashes "could not parse window '$SINCE' — trend counts cover all reports on disk"
  fi

  local app_total line n app pwin older_p oom htotal
  app_total=$(get_metric_int APP_CRASH_TOTAL "$report_file")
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
  done < <(grep '^APP_CRASH: ' "$report_file" || true)

  pwin=$(get_metric_int PANIC_WINDOW_COUNT "$report_file")
  older_p=$(get_metric_int OLDER_PANICS_ON_DISK "$report_file")
  if [[ "$pwin" =~ ^[0-9]+$ ]] && (( pwin > 0 )); then
    finding CRIT crashes "${pwin} kernel panic report(s) in the last ${SINCE}"
  elif [[ "$older_p" =~ ^[0-9]+$ ]] && (( older_p > 0 )); then
    finding INFO crashes "${older_p} older kernel panic report(s) on disk, none in the last ${SINCE}"
  fi

  oom=$(get_metric_int OOM_EVENTS "$report_file")
  if [[ "$oom" =~ ^[0-9]+$ ]] && (( oom > 0 )); then
    finding --suggest "investigate_cpu_memory(since=\"1h\")" WARN memory "${oom} memory-pressure kill report(s) (JetsamEvent files) in the last ${SINCE}"
  fi

  htotal=$(get_metric_int HANG_TOTAL "$report_file")
  if [[ "$htotal" =~ ^[0-9]+$ ]] && (( htotal > 0 )); then
    finding INFO crashes "${htotal} app hang report(s) (Microstackshots) in the last ${SINCE}"
    while IFS= read -r line; do
      n="${line##* count=}"
      app="${line#HANG: }"; app="${app% count=*}"
      if [[ "$n" =~ ^[0-9]+$ ]] && (( n >= 3 )); then
        finding WARN crashes "${app} hung ${n} times in the last ${SINCE} — repeated hangs"
      fi
    done < <(grep '^HANG: ' "$report_file" || true)
  fi

  local faults
  faults=$(get_metric_int NONFATAL_FAULTS "$report_file")
  if [[ "$faults" =~ ^[0-9]+$ ]] && (( faults > 0 )); then
    finding INFO crashes "${faults} non-fatal fault report(s) (ExcUserFault) in the last ${SINCE} — not counted as crashes"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Repeat crashes (>=3 in window) point to an app bug or corrupt app state;
   crashes spread across unrelated apps point to system/hardware pressure.
2. JetsamEvent-*.ips files are memory-pressure kills — follow up with
   mac-cpu-memory.sh.
3. Kernel panics (Kernel-*.ips / *.panic) inside the window warrant checking
   connected Thunderbolt/USB peripherals and pending macOS updates.

EOF
}

check_findings_fixture
init_report "mac-crashes" "macOS Crash / Panic Diagnostic Report" "Since: $SINCE"

set_log_time_args "$SINCE"

# shellcheck disable=SC2016
run "Recent user app crash reports (file listing)" \
  /bin/bash -c 'out=$(find "$HOME/Library/Logs/DiagnosticReports" -maxdepth 1 -type f \( -name "*.crash" -o -name "*.ips" \) -exec stat -f "%m %N" {} + 2>/dev/null | sort -rn | awk "NR <= 20 { sub(/^[0-9]+ /, \"\"); print }"); echo "${out:-None found}"'

# shellcheck disable=SC2016
run "Recent system crash/panic reports" \
  /bin/bash -c 'out=$(find /Library/Logs/DiagnosticReports -maxdepth 1 -type f \( -name "*.panic" -o -name "*.crash" -o -name "Kernel-*.ips" -o -name "panic-*.ips" \) -exec stat -f "%m %N" {} + 2>/dev/null | sort -rn | awk "NR <= 20 { sub(/^[0-9]+ /, \"\"); print }"); echo "${out:-None or no access}"'

# shellcheck disable=SC2016
run "Most recent user crash reports (first 40 lines each)" \
  /bin/bash -c 'files=$(find "$HOME/Library/Logs/DiagnosticReports" -maxdepth 1 -type f \( -name "*.crash" -o -name "*.ips" \) ! -name "ExcUserFault_*" ! -name "JetsamEvent-*" -exec stat -f "%m %N" {} + 2>/dev/null | sort -rn | awk "NR <= 3 { sub(/^[0-9]+ /, \"\"); print }"); if [[ -z "$files" ]]; then echo "No recent crashes"; else while IFS= read -r f; do echo "--- $f ---"; head -40 "$f" | cut -c1-500; echo; done <<< "$files"; fi'

CUTOFF=$(since_epoch "$SINCE")
TREND_OUT="$JOBS_DIR/trend.out"
trend_scan "$CUTOFF" > "$TREND_OUT"
{
  section "Crash and hang trends (window: $SINCE)"
  cat "$TREND_OUT"
} >> "$REPORT"

# Gate on reports INSIDE the window: DISK_ARTIFACTS_TOTAL counts every report
# ever written (Retired included), which is non-zero on practically every Mac.
trend_n() {
  local v
  v=$(grep -oE "^$1: [0-9]+" "$TREND_OUT" | grep -oE '[0-9]+$' | head -1 || true)
  echo "${v:-0}"
}
in_window=$(( $(trend_n APP_CRASH_TOTAL) + $(trend_n PANIC_WINDOW_COUNT) + $(trend_n OOM_EVENTS) + $(trend_n HANG_TOTAL) ))
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
(( in_window > 0 )) && RUN_LOG_SHOW=1
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (in_window=$in_window deep=$DEEP)" >&2

if (( RUN_LOG_SHOW )); then
  run --timeout 35 "Crash / exception events from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "crashed" OR eventMessage CONTAINS[c] "Exception Type" OR eventMessage CONTAINS[c] "SIGABRT" OR eventMessage CONTAINS[c] "SIGSEGV"'

  run --timeout 35 "ReportCrash activity" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "ReportCrash"'

  run --timeout 35 "Out-of-memory kills (jetsam / OOM)" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "jetsam" OR eventMessage CONTAINS[c] "killed" OR process == "jetsam"'

  run --timeout 35 "Kernel panics from unified log" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "kernel" AND eventMessage CONTAINS[c] "panic"'

  run --timeout 35 "Watchdog kills" \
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
finish_report
