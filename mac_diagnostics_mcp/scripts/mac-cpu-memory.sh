#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

SINCE="1h"
DEEP=0

usage() {
  cat <<EOF
mac-cpu-memory.sh

Investigate CPU pressure, memory pressure, and swap usage.

Usage:
  $0 [options]

Options:
  --since "1h"   How far back to check logs (default: 1h)
  --out PATH     Output folder
  --stdout       Print report to stdout when done (used by MCP server)
  --deep         Force expensive checks (log show) even without a trigger
  -h, --help     Show help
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

emit_findings() {
  local report_file="$1"

  local skipped_n
  skipped_n=$(grep -c '^SKIPPED: ' "$report_file" || true)
  if (( skipped_n > 0 )); then
    finding INFO memory "${skipped_n} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  emit_memory_findings "$report_file"
  emit_thermal_findings "$report_file"

  local top_line top_cpu top_proc
  top_line=$(grep -oE '^TOP_CPU_PROC: [0-9]+ .+' "$report_file" | head -1 || true)
  if [[ -n "$top_line" ]]; then
    top_cpu=$(echo "$top_line" | awk '{print $2}')
    top_proc=$(echo "$top_line" | cut -d' ' -f3-)
    if [[ "$top_cpu" =~ ^[0-9]+$ ]] && (( top_cpu >= 100 )); then
      finding WARN cpu "top process ${top_proc} is using ${top_cpu}% CPU"
    fi
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Memory pressure levels (memory_pressure output):
   - > 30% free: Normal — plenty of headroom
   - 10-30% free: Warning — memory is being actively compressed/managed
   - < 10% free: Critical — heavy swapping, degraded responsiveness
2. Swap (sysctl vm.swapusage):
   - Under ~1 GB is routine; multi-GB swap alongside low free % indicates pressure.
3. Thermal throttling:
   - Sustained high kernel_task CPU or CPU_Speed_Limit < 100% indicates thermal
     throttling.

EOF
}

check_findings_fixture
init_report "mac-cpu-memory" "macOS CPU / Memory Diagnostic Report" "Since: $SINCE"

set_log_time_args "$SINCE"

# Capture memory_pressure, swapusage, and the thermal state once in parallel so they
# drive the conditional-depth gate AND populate their report sections without
# running each command twice.
MEMP_RAW="$JOBS_DIR/mempressure.raw"
SWAP_RAW="$JOBS_DIR/swap.raw"
THERM_RAW="$JOBS_DIR/therm.raw"
( run_with_timeout 8 memory_pressure >"$MEMP_RAW" 2>&1 || true ) &
_p1=$!
( run_with_timeout 5 sysctl vm.swapusage >"$SWAP_RAW" 2>&1 || true ) &
_p2=$!
( run_with_timeout 8 /bin/bash -c "$THERMAL_STATE_CMD" >"$THERM_RAW" 2>&1 || true ) &
_p3=$!
wait "$_p1" "$_p2" "$_p3" 2>/dev/null || true

# shellcheck disable=SC2016
run "Hardware: CPU and memory" \
  /bin/bash -c 'sysctl -n hw.model; echo; sysctl hw.physicalcpu hw.logicalcpu; sysctl hw.memsize | awk "{printf \"Physical RAM: %.1f GB\n\", \$2/1073741824}"'

run "CPU usage snapshot (3 samples, top 20 processes)" \
  /bin/bash -c "top -l 3 -s 1 -o cpu -n 20 2>/dev/null | tail -80"

# shellcheck disable=SC2016
run "Top 20 processes by CPU right now" \
  /bin/bash -c '
    out=$(ps -arcwwwxo "pid %cpu %mem comm" 2>/dev/null | head -21 || true)
    echo "$out"
    top_row=$(echo "$out" | awk "NR==2 {pct=\$2; sub(/\\..*/, \"\", pct); \$1=\$2=\$3=\"\"; sub(/^ +/, \"\"); print pct, \$0}")
    [[ -n "$top_row" ]] && echo "TOP_CPU_PROC: $top_row"
  '

run "Top 20 processes by memory right now" \
  /bin/bash -c "ps -amcwwwxo 'pid %mem rss comm' 2>/dev/null | head -21"

append_job_section "Memory pressure status" "memory_pressure" "$MEMP_RAW"
run "Virtual memory statistics" vm_stat
append_job_section "Swap usage" "sysctl vm.swapusage" "$SWAP_RAW"

mem_free_now=$(grep -oE 'free percentage:[[:space:]]+[0-9]+%' "$MEMP_RAW" | grep -oE '[0-9]+' | head -1 || true)
swap_now=$(grep -oE 'used = [0-9]+([.,][0-9]+)?M' "$SWAP_RAW" | head -1 | grep -oE '[0-9]+' | head -1 || true)
cpu_limit_now=$(grep -oE 'CPU_Speed_Limit[[:space:]]*=[[:space:]]*[0-9]+' "$THERM_RAW" | grep -oE '[0-9]+$' | head -1 || true)
therm_now=$(grep -oE '^THERMAL_PRESSURE: [a-z]+' "$THERM_RAW" | awk '{print $2}' | head -1 || true)
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
[[ "$mem_free_now" =~ ^[0-9]+$ ]] && (( mem_free_now < 30 )) && RUN_LOG_SHOW=1
[[ "$swap_now" =~ ^[0-9]+$ ]] && (( swap_now > 1024 )) && RUN_LOG_SHOW=1
[[ "$cpu_limit_now" =~ ^[0-9]+$ ]] && (( cpu_limit_now < 100 )) && RUN_LOG_SHOW=1
case "${therm_now:-}" in heavy|trapping|sleeping) RUN_LOG_SHOW=1 ;; esac
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (mem_free_now=${mem_free_now:-?} swap_now=${swap_now:-?} cpu_limit_now=${cpu_limit_now:-?} therm_now=${therm_now:-?} deep=$DEEP)" >&2

if (( RUN_LOG_SHOW )); then
  run --timeout 35 "Memory pressure events (unified log)" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "memory pressure" OR eventMessage CONTAINS[c] "compressor" OR eventMessage CONTAINS[c] "jetsam" OR eventMessage CONTAINS[c] "swap"'

  run --timeout 35 "CPU throttle / thermal events (unified log)" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "thermald" OR eventMessage CONTAINS[c] "thermal pressure" OR eventMessage CONTAINS[c] "CPU throttl"'
else
  skip_check "Memory pressure events (unified log)"
  skip_check "CPU throttle / thermal events (unified log)"
fi

append_job_section "Thermal state (pmset)" "pmset -g therm; notifyutil -g com.apple.system.thermalpressurelevel" "$THERM_RAW"

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
