#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
SINCE="1h"
OUTDIR=""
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

Examples:
  $0 --since 2h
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
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-cpu-memory.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-cpu-memory-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently instead of sequentially — `log show` calls
# at up to 45s each add up quickly if run one after another, which blows
# past the MCP client's ~240s call timeout. Running them in parallel
# bounds total wall time to the slowest single command.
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
  echo "macOS CPU / Memory Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo "Since: $SINCE"
  echo
  sw_vers
} > "$REPORT"

LOG_TIME_ARGS=(--last "$SINCE")

run "Hardware: CPU and memory" \
  bash -c "sysctl -n hw.model; echo; sysctl hw.physicalcpu hw.logicalcpu; sysctl hw.memsize | awk '{printf \"Physical RAM: %.1f GB\n\", \$2/1073741824}'"

run "CPU usage snapshot (3 samples, top 20 processes)" \
  bash -c "top -l 3 -s 1 -o cpu -n 20 2>/dev/null | tail -80"

run "Top 20 processes by CPU right now" \
  bash -c "ps -arcwwwxo 'pid %cpu %mem command' 2>/dev/null | head -21"

run "Top 20 processes by memory right now" \
  bash -c "ps -arcwwwxo 'pid %mem rss command' 2>/dev/null | sort -rk2 | head -21"

run "Memory pressure status" \
  memory_pressure

run "Virtual memory statistics" \
  vm_stat

run "Swap usage" \
  sysctl vm.swapusage

# Conditional depth: the two `log show` checks are the expensive part of
# this script (~35s budget each). Run them only when a cheap signal suggests
# memory pressure / throttling, or --deep was passed; otherwise record them
# as SKIPPED in the report so the gap is visible and can be forced open.
# Gate probes run inline, so each is bounded by `timeout` — an unbounded
# probe can hang (observed: pmset -g thermlog under a restricted session).
mem_free_now=$(timeout 5 memory_pressure 2>/dev/null | grep -oE 'free percentage: +[0-9]+%' | grep -oE '[0-9]+' || true)
swap_now=$(timeout 5 sysctl -n vm.swapusage 2>/dev/null | awk -F'used = ' '{print $2}' | awk '{print $1}' | tr -d 'M' | cut -d. -f1)
cpu_limit_now=$(timeout 5 pmset -g thermlog 2>/dev/null | grep -oE 'CPU_Speed_Limit[[:space:]]*=[[:space:]]*[0-9]+' | grep -oE '[0-9]+$' | head -1 || true)
RUN_LOG_SHOW=0
(( DEEP )) && RUN_LOG_SHOW=1
[[ "$mem_free_now" =~ ^[0-9]+$ ]] && (( mem_free_now < 30 )) && RUN_LOG_SHOW=1
[[ "$swap_now" =~ ^[0-9]+$ ]] && (( swap_now > 1024 )) && RUN_LOG_SHOW=1
[[ "$cpu_limit_now" =~ ^[0-9]+$ ]] && (( cpu_limit_now < 100 )) && RUN_LOG_SHOW=1
echo "log-show gate: RUN_LOG_SHOW=$RUN_LOG_SHOW (mem_free_now=${mem_free_now:-?} swap_now=${swap_now:-?} cpu_limit_now=${cpu_limit_now:-?} deep=$DEEP)" >&2

if (( RUN_LOG_SHOW )); then
  run "Memory pressure events (unified log)" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'eventMessage CONTAINS[c] "memory pressure" OR eventMessage CONTAINS[c] "compressor" OR eventMessage CONTAINS[c] "jetsam" OR eventMessage CONTAINS[c] "swap"'

  run "CPU throttle / thermal events (unified log)" \
    log show "${LOG_TIME_ARGS[@]}" --style syslog \
    --predicate 'process == "thermald" OR eventMessage CONTAINS[c] "thermal pressure" OR eventMessage CONTAINS[c] "CPU throttl"'
else
  skip_check "Memory pressure events (unified log)"
  skip_check "CPU throttle / thermal events (unified log)"
fi

run "Thermal state (pmset)" \
  pmset -g thermlog

collect_jobs

print_skipped_checks >> "$REPORT"

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if ((${#SKIPPED_CHECKS[@]} > 0)); then
    finding INFO memory "${#SKIPPED_CHECKS[@]} expensive unified-log check(s) skipped — no trigger; re-run with deep=true to force"
  fi

  mem_free_pct=$(grep -oE 'free percentage: +[0-9]+%' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ -n "$mem_free_pct" ]]; then
    if (( mem_free_pct < 10 )); then
      finding CRIT memory "system-wide memory free is ${mem_free_pct}% — severe memory pressure"
    elif (( mem_free_pct < 30 )); then
      finding WARN memory "system-wide memory free is ${mem_free_pct}%"
    else
      finding INFO memory "system-wide memory free is ${mem_free_pct}%"
    fi
  fi

  swap_used=$(grep -oE 'used = [0-9.]+M' "$REPORT" | grep -oE '[0-9.]+' | head -1 | cut -d. -f1 || true)
  if [[ "$swap_used" =~ ^[0-9]+$ ]] && (( swap_used > 1024 )); then
    finding WARN memory "swap in use: ${swap_used} MB"
  fi

  cpu_limit=$(grep -oE 'CPU_Speed_Limit[[:space:]]*=[[:space:]]*[0-9]+' "$REPORT" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$cpu_limit" =~ ^[0-9]+$ ]] && (( cpu_limit < 100 )); then
    finding WARN thermal "CPU speed limited to ${cpu_limit}% — thermal throttling in effect"
  fi

  top_cpu=$(ps -arcwwwxo '%cpu command' 2>/dev/null | awk 'NR==2 {print $1}' | cut -d. -f1)
  top_proc=$(ps -arcwwwxo 'command' 2>/dev/null | awk 'NR==2 {print $1}')
  if [[ "$top_cpu" =~ ^[0-9]+$ ]] && (( top_cpu >= 100 )); then
    finding WARN cpu "top process ${top_proc} is using ${top_cpu}% CPU"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. Memory pressure levels (memory_pressure output):
   - System-wide memory free percentage:
     > 30%  Normal — plenty of headroom
     10-30% Warning — memory is being actively managed
     < 10%  Critical — aggressive swapping, performance degraded

2. vm_stat key fields:
   - "Pages free"              → immediately available RAM
   - "Pages occupied by compressor" → compressed RAM (normal, saves memory)
   - "Pageouts"                → data written to disk swap — high = pressure
   - "Pages swapped out"       → total swap writes

3. Swap (sysctl vm.swapusage):
   - A few hundred MB is normal
   - Several GB = significant memory pressure
   - Check Activity Monitor → Memory tab for "Memory Used" breakdown

4. CPU throttling:
   - Sustained high "kernel_task" CPU = macOS throttling other processes
   - Check pmset -g thermlog for thermal alerts
   - Sustained high fan speed → check mac-thermal-investigate (if available)

5. Common memory hogs:
   - Browsers (Chrome, Firefox) — each tab uses RAM
   - LM Studio / Ollama / local AI servers
   - Virtual machines (Parallels, UTM, VMware)
   - Docker Desktop
   - Xcode + simulators

6. Quick fix: to force a memory pressure reduction:
   sudo purge   (clears disk cache — not harmful, temporary)

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
