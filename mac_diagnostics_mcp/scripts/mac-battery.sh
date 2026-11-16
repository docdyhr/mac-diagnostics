#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-battery.sh

Check macOS battery health, cycle count, and charging state (MacBook only).

Usage:
  $0 [options]

Options:
  --out PATH     Output folder (default: timestamped on Desktop)
  --stdout       Print report to stdout when done (used by MCP server)
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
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
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-battery.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-battery-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently instead of sequentially so total wall time
# is bounded by the slowest single command rather than their sum — a
# sequential run of several ~45s-bounded checks can exceed the MCP
# client's ~240s call timeout.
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
  echo "macOS Battery Health Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "Current battery status" pmset -g batt

run "Battery details (ioreg)" \
  bash -c "ioreg -rn AppleSmartBattery | grep -Ei 'CurrentCapacity|MaxCapacity|DesignCapacity|CycleCount|IsCharging|ExternalConnected|Temperature|Voltage|Amperage|TimeRemaining|BatteryHealth|FullyCharged|AdapterDetails'"

run "Power source info (system_profiler)" \
  system_profiler SPPowerDataType

run "Thermal state" \
  pmset -g thermlog

run "Recent battery / charging events (pmset log)" \
  bash -c "pmset -g log | grep -Ei 'charge|battery|ac power|dc power|thermal|sleep|wake' | tail -100"

collect_jobs

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if ! grep -q "AppleSmartBattery" "$REPORT"; then
    finding INFO battery "no battery detected — desktop Mac"
  else
    health_pct=$(grep -oE 'Maximum Capacity: [0-9]+%' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
    if [[ -n "$health_pct" ]]; then
      if (( health_pct < 80 )); then
        finding WARN battery "maximum capacity is ${health_pct}% of design — battery is worn"
      else
        finding INFO battery "maximum capacity is ${health_pct}% of design"
      fi
    fi

    cycles=$(grep -oE '"CycleCount" = [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
    if [[ -n "$cycles" ]]; then
      if (( cycles > 800 )); then
        finding WARN battery "cycle count is ${cycles} — approaching the 1000-cycle design limit"
      else
        finding INFO battery "cycle count is ${cycles} (design limit ~1000)"
      fi
    fi

    condition=$(grep -oE 'Condition: .*' "$REPORT" | head -1 | sed 's/Condition: //' || true)
    if [[ -n "$condition" && "$condition" != "Normal" ]]; then
      finding WARN battery "battery condition: ${condition}"
    fi
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. Battery health (system_profiler SPPowerDataType):
   - Condition: Normal / Service Recommended / Replace Soon / Replace Now
   - Cycle count: typical max 1000 cycles on M-series MacBooks
   - Maximum Capacity %: current vs design capacity

2. Key ioreg fields:
   - MaxCapacity / DesignCapacity × 100 = approximate health %
   - CycleCount: total full charge cycles (< 1000 is healthy)
   - Temperature: in hundredths of Celsius (30000 = 30°C)
   - IsCharging: 1 = currently charging
   - ExternalConnected: 1 = adapter plugged in

3. Battery draining faster than expected:
   - Check pmset -g assertions for sleep blockers
   - Run mac-sleep-investigate.sh to check unexpected wakes
   - Check Activity Monitor → Energy tab for high-drain processes

4. Optimized Battery Charging:
   - macOS learns charging patterns and holds at 80% when possible
   - Disable in System Settings → Battery → Battery Health

5. For detailed real-time power monitoring:
   sudo powermetrics --samplers smc,battery -n 1

6. If battery not detected or behaving strangely:
   - SMC reset: shut down → hold Shift+Control+Option+Power for 10s
   - PRAM/NVRAM reset: hold Cmd+Option+P+R at boot

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
