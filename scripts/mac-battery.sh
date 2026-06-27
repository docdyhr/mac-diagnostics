#!/usr/bin/env bash
set -euo pipefail

STDOUT_MODE=0
OUTDIR="$HOME/Desktop/mac-battery-$(date +%Y%m%d-%H%M%S)"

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

[[ "$STDOUT_MODE" -eq 1 ]] && cat "$REPORT"
echo "Done."
echo "Report saved to:"
echo "$REPORT"
