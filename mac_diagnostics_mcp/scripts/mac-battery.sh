#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

usage() {
  cat <<EOF
mac-battery.sh

Check macOS battery health, cycle count, and charging state.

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

emit_findings() {
  local report_file="$1"

  if grep -q '^BATTERY_PRESENT: no' "$report_file"; then
    finding INFO battery "no battery detected — desktop Mac"
    return 0
  fi
  if grep -q '^BATTERY_PRESENT: unknown' "$report_file"; then
    finding WARN battery "battery presence could not be determined — ioreg returned an error"
    return 0
  fi

  local health_pct
  health_pct=$(get_metric_int MAX_CAPACITY_PCT "$report_file")
  if [[ "$health_pct" =~ ^[0-9]+$ ]]; then
    if (( health_pct < 80 )); then
      finding WARN battery "maximum capacity is ${health_pct}% of design — battery is worn"
    else
      finding INFO battery "maximum capacity is ${health_pct}% of design"
    fi
  fi

  local cycles
  cycles=$(get_metric_int CYCLE_COUNT "$report_file")
  if [[ "$cycles" =~ ^[0-9]+$ ]]; then
    if (( cycles > 800 )); then
      finding WARN battery "cycle count is ${cycles} — approaching the 1000-cycle design limit"
    else
      finding INFO battery "cycle count is ${cycles} (design limit ~1000)"
    fi
  fi

  local condition
  condition=$(get_metric_val BATTERY_CONDITION "$report_file")
  if [[ -n "$condition" && "$condition" != "Normal" && "$condition" != "unknown" ]]; then
    finding WARN battery "battery condition: ${condition}"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Battery health (system_profiler SPPowerDataType):
   - Condition: Normal / Service Recommended / Replace Soon / Replace Now
   - Cycle count: typical design rating is 1000 cycles on modern MacBooks
   - Maximum Capacity %: current full-charge capacity vs design capacity

2. Key ioreg fields:
   - AppleRawMaxCapacity / DesignCapacity (Apple Silicon) = raw mAh health
   - CycleCount: total full charge cycles (< 1000 is healthy)
   - Temperature: in hundredths of Celsius / Kelvin depending on platform
   - IsCharging / ExternalConnected: current adapter and charge state

3. Battery draining faster than expected:
   - Run mac-sleep-investigate.sh to check sleep blockers and dark wakes
   - Check Activity Monitor -> Energy tab for high 12h Power processes

4. Optimized Battery Charging:
   - macOS holds charge at 80% when plugged in regularly (normal behavior)

5. Power-management reset:
   - Apple Silicon: shut down completely, wait 30 seconds, then power back on
   - Intel Macs only: Shift+Control+Option+Power for 10s while shut down (SMC)

EOF
}

check_findings_fixture
init_report "mac-battery" "macOS Battery Health Diagnostic Report"

run "Current battery status" pmset -g batt

# Emit normalized BATTERY_* keys from ioreg + SPPowerDataType in one pass so
# desktop detection never self-matches echoed `$ command` headers and capacity
# percentages parse reliably across locales.
# shellcheck disable=SC2016
run --timeout 35 "Battery details and health (ioreg + system_profiler)" \
  /bin/bash -c '
    # ioreg exits 0 with no output when no battery matches (a desktop Mac);
    # a failed ioreg is not that answer.
    io_rc=0
    io=$(ioreg -rn AppleSmartBattery 2>/dev/null) || io_rc=$?
    if (( io_rc != 0 )); then
      echo "BATTERY_PRESENT: unknown"
      echo "CHECK_STATE: unknown battery presence could not be read (ioreg exited $io_rc)"
      exit 0
    fi
    if [[ -z "$io" ]]; then
      echo "BATTERY_PRESENT: no"
      exit 0
    fi
    echo "BATTERY_PRESENT: yes"
    cycles=$(echo "$io" | grep -oE "\"CycleCount\" = [0-9]+" | grep -oE "[0-9]+" | head -1 || true)
    echo "CYCLE_COUNT: ${cycles:-unknown}"

    sp=$(system_profiler SPPowerDataType 2>/dev/null || true)
    # Match optional whitespace / UTF-8 NBSP before %.
    pct=$(echo "$sp" | grep -E "Maximum Capacity:" | grep -oE "[0-9]+" | head -1 || true)
    if [[ -z "$pct" ]]; then
      nom=$(echo "$io" | grep -oE "\"NominalChargeCapacity\"[[:space:]]*=[[:space:]]*[0-9]+" | grep -oE "[0-9]+" | head -1 || true)
      des=$(echo "$io" | grep -oE "\"DesignCapacity\"[[:space:]]*=[[:space:]]*[0-9]+" | grep -oE "[0-9]+" | head -1 || true)
      if [[ "$nom" =~ ^[0-9]+$ && "$des" =~ ^[0-9]+$ ]] && (( des > 0 )); then
        pct=$(( nom * 100 / des ))
      fi
    fi
    echo "MAX_CAPACITY_PCT: ${pct:-unknown}"

    cond=$(echo "$sp" | awk -F": " "/Condition:/ {print \$2; exit}" || true)
    echo "BATTERY_CONDITION: ${cond:-unknown}"
    echo
    echo "--- ioreg AppleSmartBattery ---"
    echo "$io" | grep -Ei "CurrentCapacity|MaxCapacity|DesignCapacity|NominalChargeCapacity|CycleCount|IsCharging|ExternalConnected|Temperature|Voltage|Amperage|TimeRemaining|BatteryHealth|FullyCharged|AdapterDetails" | head -60 || true
    echo
    echo "--- system_profiler SPPowerDataType ---"
    echo "$sp" | head -120
  '

run "Thermal state" /bin/bash -c "$THERMAL_STATE_CMD"

run "Recent battery / charging events (pmset log)" \
  /bin/bash -c "pmset -g log | grep -Ei 'charge|battery|ac power|dc power|thermal|sleep|wake' | tail -100"

collect_jobs
finish_report
