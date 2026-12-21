#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

usage() {
  cat <<EOF
mac-quick-health.sh

Fast macOS health snapshot across all domains.
No log show, no deep scan — completes in under 30 seconds.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder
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

  local disk_pct
  disk_pct=$(get_metric_int BOOT_DISK_PCT "$report_file")
  if [[ "$disk_pct" =~ ^[0-9]+$ ]]; then
    if (( disk_pct >= 95 )); then
      finding --suggest "investigate_disk(verbose=true)" CRIT disk "boot data volume is ${disk_pct}% full"
    elif (( disk_pct >= 85 )); then
      finding --suggest "investigate_disk(verbose=true)" WARN disk "boot data volume is ${disk_pct}% full"
    else
      finding INFO disk "boot data volume is ${disk_pct}% full"
    fi
  elif grep -q '^BOOT_DISK_PCT: unknown' "$report_file"; then
    finding --suggest "investigate_disk(verbose=true)" WARN disk "boot data volume usage could not be read"
  fi

  emit_memory_findings "$report_file" "investigate_cpu_memory(since=\"1h\")"

  if grep -q '^NETWORK_PING: UNREACHABLE' "$report_file"; then
    finding --suggest "investigate_network" WARN network "ICMP unreachable to 1.1.1.1 — general connectivity unconfirmed; run layered TCP/HTTPS checks"
  fi

  local crashes_found
  crashes_found=$(get_metric_int RECENT_CRASH_REPORTS_24H "$report_file")
  if [[ "$crashes_found" =~ ^[0-9]+$ ]] && (( crashes_found >= 5 )); then
    finding --suggest "investigate_crashes" WARN crashes "${crashes_found} recent crash report(s) in the last 24h"
  fi

  if grep -qE 'PreventUserIdleSystemSleep[[:space:]]+1' "$report_file"; then
    finding --suggest "investigate_sleep" WARN sleep "a process is actively preventing system sleep (see pmset assertions)"
  fi

  emit_thermal_findings "$report_file" "investigate_cpu_memory(since=\"1h\")"
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested next steps
============================================================

For deeper investigation, use the appropriate focused tool:

  mac-sleep-investigate.sh   -> Mac won't sleep / unexpected wakes
  mac-cpu-memory.sh          -> high CPU, memory pressure, slow performance
  mac-disk-health.sh         -> disk health, low space, Time Machine issues
  mac-storage.sh             -> what directories are filling the disk
  mac-network.sh             -> connectivity, DNS, or routing problems
  mac-wifi.sh                -> Wi-Fi signal strength, noise, and SNR
  mac-crashes.sh             -> app crashes, hangs, or system panics
  mac-battery.sh             -> battery health, cycle count, charging issues
  mac-startup-items.sh       -> startup agents, daemons, and code-signing
  mac-security.sh            -> FileVault, SIP, firewall, sharing services

EOF
}

check_findings_fixture
init_report "mac-quick-health" "macOS Quick Health Check"

run --timeout 15 "System uptime" uptime

run --timeout 15 "CPU / memory / network / disk summary" \
  /bin/bash -c "top -l 1 -s 0 | grep -E 'CPU usage:|PhysMem:|Networks:|Disks:'"

run --timeout 15 "Top 10 processes by CPU" \
  /bin/bash -c "ps -arcwwwxo 'pid %cpu %mem comm' 2>/dev/null | head -11"

# A figure counts only from a tool that exited 0 and printed it: the markers
# tell emit_memory_findings to ignore anything else.
# shellcheck disable=SC2016
run --timeout 15 "Memory pressure" \
  /bin/bash -c '
    rc=0
    out=$(memory_pressure 2>&1) || rc=$?
    printf "%s\n" "$out"
    if [[ $rc -ne 0 ]] || ! grep -qE "free percentage:[[:space:]]+[0-9]+%" <<< "$out"; then
      echo "MEMORY_FREE_PCT: unknown"
      echo "CHECK_STATE: unknown memory_pressure failed or printed no free percentage (exit $rc)"
    fi
  '

# shellcheck disable=SC2016
run --timeout 15 "Swap usage" \
  /bin/bash -c '
    rc=0
    out=$(sysctl vm.swapusage 2>&1) || rc=$?
    printf "%s\n" "$out"
    if [[ $rc -ne 0 ]] || ! grep -qE "used = [0-9]+([.][0-9]+)?M" <<< "$out"; then
      echo "SWAP_USED: unknown"
      echo "CHECK_STATE: unknown sysctl vm.swapusage failed or printed no used figure (exit $rc)"
    fi
  '

BOOT_VOL=$(boot_data_volume)
BOOT_PCT=$(boot_disk_pct)
run --timeout 15 "Disk free space" \
  /bin/bash -c "df -H '$BOOT_VOL'; echo 'BOOT_DISK_PCT: $BOOT_PCT'; if [ '$BOOT_PCT' = unknown ]; then echo 'CHECK_STATE: unknown boot data volume usage could not be read'; fi"

run --timeout 15 "Sleep blockers (pmset assertions)" pmset -g assertions

run --timeout 15 "Battery status" pmset -g batt

run --timeout 15 "Network connectivity (ping 1.1.1.1)" \
  /bin/bash -c "if ping -c 2 -W 3000 1.1.1.1 2>/dev/null; then echo 'NETWORK_PING: OK'; else echo 'NETWORK_PING: UNREACHABLE'; fi"

# Modern macOS writes .ips crash/panic files alongside legacy .crash/.panic;
# -mtime -1 scopes strictly to the last 24 hours.
# shellcheck disable=SC2016
run --timeout 15 "Recent crash reports (count, last 24h files)" \
  /bin/bash -c '
    u=$(find "$HOME/Library/Logs/DiagnosticReports" -maxdepth 1 -type f \( -name "*.ips" -o -name "*.crash" \) ! -name "JetsamEvent-*" ! -name "ExcUserFault_*" -mtime -1 2>/dev/null | wc -l | tr -d " ")
    s=$(find /Library/Logs/DiagnosticReports -maxdepth 1 -type f \( -name "*.panic" -o -name "*.crash" -o -name "Kernel-*.ips" -o -name "panic-*.ips" \) -mtime -1 2>/dev/null | wc -l | tr -d " ")
    total=$(( ${u:-0} + ${s:-0} ))
    echo "RECENT_CRASH_REPORTS_24H: $total"
  '

run --timeout 15 "Non-Apple launch services (count)" \
  /bin/bash -c "list=\$( $NON_APPLE_LAUNCHCTL_CMD ) || exit 1; count=\$(printf '%s\n' \"\$list\" | grep -c . || true); echo \"\$count third-party launch services loaded (running or not)\""

run --timeout 15 "Thermal state" /bin/bash -c "$THERMAL_STATE_CMD"

collect_jobs
finish_report
