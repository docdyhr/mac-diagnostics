#!/usr/bin/env bash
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
  disk_pct=$(grep -oE '^BOOT_DISK_PCT: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$disk_pct" =~ ^[0-9]+$ ]]; then
    if (( disk_pct >= 95 )); then
      finding --suggest "investigate_disk(verbose=true)" CRIT disk "boot volume / is ${disk_pct}% full"
    elif (( disk_pct >= 85 )); then
      finding --suggest "investigate_disk(verbose=true)" WARN disk "boot volume / is ${disk_pct}% full"
    else
      finding INFO disk "boot volume / is ${disk_pct}% full"
    fi
  fi

  local mem_free_pct
  mem_free_pct=$(grep -oE 'free percentage:[[:space:]]+[0-9]+%' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$mem_free_pct" =~ ^[0-9]+$ ]]; then
    if (( mem_free_pct < 10 )); then
      finding --suggest "investigate_cpu_memory(since=1h)" CRIT memory "system-wide memory free is ${mem_free_pct}% — severe memory pressure"
    elif (( mem_free_pct < 30 )); then
      finding --suggest "investigate_cpu_memory(since=1h)" WARN memory "system-wide memory free is ${mem_free_pct}%"
    else
      finding INFO memory "system-wide memory free is ${mem_free_pct}%"
    fi
  fi

  local swap_used
  swap_used=$(grep -oE 'used = [0-9]+([.,][0-9]+)?M' "$report_file" | head -1 | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$swap_used" =~ ^[0-9]+$ ]] && (( swap_used > 1024 )); then
    finding --suggest "investigate_cpu_memory(since=1h)" WARN memory "swap in use: ${swap_used} MB"
  fi

  if grep -q '^NETWORK_PING: UNREACHABLE' "$report_file"; then
    finding --suggest "investigate_network" CRIT network "no outbound connectivity (ping 1.1.1.1 failed)"
  fi

  local crashes_found
  crashes_found=$(grep -oE '^RECENT_CRASH_REPORTS_24H: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$crashes_found" =~ ^[0-9]+$ ]] && (( crashes_found >= 5 )); then
    finding --suggest "investigate_crashes" WARN crashes "${crashes_found} recent crash report(s) in the last 24h"
  fi

  if grep -qE 'PreventUserIdleSystemSleep[[:space:]]+1' "$report_file"; then
    finding --suggest "investigate_sleep" WARN sleep "a process is actively preventing system sleep (see pmset assertions)"
  fi

  local cpu_limit
  cpu_limit=$(grep -oE 'CPU_Speed_Limit[[:space:]]*=[[:space:]]*[0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$cpu_limit" =~ ^[0-9]+$ ]] && (( cpu_limit < 100 )); then
    finding --suggest "investigate_cpu_memory(since=1h)" WARN thermal "CPU speed limited to ${cpu_limit}% — thermal throttling in effect"
  fi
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
  bash -c "top -l 1 -s 0 | grep -E 'CPU usage:|PhysMem:|Networks:|Disks:'"

run --timeout 15 "Top 10 processes by CPU" \
  bash -c "ps -arcwwwxo 'pid %cpu %mem command' 2>/dev/null | head -11"

run --timeout 15 "Memory pressure" memory_pressure

run --timeout 15 "Swap usage" sysctl vm.swapusage

# shellcheck disable=SC2016
run --timeout 15 "Disk free space" \
  bash -c 'df -H /; pct=$(df -H / | awk "NR==2 {gsub(/%/, \"\", \$5); print \$5}"); echo "BOOT_DISK_PCT: ${pct:-unknown}"'

run --timeout 15 "Sleep blockers (pmset assertions)" pmset -g assertions

run --timeout 15 "Battery status" pmset -g batt

run --timeout 15 "Network connectivity (ping 1.1.1.1)" \
  bash -c "if ping -c 2 -W 3000 1.1.1.1 2>/dev/null; then echo 'NETWORK_PING: OK'; else echo 'NETWORK_PING: UNREACHABLE'; fi"

# Modern macOS writes .ips crash/panic files alongside legacy .crash/.panic;
# -mtime -1 scopes strictly to the last 24 hours.
# shellcheck disable=SC2016
run --timeout 15 "Recent crash reports (count, last 24h files)" \
  bash -c '
    u=$(find "$HOME/Library/Logs/DiagnosticReports" -maxdepth 1 -type f \( -name "*.ips" -o -name "*.crash" \) ! -name "JetsamEvent-*" -mtime -1 2>/dev/null | wc -l | tr -d " ")
    s=$(find /Library/Logs/DiagnosticReports -maxdepth 1 -type f \( -name "*.panic" -o -name "*.crash" -o -name "Kernel-*.ips" \) -mtime -1 2>/dev/null | wc -l | tr -d " ")
    total=$(( ${u:-0} + ${s:-0} ))
    echo "RECENT_CRASH_REPORTS_24H: $total"
  '

# shellcheck disable=SC2016
run --timeout 15 "Non-Apple launch services (count)" \
  bash -c 'count=$(launchctl list 2>/dev/null | grep -vc -E "com\.apple|^PID|^-" || echo 0); echo "$count third-party launch services loaded"'

run --timeout 15 "Thermal state" pmset -g thermlog

collect_jobs
finish_report
