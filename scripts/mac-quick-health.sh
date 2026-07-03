#!/usr/bin/env bash
set -euo pipefail

STDOUT_MODE=0
OUTDIR="$HOME/Desktop/mac-quick-health-$(date +%Y%m%d-%H%M%S)"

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

# Runs each check concurrently instead of sequentially — this script's
# whole point is a fast <30s overview, and 12 sequential 15s-bounded
# checks could otherwise take up to 3 minutes in the worst case.
run() {
  local title="$1"
  shift

  local outfile="$JOBS_DIR/${#JOB_FILES[@]}.txt"
  JOB_FILES+=("$outfile")

  echo "Running: $title"
  {
    section "$title"
    echo "\$ $*"
    echo
    timeout 15 "$@" 2>&1 | tail -n 400 || echo "Command timed out or failed: $*"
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

echo "Writing report to:"
echo "$REPORT"
echo

{
  echo "macOS Quick Health Check"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "System uptime" uptime

run "CPU / memory / network / disk summary" \
  bash -c "top -l 1 -s 0 | grep -E 'CPU usage:|PhysMem:|Networks:|Disks:'"

run "Top 10 processes by CPU" \
  bash -c "ps -arcwwwxo 'pid %cpu %mem command' 2>/dev/null | head -11"

run "Memory pressure" memory_pressure

run "Swap usage" sysctl vm.swapusage

run "Disk free space" df -H /

run "Sleep blockers (pmset assertions)" pmset -g assertions

run "Battery status" pmset -g batt

run "Network connectivity (ping 1.1.1.1)" \
  bash -c "ping -c 2 -W 3000 1.1.1.1 2>/dev/null && echo 'Network: OK' || echo 'Network: UNREACHABLE'"

run "Recent crash reports (count, last 24h files)" \
  bash -c "count=\$(find ~/Library/Logs/DiagnosticReports -maxdepth 1 -name '*.crash' -newer ~/Library/Preferences 2>/dev/null | wc -l | tr -d ' '); echo \"\$count crash report(s) in ~/Library/Logs/DiagnosticReports\""

run "Non-Apple launch services (count)" \
  bash -c "count=\$(launchctl list 2>/dev/null | grep -vc -E 'com\\.apple|^PID|^-' || echo 0); echo \"\$count third-party launch services loaded\""

run "Thermal state" pmset -g thermlog

collect_jobs

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested next steps
============================================================

For deeper investigation, use the appropriate focused tool:

  mac-sleep-investigate.sh   → Mac won't sleep / unexpected wakes
  mac-cpu-memory.sh          → high CPU, memory pressure, slow performance
  mac-disk-health.sh         → disk health, low space, Time Machine issues
  mac-network.sh             → connectivity, DNS, or Wi-Fi problems
  mac-crashes.sh             → app crashes or system panics
  mac-battery.sh             → battery health, cycle count, charging issues
  mac-startup-items.sh       → unwanted startup agents or login items

Or in Claude Desktop: ask Claude to "investigate [problem]" using the MCP tools.

EOF

[[ "$STDOUT_MODE" -eq 1 ]] && cat "$REPORT"
echo "Done."
echo "Report saved to:"
echo "$REPORT"
