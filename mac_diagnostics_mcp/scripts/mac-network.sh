#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-network.sh

Test network connectivity, DNS resolution, and interface state.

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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-network.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-network-$(date +%Y%m%d-%H%M%S)"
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
# is bounded by the slowest single command rather than their sum — 14
# sequential ~30s-bounded checks (ping/nslookup/curl) can add up past the
# MCP client's ~240s call timeout.
run() {
  local title="$1"
  shift

  local timeout_secs=15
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
  echo "macOS Network Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "Network services list" networksetup -listallnetworkservices

run "Network interfaces (ifconfig summary)" \
  bash -c "ifconfig | grep -E '^[a-z]|inet |status:|media:'"

run "Active interface details" \
  bash -c "networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | while read svc; do info=\$(networksetup -getinfo \"\$svc\" 2>/dev/null); echo \"--- \$svc ---\"; echo \"\$info\" | head -12; echo; done"

run "Routing table" netstat -rn

run "Network information (scutil --nwi)" \
  bash -c "scutil --nwi 2>/dev/null || echo 'scutil nwi not available'"

run "DNS configuration (scutil --dns)" scutil --dns

run "Connectivity: ping 1.1.1.1 (4 packets)" \
  ping -c 4 1.1.1.1

run "Connectivity: ping 8.8.8.8 (4 packets)" \
  ping -c 4 8.8.8.8

run "DNS resolution: nslookup apple.com (default resolver)" \
  nslookup apple.com

run "DNS resolution: nslookup apple.com via 1.1.1.1" \
  nslookup apple.com 1.1.1.1

run "Wi-Fi state (airport)" \
  bash -c "AIRPORT='/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport'; if [[ -x \"\$AIRPORT\" ]]; then \"\$AIRPORT\" -I; else networksetup -getinfo 'Wi-Fi' 2>/dev/null || echo 'Wi-Fi info unavailable'; fi"

run "Active ESTABLISHED connections" \
  bash -c "netstat -an | grep -i established | head -30"

run "Listening ports" \
  bash -c "netstat -an | grep -i listen | sort | head -40"

run "HTTP latency test (apple.com)" \
  bash -c "curl -s -o /dev/null -w 'HTTP %{http_code} — total %{time_total}s (DNS %{time_namelookup}s, connect %{time_connect}s, SSL %{time_appconnect}s)\n' --max-time 10 https://www.apple.com || echo 'curl failed'"

collect_jobs

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  loss_1111=$(grep -A3 'ping 1.1.1.1' "$REPORT" | grep -oE '[0-9.]+% packet loss' | head -1 || true)
  loss_8888=$(grep -A3 'ping 8.8.8.8' "$REPORT" | grep -oE '[0-9.]+% packet loss' | head -1 || true)
  if [[ "$loss_1111" == "100.0% packet loss" && "$loss_8888" == "100.0% packet loss" ]]; then
    finding CRIT network "no outbound connectivity — 100% packet loss to both 1.1.1.1 and 8.8.8.8"
  elif [[ "$loss_1111" == "0.0% packet loss" ]]; then
    finding INFO network "outbound connectivity OK (0% packet loss to 1.1.1.1)"
  fi

  if grep -q "can't find apple.com" "$REPORT"; then
    finding WARN dns "DNS resolution failed for apple.com on at least one resolver"
  fi

  http_code=$(grep -oE 'HTTP [0-9]{3}' "$REPORT" | grep -oE '[0-9]{3}' | head -1 || true)
  if [[ -n "$http_code" && "$http_code" != "200" ]]; then
    finding WARN network "HTTPS request to apple.com returned HTTP ${http_code}"
  elif [[ "$http_code" == "200" ]]; then
    finding INFO network "HTTPS request to apple.com succeeded (HTTP 200)"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. If ping 1.1.1.1 fails but LAN ping succeeds:
   → Router/ISP connectivity issue, not a Mac problem

2. If pings succeed but nslookup fails:
   → DNS problem — check scutil --dns output for correct resolvers
   Fix: sudo networksetup -setdnsservers Wi-Fi 1.1.1.1 8.8.8.8
   Flush: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder

3. Slow DNS (high time_namelookup in curl test):
   → Slow ISP DNS — switch to 1.1.1.1 or 8.8.8.8

4. VPN routing issues:
   → Look for 0.0.0.0/1 and 128.0.0.0/1 in netstat (split-tunnel vs full-tunnel)
   → Check if VPN is swallowing DNS

5. Many unexpected ESTABLISHED connections:
   lsof -i | grep ESTABLISHED

6. mDNS / Bonjour issues:
   sudo killall -HUP mDNSResponder

7. Wi-Fi dropping:
   → Check airport output for signal strength (RSSI < -80 is weak)
   → Try: sudo ifconfig en0 down && sudo ifconfig en0 up
   → Or: turn Wi-Fi off and on in System Settings

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
