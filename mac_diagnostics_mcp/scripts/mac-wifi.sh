#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

# mac-wifi.sh — Wi-Fi link quality: power, SSID, RSSI, noise, SNR, channel,
# transmit rate. Complements mac-network.sh (which tests connectivity, not
# signal quality). All checks are cheap; findings parse only normalized
# KEY: lines.

STDOUT_MODE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-wifi.sh

Wi-Fi link quality: power state, current network, signal (RSSI), noise,
SNR, channel, and transmit rate.

Usage:
  $0 [options]

Options:
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  -h, --help       Show help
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
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-wifi.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-wifi-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently in the background instead of sequentially.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *system_profiler*) timeout_secs=45 ;;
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
  echo "macOS Wi-Fi Quality Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

# Identify the Wi-Fi device and read link state. ipconfig getsummary gives
# RSSI/noise/TxRate directly; redact the SSID to a yes/no presence — network
# names are identifying and the findings do not need it.
# shellcheck disable=SC2016
run "Wi-Fi link state" \
  bash -c '
    dev=$(networksetup -listallhardwareports 2>/dev/null | awk "/Hardware Port: Wi-Fi/{getline; print \$2; exit}")
    echo "WIFI_DEVICE: ${dev:-none}"
    if [[ -n "$dev" ]]; then
      power=$(networksetup -getairportpower "$dev" 2>/dev/null | grep -oE "(On|Off)" || echo unknown)
      echo "WIFI_POWER: $power"
      ssid=$(networksetup -getairportnetwork "$dev" 2>/dev/null || true)
      case "$ssid" in
        *"not associated"*|"") echo "ASSOCIATED: no" ;;
        *) echo "ASSOCIATED: yes" ;;
      esac
      summary=$(ipconfig getsummary "$dev" 2>/dev/null || true)
      rssi=$(echo "$summary" | grep -oE "RSSI : -?[0-9]+" | grep -oE "\-?[0-9]+" | head -1 || true)
      noise=$(echo "$summary" | grep -oE "Noise : -?[0-9]+" | grep -oE "\-?[0-9]+" | head -1 || true)
      tx=$(echo "$summary" | grep -oE "TxRate : [0-9]+" | grep -oE "[0-9]+" | head -1 || true)
      ch=$(echo "$summary" | grep -oE "Channel : [0-9]+" | grep -oE "[0-9]+" | head -1 || true)
      echo "RSSI_DBM: ${rssi:-unknown}"
      echo "NOISE_DBM: ${noise:-unknown}"
      echo "TXRATE_MBPS: ${tx:-unknown}"
      echo "CHANNEL: ${ch:-unknown}"
    fi
  '

# Rich detail for the prose report (full scan list, PHY mode, security).
run "AirPort detail (system_profiler)" \
  system_profiler SPAirPortDataType

collect_jobs

# Machine-readable findings, parsed only from the normalized KEY: lines.
FINDINGS=$(
  section "Machine-readable findings"

  if grep -q '^WIFI_DEVICE: none' "$REPORT"; then
    finding INFO wifi "no Wi-Fi hardware on this Mac"
  elif grep -q '^WIFI_POWER: Off' "$REPORT"; then
    finding INFO wifi "Wi-Fi is turned off"
  elif grep -q '^ASSOCIATED: no' "$REPORT"; then
    finding WARN wifi "Wi-Fi is on but not associated with any network"
  fi

  rssi=$(grep -oE '^RSSI_DBM: -?[0-9]+' "$REPORT" | grep -oE '\-?[0-9]+' | head -1 || true)
  noise=$(grep -oE '^NOISE_DBM: -?[0-9]+' "$REPORT" | grep -oE '\-?[0-9]+' | head -1 || true)

  if [[ "$rssi" =~ ^-?[0-9]+$ ]]; then
    if (( rssi >= -60 )); then
      finding INFO wifi "signal strength is strong (RSSI ${rssi} dBm)"
    elif (( rssi >= -70 )); then
      finding INFO wifi "signal strength is fair (RSSI ${rssi} dBm)"
    else
      finding WARN wifi "weak Wi-Fi signal (RSSI ${rssi} dBm) — move closer to the access point or check coverage"
    fi
  fi

  if [[ "$rssi" =~ ^-?[0-9]+$ ]] && [[ "$noise" =~ ^-?[0-9]+$ ]]; then
    snr=$((rssi - noise))
    if (( snr < 15 )); then
      finding WARN wifi "low signal-to-noise ratio (${snr} dB) — interference is degrading the link"
    else
      finding INFO wifi "signal-to-noise ratio is ${snr} dB"
    fi
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. RSSI: >= -60 dBm strong, -60..-70 fair, < -70 weak.
2. SNR under ~20 dB means interference — change channel or band rather than
   moving the Mac.
3. This tool measures link quality. If the link is fine but the internet is
   broken, investigate_network is the next step.

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
