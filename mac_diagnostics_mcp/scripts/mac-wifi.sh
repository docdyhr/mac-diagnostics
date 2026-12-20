#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-wifi.sh — Wi-Fi link quality: power, association, RSSI, noise, SNR,
# channel, and transmit rate. Complements mac-network.sh (connectivity).
#
# Modern macOS (15+) redacts SSID in `networksetup -getairportnetwork` without
# Location Services, falsely printing "You are not associated with an AirPort
# network." even while connected. We therefore cross-check `ipconfig getsummary`
# (`LinkStatusActive`) and `system_profiler SPAirPortDataType` (`Status:
# Connected` + `Signal / Noise:`), which work reliably without Location Services.

usage() {
  cat <<EOF
mac-wifi.sh

Wi-Fi link quality: power state, association state, signal (RSSI), noise,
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

emit_findings() {
  local report_file="$1"

  if grep -q '^WIFI_DEVICE: unknown' "$report_file"; then
    finding WARN wifi "Wi-Fi hardware could not be determined — networksetup returned no hardware port list"
    return 0
  elif grep -q '^WIFI_DEVICE: none' "$report_file"; then
    finding INFO wifi "no Wi-Fi hardware on this Mac"
    return 0
  elif grep -q '^WIFI_POWER: Off' "$report_file"; then
    finding INFO wifi "Wi-Fi is turned off"
    return 0
  elif grep -q '^ASSOCIATED: no' "$report_file"; then
    finding WARN wifi "Wi-Fi is on but not associated with any network"
    return 0
  fi

  local rssi noise snr
  rssi=$(get_metric_int RSSI_DBM "$report_file")
  noise=$(get_metric_int NOISE_DBM "$report_file")

  if [[ "$rssi" =~ ^-?[0-9]+$ ]]; then
    if (( rssi >= -60 )); then
      finding INFO wifi "signal strength is strong (RSSI ${rssi} dBm)"
    elif (( rssi >= -70 )); then
      finding INFO wifi "signal strength is fair (RSSI ${rssi} dBm)"
    else
      finding WARN wifi "weak Wi-Fi signal (RSSI ${rssi} dBm) — move closer to the access point or check coverage"
    fi
  fi

  if [[ "$rssi" =~ ^-?[0-9]+$ && "$noise" =~ ^-?[0-9]+$ ]]; then
    snr=$((rssi - noise))
    if (( snr < 15 )); then
      finding WARN wifi "low signal-to-noise ratio (${snr} dB) — interference is degrading the link"
    else
      finding INFO wifi "signal-to-noise ratio is ${snr} dB"
    fi
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. RSSI: >= -60 dBm strong, -60..-70 fair, < -70 weak.
2. SNR under ~15-20 dB means interference — switch band (5/6 GHz) or channel.
3. If link quality is good here yet internet fails, run mac-network.sh next.

EOF
}

check_findings_fixture
init_report "mac-wifi" "macOS Wi-Fi Quality Report"

# Collect SPAirPortDataType once and reuse it for both normalized metrics and
# the prose report section.
# shellcheck disable=SC2016
run --timeout 45 "Wi-Fi link state and AirPort detail" \
  bash -c '
    # "No Wi-Fi port in the list" is an answer only when there is a list.
    ports_rc=0
    ports=$(networksetup -listallhardwareports 2>/dev/null) || ports_rc=$?
    if (( ports_rc != 0 )) || [[ -z "${ports//[[:space:]]/}" ]]; then
      echo "WIFI_DEVICE: unknown"
      echo "CHECK_STATE: unknown hardware port list could not be read"
      exit 0
    fi
    dev=$(printf "%s\n" "$ports" | awk "/Hardware Port: Wi-Fi/{getline; print \$2; exit}")
    echo "WIFI_DEVICE: ${dev:-none}"
    if [[ -z "$dev" ]]; then
      exit 0
    fi

    power=$(networksetup -getairportpower "$dev" 2>/dev/null | grep -oE "(On|Off)" | head -1 || true); power=${power:-unknown}
    summary=$(ipconfig getsummary "$dev" 2>/dev/null || true)
    sp=$(system_profiler SPAirPortDataType 2>/dev/null || true)

    if [[ "$power" == "unknown" ]]; then
      if echo "$sp" | grep -q "Status: Off"; then power="Off"; fi
      if echo "$sp" | grep -q "Status: Connected"; then power="On"; fi
    fi
    echo "WIFI_POWER: $power"

    assoc="no"
    if echo "$summary" | grep -qE "LinkStatusActive[[:space:]]*:[[:space:]]*TRUE"; then
      assoc="yes"
    elif echo "$sp" | grep -q "Status: Connected"; then
      assoc="yes"
    else
      ssid_line=$(networksetup -getairportnetwork "$dev" 2>/dev/null || true)
      case "$ssid_line" in
        *"not associated"*|*"power is currently off"*|"") assoc="no" ;;
        *) assoc="yes" ;;
      esac
    fi
    echo "ASSOCIATED: $assoc"

    rssi=$(echo "$summary" | grep -oE "RSSI[[:space:]]*:[[:space:]]*-?[0-9]+" | grep -oE "\-?[0-9]+$" | head -1 || true)
    noise=$(echo "$summary" | grep -oE "Noise[[:space:]]*:[[:space:]]*-?[0-9]+" | grep -oE "\-?[0-9]+$" | head -1 || true)
    tx=$(echo "$summary" | grep -oE "TxRate[[:space:]]*:[[:space:]]*[0-9]+" | grep -oE "[0-9]+$" | head -1 || true)
    ch=$(echo "$summary" | grep -oE "Channel[[:space:]]*:[[:space:]]*[0-9]+" | grep -oE "[0-9]+$" | head -1 || true)

    # Fallback to SPAirPortDataType ("Signal / Noise: -54 dBm / -90 dBm"),
    # which works on macOS 15+ even when ipconfig omits RSSI/Noise.
    if [[ -z "$rssi" || -z "$noise" ]]; then
      sn_line=$(echo "$sp" | grep -E "Signal / Noise:" | head -1 || true)
      if [[ -n "$sn_line" ]]; then
        [[ -z "$rssi" ]] && rssi=$(echo "$sn_line" | grep -oE "\-?[0-9]+[[:space:]]*dBm" | head -1 | grep -oE "\-?[0-9]+" || true)
        [[ -z "$noise" ]] && noise=$(echo "$sn_line" | grep -oE "\-?[0-9]+[[:space:]]*dBm" | tail -1 | grep -oE "\-?[0-9]+" || true)
      fi
    fi
    [[ -z "$tx" ]] && tx=$(echo "$sp" | awk -F": " "/Transmit Rate:/ {gsub(/[^0-9]/, \"\", \$2); print \$2; exit}" || true)
    [[ -z "$ch" ]] && ch=$(echo "$sp" | awk -F": " "/Channel:/ {print \$2; exit}" | grep -oE "^[0-9]+" || true)

    echo "RSSI_DBM: ${rssi:-unknown}"
    echo "NOISE_DBM: ${noise:-unknown}"
    echo "TXRATE_MBPS: ${tx:-unknown}"
    echo "CHANNEL: ${ch:-unknown}"
    echo
    echo "--- AirPort detail (system_profiler SPAirPortDataType) ---"
    echo "$sp" | head -200
  '

collect_jobs
finish_report
