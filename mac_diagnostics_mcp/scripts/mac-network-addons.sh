#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-network-addons.sh — third-party network/security tool integrations.
# Complements mac-network.sh (native macOS tools only).

DEEP=0

usage() {
  cat <<EOF
mac-network-addons.sh

Audit third-party network/security tools (Little Snitch, KnockKnock,
Netiquette, LuLu, DNSMonitor, Mac Monitor, eslogger, osquery, dnscrypt-proxy):
presence, versions, running state, and extension status, plus system
extensions stuck waiting to uninstall on reboot or loaded in two versions.
All checks are
read-only and feature-detected; absent tools are skipped explicitly.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder
  --stdout       Print report to stdout when done (used by MCP server)
  --deep         Also run expensive checks (KnockKnock scan, osquery)
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --deep) DEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

emit_findings() {
  local report_file="$1"

  local skipped_n
  skipped_n=$(grep -c '^SKIPPED: ' "$report_file" || true)
  if (( skipped_n > 0 )); then
    finding INFO addons "${skipped_n} deep third-party scan(s) skipped — re-run with deep=true to force"
  fi

  local absent present_n
  absent=$(grep '^ADDON: ' "$report_file" | grep ' ABSENT' | awk '{print $2}' | tr '\n' ' ' || true)
  present_n=$(grep '^ADDON: ' "$report_file" | grep -c ' PRESENT ' || true)
  if [[ -n "${absent// /}" ]]; then
    finding INFO addons "${present_n} third-party tool(s) present; not installed: ${absent% }"
  else
    finding INFO addons "${present_n} third-party tool(s) present; none missing"
  fi

  if grep -q '^LS_PRESENT: yes' "$report_file"; then
    local v nproc
    v=$(grep -oE '^LS_VERSION: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
    finding INFO addons "Little Snitch ${v:-unknown} installed"

    nproc=$(grep -oE '^LS_PROCESSES: [0-9]+' "$report_file" | head -1 | cut -d' ' -f2 || true)
    if [[ "$nproc" == "0" ]]; then
      finding WARN addons "Little Snitch is installed but no Little Snitch processes are running"
    fi

    # "unknown": the extension list was not read, which is neither state.
    if grep -q '^LS_EXT_NETWORK: activated' "$report_file"; then
      finding INFO network "Little Snitch network extension is active — outbound filtering in place"
    elif grep -q '^LS_EXT_NETWORK: unknown' "$report_file"; then
      finding WARN network "Little Snitch network extension state could not be determined — systemextensionsctl failed"
    elif grep -q '^LS_EXT_NETWORK:' "$report_file"; then
      finding WARN network "Little Snitch network extension is NOT active — the outbound firewall is not filtering"
    fi

    if grep -q '^LS_EXT_ENDPOINTSEC: activated' "$report_file"; then
      finding INFO security "Little Snitch Endpoint Security extension active — /dev/bpf packet injection is controlled"
    elif grep -q '^LS_EXT_ENDPOINTSEC: unknown' "$report_file"; then
      :
    else
      finding INFO security "Little Snitch Endpoint Security extension not active — optional hardening: Little Snitch > Settings > Advanced > Install System Extension"
    fi

    if grep -q '^LS_CLI: root-required' "$report_file"; then
      finding INFO addons "Little Snitch rules/traffic-log export requires root privileges — run littlesnitch export-model manually as an admin"
    fi
  fi

  if grep -q '^KK_SCAN: fda-required' "$report_file"; then
    finding INFO addons "KnockKnock scan skipped — grant Full Disk Access to the terminal running it"
  elif grep -q '^KK_SCAN: ok' "$report_file"; then
    local items
    items=$(grep -oE '^KK_ITEMS: [0-9]+' "$report_file" | head -1 | cut -d' ' -f2 || true)
    finding INFO startup "KnockKnock scan completed — ${items:-?} persistence item(s) enumerated (review report for unsigned entries)"
  fi

  if grep -q '^MM_PRESENT: yes' "$report_file"; then
    if grep -q '^MM_EXT: activated' "$report_file"; then
      finding INFO security "Mac Monitor Endpoint Security extension active — live ES telemetry available"
    else
      finding WARN security "Mac Monitor is installed but its Security Extension is not active — open Mac Monitor and allow the extension"
    fi
  fi

  if grep -q '^ESLOGGER: present' "$report_file"; then
    local ev
    ev=$(grep -oE '^ESLOGGER_EVENTS: [0-9]+' "$report_file" | head -1 | cut -d' ' -f2 || true)
    finding INFO addons "Apple eslogger available (${ev:-?} ES event types) — live capture requires root privileges"
  fi

  if grep -q '^DNSCRYPT_LOCAL: listening' "$report_file"; then
    finding INFO dns "dnscrypt-proxy is answering on 127.0.0.1:53"
  elif grep -q '^DNSCRYPT_PRESENT: yes' "$report_file"; then
    finding INFO dns "dnscrypt-proxy installed but not answering on 127.0.0.1:53"
  fi

  emit_sysext_findings "$report_file"

  local dnscrypt_on=0 ls_on=0
  grep -q '^DNSCRYPT_LOCAL: listening' "$report_file" && dnscrypt_on=1
  grep -q '^LS_EXT_NETWORK: activated' "$report_file" && ls_on=1
  if (( dnscrypt_on == 1 && ls_on == 1 )); then
    finding WARN dns "dnscrypt-proxy AND Little Snitch are both active — if Little Snitch DNS Encryption is also enabled, keep only one DNS encryption path"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Little Snitch deep data (rules, traffic log, preferences) is root-only:
     sudo littlesnitch export-model ~/ls-model.json
     sudo littlesnitch log-traffic
2. Keep at most ONE DNS encryption path active at a time (Little Snitch DNS
   Encryption, a DNS configuration profile, or dnscrypt-proxy).
3. Live Endpoint Security telemetry (root-only):
     sudo eslogger exec | head -50

EOF
}

check_findings_fixture
init_report "mac-network-addons" "macOS Third-Party Network/Security Add-ons Report"

# shellcheck disable=SC2016
run "Third-party tool inventory" \
  /bin/bash -c '
    check_app() {
      if [[ -d "$2" ]]; then
        v=$(defaults read "$2/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)
        echo "ADDON: $1 PRESENT $v"
      else
        echo "ADDON: $1 ABSENT"
      fi
    }
    check_bin() {
      if command -v "$2" >/dev/null 2>&1; then
        echo "ADDON: $1 PRESENT $(command -v "$2")"
      else
        echo "ADDON: $1 ABSENT"
      fi
    }
    check_app littlesnitch "/Applications/Little Snitch.app"
    check_app lulu "/Applications/LuLu.app"
    check_app macmonitor "/Applications/Mac Monitor.app"
    check_app knockknock "/Applications/KnockKnock.app"
    check_app netiquette "/Applications/Netiquette.app"
    check_app taskexplorer "/Applications/TaskExplorer.app"
    check_app blockblock "/Applications/BlockBlock Helper.app"
    check_app reikey "/Applications/ReiKey.app"
    check_app oversight "/Applications/OverSight.app"
    check_app dnsmonitor "/Applications/DNSMonitor.app"
    check_app wireshark "/Applications/Wireshark.app"
    check_bin osquery osqueryi
    check_bin dnscrypt dnscrypt-proxy
    check_bin mitmproxy mitmproxy
  '

# shellcheck disable=SC2016
run "Little Snitch status" \
  /bin/bash -c '
    LSCLI="/Applications/Little Snitch.app/Contents/Components/littlesnitch"
    if [[ ! -x "$LSCLI" ]]; then
      echo "LS_PRESENT: no"
      exit 0
    fi
    echo "LS_PRESENT: yes"
    echo "LS_VERSION: $(defaults read "/Applications/Little Snitch.app/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)"

    # Match executable paths (comm), not argv: pgrep -f also counts this
    # script'"'"'s own sibling jobs, whose command lines name the app path.
    n=$(ps -axo comm= 2>/dev/null | grep -ciE "little ?snitch" || true)
    echo "LS_PROCESSES: $n"

    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh"
    sysext_rc=0
    sysext=$(systemextensionsctl list 2>/dev/null) || sysext_rc=$?
    ext_markers=$(printf "%s\n" "$sysext" | network_normalize_ls_extensions "$sysext_rc")
    printf "%s\n" "$ext_markers"

    out=$("$LSCLI" list-preferences 2>&1 || true)
    if echo "$out" | grep -qi "must be run as root"; then
      echo "LS_CLI: root-required"
    else
      echo "LS_CLI: ok"
      echo "$out" | head -30
    fi
    if grep -q "^LS_EXT_NETWORK: unknown" <<< "$ext_markers"; then
      echo "CHECK_STATE: unknown system extension list could not be read"
    fi
  ' _ "$SCRIPT_DIR"

# shellcheck disable=SC2016
run "Endpoint Security monitors (Mac Monitor / eslogger)" \
  /bin/bash -c '
    MMCLI=""
    if [[ -x /usr/local/bin/macmonitor ]]; then
      MMCLI=/usr/local/bin/macmonitor
    elif [[ -x "/Applications/Mac Monitor.app/Contents/MacOS/macmonitor" ]]; then
      MMCLI="/Applications/Mac Monitor.app/Contents/MacOS/macmonitor"
    fi
    if [[ -n "$MMCLI" ]]; then
      echo "MM_PRESENT: yes"
      echo "MM_CLI: $MMCLI"
      st=$("$MMCLI" status 2>/dev/null || true)
      echo "$st"
      if echo "$st" | grep "^Security Extension" -A2 | grep -q "Activated.*yes"; then
        echo "MM_EXT: activated"
      else
        echo "MM_EXT: not-activated"
      fi
    else
      echo "MM_PRESENT: no"
    fi
    if [[ -x /usr/bin/eslogger ]]; then
      echo "ESLOGGER: present"
      echo "ESLOGGER_EVENTS: $(/usr/bin/eslogger --list-events 2>/dev/null | wc -l | tr -d " ")"
    else
      echo "ESLOGGER: absent"
    fi
  '

if [[ "$DEEP" -eq 1 ]]; then
  # shellcheck disable=SC2016
  run --timeout 75 "KnockKnock persistence scan" \
    /bin/bash -c '
      KK=/Applications/KnockKnock.app/Contents/MacOS/KnockKnock
      if [[ ! -x "$KK" ]]; then
        echo "KK_PRESENT: no"
        exit 0
      fi
      echo "KK_PRESENT: yes"
      echo "KK_VERSION: $(defaults read /Applications/KnockKnock.app/Contents/Info CFBundleShortVersionString 2>/dev/null || echo unknown)"
      out=$("$KK" -whosthere -pretty -skipVT 2>&1 || true)
      if echo "$out" | grep -qi "requires Full Disk Access"; then
        echo "KK_SCAN: fda-required"
      elif [[ -z "$out" ]]; then
        echo "KK_SCAN: no-output"
      else
        echo "KK_SCAN: ok"
        echo "KK_ITEMS: $(echo "$out" | grep -c "\"name\"" || true)"
        echo "$out" | head -200
      fi
    '
else
  skip_check "KnockKnock persistence scan (third-party, ~30s, needs Full Disk Access)"
fi

# shellcheck disable=SC2016
run "dnscrypt-proxy status" \
  /bin/bash -c '
    if ! command -v dnscrypt-proxy >/dev/null 2>&1; then
      echo "DNSCRYPT_PRESENT: no"
      exit 0
    fi
    echo "DNSCRYPT_PRESENT: yes"
    echo "DNSCRYPT_VERSION: $(dnscrypt-proxy -version 2>/dev/null || echo unknown)"
    ans=$(dig +short +time=2 +tries=1 @127.0.0.1 example.com A 2>/dev/null | grep -E "^[0-9.]+$" | head -1 || true)
    if [[ -n "$ans" ]]; then
      echo "DNSCRYPT_LOCAL: listening"
    else
      echo "DNSCRYPT_LOCAL: not-listening"
    fi
  '

if [[ "$DEEP" -eq 1 ]]; then
  # shellcheck disable=SC2016
  run "osquery resolver/socket snapshot" \
    /bin/bash -c '
      if ! command -v osqueryi >/dev/null 2>&1; then
        echo "OSQUERY_PRESENT: no"
        exit 0
      fi
      echo "OSQUERY_PRESENT: yes"
      osqueryi --json "select address, type from dns_resolvers limit 10" 2>/dev/null || echo "OSQUERY: query failed (user-level tables limited)"
    '
else
  skip_check "osquery resolver/socket snapshot (third-party)"
fi

# A shell function (not an external command), so it runs here rather than
# through run(); it is one systemextensionsctl call under its own timeout.
sysext_markers > "$JOBS_DIR/sysext-markers.txt"
append_job_section "System extension states (pending uninstall, duplicate versions)" \
  "systemextensionsctl list; sysctl -n kern.boottime" "$JOBS_DIR/sysext-markers.txt"

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
