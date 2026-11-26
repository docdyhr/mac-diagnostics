#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

# mac-network-addons.sh — third-party network/security tool integrations.
#
# Complements mac-network.sh (native macOS tools only). Every section
# feature-detects its tool and degrades gracefully when it is absent:
# nothing here requires the tools to be installed, and everything stays
# read-only. Two deliberate limits:
#
#   - The Little Snitch CLI (`littlesnitch`) requires root. Rules, traffic
#     logs, and preferences are therefore reported as root-gated with the
#     exact sudo command for manual use — the script itself never sudo's.
#   - KnockKnock's CLI scan requires Full Disk Access for the calling
#     terminal and takes ~30s, so it only runs under --deep.
#
# Normalized KEY: value lines are emitted per check; the findings block
# parses only those lines, never prose.

STDOUT_MODE=0
DEEP=0
OUTDIR=""

usage() {
  cat <<EOF
mac-network-addons.sh

Audit third-party network/security tools (Little Snitch, KnockKnock,
Netiquette, LuLu, DNSMonitor, osquery, dnscrypt-proxy, ...): presence,
versions, running state, and integration-relevant status such as Little
Snitch's network and Endpoint Security (BPF) extensions. All checks are
read-only and feature-detected; absent tools are skipped explicitly.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder
  --stdout       Print report to stdout when done (used by MCP server)
  --deep         Also run expensive checks (KnockKnock scan, osquery)
  -h, --help     Show help

Examples:
  $0 --stdout
  $0 --stdout --deep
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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-network-addons.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-network-addons-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently. The KnockKnock scan (--deep only) gets a
# larger budget; everything else is sub-second to a few seconds.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *KnockKnock*whosthere*) timeout_secs=75 ;;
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

app_version() {
  defaults read "$1/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown
}

echo "Writing report to: $REPORT" >&2

{
  echo "macOS Third-Party Network/Security Add-ons Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

# --- Tool inventory -------------------------------------------------------
# ADDON: <key> PRESENT <version> | ADDON: <key> ABSENT
# shellcheck disable=SC2016
run "Third-party tool inventory" \
  bash -c '
    check_app() { # $1 key, $2 app path
      if [[ -d "$2" ]]; then
        v=$(defaults read "$2/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)
        echo "ADDON: $1 PRESENT $v"
      else
        echo "ADDON: $1 ABSENT"
      fi
    }
    check_bin() { # $1 key, $2 command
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

# --- Little Snitch status -------------------------------------------------
# Everything user-readable without root: app version, daemon running,
# network/endpoint-security extension states. The CLI itself is root-only.
# shellcheck disable=SC2016
run "Little Snitch status" \
  bash -c '
    LSCLI="/Applications/Little Snitch.app/Contents/Components/littlesnitch"
    if [[ ! -x "$LSCLI" ]]; then
      echo "LS_PRESENT: no"
      exit 0
    fi
    echo "LS_PRESENT: yes"
    echo "LS_VERSION: $(defaults read "/Applications/Little Snitch.app/Contents/Info" CFBundleShortVersionString 2>/dev/null || echo unknown)"

    n=$(pgrep -fi "little snitch" 2>/dev/null | wc -l | tr -d " ")
    echo "LS_PROCESSES: $n"

    sysext=$(systemextensionsctl list 2>/dev/null || true)
    if echo "$sysext" | grep -q "at.obdev.littlesnitch.networkextension.*activated enabled"; then
      echo "LS_EXT_NETWORK: activated"
    elif echo "$sysext" | grep -q "at.obdev.littlesnitch.networkextension"; then
      echo "LS_EXT_NETWORK: installed-not-activated"
    else
      echo "LS_EXT_NETWORK: absent"
    fi
    if echo "$sysext" | grep -q "at.obdev.littlesnitch.endpointsecurity.*activated enabled"; then
      echo "LS_EXT_ENDPOINTSEC: activated"
    elif echo "$sysext" | grep -q "at.obdev.littlesnitch.endpointsecurity"; then
      echo "LS_EXT_ENDPOINTSEC: installed-not-activated"
    else
      echo "LS_EXT_ENDPOINTSEC: absent"
    fi

    out=$("$LSCLI" list-preferences 2>&1 || true)
    if echo "$out" | grep -qi "must be run as root"; then
      echo "LS_CLI: root-required"
    else
      echo "LS_CLI: ok"
      echo "$out" | head -30
    fi
  '

# --- Endpoint Security monitors (Mac Monitor / eslogger) -------------------
# Mac Monitor streams Endpoint Security events (process, file, XPC, ...) via
# its own system extension; `macmonitor status` is user-readable without
# sudo (streaming needs root). eslogger is Apple's built-in ES event dumper
# (/usr/bin/eslogger, macOS 13+); --list-events works unprivileged, capture
# needs root — like the Little Snitch CLI, we only point at it.
# shellcheck disable=SC2016
run "Endpoint Security monitors (Mac Monitor / eslogger)" \
  bash -c '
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

# --- KnockKnock (--deep only) ---------------------------------------------
if [[ "$DEEP" -eq 1 ]]; then
  # shellcheck disable=SC2016
  run "KnockKnock persistence scan" \
    bash -c '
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

# --- dnscrypt-proxy --------------------------------------------------------
# shellcheck disable=SC2016
run "dnscrypt-proxy status" \
  bash -c '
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

# --- osquery (--deep only) -------------------------------------------------
if [[ "$DEEP" -eq 1 ]]; then
  # shellcheck disable=SC2016
  run "osquery resolver/socket snapshot" \
    bash -c '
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

collect_jobs

# Skipped checks (deep-gated) are part of the report, never silent.
print_skipped_checks >> "$REPORT"

# Machine-readable findings, parsed only from the normalized KEY: lines.
FINDINGS=$(
  section "Machine-readable findings"

  # Inventory summary.
  absent=$(grep '^ADDON: ' "$REPORT" | grep ' ABSENT' | awk '{print $2}' | tr '\n' ' ' || true)
  present_n=$(grep '^ADDON: ' "$REPORT" | grep -c ' PRESENT ' || true)
  if [[ -n "${absent// /}" ]]; then
    finding INFO addons "${present_n} third-party tool(s) present; not installed: ${absent% }"
  else
    finding INFO addons "${present_n} third-party tool(s) present; none missing"
  fi

  # Little Snitch.
  if grep -q '^LS_PRESENT: yes' "$REPORT"; then
    v=$(grep -oE '^LS_VERSION: .+' "$REPORT" | head -1 | cut -d' ' -f2- || true)
    finding INFO addons "Little Snitch ${v:-unknown} installed"

    nproc=$(grep -oE '^LS_PROCESSES: [0-9]+' "$REPORT" | head -1 | cut -d' ' -f2 || true)
    if [[ "$nproc" == "0" ]]; then
      finding WARN addons "Little Snitch is installed but no Little Snitch processes are running"
    fi

    if grep -q '^LS_EXT_NETWORK: activated' "$REPORT"; then
      finding INFO network "Little Snitch network extension is active — outbound filtering in place"
    elif grep -q '^LS_EXT_NETWORK:' "$REPORT"; then
      finding WARN network "Little Snitch network extension is NOT active — the outbound firewall is not filtering"
    fi

    if grep -q '^LS_EXT_ENDPOINTSEC: activated' "$REPORT"; then
      finding INFO security "Little Snitch Endpoint Security extension active — /dev/bpf packet injection is controlled (packets injected via BPF would otherwise bypass the firewall)"
    else
      finding INFO security "Little Snitch Endpoint Security extension not active — a privileged process could inject packets via /dev/bpf undetected (optional hardening: Little Snitch > Settings > Advanced > Install System Extension)"
    fi

    if grep -q '^LS_CLI: root-required' "$REPORT"; then
      finding INFO addons "Little Snitch rules/traffic-log export is root-gated — run manually: sudo littlesnitch export-model ~/ls-model.json"
    fi
  fi

  # KnockKnock.
  if grep -q '^KK_SCAN: fda-required' "$REPORT"; then
    finding INFO addons "KnockKnock scan skipped — grant Full Disk Access to the terminal running it"
  elif grep -q '^KK_SCAN: ok' "$REPORT"; then
    items=$(grep -oE '^KK_ITEMS: [0-9]+' "$REPORT" | head -1 | cut -d' ' -f2 || true)
    finding INFO startup "KnockKnock scan completed — ${items:-?} persistence item(s) enumerated (review report for unsigned entries)"
  fi

  # Endpoint Security monitors.
  if grep -q '^MM_PRESENT: yes' "$REPORT"; then
    if grep -q '^MM_EXT: activated' "$REPORT"; then
      finding INFO security "Mac Monitor Endpoint Security extension active — live ES telemetry (process/file/XPC events) available"
    else
      finding WARN security "Mac Monitor is installed but its Security Extension is not active — no ES telemetry (open Mac Monitor and allow the extension, grant Full Disk Access)"
    fi
  fi
  if grep -q '^ESLOGGER: present' "$REPORT"; then
    ev=$(grep -oE '^ESLOGGER_EVENTS: [0-9]+' "$REPORT" | head -1 | cut -d' ' -f2 || true)
    finding INFO addons "Apple eslogger available (${ev:-?} ES event types) — capture needs sudo: sudo eslogger exec | head -50 (or bounded: sudo macmonitor stream exec --for 30s)"
  fi

  # dnscrypt-proxy.
  if grep -q '^DNSCRYPT_LOCAL: listening' "$REPORT"; then
    finding INFO dns "dnscrypt-proxy is answering on 127.0.0.1:53"
  elif grep -q '^DNSCRYPT_PRESENT: yes' "$REPORT"; then
    finding INFO dns "dnscrypt-proxy installed but not answering on 127.0.0.1:53"
  fi

  # DNS-encryption path conflicts: more than one active path means they
  # silently bypass each other (per DNS security references).
  dnscrypt_on=0; ls_on=0
  grep -q '^DNSCRYPT_LOCAL: listening' "$REPORT" && dnscrypt_on=1
  grep -q '^LS_EXT_NETWORK: activated' "$REPORT" && ls_on=1
  if (( dnscrypt_on == 1 && ls_on == 1 )); then
    finding WARN dns "dnscrypt-proxy AND Little Snitch are both active — if Little Snitch DNS Encryption is also enabled, the two DNS proxies fight and one silently bypasses the other; keep exactly one DNS encryption path"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. This script never requires the third-party tools and never uses sudo.
   Absent tools are listed in the inventory; every gap is explicit.

2. Little Snitch deep data (rules, traffic log, preferences) is root-only:
     sudo littlesnitch export-model ~/ls-model.json   # full JSON backup
     sudo littlesnitch log-traffic                    # recent connections
     sudo littlesnitch list-preferences               # incl. DNS encryption
   DNS Encryption status: Little Snitch > Settings > DNS Encryption.

3. Endpoint Security (BPF): without it, a privileged process can open
   /dev/bpf and inject packets directly at the interface, bypassing ALL
   on-device firewalls. Install via Little Snitch > Settings > Advanced >
   Install System Extension (requires Full Disk Access grant).

4. KnockKnock: re-run manually with Full Disk Access for a full
   persistence audit beyond LaunchAgents/Daemons:
     /Applications/KnockKnock.app/Contents/MacOS/KnockKnock -whosthere -pretty -skipVT

5. Only ONE DNS encryption path should be active at a time (Little Snitch
   DNS Encryption, an encrypted-DNS profile, or dnscrypt-proxy) — they
   intercept the same port-53 traffic and silently bypass each other.

6. Live event telemetry (a different layer from these snapshots):
     sudo eslogger exec | head -50              # Apple's built-in ES dumper
     sudo macmonitor stream exec --for 30s      # bounded Mac Monitor capture
   macmonitor status works without sudo and reports extension/capture state.

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
