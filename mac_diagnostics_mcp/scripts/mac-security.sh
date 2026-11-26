#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-security.sh — read-only audit of macOS security posture.
#
# Sections: core protection (FileVault / SIP / Gatekeeper / XProtect),
# application firewall, sharing services and listening ports (system-wide
# netstat + user-level lsof), account hygiene, and a code-signing spot-check
# of persistence items.

usage() {
  cat <<EOF
mac-security.sh

Read-only audit of macOS security posture: FileVault, SIP, Gatekeeper,
XProtect, application firewall, sharing services, account hygiene, and a
code-signing spot-check of launch agents/daemons.

Usage:
  $0 [options]

Options:
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  -h, --help       Show help

Examples:
  $0 --stdout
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

  if grep -q '^FILEVAULT: FileVault is Off' "$report_file"; then
    finding CRIT security "FileVault is off — the boot volume is not encrypted"
  elif grep -q '^FILEVAULT: FileVault is On' "$report_file"; then
    finding INFO security "FileVault is on"
  fi

  if grep -qi '^SIP: .*disabled' "$report_file"; then
    finding CRIT security "System Integrity Protection (SIP) is disabled"
  elif grep -qi '^SIP: .*enabled' "$report_file"; then
    finding INFO security "System Integrity Protection (SIP) is enabled"
  fi

  if grep -q '^GATEKEEPER: assessments disabled' "$report_file"; then
    finding WARN security "Gatekeeper assessments are disabled — unsigned apps run without prompting"
  elif grep -q '^GATEKEEPER: assessments enabled' "$report_file"; then
    finding INFO security "Gatekeeper assessments are enabled"
  fi

  local xv
  xv=$(grep -oE '^XPROTECT_VERSION: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
  [[ -n "$xv" ]] && finding INFO security "XProtect definitions version: $xv"

  if grep -qi '^FIREWALL_STATE: .*disabled' "$report_file"; then
    finding WARN network "application firewall is disabled"
  elif grep -qi '^FIREWALL_STATE: .*enabled' "$report_file"; then
    finding INFO network "application firewall is enabled"
  fi
  if grep -qi '^FIREWALL_STEALTH: .*disabled' "$report_file"; then
    finding INFO network "firewall stealth mode is off — the Mac answers pings and probe packets"
  fi

  # System-wide non-loopback TCP ports (from netstat, which sees root daemons
  # unlike unprivileged lsof).
  if grep -q '^OPEN_TCP_PORT: 22$' "$report_file"; then
    finding WARN network "Remote Login (SSH) is on — port 22 is listening on non-loopback interfaces"
  fi
  if grep -q '^OPEN_TCP_PORT: 5900$' "$report_file"; then
    finding WARN network "Screen Sharing / VNC is on — port 5900 is listening on non-loopback interfaces"
  fi
  if grep -q '^OPEN_TCP_PORT: 3283$' "$report_file"; then
    finding WARN network "Remote Management (ARD) is on — port 3283 is listening on non-loopback interfaces"
  fi
  if grep -q '^OPEN_TCP_PORT: 445$' "$report_file"; then
    finding WARN network "File Sharing (SMB) is on — port 445 is listening on non-loopback interfaces"
  fi
  if grep -q '^OPEN_TCP_PORT: 548$' "$report_file"; then
    finding WARN network "File Sharing (AFP) is on — port 548 is listening on non-loopback interfaces"
  fi

  local wildcard_n
  wildcard_n=$(grep -c '^USER_WILDCARD_LISTEN: ' "$report_file" || true)
  if (( wildcard_n > 0 )); then
    finding INFO network "${wildcard_n} third-party user process(es) listening on all interfaces (*:port) — review USER_WILDCARD_LISTEN lines"
  fi

  local autologin
  autologin=$(grep -oE '^AUTOLOGIN: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
  if [[ -n "$autologin" && "$autologin" != "not-set" ]]; then
    finding WARN security "automatic login is enabled for user '$autologin' — anyone can boot straight in"
  fi

  if grep -qE '^GUEST: (1|true|yes)$' "$report_file"; then
    finding WARN security "guest account is enabled"
  fi

  if grep -q '^SCREENSAVER_ASKPASSWORD: 0' "$report_file"; then
    finding WARN security "no password is required after sleep or the screensaver"
  fi

  local admins nadmins
  admins=$(grep -oE '^ADMINS: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
  if [[ -n "$admins" && "$admins" != "unknown" ]]; then
    nadmins=$(echo "$admins" | wc -w | tr -d ' ')
    finding INFO security "${nadmins} admin user(s): ${admins}"
  fi

  # Persistence spot-check results from lib-assess.sh.
  local unsigned adhoc adhoc_brew unreadable missing temp_path scripts_n capped line name prog
  unsigned=$(grep -c '|UNSIGNED$' "$report_file" || true)
  adhoc=$(grep -c '|ADHOC$' "$report_file" || true)
  adhoc_brew=$(grep -c '|ADHOC-BREW$' "$report_file" || true)
  unreadable=$(grep -c '|UNREADABLE$' "$report_file" || true)
  missing=$(grep -c '|MISSING$' "$report_file" || true)
  temp_path=$(grep -c '|TEMP-PATH$' "$report_file" || true)
  scripts_n=$(grep -c '|SCRIPT$' "$report_file" || true)
  capped=$(grep -c '|CAPPED-AT-100$' "$report_file" || true)

  if (( scripts_n > 0 )); then
    finding INFO startup "${scripts_n} persistence item(s) run scripts (expected to be unsigned; verify target paths in report)"
  fi
  if (( adhoc_brew > 0 )); then
    finding INFO startup "${adhoc_brew} Homebrew persistence binary(ies) use linker ad-hoc signatures (expected for brew services)"
  fi

  if (( unsigned > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding --suggest "investigate_startup_items" WARN startup "unsigned binary in persistence item $name: $prog"
    done < <(grep '|UNSIGNED$' "$report_file" | head -5)
    (( unsigned > 5 )) && finding WARN startup "...and $((unsigned - 5)) more unsigned persistence item(s) — see report"
  fi
  if (( adhoc > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding --suggest "investigate_startup_items" WARN startup "ad-hoc signed binary (no Apple/Developer ID authority) in persistence item $name: $prog"
    done < <(grep '|ADHOC$' "$report_file" | head -5)
    (( adhoc > 5 )) && finding WARN startup "...and $((adhoc - 5)) more ad-hoc signed persistence item(s) — see report"
  fi
  if (( unreadable > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding INFO startup "cannot verify signature of root-only persistence item $name: $prog (verify with: sudo codesign -v \"$prog\")"
    done < <(grep '|UNREADABLE$' "$report_file" | head -5)
    (( unreadable > 5 )) && finding INFO startup "...and $((unreadable - 5)) more unverifiable persistence item(s) — see report"
  fi
  if (( temp_path > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding --suggest "investigate_startup_items" WARN startup "persistence item $name runs from a temp path: $prog"
    done < <(grep '|TEMP-PATH$' "$report_file" | head -5)
  fi
  if (( missing > 0 )); then
    finding INFO startup "${missing} persistence item(s) point at missing binaries or scripts (stale entries)"
  fi
  if (( capped > 0 )); then
    finding INFO startup "persistence assessment capped at 100 items — see full plist listing via investigate_startup_items"
  fi
  if (( unsigned == 0 && adhoc == 0 && temp_path == 0 && unreadable == 0 && capped == 0 )); then
    finding INFO startup "all checked third-party persistence items are signed and in sane locations"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. CRIT findings first: FileVault off or SIP disabled means the machine's
   baseline protections are down.
2. Listening ports: a WARN for port 22/445/548/3283/5900 means that sharing
   service is reachable beyond localhost — confirm you need it on.
3. Unsigned, non-Homebrew ad-hoc, or temp-path persistence items are the
   classic macOS persistence shape; investigate_startup_items gives the full
   launch services picture.
4. This audit is a snapshot of built-in controls, not a malware scan.

EOF
}

check_findings_fixture
init_report "mac-security" "macOS Security Audit Report"

# shellcheck disable=SC2016
run "Core system protection (FileVault / SIP / Gatekeeper / XProtect)" \
  bash -c '
    echo "FILEVAULT: $(fdesetup status 2>/dev/null || echo unknown)"
    echo "SIP: $(csrutil status 2>/dev/null || echo unknown)"
    echo "GATEKEEPER: $(spctl --status 2>/dev/null || echo unknown)"
    xv=$(defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info CFBundleShortVersionString 2>/dev/null || echo unknown)
    echo "XPROTECT_VERSION: $xv"
  '

# shellcheck disable=SC2016
run "Application firewall" \
  bash -c '
    fw=/usr/libexec/ApplicationFirewall/socketfilterfw
    echo "FIREWALL_STATE: $($fw --getglobalstate 2>/dev/null || echo unknown)"
    echo "FIREWALL_STEALTH: $($fw --getstealthmode 2>/dev/null || echo unknown)"
    echo "FIREWALL_BLOCKALL: $($fw --getblockall 2>/dev/null || echo unknown)"
  '

# netstat sees all listening TCP sockets system-wide (including root-owned
# sshd/screensharingd/smbd), whereas unprivileged lsof attributes current-user
# listeners to process names.
# shellcheck disable=SC2016
run "Sharing services: listening TCP ports" \
  bash -c '
    netstat -an -p tcp 2>/dev/null \
      | awk "/LISTEN/ && \$4 !~ /^(127\\.|::1\\.|fe80:)/ {n=split(\$4,a,\".\"); if (a[n] ~ /^[0-9]+$/) print a[n]}" \
      | sort -un \
      | sed "s/^/OPEN_TCP_PORT: /" || true
    lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null \
      | awk "NR>1 {print \$1, \$9}" \
      | sort -u \
      | while read -r proc addr; do
          [[ -z "$proc" ]] && continue
          echo "LISTEN: $proc $addr"
          case "$addr" in
            \*:*|0.0.0.0:*|\[::\]:*)
              case "$proc" in
                ControlCe*|rapportd|sharingd) ;;
                *) echo "USER_WILDCARD_LISTEN: $proc $addr" ;;
              esac
              ;;
          esac
        done || true
  '

# shellcheck disable=SC2016
run "Account hygiene" \
  bash -c '
    u=$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null || echo not-set)
    echo "AUTOLOGIN: $u"
    g=$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || echo not-set)
    echo "GUEST: $g"
    s=$(defaults -currentHost read com.apple.screensaver askForPassword 2>/dev/null || echo unknown)
    echo "SCREENSAVER_ASKPASSWORD: $s"
    admins=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed "s/^GroupMembership: //" || echo unknown)
    echo "ADMINS: $admins"
  '

run --timeout 60 "Persistence items: code-signing spot-check" \
  bash "$SCRIPT_DIR/lib-assess.sh"

collect_jobs
finish_report
