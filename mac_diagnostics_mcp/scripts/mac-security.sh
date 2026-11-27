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
  if grep -qiE '^FIREWALL_STEALTH: .*(disabled|is off)' "$report_file"; then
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

  # sysadminctl is authoritative on current macOS; the askForPassword key is
  # often absent there, so it is only a fallback.
  local lock_delay
  lock_delay=$(grep -oE '^SCREENLOCK_DELAY: [a-z0-9]+' "$report_file" | awk '{print $2}' | head -1 || true)
  if [[ "$lock_delay" == "off" ]]; then
    finding WARN security "no password is required after sleep or the screensaver"
  elif [[ "$lock_delay" =~ ^[0-9]+$ ]] && (( lock_delay > 300 )); then
    finding INFO security "password is required only ${lock_delay}s after sleep or the screensaver starts"
  elif [[ -z "$lock_delay" || "$lock_delay" == "unknown" ]] && grep -q '^SCREENSAVER_ASKPASSWORD: 0' "$report_file"; then
    finding WARN security "no password is required after sleep or the screensaver"
  fi

  local admins nadmins
  admins=$(grep -oE '^ADMINS: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
  if [[ -n "$admins" && "$admins" != "unknown" ]]; then
    nadmins=$(echo "$admins" | wc -w | tr -d ' ')
    finding INFO security "${nadmins} admin user(s): ${admins}"
  fi

  # Persistence spot-check results from lib-assess.sh.
  emit_persistence_findings "$report_file" "investigate_startup_items"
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
    sl=$(sysadminctl -screenLock status 2>&1 || true)
    echo "SCREENLOCK: ${sl##*] }"
    case "$sl" in
      *"delay is immediate"*) d=0 ;;
      *"delay is "*" seconds"*) d=${sl##*delay is }; d=${d%% seconds*} ;;
      *"screenLock is off"*) d=off ;;
      *) d=unknown ;;
    esac
    echo "SCREENLOCK_DELAY: $d"
    admins=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed "s/^GroupMembership: //" || echo unknown)
    echo "ADMINS: $admins"
  '

run --timeout 60 "Persistence items: code-signing spot-check" \
  bash "$SCRIPT_DIR/lib-assess.sh"

collect_jobs
finish_report
