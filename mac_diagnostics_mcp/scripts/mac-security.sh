#!/bin/bash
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
  elif grep -q '^FILEVAULT: unknown' "$report_file"; then
    finding WARN security "FileVault status could not be determined"
  fi

  if grep -qi '^SIP: .*disabled' "$report_file"; then
    finding CRIT security "System Integrity Protection (SIP) is disabled"
  elif grep -q '^SIP: .*Custom Configuration' "$report_file"; then
    # "enabled (Custom Configuration)" and "unknown (Custom Configuration)":
    # either way some protections are off, so this is tested before "enabled".
    finding WARN security "System Integrity Protection (SIP) has a custom configuration — some protections are off"
  elif grep -qi '^SIP: .*enabled' "$report_file"; then
    finding INFO security "System Integrity Protection (SIP) is enabled"
  elif grep -q '^SIP: unknown' "$report_file"; then
    finding WARN security "System Integrity Protection (SIP) status could not be determined"
  fi

  if grep -q '^GATEKEEPER: assessments disabled' "$report_file"; then
    finding WARN security "Gatekeeper assessments are disabled — unsigned apps run without prompting"
  elif grep -q '^GATEKEEPER: assessments enabled' "$report_file"; then
    finding INFO security "Gatekeeper assessments are enabled"
  elif grep -q '^GATEKEEPER: unknown' "$report_file"; then
    finding WARN security "Gatekeeper status could not be determined"
  fi

  emit_xprotect_findings "$report_file" "check_software_updates"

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
  if grep -q '^OPEN_TCP_PORTS: unknown$' "$report_file"; then
    finding WARN network "listening TCP ports could not be read system-wide — sharing services (Remote Login, Screen Sharing, Remote Management, File Sharing) were not assessed"
  fi

  local wildcard_n
  wildcard_n=$(grep -c '^USER_WILDCARD_LISTEN: ' "$report_file" || true)
  if (( wildcard_n > 0 )); then
    finding INFO network "${wildcard_n} third-party user process(es) listening on all interfaces (*:port) — review USER_WILDCARD_LISTEN lines"
  fi

  local autologin
  autologin=$(grep -oE '^AUTOLOGIN: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
  if grep -qE '^(AUTOLOGIN|GUEST): unknown' "$report_file"; then
    finding WARN security "automatic-login and guest-account settings could not be read"
  fi
  if [[ -n "$autologin" && "$autologin" != "not-set" && "$autologin" != "unknown" ]]; then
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
  elif [[ "$lock_delay" == "unknown" ]] && ! grep -q '^SCREENSAVER_ASKPASSWORD: 1' "$report_file"; then
    finding WARN security "screen-lock requirement could not be determined"
  fi

  local admins nadmins
  admins=$(grep -oE '^ADMINS: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
  if [[ -n "$admins" && "$admins" != "unknown" ]]; then
    nadmins=$(echo "$admins" | wc -w | tr -d ' ')
    finding INFO security "${nadmins} admin user(s): ${admins}"
  elif [[ "$admins" == "unknown" ]]; then
    finding WARN security "admin group membership could not be read"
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
   "Could not be read system-wide" says nothing about those services: seen on
   macOS 27.3 when an ancestor process of this script is an ad-hoc-signed
   program (a uv or Homebrew Python running the MCP server, Homebrew's bash
   when it starts this script, or a terminal or agent started by one). From a
   shell with no such ancestor, try:
   PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash <this script>
   or check System Settings -> General -> Sharing.
3. Unsigned, non-Homebrew ad-hoc, or temp-path persistence items are the
   classic macOS persistence shape; investigate_startup_items gives the full
   launch services picture.
4. This audit is a snapshot of built-in controls, not a malware scan.

EOF
}

check_findings_fixture
init_report "mac-security" "macOS Security Audit Report"

# shellcheck disable=SC2016
run "Core system protection (FileVault / SIP / Gatekeeper)" \
  /bin/bash -c '
    # An answer is its text on the first line (the line emit_findings reads).
    # The reassuring answer (on / enabled) also needs an exit status the tool
    # gives for it: the same text from a tool that then failed is not a
    # reading. The alarming answer (off / disabled / custom configuration) is
    # kept whatever the exit status, so a real one is never turned into
    # "unknown". Anything else is "unknown"; the raw text follows indented,
    # so it is never read as a marker.
    unread=""
    report() {
      local key="$1" label="$2" raw="$3" answered="$4"
      if [[ "$answered" == yes ]]; then
        echo "$key: $raw"
      else
        echo "$key: unknown"
        if [[ -n "$raw" ]]; then printf "%s\n" "$raw" | sed "s/^/  /"; fi
        unread="${unread:+$unread, }$label"
      fi
    }
    first_line() { printf "%s\n" "$1" | sed -n 1p; }

    # fdesetup(8) documents exit 0 for success, 1 for "FileVault is Off" and
    # 2 for "On but Busy"; every other status is an error.
    rc=0; raw=$(fdesetup status 2>/dev/null) || rc=$?
    answered=no
    case "$(first_line "$raw")" in
      "FileVault is On"*) if (( rc == 0 || rc == 2 )); then answered=yes; fi ;;
      "FileVault is Off"*) answered=yes ;;
    esac
    report FILEVAULT FileVault "$raw" "$answered"

    # csrutil documents no exit statuses; its "enabled" answer comes with
    # exit 0. "disabled" and either "(Custom Configuration)" wording (SIP is
    # partly off) are the alarming answers; any other "enabled" line is what
    # emit_findings reads as enabled.
    rc=0; raw=$(csrutil status 2>/dev/null) || rc=$?
    answered=no
    first=$(first_line "$raw")
    if grep -qE "status: (disabled|(enabled|unknown) \(Custom Configuration\))" <<< "$first"; then
      answered=yes
    elif grep -qE "status: enabled" <<< "$first"; then
      if (( rc == 0 )); then answered=yes; fi
    fi
    report SIP SIP "$raw" "$answered"

    # spctl(8): 0 on success, 1 when an operation failed, 2 on bad arguments.
    # It exits 1 when it answers "assessments disabled".
    rc=0; raw=$(spctl --status 2>/dev/null) || rc=$?
    answered=no
    case "$(first_line "$raw")" in
      "assessments enabled"*) if (( rc == 0 )); then answered=yes; fi ;;
      "assessments disabled"*) answered=yes ;;
    esac
    report GATEKEEPER Gatekeeper "$raw" "$answered"
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown $unread could not be determined"
    fi
  '

# Active and legacy XProtect copies: see XPROTECT_VERSIONS_CMD in lib-common.sh.
run "XProtect definition versions (active and legacy copies)" \
  /bin/bash -c "$XPROTECT_VERSIONS_CMD"

# shellcheck disable=SC2016
run "Application firewall" \
  /bin/bash -c '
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
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$1/lib-common.sh" || exit 1
    # netstat and lsof are bounded inside the job, so a hung one still leaves
    # the other'"'"'s rows and the unknown marker.
    # Seen on macOS 27.3: netstat gets no TCP row at all, with exit 0, when
    # one of its ancestor processes is an ad-hoc-signed program (the uv Python
    # running the MCP server). A Mac in use is assumed to have TCP sockets
    # open, so no row is taken as unread, not as "no sharing service". A port
    # netstat did list is reported whatever its exit status.
    ns_rc=0
    ns=$(run_with_timeout 8 netstat -an -p tcp 2>/dev/null) || ns_rc=$?
    printf "%s\n" "$ns" \
      | awk "/LISTEN/ && \$4 !~ /^(127\\.|::1\\.|fe80:)/ {n=split(\$4,a,\".\"); if (a[n] ~ /^[0-9]+$/) print a[n]}" \
      | sort -un \
      | sed "s/^/OPEN_TCP_PORT: /" || true
    lsof_rc=0
    lsof_out=$(run_with_timeout 6 lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null) || lsof_rc=$?
    if [[ $lsof_rc -eq 124 ]]; then
      echo "lsof timed out: the LISTEN lines below may be incomplete."
    fi
    printf "%s\n" "$lsof_out" \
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
    tcp_rows=$(printf "%s\n" "$ns" | grep -cE "^tcp" || true)
    why=""
    if [[ $ns_rc -eq 124 ]]; then
      why="netstat timed out"
    elif [[ $ns_rc -ne 0 ]]; then
      why="netstat exited $ns_rc"
    elif [[ "${tcp_rows:-0}" -eq 0 ]]; then
      why="netstat listed no TCP sockets"
    fi
    if [[ -n "$why" ]]; then
      echo "OPEN_TCP_PORTS: unknown"
      echo "CHECK_STATE: unknown system-wide listening TCP ports could not be read ($why)"
    fi
  ' _ "$SCRIPT_DIR"

# shellcheck disable=SC2016
run "Account hygiene" \
  /bin/bash -c '
    # A missing key is "not-set" only when the preferences themselves read:
    # a file that is not there has no keys, one that cannot be read is unknown.
    dom="$1"
    unread=""
    if [[ ! -e "$dom.plist" ]] || defaults read "$dom" >/dev/null 2>&1; then
      missing=not-set
    else
      missing=unknown
      unread="login window settings"
    fi
    u=$(defaults read "$dom" autoLoginUser 2>/dev/null || echo "$missing")
    echo "AUTOLOGIN: $u"
    g=$(defaults read "$dom" GuestEnabled 2>/dev/null || echo "$missing")
    echo "GUEST: $g"
    # Often absent on current macOS, where sysadminctl below is authoritative.
    s=$(defaults -currentHost read com.apple.screensaver askForPassword 2>/dev/null || echo not-set)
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
    if [[ "$d" == "unknown" && "$s" != "0" && "$s" != "1" ]]; then
      unread="${unread:+$unread, }screen-lock setting"
    fi
    admins_rc=0
    admins_raw=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null) || admins_rc=$?
    admins=$(printf "%s\n" "$admins_raw" | sed -n "s/^GroupMembership: //p" | head -1)
    if (( admins_rc != 0 )) || [[ -z "$admins" ]]; then
      admins=unknown
      unread="${unread:+$unread, }admin group"
    fi
    echo "ADMINS: $admins"
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown $unread could not be read"
    fi
  ' _ "${MAC_DIAG_LOGINWINDOW_PREFS_DOMAIN:-/Library/Preferences/com.apple.loginwindow}"

run --timeout 60 "Persistence items: code-signing spot-check" \
  /bin/bash "$SCRIPT_DIR/lib-assess.sh"

collect_jobs
finish_report
