#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

# mac-security.sh — read-only audit of macOS security posture.
#
# Sections: core protection (FileVault / SIP / Gatekeeper / XProtect),
# application firewall, sharing services and listening ports, account
# hygiene, and a code-signing spot-check of persistence items.
#
# All checks are cheap (no log show), so there is no conditional-depth
# gating here. Every check emits a normalized KEY: value line in the report;
# the findings block parses only those lines, never prose.

STDOUT_MODE=0
OUTDIR=""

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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-security.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-security-$(date +%Y%m%d-%H%M%S)"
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
# The code-signing spot-check runs codesign/spctl per persistence item, so
# it gets a larger budget; everything else is sub-second.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *codesign*) timeout_secs=60 ;;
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
  echo "macOS Security Audit Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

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

# shellcheck disable=SC2016
run "Sharing services: listening TCP ports" \
  bash -c 'lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk "NR>1 {print \$1, \$9}" | sort -u | sed "s/^/LISTEN: /" || echo "LISTEN: none"'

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

# Spot-check third-party persistence items: is the binary present, signed,
# and not living in a temp-like path? Apple items (com.apple.*) are skipped.
# Emits normalized lines: ITEM_STATUS|<plist name>|<program>|<status>
# with status SIGNED / UNSIGNED / MISSING / TEMP-PATH / NO-PROGRAM.
# shellcheck disable=SC2016
run "Persistence items: code-signing spot-check (codesign)" \
  bash -c '
    shopt -s nullglob
    seen=""
    count=0
    for plist in ~/Library/LaunchAgents/*.plist \
                 /Library/LaunchAgents/*.plist \
                 /Library/LaunchDaemons/*.plist; do
      name=$(basename "$plist")
      case "$name" in com.apple.*) continue ;; esac
      prog=$(/usr/libexec/PlistBuddy -c "Print :Program" "$plist" 2>/dev/null \
        || /usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$plist" 2>/dev/null \
        || echo "")
      if [[ -z "$prog" ]]; then
        echo "ITEM_STATUS|$name||NO-PROGRAM"
        continue
      fi
      case " $seen " in *" $prog "*) continue ;; esac
      seen="$seen $prog"
      count=$((count + 1))
      (( count > 40 )) && { echo "ITEM_STATUS|(truncated)||CAPPED-AT-40"; break; }
      if [[ ! -e "$prog" ]]; then
        echo "ITEM_STATUS|$name|$prog|MISSING"
        continue
      fi
      case "$prog" in
        /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*)
          echo "ITEM_STATUS|$name|$prog|TEMP-PATH"
          continue
          ;;
      esac
      # Scripts cannot be code-signed; being unsigned is expected for them.
      case "$prog" in
        *.sh|*.py|*.pl|*.rb|*.command)
          echo "ITEM_STATUS|$name|$prog|SCRIPT"
          continue
          ;;
      esac
      if head -c 2 "$prog" 2>/dev/null | grep -q '^#!'; then
        echo "ITEM_STATUS|$name|$prog|SCRIPT"
        continue
      fi
      if codesign -v "$prog" 2>/dev/null; then
        echo "ITEM_STATUS|$name|$prog|SIGNED"
      else
        echo "ITEM_STATUS|$name|$prog|UNSIGNED"
      fi
    done
  '

collect_jobs

# Machine-readable findings, parsed only from the normalized KEY: lines.
FINDINGS=$(
  section "Machine-readable findings"

  if grep -q '^FILEVAULT: FileVault is Off' "$REPORT"; then
    finding CRIT security "FileVault is off — the boot volume is not encrypted"
  elif grep -q '^FILEVAULT: FileVault is On' "$REPORT"; then
    finding INFO security "FileVault is on"
  fi

  if grep -qi '^SIP: .*disabled' "$REPORT"; then
    finding CRIT security "System Integrity Protection (SIP) is disabled"
  elif grep -qi '^SIP: .*enabled' "$REPORT"; then
    finding INFO security "System Integrity Protection (SIP) is enabled"
  fi

  if grep -q '^GATEKEEPER: assessments disabled' "$REPORT"; then
    finding WARN security "Gatekeeper assessments are disabled — unsigned apps run without prompting"
  elif grep -q '^GATEKEEPER: assessments enabled' "$REPORT"; then
    finding INFO security "Gatekeeper assessments are enabled"
  fi

  xv=$(grep -oE '^XPROTECT_VERSION: .+' "$REPORT" | head -1 | cut -d' ' -f2- || true)
  [[ -n "$xv" ]] && finding INFO security "XProtect definitions version: $xv"

  if grep -qi '^FIREWALL_STATE: .*disabled' "$REPORT"; then
    finding WARN network "application firewall is disabled"
  elif grep -qi '^FIREWALL_STATE: .*enabled' "$REPORT"; then
    finding INFO network "application firewall is enabled"
  fi
  if grep -qi '^FIREWALL_STEALTH: .*disabled' "$REPORT"; then
    finding INFO network "firewall stealth mode is off — the Mac answers pings and probe packets"
  fi

  # Listening ports that map to sharing services.
  if grep -qE '^LISTEN: .*:22$' "$REPORT"; then
    finding WARN network "Remote Login (SSH) is on — something is listening on port 22"
  fi
  if grep -qE '^LISTEN: .+ :5900$' "$REPORT"; then
    finding WARN network "Screen Sharing / VNC is on — a service is listening on port 5900"
  fi
  if grep -qE '^LISTEN: .+ :3283$' "$REPORT"; then
    finding WARN network "Remote Management (ARD) is on — a service is listening on port 3283"
  fi
  if grep -qE '^LISTEN: .+ :548$' "$REPORT"; then
    finding WARN network "File Sharing (AFP) is on — a service is listening on port 548"
  fi

  autologin=$(grep -oE '^AUTOLOGIN: .+' "$REPORT" | head -1 | cut -d' ' -f2- || true)
  if [[ -n "$autologin" && "$autologin" != "not-set" ]]; then
    finding WARN security "automatic login is enabled for user '$autologin' — anyone can boot straight in"
  fi

  if grep -qE '^GUEST: (1|true|yes)$' "$REPORT"; then
    finding WARN security "guest account is enabled"
  fi

  if grep -q '^SCREENSAVER_ASKPASSWORD: 0' "$REPORT"; then
    finding WARN security "no password is required after sleep or the screensaver"
  fi

  admins=$(grep -oE '^ADMINS: .+' "$REPORT" | head -1 | cut -d' ' -f2- || true)
  if [[ -n "$admins" && "$admins" != "unknown" ]]; then
    nadmins=$(echo "$admins" | wc -w | tr -d ' ')
    finding INFO security "${nadmins} admin user(s): ${admins}"
  fi

  # Persistence spot-check results.
  unsigned=$(grep -c '|UNSIGNED$' "$REPORT" || true)
  missing=$(grep -c '|MISSING$' "$REPORT" || true)
  temp_path=$(grep -c '|TEMP-PATH$' "$REPORT" || true)
  scripts_n=$(grep -c '|SCRIPT$' "$REPORT" || true)

  if (( scripts_n > 0 )); then
    finding INFO startup "${scripts_n} persistence item(s) run unsigned scripts (expected for .sh; verify they are yours)"
  fi

  if (( unsigned > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding --suggest "investigate_startup_items" WARN startup "unsigned binary in persistence item $name: $prog"
    done < <(grep '|UNSIGNED$' "$REPORT" | head -5)
    (( unsigned > 5 )) && finding WARN startup "...and $((unsigned - 5)) more unsigned persistence item(s) — see report"
  fi
  if (( temp_path > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding --suggest "investigate_startup_items" WARN startup "persistence item $name runs from a temp path: $prog"
    done < <(grep '|TEMP-PATH$' "$REPORT" | head -5)
  fi
  if (( missing > 0 )); then
    finding INFO startup "${missing} persistence item(s) point at missing binaries (stale entries)"
  fi
  if (( unsigned == 0 && temp_path == 0 )); then
    finding INFO startup "all checked third-party persistence items are signed and in sane locations"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. CRIT findings first: FileVault off or SIP disabled means the machine's
   baseline protections are down.
2. Listening ports: a WARN for port 22/5900/3283/548 only means the service
   is on — check whether the user actually needs it.
3. Unsigned or temp-path persistence items are the classic macOS malware
   shape; investigate_startup_items gives the full launch services picture.
4. This audit is a snapshot of built-in controls, not a malware scan.

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
