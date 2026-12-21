#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-software-update.sh — pending macOS updates, auto-update settings,
# XProtect definition age, and last successful update check.
#
# softwareupdate -l contacts Apple's servers and can take a while — it runs
# as one bounded job. Everything else is instant defaults/file reads.
# Findings parse only normalized KEY: lines, never prose.

usage() {
  cat <<EOF
mac-software-update.sh

Software update status: pending macOS updates, automatic-update settings,
XProtect definition age, and last successful update check.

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

  local pending sec line xage lage
  pending=$(get_metric_int PENDING_COUNT "$report_file")
  if grep -q '^PENDING_COUNT: unknown' "$report_file"; then
    finding WARN updates "software update check failed (offline or Apple's catalog unreachable) — pending updates unknown"
  elif [[ "$pending" =~ ^[0-9]+$ ]]; then
    if (( pending == 0 )); then
      finding INFO updates "macOS is up to date — no pending updates"
    else
      sec=$(grep -ciE '^PENDING: .*(Security|Safari)' "$report_file" 2>/dev/null || true)
      if [[ "$sec" =~ ^[0-9]+$ ]] && (( sec > 0 )); then
        finding CRIT updates "${pending} pending update(s), ${sec} security-related — install soon"
      else
        finding WARN updates "${pending} pending macOS update(s)"
      fi
      while IFS= read -r line; do
        finding INFO updates "pending: ${line#PENDING: }"
      done < <(grep '^PENDING: ' "$report_file" | head -5 || true)
    fi
  fi

  if grep -qE '^AUTO_(CHECK|DOWNLOAD|INSTALL_MACOS|INSTALL_CRITICAL): unknown' "$report_file"; then
    finding WARN updates "automatic update settings could not be read"
  fi
  if grep -q '^AUTO_CHECK: 0' "$report_file"; then
    finding WARN updates "automatic update checking is disabled"
  fi
  if grep -q '^AUTO_INSTALL_CRITICAL: 0' "$report_file"; then
    finding WARN security "automatic installation of critical security updates (XProtect etc.) is disabled"
  fi

  emit_xprotect_findings "$report_file"

  xage=$(get_metric_int XPROTECT_AGE_DAYS "$report_file")
  if [[ "$xage" =~ ^[0-9]+$ ]]; then
    if (( xage > 14 )); then
      finding WARN security "XProtect definitions are ${xage} days old"
    else
      finding INFO security "XProtect definitions are ${xage} day(s) old"
    fi
  fi

  lage=$(get_metric_int LAST_CHECK_AGE_DAYS "$report_file")
  if [[ "$lage" =~ ^[0-9]+$ ]] && (( lage > 7 )); then
    finding WARN updates "last successful update check was ${lage} days ago"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Security-labeled pending updates are the only CRIT here — everything else
   is hygiene.
2. Install from System Settings -> General -> Software Update; this tool never
   installs anything.
3. XProtect should update itself within days; an old bundle usually means
   critical-update installation is disabled or the Mac is rarely online.

EOF
}

check_findings_fixture
init_report "mac-software-update" "macOS Software Update Status Report"

# Pending updates. Normalize to PENDING_COUNT + one PENDING: line per label.
# shellcheck disable=SC2016
run --timeout 60 "Pending updates (softwareupdate -l)" \
  /bin/bash -c '
    out=$(softwareupdate -l 2>&1 || true)
    labels=$(printf "%s\n" "$out" | sed -nE "s/^[[:space:]]*\* Label: //p" || true)
    if [[ -z "$labels" ]]; then
      labels=$(printf "%s\n" "$out" | grep -oE "Label: [^,]+" | sed "s/Label: //" || true)
    fi
    if echo "$out" | grep -q "No new software available"; then
      echo "PENDING_COUNT: 0"
    elif [[ -n "$labels" ]]; then
      n=$(echo "$labels" | grep -c . || true)
      echo "PENDING_COUNT: $n"
      echo "$labels" | while IFS= read -r l; do
        [[ -n "$l" ]] && echo "PENDING: $l"
      done
      echo "$out" | grep -iE "security|safari" | head -5 || true
    else
      # Neither the explicit "no updates" message nor any label: the check
      # failed (offline, catalog error, timeout). Never report up to date.
      echo "$out" | head -5
      echo "PENDING_COUNT: unknown"
      echo "CHECK_STATE: unknown pending update list could not be read"
    fi
  '

# Auto-update settings and check history.
# shellcheck disable=SC2016
run "Automatic update settings and history" \
  /bin/bash -c '
    # A missing key is "not_set" (macOS applies its default) only when the
    # preferences themselves read: a file that is not there has no keys, one
    # that cannot be read leaves every setting unknown.
    dom="$1"
    if [[ ! -e "$dom.plist" ]] || defaults read "$dom" >/dev/null 2>&1; then
      missing=not_set
    else
      missing=unknown
    fi
    pref() { defaults read "$dom" "$1" 2>/dev/null || echo "$missing"; }
    echo "AUTO_CHECK: $(pref AutomaticCheckEnabled)"
    echo "AUTO_DOWNLOAD: $(pref AutomaticDownload)"
    echo "AUTO_INSTALL_MACOS: $(pref AutomaticallyInstallMacOSUpdates)"
    echo "AUTO_INSTALL_CRITICAL: $(pref CriticalUpdateInstall)"
    unread=""
    if [[ "$missing" == "unknown" ]]; then
      unread="automatic-update settings"
    fi
    last=$(pref LastFullSuccessfulDate)
    if [[ "$last" != "unknown" && "$last" != "not_set" ]]; then
      epoch=$(date -j -f "%Y-%m-%d %H:%M:%S %z" "$last" "+%s" 2>/dev/null || echo 0)
      if (( epoch > 0 )); then
        echo "LAST_CHECK_AGE_DAYS: $(( ($(date +%s) - epoch) / 86400 ))"
      else
        echo "LAST_CHECK_AGE_DAYS: unknown"
        unread="${unread:+$unread, }a parseable last successful check date"
      fi
    else
      echo "LAST_CHECK_AGE_DAYS: $last"
    fi
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown $unread could not be read"
    fi
  ' _ "${MAC_DIAG_SU_PREFS_DOMAIN:-/Library/Preferences/com.apple.SoftwareUpdate}"

# XProtect definition freshness. macOS 15+ ships `xprotect version`, which
# reports the real install date; directory mtimes do not track updates, so
# the Info.plist mtime is only the fallback.
# shellcheck disable=SC2016
run "XProtect definition freshness" \
  /bin/bash -c '
    xb=/Library/Apple/System/Library/CoreServices/XProtect.bundle
    xv=$(xprotect version 2>/dev/null || true)
    inst=$(printf "%s\n" "$xv" | grep -oE "Installed: [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}" | head -1 | cut -d" " -f2- || true)
    iepoch=0
    if [[ -n "$inst" ]]; then
      iepoch=$(date -j -f "%Y-%m-%d %H:%M:%S %z" "$inst" "+%s" 2>/dev/null || echo 0)
    fi
    if (( iepoch > 0 )); then
      echo "$xv"
      echo "XPROTECT_SOURCE: xprotect version"
      echo "XPROTECT_AGE_DAYS: $(( ($(date +%s) - iepoch) / 86400 ))"
    elif [[ -f "$xb/Contents/Info.plist" ]]; then
      mtime=$(stat -f %m "$xb/Contents/Info.plist" 2>/dev/null || echo 0)
      echo "XPROTECT_SOURCE: Info.plist mtime"
      if (( mtime > 0 )); then
        echo "XPROTECT_AGE_DAYS: $(( ($(date +%s) - mtime) / 86400 ))"
      else
        echo "XPROTECT_AGE_DAYS: unknown"
      fi
    else
      echo "XPROTECT_AGE_DAYS: unknown"
    fi
  '

# Active and legacy XProtect copies: see XPROTECT_VERSIONS_CMD in lib-common.sh.
run "XProtect definition versions (active and legacy copies)" \
  /bin/bash -c "$XPROTECT_VERSIONS_CMD"

collect_jobs
finish_report
