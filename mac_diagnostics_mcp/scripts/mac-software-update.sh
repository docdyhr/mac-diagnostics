#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

# mac-software-update.sh — pending macOS updates, auto-update settings,
# XProtect definition age, and last successful update check.
#
# softwareupdate -l contacts Apple's servers and can take a while — it runs
# as one bounded job. Everything else is instant defaults/file reads.
# Findings parse only normalized KEY: lines, never prose.

STDOUT_MODE=0
OUTDIR=""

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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-software-update.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-software-update-$(date +%Y%m%d-%H%M%S)"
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
# softwareupdate -l talks to Apple's update servers, so it gets a 60s budget.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *softwareupdate*) timeout_secs=60 ;;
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
  echo "macOS Software Update Status Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

# Pending updates. Normalize to PENDING_COUNT + one PENDING: line per label.
# shellcheck disable=SC2016
run "Pending updates (softwareupdate -l)" \
  bash -c '
    out=$(softwareupdate -l 2>&1 || true)
    if echo "$out" | grep -q "No new software available"; then
      echo "PENDING_COUNT: 0"
    else
      labels=$(echo "$out" | grep -oE "Label: [^,]+" | sed "s/Label: //" || true)
      n=$(echo "$labels" | grep -c . || true)
      echo "PENDING_COUNT: $n"
      echo "$labels" | while IFS= read -r l; do
        [[ -n "$l" ]] && echo "PENDING: $l"
      done
      echo "$out" | grep -iE "security|safari" | head -5 || true
    fi
  '

# Auto-update settings and check history.
# shellcheck disable=SC2016
run "Automatic update settings and history" \
  bash -c '
    pref() { defaults read /Library/Preferences/com.apple.SoftwareUpdate "$1" 2>/dev/null || echo unknown; }
    echo "AUTO_CHECK: $(pref AutomaticCheckEnabled)"
    echo "AUTO_DOWNLOAD: $(pref AutomaticDownload)"
    echo "AUTO_INSTALL_MACOS: $(pref AutomaticallyInstallMacOSUpdates)"
    echo "AUTO_INSTALL_CRITICAL: $(pref CriticalUpdateInstall)"
    last=$(pref LastFullSuccessfulDate)
    if [[ "$last" != "unknown" ]]; then
      epoch=$(date -j -f "%Y-%m-%d %H:%M:%S %z" "$last" "+%s" 2>/dev/null || echo 0)
      if (( epoch > 0 )); then
        echo "LAST_CHECK_AGE_DAYS: $(( ($(date +%s) - epoch) / 86400 ))"
      else
        echo "LAST_CHECK_AGE_DAYS: unknown"
      fi
    else
      echo "LAST_CHECK_AGE_DAYS: unknown"
    fi
  '

# XProtect definition freshness: bundle mtime as the age proxy.
# shellcheck disable=SC2016
run "XProtect definition freshness" \
  bash -c '
    xb=/Library/Apple/System/Library/CoreServices/XProtect.bundle
    if [[ -d "$xb" ]]; then
      mtime=$(stat -f %m "$xb" 2>/dev/null || echo 0)
      if (( mtime > 0 )); then
        echo "XPROTECT_AGE_DAYS: $(( ($(date +%s) - mtime) / 86400 ))"
      else
        echo "XPROTECT_AGE_DAYS: unknown"
      fi
    else
      echo "XPROTECT_AGE_DAYS: unknown"
    fi
  '

collect_jobs

# Machine-readable findings, parsed only from the normalized KEY: lines.
FINDINGS=$(
  section "Machine-readable findings"

  pending=$(grep -oE '^PENDING_COUNT: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$pending" =~ ^[0-9]+$ ]]; then
    if (( pending == 0 )); then
      finding INFO updates "macOS is up to date — no pending updates"
    else
      sec=$(grep -c '^PENDING: .*\(Security\|Safari\)' "$REPORT" 2>/dev/null || true)
      if [[ "$sec" =~ ^[0-9]+$ ]] && (( sec > 0 )); then
        finding CRIT updates "${pending} pending update(s), ${sec} security-related — install soon"
      else
        finding WARN updates "${pending} pending macOS update(s)"
      fi
      while IFS= read -r line; do
        finding INFO updates "pending: ${line#PENDING: }"
      done < <(grep '^PENDING: ' "$REPORT" | head -5)
    fi
  fi

  if grep -q '^AUTO_CHECK: 0' "$REPORT"; then
    finding WARN updates "automatic update checking is disabled"
  fi
  if grep -q '^AUTO_INSTALL_CRITICAL: 0' "$REPORT"; then
    finding WARN security "automatic installation of critical security updates (XProtect etc.) is disabled"
  fi

  xage=$(grep -oE '^XPROTECT_AGE_DAYS: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$xage" =~ ^[0-9]+$ ]]; then
    if (( xage > 14 )); then
      finding WARN security "XProtect definitions are ${xage} days old"
    else
      finding INFO security "XProtect definitions are ${xage} day(s) old"
    fi
  fi

  lage=$(grep -oE '^LAST_CHECK_AGE_DAYS: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$lage" =~ ^[0-9]+$ ]] && (( lage > 7 )); then
    finding WARN updates "last successful update check was ${lage} days ago"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. Security-labeled pending updates are the only CRIT here — everything else
   is hygiene.
2. Install from System Settings → General → Software Update; this tool never
   installs anything.
3. XProtect should update itself within days; an old bundle usually means
   critical-update installation is disabled or the Mac is rarely online.

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
