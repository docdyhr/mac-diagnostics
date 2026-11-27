#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-backup.sh — Time Machine health: destination, last-backup age,
# in-progress state, local snapshot usage.
#
# All checks are cheap (tmutil/defaults/diskutil, no log show). Every check
# emits a normalized KEY: value line; the findings block parses only those.

usage() {
  cat <<EOF
mac-backup.sh

Audit Time Machine backup health: destination configured, last successful
backup age, whether a backup is running, and local snapshot usage.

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

  if grep -q '^DESTINATION: none' "$report_file"; then
    finding CRIT backup "no Time Machine destination configured — data is not being backed up"
  fi

  if grep -q '^AUTO_BACKUP: 0' "$report_file"; then
    finding WARN backup "Time Machine automatic backups are disabled"
  fi

  local age snaps
  age=$(grep -oE '^LAST_BACKUP_AGE_DAYS: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  if grep -q '^LAST_BACKUP: none' "$report_file" && ! grep -q '^DESTINATION: none' "$report_file"; then
    finding WARN backup "a destination is configured but no completed backup was found"
  elif grep -q '^LAST_BACKUP: unknown' "$report_file" && ! grep -q '^DESTINATION: none' "$report_file"; then
    finding WARN backup "last backup could not be read (destination unreachable, or Full Disk Access missing)"
  elif [[ "$age" =~ ^[0-9]+$ ]]; then
    if (( age > 7 )); then
      finding CRIT backup "last successful Time Machine backup is ${age} days old"
    elif (( age > 3 )); then
      finding WARN backup "last successful Time Machine backup is ${age} days old"
    else
      finding INFO backup "last successful Time Machine backup is ${age} day(s) old"
    fi
  fi

  if grep -q '^BACKUP_RUNNING: yes' "$report_file"; then
    finding INFO backup "a Time Machine backup is running right now"
  fi

  snaps=$(grep -oE '^LOCAL_SNAPSHOTS: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$snaps" =~ ^[0-9]+$ ]] && (( snaps > 0 )); then
    finding --suggest "storage_breakdown" INFO backup "${snaps} local Time Machine snapshot(s) present — they consume purgeable disk space"
  else
    finding INFO backup "no local Time Machine snapshots"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. No destination or automatic backups off are the critical findings —
   everything else is about freshness.
2. Local snapshots are normal and auto-managed, but on a nearly-full disk
   they are reclaimable space (see storage_breakdown).
3. If tmutil shows "unknown" values, the calling process likely lacks Full
   Disk Access — the report says so rather than guessing.

EOF
}

check_findings_fixture
init_report "mac-backup" "macOS Backup (Time Machine) Health Report"

# tmutil needs Full Disk Access for some verbs; normalize failures to
# "unknown"/"none" so findings degrade gracefully instead of lying.
# shellcheck disable=SC2016
run "Time Machine configuration and status" \
  bash -c '
    dest=$(tmutil destinationinfo 2>/dev/null | grep -E "^(Name|Mount Point)" | sed "s/^[^:]*: *//" | paste -sd " / " - || true)
    echo "DESTINATION: ${dest:-none}"
    running=$(tmutil status 2>/dev/null | grep -cE "^[[:space:]]*\"?Running\"? = 1;" || true)
    echo "BACKUP_RUNNING: $([ "$running" -gt 0 ] && echo yes || echo no)"
    auto=$(defaults read /Library/Preferences/com.apple.TimeMachine AutoBackup 2>/dev/null || echo unknown)
    echo "AUTO_BACKUP: $auto"
  '

# Last backup age: the latestbackup path ends in YYYY-MM-DD-HHMMSS, with a
# ".backup" suffix on APFS destinations (Big Sur+). tmutil exits 0 even when
# it fails ("Failed to mount backup destination"), so only a path counts as
# a backup; any other output is "unknown", never "none".
# shellcheck disable=SC2016
run "Last successful backup" \
  bash -c '
    raw=$(tmutil latestbackup 2>&1 || true)
    latest=$(printf "%s\n" "$raw" | grep -E "^/" | tail -1 || true)
    if [[ -z "$raw" ]]; then
      echo "LAST_BACKUP: none"
      echo "LAST_BACKUP_AGE_DAYS: none"
    elif [[ -z "$latest" ]]; then
      echo "tmutil: $(printf "%s" "$raw" | head -1)"
      echo "LAST_BACKUP: unknown"
      echo "LAST_BACKUP_AGE_DAYS: unknown"
    else
      echo "LAST_BACKUP: $latest"
      stamp=$(basename "$latest")
      stamp=${stamp%.backup}
      stamp=${stamp%.inprogress}
      epoch=$(date -j -f "%Y-%m-%d-%H%M%S" "$stamp" "+%s" 2>/dev/null || echo 0)
      if [[ "$stamp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}$ ]] && (( epoch > 0 )); then
        echo "LAST_BACKUP_AGE_DAYS: $(( ($(date +%s) - epoch) / 86400 ))"
      else
        echo "LAST_BACKUP_AGE_DAYS: unknown"
      fi
    fi
  '

# shellcheck disable=SC2016
run "Local APFS snapshots" \
  bash -c 'n=$(tmutil listlocalsnapshots / 2>/dev/null | grep -c "com.apple.TimeMachine" || true); echo "LOCAL_SNAPSHOTS: $n"'

collect_jobs
finish_report
