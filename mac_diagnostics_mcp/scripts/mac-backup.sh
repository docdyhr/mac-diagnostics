#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

# mac-backup.sh — Time Machine health: destination, last-backup age,
# in-progress state, local snapshot usage.
#
# All checks are cheap (tmutil/defaults/diskutil, no log show). Every check
# emits a normalized KEY: value line; the findings block parses only those.

STDOUT_MODE=0
OUTDIR=""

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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-backup.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-backup-$(date +%Y%m%d-%H%M%S)"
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
run() {
  local title="$1"
  shift

  local timeout_secs=20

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
  echo "macOS Backup (Time Machine) Health Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

# tmutil needs Full Disk Access for some verbs; normalize failures to
# "unknown"/"none" so findings degrade gracefully instead of lying.
# shellcheck disable=SC2016
run "Time Machine configuration and status" \
  bash -c '
    dest=$(tmutil destinationinfo 2>/dev/null | grep -E "^(Name|Mount Point)" | sed "s/^[^:]*: *//" | paste -sd " / " - || true)
    echo "DESTINATION: ${dest:-none}"
    running=$(tmutil status 2>/dev/null | grep -c "\"Running\" = 1" || true)
    echo "BACKUP_RUNNING: $([ "$running" -gt 0 ] && echo yes || echo no)"
    auto=$(defaults read /Library/Preferences/com.apple.TimeMachine AutoBackup 2>/dev/null || echo unknown)
    echo "AUTO_BACKUP: $auto"
  '

# Last backup age: the latestbackup path ends in YYYY-MM-DD-HHMMSS.
# shellcheck disable=SC2016
run "Last successful backup" \
  bash -c '
    latest=$(tmutil latestbackup 2>/dev/null || true)
    if [[ -z "$latest" ]]; then
      echo "LAST_BACKUP: none"
      echo "LAST_BACKUP_AGE_DAYS: none"
    else
      echo "LAST_BACKUP: $latest"
      stamp=$(basename "$latest")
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

# Machine-readable findings, parsed only from the normalized KEY: lines.
FINDINGS=$(
  section "Machine-readable findings"

  if grep -q '^DESTINATION: none' "$REPORT"; then
    finding CRIT backup "no Time Machine destination configured — data is not being backed up"
  fi

  if grep -q '^AUTO_BACKUP: 0' "$REPORT"; then
    finding WARN backup "Time Machine automatic backups are disabled"
  fi

  age=$(grep -oE '^LAST_BACKUP_AGE_DAYS: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if grep -q '^LAST_BACKUP: none' "$REPORT" && ! grep -q '^DESTINATION: none' "$REPORT"; then
    finding WARN backup "a destination is configured but no completed backup was found"
  elif [[ "$age" =~ ^[0-9]+$ ]]; then
    if (( age > 7 )); then
      finding CRIT backup "last successful Time Machine backup is ${age} days old"
    elif (( age > 3 )); then
      finding WARN backup "last successful Time Machine backup is ${age} days old"
    else
      finding INFO backup "last successful Time Machine backup is ${age} day(s) old"
    fi
  fi

  if grep -q '^BACKUP_RUNNING: yes' "$REPORT"; then
    finding INFO backup "a Time Machine backup is running right now"
  fi

  snaps=$(grep -oE '^LOCAL_SNAPSHOTS: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$snaps" =~ ^[0-9]+$ ]] && (( snaps > 0 )); then
    finding --suggest "storage_breakdown" INFO backup "${snaps} local Time Machine snapshot(s) present — they consume purgeable disk space"
  else
    finding INFO backup "no local Time Machine snapshots"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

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

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
