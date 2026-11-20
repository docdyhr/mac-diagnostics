#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
VERBOSE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-disk-health.sh

Check disk health (SMART status), free space, and Time Machine state.

Usage:
  $0 [options]

Options:
  --verbose      Include detailed per-partition info for all disks
  --out PATH     Output folder
  --stdout       Print report to stdout when done (used by MCP server)
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verbose) VERBOSE=1; shift ;;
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
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-disk-health.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-disk-health-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently instead of sequentially so total wall time
# is bounded by the slowest single command rather than their sum — a
# sequential run of several ~45s-bounded checks can exceed the MCP
# client's ~240s call timeout.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *"log show"*|*"pmset -g log"*) timeout_secs=35 ;;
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
  echo "macOS Disk Health Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "Disk free space (human-readable)" df -h

run "Disk listing" diskutil list

run "Boot volume info" diskutil info /

run "SMART status for all physical disks" \
  bash -c "diskutil list | grep -E '^/dev/disk[0-9]+\s' | awk '{print \$1}' | while read disk; do echo \"--- \$disk ---\"; diskutil info \"\$disk\" | grep -Ei 'SMART Status|Device Identifier|Device Node|Media Name|Protocol|Total Size'; echo; done"

run "NVMe / SSD storage details" \
  system_profiler SPNVMeDataType

run "Storage volumes overview" \
  system_profiler SPStorageDataType

run "10 largest directories in home folder" \
  bash -c "du -sh ~/*/ 2>/dev/null | sort -rh | head -10 || echo 'Unable to enumerate home subdirectories'"

run "Time Machine status" \
  tmutil status

run "Time Machine latest backup" \
  bash -c "tmutil latestbackup 2>/dev/null || echo 'No Time Machine backup found or not configured'"

run "Time Machine destinations" \
  bash -c "tmutil destinationinfo 2>/dev/null || echo 'No Time Machine destinations configured'"

run "Local Time Machine snapshots" \
  bash -c "tmutil listlocalsnapshots / 2>/dev/null || echo 'No local snapshots'"

if [[ "$VERBOSE" -eq 1 ]]; then
  run "Detailed info for all disk nodes" \
    bash -c "diskutil list | grep -E '^/dev/(disk|synthesized)' | awk '{print \$1}' | while read node; do echo \"--- \$node ---\"; diskutil info \"\$node\"; echo; done"
fi

collect_jobs

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if grep -q 'SMART Status: Failing' "$REPORT"; then
    finding CRIT disk "a disk reports SMART Status: Failing — back up immediately"
  elif grep -q 'SMART Status: Verified' "$REPORT"; then
    finding INFO disk "SMART status verified on all checked disks"
  fi

  disk_pct=$(df -H / | awk 'NR==2 {gsub(/%/, "", $5); print $5}')
  if [[ "$disk_pct" =~ ^[0-9]+$ ]]; then
    if (( disk_pct >= 95 )); then
      finding --suggest "storage_breakdown" CRIT disk "boot volume / is ${disk_pct}% full"
    elif (( disk_pct >= 85 )); then
      finding --suggest "storage_breakdown" WARN disk "boot volume / is ${disk_pct}% full"
    else
      finding INFO disk "boot volume / is ${disk_pct}% full"
    fi
  fi

  snapshots=$(tmutil listlocalsnapshots / 2>/dev/null | grep -c 'com.apple.TimeMachine' || true)
  if [[ "$snapshots" =~ ^[0-9]+$ ]] && (( snapshots > 0 )); then
    finding INFO disk "${snapshots} local Time Machine snapshot(s) present (auto-managed)"
  fi

  if grep -q 'No Time Machine backup found' "$REPORT"; then
    finding WARN backup "no Time Machine backup found — data is not being backed up"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. SMART status:
   - "SMART Status: Verified"  → drive is healthy
   - "SMART Status: Failing"   → drive failure imminent — back up NOW

2. Free space (df -h):
   - macOS needs 10–15% free for optimal performance (swap space)
   - Very low free space degrades performance significantly
   - Tip: check ~/Library/Caches and ~/Downloads for large files

3. Common space hogs:
   - Xcode derived data / simulators: ~/Library/Developer
   - Docker disk images: ~/Library/Containers/com.docker.docker
   - Local Time Machine snapshots (auto-managed by macOS)
   - VM disk images: ~/Parallels, ~/UTM
   - brew caches: ~/Library/Caches/Homebrew
   - npm / pip package caches

4. Reclaim Xcode space:
   xcrun simctl delete unavailable
   rm -rf ~/Library/Developer/Xcode/DerivedData

5. Time Machine:
   - If backup stalls: sudo tmutil stopbackup && sudo tmutil startbackup
   - Local snapshots auto-delete when disk is full (normal behavior)
   - List snapshots: tmutil listlocalsnapshots /

6. For interactive cleanup:
   System Settings → General → Storage → Manage

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
