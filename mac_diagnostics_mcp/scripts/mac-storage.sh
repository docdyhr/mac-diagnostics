#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

# mac-storage.sh — what is actually consuming the boot volume.
#
# Answers "the disk is 92% full — full of what?": overall usage, purgeable
# space, local snapshots, and a bounded du of the usual heavy directories.
# Findings parse only normalized KEY: lines, never prose.

STDOUT_MODE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-storage.sh

Storage breakdown: overall usage, purgeable space, local Time Machine
snapshots, and the size of the usual heavyweight directories (Xcode
DerivedData, simulators, Docker, caches, iOS backups, Downloads).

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
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-storage.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-storage-$(date +%Y%m%d-%H%M%S)"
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

# Runs each check concurrently in the background instead of sequentially —
# du on a large directory is the slow part, so each du gets its own bounded
# job and the report is bounded by the slowest single one.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *"du "*) timeout_secs=80 ;;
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
  echo "macOS Storage Breakdown Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

# Overall usage and purgeable space.
# shellcheck disable=SC2016
run "Overall usage and purgeable space" \
  bash -c '
    pct=$(df -H / | awk "NR==2 {gsub(/%/, \"\", \$5); print \$5}")
    echo "BOOT_PCT: ${pct:-unknown}"
    purge=$(diskutil info / 2>/dev/null | grep -oE "\([0-9.]+ GB purgeable\)" | grep -oE "[0-9.]+" | head -1 || true)
    echo "PURGEABLE_GB: ${purge:-unknown}"
    snaps=$(tmutil listlocalsnapshots / 2>/dev/null | grep -c "com.apple.TimeMachine" || true)
    echo "LOCAL_SNAPSHOTS: $snaps"
  '

# The usual heavyweight directories. Each emits CONSUMER_MB: <path> <mb>.
# du gets a per-directory timeout: one slow directory must not kill the
# results for all the others (a directory that times out reports "unknown").
# du -x stays on the boot volume; a truncated du still gives an order of
# magnitude.
# shellcheck disable=SC2016
run "Heavy directories (du, bounded)" \
  bash -c '
    for d in "$HOME/Library/Caches" \
             "$HOME/Library/Developer/Xcode/DerivedData" \
             "$HOME/Library/Developer/CoreSimulator" \
             "$HOME/Library/Containers" \
             "$HOME/Library/Group Containers" \
             "$HOME/Library/Application Support/Docker" \
             "$HOME/Library/Application Support/MobileSync/Backup" \
             "$HOME/Downloads" \
             /Library/Caches; do
      if [[ -d "$d" ]]; then
        mb=$(timeout 8 du -smx "$d" 2>/dev/null | cut -f1 || true)
        echo "CONSUMER_MB: $d ${mb:-unknown}"
      fi
    done
  '

collect_jobs

# Machine-readable findings, parsed only from the normalized KEY: lines.
FINDINGS=$(
  section "Machine-readable findings"

  pct=$(grep -oE '^BOOT_PCT: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$pct" =~ ^[0-9]+$ ]]; then
    if (( pct >= 95 )); then
      finding --suggest "investigate_disk(verbose=true)" CRIT disk "boot volume / is ${pct}% full"
    elif (( pct >= 85 )); then
      finding WARN disk "boot volume / is ${pct}% full"
    else
      finding INFO disk "boot volume / is ${pct}% full"
    fi
  fi

  purge=$(grep -oE '^PURGEABLE_GB: [0-9.]+' "$REPORT" | grep -oE '[0-9.]+' | head -1 || true)
  [[ -n "$purge" ]] && finding INFO disk "${purge} GB is purgeable (snapshots, caches — macOS reclaims it under pressure)"

  snaps=$(grep -oE '^LOCAL_SNAPSHOTS: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$snaps" =~ ^[0-9]+$ ]] && (( snaps > 5 )); then
    finding --suggest "backup_audit" INFO backup "${snaps} local Time Machine snapshots — check backup health if the disk is under pressure"
  fi

  # Flag heavyweight consumers: >=10 GB WARN, >=5 GB INFO.
  while IFS= read -r line; do
    path=$(echo "$line" | sed -E 's/^CONSUMER_MB: (.*) [0-9]+$/\1/')
    mb=$(echo "$line" | grep -oE '[0-9]+$' || true)
    [[ "$mb" =~ ^[0-9]+$ ]] || continue
    gb=$((mb / 1024))
    if (( mb >= 10240 )); then
      finding WARN storage "${path} is using ~${gb} GB"
    elif (( mb >= 5120 )); then
      finding INFO storage "${path} is using ~${gb} GB"
    fi
  done < <(grep '^CONSUMER_MB: ' "$REPORT")
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. Purgeable space is not wasted space — macOS reclaims it automatically.
   Only non-purgeable usage matters for "disk full" problems.
2. Xcode DerivedData, CoreSimulator, and Docker are the classic safe
   cleanups; iOS backups (MobileSync) and Downloads are user judgment calls.
3. For what is consuming space *right now* (growth rate), re-run with
   compare_last on the MCP tool and diff the consumer sizes.

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
