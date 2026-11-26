#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-storage.sh — what is actually consuming the boot volume.
#
# Answers "the disk is 92% full — full of what?": overall usage, purgeable
# space, local snapshots, and a bounded du of the usual heavy directories.
# Findings parse only normalized KEY: lines, never prose.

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

emit_findings() {
  local report_file="$1"

  local pct purge snaps line path mb gb
  pct=$(grep -oE '^BOOT_PCT: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$pct" =~ ^[0-9]+$ ]]; then
    if (( pct >= 95 )); then
      finding --suggest "investigate_disk(verbose=true)" CRIT disk "boot volume / is ${pct}% full"
    elif (( pct >= 85 )); then
      finding WARN disk "boot volume / is ${pct}% full"
    else
      finding INFO disk "boot volume / is ${pct}% full"
    fi
  fi

  purge=$(grep -oE '^PURGEABLE_GB: [0-9.]+' "$report_file" | grep -oE '[0-9.]+' | head -1 || true)
  [[ -n "$purge" ]] && finding INFO disk "${purge} GB is purgeable (snapshots, caches — macOS reclaims it under pressure)"

  snaps=$(grep -oE '^LOCAL_SNAPSHOTS: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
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
  done < <(grep '^CONSUMER_MB: ' "$report_file" || true)
}

print_interpretation() {
  cat <<EOF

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
}

check_findings_fixture
init_report "mac-storage" "macOS Storage Breakdown Report"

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
# du gets a per-directory timeout via portable run_with_timeout: one slow
# directory must not kill the results for all the others.
# shellcheck disable=SC2016
run --timeout 80 "Heavy directories (du, bounded)" \
  bash -c '
    source "$1/lib-common.sh"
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
        mb=$(run_with_timeout 8 du -smx "$d" 2>/dev/null | cut -f1 || true)
        echo "CONSUMER_MB: $d ${mb:-unknown}"
      fi
    done
  ' _ "$SCRIPT_DIR"

collect_jobs
finish_report
