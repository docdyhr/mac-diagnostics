#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

DEEP=0

# mac-storage.sh — what is actually consuming the boot volume.
#
# Answers "the disk is 92% full — full of what?": overall usage of the
# data volume, local snapshots, and a bounded du of the usual heavy directories.
# Findings parse only normalized KEY: lines, never prose.

usage() {
  cat <<EOF
mac-storage.sh

Storage breakdown: overall usage, local Time Machine snapshots, and the size of the usual heavyweight directories (Xcode
DerivedData, simulators, Docker, caches, iOS backups, Downloads).

Usage:
  $0 [options]

Options:
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  --deep           Also size app containers (may raise privacy prompts)
  -h, --help       Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --deep) DEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

emit_findings() {
  local report_file="$1"

  local pct snaps line path mb gb
  pct=$(get_metric_int BOOT_PCT "$report_file")
  if [[ "$pct" =~ ^[0-9]+$ ]]; then
    if (( pct >= 95 )); then
      finding --suggest "investigate_disk(verbose=true)" CRIT disk "boot data volume is ${pct}% full"
    elif (( pct >= 85 )); then
      finding WARN disk "boot data volume is ${pct}% full"
    else
      finding INFO disk "boot data volume is ${pct}% full"
    fi
  fi

  if grep -q '^SKIPPED: ' "$report_file"; then
    finding INFO storage "app container folders not measured — re-run with deep=true (may raise macOS privacy prompts)"
  fi

  snaps=$(get_metric_int LOCAL_SNAPSHOTS "$report_file")
  if [[ "$snaps" =~ ^[0-9]+$ ]] && (( snaps > 5 )); then
    finding --suggest "backup_audit" INFO backup "${snaps} local Time Machine snapshots — check backup health if the disk is under pressure"
  fi

  # Flag heavyweight consumers: >=10 GB WARN, >=5 GB INFO, and never silently
  # drop a directory whose `du` timed out (often the largest ones).
  while IFS= read -r line; do
    if [[ "$line" == *" unknown" ]]; then
      path="${line#CONSUMER_MB: }"
      path="${path% unknown}"
      finding INFO storage "${path} size timed out (>6s) — likely large or high file count"
      continue
    fi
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

1. Local snapshots and caches are reclaimed by macOS under pressure; the
   heavy directories below are what you can clean up deliberately.
2. Xcode DerivedData, CoreSimulator, and Docker are the classic safe
   cleanups; iOS backups (MobileSync) and Downloads are user judgment calls.
3. For what is consuming space *right now* (growth rate), re-run with
   compare_last on the MCP tool and diff the consumer sizes.

EOF
}

check_findings_fixture
init_report "mac-storage" "macOS Storage Breakdown Report"

# Overall usage of the boot DATA volume (`/` is the sealed system snapshot
# on APFS). `diskutil info` no longer prints a purgeable figure, so none is
# reported rather than a permanent "unknown".
BOOT_VOL=$(boot_data_volume)
BOOT_PCT=$(boot_disk_pct)
# shellcheck disable=SC2016
run "Overall usage" \
  bash -c '
    df -H "$1"
    echo "BOOT_PCT: $2"
    snaps=$(tmutil listlocalsnapshots / 2>/dev/null | grep -c "com.apple.TimeMachine" || true)
    echo "LOCAL_SNAPSHOTS: $snaps"
  ' _ "$BOOT_VOL" "$BOOT_PCT"

# The usual heavyweight directories. Each emits CONSUMER_MB: <path> <mb>.
# du gets a per-directory timeout via portable run_with_timeout: one slow
# directory must not kill the results for all the others.
# shellcheck disable=SC2016
run --timeout 80 "Heavy directories (du, bounded)" \
  bash -c '
    source "$1/lib-common.sh"
    extra=()
    # App containers are TCC-protected ("access data from other apps"
    # prompts on Sonoma+), so they are measured only on request.
    if [[ "$2" == 1 ]]; then
      extra=("$HOME/Library/Containers" "$HOME/Library/Group Containers")
    fi
    for d in "$HOME/Library/Caches" \
             "$HOME/Library/Developer/Xcode/DerivedData" \
             "$HOME/Library/Developer/CoreSimulator" \
             ${extra[@]+"${extra[@]}"} \
             "$HOME/Library/Application Support/Docker" \
             "$HOME/OrbStack" \
             "$HOME/.ollama/models" \
             "$HOME/.cache" \
             "$HOME/Library/Application Support/MobileSync/Backup" \
             "$HOME/Downloads" \
             /Applications \
             /Library/Caches; do
      if [[ -d "$d" ]]; then
        mb=$(run_with_timeout 6 du -smx "$d" 2>/dev/null | cut -f1 || true)
        echo "CONSUMER_MB: $d ${mb:-unknown}"
      fi
    done
  ' _ "$SCRIPT_DIR" "$DEEP"

if (( ! DEEP )); then
  skip_check "App container sizes (~/Library/Containers, Group Containers)"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
