#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

VERBOSE=0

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

emit_findings() {
  local report_file="$1"

  if grep -q 'SMART Status: Failing' "$report_file"; then
    finding CRIT disk "a disk reports SMART Status: Failing — back up immediately"
  elif grep -q 'SMART Status: Verified' "$report_file"; then
    finding INFO disk "SMART status verified on all checked disks"
  fi

  local disk_pct
  disk_pct=$(grep -oE '^BOOT_DISK_PCT: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$disk_pct" =~ ^[0-9]+$ ]]; then
    if (( disk_pct >= 95 )); then
      finding --suggest "storage_breakdown" CRIT disk "boot volume / is ${disk_pct}% full"
    elif (( disk_pct >= 85 )); then
      finding --suggest "storage_breakdown" WARN disk "boot volume / is ${disk_pct}% full"
    else
      finding INFO disk "boot volume / is ${disk_pct}% full"
    fi
  fi

  local snapshots
  snapshots=$(grep -oE '^LOCAL_TM_SNAPSHOTS: [0-9]+' "$report_file" | grep -oE '[0-9]+$' | head -1 || true)
  if [[ "$snapshots" =~ ^[0-9]+$ ]] && (( snapshots > 0 )); then
    finding INFO disk "${snapshots} local Time Machine snapshot(s) present (auto-managed)"
  fi

  if grep -q 'No Time Machine backup found' "$report_file"; then
    finding --suggest "backup_audit" WARN backup "no Time Machine backup found — data is not being backed up"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. SMART Status: "Failing" means hardware replacement and immediate backup.
2. Free space: keeping >=10-15% free gives macOS headroom for swap and updates.
3. Run mac-storage.sh to break down which directories are consuming space.

EOF
}

check_findings_fixture
init_report "mac-disk-health" "macOS Disk Health Diagnostic Report"

# shellcheck disable=SC2016
run "Disk free space (human-readable)" \
  bash -c 'df -h; pct=$(df -H / | awk "NR==2 {gsub(/%/, \"\", \$5); print \$5}"); echo "BOOT_DISK_PCT: ${pct:-unknown}"'

run "Disk listing" diskutil list

run "Boot volume info" diskutil info /

# shellcheck disable=SC2016
run "SMART status for all physical disks" \
  bash -c 'diskutil list | grep -E "^/dev/disk[0-9]+[[:space:]]" | awk "{print \$1}" | while read -r disk; do echo "--- $disk ---"; diskutil info "$disk" | grep -Ei "SMART Status|Device Identifier|Device Node|Media Name|Protocol|Total Size"; echo; done'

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

# shellcheck disable=SC2016
run "Local Time Machine snapshots" \
  bash -c 'out=$(tmutil listlocalsnapshots / 2>/dev/null || true); echo "${out:-No local snapshots}"; n=$(echo "$out" | grep -c "com.apple.TimeMachine" || true); echo "LOCAL_TM_SNAPSHOTS: $n"'

if [[ "$VERBOSE" -eq 1 ]]; then
  # shellcheck disable=SC2016
  run "Detailed info for all disk nodes" \
    bash -c 'diskutil list | grep -E "^/dev/(disk|synthesized)" | awk "{print \$1}" | while read -r node; do echo "--- $node ---"; diskutil info "$node"; echo; done'
fi

collect_jobs
finish_report
