#!/bin/bash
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
  disk_pct=$(get_metric_int BOOT_DISK_PCT "$report_file")
  if [[ "$disk_pct" =~ ^[0-9]+$ ]]; then
    if (( disk_pct >= 95 )); then
      finding --suggest "storage_breakdown" CRIT disk "boot data volume is ${disk_pct}% full"
    elif (( disk_pct >= 85 )); then
      finding --suggest "storage_breakdown" WARN disk "boot data volume is ${disk_pct}% full"
    else
      finding INFO disk "boot data volume is ${disk_pct}% full"
    fi
  elif grep -q '^BOOT_DISK_PCT: unknown' "$report_file"; then
    finding --suggest "storage_breakdown" WARN disk "boot data volume usage could not be read"
  fi

  local snapshots
  snapshots=$(get_metric_int LOCAL_TM_SNAPSHOTS "$report_file")
  if [[ "$snapshots" =~ ^[0-9]+$ ]] && (( snapshots > 0 )); then
    finding INFO disk "${snapshots} local Time Machine snapshot(s) present (auto-managed)"
  elif grep -q '^LOCAL_TM_SNAPSHOTS: unknown' "$report_file"; then
    # Unreadable is not zero: say so instead of staying quiet.
    finding --suggest "backup_audit" INFO disk "local Time Machine snapshots could not be read"
  fi

  if grep -q '^TM_DESTINATION: none' "$report_file"; then
    finding --suggest "backup_audit" WARN backup "no Time Machine destination configured — Time Machine backups cannot run; other backup methods were not assessed"
  elif grep -q '^TM_DESTINATION: unknown' "$report_file"; then
    finding --suggest "backup_audit" WARN backup "Time Machine destination configuration could not be determined"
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

BOOT_VOL=$(boot_data_volume)
BOOT_PCT=$(boot_disk_pct)
run "Disk free space (human-readable)" \
  /bin/bash -c "df -h; echo; echo 'BOOT_DATA_VOLUME: $BOOT_VOL'; echo 'BOOT_DISK_PCT: $BOOT_PCT'; if [ '$BOOT_PCT' = unknown ]; then echo 'CHECK_STATE: unknown boot data volume usage could not be read'; fi"

run "Disk listing" diskutil list

run "Boot volume info" diskutil info /

# shellcheck disable=SC2016
run "SMART status for all physical disks" \
  /bin/bash -c 'diskutil list | grep -E "^/dev/disk[0-9]+[[:space:]]" | awk "{print \$1}" | while read -r disk; do echo "--- $disk ---"; diskutil info "$disk" | grep -Ei "SMART Status|Device Identifier|Device Node|Media Name|Protocol|Total Size"; echo; done'

run "NVMe / SSD storage details" \
  system_profiler SPNVMeDataType

run "Storage volumes overview" \
  system_profiler SPStorageDataType

# Per-directory sizes live in storage_breakdown (mac-storage.sh): a `du` over
# the home folder here took most of the 90s budget and can raise privacy
# prompts for protected folders.

run "Time Machine status" \
  tmutil status

# tmutil can exit 0 even with no destination, so distinguish an explicit
# no-configuration answer from unreadable state.
# shellcheck disable=SC2016
run "Time Machine destinations" \
  /bin/bash -c '
    # A destination listing counts only from a tmutil that succeeded. "No
    # destination" is tmutil answering, whatever it exits with (as in
    # backup_audit), but not when the words are a destination name on a
    # listing line.
    rc=0
    out=$(tmutil destinationinfo 2>&1) || rc=$?
    echo "$out"
    if (( rc == 0 )) && printf "%s\n" "$out" | grep -qE "^(Name|Mount Point)[[:space:]]*:"; then
      echo "TM_DESTINATION: configured"
    elif printf "%s\n" "$out" | grep -vE "^[A-Za-z ]+[[:space:]]+: " | grep -qi "no destination"; then
      echo "TM_DESTINATION: none"
    else
      echo "TM_DESTINATION: unknown"
      echo "CHECK_STATE: unknown Time Machine destination could not be determined"
    fi
  '

# shellcheck disable=SC2016
run "Local Time Machine snapshots" \
  /bin/bash -c '
    # A failed tmutil is not "no snapshots": the count stays unknown.
    rc=0
    out=$(tmutil listlocalsnapshots / 2>/dev/null) || rc=$?
    if (( rc != 0 )); then
      echo "Local snapshots could not be listed (tmutil exited $rc)"
      echo "LOCAL_TM_SNAPSHOTS: unknown"
      echo "CHECK_STATE: unknown local snapshot list could not be read"
      exit 0
    fi
    echo "${out:-No local snapshots}"
    n=$(echo "$out" | grep -c "com.apple.TimeMachine" || true)
    echo "LOCAL_TM_SNAPSHOTS: $n"
  '

if [[ "$VERBOSE" -eq 1 ]]; then
  # shellcheck disable=SC2016
  run "Detailed info for all disk nodes" \
    /bin/bash -c 'diskutil list | grep -E "^/dev/(disk|synthesized)" | awk "{print \$1}" | while read -r node; do echo "--- $node ---"; diskutil info "$node"; echo; done'
fi

collect_jobs
finish_report
