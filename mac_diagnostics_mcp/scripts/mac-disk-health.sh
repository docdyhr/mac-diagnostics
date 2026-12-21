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

  # Only the SMART job's own SMART_STATUS lines count: the boot volume
  # section prints the same "SMART Status:" line.
  local smart_unread failing verified unsupported
  smart_unread=$(grep -E '^SMART_UNREAD: ' "$report_file" | cut -d' ' -f2- | paste -sd, - | sed 's/,/, /g' || true)
  # A job that run stopped (timeout) printed no marker for the disks left.
  if [[ -z "$smart_unread" ]] && grep -q '^CHECK:UNKNOWN:run_smart_status_for_all_physical_disks' "$report_file"; then
    smart_unread="the SMART check did not finish"
  fi
  failing=$(grep -cE '^SMART_STATUS: [^ ]+ Failing' "$report_file" || true)
  verified=$(grep -cE '^SMART_STATUS: [^ ]+ Verified$' "$report_file" || true)
  unsupported=$(grep -E '^SMART_STATUS: ' "$report_file" | grep -cvE ' (Verified|Failing.*)$' || true)
  if (( failing > 0 )); then
    finding CRIT disk "${failing} disk(s) report SMART Status: Failing — back up immediately"
  elif [[ -z "$smart_unread" ]] && (( verified > 0 )); then
    finding INFO disk "SMART status verified on ${verified} physical disk(s)"
  fi
  if (( unsupported > 0 )); then
    finding INFO disk "${unsupported} physical disk(s) do not report SMART status (common for external USB disks) — not checked"
  fi
  # A disk that could not be read was not checked.
  if [[ -n "$smart_unread" ]]; then
    finding WARN disk "SMART status could not be read (${smart_unread}) — disk health not checked there"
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
  /bin/bash -c '
    # SMART is a property of physical disks: synthesized containers and disk
    # images (one per mounted simulator runtime) are left out. A Mac always
    # has a physical disk: none listed, or a failed diskutil, is not "nothing
    # to check". A disk whose info could not be read is named. Findings read
    # only the SMART_STATUS lines, not the boot volume section above.
    list_rc=0
    list=$(diskutil list 2>/dev/null) || list_rc=$?
    disks=$(printf "%s\n" "$list" | grep -E "^/dev/disk[0-9]+ \([^)]*physical" | awk "{print \$1}" || true)
    if [[ $list_rc -ne 0 || -z "$disks" ]]; then
      echo "SMART_UNREAD: all disks"
      echo "CHECK_STATE: unknown disk list could not be read (diskutil list exit $list_rc)"
      exit 0
    fi
    unread=""
    while read -r disk; do
      echo "--- $disk ---"
      info_rc=0
      info=$(diskutil info "$disk" 2>/dev/null) || info_rc=$?
      if [[ $info_rc -ne 0 ]]; then
        echo "SMART_UNREAD: $disk"
        unread="${unread:+$unread, }$disk"
      else
        printf "%s\n" "$info" | grep -Ei "SMART Status|Device Identifier|Device Node|Media Name|Protocol|Total Size" || true
        # diskutil pads the value: "   SMART Status:              Verified".
        smart=$(printf "%s\n" "$info" | sed -nE "s/^[[:space:]]*SMART Status:[[:space:]]+//p" | awk "NR == 1")
        echo "SMART_STATUS: $disk ${smart:-none}"
      fi
      echo
    done <<< "$disks"
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown disk info could not be read for $unread"
    fi
  '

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
