#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-storage.sh
source "$SCRIPT_DIR/lib-storage.sh"

DEEP=0

# mac-storage.sh — what is actually consuming the boot volume.
#
# Answers "the disk is 92% full — full of what?": overall usage of the
# data volume, local snapshots, a bounded du of the usual heavy directories,
# and a one-level breakdown of the home folder. The du pass is parallel and
# time-boxed (lib-storage.sh); what it could not size is reported, never
# dropped. Findings parse only normalized KEY: lines, never prose.

usage() {
  cat <<EOF
mac-storage.sh

Storage breakdown: overall usage, local Time Machine snapshots, the size of
the usual heavyweight directories (Xcode DerivedData, simulators, Docker,
caches, iOS backups, Downloads), and the top level of the home folder,
largest first. Sizes are decimal GB, as Finder shows them.

Usage:
  $0 [options]

Options:
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  --deep           Also size app containers and the privacy-protected home
                   folders (Desktop, Documents, Library, Movies, Music,
                   Pictures); may raise privacy prompts. Longer du timeouts.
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

  local pct snaps line path mb gb state secs using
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
    finding INFO storage "app containers and the privacy-protected home folders (Desktop, Documents, Movies, Music, Pictures, the Trash, and Library beyond its caches and developer data) not measured — re-run with deep=true (may raise macOS privacy prompts)"
  fi

  snaps=$(get_metric_int LOCAL_SNAPSHOTS "$report_file")
  if [[ "$snaps" =~ ^[0-9]+$ ]] && (( snaps > 5 )); then
    finding --suggest "backup_audit" INFO backup "${snaps} local Time Machine snapshots — check backup health if the disk is under pressure"
  elif grep -q '^LOCAL_SNAPSHOTS: unknown' "$report_file"; then
    # Unreadable is not zero: say so instead of staying quiet.
    finding --suggest "backup_audit" INFO backup "local Time Machine snapshots could not be read — the space they hold is unknown"
  fi

  # Flag heavyweight consumers: >=10 GB WARN, >=5 GB INFO (decimal GB, as
  # Finder and `df -H` count; du reports MiB), and never silently drop a
  # directory that could not be sized (often the largest ones).
  secs=$(get_metric_int DU_TIMEOUT_SECS "$report_file")
  while IFS= read -r line; do
    if [[ "$line" == *" unknown" ]]; then
      path="${line#CONSUMER_MB: }"
      path="${path% unknown}"
      state=$(grep -F "CONSUMER_STATE: ${path} " "$report_file" | head -1 | awk '{print $NF}' || true)
      path=$(sanitize_finding_text "$path")
      case "$state" in
        budget) finding INFO storage "${path} not sized — the time budget of the pass ran out" ;;
        error) finding INFO storage "${path} could not be sized" ;;
        *) finding INFO storage "${path} size timed out (>${secs:-6}s) — likely large or high file count" ;;
      esac
      continue
    fi
    path=$(echo "$line" | sed -E 's/^CONSUMER_MB: (.*) [0-9]+$/\1/')
    mb=$(echo "$line" | grep -oE '[0-9]+$' || true)
    [[ "$mb" =~ ^[0-9]+$ ]] || continue
    gb=$(storage_mb_to_gb "$mb")
    # du could not read every subfolder: the figure is a floor, say so.
    using="is using ~${gb} GB"
    if grep -qF "CONSUMER_STATE: ${path} partial" "$report_file"; then
      using="is using at least ~${gb} GB (some subfolders could not be read)"
    fi
    path=$(sanitize_finding_text "$path")
    if (( mb >= 9537 )); then
      finding WARN storage "${path} ${using}"
    elif (( mb >= 4769 )); then
      finding INFO storage "${path} ${using}"
    fi
  done < <(grep '^CONSUMER_MB: ' "$report_file" || true)

  # Home folder, one level: the five largest as one INFO line. These are
  # ordinary folders, so size alone is not a warning.
  local top="" n=0 name unknown_home
  while IFS= read -r line; do
    name="${line#HOME_ENTRY_MB: }"
    mb="${name##* }"
    name="${name% *}"
    [[ "$mb" =~ ^[0-9]+$ ]] || continue
    (( mb >= 1024 )) || continue
    n=$((n + 1))
    (( n > 5 )) && break
    top="${top}${top:+, }$(sanitize_finding_text "$name") $(storage_mb_to_gb "$mb") GB"
  done < <(grep '^HOME_ENTRY_MB: ' "$report_file" || true)
  if [[ -n "$top" ]]; then
    finding INFO storage "largest home folders: ${top}"
  fi
  unknown_home=$(grep -c '^HOME_ENTRY_MB: .* unknown$' "$report_file" || true)
  if (( unknown_home > 0 )); then
    finding INFO storage "${unknown_home} home folder(s) could not be sized in time — see the report for names"
  fi

  # Mount points of other volumes (a network share, a container runtime's
  # file system): named, never walked, not part of this volume's space.
  local other_n=0 other_names=""
  while IFS= read -r line; do
    other_n=$((other_n + 1))
    (( other_n > 5 )) && continue
    path="${line#OTHER_VOLUME_DIR: }"
    other_names="${other_names}${other_names:+, }$(sanitize_finding_text "$path")"
  done < <(grep '^OTHER_VOLUME_DIR: ' "$report_file" || true)
  if (( other_n > 5 )); then
    other_names="${other_names}, and $((other_n - 5)) more"
  fi
  if (( other_n > 0 )); then
    finding INFO storage "${other_n} folder(s) are on other volumes and were not measured: ${other_names}"
  fi
  if grep -q '^HOME_VOLUME: other' "$report_file"; then
    finding INFO storage "the home folder is on another volume than the boot data volume — its sizes are not a share of that volume's used space"
  fi

  # How much of the used space the sized directories explain. du counts
  # allocated blocks per directory, so clones and snapshots keep this from
  # being exact: it is a guide to how much is still unexplained.
  local measured_pct measured_mb used_mb unsized
  measured_pct=$(get_metric_int MEASURED_PCT_OF_USED "$report_file")
  measured_mb=$(get_metric_int MEASURED_MB "$report_file")
  used_mb=$(get_metric_int VOLUME_USED_MB "$report_file")
  unsized=$(get_metric_int UNSIZED_COUNT "$report_file")
  if [[ "$measured_pct" =~ ^[0-9]+$ && "$measured_mb" =~ ^[0-9]+$ && "$used_mb" =~ ^[0-9]+$ ]]; then
    line="sized directories account for about ${measured_pct}% of the $(storage_mb_to_gb "$used_mb") GB used on the data volume ($(storage_mb_to_gb "$measured_mb") GB sized, ${unsized:-0} not sized)"
    if (( measured_pct < 50 )) && grep -q '^HOME_ENTRIES_SKIPPED: ' "$report_file"; then
      finding --suggest "storage_breakdown(deep=true)" INFO storage "${line} — most of the used space is outside them; deep=true also sizes the privacy-protected home folders"
    else
      finding INFO storage "$line"
    fi
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. Local snapshots and caches are reclaimed by macOS under pressure; the
   heavy directories above are what you can clean up deliberately.
2. Xcode DerivedData, CoreSimulator, and Docker are the classic safe
   cleanups; iOS backups (MobileSync) and Downloads are user judgment calls.
3. For what is consuming space *right now* (growth rate), re-run with
   compare_last on the MCP tool and diff the consumer sizes.
4. Sizes are decimal GB (as Finder shows them). The "sized directories
   account for" line says how much of the used space is still unexplained;
   --deep adds the privacy-protected home folders and app containers.

EOF
}

check_findings_fixture
init_report "mac-storage" "macOS Storage Breakdown Report"

# Overall usage of the boot DATA volume (`/` is the sealed system snapshot
# on APFS). `diskutil info` no longer prints a purgeable figure, so none is
# reported rather than a permanent "unknown".
BOOT_VOL=$(boot_data_volume)
BOOT_PCT=$(boot_disk_pct)
# The snapshot count goes through the shared tmutil normalizer: an
# unreadable list is "unknown", never 0.
# shellcheck disable=SC2016
run "Overall usage" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$3/lib-common.sh"
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-backup.sh
    source "$3/lib-backup.sh"
    df -H "$1"
    echo "BOOT_PCT: $2"
    snapshots_rc=0
    raw=$(run_with_timeout 10 tmutil listlocalsnapshots / 2>&1) || snapshots_rc=$?
    markers=$(printf "%s\n" "$raw" | backup_normalize_snapshots "$snapshots_rc")
    printf "%s\n" "$markers" | grep "^LOCAL_SNAPSHOTS: "
    if grep -q "^LOCAL_SNAPSHOTS: unknown" <<< "$markers"; then
      check_result UNKNOWN local_snapshots "tmutil listlocalsnapshots could not be read"
    fi
    if [[ "$2" == "unknown" ]]; then
      echo "CHECK_STATE: unknown boot data volume usage could not be read"
    fi
  ' _ "$BOOT_VOL" "$BOOT_PCT" "$SCRIPT_DIR"

# Directory sizes: the usual heavyweight directories (CONSUMER_MB: <path>
# <mb>) and the top level of the home folder (HOME_ENTRY_MB), sized in
# parallel under one time budget — see lib-storage.sh. The budget ends well
# before this job's own timeout, so a slow directory is reported as not
# sized instead of taking the whole section with it.
# shellcheck disable=SC2016
run --timeout 80 "Directory sizes (du, bounded)" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$1/lib-common.sh"
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-storage.sh
    source "$1/lib-storage.sh"
    storage_du_report "$1" "$2" "$3"
  ' _ "$SCRIPT_DIR" "$DEEP" "$BOOT_VOL"

if (( ! DEEP )); then
  skip_check "App container sizes (~/Library/Containers, Group Containers)"
  skip_check "Privacy-protected home folders (Desktop, Documents, Library, Movies, Music, Pictures)"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
