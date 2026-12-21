#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-backup.sh
source "$SCRIPT_DIR/lib-backup.sh"

# mac-backup.sh — Time Machine configuration, mounted-destination reachability
# and free space, latest-backup age, running state, local snapshots, and
# third-party product presence. A bounded backupd failure-log scan is triggered
# only by stale/unknown evidence for a configured destination, or by --deep.
# Raw log text and raw tmutil error text are never returned.
#
# Every check emits normalized KEY: value lines; findings parse only those.

usage() {
  cat <<EOF
mac-backup.sh

Audit Time Machine configuration, latest-backup age, running state, local
snapshots, and the currently mounted destination's reachability and free space.
Detect common third-party backup products without assuming they are configured.
No mount is attempted and restoreability is not assessed. A bounded 24-hour
backupd failure-event scan runs only for stale/unknown evidence about a
configured destination, or with --deep.

Usage:
  $0 [options]

Options:
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  --deep           Force the bounded failure-event log scan
  -h, --help       Show help
EOF
}

DEEP=0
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

  local third_count third_names
  third_count=$(get_metric_int BACKUP_PRODUCT_COUNT "$report_file")
  third_names=$(grep '^BACKUP_PRODUCT: ' "$report_file" | cut -d' ' -f2- | paste -sd ', ' - || true)

  # "none" is tmutil's own answer and is believed, unless a latest-backup path
  # contradicts it (a backup has to live on some destination). A mount
  # failure is no contradiction: tmutil reports one when no destination is
  # configured. Nor is a permission refusal on another verb: destinationinfo
  # answered, and nothing shows that it misreports without Full Disk Access.
  local no_dest=0 dest_conflict=""
  if grep -qx 'DESTINATION: none' "$report_file"; then
    if grep -q '^LAST_BACKUP: /' "$report_file"; then
      dest_conflict="a latest backup path exists"
    else
      no_dest=1
    fi
  fi

  if (( no_dest )); then
    if [[ "$third_count" =~ ^[0-9]+$ ]] && (( third_count > 0 )); then
      finding WARN backup "no Time Machine destination configured — Time Machine backups cannot run; third-party backup software is present, but overall backup coverage is unknown"
    else
      finding CRIT backup "no Time Machine destination configured — Time Machine backups cannot run; overall backup coverage is unknown"
    fi
  elif [[ -n "$dest_conflict" ]]; then
    finding WARN backup "Time Machine destination could not be determined — tmutil reports no destination, but ${dest_conflict}"
  elif grep -qx 'DESTINATION: unknown' "$report_file"; then
    finding WARN backup "Time Machine destination configuration could not be determined"
  fi

  if grep -q '^AUTO_BACKUP: 0' "$report_file"; then
    finding WARN backup "Time Machine automatic backups are disabled"
  elif grep -q '^AUTO_BACKUP: unknown' "$report_file"; then
    finding WARN backup "Time Machine automatic-backup setting could not be read"
  elif grep -q '^AUTO_BACKUP: not_set' "$report_file" && (( ! no_dest )); then
    # Absent key, readable preferences: a fact, not a failed read. Without a
    # destination it adds nothing to the finding above.
    finding INFO backup "Time Machine automatic-backup setting is not set in its preferences"
  fi

  local age snaps latest_error latest_hint
  age=$(get_metric_int LAST_BACKUP_AGE_DAYS "$report_file")
  latest_error=$(get_metric_val LAST_BACKUP_ERROR "$report_file")
  case "$latest_error" in
    mount_failed)
      latest_hint="tmutil could not mount the backup destination"
      # With the destination itself unknown the message proves nothing:
      # tmutil prints it when no destination is configured too.
      if grep -qx 'DESTINATION: unknown' "$report_file"; then
        latest_hint="tmutil reported a mount failure, which it also does when no destination is configured"
      fi
      ;;
    access_denied) latest_hint="tmutil was refused permission — grant Full Disk Access to the app running this server" ;;
    *) latest_hint="Full Disk Access may be missing" ;;
  esac
  if grep -q '^LAST_BACKUP: none' "$report_file" && (( ! no_dest )); then
    if grep -qx 'DESTINATION: unknown' "$report_file"; then
      finding WARN backup "no completed Time Machine backup was found"
    else
      finding WARN backup "a destination is configured but no completed Time Machine backup was found"
    fi
  elif grep -q '^LAST_BACKUP: unknown' "$report_file" && (( ! no_dest )); then
    finding WARN backup "last Time Machine backup metadata could not be read; ${latest_hint}"
  elif grep -q '^LAST_BACKUP_AGE_STATUS: unknown' "$report_file" && grep -q '^LAST_BACKUP: /' "$report_file"; then
    finding WARN backup "latest Time Machine backup age could not be determined from its path or timestamp"
  elif [[ "$age" =~ ^[0-9]+$ ]]; then
    if (( age > 7 )); then
      finding CRIT backup "latest Time Machine backup is ${age} days old"
    elif (( age > 3 )); then
      finding WARN backup "latest Time Machine backup is ${age} days old"
    else
      finding INFO backup "latest Time Machine backup is ${age} day(s) old"
    fi
  fi

  # With no destination the unreadable-latest WARN above stays quiet; a
  # permission refusal is still worth knowing about.
  if (( no_dest )) && grep -qE '^(LAST_BACKUP_ERROR|LOCAL_SNAPSHOTS_ERROR): access_denied' "$report_file"; then
    finding INFO backup "tmutil was refused permission for part of this audit — Full Disk Access may be missing for the app running this server"
  fi
  if (( no_dest )) && grep -q '^LAST_BACKUP: unknown' "$report_file" \
    && ! grep -q '^LAST_BACKUP_ERROR: access_denied' "$report_file"; then
    finding INFO backup "tmutil latestbackup returned output this audit could not read"
  fi

  if grep -q '^BACKUP_RUNNING: yes' "$report_file"; then
    finding INFO backup "a Time Machine backup is running right now"
  elif grep -q '^BACKUP_RUNNING: unknown' "$report_file"; then
    finding WARN backup "Time Machine running state could not be read"
  fi

  snaps=$(get_metric_int LOCAL_SNAPSHOTS "$report_file")
  if [[ "$snaps" =~ ^[0-9]+$ ]] && (( snaps > 0 )); then
    finding --suggest "storage_breakdown" INFO backup "${snaps} local Time Machine snapshot(s) present — they consume purgeable disk space"
  elif [[ "$snaps" == "0" ]]; then
    finding INFO backup "no local Time Machine snapshots"
  elif grep -q '^LOCAL_SNAPSHOTS: unknown' "$report_file"; then
    finding WARN backup "local Time Machine snapshots could not be read"
  fi

  if [[ "$third_count" =~ ^[0-9]+$ ]] && (( third_count > 0 )); then
    finding INFO backup "third-party backup software detected: ${third_names:-see report}; installation only — configuration, freshness, and restoreability not assessed"
  fi
  local reachability space_state space_kb space_gib
  reachability=$(get_metric_val DESTINATION_REACHABILITY "$report_file")
  space_state=$(get_metric_val DESTINATION_AVAILABLE_SPACE "$report_file")
  space_kb=$(get_metric_int DESTINATION_AVAILABLE_SPACE_KB "$report_file")
  if [[ "$reachability" == "reachable" && "$space_state" == "measured" && "$space_kb" =~ ^[0-9]+$ ]]; then
    space_gib=$(awk -v kb="$space_kb" 'BEGIN {printf "%.1f", kb / 1048576}')
    if (( space_kb == 0 )); then
      finding WARN backup "Time Machine destination is mounted, but reports 0.0 GiB available"
    else
      finding INFO backup "Time Machine destination is mounted and reachable with ${space_gib} GiB available"
    fi
  elif [[ "$reachability" == "not_mounted" ]]; then
    finding WARN backup "Time Machine destination is configured but not currently mounted — server reachability was not tested and available space is unavailable"
  elif [[ "$reachability" == "unknown" ]] && ! grep -qxE 'DESTINATION: (none|unknown)' "$report_file"; then
    finding WARN backup "Time Machine destination reachability or available space could not be determined"
  elif [[ "$reachability" == "not_assessed" ]]; then
    # Legacy normalized-report fixture compatibility.
    finding INFO backup "Time Machine destination reachability and available space: not_assessed"
  fi

  local failure_state failures failure_suffix=""
  failure_state=$(get_metric_val BACKUP_FAILURE_LOG_STATE "$report_file")
  failures=$(get_metric_int BACKUP_FAILURE_EVENTS "$report_file")
  [[ "$failure_state" == "capped" ]] && failure_suffix=" (partial: log output cap reached)"
  if [[ "$failure_state" == "ok" || "$failure_state" == "capped" ]]; then
    if [[ "$failures" =~ ^[0-9]+$ ]] && (( failures > 0 )); then
      finding WARN backup "${failures} Time Machine failure event(s) matched in backupd logs for the last 24h${failure_suffix}"
    elif [[ "$failure_state" == "capped" ]]; then
      finding WARN backup "backupd failure-event scan reached its output cap before finding matches; recent failure evidence is incomplete"
    else
      finding INFO backup "no matching Time Machine failure events found in backupd logs for the last 24h"
    fi
  elif [[ "$failure_state" == "timeout" ]]; then
    finding WARN backup "backupd failure-event log scan timed out; recent failed attempts are unknown"
  elif [[ "$failure_state" == "error" || "$failure_state" == "unavailable" ]]; then
    finding WARN backup "backupd failure-event logs could not be read (${failure_state}); recent failed attempts are unknown"
  fi
  # The SKIPPED line carries the real reason: with no destination there is
  # nothing for backupd to have failed at, which is not "no trigger".
  if grep -q '^SKIPPED: Time Machine failed-attempt log scan (no Time Machine destination configured' "$report_file"; then
    finding INFO backup "recent backupd failure-event scan skipped (no Time Machine destination configured; deep=true forces it)"
  elif grep -q '^SKIPPED: Time Machine failed-attempt log scan' "$report_file"; then
    finding INFO backup "recent backupd failure-event scan skipped (no stale/unknown trigger; deep=true forces it)"
  fi

  if grep -q '^RESTOREABILITY: not_assessed' "$report_file"; then
    finding INFO backup "restoreability: not_assessed — latestbackup metadata and local snapshots do not prove that files can be restored"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. No Time Machine destination means Time Machine cannot run; it does not
   rule out third-party or manually configured backups.
2. latestbackup supplies age metadata, not proof that a restore will work.
   Mount/df probes assess only the currently mounted destination; no mount or
   server login is attempted. Restoreability remains not assessed.
3. Detected third-party products are installation evidence only; their backup
   configuration and freshness require product-specific verification.
4. Local snapshots are normal and auto-managed, but on a nearly-full disk
   they are reclaimable space (see storage_breakdown).
5. If tmutil shows "unknown" values, the calling process may lack Full Disk
   Access or the destination may be unreadable — the report does not guess.
   With no destination configured, tmutil latestbackup answers "Failed to
   mount backup destination"; that is not a sign that a destination exists.
6. backupd failure events are counted only for the last 24h. The scan runs for
   stale/unknown evidence about a configured destination, or with --deep; raw
   log text is never returned.

EOF
}

check_findings_fixture
init_report "mac-backup" "macOS Backup (Time Machine) Health Report"

# Run a cheap probe synchronously so its normalized markers can gate the
# expensive log check. It retains the same report/check contract as run().
collect_backup_job() {
  local title="$1" timeout_secs="$2" output="$3" rc=0 check_line
  shift 3
  run_with_timeout "$timeout_secs" "$@" > "$output" 2>&1 || rc=$?
  if (( rc != 0 )); then
    check_line=$(check_result UNKNOWN "run_$title" "command exited $rc")
  else
    # A CHECK_STATE line in the output downgrades OK (see lib-common.sh).
    check_line=$(semantic_check_result "$title" "$output")
  fi
  printf '%s\n' "$check_line" >> "$output"
  append_job_section "$title" "$*" "$output"
}

# Time Machine preferences domain (a path without ".plist"). The override is
# for tests, which must not read this Mac's own preferences.
TM_PREFS_DOMAIN="${MAC_DIAG_TM_PREFS_DOMAIN:-/Library/Preferences/com.apple.TimeMachine}"

# tmutil needs Full Disk Access for some verbs; normalize failures to
# "unknown"/"none" so findings degrade gracefully instead of lying.
# shellcheck disable=SC2016
collect_backup_job "Time Machine configuration and status" 20 "$JOBS_DIR/config.txt" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$1/lib-common.sh"
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-backup.sh
    source "$1/lib-backup.sh"
    destination_rc=0
    destination_raw=$(tmutil destinationinfo 2>&1) || destination_rc=$?
    destination_markers=$(printf "%s\n" "$destination_raw" | backup_normalize_destination "$destination_rc")
    printf "%s\n" "$destination_markers"
    destination=$(printf "%s\n" "$destination_markers" | sed -n "s/^DESTINATION: //p" | head -1)
    mount=$(printf "%s\n" "$destination_markers" | sed -n "s/^DESTINATION_MOUNT_POINT: //p" | head -1)
    destination=${destination:-unknown}
    mount=${mount:-none}

    mount_rc=0
    df_rc=0
    df_raw=""
    if [[ "$destination" != "none" && "$destination" != "unknown" && "$mount" != "none" && "$mount" != "invalid" ]]; then
      run_with_timeout 5 /bin/test -d "$mount" || mount_rc=$?
      if (( mount_rc == 0 )); then
        df_raw=$(run_with_timeout 5 df -kP "$mount" 2>&1) || df_rc=$?
      fi
    fi
    probe_markers=$(printf "%s\n" "$df_raw" | backup_normalize_destination_probe "$destination" "$mount_rc" "$df_rc" "$mount")
    printf "%s\n" "$probe_markers"

    running_rc=0
    running_raw=$(tmutil status 2>&1) || running_rc=$?
    running_markers=$(printf "%s\n" "$running_raw" | backup_normalize_running "$running_rc")
    printf "%s\n" "$running_markers"
    # An absent AutoBackup key is a fact ("not_set"), a preferences file that
    # exists but cannot be opened is a failed read ("unknown").
    prefs="$2.plist"
    if [[ ! -e "$prefs" ]]; then
      prefs_state=absent
    elif head -c 1 "$prefs" >/dev/null 2>&1; then
      prefs_state=readable
    else
      prefs_state=unreadable
    fi
    auto_rc=0
    auto_raw=$(defaults read "$2" AutoBackup 2>/dev/null) || auto_rc=$?
    auto_markers=$(printf "%s\n" "$auto_raw" | backup_normalize_auto_backup "$auto_rc" "$prefs_state")
    printf "%s\n" "$auto_markers"
    echo "RESTOREABILITY: not_assessed"
    # Every value this job could not read is named in ONE CHECK_STATE line:
    # only the last such line counts. Unknown reachability is listed only for
    # a known destination; for an unknown one it says nothing new.
    unread=""
    if [[ "$destination" == "unknown" ]]; then
      unread="destination"
    elif grep -q "^DESTINATION_REACHABILITY: unknown" <<< "$probe_markers"; then
      unread="destination reachability"
    fi
    if grep -q "^BACKUP_RUNNING: unknown" <<< "$running_markers"; then
      unread="${unread:+$unread, }running state"
    fi
    if grep -q "^AUTO_BACKUP: unknown" <<< "$auto_markers"; then
      unread="${unread:+$unread, }automatic-backup setting"
    fi
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown Time Machine $unread could not be determined"
    fi
  ' _ "$SCRIPT_DIR" "$TM_PREFS_DOMAIN"

# Presence is deliberately not treated as proof of a configured backup.
# shellcheck disable=SC2016
run --timeout 15 "Third-party backup software presence" \
  /bin/bash -c '
    count=0
    product_seen() { echo "BACKUP_PRODUCT: $1"; count=$((count + 1)); }
    [[ -d /Library/Backblaze.bzpkg || -d /Applications/Backblaze.app ]] && product_seen Backblaze
    [[ -d "/Applications/Carbon Copy Cloner.app" || -d "$HOME/Applications/Carbon Copy Cloner.app" ]] && product_seen "Carbon Copy Cloner"
    [[ -d "/Applications/SuperDuper!.app" || -d "$HOME/Applications/SuperDuper!.app" ]] && product_seen "SuperDuper!"
    [[ -d /Applications/ChronoSync.app || -d "$HOME/Applications/ChronoSync.app" ]] && product_seen ChronoSync
    [[ -d /Applications/Arq.app || -d "$HOME/Applications/Arq.app" ]] && product_seen Arq
    [[ -d /Applications/Duplicati.app || -d "$HOME/Applications/Duplicati.app" ]] && product_seen Duplicati
    [[ -d "/Applications/Acronis True Image.app" || -d "$HOME/Applications/Acronis True Image.app" ]] && product_seen "Acronis True Image"
    for cli in restic borg rclone; do
      command -v "$cli" >/dev/null 2>&1 && product_seen "$cli CLI"
    done
    echo "BACKUP_PRODUCT_COUNT: $count"
  '

# Last backup age: the latestbackup path ends in YYYY-MM-DD-HHMMSS, with a
# ".backup" suffix on APFS destinations (Big Sur+). tmutil exits 0 even when
# it fails ("Failed to mount backup destination"), so only a path counts as
# a backup; any other output is "unknown", never "none" — except that same
# mount failure with no destination configured, which is how tmutil says
# there is nothing to read. Its error text is classified, never printed: it
# can name the destination.
BACKUP_DESTINATION_STATE=$(sed -n 's/^DESTINATION: //p' "$JOBS_DIR/config.txt" | head -1)
case "$BACKUP_DESTINATION_STATE" in
  none|unknown) ;;
  "") BACKUP_DESTINATION_STATE=unknown ;;
  *) BACKUP_DESTINATION_STATE=configured ;;
esac
# shellcheck disable=SC2016
collect_backup_job "Latest backup" 20 "$JOBS_DIR/latest.txt" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-backup.sh
    source "$1/lib-backup.sh"
    latest_rc=0
    raw=$(tmutil latestbackup 2>&1) || latest_rc=$?
    markers=$(printf "%s\n" "$raw" | backup_normalize_latest "$latest_rc" "$2")
    printf "%s\n" "$markers"
    if grep -q "^LAST_BACKUP: unknown" <<< "$markers"; then
      class=$(sed -n "s/^LAST_BACKUP_ERROR: //p" <<< "$markers" | head -1)
      echo "CHECK_STATE: unknown latest backup could not be read (${class:-unparsed})"
    elif grep -q "^LAST_BACKUP_AGE_STATUS: unknown" <<< "$markers"; then
      echo "CHECK_STATE: unknown latest backup age could not be determined"
    elif [[ "$2" == "none" ]] && grep -q "^LAST_BACKUP: none" <<< "$markers"; then
      echo "CHECK_STATE: skipped no Time Machine destination configured"
    fi
  ' _ "$SCRIPT_DIR" "$BACKUP_DESTINATION_STATE"

# shellcheck disable=SC2016
run "Local APFS snapshots" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-backup.sh
    source "$1/lib-backup.sh"
    snapshots_rc=0
    raw=$(tmutil listlocalsnapshots / 2>&1) || snapshots_rc=$?
    markers=$(printf "%s\n" "$raw" | backup_normalize_snapshots "$snapshots_rc")
    printf "%s\n" "$markers"
    if grep -q "^LOCAL_SNAPSHOTS: unknown" <<< "$markers"; then
      class=$(sed -n "s/^LOCAL_SNAPSHOTS_ERROR: //p" <<< "$markers" | head -1)
      echo "CHECK_STATE: unknown local snapshot list could not be read (${class:-unparsed})"
    fi
  ' _ "$SCRIPT_DIR"

# log show is expensive: run it only for deep mode or cheap evidence of a
# stale, missing, unmounted, or unreadable backup. With no destination
# configured there is nothing for backupd to have failed at, so that alone
# does not trigger a scan — unless the latest-backup probe returned a backup
# path, which contradicts "none".
failed_log_trigger=$DEEP
failed_log_skip_reason="no trigger"
backup_none_trusted=0
if [[ "$BACKUP_DESTINATION_STATE" == "none" ]] && \
  ! grep -q '^LAST_BACKUP: /' "$JOBS_DIR/latest.txt"; then
  backup_none_trusted=1
  failed_log_skip_reason="no Time Machine destination configured"
fi
if (( ! backup_none_trusted )); then
  if ! grep -q '^DESTINATION_REACHABILITY: ' "$JOBS_DIR/config.txt" || \
    grep -qE '^DESTINATION_REACHABILITY: (unknown|not_mounted)' "$JOBS_DIR/config.txt"; then
    failed_log_trigger=1
  fi
  if ! grep -q '^LAST_BACKUP: ' "$JOBS_DIR/latest.txt" || \
    grep -qE '^LAST_BACKUP: (unknown|none)|^LAST_BACKUP_AGE_STATUS: unknown' "$JOBS_DIR/latest.txt"; then
    failed_log_trigger=1
  fi
  if [[ "$BACKUP_DESTINATION_STATE" == "none" ]]; then
    # Contradicted "none": the reachability probe said not_configured.
    failed_log_trigger=1
  fi
  age=$(get_metric_int LAST_BACKUP_AGE_DAYS "$JOBS_DIR/latest.txt")
  if [[ "$age" =~ ^[0-9]+$ ]] && (( age > 3 )); then
    failed_log_trigger=1
  fi
fi

if (( failed_log_trigger )); then
  # Cap raw unified-log input at 256 KiB before normalization. Only counts and
  # state reach the report; log lines can contain paths, URLs, and credentials.
  # shellcheck disable=SC2016
  collect_backup_job "Time Machine failure events (backupd, last 24h)" 30 "$JOBS_DIR/failures.txt" \
    /bin/bash -c '
      # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
      source "$1/lib-common.sh"
      # shellcheck source=mac_diagnostics_mcp/scripts/lib-backup.sh
      source "$1/lib-backup.sh"
      raw_file=$(mktemp "${TMPDIR:-/tmp}/mac-backup-log.XXXXXX")
      trap "rm -f \"$raw_file\"" EXIT
      predicate="process == \"backupd\" AND (eventMessage CONTAINS[c] \"Backup failed\" OR eventMessage CONTAINS[c] \"backup completed with error\" OR eventMessage CONTAINS[c] \"Failed to\")"
      statuses=()
      run_with_timeout 20 log show --last 24h --style compact --predicate "$predicate" 2>&1 | head -c 262144 > "$raw_file"
      statuses=("${PIPESTATUS[@]}")
      log_rc=${statuses[0]:-1}
      bytes=$(wc -c < "$raw_file" | tr -d " ")
      capped=0
      [[ "$bytes" =~ ^[0-9]+$ ]] && (( bytes >= 262144 )) && capped=1
      failure_markers=$(backup_normalize_failed_attempts "$log_rc" "$capped" < "$raw_file")
      printf "%s\n" "$failure_markers"
      echo "BACKUP_FAILURE_LOG_CAP_BYTES: 262144"
      # A refusal that log show reports with exit 0: the scan ran and read
      # nothing. (A timeout or error exits non-zero below, which is unknown
      # already.)
      if grep -q "^BACKUP_FAILURE_LOG_STATE: unavailable" <<< "$failure_markers"; then
        echo "CHECK_STATE: unknown backupd failure-event logs could not be read"
      fi
      if (( capped == 0 && log_rc != 0 )); then exit "$log_rc"; fi
      exit 0
    ' _ "$SCRIPT_DIR"
else
  skip_check "Time Machine failed-attempt log scan" "$failed_log_skip_reason"
fi

collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
