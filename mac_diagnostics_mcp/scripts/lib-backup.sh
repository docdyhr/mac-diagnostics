#!/usr/bin/env bash
# lib-backup.sh — normalize raw tmutil output without turning read failures
# into "none" or treating latest-backup metadata as restoreability evidence.

# Class of a tmutil error message, from stdin. Only the class leaves this
# file: the message itself can name destinations and paths.
#   access_denied  Full Disk Access / permission refusal
#   mount_failed   "Failed to mount (backup) destination" — which tmutil also
#                  prints, with exit 0, when NO destination is configured, so
#                  it is never evidence that one exists
#   unparsed       anything else
backup_classify_tmutil_error() {
  local raw
  raw=$(cat)
  if grep -qiE 'full disk access|operation not permitted|permission denied|not authorized' <<< "$raw"; then
    echo access_denied
  elif grep -qi 'failed to mount' <<< "$raw"; then
    echo mount_failed
  else
    echo unparsed
  fi
}

backup_normalize_destination() {
  local rc="$1" raw dest mount
  raw=$(cat)
  if grep -qi "no destination" <<< "$raw"; then
    echo "DESTINATION: none"
    return 0
  fi
  if (( rc != 0 )); then
    echo "DESTINATION: unknown"
    return 0
  fi
  dest=$(awk '
    /^(Name|Mount Point)[[:space:]]*:/ {
      value = $0
      sub(/^[^:]*:[[:space:]]*/, "", value)
      if (value != "") values[++n] = value
    }
    END {
      for (i = 1; i <= n; i++) {
        printf "%s%s", values[i], (i < n ? " / " : "")
      }
    }
  ' <<< "$raw")
  if [[ -n "$dest" ]]; then
    echo "DESTINATION: $dest"
    mount=$(awk '
      /^Mount Point[[:space:]]*:/ {
        value = $0
        sub(/^[^:]*:[[:space:]]*/, "", value)
        print value
        exit
      }
    ' <<< "$raw")
    if [[ -z "$mount" ]]; then
      echo "DESTINATION_MOUNT_POINT: none"
    elif [[ "$mount" == /* && "$mount" != *$'\r'* ]]; then
      echo "DESTINATION_MOUNT_POINT: $mount"
    else
      echo "DESTINATION_MOUNT_POINT: invalid"
    fi
  else
    echo "DESTINATION: unknown"
  fi
}

backup_normalize_running() {
  local rc="$1" raw
  raw=$(cat)
  if (( rc != 0 )); then
    echo "BACKUP_RUNNING: unknown"
  elif grep -qE '^[[:space:]]*"?Running"? = 1;' <<< "$raw"; then
    echo "BACKUP_RUNNING: yes"
  elif grep -qE '^[[:space:]]*"?Running"? = 0;' <<< "$raw"; then
    echo "BACKUP_RUNNING: no"
  else
    echo "BACKUP_RUNNING: unknown"
  fi
}

# Args: tmutil rc, optional destination state ("none" when destinationinfo
# reported no destination); `tmutil latestbackup` output on stdin.
backup_normalize_latest() {
  local rc="$1" destination="${2:-}" raw latest lines stamp epoch now error_class
  raw=$(cat)
  if [[ -z "$raw" ]] && (( rc == 0 )); then
    echo "LAST_BACKUP: none"
    echo "LAST_BACKUP_AGE_DAYS: none"
    echo "LAST_BACKUP_AGE_STATUS: not_applicable"
    return 0
  fi

  latest=$(printf '%s\n' "$raw" | grep -E '^/' | tail -1 || true)
  lines=$(awk 'NF {n++} END {print n + 0}' <<< "$raw")
  # tmutil latestbackup emits exactly one absolute path. Error prose, extra
  # lines, and whitespace-only successful output are malformed, not "none".
  if (( rc != 0 )) || [[ -z "$latest" || "$lines" != "1" ]]; then
    error_class=$(backup_classify_tmutil_error <<< "$raw")
    # With no destination configured tmutil answers "Failed to mount backup
    # destination" (macOS 27.3, exit 0). That is its way of saying there is
    # nothing to read, not an unreadable backup.
    if [[ "$destination" == "none" && "$error_class" == "mount_failed" ]]; then
      echo "LAST_BACKUP: none"
      echo "LAST_BACKUP_AGE_DAYS: none"
      echo "LAST_BACKUP_AGE_STATUS: not_applicable"
      return 0
    fi
    echo "LAST_BACKUP: unknown"
    echo "LAST_BACKUP_AGE_DAYS: unknown"
    echo "LAST_BACKUP_AGE_STATUS: unknown"
    echo "LAST_BACKUP_ERROR: $error_class"
    return 0
  fi

  echo "LAST_BACKUP: $latest"
  stamp=${latest##*/}
  stamp=${stamp%.backup}
  stamp=${stamp%.inprogress}
  epoch=0
  if [[ "$stamp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}$ ]]; then
    epoch=$(date -j -f "%Y-%m-%d-%H%M%S" "$stamp" "+%s" 2>/dev/null) || epoch=0
  fi
  now=$(date +%s)
  if [[ "$epoch" =~ ^[0-9]+$ ]] && (( epoch > 0 && now >= epoch )); then
    echo "LAST_BACKUP_AGE_DAYS: $(( (now - epoch) / 86400 ))"
    echo "LAST_BACKUP_AGE_STATUS: known"
  else
    echo "LAST_BACKUP_AGE_DAYS: unknown"
    echo "LAST_BACKUP_AGE_STATUS: unknown"
  fi
}

backup_normalize_snapshots() {
  local rc="$1" raw result
  raw=$(cat)
  if (( rc != 0 )); then
    echo "LOCAL_SNAPSHOTS: unknown"
    echo "LOCAL_SNAPSHOTS_ERROR: $(backup_classify_tmutil_error <<< "$raw")"
    return 0
  fi
  if [[ -z "${raw//[[:space:]]/}" ]] || grep -qi '^No local snapshots' <<< "$raw"; then
    echo "LOCAL_SNAPSHOTS: 0"
    return 0
  fi

  # tmutil prints a header first: "Snapshots for volume group containing
  # disk /:" (macOS 11+) or "Snapshots for disk /:" (older). Reading it as
  # malformed turned every list, empty ones included, into "unknown".
  result=$(awk '
    /^Snapshots for (volume group containing )?disk .*:[[:space:]]*$/ { next }
    /^com\.apple\.TimeMachine\.[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}(\.local)?[[:space:]]*$/ {
      count++
      next
    }
    /^com\.apple\.[A-Za-z0-9._-]+[[:space:]]*$/ { next }
    NF { bad = 1 }
    END {
      if (bad) print "unknown"
      else print count + 0
    }
  ' <<< "$raw")
  echo "LOCAL_SNAPSHOTS: $result"
  if [[ "$result" == "unknown" ]]; then
    echo "LOCAL_SNAPSHOTS_ERROR: $(backup_classify_tmutil_error <<< "$raw")"
  fi
}

# Time Machine's AutoBackup preference.
# Args: `defaults read` rc, state of the preferences file (readable | absent |
# unreadable); `defaults read` output on stdin.
#   1 / 0     the stored value
#   not_set   the key is absent: the file could be read (or does not exist),
#             so this is a fact about the configuration, not a failed read
#   unknown   the file exists but could not be opened, or the value is odd
backup_normalize_auto_backup() {
  local rc="$1" prefs_state="${2:-unreadable}" raw
  raw=$(cat)
  raw="${raw//[[:space:]]/}"
  if (( rc == 0 )); then
    case "$raw" in
      0|1) echo "AUTO_BACKUP: $raw" ;;
      *) echo "AUTO_BACKUP: unknown" ;;
    esac
  elif [[ "$prefs_state" == "readable" || "$prefs_state" == "absent" ]]; then
    echo "AUTO_BACKUP: not_set"
  else
    echo "AUTO_BACKUP: unknown"
  fi
}

# Normalize a bounded mount/df probe. `not_mounted` describes local evidence,
# not server unreachability: this tool never attempts a mount or network login.
# Args: destination state, test(1) rc, df rc, expected mount point; df on stdin.
backup_normalize_destination_probe() {
  local destination="$1" mount_rc="$2" df_rc="$3" expected="$4"
  local parsed avail actual

  case "$destination" in
    none)
      echo "DESTINATION_REACHABILITY: not_configured"
      echo "DESTINATION_AVAILABLE_SPACE: not_applicable"
      return 0
      ;;
    unknown)
      echo "DESTINATION_REACHABILITY: unknown"
      echo "DESTINATION_AVAILABLE_SPACE: unknown"
      return 0
      ;;
  esac
  if [[ "$expected" == "invalid" ]]; then
    echo "DESTINATION_REACHABILITY: unknown"
    echo "DESTINATION_AVAILABLE_SPACE: unknown"
    return 0
  fi
  if [[ -z "$expected" || "$expected" == "none" ]]; then
    echo "DESTINATION_REACHABILITY: not_mounted"
    echo "DESTINATION_AVAILABLE_SPACE: not_mounted"
    return 0
  fi
  if (( mount_rc != 0 )); then
    if (( mount_rc == 1 )); then
      echo "DESTINATION_REACHABILITY: not_mounted"
      echo "DESTINATION_AVAILABLE_SPACE: not_mounted"
    else
      echo "DESTINATION_REACHABILITY: unknown"
      echo "DESTINATION_AVAILABLE_SPACE: unknown"
    fi
    return 0
  fi
  if (( df_rc != 0 )); then
    echo "DESTINATION_REACHABILITY: unknown"
    echo "DESTINATION_AVAILABLE_SPACE: unknown"
    return 0
  fi

  parsed=$(awk '
    NR == 1 {
      for (i = 1; i < NF; i++) {
        if ($i == "Mounted" && $(i + 1) == "on") mount_col = i
      }
      next
    }
    NR == 2 && mount_col {
      avail = $4
      mounted = ""
      for (i = mount_col; i <= NF; i++) {
        mounted = mounted (i == mount_col ? "" : " ") $i
      }
      if (avail ~ /^[0-9]+$/ && mounted != "") print avail " " mounted
    }
  ')
  if [[ -z "$parsed" ]]; then
    echo "DESTINATION_REACHABILITY: unknown"
    echo "DESTINATION_AVAILABLE_SPACE: unknown"
    return 0
  fi
  avail=${parsed%% *}
  actual=${parsed#* }
  if [[ "$actual" != "$expected" ]]; then
    # df can succeed for an ordinary directory by reporting its parent volume.
    # That is not evidence that the configured destination itself is mounted.
    echo "DESTINATION_REACHABILITY: not_mounted"
    echo "DESTINATION_AVAILABLE_SPACE: not_mounted"
  else
    echo "DESTINATION_REACHABILITY: reachable"
    echo "DESTINATION_AVAILABLE_SPACE: measured"
    echo "DESTINATION_AVAILABLE_SPACE_KB: $avail"
  fi
}

# Normalize bounded backupd log output. Only event counts and state leave the
# parser; unified-log text can contain destination names, paths, and URLs.
# Args: log-show rc, capped flag (0/1); raw log output on stdin.
backup_normalize_failed_attempts() {
  local rc="$1" capped="$2" raw events state
  raw=$(cat)
  events=$(awk '
    {
      line = tolower($0)
      if (line ~ /backup failed/ ||
          line ~ /backup completed with error/ ||
          line ~ /failed to (back up|create.*snapshot|mount.*backup|complete.*backup)/) {
        count++
      }
    }
    END { print count + 0 }
  ' <<< "$raw")

  if (( capped == 1 )); then
    state="capped"
  elif (( rc == 124 || rc > 128 )); then
    state="timeout"
    events=unknown
  elif (( rc != 0 )); then
    state="error"
    events=unknown
  elif grep -qiE 'permission denied|operation not permitted|log:.*(error|failed|unable)' <<< "$raw"; then
    state="unavailable"
    events=unknown
  else
    state="ok"
  fi

  echo "BACKUP_FAILURE_LOG_STATE: $state"
  echo "BACKUP_FAILURE_EVENTS: $events"
  echo "BACKUP_FAILURE_WINDOW: 24h"
}
