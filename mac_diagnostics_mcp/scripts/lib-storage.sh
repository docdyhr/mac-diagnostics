#!/bin/bash
# lib-storage.sh — bounded, parallel directory sizing for mac-storage.sh.
#
# One slow directory must not cost the others their result, and the whole
# pass must end well inside the MCP runner's 90s cap. So every `du` gets its
# own timeout, a small worker pool runs them side by side, and a shared
# deadline bounds the pass: a directory whose turn comes after the deadline
# is reported as not sized instead of being started.
#
# Requires lib-common.sh (run_with_timeout, check_result).

STORAGE_DU_WORKERS="${STORAGE_DU_WORKERS:-8}"

# Top-level home folders that macOS guards with a privacy prompt or with Full
# Disk Access. Sizing them walks into them, so they are measured only with
# --deep ("Privacy prompts are opt-in", AGENTS.md).
STORAGE_PROTECTED_HOME_DIRS="Desktop Documents Library Movies Music Pictures .Trash"

# Decimal gigabytes (as Finder and `df -H` count them) from du's mebibytes.
storage_mb_to_gb() {
  awk -v mb="$1" 'BEGIN { printf "%.1f", mb * 1048576 / 1000000000 }'
}

# Size one directory before the deadline. Prints exactly one line:
#   DU|<mb or unknown>|<state>|<path>
# state:
#   ok       measured
#   partial  measured, but du could not read some subfolders: an undercount
#   timeout  du did not finish within its own timeout
#   budget   the deadline passed before this directory's turn, or cut its
#            turn short
#   error    du failed without printing a size
# Args: directory, per-directory timeout (s), deadline (epoch seconds).
storage_du_one() {
  local dir="$1" per_dir="$2" deadline="$3"
  local now remaining secs out rc=0 mb state clamped=0
  now=$(date +%s)
  remaining=$(( deadline - now ))
  if (( remaining <= 0 )); then
    printf 'DU|unknown|budget|%s\n' "$dir"
    return 0
  fi
  secs=$per_dir
  if (( remaining < secs )); then
    secs=$remaining
    clamped=1
  fi
  out=$(run_with_timeout "$secs" du -smx "$dir" 2>/dev/null) || rc=$?
  mb=$(printf '%s\n' "$out" | tail -1 | cut -f1)
  if (( rc == 124 || rc > 128 )); then
    mb=unknown
    # Cut short by the shared deadline, not by its own timeout: say so.
    state="timeout"
    (( clamped )) && state="budget"
  elif [[ "$mb" =~ ^[0-9]+$ ]]; then
    state=ok
    (( rc != 0 )) && state=partial
  else
    mb=unknown
    state=error
  fi
  printf 'DU|%s|%s|%s\n' "$mb" "$state" "$dir"
}

# Size every NUL-separated path on stdin through the worker pool.
# Args: scripts dir, per-directory timeout (s), deadline (epoch seconds).
storage_du_pool() {
  local scripts="$1" per_dir="$2" deadline="$3"
  # shellcheck disable=SC2016  # expanded by the worker shell, not this one
  xargs -0 -n 1 -P "$STORAGE_DU_WORKERS" /bin/bash -c '
    source "$1/lib-common.sh"
    source "$1/lib-storage.sh"
    storage_du_one "$4" "$2" "$3"
  ' _ "$scripts" "$per_dir" "$deadline" || true
}

# Mount points of every mounted filesystem, one per line, from the mount
# table. The table is read without touching the mounts themselves: a `stat`
# or `test -d` of a dead network mount can block for good. Prints nothing
# when `mount` cannot be read, and then nothing is treated as another volume.
storage_mount_points() {
  local pattern='s/^.* on (\/.*) type [^ ]+ \(.*\)$/\1/p'
  case "$(uname -s)" in
    Darwin|*BSD) pattern='s/^.* on (\/.*) \([^()]*\)$/\1/p' ;;
  esac
  { run_with_timeout 5 mount 2>/dev/null || true; } | sed -n -E "$pattern"
}

# True when a path is, or lies below, the mount point of another volume: any
# mount other than "/" and the ones the home folder itself lives on.
# `du -x` stops at mounts below its argument, not at the argument itself, so
# a network share mounted in the home folder would be walked and counted as
# local space. Args: path, home directory, file of mount points.
storage_on_other_volume() {
  local path="$1" home="$2" mounts="$3" mp
  [[ -n "$mounts" && -s "$mounts" ]] || return 1
  while IFS= read -r mp; do
    [[ -n "$mp" && "$mp" != "/" ]] || continue
    if [[ "$home" == "$mp" || "$home" == "$mp"/* ]]; then
      continue
    fi
    if [[ "$path" == "$mp" || "$path" == "$mp"/* ]]; then
      return 0
    fi
  done < "$mounts"
  return 1
}

# Top-level directories of a home folder, one per line, dot-directories
# included. Symlinks are left out (du would size the link, not its target),
# as are names holding a newline or "|", which the line-based results cannot
# carry. A folder that is another volume's mount point is not listed either:
# its path is appended to the file in STORAGE_OTHER_VOLUME_FILE, if set, and
# it is recognised from the mount table before anything touches it.
# Args: home directory, deep flag (1 = include the protected folders),
#       file of mount points (optional).
storage_home_entries() {
  local home="$1" deep="$2" mounts="${3:-}" entry name protected
  for entry in "$home"/* "$home"/.[!.]* "$home"/..?*; do
    name=${entry##*/}
    case "$name" in *$'\n'*|*"|"*) continue ;; esac
    if storage_on_other_volume "$entry" "$home" "$mounts"; then
      if [[ -n "${STORAGE_OTHER_VOLUME_FILE:-}" ]]; then
        printf '%s\n' "$entry" >> "$STORAGE_OTHER_VOLUME_FILE"
      fi
      continue
    fi
    [[ -d "$entry" && ! -L "$entry" ]] || continue
    if [[ "$deep" != 1 ]]; then
      protected=0
      case " $STORAGE_PROTECTED_HOME_DIRS " in *" $name "*) protected=1 ;; esac
      (( protected )) && continue
    fi
    printf '%s\n' "$entry"
  done
}

# True when a directory is not where its path says: it, or a folder above
# it and below the home folder, is a symbolic link. (The home folder's own
# path may hold links -- /tmp, /var -- so it is compared in physical form.)
# Args: directory, home directory.
storage_reached_through_link() {
  local d="$1" home="$2" real expect
  real=$(cd "$d" 2>/dev/null && pwd -P) || return 1
  case "$d" in
    "$home"/*)
      expect=$(cd "$home" 2>/dev/null && pwd -P) || return 1
      expect="${expect}${d#"$home"}"
      ;;
    *) expect="$d" ;;
  esac
  [[ "$real" != "$expect" ]]
}

# The known heavyweight directories, one per line. Existing ones only, and
# none that is on another volume (see storage_home_entries).
# Args: home directory, deep flag (1 = include TCC-protected app containers),
#       file of mount points (optional).
storage_heavy_dirs() {
  local home="$1" deep="$2" mounts="${3:-}" d
  local dirs=(
    "$home/Library/Caches"
    "$home/Library/Developer/Xcode/DerivedData"
    "$home/Library/Developer/CoreSimulator"
  )
  if [[ "$deep" == 1 ]]; then
    # "Access data from other apps" prompts on Sonoma+: on request only.
    dirs+=("$home/Library/Containers" "$home/Library/Group Containers")
  fi
  dirs+=(
    "$home/Library/Application Support/Docker"
    "$home/OrbStack"
    "$home/.ollama/models"
    "$home/.cache"
    "$home/Library/Application Support/MobileSync/Backup"
    "$home/Downloads"
    /Applications
    /Library/Caches
  )
  for d in "${dirs[@]}"; do
    if storage_on_other_volume "$d" "$home" "$mounts"; then
      if [[ -n "${STORAGE_OTHER_VOLUME_FILE:-}" ]]; then
        printf '%s\n' "$d" >> "$STORAGE_OTHER_VOLUME_FILE"
      fi
      continue
    fi
    # A directory that was moved away and linked back (or whose parent
    # was) is somewhere else: du would read the link as empty, or walk the
    # other place and count it here. Like a linked home entry, it is not
    # followed and not sized.
    [[ -d "$d" ]] || continue
    storage_reached_through_link "$d" "$home" && continue
    printf '%s\n' "$d"
  done
  return 0
}

# Report body from raw DU lines. Split from the measuring so fixtures can
# feed it results without running du.
#
# Args: home, file of heavy dirs, file of home entries, per-dir timeout (s),
#       budget (s), used KB of the data volume (or "unknown"), deep flag,
#       file of directories left out as other volumes (optional);
#       DU lines on stdin. STORAGE_MISSING_STATE (default "budget") is the
#       state of a directory the pool never reported.
# Prints:
#   DU_TIMEOUT_SECS / DU_BUDGET_SECS
#   CONSUMER_MB: <path> <mb|unknown>        the heavyweight list, as before
#   CONSUMER_STATE: <path> <state>          only when the state is not ok
#   HOME_ENTRY_MB: ~/<name> <mb|unknown>    largest 15 sized, all unsized
#   HOME_ENTRY_STATE: ~/<name> <state>      only when the state is not ok
#   HOME_ENTRIES_NOT_LISTED: <n> <mb>       smaller sized entries, summed
#   HOME_ENTRIES_SKIPPED: <names>           protected folders left out
#   OTHER_VOLUME_DIR: <path>                on another volume, not walked
#   MEASURED_MB / VOLUME_USED_MB / MEASURED_PCT_OF_USED / UNSIZED_COUNT
#   CHECK:UNKNOWN:du_<path>: <reason>       one per directory not sized
#   CHECK:SKIPPED:du_<path>: <reason>       one per directory on another volume
storage_format_report() {
  local home="$1" heavy_file="$2" home_file="$3" per_dir="$4" budget="$5"
  local used_kb="$6" deep="$7" other_file="${8:-}"
  local results path mb state name line top shown=0 rest_n=0 rest_mb=0
  local measured=0 unsized=0 reason tilde='~' missing
  missing="${STORAGE_MISSING_STATE:-budget}"
  results=$(mktemp "${TMPDIR:-/tmp}/mac-diag-du.XXXXXX")
  cat > "$results"

  # Look up one path's result: prints "<mb> <state>", or "unknown <missing
  # state>" when the pool never reported it (stopped by its cap). The path
  # goes in through the environment: `awk -v` would rewrite a backslash.
  _storage_lookup() {
    STORAGE_WANT="$1" STORAGE_MISSING="$missing" awk -F'|' '
      $1 == "DU" {
        p = $4
        for (i = 5; i <= NF; i++) p = p "|" $i
        if (p == ENVIRON["STORAGE_WANT"]) { print $2, $3; found = 1; exit }
      }
      END { if (!found) print "unknown", ENVIRON["STORAGE_MISSING"] }
    ' "$results"
  }
  _storage_reason() {
    case "$1" in
      timeout) echo "du timed out after ${per_dir}s" ;;
      budget) echo "not sized, the ${budget}s time budget of the pass ran out" ;;
      *) echo "du could not size it" ;;
    esac
  }

  echo "DU_TIMEOUT_SECS: $per_dir"
  echo "DU_BUDGET_SECS: $budget"
  echo
  echo "Heavyweight directories:"
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    read -r mb state <<< "$(_storage_lookup "$path")"
    echo "CONSUMER_MB: $path $mb"
    [[ "$state" != "ok" ]] && echo "CONSUMER_STATE: $path $state"
    if [[ "$mb" == "unknown" ]]; then
      unsized=$((unsized + 1))
      reason=$(_storage_reason "$state")
      check_result UNKNOWN "du_${path/#"$home"/home}" "$reason"
    else
      # Count it toward the measured total unless a sized home folder
      # already contains it.
      top=""
      if [[ "$path" == "$home"/* ]]; then
        top=${path#"$home"/}
        top="$home/${top%%/*}"
      fi
      if [[ -z "$top" ]] || ! grep -qxF "$top" "$home_file" || \
        [[ "$(_storage_lookup "$top")" == unknown* ]]; then
        measured=$((measured + mb))
      fi
    fi
  done < "$heavy_file"

  echo
  echo "Home folder, top level (largest first):"
  while IFS='|' read -r mb state path; do
    [[ -n "$path" ]] || continue
    name="${tilde}/${path#"$home"/}"
    if [[ "$mb" == "unknown" ]]; then
      echo "HOME_ENTRY_MB: $name unknown"
      echo "HOME_ENTRY_STATE: $name $state"
      # A folder on both lists was counted, and got its check line, above.
      if ! grep -qxF "$path" "$heavy_file"; then
        unsized=$((unsized + 1))
        check_result UNKNOWN "du_${path/#"$home"/home}" "$(_storage_reason "$state")"
      fi
      continue
    fi
    measured=$((measured + mb))
    if (( shown < 15 )); then
      echo "HOME_ENTRY_MB: $name $mb"
      [[ "$state" != "ok" ]] && echo "HOME_ENTRY_STATE: $name $state"
      shown=$((shown + 1))
    else
      rest_n=$((rest_n + 1))
      rest_mb=$((rest_mb + mb))
    fi
  done < <(
    while IFS= read -r path; do
      [[ -n "$path" ]] || continue
      read -r mb state <<< "$(_storage_lookup "$path")"
      # Sized entries sort by size, unsized ones go last.
      if [[ "$mb" == "unknown" ]]; then
        printf '%s|%s|%s|%s\n' "-1" "$mb" "$state" "$path"
      else
        printf '%s|%s|%s|%s\n' "$mb" "$mb" "$state" "$path"
      fi
    done < "$home_file" | sort -t'|' -k1,1nr | cut -d'|' -f2-
  )
  if (( rest_n > 0 )); then
    echo "HOME_ENTRIES_NOT_LISTED: $rest_n $rest_mb"
  fi
  if [[ "$deep" != 1 ]]; then
    line=""
    for name in $STORAGE_PROTECTED_HOME_DIRS; do
      # One that is another volume's mount point is listed below, and is
      # not touched here either.
      if [[ -n "$other_file" && -s "$other_file" ]] \
        && grep -qxF -- "$home/$name" "$other_file"; then
        continue
      fi
      [[ -d "$home/$name" ]] && line="${line}${line:+, }${name}"
    done
    [[ -n "$line" ]] && echo "HOME_ENTRIES_SKIPPED: $line"
  fi
  if [[ -n "$other_file" && -s "$other_file" ]]; then
    echo
    echo "On another volume (not walked, not counted):"
    while IFS= read -r path; do
      [[ -n "$path" ]] || continue
      echo "OTHER_VOLUME_DIR: $path"
      check_result SKIPPED "du_${path/#"$home"/home}" "on another volume"
    done < <(awk 'NF && !seen[$0]++' "$other_file")
  fi

  echo
  echo "MEASURED_MB: $measured"
  echo "UNSIZED_COUNT: $unsized"
  if [[ "$used_kb" =~ ^[0-9]+$ ]] && (( used_kb > 0 )); then
    echo "VOLUME_USED_MB: $((used_kb / 1024))"
    echo "MEASURED_PCT_OF_USED: $((measured * 1024 * 100 / used_kb))"
  else
    echo "VOLUME_USED_MB: unknown"
    echo "MEASURED_PCT_OF_USED: unknown"
  fi
  rm -f "$results"
}

# Measure and report. Args: scripts dir, deep flag, data volume mount point.
storage_du_report() {
  local scripts="$1" deep="$2" volume="$3"
  local home="${HOME%/}" per_dir budget deadline heavy_file home_file used_kb
  local grace="${STORAGE_DU_GRACE_SECS:-8}" list_file results_file other_file
  local work mounts_file pool_rc=0 home_fs volume_fs
  # The workers run side by side, so one directory may take nearly the whole
  # budget without costing the others their turn. The pool's cap (budget +
  # grace: 53s, 68s with --deep) leaves the job's 80s timeout and the
  # runner's 90s cap room for the listing before it and the report after it.
  if [[ "$deep" == 1 ]]; then
    per_dir="${STORAGE_DU_TIMEOUT_SECS:-55}"
    budget="${STORAGE_DU_BUDGET_SECS:-60}"
  else
    per_dir="${STORAGE_DU_TIMEOUT_SECS:-40}"
    budget="${STORAGE_DU_BUDGET_SECS:-45}"
  fi
  deadline=$(( $(date +%s) + budget ))
  work=$(mktemp -d "${TMPDIR:-/tmp}/mac-diag-storage.XXXXXX")
  heavy_file="$work/heavy" home_file="$work/home" list_file="$work/list"
  results_file="$work/pool" other_file="$work/other" mounts_file="$work/mounts"
  : > "$other_file"
  storage_mount_points > "$mounts_file"
  STORAGE_OTHER_VOLUME_FILE="$other_file" \
    storage_heavy_dirs "$home" "$deep" "$mounts_file" > "$heavy_file"
  STORAGE_OTHER_VOLUME_FILE="$other_file" \
    storage_home_entries "$home" "$deep" "$mounts_file" > "$home_file"
  used_kb=$(df -kP "$volume" 2>/dev/null | awk 'NR == 2 { print $3 }')
  [[ "$used_kb" =~ ^[0-9]+$ ]] || used_kb=unknown
  # A home folder on a volume of its own: the sizes below are not part of
  # the data volume's used space, so no percentage of it is claimed.
  home_fs=$(df -kP "$home" 2>/dev/null | awk 'NR == 2 { print $1 }')
  volume_fs=$(df -kP "$volume" 2>/dev/null | awk 'NR == 2 { print $1 }')
  if [[ -n "$home_fs" && -n "$volume_fs" && "$home_fs" != "$volume_fs" ]]; then
    echo "HOME_VOLUME: other"
    used_kb=unknown
  fi

  # Heavy directories first, so they are the ones measured if time runs out;
  # a path on both lists is sized once.
  cat "$heavy_file" "$home_file" | awk 'NF && !seen[$0]++' | tr '\n' '\0' > "$list_file"
  # The pool writes to a file under its own cap, and the report is built from
  # that file afterwards. Piped straight into the formatter, a du stuck in
  # uninterruptible I/O (a hung network mount ignores its timeout's TERM)
  # would hold the pipe open until the job was killed, and every finished
  # size would be lost with it. This way they are reported and the stuck
  # directory is "not sized".
  # shellcheck disable=SC2016  # expanded by the inner shell, not this one
  run_with_timeout "$(( budget + grace ))" /bin/bash -c '
    source "$1/lib-common.sh"
    source "$1/lib-storage.sh"
    storage_du_pool "$1" "$2" "$3" < "$4"
  ' _ "$scripts" "$per_dir" "$deadline" "$list_file" > "$results_file" 2>/dev/null || pool_rc=$?
  # Stopped by its cap (124, or a signal): what is missing ran out of time.
  # Any other failure of the pool itself is not a matter of time.
  if (( pool_rc != 0 && pool_rc != 124 && pool_rc <= 128 )); then
    echo "DU_POOL_ERROR: exit $pool_rc"
    export STORAGE_MISSING_STATE=error
  fi
  storage_format_report "$home" "$heavy_file" "$home_file" "$per_dir" "$budget" \
    "$used_kb" "$deep" "$other_file" < "$results_file"
  rm -rf "$work"
}
