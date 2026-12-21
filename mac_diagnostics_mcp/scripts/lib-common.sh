#!/bin/bash
# lib-common.sh — shared report scaffolding, temp-dir cleanup, portable
# timeouts, concurrent job runner, and fixture-test hook for mac-*.sh scripts.
#
# Compatible with macOS system Bash 3.2 (`set -euo pipefail` safe).

STDOUT_MODE="${STDOUT_MODE:-0}"
OUTDIR="${OUTDIR:-}"
_CLEANUP_OUTDIR=0
JOBS_DIR=""
REPORT=""
JOB_FILES=()
JOB_PIDS=()

# Machine-readable per-check coverage. `ok` means the collection command ran;
# it is not a health verdict (findings carry those). `unknown` means the probe
# failed or timed out, so its domain was not assessed. Scripts with richer
# semantic checks may also emit ISSUE directly through check_result.
#
#   CHECK:OK:run_disk_free_space
#   CHECK:UNKNOWN:run_disk_free_space: command exited 1
#   CHECK:SKIPPED:run_deep_log_check: no trigger; use --deep to force
#
# Names are normalized to stable lowercase snake_case. Reasons are flattened
# and sanitized because scripts may include data read from the system.
_check_slug() {
  local slug
  slug=$(printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]' | LC_ALL=C tr -cs 'a-z0-9_' '_' | sed -E 's/^_+//; s/_+$//')
  if [[ -z "$slug" ]]; then
    slug=check
  elif [[ "${slug:0:1}" =~ [^a-z] ]]; then
    slug="check_$slug"
  fi
  printf '%s' "$slug"
}

check_result() {
  local result="$1" title="$2" reason="${3:-}" name
  case "$result" in
    OK|ISSUE|UNKNOWN|SKIPPED) ;;
    *) echo "Invalid check result: $result" >&2; return 1 ;;
  esac
  name=$(_check_slug "$title")
  reason=$(printf '%s' "$reason" | LC_ALL=C tr '\r\n\t' '   ' | LC_ALL=C tr -c '[:alnum:] ._/+@,:;(){}~=-' '?')
  if [[ -n "$reason" ]]; then
    printf 'CHECK:%s:%s: %s\n' "$result" "$name" "$reason"
  else
    printf 'CHECK:%s:%s\n' "$result" "$name"
  fi
}

# Check line for a probe whose command exited 0. A probe that ran but could
# not read its primary datum says so with a line in its own output:
#
#   CHECK_STATE: unknown <reason>     (also: issue <reason>, skipped <reason>)
#
# and the run-level check reports that instead of OK, so `coverage` can tell
# "ran and read" from "ran and could not read". The last declaration wins;
# without one the check is OK, as before. The line stays in the report.
# Usage: semantic_check_result <title> <output file>
semantic_check_result() {
  local title="$1" file="$2" line state reason=""
  line=$(grep -E '^CHECK_STATE: (unknown|issue|skipped)( |$)' "$file" 2>/dev/null | tail -1 || true)
  if [[ -z "$line" ]]; then
    check_result OK "run_$title"
    return 0
  fi
  line=${line#CHECK_STATE: }
  state=${line%% *}
  [[ "$line" == *" "* ]] && reason=${line#* }
  case "$state" in
    unknown) check_result UNKNOWN "run_$title" "$reason" ;;
    issue) check_result ISSUE "run_$title" "$reason" ;;
    skipped) check_result SKIPPED "run_$title" "$reason" ;;
  esac
}

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

# Portable timeout wrapper: the system `timeout` (macOS 15+), else a `timeout`
# or `gtimeout` on PATH (GNU coreutils), else a `/usr/bin/perl` alarm (present
# on all macOS versions).
#
# The system one comes first, whatever PATH says. Seen on macOS 27.3: a
# command gets no ARP entries and no TCP socket rows when one of its ancestor
# processes is an ad-hoc-signed program, and Homebrew's GNU `timeout` is one.
# `arp -an` and `netstat` still exit 0 there. MAC_DIAG_SYSTEM_TIMEOUT names
# another file to use or, set empty, turns the system one off; tests use both.
run_with_timeout() {
  local secs="$1" system_timeout="${MAC_DIAG_SYSTEM_TIMEOUT-/usr/bin/timeout}"
  shift
  if [[ -n "$system_timeout" && -f "$system_timeout" && -x "$system_timeout" ]]; then
    "$system_timeout" "$secs" "$@"
  elif command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$secs" "$@"
  else
    # The child gets its own process group so the alarm kills grandchildren
    # too (e.g. `log show` under `/bin/bash -c`), and a signal death returns
    # 128+sig like timeout(1) instead of 0.
    /usr/bin/perl -e '
      my $t = shift;
      my $pid = fork();
      die "fork: $!" unless defined $pid;
      if ($pid == 0) { setpgrp(0, 0); exec @ARGV; exit 127; }
      $SIG{ALRM} = sub { kill "TERM", -$pid; sleep 1; kill "KILL", -$pid; exit 124; };
      # The child left our process group, so a TERM/INT/HUP aimed at the
      # caller (runner timeout, Ctrl-C) must be forwarded or it orphans.
      for my $s (qw(TERM INT HUP)) {
        $SIG{$s} = sub { kill "TERM", -$pid; sleep 1; kill "KILL", -$pid; exit 128 + 15; };
      }
      alarm $t;
      waitpid($pid, 0);
      alarm 0;
      my $st = $?;
      exit(128 + ($st & 127)) if $st & 127;
      exit($st >> 8);
    ' "$secs" "$@"
  fi
}

cleanup_diag_dirs() {
  if [[ -n "${JOBS_DIR:-}" && -d "$JOBS_DIR" ]]; then
    rm -rf "$JOBS_DIR"
  fi
  if (( _CLEANUP_OUTDIR )) && [[ -n "${OUTDIR:-}" && -d "$OUTDIR" ]]; then
    rm -rf "$OUTDIR"
  fi
  return 0
}

# Test hook: when MAC_DIAG_FINDINGS_FIXTURE points at a synthetic report file,
# run emit_findings against that file and exit immediately without touching
# system commands or temp directories.
check_findings_fixture() {
  if [[ -n "${MAC_DIAG_FINDINGS_FIXTURE:-}" ]]; then
    local view rc=0
    view=$(mktemp "${TMPDIR:-/tmp}/mac-diag-view.XXXXXX")
    findings_view "$MAC_DIAG_FINDINGS_FIXTURE" > "$view"
    section "Machine-readable findings"
    emit_findings "$view" || rc=$?
    rm -f "$view"
    exit "$rc"
  fi
}

# One-line summary of a command: its first line, with the scripts directory
# and $HOME shortened, cut at 160 characters, and a count of what was left
# out. Used wherever a command is named outside the "$ " echo block.
command_summary() {
  local text="$1" first lines tilde='~' marker='<scripts>'
  [[ -n "${SCRIPT_DIR:-}" ]] && text="${text//"$SCRIPT_DIR"/$marker}"
  [[ -n "${HOME:-}" && "$HOME" != "/" ]] && text="${text//"$HOME"/$tilde}"
  first="${text%%$'\n'*}"
  lines=$(printf '%s\n' "$text" | wc -l | tr -d ' ')
  if (( ${#first} > 160 )); then
    local cut="${first:0:160}" rest=$(( ${#first} - 160 ))
    # Under LC_ALL=C the cut counts bytes: drop a multi-byte character it
    # split, or the report would no longer be valid UTF-8.
    while [[ -n "$cut" && "${cut: -1}" == [$'\x80'-$'\xff'] ]]; do
      cut="${cut%?}"
    done
    first="${cut}... (+${rest} chars)"
  fi
  if (( lines > 1 )); then
    printf '%s<inline script, %s lines>\n' "$first" "$lines"
  else
    printf '%s\n' "$first"
  fi
}

# Echo a command into the report with EVERY line prefixed "$ " — multi-line
# `/bin/bash -c '...'` scripts included — so findings_view can drop all of it.
#
# In --stdout mode (the MCP server) only the one-line command_summary is
# shown: the full `/bin/bash -c` body was most of a report, cost tokens on every
# call, and ended with the local scripts path. MAC_DIAG_FULL_COMMANDS=1 puts
# the full text back for debugging; Desktop and --out CLI reports always
# carry it.
echo_command() {
  if [[ "${STDOUT_MODE:-0}" -eq 1 && "${MAC_DIAG_FULL_COMMANDS:-0}" != "1" ]]; then
    printf '$ %s\n' "$(command_summary "$1")"
  else
    printf '%s\n' "$1" | sed 's/^/$ /'
  fi
}

# The report as emit_findings sees it: the "$ <command>" echo lines that
# run() / append_job_section() print are dropped, so a fallback string inside
# a command (`|| echo 'No backup found'`) can never match itself.
findings_view() {
  grep -v '^\$ ' "$1" || true
}

# Mount point holding user data. On APFS (Catalina+) `/` is the sealed,
# read-only system snapshot (~10% full); data lives on the Data volume, so
# `df /` badly under-reports how full the disk is.
boot_data_volume() {
  # The directory decides. A df that fails on it is a failed read of the Data
  # volume (boot_disk_pct then says "unknown"), not a reason to report the
  # sealed system volume in its place.
  if [[ -d /System/Volumes/Data ]]; then
    echo /System/Volumes/Data
  else
    echo /
  fi
}

# Build LOG_TIME_ARGS for `log show` from a --since value and optional
# --until. `--last` only accepts relative windows ("12h"); a timestamp
# ("2026-05-21 22:00") must go through --start, else log show rejects it.
# Usage: set_log_time_args "$SINCE" "${UNTIL:-}"
LOG_TIME_ARGS=()
is_relative_window() {
  [[ "$1" =~ ^[0-9]+[smhd]$ ]]
}
set_log_time_args() {
  local since="$1" until="${2:-}"
  if is_relative_window "$since"; then
    if [[ -n "$until" ]]; then
      # A relative start with an absolute end: anchor the start to now.
      LOG_TIME_ARGS=(--start "$(relative_to_timestamp "$since")" --end "$(window_start_timestamp "$until")")
    else
      LOG_TIME_ARGS=(--last "$since")
    fi
  else
    LOG_TIME_ARGS=(--start "$(normalize_timestamp "$since")")
    [[ -n "$until" ]] && LOG_TIME_ARGS+=(--end "$(window_start_timestamp "$until")")
  fi
  return 0
}
# "2026-05-21" / "2026-05-21 22:00" / "2026-05-21T22:00:00" ->
# "YYYY-MM-DD HH:MM:SS", the form log show and lexical comparison against
# pmset timestamps both accept.
normalize_timestamp() {
  local t="${1/T/ }"
  if [[ "$t" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    echo "$t 00:00:00"
  elif [[ "$t" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}$ ]]; then
    echo "${t}:00"
  else
    echo "$t"
  fi
}
# A --since / --until value as "YYYY-MM-DD HH:MM:SS". A relative value
# ("2h") means that long before now, for either bound — passing "2h" to
# `log show --end`, or comparing it as a string, would be wrong.
window_start_timestamp() {
  if is_relative_window "$1"; then
    relative_to_timestamp "$1"
  else
    normalize_timestamp "$1"
  fi
}
# "12h" -> "YYYY-MM-DD HH:MM:SS" that many units before now (BSD date).
relative_to_timestamp() {
  local n="${1%?}" unit="${1: -1}" flag
  case "$unit" in
    s) flag="S" ;; m) flag="M" ;; h) flag="H" ;; d) flag="d" ;;
  esac
  date -v-"${n}${flag}" "+%Y-%m-%d %H:%M:%S"
}

# One-shot thermal snapshot. `pmset -g thermlog` is a live stream that never
# exits on its own; `pmset -g therm` prints the current state and returns.
# CPU_Speed_Limit only exists on Intel, so the thermal-pressure notification
# (0 nominal .. 4 sleeping) is the signal on Apple Silicon.
# shellcheck disable=SC2016,SC2034  # used by the sourcing scripts
THERMAL_STATE_CMD='pmset -g therm 2>&1; lvl=$(notifyutil -g com.apple.system.thermalpressurelevel 2>/dev/null | awk "{print \$2}"); case "$lvl" in 0) n=nominal ;; 1) n=moderate ;; 2) n=heavy ;; 3) n=trapping ;; 4) n=sleeping ;; *) n=unknown ;; esac; echo "THERMAL_PRESSURE: $n"'

# XProtect keeps two copies of its definitions on macOS 15+. The active one
# lives in /private/var/protected/xprotect, is updated over iCloud, and is the
# one `xprotect version` reports; the legacy bundle in /Library/Apple is
# updated by softwareupdate and only read when the active copy is missing.
# The two drift apart when the iCloud update stalls, so report both — the
# legacy version alone reads as up to date while XProtect scans with older
# rules. Output: XPROTECT_ACTIVE_VERSION / XPROTECT_LEGACY_VERSION markers
# (a number, or "unknown"; active is "unknown" before macOS 15). The legacy
# read comes first so its line survives an `xprotect` that hangs until the
# run timeout; `--json` is tried before the "Version: N" text form.
# shellcheck disable=SC2016,SC2034  # used by the sourcing scripts
XPROTECT_VERSIONS_CMD='l=$(defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info CFBundleShortVersionString 2>/dev/null || true); [[ "$l" =~ ^[0-9]+$ ]] || l=unknown; echo "XPROTECT_LEGACY_VERSION: $l"; a=$(xprotect version --json 2>/dev/null | grep -oE "\"xprotect_bundle_version\" *: *\"?[0-9]+" | grep -oE "[0-9]+$" | head -1 || true); [[ -n "$a" ]] || a=$(xprotect version 2>/dev/null | grep -oE "Version: [0-9]+" | grep -oE "[0-9]+$" | head -1 || true); [[ "$a" =~ ^[0-9]+$ ]] || a=unknown; echo "XPROTECT_ACTIVE_VERSION: $a"; if [[ "$l" == unknown && "$a" == unknown ]]; then echo "CHECK_STATE: unknown XProtect definition versions could not be read"; fi'

# Processes that commonly keep a Mac awake. Prints pid/cpu/mem and the
# executable name only (`comm`), never the full argv: command lines often
# carry API keys and tokens, and this text goes straight to the MCP client.
# shellcheck disable=SC2016,SC2034  # used by the sourcing scripts
KEEP_AWAKE_PS_CMD='ps -axo pid=,%cpu=,%mem=,comm= 2>/dev/null | grep -Ei "docker|ollama|lm studio|lms|chrome|brave|firefox|zed|code|backup|rsync|tailscale|parallels|vmware|utm|zoom|teams|spotify|vlc|plex|node|python|mcp" | grep -v grep || echo "None found"'

# Loaded launchd services whose label is not com.apple.* (running or not;
# a "-" PID means loaded but idle). The list is captured first so that a
# failed `launchctl list` exits non-zero: piped straight into awk it read as
# "no third-party services". Run it as `/bin/bash -c`, or inside `$( ... )`.
# shellcheck disable=SC2016,SC2034  # used by the sourcing scripts
NON_APPLE_LAUNCHCTL_CMD='ll=$(launchctl list 2>/dev/null) || exit 1; printf "%s\n" "$ll" | awk "NR > 1 && \$3 !~ /(^|\\.)com\\.apple\\./" | sort -k3'

# Percentage used of the boot data volume: digits, or "unknown". df's exit
# status is read before its output: piped straight into awk, a df that
# printed a row and then failed still supplied a percentage.
boot_disk_pct() {
  local out pct
  out=$(df -H "$(boot_data_volume)" 2>/dev/null) || { echo unknown; return 0; }
  pct=$(awk 'NR==2 {gsub(/%/, "", $5); print $5}' <<< "$out")
  if [[ "$pct" =~ ^[0-9]+$ ]]; then echo "$pct"; else echo unknown; fi
}

# Parse `systemextensionsctl list` output (stdin) into normalized markers:
#   SYSEXT_ITEM|<bundle id>|<version>|<state>
#   SYSEXT_PENDING|<bundle id>|<version>|<state>   uninstall waits for a reboot
#   SYSEXT_DUP|<bundle id>|<v1> (<state1>), <v2> (<state2>)
#   SYSEXT_COUNT: N
# An upgraded extension whose old version is "terminated waiting to uninstall
# on reboot" sits next to the new one until the Mac restarts; two generations
# of one network filter can block or stall connections (2026-12-18: Little
# Snitch 6.6 pending uninstall beside 7.0 held every IMAP connection open).
# Names and states come from installed software, so everything outside a
# conservative character set becomes "?" before it reaches a report.
parse_sysext_list() {
  awk -F'\t' '
    function clean(s) { gsub(/[^A-Za-z0-9 ._\/+-]/, "?", s); return s }
    {
      sub(/\r$/, "")
      if (!match($0, /\[[^]]*\][ \t]*$/)) next
      state = substr($0, RSTART + 1)
      sub(/\][ \t]*$/, "", state)
      bundle = ""
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^[A-Za-z0-9._-]+ \([^)]*\)$/) {
          bundle = $i; sub(/ \(.*$/, "", bundle)
          ver = $i; sub(/^[^(]*\(/, "", ver); sub(/\)$/, "", ver)
        }
      }
      if (bundle == "" || bundle == "bundleID") next
      bundle = clean(bundle); ver = clean(ver); state = clean(state)
      total++
      print "SYSEXT_ITEM|" bundle "|" ver "|" state
      if (state ~ /waiting to uninstall on reboot/) {
        print "SYSEXT_PENDING|" bundle "|" ver "|" state
      }
      if (!((bundle, ver) in seen)) {
        seen[bundle, ver] = 1
        if (!(bundle in versions)) order[++n] = bundle
        versions[bundle]++
        detail[bundle] = detail[bundle] (detail[bundle] == "" ? "" : ", ") ver " (" state ")"
      }
    }
    END {
      for (i = 1; i <= n; i++) {
        if (versions[order[i]] > 1) print "SYSEXT_DUP|" order[i] "|" detail[order[i]]
      }
      print "SYSEXT_COUNT: " total + 0
    }
  '
}

# Whole days since boot (sysctl kern.boottime), or "unknown".
uptime_days() {
  local boot now
  boot=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/^{ sec = \([0-9][0-9]*\),.*/\1/p' || true)
  now=$(date +%s)
  if [[ "$boot" =~ ^[0-9]+$ ]] && (( now >= boot )); then
    echo $(( (now - boot) / 86400 ))
  else
    echo unknown
  fi
}

# Body of a "system extension states" report section: the markers above plus
# UPTIME_DAYS, for emit_sysext_findings (lib-findings.sh). A shell function,
# so call it directly and hand the result to append_job_section.
sysext_markers() {
  if ! command -v systemextensionsctl >/dev/null 2>&1; then
    echo "SYSEXT_AVAILABLE: no"
    return 0
  fi
  echo "SYSEXT_AVAILABLE: yes"
  { run_with_timeout 8 systemextensionsctl list 2>/dev/null || true; } | parse_sysext_list
  echo "UPTIME_DAYS: $(uptime_days)"
}

# Resolve OUTDIR (temp dir in --stdout mode, Desktop folder for interactive CLI,
# or explicit --out which always wins and is never auto-deleted), set up
# cleanup trap, and write the report header.
# Usage: init_report <slug> <banner_title> [extra_header_line ...]
init_report() {
  local slug="$1"
  local banner="$2"
  shift 2

  if [[ -z "$OUTDIR" ]]; then
    if [[ "$STDOUT_MODE" -eq 1 ]]; then
      OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/${slug}.XXXXXX")
      _CLEANUP_OUTDIR=1
    else
      OUTDIR="$HOME/Desktop/${slug}-$(date +%Y%m%d-%H%M%S)"
      _CLEANUP_OUTDIR=0
    fi
  else
    _CLEANUP_OUTDIR=0
  fi

  mkdir -p "$OUTDIR"
  REPORT="$OUTDIR/report.txt"
  JOBS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-diag-jobs.XXXXXX")
  trap 'cleanup_diag_dirs' EXIT

  echo "Writing report to: $REPORT" >&2

  {
    echo "$banner"
    echo "Generated: $(date)"
    echo "Host: $(hostname)"
    echo "User: $(whoami)"
    local extra
    for extra in "$@"; do
      [[ -n "$extra" ]] && echo "$extra"
    done
    echo
    if command -v sw_vers >/dev/null 2>&1; then
      sw_vers
    else
      uname -sr
    fi
  } > "$REPORT"
}

# Launch a check concurrently in the background, capping output at 400 lines.
# Usage: run [--timeout SECS] "Section title" cmd [args...]
run() {
  local timeout_secs=""
  if [[ "${1:-}" == "--timeout" ]]; then
    timeout_secs="$2"
    shift 2
  fi
  local title="$1"
  shift

  if [[ -z "$timeout_secs" ]]; then
    timeout_secs=20
    case "$*" in
      *"log show"*|*"pmset -g log"*) timeout_secs=35 ;;
      *SPAirPortDataType*) timeout_secs=45 ;;
      *softwareupdate*|*lib-assess*) timeout_secs=60 ;;
      *KnockKnock*whosthere*) timeout_secs=75 ;;
      *"du "*) timeout_secs=80 ;;
    esac
  fi

  local outfile="$JOBS_DIR/${#JOB_FILES[@]}.txt"
  JOB_FILES+=("$outfile")

  echo "Running: $title" >&2
  (
    set +e
    section "$title"
    echo_command "$*"
    echo
    local raw="$JOBS_DIR/raw-${#JOB_FILES[@]}.tmp"
    run_with_timeout "$timeout_secs" "$@" >"$raw" 2>&1
    local rc=$?
    tail -n 400 "$raw"
    if (( rc != 0 )); then
      # Summary only: the full text of a failed multi-line command would land
      # in the report without the "$ " prefix, where findings can match it.
      echo "Command timed out or failed: $(command_summary "$*")"
      check_result UNKNOWN "run_$title" "command exited $rc"
    else
      semantic_check_result "$title" "$raw"
    fi
    rm -f "$raw"
    exit 0
  ) > "$outfile" &
  JOB_PIDS+=("$!")
}

# Append a pre-computed section straight into the job queue in order.
append_job_section() {
  local title="$1"
  local cmd_label="$2"
  local content_file="$3"

  local outfile="$JOBS_DIR/${#JOB_FILES[@]}.txt"
  JOB_FILES+=("$outfile")
  {
    section "$title"
    echo_command "$cmd_label"
    echo
    tail -n 400 "$content_file"
  } > "$outfile"
}

collect_jobs() {
  if ((${#JOB_PIDS[@]} > 0)); then
    local pid
    for pid in "${JOB_PIDS[@]}"; do
      wait "$pid" 2>/dev/null || true
    done
  fi
  if ((${#JOB_FILES[@]} > 0)); then
    local f
    for f in "${JOB_FILES[@]}"; do
      cat "$f" >> "$REPORT"
    done
  fi
}

# Collect findings via emit_findings "$REPORT", append CLI interpretation only
# in interactive non-stdout mode (so MCP responses aren't bloated with human
# CLI prose), and emit final output.
finish_report() {
  local findings_block
  local view="$JOBS_DIR/findings-view.txt"
  findings_view "$REPORT" > "$view"
  findings_block=$(
    section "Machine-readable findings"
    emit_findings "$view"
  )
  printf '%s\n' "$findings_block" >> "$REPORT"

  if [[ "$STDOUT_MODE" -eq 0 ]] && declare -F print_interpretation >/dev/null 2>&1; then
    print_interpretation >> "$REPORT"
  fi

  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    cat "$REPORT"
  else
    echo "Done."
    echo "Report saved to:"
    echo "$REPORT"
  fi
}

# Detect Homebrew prefix dynamically (Apple Silicon /opt/homebrew, Intel /usr/local).
detect_brew_prefix() {
  # MAC_DIAG_BREW_PREFIX names another prefix (tests: one with no npm, so a
  # run never reaches the registry).
  if [[ -n "${MAC_DIAG_BREW_PREFIX:-}" ]]; then
    echo "$MAC_DIAG_BREW_PREFIX"
  elif [[ -x /opt/homebrew/bin/brew ]]; then
    echo "/opt/homebrew"
  elif [[ -x /usr/local/bin/brew ]]; then
    echo "/usr/local"
  elif command -v brew >/dev/null 2>&1; then
    brew --prefix 2>/dev/null || echo "/opt/homebrew"
  else
    echo "/opt/homebrew"
  fi
}

# Check whether python3 can run without popping an interactive CLT install dialog.
# /usr/bin/python3 on macOS without Command Line Tools is a stub.
python_usable() {
  local py
  py=$(command -v python3 2>/dev/null) || return 1
  if [[ "$(uname -s)" == "Darwin" && "$py" == /usr/bin/python3 ]] && ! xcode-select -p >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

# Run `npm outdated -g --json` with separate stdout/stderr so registry/offline
# errors emit `NPM_OUTDATED_COUNT: unknown` instead of counting `npm error`
# lines as outdated packages. An unknown count also declares the enclosing
# check unknown (CHECK_STATE, read by `run`; plain report text elsewhere).
# npm exits 1 when it lists outdated packages and 0 when there are none
# (older npm: 0 either way), so a failed read is: any other exit status, a
# non-zero exit with nothing listed, or output that is not npm's JSON object
# of one object per package.
# Usage: check_npm_outdated <npm binary> <prefix> [timeout seconds]
check_npm_outdated() {
  local result
  result=$(_check_npm_outdated "$@")
  printf '%s\n' "$result"
  if grep -q '^NPM_OUTDATED_COUNT: unknown' <<< "$result"; then
    echo "CHECK_STATE: unknown npm outdated count could not be read"
  fi
}

_check_npm_outdated() {
  local npm_bin="$1" prefix="$2" secs="${3:-30}"
  local out_file err_file rc=0
  # The first N lines of a file, each ended with a newline (head keeps a
  # missing final newline missing, which glues the marker onto that line).
  _npm_lines() { awk -v n="$1" 'NR <= n' "$2"; }
  out_file=$(mktemp "${TMPDIR:-/tmp}/mac-diag-npm-out.XXXXXX")
  err_file=$(mktemp "${TMPDIR:-/tmp}/mac-diag-npm-err.XXXXXX")
  run_with_timeout "$secs" "$npm_bin" outdated -g --json --prefix "$prefix" >"$out_file" 2>"$err_file" || rc=$?

  if (( rc == 124 || rc > 128 )); then
    echo "npm outdated timed out or was interrupted (exit $rc)"
    echo "NPM_OUTDATED_COUNT: unknown"
  elif grep -q '"error"[[:space:]]*:' "$out_file" 2>/dev/null; then
    _npm_lines 20 "$out_file"
    [[ -s "$err_file" ]] && _npm_lines 10 "$err_file"
    echo "NPM_OUTDATED_COUNT: unknown"
  elif (( rc != 0 )) && [[ ! -s "$out_file" ]]; then
    [[ -s "$err_file" ]] && _npm_lines 20 "$err_file"
    echo "NPM_OUTDATED_COUNT: unknown"
  elif (( rc > 1 )); then
    echo "npm outdated exited $rc"
    echo "NPM_OUTDATED_COUNT: unknown"
  elif python_usable; then
    python3 - "$out_file" "$rc" << 'PYEOF' || echo "NPM_OUTDATED_COUNT: unknown"
import json, sys
try:
    raw = open(sys.argv[1], encoding="utf-8").read().strip()
    data = json.loads(raw) if raw else {}
    if (
        not isinstance(data, dict)
        or "error" in data
        or not all(isinstance(v, (dict, list)) for v in data.values())
    ):
        print(raw[:1000])
        print("NPM_OUTDATED_COUNT: unknown")
        sys.exit(0)
    if not data and sys.argv[2] != "0":
        print(f"npm outdated exited {sys.argv[2]} without listing a package")
        print("NPM_OUTDATED_COUNT: unknown")
        sys.exit(0)
    if data:
        print(f"{'Package':<35} {'Current':<14} {'Wanted':<14} {'Latest'}")
        for pkg in sorted(data):
            info = data[pkg] if isinstance(data[pkg], dict) else {}
            print(
                f"{pkg:<35} {str(info.get('current', '?')):<14} "
                f"{str(info.get('wanted', '?')):<14} {info.get('latest', '?')}"
            )
    else:
        print("All global npm packages are up to date.")
    print(f"NPM_OUTDATED_COUNT: {len(data)}")
except Exception as exc:
    print(f"npm outdated JSON parse error: {exc}")
    print("NPM_OUTDATED_COUNT: unknown")
PYEOF
  else
    # No usable Python: check the shape by hand. The listing is one JSON
    # object with a "latest" version string per package ("current" is missing
    # for a package that is not installed; a package named "latest" has an
    # object, not a string, after its name); "{}" or no output is none.
    local compact count
    compact=$(tr -d '[:space:]' < "$out_file")
    count=$(grep -o '"latest"[[:space:]]*:[[:space:]]*"' "$out_file" | wc -l | tr -d '[:space:]' || true)
    count=${count:-0}
    if [[ -z "$compact" || "$compact" == "{}" ]]; then
      if (( rc == 0 )); then
        echo "All global npm packages are up to date."
        echo "NPM_OUTDATED_COUNT: 0"
      else
        echo "npm outdated exited $rc without listing a package"
        echo "NPM_OUTDATED_COUNT: unknown"
      fi
    elif [[ "$compact" == "{"*"}" ]] && (( count > 0 )); then
      _npm_lines 100 "$out_file"
      echo "NPM_OUTDATED_COUNT: $count"
    else
      _npm_lines 20 "$out_file"
      echo "NPM_OUTDATED_COUNT: unknown"
    fi
  fi
  rm -f "$out_file" "$err_file"
}
