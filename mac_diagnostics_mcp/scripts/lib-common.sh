#!/usr/bin/env bash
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

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

# Portable timeout wrapper: uses `timeout` (macOS 15+ / GNU coreutils), falls
# back to `gtimeout`, then to `/usr/bin/perl` alarm (present on all macOS
# versions without Homebrew coreutils).
run_with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$secs" "$@"
  else
    /usr/bin/perl -e '
      my $t = shift;
      $SIG{ALRM} = sub { kill "TERM", $pid if $pid; exit 124; };
      $pid = fork();
      die "fork: $!" unless defined $pid;
      if ($pid == 0) { exec @ARGV; exit 127; }
      alarm $t;
      waitpid($pid, 0);
      alarm 0;
      exit($? >> 8);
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
    section "Machine-readable findings"
    emit_findings "$MAC_DIAG_FINDINGS_FIXTURE"
    exit 0
  fi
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
    sw_vers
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
    echo "\$ $*"
    echo
    local raw="$JOBS_DIR/raw-${#JOB_FILES[@]}.tmp"
    run_with_timeout "$timeout_secs" "$@" >"$raw" 2>&1
    local rc=$?
    tail -n 400 "$raw"
    rm -f "$raw"
    if (( rc != 0 )); then
      echo "Command timed out or failed: $*"
    fi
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
    echo "\$ $cmd_label"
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
  findings_block=$(
    section "Machine-readable findings"
    emit_findings "$REPORT"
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
  if [[ -x /opt/homebrew/bin/brew ]]; then
    echo "/opt/homebrew"
  elif [[ -x /usr/local/bin/brew ]]; then
    echo "/usr/local"
  elif command -v brew >/dev/null 2>&1; then
    brew --prefix 2>/dev/null || echo "/opt/homebrew"
  else
    echo "/opt/homebrew"
  fi
}
