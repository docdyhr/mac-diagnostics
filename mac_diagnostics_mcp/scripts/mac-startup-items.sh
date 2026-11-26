#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"
# The optional assessment here is forced by --assess, not --deep.
SKIP_FORCE_HINT="--assess"

STDOUT_MODE=0
OUTDIR=""
ASSESS=0

usage() {
  cat <<EOF
mac-startup-items.sh

Investigate macOS launch agents, daemons, and login items.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder (default: timestamped on Desktop)
  --stdout       Print report to stdout when done (used by MCP server)
  --assess       Also code-signing spot-check third-party persistence items
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --assess) ASSESS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-startup-items.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-startup-items-$(date +%Y%m%d-%H%M%S)"
  fi
fi


mkdir -p "$OUTDIR"
REPORT="$OUTDIR/report.txt"

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

JOBS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-diag-jobs.XXXXXX")
trap 'rm -rf "$JOBS_DIR"' EXIT
JOB_FILES=()
JOB_PIDS=()

# Runs each check concurrently instead of sequentially so total wall time
# is bounded by the slowest single command rather than their sum — a
# sequential run of several ~45s-bounded checks can exceed the MCP
# client's ~240s call timeout.
run() {
  local title="$1"
  shift

  local timeout_secs=20
  case "$*" in
    *"log show"*|*"pmset -g log"*) timeout_secs=35 ;;
    *lib-assess*) timeout_secs=60 ;;
  esac

  local outfile="$JOBS_DIR/${#JOB_FILES[@]}.txt"
  JOB_FILES+=("$outfile")

  echo "Running: $title" >&2
  {
    section "$title"
    echo "\$ $*"
    echo
    timeout "$timeout_secs" "$@" 2>&1 | tail -n 400 || echo "Command timed out or failed: $*"
  } > "$outfile" &
  JOB_PIDS+=("$!")
}

collect_jobs() {
  local pid
  for pid in "${JOB_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  local f
  for f in "${JOB_FILES[@]}"; do
    cat "$f" >> "$REPORT"
  done
}

echo "Writing report to: $REPORT" >&2

{
  echo "macOS Startup Items Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "All running launchctl services" launchctl list

run "Non-Apple user services" \
  bash -c "launchctl list | grep -viE 'com\\.apple|^PID|^-' | sort"

run "User LaunchAgents (files)" \
  bash -c "find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort || echo 'None'"

run "System LaunchAgents (third-party files)" \
  bash -c "find /Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort || echo 'None'"

run "System LaunchDaemons (third-party files)" \
  bash -c "find /Library/LaunchDaemons -maxdepth 1 -type f -name '*.plist' -print 2>/dev/null | sort || echo 'None'"

run "Login items (System Events)" \
  osascript -e 'tell application "System Events" to get name of every login item'

run "Startup system profiler" \
  system_profiler SPStartupItemDataType

run "Processes often responsible for keeping Macs awake" \
  bash -c "ps aux | grep -Ei 'docker|ollama|lm studio|lms|chrome|brave|firefox|zed|code|backup|rsync|tailscale|parallels|vmware|utm|zoom|teams|spotify|node|python|mcp' | grep -v grep || echo 'None found'"

# Optional assessment: code-signing spot-check of third-party persistence
# items (shared lib-assess.sh, same logic as mac-security.sh). The MCP tool
# passes --assess by default; plain CLI runs skip it and say so.
if (( ASSESS )); then
  run "Persistence items: code-signing spot-check" \
    bash "$(dirname "$0")/lib-assess.sh"
else
  skip_check "Persistence items: code-signing spot-check"
fi

collect_jobs

print_skipped_checks >> "$REPORT"

# Machine-readable findings for agent consumers.
FINDINGS=$(
  section "Machine-readable findings"

  if (( ! ASSESS )); then
    finding INFO startup "persistence code-signing spot-check skipped — re-run with assess=true to include it"
  fi

  third_party=$(launchctl list 2>/dev/null | grep -viE 'com\.apple|^PID|^-' | grep -c . || true)
  finding INFO startup "${third_party} non-Apple launch services currently loaded"

  user_agents=$(find ~/Library/LaunchAgents -maxdepth 1 -type f -name '*.plist' 2>/dev/null | wc -l | tr -d ' ')
  sys_daemons=$(find /Library/LaunchDaemons -maxdepth 1 -type f -name '*.plist' 2>/dev/null | wc -l | tr -d ' ')
  finding INFO startup "${user_agents} user LaunchAgents, ${sys_daemons} system LaunchDaemons installed"

  if (( sys_daemons > 10 )); then
    finding WARN startup "${sys_daemons} system LaunchDaemons is a lot — review what needs root at boot"
  fi

  # Assessment results (only present when --assess ran).
  unsigned=$(grep -c '|UNSIGNED$' "$REPORT" || true)
  unreadable=$(grep -c '|UNREADABLE$' "$REPORT" || true)
  temp_path=$(grep -c '|TEMP-PATH$' "$REPORT" || true)
  if (( unsigned > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding WARN startup "unsigned binary in persistence item $name: $prog"
    done < <(grep '|UNSIGNED$' "$REPORT" | head -5)
    (( unsigned > 5 )) && finding WARN startup "...and $((unsigned - 5)) more unsigned persistence item(s) — see report"
  fi
  if (( unreadable > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding INFO startup "cannot verify signature of root-only persistence item $name: $prog (verify with: sudo codesign -v $prog)"
    done < <(grep '|UNREADABLE$' "$REPORT" | head -5)
    (( unreadable > 5 )) && finding INFO startup "...and $((unreadable - 5)) more unverifiable persistence item(s) — see report"
  fi
  if (( temp_path > 0 )); then
    while IFS= read -r line; do
      name=$(echo "$line" | cut -d'|' -f2)
      prog=$(echo "$line" | cut -d'|' -f3)
      finding WARN startup "persistence item $name runs from a temp path: $prog"
    done < <(grep '|TEMP-PATH$' "$REPORT" | head -5)
  fi
  if (( ASSESS && unsigned == 0 && temp_path == 0 && unreadable == 0 )); then
    finding INFO startup "all checked third-party persistence items are signed and in sane locations"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. Non-Apple launchctl entries are third-party services loaded at login.

2. Check ~/Library/LaunchAgents for user-specific agents.
   To inspect a plist:
   defaults read ~/Library/LaunchAgents/<name>.plist

3. Login items (System Events) are apps set to open at login.
   Manage in: System Settings → General → Login Items & Extensions

4. Known common startup items:
   - Docker Desktop:        com.docker.*
   - Dropbox:               com.dropbox.*
   - Homebrew services:     homebrew.mxcl.*
   - Tailscale:             com.tailscale.*
   - 1Password:             com.1password.*
   - Zoom:                  us.zoom.*

5. To disable a launchctl agent:
   launchctl unload ~/Library/LaunchAgents/<name>.plist

6. To remove a login item:
   System Settings → General → Login Items → select → minus button

7. For live service status:
   launchctl print gui/$(id -u)

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
