#!/usr/bin/env bash
set -euo pipefail

STDOUT_MODE=0
OUTDIR="$HOME/Desktop/mac-startup-items-$(date +%Y%m%d-%H%M%S)"

usage() {
  cat <<EOF
mac-startup-items.sh

Investigate macOS launch agents, daemons, and login items.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder (default: timestamped on Desktop)
  --stdout       Print report to stdout when done (used by MCP server)
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

mkdir -p "$OUTDIR"
REPORT="$OUTDIR/report.txt"

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

run() {
  local title="$1"
  shift
  echo "Running: $title"
  {
    section "$title"
    echo "\$ $*"
    echo
    timeout 45 "$@" 2>&1 || echo "Command timed out or failed: $*"
  } | tee -a "$REPORT" >/dev/null
}

echo "Writing report to:"
echo "$REPORT"
echo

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

[[ "$STDOUT_MODE" -eq 1 ]] && cat "$REPORT"
echo "Done."
echo "Report saved to:"
echo "$REPORT"
