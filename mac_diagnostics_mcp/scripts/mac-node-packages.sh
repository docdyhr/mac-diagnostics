#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-node-packages.sh

Audit the Node.js and Bun ecosystem: versions, global packages, and updates.
Detects all Node installations (Claude Code/Hermes, Homebrew, others),
lists npm global packages, Bun tools in ~/.bun/bin, and available updates.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder (default: ~/Desktop/mac-node-packages-<timestamp>)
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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-node-packages.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-node-packages-$(date +%Y%m%d-%H%M%S)"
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

run() {
  local title="$1"
  shift
  echo "Running: $title" >&2
  {
    section "$title"
    echo "\$ $*"
    echo
    timeout 45 "$@" 2>&1 || echo "Command timed out or failed: $*"
  } | tee -a "$REPORT" >/dev/null
}

echo "Writing report to: $REPORT" >&2

{
  echo "macOS Node.js / Bun Package Audit Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "Active node binary and version" bash -c "which node 2>/dev/null && node --version 2>/dev/null || echo 'node not found on PATH'"

echo "Running: all Node.js installations found" >&2
{
  section "All Node.js installations found on PATH"
  echo "\$ which -a node | sort -u (then version each)"
  echo
  # Classify each node binary by its path origin
  while IFS= read -r bin; do
    version=$("$bin" --version 2>/dev/null || echo "(version failed)")
    if [[ "$bin" == *".hermes"* ]]; then
      origin="Claude Code / Hermes (internal — do not modify)"
    elif [[ "$bin" == */opt/homebrew/* ]]; then
      origin="Homebrew"
    elif [[ "$bin" == *"/.local/bin"* ]]; then
      origin="$HOME/.local/bin symlink"
    elif [[ "$bin" == *"/nvm/"* ]]; then
      origin="nvm"
    elif [[ "$bin" == *"/fnm/"* ]]; then
      origin="fnm"
    elif [[ "$bin" == *"/volta/"* ]]; then
      origin="volta"
    else
      origin="other"
    fi
    echo "  $version  $bin  [$origin]"
  done < <(which -a node 2>/dev/null | sort -u || echo "")
} | tee -a "$REPORT" >/dev/null

echo "Running: Node version managers" >&2
{
  section "Node version manager detection"
  echo "nvm      : $([ -d "$HOME/.nvm" ] && echo "installed (~/.nvm)" || echo "not found")"
  echo "fnm      : $([ -d "$HOME/.fnm" ] && echo "installed (~/.fnm)" || echo "not found")"
  echo "volta    : $([ -d "$HOME/.volta" ] && echo "installed (~/.volta)" || echo "not found")"
  echo "asdf     : $([ -d "$HOME/.asdf" ] && echo "installed (~/.asdf)" || echo "not found")"
  echo "Homebrew : $([ -x /opt/homebrew/bin/node ] && echo "node found at /opt/homebrew/bin/node" || echo "no Homebrew node")"
  echo "Hermes   : $([ -d "$HOME/.hermes/node" ] && echo "installed (~/.hermes/node — Claude Code internal)" || echo "not found")"
} | tee -a "$REPORT" >/dev/null

echo "Running: active npm version and prefix" >&2
{
  section "Active npm: version and prefix"
  echo "\$ npm --version"
  npm --version 2>&1 || echo "(npm not found)"
  echo
  echo "\$ which npm"
  which npm 2>/dev/null || echo "(not on PATH)"
  echo
  echo "\$ npm config get prefix"
  npm config get prefix 2>&1 || echo "(failed)"
  echo
  echo "Note: If prefix shows a Zed or Claude Code path, that is expected — those tools"
  echo "override npm prefix per-process. Your Homebrew npm prefix (/opt/homebrew) is"
  echo "unaffected and shown in the next section."
} | tee -a "$REPORT" >/dev/null

echo "Running: Homebrew npm global packages" >&2
{
  section "Homebrew npm global packages (/opt/homebrew prefix)"
  if [[ ! -x /opt/homebrew/bin/npm ]]; then
    echo "Homebrew npm not found at /opt/homebrew/bin/npm"
    echo "Install: brew install node"
  else
    echo "\$ /opt/homebrew/bin/npm list -g --depth=0 --prefix /opt/homebrew"
    echo
    timeout 45 /opt/homebrew/bin/npm list -g --depth=0 --prefix /opt/homebrew 2>&1 || true
  fi
} | tee -a "$REPORT" >/dev/null

echo "Running: Homebrew npm outdated packages" >&2
{
  section "Homebrew npm outdated packages"
  if [[ ! -x /opt/homebrew/bin/npm ]]; then
    echo "Homebrew npm not found — skipping."
  else
    echo "\$ /opt/homebrew/bin/npm outdated -g --prefix /opt/homebrew"
    echo "(exit code 1 = updates available; this is normal npm behaviour)"
    echo
    # npm outdated exits 1 when updates exist — use || true
    timeout 60 /opt/homebrew/bin/npm outdated -g --prefix /opt/homebrew 2>&1 || true
  fi
} | tee -a "$REPORT" >/dev/null

echo "Running: Hermes/Claude Code npm (informational)" >&2
{
  section "Claude Code internal npm (Hermes — informational only)"
  echo "This Node.js installation is managed by Claude Code. Do not modify it."
  echo
  HERMES_NPM="$HOME/.hermes/node/bin/npm"
  if [[ -x "$HERMES_NPM" ]]; then
    echo "\$ $HERMES_NPM --version"
    "$HERMES_NPM" --version 2>&1 || true
    echo
    echo "\$ $HERMES_NPM list -g --depth=0"
    timeout 30 "$HERMES_NPM" list -g --depth=0 2>&1 || true
  else
    echo "Hermes npm not found at ~/.hermes/node/bin/npm"
  fi
} | tee -a "$REPORT" >/dev/null

echo "Running: Bun version and global tools" >&2
{
  section "Bun: version and global tools"
  BUN_BIN="$(which bun 2>/dev/null || echo '')"
  if [[ -z "$BUN_BIN" ]]; then
    echo "bun not found on PATH"
  else
    echo "\$ which bun"
    echo "$BUN_BIN"
    echo
    echo "\$ bun --version"
    bun --version 2>&1 || true
    echo
    echo "Note: 'bun update -g' requires a project lockfile and does not update global tools."
    echo "To upgrade bun itself: brew upgrade bun"
  fi
  echo
  echo "Global Bun tools (~/.bun/bin):"
  if [[ -d "$HOME/.bun/bin" ]]; then
    ls -la "$HOME/.bun/bin" 2>/dev/null || echo "  (directory exists but listing failed)"
  else
    echo "  ~/.bun/bin not found (no global Bun tools installed)"
  fi
} | tee -a "$REPORT" >/dev/null

echo "Running: uv / uvx tools" >&2
{
  section "uv / uvx: Python tool runner"
  UV_BIN="$(which uv 2>/dev/null || echo '')"
  if [[ -z "$UV_BIN" ]]; then
    echo "uv not found on PATH"
  else
    echo "\$ uv --version"
    uv --version 2>&1 || true
    echo
    echo "\$ uv tool list"
    timeout 20 uv tool list 2>&1 || echo "(uv tool list failed)"
  fi
} | tee -a "$REPORT" >/dev/null

cat << 'INTERP' | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

Homebrew npm is for user-managed global packages.
  To update: /opt/homebrew/bin/npm update -g --prefix /opt/homebrew
  To install: /opt/homebrew/bin/npm install -g <package>

Claude Code / Hermes npm is Claude's internal Node.js runtime.
  Do NOT run npm install/update against it — this can break Claude Code.

Zed / other tools may temporarily override npm prefix.
  This is expected behaviour. It does not affect your Homebrew packages.

bun update -g won't work without a project lockfile.
  To update bun itself: brew upgrade bun
  To update a bun-installed global tool: bun add -g <tool>@latest

Use 'update_node_packages' MCP tool (or mac-node-update.sh) to apply updates.

INTERP

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if grep -q 'node not found on PATH' "$REPORT"; then
    finding WARN node "no node binary found on PATH"
  else
    installs=$(grep -cE '^  v[0-9]+\.[0-9]+\.[0-9]+ ' "$REPORT" || true)
    finding INFO node "${installs} Node.js installation(s) detected"
  fi

  if grep -q 'bun not found on PATH' "$REPORT"; then
    finding INFO bun "bun not installed"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
