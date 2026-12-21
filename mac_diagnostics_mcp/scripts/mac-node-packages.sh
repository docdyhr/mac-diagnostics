#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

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

BREW_PREFIX="$(detect_brew_prefix)"

emit_findings() {
  local report_file="$1"

  local installs outdated
  if grep -q '^NODE_FOUND: no' "$report_file"; then
    finding WARN node "no node binary found on PATH"
  else
    installs=$(grep -cE '^  v[0-9]+\.[0-9]+\.[0-9]+ ' "$report_file" || true)
    finding INFO node "${installs} Node.js installation(s) detected"
  fi

  if grep -q '^NPM_OUTDATED_COUNT: unknown' "$report_file"; then
    finding WARN node "npm outdated check failed (offline or registry unreachable) — outdated package count unknown"
  else
    outdated=$(grep -oE '^NPM_OUTDATED_COUNT: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
    if [[ "$outdated" =~ ^[0-9]+$ ]] && (( outdated > 0 )); then
      finding --suggest "update_node_packages" INFO node "${outdated} global npm package(s) have updates available"
    fi
  fi

  if grep -q '^BUN_FOUND: no' "$report_file"; then
    finding INFO bun "bun not installed"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

Homebrew npm is for user-managed global packages.
  To update: ${BREW_PREFIX}/bin/npm update -g --prefix ${BREW_PREFIX}
  To install: ${BREW_PREFIX}/bin/npm install -g <package>

Claude Code / Hermes npm is Claude's internal Node.js runtime.
  Do NOT run npm install/update against it — this can break Claude Code.

Zed / other tools may temporarily override npm prefix.
  This is expected behaviour. It does not affect your Homebrew packages.

bun update -g won't work without a project lockfile.
  To update bun itself: brew upgrade bun
  To update a bun-installed global tool: bun add -g <tool>@latest

Use 'update_node_packages' MCP tool (or mac-node-update.sh) to apply updates.

EOF
}

check_findings_fixture
init_report "mac-node-packages" "macOS Node.js / Bun Package Audit Report"

# A tool that is on PATH and fails to give its version is not "not found":
# each section below says which, and an unread version is an unknown check.
# shellcheck disable=SC2016
run --timeout 15 "Active node binary and version" \
  /bin/bash -c '
    if command -v node >/dev/null 2>&1; then
      command -v node
      rc=0
      v=$(node --version 2>/dev/null) || rc=$?
      echo "NODE_FOUND: yes"
      if [[ $rc -ne 0 || -z "$v" ]]; then
        echo "(node --version failed, exit $rc)"
        echo "CHECK_STATE: unknown node version could not be read"
      else
        echo "$v"
      fi
    else
      echo "node not found on PATH"
      echo "NODE_FOUND: no"
    fi
  '

# shellcheck disable=SC2016
run --timeout 15 "All Node.js installations found on PATH" \
  /bin/bash -c '
    while IFS= read -r bin; do
      [[ -z "$bin" ]] && continue
      version=$("$bin" --version 2>/dev/null || echo "(version failed)")
      if [[ "$bin" == *".hermes"* ]]; then
        origin="Claude Code / Hermes (internal — do not modify)"
      elif [[ "$bin" == /opt/homebrew/* || "$bin" == /usr/local/* ]]; then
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
    done < <(which -a node 2>/dev/null | sort -u || true)
  '

# shellcheck disable=SC2016
run --timeout 10 "Node version manager detection" \
  /bin/bash -c '
    brew_prefix="$1"
    echo "nvm      : $([ -d "$HOME/.nvm" ] && echo "installed (~/.nvm)" || echo "not found")"
    echo "fnm      : $([ -d "$HOME/.fnm" ] && echo "installed (~/.fnm)" || echo "not found")"
    echo "volta    : $([ -d "$HOME/.volta" ] && echo "installed (~/.volta)" || echo "not found")"
    echo "asdf     : $([ -d "$HOME/.asdf" ] && echo "installed (~/.asdf)" || echo "not found")"
    echo "Homebrew : $([ -x "$brew_prefix/bin/node" ] && echo "node found at $brew_prefix/bin/node" || echo "no Homebrew node")"
    echo "Hermes   : $([ -d "$HOME/.hermes/node" ] && echo "installed (~/.hermes/node — Claude Code internal)" || echo "not found")"
  ' _ "$BREW_PREFIX"

# shellcheck disable=SC2016
run --timeout 15 "Active npm: version and prefix" \
  /bin/bash -c '
    brew_prefix="$1"
    unread=""
    echo "\$ npm --version"
    if command -v npm >/dev/null 2>&1; then
      rc=0
      v=$(npm --version 2>&1) || rc=$?
      printf "%s\n" "$v"
      if [[ $rc -ne 0 || -z "$v" ]]; then
        echo "(npm --version failed, exit $rc)"
        unread="npm version"
      fi
    else
      echo "(npm not found)"
    fi
    echo
    echo "\$ command -v npm"
    command -v npm 2>/dev/null || echo "(not on PATH)"
    echo
    echo "\$ npm config get prefix"
    if command -v npm >/dev/null 2>&1; then
      rc=0
      p=$(npm config get prefix 2>&1) || rc=$?
      printf "%s\n" "$p"
      if [[ $rc -ne 0 || -z "$p" ]]; then
        echo "(npm config get prefix failed, exit $rc)"
        unread="${unread:+$unread and }npm prefix"
      fi
    else
      echo "(npm not found)"
    fi
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown $unread could not be read"
    fi
    echo
    echo "Note: If prefix shows a Zed or Claude Code path, that is expected — those tools"
    echo "override npm prefix per-process. Your Homebrew npm prefix ($brew_prefix) is"
    echo "unaffected and shown in the next section."
  ' _ "$BREW_PREFIX"

# shellcheck disable=SC2016
run --timeout 45 "Homebrew npm global packages ($BREW_PREFIX prefix)" \
  /bin/bash -c '
    brew_prefix="$1"
    if [[ ! -x "$brew_prefix/bin/npm" ]]; then
      echo "Homebrew npm not found at $brew_prefix/bin/npm"
      echo "Install: brew install node"
    else
      "$brew_prefix/bin/npm" list -g --depth=0 --prefix "$brew_prefix" 2>&1 || true
    fi
  ' _ "$BREW_PREFIX"

# shellcheck disable=SC2016
run --timeout 45 "Homebrew npm outdated packages" \
  /bin/bash -c '
    source "$1/lib-common.sh"
    brew_prefix="$2"
    if [[ ! -x "$brew_prefix/bin/npm" ]]; then
      echo "Homebrew npm not found — skipping."
      echo "NPM_OUTDATED_COUNT: 0"
    else
      check_npm_outdated "$brew_prefix/bin/npm" "$brew_prefix" 35
    fi
  ' _ "$SCRIPT_DIR" "$BREW_PREFIX"

# shellcheck disable=SC2016
run --timeout 30 "Claude Code internal npm (Hermes — informational only)" \
  /bin/bash -c '
    echo "This Node.js installation is managed by Claude Code. Do not modify it."
    echo
    hermes_npm="$HOME/.hermes/node/bin/npm"
    if [[ -x "$hermes_npm" ]]; then
      echo "\$ $hermes_npm --version"
      "$hermes_npm" --version 2>&1 || true
      echo
      echo "\$ $hermes_npm list -g --depth=0"
      "$hermes_npm" list -g --depth=0 2>&1 || true
    else
      echo "Hermes npm not found at ~/.hermes/node/bin/npm"
    fi
  '

# shellcheck disable=SC2016
run --timeout 15 "Bun: version and global tools" \
  /bin/bash -c '
    unread=""
    bun_bin=$(command -v bun 2>/dev/null || true)
    if [[ -z "$bun_bin" ]]; then
      echo "bun not found on PATH"
      echo "BUN_FOUND: no"
    else
      echo "BUN_FOUND: yes"
      echo "\$ command -v bun"
      echo "$bun_bin"
      echo
      echo "\$ bun --version"
      rc=0
      v=$(bun --version 2>&1) || rc=$?
      printf "%s\n" "$v"
      if [[ $rc -ne 0 || -z "$v" ]]; then
        echo "(bun --version failed, exit $rc)"
        unread="bun version"
      fi
      echo
      echo "Note: '\''bun update -g'\'' requires a project lockfile and does not update global tools."
      echo "To upgrade bun itself: brew upgrade bun"
    fi
    echo
    echo "Global Bun tools (~/.bun/bin):"
    if [[ -d "$HOME/.bun/bin" ]]; then
      if ! ls -la "$HOME/.bun/bin" 2>/dev/null; then
        echo "  (directory exists but listing failed)"
        unread="${unread:+$unread and }global Bun tools"
      fi
    else
      echo "  ~/.bun/bin not found (no global Bun tools installed)"
    fi
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown $unread could not be read"
    fi
  '

# shellcheck disable=SC2016
run --timeout 20 "uv / uvx: Python tool runner" \
  /bin/bash -c '
    uv_bin=$(command -v uv 2>/dev/null || true)
    if [[ -z "$uv_bin" ]]; then
      echo "uv not found on PATH"
    else
      unread=""
      echo "\$ uv --version"
      rc=0
      v=$(uv --version 2>&1) || rc=$?
      printf "%s\n" "$v"
      if [[ $rc -ne 0 || -z "$v" ]]; then
        echo "(uv --version failed, exit $rc)"
        unread="uv version"
      fi
      echo
      echo "\$ uv tool list"
      if ! uv tool list 2>&1; then
        echo "(uv tool list failed)"
        unread="${unread:+$unread and }uv tool list"
      fi
      if [[ -n "$unread" ]]; then
        echo "CHECK_STATE: unknown $unread could not be read"
      fi
    fi
  '

collect_jobs
finish_report
