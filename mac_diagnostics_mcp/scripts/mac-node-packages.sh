#!/usr/bin/env bash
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

  outdated=$(grep -oE '^NPM_OUTDATED_COUNT: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$outdated" =~ ^[0-9]+$ ]] && (( outdated > 0 )); then
    finding --suggest "update_node_packages" INFO node "${outdated} global npm package(s) have updates available"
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

run --timeout 15 "Active node binary and version" \
  bash -c "if command -v node >/dev/null 2>&1; then command -v node; node --version 2>/dev/null; echo 'NODE_FOUND: yes'; else echo 'node not found on PATH'; echo 'NODE_FOUND: no'; fi"

# shellcheck disable=SC2016
run --timeout 15 "All Node.js installations found on PATH" \
  bash -c '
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
  bash -c '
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
  bash -c '
    brew_prefix="$1"
    echo "\$ npm --version"
    npm --version 2>&1 || echo "(npm not found)"
    echo
    echo "\$ command -v npm"
    command -v npm 2>/dev/null || echo "(not on PATH)"
    echo
    echo "\$ npm config get prefix"
    npm config get prefix 2>&1 || echo "(failed)"
    echo
    echo "Note: If prefix shows a Zed or Claude Code path, that is expected — those tools"
    echo "override npm prefix per-process. Your Homebrew npm prefix ($brew_prefix) is"
    echo "unaffected and shown in the next section."
  ' _ "$BREW_PREFIX"

# shellcheck disable=SC2016
run --timeout 45 "Homebrew npm global packages ($BREW_PREFIX prefix)" \
  bash -c '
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
  bash -c '
    brew_prefix="$1"
    if [[ ! -x "$brew_prefix/bin/npm" ]]; then
      echo "Homebrew npm not found — skipping."
      echo "NPM_OUTDATED_COUNT: 0"
    else
      echo "(exit code 1 = updates available; this is normal npm behaviour)"
      echo
      out=$("$brew_prefix/bin/npm" outdated -g --prefix "$brew_prefix" 2>&1 || true)
      if [[ -n "$out" ]]; then
        echo "$out"
        count=$(echo "$out" | grep -vE "^(Package[[:space:]]|npm WARN|npm notice|$)" | grep -c . || true)
      else
        count=0
      fi
      echo "NPM_OUTDATED_COUNT: $count"
    fi
  ' _ "$BREW_PREFIX"

# shellcheck disable=SC2016
run --timeout 30 "Claude Code internal npm (Hermes — informational only)" \
  bash -c '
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
  bash -c '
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
      bun --version 2>&1 || true
      echo
      echo "Note: '\''bun update -g'\'' requires a project lockfile and does not update global tools."
      echo "To upgrade bun itself: brew upgrade bun"
    fi
    echo
    echo "Global Bun tools (~/.bun/bin):"
    if [[ -d "$HOME/.bun/bin" ]]; then
      ls -la "$HOME/.bun/bin" 2>/dev/null || echo "  (directory exists but listing failed)"
    else
      echo "  ~/.bun/bin not found (no global Bun tools installed)"
    fi
  '

# shellcheck disable=SC2016
run --timeout 20 "uv / uvx: Python tool runner" \
  bash -c '
    uv_bin=$(command -v uv 2>/dev/null || true)
    if [[ -z "$uv_bin" ]]; then
      echo "uv not found on PATH"
    else
      echo "\$ uv --version"
      uv --version 2>&1 || true
      echo
      echo "\$ uv tool list"
      uv tool list 2>&1 || echo "(uv tool list failed)"
    fi
  '

collect_jobs
finish_report
