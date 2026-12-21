#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

APPLY=0
INCLUDE_MCP_VENVS=0
CONFIG="${MAC_DIAG_CLAUDE_CONFIG:-$HOME/Library/Application Support/Claude/claude_desktop_config.json}"

usage() {
  cat <<EOF
mac-node-update.sh

Show or apply updates for global Node.js and Bun packages.
Default: dry-run (shows what would be updated, no changes made).

Usage:
  $0 [options]

Options:
  --apply              Actually run the update commands (default: dry-run)
  --include-mcp-venvs  Also audit Python MCP server venvs for pip updates
  --out PATH           Output folder (default: ~/Desktop/mac-node-update-<timestamp>)
  --stdout             Print report to stdout when done (used by MCP server)
  -h, --help           Show help

Examples:
  $0 --stdout                              # dry-run: show what needs updating
  MAC_DIAG_ALLOW_MUTATIONS=1 $0 --stdout --apply                      # apply npm and bun updates
  MAC_DIAG_ALLOW_MUTATIONS=1 $0 --stdout --apply --include-mcp-venvs  # also Python MCP venvs
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --include-mcp-venvs) INCLUDE_MCP_VENVS=1; shift ;;
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

BREW_PREFIX="$(detect_brew_prefix)"
UPDATE_ERRORS=0
BUDGET_SKIPPED=0
APPLIED_STEPS=""

# Mutations need an explicit opt-in here too, not only in the MCP server:
# the script is runnable on its own, and a second guard costs nothing.
ALLOW_MUTATIONS_ENV=MAC_DIAG_ALLOW_MUTATIONS
if (( APPLY )) && [[ "${MAC_DIAG_ALLOW_MUTATIONS:-}" != "1" && -z "${MAC_DIAG_FINDINGS_FIXTURE:-}" ]]; then
  echo "Refusing --apply: set ${ALLOW_MUTATIONS_ENV}=1 to allow brew/npm/pip upgrades." >&2
  exit 2
fi

# Never let Homebrew run its own auto-update (minutes, network) inside a
# bounded call; `brew upgrade bun` only needs the already-fetched formula.
export HOMEBREW_NO_AUTO_UPDATE=1

# One wall-clock budget for the whole run. The MCP runner kills an apply run
# at 150s (MUTATION_TIMEOUT_SECS) and a dry run at 90s (SCRIPT_TIMEOUT_SECS);
# every step's timeout is capped by what is left, and a step with too little
# left is skipped and reported, never cut off mid-upgrade by the outer kill.
if (( APPLY )); then
  BUDGET_SECS="${MAC_DIAG_BUDGET_SECS:-135}"
else
  BUDGET_SECS="${MAC_DIAG_BUDGET_SECS:-80}"
fi
DEADLINE=$(( $(date +%s) + BUDGET_SECS ))
# step_timeout <nominal>: prints the timeout to use, or 0 when out of budget.
step_timeout() {
  local left=$(( DEADLINE - $(date +%s) - 5 ))
  if (( left < 10 )); then
    echo 0
  elif (( left < $1 )); then
    echo "$left"
  else
    echo "$1"
  fi
}

# One "name    : version" line. A tool on PATH whose --version fails is
# "failed", not "not found", and is added to VERSIONS_UNREAD.
VERSIONS_UNREAD=""
version_line() {
  local name="$1" v rc=0
  if ! command -v "$name" >/dev/null 2>&1; then
    printf '%-8s: not found\n' "$name"
    return 0
  fi
  v=$(run_with_timeout 10 "$name" --version 2>/dev/null) || rc=$?
  v=$(printf '%s\n' "$v" | awk 'NR == 1')
  if [[ $rc -ne 0 || -z "$v" ]]; then
    printf '%-8s: failed (exit %s)\n' "$name" "$rc"
    VERSIONS_UNREAD="${VERSIONS_UNREAD:+$VERSIONS_UNREAD, }$name"
  else
    printf '%-8s: %s\n' "$name" "$v"
  fi
}

# The versions section, with its own check line (these sections are written
# straight into the report, not through `run`).
versions_section() {
  local title="$1" t
  section "$title"
  VERSIONS_UNREAD=""
  for t in node npm bun uv; do
    version_line "$t"
  done
  if [[ -n "$VERSIONS_UNREAD" ]]; then
    check_result UNKNOWN "run_$title" "version could not be read: $VERSIONS_UNREAD"
  else
    check_result OK "run_$title"
  fi
}

emit_findings() {
  local report_file="$1"

  local errs outdated
  errs=$(grep -oE '^UPDATE_ERRORS: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)

  local skipped applied
  skipped=$(grep -oE '^BUDGET_SKIPPED: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
  if [[ "$skipped" =~ ^[0-9]+$ ]] && (( skipped > 0 )); then
    finding WARN packages "${skipped} step(s) skipped — the run's time budget ran out; re-run to finish"
  fi

  if grep -q '^PYTHON_MISSING: 1' "$report_file"; then
    finding WARN packages "python3 is not available (or is the Command Line Tools stub) — Python MCP venv audit skipped"
  fi

  if grep -q '^NPM_OUTDATED_COUNT: unknown' "$report_file"; then
    finding WARN packages "npm outdated check failed (offline or registry unreachable) — outdated package count unknown"
  fi

  if grep -q '^MODE: APPLY' "$report_file"; then
    applied=$(grep -oE '^APPLIED_STEPS: .+' "$report_file" | head -1 | cut -d' ' -f2- || true)
    if [[ "$errs" =~ ^[0-9]+$ ]] && (( errs > 0 )); then
      finding WARN packages "${errs} package update command(s) reported errors or timed out — check report output"
    elif [[ "$applied" == "none" ]]; then
      finding INFO packages "apply mode completed, but no update commands were eligible or within budget"
    elif [[ -n "$applied" ]]; then
      finding INFO packages "updates were applied (${applied})"
    else
      finding INFO packages "updates were applied (brew upgrade bun, npm update -g)"
    fi
  else
    outdated=$(grep -oE '^NPM_OUTDATED_COUNT: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
    if [[ "$outdated" =~ ^[0-9]+$ ]] && (( outdated > 0 )); then
      finding INFO packages "dry-run: ${outdated} global npm package(s) have updates available — pass apply=true to update"
    else
      finding INFO packages "dry-run only — no changes were made"
    fi
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

After applying npm updates, verify with:
  ${BREW_PREFIX}/bin/npm list -g --depth=0 --prefix ${BREW_PREFIX}

After upgrading bun, verify with:
  bun --version

Claude Code / Hermes node is separate and must NOT be updated here.
  It is managed by the claude CLI tool.

To keep Python MCP venvs up to date, re-run with --include-mcp-venvs.
  Each venv is independent; updating one does not affect the others.

EOF
}

check_findings_fixture

MODE_LINE="MODE: DRY-RUN — no changes will be made (pass --apply to update)"
if [[ "$APPLY" -eq 1 ]]; then
  MODE_LINE="MODE: APPLY — update commands will run"
fi

init_report "mac-node-update" "macOS Node.js / Bun Update Report" "$MODE_LINE"

{
  versions_section "Current versions"

  outdated_title="npm outdated global packages (Homebrew npm, prefix $BREW_PREFIX)"
  section "$outdated_title"
  if [[ ! -x "$BREW_PREFIX/bin/npm" ]]; then
    echo "Homebrew npm not found at $BREW_PREFIX/bin/npm — skipping."
    echo "Install: brew install node"
    echo "NPM_OUTDATED_COUNT: skipped"
    check_result SKIPPED "run_npm outdated global packages" "Homebrew npm not found"
  else
    outdated_out=$(check_npm_outdated "$BREW_PREFIX/bin/npm" "$BREW_PREFIX" 30)
    printf '%s\n' "$outdated_out"
    if grep -qE '^NPM_OUTDATED_COUNT: [0-9]+$' <<< "$outdated_out"; then
      check_result OK "run_npm outdated global packages"
    else
      check_result UNKNOWN "run_npm outdated global packages" "npm outdated count could not be read"
    fi
  fi

  section "Bun global tools snapshot (~/.bun/bin)"
  if [[ -d "$HOME/.bun/bin" ]]; then
    if ls -1 "$HOME/.bun/bin" 2>/dev/null; then
      check_result OK "run_Bun global tools snapshot"
    else
      echo "  (listing failed)"
      check_result UNKNOWN "run_Bun global tools snapshot" "the Bun tools directory could not be listed"
    fi
  else
    echo "  ~/.bun/bin not found — no Bun global tools installed"
    check_result OK "run_Bun global tools snapshot"
  fi
  echo
  echo "Note: 'bun update -g' requires a project lockfile and cannot update global tools."
  echo "To upgrade bun itself: brew upgrade bun"
} >> "$REPORT"

# ── Apply mode ─────────────────────────────────────────────────────────────────
if [[ "$APPLY" -eq 1 ]]; then

  BEFORE_NPM=""
  if [[ -x "$BREW_PREFIX/bin/npm" ]]; then
    BEFORE_NPM="$(run_with_timeout 20 "$BREW_PREFIX/bin/npm" list -g --depth=0 --prefix "$BREW_PREFIX" 2>/dev/null || echo '(npm list failed)')"
  fi
  BEFORE_BUN="$(ls -1 "$HOME/.bun/bin" 2>/dev/null || echo '(empty)')"

  # Update bun (Homebrew-managed), bounded by the remaining budget.
  {
    section "Upgrading bun (Homebrew)"
    echo "\$ HOMEBREW_NO_AUTO_UPDATE=1 brew upgrade bun"
    echo
    t=$(step_timeout 45)
    if (( t == 0 )); then
      echo "SKIPPED: brew upgrade bun (time budget exhausted)"
      BUDGET_SKIPPED=$((BUDGET_SKIPPED + 1))
      check_result SKIPPED "run_Upgrading bun" "time budget exhausted"
    elif command -v brew >/dev/null 2>&1 && run_with_timeout 10 brew list bun &>/dev/null; then
      APPLIED_STEPS="${APPLIED_STEPS:+${APPLIED_STEPS}, }brew upgrade bun"
      if ! run_with_timeout "$t" brew upgrade bun 2>&1; then
        echo "brew upgrade bun: failed or timed out"
        UPDATE_ERRORS=$((UPDATE_ERRORS + 1))
        check_result ISSUE "run_Upgrading bun" "brew upgrade bun failed or timed out"
      else
        check_result OK "run_Upgrading bun"
      fi
    else
      echo "bun is not Homebrew-managed — skipping."
      echo "If bun was installed another way, update it with that method."
      check_result SKIPPED "run_Upgrading bun" "bun is not Homebrew-managed"
    fi

    section "Updating Homebrew npm global packages"
    if [[ ! -x "$BREW_PREFIX/bin/npm" ]]; then
      echo "Homebrew npm not found — skipping."
      check_result SKIPPED "run_Updating Homebrew npm global packages" "Homebrew npm not found"
    else
      echo "\$ $BREW_PREFIX/bin/npm update -g --prefix $BREW_PREFIX"
      echo
      t=$(step_timeout 60)
      if (( t == 0 )); then
        echo "SKIPPED: npm update -g (time budget exhausted)"
        BUDGET_SKIPPED=$((BUDGET_SKIPPED + 1))
        check_result SKIPPED "run_Updating Homebrew npm global packages" "time budget exhausted"
      else
        APPLIED_STEPS="${APPLIED_STEPS:+${APPLIED_STEPS}, }npm update -g"
        if ! run_with_timeout "$t" "$BREW_PREFIX/bin/npm" update -g --prefix "$BREW_PREFIX" 2>&1; then
          echo "npm update -g reported errors or timed out"
          UPDATE_ERRORS=$((UPDATE_ERRORS + 1))
          check_result ISSUE "run_Updating Homebrew npm global packages" "npm update -g reported errors or timed out"
        else
          check_result OK "run_Updating Homebrew npm global packages"
        fi
      fi
    fi
  } >> "$REPORT"

  AFTER_NPM=""
  t=$(step_timeout 20)
  if [[ -x "$BREW_PREFIX/bin/npm" ]] && (( t > 0 )); then
    AFTER_NPM="$(run_with_timeout "$t" "$BREW_PREFIX/bin/npm" list -g --depth=0 --prefix "$BREW_PREFIX" 2>/dev/null || echo '(npm list failed)')"
  fi
  AFTER_BUN="$(ls -1 "$HOME/.bun/bin" 2>/dev/null || echo '(empty)')"

  {
    section "Changes: npm global packages (before vs after)"
    if [[ -z "$BEFORE_NPM" ]]; then
      echo "Homebrew npm not available — no diff to show."
    else
      npm_diff=$(diff <(echo "$BEFORE_NPM") <(echo "$AFTER_NPM") || true)
      if [[ -n "$npm_diff" ]]; then
        printf '%s\n' "$npm_diff"
      else
        echo "  (no changes)"
      fi
    fi

    section "Changes: Bun global tools (before vs after)"
    bun_diff=$(diff <(echo "$BEFORE_BUN") <(echo "$AFTER_BUN") || true)
    if [[ -n "$bun_diff" ]]; then
      printf '%s\n' "$bun_diff"
    else
      echo "  (no changes)"
    fi

    versions_section "Updated versions"
  } >> "$REPORT"

else
  {
    section "Dry-run complete — no changes made"
    echo "Review the 'npm outdated' output above, then re-run with MAC_DIAG_ALLOW_MUTATIONS=1 and --apply to update."
    echo
    echo "What --apply does:"
    echo "  1. brew upgrade bun         (updates bun binary)"
    echo "  2. npm update -g            (updates npm global packages at $BREW_PREFIX)"
  } >> "$REPORT"
fi

# ── Python MCP venv audit (optional) ──────────────────────────────────────────
if [[ "$INCLUDE_MCP_VENVS" -eq 1 ]]; then
  {
    section "Python MCP server venvs: pip outdated"
    if [[ ! -f "$CONFIG" ]]; then
      echo "Claude Desktop config not found: $CONFIG"
    elif ! python_usable; then
      echo "PYTHON_MISSING: 1"
      echo "python3 is not available (or is the Command Line Tools stub) — skipping Python MCP venv audit."
    else
      if ! MCP_APPLY="$APPLY" MCP_CONFIG_PATH="$CONFIG" MCP_DEADLINE="$DEADLINE" python3 << 'PYEOF'
import json
import os
import subprocess
import sys
import time

config_path = os.environ["MCP_CONFIG_PATH"]
apply = os.environ.get("MCP_APPLY", "0") == "1"
deadline = int(os.environ.get("MCP_DEADLINE", "0")) or (time.time() + 135)


def budget(nominal):
    # Seconds this step may take, or 0 when the run's budget is spent.
    left = deadline - time.time() - 5
    return 0 if left < 10 else min(nominal, left)


try:
    with open(config_path, encoding="utf-8") as f:
        config = json.load(f)
except Exception as e:
    print(f"Cannot read config: {e}")
    sys.exit(0)

servers = config.get("mcpServers", {})
seen_pythons = {}

for name in sorted(servers):
    cfg = servers[name] if isinstance(servers[name], dict) else {}
    cmd = str(cfg.get("command", ""))
    base = os.path.basename(cmd)
    if base.startswith("python") and ".venv" in cmd:
        if cmd not in seen_pythons:
            seen_pythons[cmd] = name

if not seen_pythons:
    print("No Python venv MCP servers found.")
    sys.exit(0)

print(f"Found {len(seen_pythons)} unique Python venv(s)\n")
errors = 0

for python_cmd, server_name in seen_pythons.items():
    venv_dir = python_cmd[: python_cmd.index(".venv") + len(".venv")]
    venv_display = venv_dir.replace(os.path.expanduser("~"), "~")
    print(f"--- {server_name} ({venv_display}) ---")

    if not (os.path.isfile(python_cmd) and os.access(python_cmd, os.X_OK)):
        print(f"  SKIP: python binary not found: {python_cmd}\n")
        continue

    t = budget(25)
    if not t:
        print("  BUDGET_SKIP: pip list --outdated (time budget exhausted)\n")
        continue
    try:
        result = subprocess.run(
            [python_cmd, "-m", "pip", "list", "--outdated", "--exclude-editable", "--format=json"],
            capture_output=True,
            text=True,
            timeout=t,
        )
    except subprocess.TimeoutExpired:
        print("  WARNING: pip list --outdated timed out\n")
        errors += 1
        continue

    if result.returncode != 0:
        print(f"  WARNING: pip list --outdated failed: {result.stderr.strip()[:200]}\n")
        errors += 1
        continue

    try:
        outdated_items = json.loads(result.stdout or "[]")
        if not isinstance(outdated_items, list):
            raise ValueError("unexpected JSON output")
    except Exception as exc:
        print(f"  WARNING: could not parse pip outdated JSON: {exc}\n")
        errors += 1
        continue

    if outdated_items:
        print(f"  {'Package':<30} {'Version':<14} {'Latest'}")
        for item in outdated_items:
            print(
                f"  {str(item.get('name', '?')):<30} "
                f"{str(item.get('version', '?')):<14} "
                f"{item.get('latest_version', '?')}"
            )
        if apply:
            pkgs = [str(item["name"]) for item in outdated_items if isinstance(item, dict) and item.get("name")]
            t = budget(45)
            if pkgs and not t:
                print("  BUDGET_SKIP: pip install --upgrade (time budget exhausted)")
            elif pkgs:
                print(f"\n  Upgrading: {' '.join(pkgs)}")
                try:
                    up = subprocess.run(
                        [python_cmd, "-m", "pip", "install", "--upgrade"] + pkgs,
                        capture_output=True,
                        text=True,
                        timeout=t,
                    )
                    print(up.stdout.strip())
                    if up.returncode != 0:
                        print(f"  WARNING: pip upgrade failed:\n{up.stderr[:400]}")
                        errors += 1
                except subprocess.TimeoutExpired:
                    print("  WARNING: pip upgrade timed out")
                    errors += 1
    else:
        print("  All packages up to date.")
        if result.stderr:
            print(f"  Warnings: {result.stderr[:200]}")
    print()

sys.exit(1 if errors else 0)
PYEOF
      then
        UPDATE_ERRORS=$((UPDATE_ERRORS + 1))
      fi
    fi
  } >> "$REPORT"
fi

BUDGET_SKIPPED=$(( BUDGET_SKIPPED + $(grep -c 'BUDGET_SKIP: ' "$REPORT" || true) ))
if (( APPLY )); then
  echo "APPLIED_STEPS: ${APPLIED_STEPS:-none}" >> "$REPORT"
fi
echo "UPDATE_ERRORS: $UPDATE_ERRORS" >> "$REPORT"
echo "BUDGET_SKIPPED: $BUDGET_SKIPPED" >> "$REPORT"

finish_report
