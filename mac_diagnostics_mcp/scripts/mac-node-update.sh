#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
APPLY=0
INCLUDE_MCP_VENVS=0
OUTDIR=""
CONFIG="$HOME/Library/Application Support/Claude/claude_desktop_config.json"

usage() {
  cat <<EOF
mac-node-update.sh

Show or apply updates for global Node.js and Bun packages.
Default: dry-run (shows what would be updated, no changes made).

Usage:
  $0 [options]

Options:
  --apply            Actually run the update commands (default: dry-run)
  --include-mcp-venvs  Also audit Python MCP server venvs for pip updates
  --out PATH         Output folder (default: ~/Desktop/mac-node-update-<timestamp>)
  --stdout           Print report to stdout when done (used by MCP server)
  -h, --help         Show help

Examples:
  $0 --stdout                          # dry-run: show what needs updating
  $0 --stdout --apply                  # apply npm and bun updates
  $0 --stdout --apply --include-mcp-venvs  # also update Python MCP venvs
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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-node-update.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-node-update-$(date +%Y%m%d-%H%M%S)"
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

echo "Writing report to: $REPORT" >&2

{
  echo "macOS Node.js / Bun Update Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
  echo
  if [[ "$APPLY" -eq 1 ]]; then
    echo "MODE: APPLY — update commands will run"
  else
    echo "MODE: DRY-RUN — no changes will be made (pass --apply to update)"
  fi
} > "$REPORT"

# ── Current version snapshot ──────────────────────────────────────────────────
{
  section "Current versions"
  echo "node    : $(node --version 2>/dev/null || echo 'not found')"
  echo "npm     : $(npm --version 2>/dev/null || echo 'not found')"
  BUN_VER="$(bun --version 2>/dev/null || echo 'not found')"
  echo "bun     : $BUN_VER"
  echo "uv      : $(uv --version 2>/dev/null || echo 'not found')"
} | tee -a "$REPORT" >/dev/null

# ── npm: what needs updating (always shown) ────────────────────────────────────
{
  section "npm outdated global packages (Homebrew npm, prefix /opt/homebrew)"
  if [[ ! -x /opt/homebrew/bin/npm ]]; then
    echo "Homebrew npm not found at /opt/homebrew/bin/npm — skipping."
    echo "Install: brew install node"
  else
    echo "exit code 1 from npm outdated means updates are available (normal npm behaviour)"
    echo
    # npm outdated exits 1 when updates exist — always use || true
    timeout 60 /opt/homebrew/bin/npm outdated -g --prefix /opt/homebrew 2>&1 || true
  fi
} | tee -a "$REPORT" >/dev/null

# ── Bun: global tools snapshot (always shown) ─────────────────────────────────
{
  section "Bun global tools snapshot (~/.bun/bin)"
  if [[ -d "$HOME/.bun/bin" ]]; then
    ls -1 "$HOME/.bun/bin" 2>/dev/null || echo "  (listing failed)"
  else
    echo "  ~/.bun/bin not found — no Bun global tools installed"
  fi
  echo
  echo "Note: 'bun update -g' requires a project lockfile and cannot update global tools."
  echo "To upgrade bun itself: brew upgrade bun"
} | tee -a "$REPORT" >/dev/null

# ── Apply mode ─────────────────────────────────────────────────────────────────
if [[ "$APPLY" -eq 1 ]]; then

  # Capture BEFORE snapshots for diff
  BEFORE_NPM=""
  if [[ -x /opt/homebrew/bin/npm ]]; then
    BEFORE_NPM="$(/opt/homebrew/bin/npm list -g --depth=0 --prefix /opt/homebrew 2>/dev/null || echo '(npm list failed)')"
  fi
  BEFORE_BUN="$(ls -1 "$HOME/.bun/bin" 2>/dev/null || echo '(empty)')"

  # Update bun (Homebrew-managed)
  {
    section "Upgrading bun (Homebrew)"
    echo "\$ brew upgrade bun"
    echo
    if brew list bun &>/dev/null; then
      timeout 120 brew upgrade bun 2>&1 || echo "brew upgrade bun: already at latest or failed"
    else
      echo "bun is not Homebrew-managed — skipping."
      echo "If bun was installed another way, update it with that method."
    fi
  } | tee -a "$REPORT" >/dev/null

  # Update npm global packages
  {
    section "Updating Homebrew npm global packages"
    if [[ ! -x /opt/homebrew/bin/npm ]]; then
      echo "Homebrew npm not found — skipping."
    else
      echo "\$ /opt/homebrew/bin/npm update -g --prefix /opt/homebrew"
      echo
      timeout 180 /opt/homebrew/bin/npm update -g --prefix /opt/homebrew 2>&1 || \
        echo "npm update completed (check output above for any errors)"
    fi
  } | tee -a "$REPORT" >/dev/null

  # Capture AFTER snapshots
  AFTER_NPM=""
  if [[ -x /opt/homebrew/bin/npm ]]; then
    AFTER_NPM="$(/opt/homebrew/bin/npm list -g --depth=0 --prefix /opt/homebrew 2>/dev/null || echo '(npm list failed)')"
  fi
  AFTER_BUN="$(ls -1 "$HOME/.bun/bin" 2>/dev/null || echo '(empty)')"

  # Show before/after diff
  {
    section "Changes: npm global packages (before vs after)"
    if [[ -z "$BEFORE_NPM" ]]; then
      echo "Homebrew npm not available — no diff to show."
    else
      diff <(echo "$BEFORE_NPM") <(echo "$AFTER_NPM") || true
      if diff <(echo "$BEFORE_NPM") <(echo "$AFTER_NPM") &>/dev/null; then
        echo "  (no changes)"
      fi
    fi
  } | tee -a "$REPORT" >/dev/null

  {
    section "Changes: Bun global tools (before vs after)"
    diff <(echo "$BEFORE_BUN") <(echo "$AFTER_BUN") || true
    if diff <(echo "$BEFORE_BUN") <(echo "$AFTER_BUN") &>/dev/null; then
      echo "  (no changes)"
    fi
  } | tee -a "$REPORT" >/dev/null

  {
    section "Updated versions"
    echo "node    : $(node --version 2>/dev/null || echo 'not found')"
    echo "npm     : $(npm --version 2>/dev/null || echo 'not found')"
    echo "bun     : $(bun --version 2>/dev/null || echo 'not found')"
    echo "uv      : $(uv --version 2>/dev/null || echo 'not found')"
  } | tee -a "$REPORT" >/dev/null

else
  {
    section "Dry-run complete — no changes made"
    echo "Review the 'npm outdated' output above, then re-run with --apply to update."
    echo
    echo "What --apply does:"
    echo "  1. brew upgrade bun         (updates bun binary)"
    echo "  2. npm update -g            (updates npm global packages at /opt/homebrew)"
  } | tee -a "$REPORT" >/dev/null
fi

# ── Python MCP venv audit (optional) ──────────────────────────────────────────
if [[ "$INCLUDE_MCP_VENVS" -eq 1 ]]; then
  {
    section "Python MCP server venvs: pip outdated"
    if [[ ! -f "$CONFIG" ]]; then
      echo "Claude Desktop config not found: $CONFIG"
    else
      MCP_APPLY="$APPLY" python3 << 'PYEOF'
import json, os, subprocess, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
apply = os.environ.get("MCP_APPLY", "0") == "1"

try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"Cannot read config: {e}")
    sys.exit(0)

servers = config.get("mcpServers", {})
seen_pythons: dict[str, str] = {}  # python_path -> server_name

for name in sorted(servers):
    cmd = servers[name].get("command", "")
    base = os.path.basename(cmd)
    if base.startswith("python") and ".venv" in cmd:
        if cmd not in seen_pythons:
            seen_pythons[cmd] = name

if not seen_pythons:
    print("No Python venv MCP servers found.")
    sys.exit(0)

print(f"Found {len(seen_pythons)} unique Python venv(s)\n")

for python_cmd, server_name in seen_pythons.items():
    venv_dir = python_cmd[: python_cmd.index(".venv") + len(".venv")]
    venv_display = venv_dir.replace(os.path.expanduser("~"), "~")
    print(f"--- {server_name} ({venv_display}) ---")

    if not (os.path.isfile(python_cmd) and os.access(python_cmd, os.X_OK)):
        print(f"  SKIP: python binary not found: {python_cmd}\n")
        continue

    result = subprocess.run(
        [python_cmd, "-m", "pip", "list", "--outdated"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    outdated_output = result.stdout.strip()

    if outdated_output:
        print(outdated_output)
        if apply:
            lines = outdated_output.split("\n")[2:]  # skip header rows
            pkgs = [line.split()[0] for line in lines if line.strip()]
            if pkgs:
                print(f"\n  Upgrading: {' '.join(pkgs)}")
                up = subprocess.run(
                    [python_cmd, "-m", "pip", "install", "--upgrade"] + pkgs,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                print(up.stdout.strip())
                if up.returncode != 0:
                    print(f"  WARNING: pip upgrade failed:\n{up.stderr[:400]}")
    else:
        print("  All packages up to date.")
        if result.stderr:
            print(f"  Warnings: {result.stderr[:200]}")
    print()
PYEOF
    fi
  } | tee -a "$REPORT" >/dev/null
fi

cat << 'INTERP' | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

After applying npm updates, verify with:
  /opt/homebrew/bin/npm list -g --depth=0 --prefix /opt/homebrew

After upgrading bun, verify with:
  bun --version

Claude Code / Hermes node is separate and must NOT be updated here.
  It is managed by the claude CLI tool.

To keep Python MCP venvs up to date, re-run with --include-mcp-venvs.
  Each venv is independent; updating one does not affect the others.

INTERP

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if [[ "$APPLY" -eq 1 ]]; then
    finding INFO packages "updates were applied (brew upgrade bun, npm update -g)"
  else
    finding INFO packages "dry-run only — no changes were made"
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
