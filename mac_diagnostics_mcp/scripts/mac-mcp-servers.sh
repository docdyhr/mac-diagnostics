#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
OUTDIR=""
CONFIG="$HOME/Library/Application Support/Claude/claude_desktop_config.json"

usage() {
  cat <<EOF
mac-mcp-servers.sh

Audit MCP server configs across clients. Deep-audits Claude Desktop
(~/Library/Application Support/Claude/claude_desktop_config.json): server
types, path health, and env var keys (values are redacted). Also detects
server configs for Claude Code, Cursor, VS Code, and Windsurf.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder (default: ~/Desktop/mac-mcp-servers-<timestamp>)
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
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-mcp-servers.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-mcp-servers-$(date +%Y%m%d-%H%M%S)"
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
  echo "macOS MCP Server Audit Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

if [[ ! -f "$CONFIG" ]]; then
  {
    section "Claude Desktop config not found"
    echo "Expected: $CONFIG"
    echo "Claude Desktop may not be installed — skipping the deep audit."
  } | tee -a "$REPORT" >/dev/null
fi

if [[ -f "$CONFIG" ]]; then
echo "Running: config file info" >&2
{
  section "Claude Desktop config file info"
  ls -la "$CONFIG"
} | tee -a "$REPORT" >/dev/null

echo "Running: server overview" >&2
{
  section "MCP servers overview (name | type | command | first-arg)"
  python3 << 'PYEOF'
import json, os, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"ERROR reading config: {e}", file=sys.stderr)
    sys.exit(0)

servers = config.get("mcpServers", {})
if not servers:
    print("No mcpServers found in config.")
    sys.exit(0)

print(f"Total servers: {len(servers)}")
print()
print(f"{'NAME':<30} {'TYPE':<14} {'COMMAND':<50} FIRST-ARG")
print("-" * 120)

home = os.path.expanduser("~")
for name in sorted(servers):
    cfg = servers[name]
    cmd = cfg.get("command", "")
    args = cfg.get("args", [])
    first_arg = args[0] if args else ""

    base = os.path.basename(cmd)
    if base.startswith("python"):
        stype = "python-venv" if ".venv" in cmd else "python"
    elif cmd == "npx":
        stype = "npx"
    elif cmd == "uvx":
        stype = "uvx"
    elif cmd == "docker":
        stype = "docker"
    elif cmd == "ssh":
        stype = "ssh"
    elif cmd == "node":
        stype = "node"
    else:
        stype = "other"

    cmd_display = cmd.replace(home, "~")
    if len(cmd_display) > 48:
        cmd_display = "..." + cmd_display[-45:]

    first_display = first_arg.replace(home, "~") if first_arg else ""
    if len(first_display) > 50:
        first_display = "..." + first_display[-47:]

    print(f"{name:<30} {stype:<14} {cmd_display:<50} {first_display}")
PYEOF
} | tee -a "$REPORT" >/dev/null

echo "Running: Python venv health checks" >&2
{
  section "Health check: Python venv servers"
  python3 << 'PYEOF'
import json, os, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(0)

home = os.path.expanduser("~")
servers = config.get("mcpServers", {})
found = False

for name in sorted(servers):
    cfg = servers[name]
    cmd = cfg.get("command", "")
    args = cfg.get("args", [])

    if not os.path.basename(cmd).startswith("python"):
        continue

    found = True
    cmd_display = cmd.replace(home, "~")
    cmd_ok = os.path.isfile(cmd) and os.access(cmd, os.X_OK)
    status = "OK" if cmd_ok else "MISSING"
    print(f"{name}:")
    print(f"  python  : {cmd_display} [{status}]")

    if args and args[0].startswith("-"):
        module = args[1] if len(args) > 1 else "?"
        print(f"  args    : {args[0]} {module} (module mode — no file to check)")
    elif args:
        script = args[0]
        script_display = script.replace(home, "~")
        s_status = "OK" if os.path.isfile(script) else "MISSING"
        print(f"  script  : {script_display} [{s_status}]")
    else:
        print(f"  args    : (none)")
    print()

if not found:
    print("No Python venv servers found.")
PYEOF
} | tee -a "$REPORT" >/dev/null

echo "Running: npx health checks" >&2
{
  section "Health check: npx servers"
  python3 << 'PYEOF'
import json, os, shutil, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(0)

npx_path = shutil.which("npx")
print(f"npx binary: {npx_path or 'NOT FOUND'}")
print()

servers = config.get("mcpServers", {})
found = False
for name in sorted(servers):
    cfg = servers[name]
    if cfg.get("command") != "npx":
        continue
    found = True
    args = cfg.get("args", [])
    pkg = next((a for a in args if not a.startswith("-")), "(no package)")
    print(f"  {name:<30} package: {pkg}")

if not found:
    print("No npx servers found.")
PYEOF
} | tee -a "$REPORT" >/dev/null

echo "Running: uvx health checks" >&2
{
  section "Health check: uvx servers"
  python3 << 'PYEOF'
import json, os, shutil, subprocess, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(0)

uv_path = shutil.which("uv")
print(f"uv binary: {uv_path or 'NOT FOUND'}")

if uv_path:
    try:
        result = subprocess.run(
            ["uv", "tool", "list"], capture_output=True, text=True, timeout=15
        )
        print("\nInstalled uv tools:")
        print(result.stdout.strip() or "  (none)")
    except Exception as e:
        print(f"\nuv tool list failed: {e}")

print()
servers = config.get("mcpServers", {})
found = False
for name in sorted(servers):
    cfg = servers[name]
    if cfg.get("command") != "uvx":
        continue
    found = True
    args = cfg.get("args", [])
    pkg = args[0] if args else "(no package)"
    print(f"  {name:<30} package: {pkg}")

if not found:
    print("No uvx servers found.")
PYEOF
} | tee -a "$REPORT" >/dev/null

echo "Running: docker and ssh health checks" >&2
{
  section "Health check: docker and ssh servers"
  echo "docker: $(which docker 2>/dev/null || echo 'NOT FOUND')"
  echo "ssh   : $(which ssh 2>/dev/null || echo 'NOT FOUND')"
  echo
  python3 << 'PYEOF'
import json, os, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(0)

servers = config.get("mcpServers", {})
found = False
for name in sorted(servers):
    cfg = servers[name]
    cmd = cfg.get("command", "")
    if cmd not in ("docker", "ssh"):
        continue
    found = True
    args = cfg.get("args", [])
    preview = " ".join(args[:3])
    if len(args) > 3:
        preview += " ..."
    print(f"  {name:<30} command: {cmd} {preview}")

if not found:
    print("No docker/ssh servers found.")
PYEOF
} | tee -a "$REPORT" >/dev/null

echo "Running: env var key names" >&2
{
  section "Environment variable names configured (values redacted)"
  python3 << 'PYEOF'
import json, os, sys

config_path = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)
try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(0)

servers = config.get("mcpServers", {})
found = False
for name in sorted(servers):
    env = servers[name].get("env", {})
    if not env:
        continue
    found = True
    print(f"{name}:")
    for key in sorted(env):
        print(f"  {key}=<redacted>")
    print()

if not found:
    print("No servers have env vars configured.")
PYEOF
} | tee -a "$REPORT" >/dev/null
fi  # end of Claude Desktop deep audit

# Other MCP clients (Claude Code, Cursor, VS Code) store server config in
# their own files — list them so the audit isn't Claude-Desktop-only.
echo "Running: other MCP client configs" >&2
{
  section "Other MCP client configs detected"
  python3 << 'PYEOF'
import json, os

candidates = [
    ("Claude Code", "~/.claude.json"),
    ("Cursor", "~/.cursor/mcp.json"),
    ("VS Code", "~/Library/Application Support/Code/User/mcp.json"),
    ("Windsurf", "~/.codeium/windsurf/mcp_config.json"),
]

found_any = False
for client, path in candidates:
    full = os.path.expanduser(path)
    if not os.path.isfile(full):
        continue
    found_any = True
    try:
        with open(full) as f:
            data = json.load(f)
        servers = data.get("mcpServers") or data.get("mcp", {}).get("servers") or {}
        names = ", ".join(sorted(servers)) or "(none)"
        print(f"{client}: {len(servers)} server(s) — {names}")
    except Exception as e:
        print(f"{client}: config exists but could not be parsed ({e})")

if not found_any:
    print("No other MCP client configs found.")
PYEOF
} | tee -a "$REPORT" >/dev/null

cat << 'INTERP' | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

MISSING python binary:
  The venv was deleted or the project was moved.
  Re-create: cd <project_dir> && python3 -m venv .venv && .venv/bin/pip install -e .

MISSING server script:
  The project was moved or deleted. Update the path in:
  ~/Library/Application Support/Claude/claude_desktop_config.json

npx server not working:
  Force refresh: npx -y <package-name>@latest

uvx server not in uv tool list:
  It auto-installs on first use. Force install: uv tool install <package-name>

docker server failing:
  Ensure Docker Desktop is running: docker ps

ssh server failing:
  Verify connectivity: ssh <user@host>

To reload servers after editing config:
  Quit and relaunch Claude Desktop.

INTERP

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  if [[ ! -f "$CONFIG" ]]; then
    finding WARN mcp "Claude Desktop config not found — deep audit skipped"
  else
    total=$(grep -oE 'Total servers: [0-9]+' "$REPORT" | grep -oE '[0-9]+' | head -1 || true)
    [[ -n "$total" ]] && finding INFO mcp "${total} MCP servers configured in Claude Desktop"

    missing=$(grep -c '\[MISSING\]' "$REPORT" || true)
    if (( missing > 0 )); then
      finding WARN mcp "${missing} broken path reference(s) — servers will fail to start"
    else
      finding INFO mcp "no broken path references found"
    fi
  fi

  other_clients=$(grep -cE '^(Claude Code|Cursor|VS Code|Windsurf): [0-9]+ server' "$REPORT" || true)
  (( other_clients > 0 )) && finding INFO mcp "${other_clients} other MCP client config(s) detected (Claude Code/Cursor/VS Code/Windsurf)"
  true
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
