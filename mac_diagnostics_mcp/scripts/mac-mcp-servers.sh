#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

CONFIG="${MAC_DIAG_CLAUDE_CONFIG:-$HOME/Library/Application Support/Claude/claude_desktop_config.json}"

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

emit_findings() {
  local report_file="$1"

  local total missing other_clients line audited_any=0
  other_clients=$(grep -cE '^(Claude Code|Cursor|VS Code|Windsurf): [0-9]+ server' "$report_file" || true)

  if grep -q '^CLAUDE_CONFIG_FOUND: no' "$report_file"; then
    if (( other_clients > 0 )); then
      finding INFO mcp "Claude Desktop config not found — audited other detected MCP client(s)"
    else
      finding WARN mcp "no MCP client configs found (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf)"
    fi
  elif grep -q '^CONFIG_PARSE_ERROR: 1' "$report_file"; then
    finding WARN mcp "Claude Desktop config could not be parsed (invalid JSON or unreadable)"
  else
    total=$(grep -oE '^Total servers: [0-9]+' "$report_file" | grep -oE '[0-9]+' | head -1 || true)
    if [[ -n "$total" ]]; then
      finding INFO mcp "${total} MCP servers configured in Claude Desktop"
      audited_any=1
    elif grep -q '^No mcpServers found in config\.' "$report_file"; then
      audited_any=1
    fi
  fi

  if (( other_clients > 0 )); then
    finding INFO mcp "${other_clients} other MCP client config(s) detected (Claude Code/Cursor/VS Code/Windsurf)"
    audited_any=1
  fi

  missing=$(grep -c '\[MISSING\]' "$report_file" || true)
  if (( missing > 0 )); then
    finding WARN mcp "${missing} broken path reference(s) — servers will fail to start"
  elif (( audited_any )); then
    finding INFO mcp "no broken path references found"
  fi

  if grep -q '^PYTHON_MISSING: 1' "$report_file"; then
    finding WARN mcp "python3 is not available (or is the Command Line Tools stub) — MCP configs could not be parsed"
  fi
  if grep -q '^PYTHON_FAILED: ' "$report_file"; then
    finding WARN mcp "MCP config parser failed or timed out — results are incomplete"
  fi

  while IFS= read -r line; do
    finding WARN mcp "MCP config parse error in ${line#OTHER_CLIENT_PARSE_ERROR: }"
  done < <(grep '^OTHER_CLIENT_PARSE_ERROR: ' "$report_file" || true)
}

print_interpretation() {
  cat << 'INTERP'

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
}

# Run a python program from stdin under a timeout; never abort the script.
# Uses python_usable from lib-common.sh so the /usr/bin/python3 CLT stub never
# pops an install dialog.
run_python() {
  if ! python_usable; then
    echo "PYTHON_MISSING: 1"
    return 0
  fi
  run_with_timeout "$1" python3 - || echo "PYTHON_FAILED: exit $?"
}

check_findings_fixture
init_report "mac-mcp-servers" "macOS MCP Server Audit Report"

if [[ ! -f "$CONFIG" ]]; then
  {
    section "Claude Desktop config not found"
    echo "CLAUDE_CONFIG_FOUND: no"
    echo "Expected: $CONFIG"
    echo "Claude Desktop may not be installed — skipping the deep audit."
  } >> "$REPORT"
else
  echo "Running: Claude Desktop MCP config deep audit" >&2
  {
    section "Claude Desktop config file info"
    echo "CLAUDE_CONFIG_FOUND: yes"
    ls -la "$CONFIG"
  } >> "$REPORT"

  MCP_CONFIG_PATH="$CONFIG" run_python 30 << 'PYEOF' >> "$REPORT"
import json
import os
import shutil
import subprocess
import sys
import re

# Config args routinely carry credentials (`-e GITHUB_TOKEN=ghp_...`,
# `--api-key sk-...`, `--header "Authorization: Bearer ..."`,
# `https://host/mcp?token=...`). Only the shape is shown.
_SECRET_WORDS = {
    "token", "key", "apikey", "secret", "password", "passwd", "pass",
    "auth", "authorization", "credential", "credentials", "header", "bearer",
}
_SECRET_VALUE = re.compile(r"^(ghp_|gho_|ghs_|github_pat_|sk-|xox[abpr]-|AKIA|glpat-|Bearer\s)", re.I)
# "Authorization: Bearer x", "X-Api-Key: y", "Cookie: z" style header values.
_SECRET_HEADER = re.compile(r"^\s*(authorization|proxy-authorization|cookie|[\w-]*(key|token|secret)[\w-]*)\s*:", re.I)


def _is_secret_flag(flag):
    # Component match, not substring: --api-key, --auth-token and -H count;
    # --oauth-port and --keep-alive do not.
    if flag == "-H":
        return True
    if not flag.startswith("-"):
        return False
    parts = re.split(r"[-_]+", flag.lstrip("-").lower())
    return any(p in _SECRET_WORDS for p in parts)


def redact_arg(arg, prev=""):
    a = str(arg)
    if prev and _is_secret_flag(prev):
        return "<redacted>"
    if _SECRET_VALUE.match(a) or _SECRET_HEADER.match(a):
        return "<redacted>"
    m = re.match(r"^(--?[\w-]+)=(.*)$", a)
    if m:
        return m.group(1) + "=<redacted>" if _is_secret_flag(m.group(1)) else a
    # Env-style NAME=value (uppercase, as in `-e GITHUB_TOKEN=...`); a
    # lowercase pin such as `requests==2.31` is left alone.
    m = re.match(r"^([A-Z_][A-Z0-9_]*)=(.+)$", a)
    if m:
        return m.group(1) + "=<redacted>"
    if "://" in a:
        a = re.sub(r"://[^/@\s]+@", "://<redacted>@", a)
        a = re.sub(r"\?.*$", "?<redacted>", a)
    return a


def redact_args(args):
    out, prev = [], ""
    for a in args:
        out.append(redact_arg(a, prev))
        prev = str(a)
    return out


def section(title: str) -> None:
    print()
    print("=" * 60)
    print(title)
    print("=" * 60)

config_path = os.environ["MCP_CONFIG_PATH"]
home = os.path.expanduser("~")

section("MCP servers overview (name | type | command | first-arg)")
try:
    with open(config_path, encoding="utf-8") as f:
        config = json.load(f)
    if not isinstance(config, dict):
        raise ValueError("top-level JSON value is not an object")
except Exception as e:
    print("CONFIG_PARSE_ERROR: 1")
    print(f"ERROR reading config: {e}")
    sys.exit(0)

servers = config.get("mcpServers", {})
if not isinstance(servers, dict):
    print("CONFIG_PARSE_ERROR: 1")
    print("ERROR: mcpServers is not an object")
    sys.exit(0)

if not servers:
    print("No mcpServers found in config.")
else:
    print(f"Total servers: {len(servers)}")
    print()
    print(f"{'NAME':<30} {'TYPE':<14} {'COMMAND':<50} FIRST-ARG")
    print("-" * 120)
    for name in sorted(servers):
        cfg = servers[name] if isinstance(servers[name], dict) else {}
        cmd = str(cfg.get("command", ""))
        args = cfg.get("args", [])
        if not isinstance(args, list):
            args = []
        first_arg = redact_args(args)[0] if args else ""

        base = os.path.basename(cmd)
        if base.startswith("python"):
            stype = "python-venv" if ".venv" in cmd else "python"
        elif base in ("npx", "uvx", "docker", "ssh", "node"):
            stype = base
        else:
            stype = "other"

        cmd_display = cmd.replace(home, "~")
        if len(cmd_display) > 48:
            cmd_display = "..." + cmd_display[-45:]

        first_display = first_arg.replace(home, "~") if first_arg else ""
        if len(first_display) > 50:
            first_display = "..." + first_display[-47:]

        print(f"{name:<30} {stype:<14} {cmd_display:<50} {first_display}")

section("Health check: Python venv servers")
found = False
for name in sorted(servers):
    cfg = servers[name] if isinstance(servers[name], dict) else {}
    cmd = str(cfg.get("command", ""))
    args = cfg.get("args", [])
    if not isinstance(args, list):
        args = []
    if not os.path.basename(cmd).startswith("python"):
        continue
    found = True
    cmd_display = cmd.replace(home, "~")
    cmd_ok = os.path.isfile(cmd) and os.access(cmd, os.X_OK)
    status = "OK" if cmd_ok else "MISSING"
    print(f"{name}:")
    print(f"  python  : {cmd_display} [{status}]")
    if args and str(args[0]).startswith("-"):
        module = redact_args(args)[1] if len(args) > 1 else "?"
        print(f"  args    : {args[0]} {module} (module mode — no file to check)")
    elif args:
        script = str(args[0])
        script_display = script.replace(home, "~")
        s_status = "OK" if os.path.isfile(script) else "MISSING"
        print(f"  script  : {script_display} [{s_status}]")
    else:
        print("  args    : (none)")
    print()
if not found:
    print("No Python venv servers found.")

section("Health check: npx servers")
npx_path = shutil.which("npx")
print(f"npx binary: {npx_path or 'NOT FOUND'}")
print()
found = False
for name in sorted(servers):
    cfg = servers[name] if isinstance(servers[name], dict) else {}
    if os.path.basename(str(cfg.get("command", ""))) != "npx":
        continue
    found = True
    args = cfg.get("args", [])
    if not isinstance(args, list):
        args = []
    pkg = next((a for a in redact_args(args) if not a.startswith("-")), "(no package)")
    print(f"  {name:<30} package: {pkg}")
if not found:
    print("No npx servers found.")

section("Health check: uvx servers")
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
found = False
for name in sorted(servers):
    cfg = servers[name] if isinstance(servers[name], dict) else {}
    if os.path.basename(str(cfg.get("command", ""))) != "uvx":
        continue
    found = True
    args = cfg.get("args", [])
    pkg = redact_args(args)[0] if isinstance(args, list) and args else "(no package)"
    print(f"  {name:<30} package: {pkg}")
if not found:
    print("No uvx servers found.")

section("Health check: docker and ssh servers")
print(f"docker: {shutil.which('docker') or 'NOT FOUND'}")
print(f"ssh   : {shutil.which('ssh') or 'NOT FOUND'}")
print()
found = False
for name in sorted(servers):
    cfg = servers[name] if isinstance(servers[name], dict) else {}
    cmd = str(cfg.get("command", ""))
    base = os.path.basename(cmd)
    if base not in ("docker", "ssh"):
        continue
    found = True
    args = cfg.get("args", [])
    if not isinstance(args, list):
        args = []
    preview = " ".join(redact_args(args)[:3])
    if len(args) > 3:
        preview += " ..."
    print(f"  {name:<30} command: {cmd} {preview}")
if not found:
    print("No docker/ssh servers found.")

section("Environment variable names configured (values redacted)")
found = False
for name in sorted(servers):
    cfg = servers[name] if isinstance(servers[name], dict) else {}
    env = cfg.get("env", {})
    if not isinstance(env, dict) or not env:
        continue
    found = True
    print(f"{name}:")
    for key in sorted(env):
        print(f"  {key}=<redacted>")
    print()
if not found:
    print("No servers have env vars configured.")
PYEOF
fi

echo "Running: other MCP client configs" >&2
{
  section "Other MCP client configs detected"
  run_python 20 << 'PYEOF'
import json
import os
import re

_SECRET_WORDS = {
    "token", "key", "apikey", "secret", "password", "passwd", "pass",
    "auth", "authorization", "credential", "credentials", "header", "bearer",
}
_SECRET_VALUE = re.compile(r"^(ghp_|gho_|ghs_|github_pat_|sk-|xox[abpr]-|AKIA|glpat-|Bearer\s)", re.I)
_SECRET_HEADER = re.compile(r"^\s*(authorization|proxy-authorization|cookie|[\w-]*(key|token|secret)[\w-]*)\s*:", re.I)


def _is_secret_flag(flag):
    if flag == "-H":
        return True
    if not flag.startswith("-"):
        return False
    parts = re.split(r"[-_]+", flag.lstrip("-").lower())
    return any(p in _SECRET_WORDS for p in parts)


def redact_arg(arg, prev=""):
    a = str(arg)
    if prev and _is_secret_flag(prev):
        return "<redacted>"
    if _SECRET_VALUE.match(a) or _SECRET_HEADER.match(a):
        return "<redacted>"
    m = re.match(r"^(--?[\w-]+)=(.*)$", a)
    if m:
        return m.group(1) + "=<redacted>" if _is_secret_flag(m.group(1)) else a
    m = re.match(r"^([A-Z_][A-Z0-9_]*)=(.+)$", a)
    if m:
        return m.group(1) + "=<redacted>"
    if "://" in a:
        a = re.sub(r"://[^/@\s]+@", "://<redacted>@", a)
        a = re.sub(r"\?.*$", "?<redacted>", a)
    return a


def redact_args(args):
    out, prev = [], ""
    for a in args:
        out.append(redact_arg(a, prev))
        prev = str(a)
    return out


home = os.path.expanduser("~")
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
        with open(full, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("top-level JSON value is not an object")
        # Claude Desktop/Cursor/Windsurf: "mcpServers"; VS Code mcp.json:
        # top-level "servers" (older settings.json: "mcp": {"servers"}).
        mcp_section = data.get("mcp")
        nested_servers = mcp_section.get("servers") if isinstance(mcp_section, dict) else None
        servers = data.get("mcpServers") or data.get("servers") or nested_servers or {}
        if not isinstance(servers, dict):
            servers = {}
        servers = dict(servers)
        # Claude Code also keeps per-project servers under projects[*].mcpServers.
        projects = data.get("projects") if client == "Claude Code" else None
        if isinstance(projects, dict):
            for proj in projects.values():
                ps = proj.get("mcpServers") if isinstance(proj, dict) else None
                if isinstance(ps, dict):
                    for k in ps:
                        servers.setdefault(k, ps[k])
        names = ", ".join(sorted(servers)) or "(none)"
        print(f"{client}: {len(servers)} server(s) — {names}")
        # Deep path-health and redacted-arg audit for each server.
        for name in sorted(servers):
            cfg = servers[name] if isinstance(servers[name], dict) else {}
            cmd = str(cfg.get("command", ""))
            args = cfg.get("args", [])
            if not isinstance(args, list):
                args = []
            env = cfg.get("env", {})
            if cmd:
                cmd_disp = cmd.replace(home, "~")
                if cmd.startswith("/"):
                    ok = os.path.isfile(cmd) and os.access(cmd, os.X_OK)
                    status = "OK" if ok else "MISSING"
                    print(f"  {name}: command={cmd_disp} [{status}]")
                else:
                    first = redact_args(args)[0].replace(home, "~") if args else ""
                    print(f"  {name}: command={cmd_disp} {first}".rstrip())
                if os.path.basename(cmd).startswith("python") and args and not str(args[0]).startswith("-"):
                    script = str(args[0])
                    s_status = "OK" if os.path.isfile(script) else "MISSING"
                    print(f"    script={script.replace(home, '~')} [{s_status}]")
            elif cfg.get("url"):
                url = redact_arg(str(cfg["url"]))
                print(f"  {name}: url={url}")
            if isinstance(env, dict) and env:
                keys = ", ".join(sorted(env))
                print(f"    env keys (redacted): {keys}")
    except Exception as e:
        print(f"OTHER_CLIENT_PARSE_ERROR: {client}")
        print(f"{client}: config exists but could not be parsed ({e})")

if not found_any:
    print("No other MCP client configs found.")
PYEOF
} >> "$REPORT"

finish_report
