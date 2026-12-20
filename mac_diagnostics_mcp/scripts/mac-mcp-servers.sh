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
types, path health, arguments, env var and header names, installed Claude
Desktop extensions, and each server's last launch as recorded in Claude
Desktop's logs. Also audits server configs for Claude Code, Cursor, VS Code,
and Windsurf.

An argument is printed only when it has a plainly harmless shape (a flag
name, a short number, a path, a \$VARIABLE, a URL's host and plain path,
ordinary words); anything else is hidden, as is what follows a secret-named
option, and what looks like a credential is reported by position and kind.
Env, header and extension-setting values are never printed, and no log text
is. A value made only of ordinary-looking words (an all-letters password
included), given as a bare argument or after an option whose name does not
name a secret, cannot be told from a harmless word and is printed. At most
300 servers per client are audited; more are counted and reported.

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
  # Claude Desktop extensions are MCP servers too, installed outside the
  # config file.
  local ext_total ext_enabled ext_unknown ext_note
  ext_total=$(get_metric_int EXTENSIONS_TOTAL "$report_file")
  ext_enabled=$(get_metric_int EXTENSIONS_ENABLED "$report_file")
  ext_unknown=$(get_metric_int EXTENSIONS_STATE_UNKNOWN "$report_file")
  [[ "$ext_total" =~ ^[0-9]+$ ]] || ext_total=0

  if grep -q '^CLAUDE_CONFIG_FOUND: no' "$report_file"; then
    if (( other_clients > 0 )); then
      finding INFO mcp "Claude Desktop config not found — audited other detected MCP client(s)"
    elif (( ext_total > 0 )); then
      finding INFO mcp "Claude Desktop config file not found — audited its installed extensions"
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

  if (( ext_total > 0 )); then
    ext_note="${ext_enabled:-0} enabled"
    if [[ "$ext_unknown" =~ ^[0-9]+$ ]] && (( ext_unknown > 0 )); then
      ext_note="${ext_note}, ${ext_unknown} with no saved on/off state"
    fi
    finding INFO mcp "${ext_total} Claude Desktop extension(s) installed (${ext_note})"
    audited_any=1
  fi
  if grep -q '^EXTENSIONS_FOUND: unreadable' "$report_file"; then
    finding WARN mcp "Claude Desktop extensions folder could not be listed — its extensions were not audited"
  fi
  while IFS= read -r line; do
    finding WARN mcp "Claude Desktop extension manifest could not be read: $(sanitize_finding_text "${line#EXTENSION_PARSE_ERROR: }")"
  done < <(grep '^EXTENSION_PARSE_ERROR: ' "$report_file" | head -5 || true)

  if (( other_clients > 0 )); then
    finding INFO mcp "${other_clients} other MCP client config(s) detected (Claude Code/Cursor/VS Code/Windsurf)"
    audited_any=1
  fi

  missing=$(grep -cE ' \[(MISSING|NOT EXECUTABLE)\]$' "$report_file" || true)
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
  local audit_errors
  audit_errors=$(grep -c '^SERVER_AUDIT_ERROR|' "$report_file" || true)
  if (( audit_errors > 0 )); then
    finding WARN mcp "${audit_errors} server entr(y/ies) could not be audited — see report"
  fi

  while IFS= read -r line; do
    finding WARN mcp "MCP config parse error in ${line#OTHER_CLIENT_PARSE_ERROR: }"
  done < <(grep '^OTHER_CLIENT_PARSE_ERROR: ' "$report_file" || true)

  # Credentials in command-line arguments: the position and the kind only,
  # never the value. ARG_SECRET|client|server|index or "url"|reason|certainty
  # Definite ones first, so the eight that are listed are the ones that matter.
  local client server idx reason certainty n=0 more=0 more_definite=0
  while IFS='|' read -r _ client server idx reason certainty; do
    [[ "$idx" =~ ^([0-9]+|url|command)$ ]] || continue
    n=$((n + 1))
    if (( n > 8 )); then
      more=$((more + 1))
      [[ "$certainty" == "definite" ]] && more_definite=$((more_definite + 1))
      continue
    fi
    client=$(sanitize_finding_text "$client")
    server=$(sanitize_finding_text "$server")
    reason=$(sanitize_finding_text "$reason")
    if [[ "$idx" == "url" && "$certainty" == "definite" ]]; then
      finding WARN mcp "${client} server ${server} has a credential in its url (${reason}) — it sits in the config file in plain text; use a header from an env var or the client's own sign-in"
    elif [[ "$idx" == "url" ]]; then
      finding INFO mcp "${client} server ${server} has a long key-like string in its url — check that it is not a credential"
    elif [[ "$idx" == "command" && "$certainty" == "definite" ]]; then
      finding WARN mcp "${client} server ${server} has a credential in its command field (${reason}) — it sits in the config file and shows in process listings; move it to an env var or the Keychain"
    elif [[ "$idx" == "command" ]]; then
      finding INFO mcp "${client} server ${server} has a long key-like string in its command field — check that it is not a credential"
    elif [[ "$certainty" == "definite" ]]; then
      finding WARN mcp "${client} server ${server} has a credential in its arguments (args[${idx}], ${reason}) — it sits in the config file and shows in process listings; move it to an env var or the Keychain"
    else
      finding INFO mcp "${client} server ${server} has a long key-like string in args[${idx}] — check that it is not a credential"
    fi
  done < <(
    grep '^ARG_SECRET|.*|definite$' "$report_file" || true
    grep '^ARG_SECRET|' "$report_file" | grep -v '|definite$' || true
  )
  if (( more_definite > 0 )); then
    finding WARN mcp "...and ${more} more argument(s) that look like credentials — see report"
  elif (( more > 0 )); then
    finding INFO mcp "...and ${more} more argument(s) with a long key-like string — see report"
  fi
  # SERVERS_NOT_AUDITED|client|n — a config with more servers than the cap.
  local skipped_n
  while IFS='|' read -r _ client skipped_n; do
    [[ "$skipped_n" =~ ^[0-9]+$ ]] || continue
    finding WARN mcp "$(sanitize_finding_text "$client") config lists ${skipped_n} more server(s) than this audit reads — they were not audited"
  done < <(grep '^SERVERS_NOT_AUDITED|' "$report_file" || true)

  # ENV_SECRET_COUNT|client|n — secrets kept as plain env values.
  local count
  while IFS='|' read -r _ client count; do
    [[ "$count" =~ ^[0-9]+$ ]] || continue
    (( count > 0 )) || continue
    finding INFO mcp "$(sanitize_finding_text "$client") config stores ${count} secret-named env or header value(s) in plain text — the Keychain or a secrets manager keeps them out of the file (names are in the report, values are never read out)"
  done < <(grep '^ENV_SECRET_COUNT|' "$report_file" || true)

  # One finding per server, so compare_last shows a server added, removed or
  # reconfigured. The fingerprint is all digits on purpose: state.py masks
  # digits when it pairs findings, so a changed config diffs as `changed`.
  # SERVER_FP|client|name|type|fingerprint
  local name type fp version state listed=0 unlisted=0
  while IFS='|' read -r _ client name type fp; do
    [[ "$fp" =~ ^[0-9]+$ ]] || continue
    listed=$((listed + 1))
    if (( listed > 60 )); then
      unlisted=$((unlisted + 1))
      continue
    fi
    finding INFO mcp "$(sanitize_finding_text "$client") server $(sanitize_finding_text "$name"): $(sanitize_finding_text "$type"), config fingerprint ${fp}"
  done < <(grep '^SERVER_FP|' "$report_file" || true)
  # EXTENSION_FP|name|version|state|fingerprint
  while IFS='|' read -r _ name version state fp; do
    [[ "$fp" =~ ^[0-9]+$ ]] || continue
    listed=$((listed + 1))
    if (( listed > 60 )); then
      unlisted=$((unlisted + 1))
      continue
    fi
    finding INFO mcp "Claude Desktop extension $(sanitize_finding_text "$name") $(sanitize_finding_text "$version") ($(sanitize_finding_text "$state")): config fingerprint ${fp}"
  done < <(grep '^EXTENSION_FP|' "$report_file" || true)
  if (( unlisted > 0 )); then
    finding INFO mcp "${unlisted} more server(s) are in the report but not listed as findings"
  fi

  # Last launch per server, from Claude Desktop's own logs. The times and
  # counts stay in the report: in a finding they would change with every app
  # restart and show as a change in compare_last.
  # SERVER_LOG|name|state|last status line (UTC)|earlier unexpected exits|session copy
  local earlier session started=0 exited=0 nolog=0 unconfirmed=0 quiet=0
  while IFS='|' read -r _ name state _ earlier session; do
    name=$(sanitize_finding_text "$name")
    case "$state" in
      started)
        started=$((started + 1))
        if [[ "$earlier" =~ ^[0-9]+$ ]] && (( earlier > 0 && quiet < 5 )); then
          quiet=$((quiet + 1))
          finding INFO mcp "Claude Desktop server ${name} started at its last launch, but exited unexpectedly earlier in its recent log"
        fi
        ;;
      exited)
        exited=$((exited + 1))
        finding WARN mcp "Claude Desktop server ${name} exited unexpectedly after its last launch (per Claude Desktop's log) — its tools may be missing in the client"
        ;;
      starting)
        unconfirmed=$((unconfirmed + 1))
        finding INFO mcp "Claude Desktop server ${name} has no start confirmation in its log since its last launch"
        ;;
      no_log|no_launch_in_log) nolog=$((nolog + 1)) ;;
    esac
    if [[ "$session" == "failed" ]]; then
      finding WARN mcp "Claude Desktop could not start server ${name} for Cowork and Code sessions after its last launch — its tools are missing in those sessions"
    fi
  done < <(grep '^SERVER_LOG|' "$report_file" || true)
  if (( started + exited + unconfirmed + nolog > 0 )); then
    finding INFO mcp "Claude Desktop logs: ${started} server(s) started at their last launch, ${exited} exited unexpectedly, ${unconfirmed} unconfirmed, ${nolog} with no launch in a recent log"
  fi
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
# pops an install dialog. A parser that cannot run is a coverage gap, so it
# also leaves a CHECK:UNKNOWN line.
run_python() {
  if ! python_usable; then
    echo "PYTHON_MISSING: 1"
    check_result UNKNOWN mcp_config_parser "python3 is not available"
    return 0
  fi
  local rc=0
  # -u: a killed parser must not take buffered output with it, and the
  # marker below must start its own line.
  run_with_timeout "$1" python3 -u - || rc=$?
  if (( rc != 0 )); then
    echo
    echo "PYTHON_FAILED: exit $rc"
    check_result UNKNOWN mcp_config_parser "parser exited $rc"
  fi
}

check_findings_fixture
init_report "mac-mcp-servers" "macOS MCP Server Audit Report"

echo "Running: MCP client config audit" >&2
# One program audits every client, so the redaction, path-health and
# fingerprint code exists once. It runs on the system python3 (3.9 on older
# Command Line Tools): no syntax newer than that.
MCP_CONFIG_PATH="$CONFIG" MCP_LOG_DIR="${MAC_DIAG_CLAUDE_LOG_DIR:-}" run_python 45 << 'PYEOF' >> "$REPORT"
import hashlib
import json
import os
import re
import shutil
import subprocess
import time

HOME = os.path.expanduser("~")
CONFIG = os.environ["MCP_CONFIG_PATH"]
CLAUDE_DIR = os.path.dirname(CONFIG)
EXT_DIR = os.path.join(CLAUDE_DIR, "Claude Extensions")
EXT_SETTINGS_DIR = os.path.join(CLAUDE_DIR, "Claude Extensions Settings")
LOG_DIR = os.environ.get("MCP_LOG_DIR") or os.path.join(
    HOME, "Library", "Logs", "Claude"
)
LOG_TAIL_BYTES = 512 * 1024
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_SERVERS = 300
MAX_ARGS_SHOWN = 24
MAX_ARGS_READ = 200
MAX_ARG_CHARS = 4096

# ------------------------------------------------------------- arguments
# Config args routinely carry credentials (`-e GITHUB_TOKEN=ghp_...`,
# `--api-key sk-...`, `--header "Authorization: Bearer ..."`,
# `postgresql://user:pass@host/db`, `https://host/mcp/<key>/sse`).
#
# An argument is printed as written only when it has a plainly harmless shape:
# a flag name, a short number, a path, a $VARIABLE, the host and plain path
# of a URL, or ordinary words. Everything else is replaced by a placeholder.
# A list of secret shapes to hide is always one shape short; a list of safe
# shapes fails towards hiding. What it cannot do is tell a password that is
# itself an ordinary word (`hunter2`, `MyPassword`) from an ordinary word.
_SECRET_WORDS = {
    "token", "key", "apikey", "secret", "secrets", "password", "passwd", "pass",
    "pwd", "pw", "psk", "jwt", "otp", "passphrase", "auth", "authorization",
    "credential", "credentials", "cred", "creds", "bearer", "pat", "cookie",
    "signature", "sig", "secretkey", "accesskey", "privatekey", "authkey",
    "signingkey", "masterkey", "encryptionkey", "licensekey",
}
# PGPASSWORD, clientsecret, GITHUBTOKEN: one word that ends in a secret word.
# Not a substring test: "keycloak", "author" and "max-tokens" are not secrets.
_SECRET_SUFFIXES = (
    "password", "passwd", "passphrase", "secret", "token", "apikey", "pwd",
)
# On their own these often name a mode (--auth basic), not a secret.
_WEAK_WORDS = {"auth", "authorization", "credential", "credentials", "cred", "creds"}
# A name is about a secret, and does not hold one, when one of these words
# follows its last secret word: --key-file, --token-env, AUTH_URL,
# StrictHostKeyChecking, --password-stdin. Before it they say whose secret
# it is (--server-password, MCP_HOST_API_KEY).
_QUALIFIER_WORDS = {
    "file", "path", "dir", "directory", "name", "id", "env", "environment",
    "port", "type", "mode", "url", "uri", "endpoint", "method", "scheme",
    "through", "ttl", "timeout", "length", "size", "alive", "store",
    "provider", "prefix", "helper", "flow", "header", "headers", "arn",
    "stdin", "domain", "host", "server", "expiry", "expires", "checking",
    "algorithm", "algorithms", "authentication", "format", "version",
    "scope", "scopes", "audience", "issuer", "realm", "usage", "stats",
    "counter", "limit", "count", "budget",
}
# Anywhere in the name these make it a setting: --no-auth, --max-tokens.
_SETTING_WORDS = {
    "no", "disable", "disabled", "enable", "enabled", "max", "min", "num",
    "count", "limit", "total", "budget", "required", "optional",
}
# What a weak option, or a secret-named variable, may hold that is a setting.
_MODE_WORDS = {
    "basic", "bearer", "oauth", "oauth2", "none", "digest", "ntlm",
    "negotiate", "token", "apikey", "jwt", "iam", "sso", "saml", "oidc",
    "mtls", "anonymous", "default", "auto", "env", "file", "keychain",
    "required", "optional", "disabled", "enabled", "on", "off", "yes", "no",
    "true", "false",
}
_HEADER_FLAGS = ("-H", "--header", "--headers")
_USERPASS_FLAGS = ("-u", "--user")
_SECRET_HEADERS = ("authorization", "proxy-authorization", "cookie")
# npm:pkg@1.0.0 and mailto:me@example.com are not user:password@host.
_ADDRESS_PREFIXES = {"mailto", "sip", "sips", "acct", "xmpp", "tel"}
_SPEC_PREFIXES = {
    "npm", "jsr", "pypi", "pip", "bun", "deno", "gem", "cargo", "maven", "nuget",
}
# A version of at most three numbers (10.0.0.5 is an address), or a tag.
_SPEC_VERSION = re.compile(
    r"@(v?[0-9]{1,5}(\.[0-9]{1,5}){0,2}([-+][A-Za-z0-9.-]{1,30})?"
    r"|latest|next|beta|alpha|canary|stable|nightly)$"
)
# A known token prefix followed by a token-sized tail with a digit in it
# (`hf_transfer` and `sk-learn` are package names).
_TOKEN_PREFIX = re.compile(
    r"^(ghp_|gho_|ghs_|ghu_|ghr_|github_pat_|sk-|sk_live_|sk_test_|rk_live_|pk_live_"
    r"|xox[abprs]-|AKIA|ASIA|glpat-|hf_|npm_|shpat_|whsec_|AIza|ya29\.|SG\.|eyJ)"
    r"(?=[A-Za-z_.=/+-]*[0-9])[A-Za-z0-9_.=/+-]{16,}$"
)
_AUTH_SCHEME = re.compile(r"^(bearer|basic|token)\s+", re.I)
# "Bearer <credential>" as a whole argument; "Basic file tools" is prose.
_AUTH_VALUE = re.compile(
    r"^(?i:bearer|basic|token)\s+(?![a-z]+$|[A-Z][a-z]+$)\S+$"
)
# -password, -api-key: Go and Java write long options with one dash.
_SINGLE_DASH_LONG = re.compile(r"^-[A-Za-z][A-Za-z0-9_.-]{1,63}$")
_SECRETISH = re.compile(
    r"pass|pwd|secret|token|key|auth|cred|login|sign|cookie|session|dsn|user", re.I
)
_JDBC_USERPASS = re.compile(r":[^\s/@:]+/[^\s@/:]+@")
_PATH_PAIR_SUFFIX = {"ro", "rw", "z", "Z", "cached", "delegated", "consistent"}
_LONG_FLAG = re.compile(r"^--[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_SHORT_FLAG = re.compile(r"^-([A-Za-z0-9]|[a-z]{2,6})$")
_FLAG_VALUE = re.compile(r"^(--?[A-Za-z][A-Za-z0-9_.-]{0,63})=(.*)$", re.S)
_NAME_VALUE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]{0,63})=(.*)$", re.S)
_HEADER_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# user:password@host with no scheme (a Go DSN, say).
_USERPASS_AT = re.compile(r"^([^\s/@:]+):[^\s@/]+@(?!sha256:)[^\s@]")
_PLAIN = re.compile(r"^[A-Za-z0-9@._/:+~=,\[\]-]{1,80}$")
_URL_PATH = re.compile(r"^[A-Za-z0-9._~/@+-]*$")
_SAFE_PATH = re.compile(r"^(~|\.{1,2})?/[A-Za-z0-9 ._~/@+,=-]*$")
_HOST = re.compile(
    r"^([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?$"
)
_SCHEME = re.compile(r"^(jdbc:)?[A-Za-z][A-Za-z0-9+.-]{0,20}$")
_VAR = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_.:-]{0,80}\}|\$[A-Z_][A-Z0-9_]{0,80}")
_NUMBER = re.compile(r"^-?[0-9]{1,8}(\.[0-9]{1,6})?$")
_CAMEL = re.compile(r"^[A-Z]{0,4}[a-z]+([A-Z][a-z]{2,})*[A-Z]{0,3}$")
_GIT_REF = re.compile(r"^[0-9a-f]{7,40}$")
_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
_BASE64ISH = re.compile(r"^[A-Za-z0-9+/]{32,}={0,2}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_ENTRY_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_CLEAN = re.compile(r"[^A-Za-z0-9 ._/+@,:(){}<>~=#?$-]")
_SCRIPT_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts")

HIDDEN = "<redacted>"
UNSHOWN = "<hidden>"
SECRET_OPTION = "value of a secret-named option"
POSSIBLE_REASONS = ("long key-like string", "long key-like string in a URL")


def _words(name):
    """--clientSecret, API_KEY, x-api-key2 -> their lowercase words."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(name)[:200])
    words = (w.rstrip("0123456789") for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()))
    return [w for w in words if w]


def _word_is_secret(word):
    if word in _SECRET_WORDS or word.endswith(_SECRET_SUFFIXES):
        return True
    # keys, passwords, cookies. Not "tokens": that word counts them
    # (--output-tokens 4096).
    if word.endswith("s") and not word.endswith("tokens"):
        return word[:-1] in _SECRET_WORDS or word[:-1].endswith(_SECRET_SUFFIXES)
    return False


def _name_takes_secret(name):
    """The name of something that holds a secret (and not a setting about one)."""
    words = _words(name)
    secret_at = [i for i, w in enumerate(words) if _word_is_secret(w)]
    if not secret_at or any(w in _SETTING_WORDS for w in words):
        return False
    return not any(w in _QUALIFIER_WORDS for w in words[secret_at[-1] + 1 :])


def _name_is_weak(name):
    """--auth, --credentials: the value may be a mode word, not a secret."""
    return all(w in _WEAK_WORDS for w in _words(name) if _word_is_secret(w))


def _wordlike(run):
    """One run of letters and digits that reads like a word, a version or a
    short id, not like generated key material."""
    if len(run) > 24:
        return False
    digits = sum(1 for c in run if c in "0123456789")
    if digits == len(run):
        return len(run) <= 8
    if run.islower() or run.isupper():
        return not (len(run) >= 12 and digits >= 3)
    # Mixed case: a short one, or a plain CamelCase name with at most a
    # version number after it (StrictHostKeyChecking, OpenAI, Python3).
    name = run.rstrip("0123456789")
    if len(run) - len(name) > 4 or digits != len(run) - len(name):
        return False
    return len(name) <= 4 or bool(_CAMEL.match(name))


def _runs_wordlike(text):
    return all(_wordlike(run) for run in re.findall(r"[A-Za-z0-9]+", text))


def _keylike(text):
    """A long run that reads like generated key material."""
    text = _DIGEST.sub("", str(text))
    if _UUID.match(text):
        return False
    if (
        _BASE64ISH.match(text)
        and re.search(r"[a-z]", text)
        and re.search(r"[A-Z]", text)
        and re.search(r"[0-9]", text)
    ):
        return True
    for seg in re.split(r"[^A-Za-z0-9+=]+", text):
        if (
            len(seg) >= 16
            and re.search(r"[A-Za-z]", seg)
            and len(re.findall(r"[0-9]", seg)) >= 2
        ):
            return True
        if len(seg) >= 32 and re.search(r"[a-z]", seg) and re.search(r"[A-Z]", seg):
            return True
    return False


def _plain_ok(text):
    """Ordinary characters, ordinary words: a package, a subcommand, a host."""
    return bool(_PLAIN.match(text)) and _runs_wordlike(text) and not _keylike(text)


def _is_pointer(value):
    """Points at a secret instead of holding one: a ${VARIABLE} or $VARIABLE
    that is the whole value, a password-manager reference, a boolean, nothing."""
    v = _AUTH_SCHEME.sub("", str(value).strip())
    if not v or v.lower() in ("true", "false"):
        return True
    if _VAR.fullmatch(v):
        return True
    if v.startswith("op://"):
        return bool(_SAFE_PATH.match(v[4:])) and _runs_wordlike(v)
    return False


def safe_expand(path):
    """os.path.expanduser that cannot raise on odd text (NUL, surrogates)."""
    try:
        return os.path.expanduser(str(path))
    except Exception:
        return str(path)


def path_state(path):
    """ok / missing / unknown (it exists, or may, but cannot be examined)."""
    try:
        os.stat(path)
        return "ok"
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError:
        return "unknown"
    except Exception:
        return "missing"


def path_exists(path):
    return path_state(path) == "ok"


def _missing_tail(path):
    """The part of an absolute path below its deepest existing folder."""
    head, tail = path, ""
    for _ in range(64):
        if head in ("", "/") or path_exists(head):
            break
        head, name = os.path.split(head.rstrip("/"))
        tail = name + ("/" + tail if tail else "")
    return tail


def _is_path(value):
    """A file path: ordinary path characters, and the part of it that does
    not exist on disk reads like names. Key material can start with a slash
    too, but it does not continue an existing folder."""
    v = str(value)
    if not v.startswith(("/", "~/", "./", "../")) or not _SAFE_PATH.match(v):
        return False
    p = safe_expand(v)
    tail = _missing_tail(p) if os.path.isabs(p) else v
    return (
        "=" not in tail
        and "+" not in tail
        and _runs_wordlike(tail)
        and not _keylike(tail)
    )


def clean(text, limit=80):
    """Text safe for a report line: one line, no "|", no square brackets
    (they become parentheses, so no text can pose as a status tag), bounded."""
    text = str(text)[: limit * 4].replace("[", "(").replace("]", ")")
    return _CLEAN.sub("?", text)[:limit]


def tilde(path):
    path = str(path)
    if HOME and HOME != "/" and (path == HOME or path.startswith(HOME.rstrip("/") + "/")):
        return "~" + path[len(HOME.rstrip("/")) :]
    return path


def clean_path(path, limit=120):
    """A path for display: home shortened, and the END kept when it is long.

    The file name is the part that identifies a server, so a long path loses
    its beginning, not its tail.
    """
    text = clean(tilde(path)[-4096:], 4096)
    if len(text) > limit:
        text = "..." + text[-(limit - 3):]
    return text


def show_name(name):
    """An env, header or setting NAME for display. Names are not secrets,
    but one that does not look like a name is not printed."""
    name = str(name)
    if _ENTRY_NAME.match(name) and _runs_wordlike(name) and not _TOKEN_PREFIX.match(name):
        return name
    return "<odd name>"


def show_names(mapping):
    names = sorted(show_name(k) for k in list(mapping)[:200])
    more = len(mapping) - min(len(names), 40)
    return ", ".join(names[:40]) + (" (+%d more)" % more if more else "")


def _header(arg):
    """(name, value) when the text has the shape `Name: value`."""
    name, sep, value = arg.partition(":")
    if not sep or not _HEADER_NAME.match(name.strip()):
        return None
    return (name.strip(), value)


def _header_is_secret(name):
    return name.lower() in _SECRET_HEADERS or _name_takes_secret(name)


def _params_reason(text):
    """Credential reason for a URL query or fragment ("" when none)."""
    possible = ""
    for pair in text.split("&")[:50]:
        name, _, value = pair.partition("=")
        if not value or _is_pointer(value):
            continue
        if _name_takes_secret(name) and value.lower() not in _MODE_WORDS:
            return "credential in a URL query"
        if _TOKEN_PREFIX.match(value) or _keylike(value):
            possible = "long key-like string in a URL"
    return possible


def _embedded_secret(value):
    """Server=db;Password=...; -- a secret-named pair inside a longer value."""
    for part in re.split(r"[;&,\s]+", value)[:50]:
        name, eq, v = part.partition("=")
        if eq and v and _name_takes_secret(name) and not _is_pointer(v):
            return True
    return False


def _segment_ok(segment):
    """A URL path segment that reads like a name; `repo@<git ref>` included."""
    core, at, ref = segment.partition("@")
    if at and not (_GIT_REF.match(ref) or _plain_ok(ref)):
        return False
    return (not core or _plain_ok(core)) and not _TOKEN_PREFIX.match(segment)


def _inspect_url(a):
    """(display, reason) for scheme://[userinfo@]host[/path][?query][#fragment].

    Only the scheme, a well-formed host and a plain path are ever shown, and
    the reason is worked out whether or not anything is.
    """
    scheme, _, rest = a.partition("://")
    scheme_ok = bool(_SCHEME.match(scheme)) and _runs_wordlike(scheme)
    cut = len(rest)
    for ch in "/?#":
        i = rest.find(ch)
        if i != -1:
            cut = min(cut, i)
    authority, tail = rest[:cut], rest[cut:]
    userinfo, at, host = authority.rpartition("@")
    show_nothing = False
    if "@" in tail and ":" in authority:
        # user:pa/ss@host, user:p@ss/word@host -- a password holding "/",
        # "?" or "#" ends the authority early, so what looks like the host
        # and the path may be the rest of the password. Nothing is shown.
        # (git@host/repo@ref and ${TOKEN}@host/repo@ref hold no password.)
        password = userinfo.partition(":")[2] if at else ""
        if at and password and not _is_pointer(password):
            return (scheme + "://" + UNSHOWN if scheme_ok else UNSHOWN, "password in a URL")
        if not at:
            if not authority.rpartition(":")[2].isdigit():
                shown = scheme + "://" + UNSHOWN if scheme_ok else UNSHOWN
                return (shown, "password in a URL")
            show_nothing = True  # host:port/...@...: no password, shown or not
    tail, _, fragment = tail.partition("#")
    path, _, query = tail.partition("?")

    reason = ""
    if at:
        user, colon, password = userinfo.partition(":")
        if colon and password and not _is_pointer(password):
            reason = "password in a URL"
        elif not colon and not _is_pointer(user) and not _plain_ok(user):
            reason = "token in a URL"
    if not reason:
        reason = _params_reason(query) or _params_reason(fragment)
    segments = [s for s in path.split("/") if s]
    path_plain = bool(_URL_PATH.match(path)) and all(_segment_ok(s) for s in segments)
    if (
        not reason
        and not path_plain
        and any(_TOKEN_PREFIX.match(s) or _keylike(s) for s in segments)
    ):
        reason = "long key-like string in a URL"
    if not reason and _embedded_secret(rest):
        reason = "password in a connection string"  # jdbc:...;password=...

    host_ok = not host or (
        bool(_HOST.match(host)) and _runs_wordlike(host) and not _keylike(host)
    )
    if not scheme_ok:
        return (UNSHOWN, reason)
    if not host_ok or show_nothing:
        return (scheme + "://" + UNSHOWN, reason)
    shown = scheme + "://"
    if at:
        shown += HIDDEN + "@"
    shown += host
    if path:
        shown += path if path_plain else "/" + HIDDEN
    if query:
        shown += "?" + HIDDEN
    if fragment:
        shown += "#" + HIDDEN
    return (shown[:160], reason)


def _flag_shape(text):
    """A flag name: --word-word, -x or -abc. Not `-pSECRET`, and not key
    material that happens to start with a dash."""
    if _SHORT_FLAG.match(text):
        return True
    return bool(_LONG_FLAG.match(text)) and _runs_wordlike(text) and not _keylike(text)


def _is_flag(text):
    return isinstance(text, str) and text.startswith("-") and _flag_shape(text)


def _is_option_name(text):
    """A flag name, or a long option written with one dash (-password).

    The second kind is never displayed as written (`-phunter2` has the same
    shape); it only tells what the NEXT argument is.
    """
    return _is_flag(text) or (
        isinstance(text, str) and bool(_SINGLE_DASH_LONG.match(text))
    )


def _path_pair(text):
    """/host/dir:/container/dir[:ro] -- a volume mapping of plain paths."""
    parts = text.split(":")
    if len(parts) == 3 and parts[2] in _PATH_PAIR_SUFFIX:
        parts = parts[:2]
    return len(parts) == 2 and all(_is_path(part) for part in parts)


def _takes_header(prev):
    return prev in _HEADER_FLAGS or (
        _is_option_name(prev) and any(w in ("header", "headers") for w in _words(prev))
    )


def inspect_arg(arg, prev="", nested=False):
    """(display, reason) for one argument.

    `display` is what may be printed. `reason` is "" or one of a fixed set of
    phrases saying why the argument looks like a credential; nothing from the
    argument itself is ever part of it. `prev` is the argument (or, for
    --name=value, the name) before it.
    """
    prev = prev if isinstance(prev, str) else ""
    after_secret = _is_option_name(prev) and _name_takes_secret(prev)
    if isinstance(arg, bool):
        return ("true" if arg else "false", "")
    if isinstance(arg, (int, float)):
        if after_secret:
            return (HIDDEN, SECRET_OPTION)
        return (str(arg) if abs(arg) < 10**8 else UNSHOWN, "")
    if not isinstance(arg, str):
        return ("<non-string value>", "")
    a = arg
    if len(a) > MAX_ARG_CHARS:
        return (UNSHOWN, "")
    if re.search(r"[\x00-\x1f\x7f]", a):
        m = _NAME_VALUE.match(a)
        named = bool(m) and _plain_ok(m.group(1))
        shown = (m.group(1) + "=" if named else "") + "<hidden: multi-line value>"
        if "PRIVATE KEY" in a or (m and _name_takes_secret(m.group(1))) or after_secret:
            return (shown, "multi-line secret")
        return (shown, "")
    if not a:
        return ("", "")

    if _takes_header(prev):
        header = _header(a)
        if not header:
            return (HIDDEN, "")
        name, value = header
        secret = _header_is_secret(name) and not _is_pointer(value)
        return (show_name(name) + ": " + HIDDEN, "authorization header" if secret else "")

    if prev in _USERPASS_FLAGS and ":" in a:
        user, _, password = a.partition(":")
        if user.isdigit() and password.isdigit() and len(a) <= 17:
            return (a, "")  # docker's --user uid:gid
        if user == password and _plain_ok(user):
            # docker's --user node:node and curl's -u admin:admin have one
            # shape: not shown, and not called a credential.
            return (HIDDEN, "")
        if _is_pointer(password):
            return (HIDDEN, "")
        return (HIDDEN, "password in a user:password option")

    if after_secret:
        weak = _name_is_weak(prev)
        if _is_pointer(a):
            return (clean(a), "")
        if _is_path(a):
            return (clean_path(a), "")
        if weak and a.lower() in _MODE_WORDS:
            return (a, "")
        # The option may be a switch, and this the next option.
        next_flag = (
            not nested
            and a.startswith("-")
            and (_flag_shape(a) or _flag_shape(a.split("=", 1)[0]))
        )
        weak_url = weak and a.startswith(("http://", "https://"))
        if not next_flag and not weak_url:
            return (HIDDEN, SECRET_OPTION)

    if a.startswith("-") and not nested:
        if a in ("-", "--"):
            return (a, "")
        m = _FLAG_VALUE.match(a)
        if m and _is_option_name(m.group(1)):
            name = m.group(1)
            shown, reason = inspect_arg(m.group(2), name, nested=True)
            if _flag_shape(name):
                return (name + "=" + shown, reason)
            # -Dname=value, -pPASS=WORD: only the letter is shown.
            return (name[:2] + UNSHOWN, reason)
        if _flag_shape(a):
            return (a, "")
        if _NUMBER.match(a):
            return (a, "")
        # -pSECRET, -Dname=value, -password: the letter is shown, what is
        # attached is not (-phunter2 and -transport have one shape).
        if len(a) > 2 and a[1].isalpha() and a[1] != "-":
            return (a[:2] + UNSHOWN, "")
        return (UNSHOWN, "")

    if _TOKEN_PREFIX.match(a) or _AUTH_VALUE.match(a):
        return (HIDDEN, "" if _is_pointer(a) else "token")

    # "Authorization: Bearer x" or password:value given without a header
    # option. auth-service:8080 is a host and a port.
    header = _header(a)
    if (
        header
        and "://" not in a
        and _header_is_secret(header[0])
        and not _NUMBER.match(header[1].strip())
    ):
        secret = not _is_pointer(header[1])
        shown = show_name(header[0]) + ": " + HIDDEN
        return (shown, "authorization header" if secret else "")

    m = _NAME_VALUE.match(a)
    if m and not m.group(2).startswith("="):  # not a pin such as requests==2.31
        name, value = m.groups()
        shown_name = name if _plain_ok(name) else UNSHOWN
        if _is_pointer(value):
            return (shown_name + "=" + clean(value), "")
        if _name_takes_secret(name):
            if _is_path(value):
                return (shown_name + "=" + clean_path(value), "")
            if value.lower() in _MODE_WORDS:
                return (shown_name + "=" + value, "")
            return (shown_name + "=" + HIDDEN, "secret-named variable")
        if "://" in value:
            shown, reason = _inspect_url(value)
            return (shown_name + "=" + shown, reason)
        if _is_path(value):
            return (shown_name + "=" + clean_path(value), "")
        if _NUMBER.match(value) or value.lower() in _MODE_WORDS:
            return (shown_name + "=" + value, "")
        if _embedded_secret(value) or _userpass(value):
            return (shown_name + "=" + HIDDEN, "password in a connection string")
        if _TOKEN_PREFIX.match(value) or _AUTH_VALUE.match(value):
            return (shown_name + "=" + HIDDEN, "token")
        if _keylike(_DIGEST.sub("", value)):
            return (shown_name + "=" + HIDDEN, "long key-like string")
        # NODE_ENV=production is shown; DBPASS=..., LOGIN=... are not: the
        # word test above knows whole words, this one any hint of a secret.
        if _plain_ok(value) and not _SECRETISH.search(name):
            return (shown_name + "=" + value, "")
        return (shown_name + "=" + UNSHOWN, "")

    if "://" in a:
        return _inspect_url(a)

    if _userpass(a):
        return ("<redacted connection string>", "password in a connection string")

    if _is_pointer(a):
        return (clean(a), "")
    if _VAR.search(a):
        # ${HOME}/data, prefix-${NAME}: shown when the rest is harmless.
        rest = _VAR.sub("", a)
        if _plain_ok(rest) or _SAFE_PATH.match(rest) and _runs_wordlike(rest):
            return (clean(a, 130), "")
        return (UNSHOWN, "")
    if a.startswith(("/", "~/", "./", "../")):
        if _is_path(a):
            return (clean_path(a), "")
        return (clean(tilde(a), 130), "") if _path_pair(a) else (UNSHOWN, "")
    if _NUMBER.match(a):
        return (a, "")
    if _UUID.match(a):
        return ("<uuid>", "")
    core = _DIGEST.sub("", a)
    if _keylike(core):
        return (HIDDEN, "long key-like string")
    if _plain_ok(core):
        return (core + ("@sha256:<digest>" if core != a else ""), "")
    return (UNSHOWN, "")


def _userpass(text):
    """user:password@host with no scheme. npm:pkg@1.2.3 and mailto:me@host
    have the shape and are not one; sip:me:password@host is."""
    if text.startswith("jdbc:") and _JDBC_USERPASS.search(text):
        return True  # jdbc:oracle:thin:user/password@host
    m = _USERPASS_AT.match(text)
    if not m:
        return False
    prefix = m.group(1).lower()
    local = text[len(prefix) + 1 :].split("@", 1)[0]
    if prefix in _ADDRESS_PREFIXES and ":" not in local:
        return False
    return not (prefix in _SPEC_PREFIXES and _SPEC_VERSION.search(text))


def inspect_args(args):
    """[(display, reason)] for an argument list, read up to MAX_ARGS_READ."""
    out, prev = [], ""
    for a in args[:MAX_ARGS_READ]:
        out.append(inspect_arg(a, prev))
        prev = a if isinstance(a, str) else ""
    return out


def section(title):
    print()
    print("=" * 60)
    print(title)
    print("=" * 60)


_seen_checks = set()
_check_counts = {}


def check(result, name, reason=""):
    """CHECK line; the name becomes a unique, bounded, lowercase slug."""
    slug = (
        re.sub(r"[^a-z0-9_]+", "_", str(name)[:200].lower()).strip("_")[:80]
        or "unnamed"
    )
    if not slug[0].isalpha():
        slug = "x_" + slug
    base = slug
    while slug in _seen_checks:
        _check_counts[base] = _check_counts.get(base, 1) + 1
        slug = "%s_%d" % (base, _check_counts[base])
    _seen_checks.add(slug)
    line = "CHECK:%s:%s" % (result, slug)
    if reason:
        line += ": " + clean(reason, 120)
    print(line)


def fingerprint(obj):
    """Ten digits from a hash of the config, for change detection.

    Digits only: the baseline diff masks digits when it pairs findings, so a
    changed fingerprint shows as one `changed` entry. Only what the report
    prints goes in (arguments in their displayed form, names of env and
    header entries, counts of what is not listed), so the number cannot be
    used to test a guess at anything the report hides.
    """
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()
    return "%010d" % (int(digest[:15], 16) % 10**10)


def split_command(cmd):
    """(program, other words) for a `command` value.

    A command is one program. When the field holds a whole command line
    ("npx -y pkg --api-key ..." or "API_KEY=... npx pkg"), only the program
    is shown; the other words are counted and checked, never printed.
    """
    if not re.search(r"\s", cmd) or path_exists(safe_expand(cmd)):
        return (cmd, [])
    words = cmd.split()
    if not words:
        return ("", [])
    # An absolute path with spaces in it: the longest prefix that exists.
    for i in range(len(words) - 1, 0, -1):
        candidate = " ".join(words[:i])
        if os.path.isabs(safe_expand(candidate)) and path_exists(
            safe_expand(candidate)
        ):
            return (candidate, words[i:])
    # Leading VAR=value words are an environment prefix, not the program.
    lead = 0
    while lead < len(words) - 1 and _NAME_VALUE.match(words[lead]):
        lead += 1
    return (words[lead], words[:lead] + words[lead + 1 :])


def is_venv_path(cmd):
    p = safe_expand(cmd)
    bindir = os.path.dirname(p)
    if os.path.basename(bindir) != "bin":
        return ".venv" in cmd
    root = os.path.dirname(bindir)
    return (
        path_exists(os.path.join(root, "pyvenv.cfg"))
        or os.path.basename(root) in (".venv", "venv")
        or ".venv" in cmd
    )


def server_type(cmd, cfg):
    if not cmd:
        return "remote" if cfg.get("url") or cfg.get("serverUrl") else "unknown"
    base = os.path.basename(cmd)
    if base.startswith("python"):
        return "python-venv" if is_venv_path(cmd) else "python"
    if base in ("npx", "uvx", "docker", "ssh", "node"):
        return base
    # A console script inside a virtualenv (.../.venv/bin/my-server).
    if is_venv_path(cmd):
        return "python-venv"
    return "other"


def command_status(cmd):
    """OK / MISSING / UNREADABLE / NOT-EXECUTABLE for a path, ON-PATH /
    NOT-ON-PATH for a name."""
    if not cmd:
        return ""
    p = safe_expand(cmd)
    if os.path.isabs(p):
        state = path_state(p)
        if state == "unknown":
            return "UNREADABLE"
        if state == "missing":
            return "MISSING"
        try:
            runnable = os.path.isfile(p) and os.access(p, os.X_OK)
        except Exception:
            runnable = False
        return "OK" if runnable else "NOT-EXECUTABLE"
    if "/" in cmd:
        return "RELATIVE"
    try:
        return "ON-PATH" if shutil.which(cmd) else "NOT-ON-PATH"
    except Exception:
        return "NOT-ON-PATH"


# Interpreter options that take the next argument as their value.
_VALUE_OPTIONS = {
    "-r", "--require", "--import", "--loader", "--experimental-loader",
    "--env-file", "--conditions", "-C", "--title", "--max-old-space-size",
    "-W", "-X", "--check-hash-based-pycs",
}


def script_status(cmd, args):
    """(label, status) for the script a python/node command runs.

    The script is the first positional argument that is not an option's
    value. Its status comes from the disk whether or not its path may be
    shown; a path that may not be is labelled `<hidden path>`.
    """
    base = os.path.basename(cmd)
    is_python = base.startswith("python")
    if not (is_python or base == "node") or not args:
        return ("", "")
    if is_python and args[0] == "-m":
        module = args[1] if len(args) > 1 and isinstance(args[1], str) else ""
        if re.match(r"^[A-Za-z_][A-Za-z0-9_.]{0,80}$", module) and _runs_wordlike(module):
            return ("module " + module, "MODULE")
        return ("module " + UNSHOWN, "MODULE")
    skip = unsure = False
    prev = ""
    for a in args[:MAX_ARGS_READ]:
        if not isinstance(a, str):
            return ("", "")
        before, prev = prev, a
        if skip:
            skip = False
            continue
        if a in ("-c", "-e", "-p", "-m", "--eval", "--print"):
            return ("", "")
        if a.startswith("-"):
            if a in _VALUE_OPTIONS:
                skip = True
            elif "=" not in a and not _SHORT_FLAG.match(a):
                # An option this code does not know may take the next
                # argument as its value.
                unsure = True
            continue
        if _is_option_name(before) and _name_takes_secret(before):
            return ("", "")
        if unsure and not a.endswith(_SCRIPT_SUFFIXES):
            return ("", "")
        if not (a.endswith(_SCRIPT_SUFFIXES) or a.startswith(("/", "~/"))):
            return ("", "")
        shown, reason = inspect_arg(a, before)
        if reason or len(a) > 1024:
            return ("", "")
        if shown.startswith("<"):
            shown = "<hidden path>"
        p = safe_expand(a)
        if not os.path.isabs(p):
            return (shown, "RELATIVE")
        state = path_state(p)
        return (shown, {"ok": "OK", "missing": "MISSING"}.get(state, "UNREADABLE"))
    return ("", "")


def status_text(status):
    return {
        "OK": "[OK]",
        "MISSING": "[MISSING]",
        "UNREADABLE": "(could not be examined: permission denied?)",
        "NOT-EXECUTABLE": "[NOT EXECUTABLE]",
        "ON-PATH": "(on PATH)",
        "NOT-ON-PATH": "(not on the PATH of this audit)",
        "RELATIVE": "(relative path, not checked)",
        "MODULE": "(module mode, no file to check)",
    }.get(status, "")


def secret_markers(client, name, inspected):
    for i, (_, reason) in enumerate(inspected):
        if reason:
            kind = "possible" if reason in POSSIBLE_REASONS else "definite"
            print(
                "ARG_SECRET|%s|%s|%d|%s|%s"
                % (clean(client), clean(name, 60), i, reason, kind)
            )


def plain_secret_values(mapping, header=False):
    """How many secret-named entries hold a literal value."""
    count = 0
    for k, v in list(mapping.items())[:200]:
        named = _header_is_secret(str(k)) if header else _name_takes_secret(k)
        if not named or isinstance(v, bool) or v is None:
            continue
        if isinstance(v, str) and (
            _is_pointer(v) or _is_path(v) or v.lower() in _MODE_WORDS
        ):
            continue
        count += 1
    return count


def audit_server(client, check_prefix, name, raw_cfg, runtimes):
    """Print one server's detail block and its marker lines.

    Returns (plain-text secret values in env and headers, disabled).
    """
    if not isinstance(raw_cfg, dict):
        print("  %s: entry is not an object, not audited" % clean(name, 60))
        check("UNKNOWN", "%s_%s" % (check_prefix, name), "entry is not an object")
        return (0, False)
    cfg = raw_cfg
    raw_cmd = cfg.get("command", "")
    raw_cmd = raw_cmd if isinstance(raw_cmd, str) else ""
    cmd, other_words = split_command(raw_cmd[:MAX_ARG_CHARS])
    args = cfg.get("args", [])
    args_odd = "args" in cfg and not isinstance(args, list)
    if not isinstance(args, list):
        args = []
    env = cfg.get("env", {})
    if not isinstance(env, dict):
        env = {}
    headers = cfg.get("headers", {})
    if not isinstance(headers, dict):
        headers = {}
    url = cfg.get("url") or cfg.get("serverUrl") or ""
    url = url if isinstance(url, str) else ""
    cwd = cfg.get("cwd") if isinstance(cfg.get("cwd"), str) else ""
    disabled = cfg.get("disabled") is True
    stype = server_type(cmd, cfg)
    cstat = command_status(cmd)
    label, sstat = script_status(cmd, args)
    inspected = inspect_args(args)
    url_shown, url_reason = inspect_arg(url) if url else ("", "")
    # The program itself goes through the same rules as an argument: a
    # command field can hold anything.
    cmd_shown, cmd_reason = inspect_arg(cmd) if cmd else ("", "")
    for _, reason in inspect_args(other_words):
        if reason and (not cmd_reason or cmd_reason in POSSIBLE_REASONS):
            cmd_reason = reason
    cmd_shown = clean(cmd_shown, 130)
    if other_words:
        cmd_shown += " (+%d more words in the command field, hidden)" % len(
            other_words
        )
    cwd_shown = (clean_path(cwd) if _is_path(cwd) else UNSHOWN) if cwd else ""
    shown_args = [clean(shown, 130) for shown, _ in inspected[:MAX_ARGS_SHOWN]]
    more_args = max(0, len(args) - MAX_ARGS_SHOWN)

    print("  %s:%s" % (clean(name, 60), " (disabled)" if disabled else ""))
    if cmd:
        print("    type    : %s" % stype)
        note = "(disabled, not checked)" if disabled else status_text(cstat)
        print("    command : %s %s" % (cmd_shown, note))
    elif url:
        print("    type    : %s" % stype)
        print("    url     : %s" % clean(url_shown, 160))
    else:
        print("    type    : %s (no command or url)" % stype)
    if label:
        note = "(disabled, not checked)" if disabled else status_text(sstat)
        print("    script  : %s %s" % (clean(label, 130), note))
    if args_odd:
        print("    args    : <not a list, hidden>")
    if inspected:
        print(
            "    args    : %s%s"
            % (" ".join(shown_args), " ... (+%d more)" % more_args if more_args else "")
        )
    if len(args) > MAX_ARGS_READ:
        print("    (arguments past the first %d were not checked)" % MAX_ARGS_READ)
    if cwd_shown:
        print("    cwd     : %s" % cwd_shown)
    if env:
        print("    env     : %s (values redacted)" % show_names(env))
    if headers:
        print("    headers : %s (values redacted)" % show_names(headers))

    secret_markers(client, name, inspected)
    for where, reason in (("url", url_reason), ("command", cmd_reason)):
        if reason:
            kind = "possible" if reason in POSSIBLE_REASONS else "definite"
            print(
                "ARG_SECRET|%s|%s|%s|%s|%s"
                % (clean(client), clean(name, 60), where, reason, kind)
            )

    print(
        "SERVER_FP|%s|%s|%s|%s"
        % (
            clean(client),
            clean(name, 60),
            stype,
            fingerprint(
                {
                    "command": cmd_shown,
                    "args_odd": args_odd,
                    "args": shown_args,
                    "more_args": more_args,
                    "env": show_names(env),
                    "headers": show_names(headers),
                    "url": url_shown,
                    "cwd": cwd_shown,
                    "disabled": disabled,
                }
            ),
        )
    )

    problems = []
    if cstat == "MISSING":
        problems.append("command missing")
    if cstat == "NOT-EXECUTABLE":
        problems.append("command is not an executable file")
    if sstat == "MISSING":
        problems.append("script missing")
    if disabled:
        check("SKIPPED", "%s_%s" % (check_prefix, name), "server is disabled")
    elif problems:
        check("ISSUE", "%s_%s" % (check_prefix, name), ", ".join(problems))
    elif "UNREADABLE" in (cstat, sstat):
        check(
            "UNKNOWN",
            "%s_%s" % (check_prefix, name),
            "command or script could not be examined",
        )
    else:
        check("OK", "%s_%s" % (check_prefix, name))

    if stype in runtimes and not disabled:
        runtimes[stype] += 1
    secrets = plain_secret_values(env) + plain_secret_values(headers, header=True)
    return (secrets, disabled)


def audit_servers(client, check_prefix, servers, runtimes):
    """Audit every server; one that cannot be read never costs the others.

    Returns the names of the servers that are not disabled.
    """
    secret_values = 0
    names = []
    ordered = sorted(servers, key=str)
    for name in ordered[:MAX_SERVERS]:
        disabled = False
        try:
            secrets, disabled = audit_server(
                client, check_prefix, str(name), servers[name], runtimes
            )
            secret_values += secrets
        except Exception as e:
            print(
                "  %s: could not be audited (%s)"
                % (clean(name, 60), clean(type(e).__name__, 40))
            )
            print("SERVER_AUDIT_ERROR|%s|%s" % (clean(client), clean(name, 60)))
            check(
                "UNKNOWN",
                "%s_%s" % (check_prefix, name),
                "server entry could not be read",
            )
        if not disabled:
            names.append(str(name))
        print()
    if len(ordered) > MAX_SERVERS:
        left = len(ordered) - MAX_SERVERS
        print("SERVERS_NOT_AUDITED|%s|%d" % (clean(client), left))
        check("UNKNOWN", "%s_overflow" % check_prefix, "%d more server(s) not audited" % left)
    print("ENV_SECRET_COUNT|%s|%d" % (clean(client), secret_values))
    return names


def load_json(path):
    """Parse a JSON file: a regular file of sane size, nothing else.

    A FIFO would block and a link to a device would never end, so anything
    that is not a regular file is refused before it is opened.
    """
    if not os.path.isfile(path):
        raise ValueError("not a regular file")
    if os.path.getsize(path) > MAX_JSON_BYTES:
        raise ValueError("file is too large to audit (over %d MiB)" % (MAX_JSON_BYTES >> 20))
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)


# ---------------------------------------------------------------- Desktop
runtimes = {"npx": 0, "uvx": 0, "docker": 0, "ssh": 0, "node": 0}
desktop_names = []

section("Claude Desktop config")
if not os.path.isfile(CONFIG):
    print("CLAUDE_CONFIG_FOUND: no")
    print("Expected: %s" % clean_path(CONFIG))
    print("No Claude Desktop config file — skipping its config audit.")
    check("SKIPPED", "claude_desktop_config", "config file not found")
else:
    print("CLAUDE_CONFIG_FOUND: yes")
    try:
        st = os.stat(CONFIG)
        print(
            "Config: %s (mode %04o, modified %s)"
            % (
                clean_path(CONFIG),
                st.st_mode & 0o7777,
                time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            )
        )
    except OSError:
        print("Config: %s" % clean_path(CONFIG))
    servers = None
    try:
        config = load_json(CONFIG)
        if not isinstance(config, dict):
            raise ValueError("top-level JSON value is not an object")
        servers = config.get("mcpServers", {})
        if not isinstance(servers, dict):
            raise ValueError("mcpServers is not an object")
    except Exception as e:
        print("CONFIG_PARSE_ERROR: 1")
        print("ERROR reading config: %s" % clean(e, 160))
        check("UNKNOWN", "claude_desktop_config", "config could not be parsed")
        servers = None

    if servers is not None:
        check("OK", "claude_desktop_config")
        if not servers:
            print("No mcpServers found in config.")
        else:
            print("Total servers: %d" % len(servers))
            section(
                "Claude Desktop servers (type, command and path health, arguments, env names)"
            )
            desktop_names = audit_servers(
                "Claude Desktop", "desktop_server", servers, runtimes
            )

# ------------------------------------------------------------- Extensions
section("Claude Desktop extensions")
extension_names = []


def audit_extension(ext_id, ext_dir):
    """Print one extension's block; returns its state word."""
    manifest = load_json(os.path.join(ext_dir, "manifest.json"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not an object")
    name = str(manifest.get("display_name") or manifest.get("name") or ext_id)
    version = str(manifest.get("version", "?"))
    try:
        settings = load_json(os.path.join(EXT_SETTINGS_DIR, ext_id + ".json"))
        if not isinstance(settings, dict):
            settings = {}
    except Exception:
        settings = {}
    if "isEnabled" not in settings:
        state = "state unknown"
    elif settings.get("isEnabled"):
        state = "enabled"
    else:
        state = "disabled"
    active = state != "disabled"
    if active:
        extension_names.append(name)

    server = manifest.get("server") if isinstance(manifest.get("server"), dict) else {}
    mcp = server.get("mcp_config") if isinstance(server.get("mcp_config"), dict) else {}
    cmd = mcp.get("command") if isinstance(mcp.get("command"), str) else ""
    args = mcp.get("args") if isinstance(mcp.get("args"), list) else []
    env = mcp.get("env") if isinstance(mcp.get("env"), dict) else {}
    user_config = (
        settings.get("userConfig")
        if isinstance(settings.get("userConfig"), dict)
        else {}
    )

    def resolve(text):
        return text.replace("${__dirname}", ext_dir).replace("${HOME}", HOME)

    # Paths the manifest points at, resolved against the extension folder.
    # Only a value that STARTS with ${__dirname} is a path, and one that
    # still holds another ${placeholder} is the user's to fill in.
    paths = []
    entry = server.get("entry_point")
    if isinstance(entry, str) and entry:
        paths.append(("entry point", os.path.join(ext_dir, entry)))
    for label, value in [("command", cmd)] + [
        ("argument", a) for a in args[:MAX_ARGS_READ]
    ]:
        # The part after ${__dirname} must itself read like a path: an
        # argument may hold more than a path ("${__dirname}/run.sh --flag").
        if (
            isinstance(value, str)
            and value.startswith("${__dirname}")
            and re.match(r"^[A-Za-z0-9._/@+-]*$", value[len("${__dirname}") :])
            and _runs_wordlike(value[len("${__dirname}") :])
        ):
            paths.append((label, resolve(value)))
    problems = []
    print("  %s %s (%s)" % (clean(name, 60), clean(version, 30), state))
    print("    id      : %s" % clean(ext_id))
    print("    type    : %s" % clean(server.get("type", "?"), 20))
    seen_paths = set()
    for label, path in paths:
        if path in seen_paths:
            continue
        seen_paths.add(path)
        shown_path = clean_path(
            "<extension>" + path[len(ext_dir) :] if path.startswith(ext_dir) else path
        )
        if not active:
            print("    %-8s: %s (disabled, not checked)" % (label, shown_path))
        elif path_state(path) == "ok":
            print("    %-8s: %s [OK]" % (label, shown_path))
        elif path_state(path) == "unknown":
            print("    %-8s: %s (could not be examined)" % (label, shown_path))
        else:
            print("    %-8s: %s [MISSING]" % (label, shown_path))
            problems.append("%s missing" % label)
    if env:
        print("    env     : %s (values redacted)" % show_names(env))
    if user_config:
        print("    settings: %s (values redacted)" % show_names(user_config))
    # Extension arguments are never printed: they are inspected as they
    # resolve, so a path under the extension folder reads as a path.
    inspected = inspect_args([resolve(a) if isinstance(a, str) else a for a in args])
    secret_markers("Claude Desktop extension", name, inspected)
    print(
        "EXTENSION_FP|%s|%s|%s|%s"
        % (
            clean(name, 60),
            clean(version, 30),
            state,
            fingerprint(
                {
                    "id": ext_id,
                    "version": version,
                    "state": state,
                    "type": clean(server.get("type", ""), 20),
                    "paths": sorted(
                        clean_path(path[len(ext_dir) :]) for _, path in paths
                    ),
                    "args": len(args),
                    "env": show_names(env),
                    "settings": show_names(user_config),
                }
            ),
        )
    )
    if not active:
        check("SKIPPED", "desktop_extension_%s" % name, "extension is disabled")
    elif problems:
        check("ISSUE", "desktop_extension_%s" % name, ", ".join(problems))
    else:
        check("OK", "desktop_extension_%s" % name)
    print()
    return state


ext_ids = None
if os.path.isdir(EXT_DIR):
    try:
        ext_ids = sorted(os.listdir(EXT_DIR))
    except OSError:
        ext_ids = None
        print("EXTENSIONS_FOUND: unreadable")
        print("The extensions folder could not be listed: %s" % clean_path(EXT_DIR))
        check(
            "UNKNOWN",
            "claude_desktop_extensions",
            "extensions folder could not be listed",
        )
else:
    print("EXTENSIONS_FOUND: no")
    print("No extensions folder at %s" % clean_path(EXT_DIR))
    check("SKIPPED", "claude_desktop_extensions", "no extensions folder")
if ext_ids is not None:
    states = {"enabled": 0, "disabled": 0, "state unknown": 0}
    total = 0
    for ext_id in ext_ids:
        ext_dir = os.path.join(EXT_DIR, ext_id)
        if not os.path.isdir(ext_dir):
            continue
        total += 1
        try:
            states[audit_extension(ext_id, ext_dir)] += 1
        except Exception:
            print("EXTENSION_PARSE_ERROR: %s" % clean(ext_id))
            check(
                "UNKNOWN", "desktop_extension_%s" % ext_id, "manifest could not be read"
            )
    print("EXTENSIONS_FOUND: yes")
    print("EXTENSIONS_TOTAL: %d" % total)
    print("EXTENSIONS_ENABLED: %d" % states["enabled"])
    print("EXTENSIONS_STATE_UNKNOWN: %d" % states["state unknown"])
    check("OK", "claude_desktop_extensions")

# ------------------------------------------------------------------- Logs
# Claude Desktop writes one log per server. Its own status lines say whether
# the last launch came up; everything else in the file (requests, replies, the
# server's stderr) can hold user data and is never printed. The wording below
# is Claude Desktop's: a normal quit logs "Server transport closed" with no
# "unexpectedly", and "Shutting down server".
_LOG_LINE = re.compile(
    r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}):[0-9]{2}(?:\.[0-9]+)?Z "
    r"\[[^\]]*\] \[(info|error|warn|warning|debug)\] (.*)$"
)


def log_state(name):
    """(state, time of the last status line, earlier unexpected exits,
    session copy) for one server, from the tail of its log."""
    if (
        not name
        or "/" in name
        or "\x00" in name
        or name in (".", "..")
        or len(name) > 200
    ):
        return ("no_log", "-", 0, "na")
    path = os.path.join(LOG_DIR, "mcp-server-%s.log" % name)
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return ("no_log", "-", 0, "na")
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - LOG_TAIL_BYTES))
            data = f.read(LOG_TAIL_BYTES)
    except (OSError, ValueError):
        return ("no_log", "-", 0, "na")
    lines = data.decode("utf-8", "replace").split("\n")
    if size > LOG_TAIL_BYTES:
        lines = lines[1:]
    # The tail may begin in the middle of a launch whose "Initializing" line
    # has scrolled out: status lines before the first one in the window count
    # for that launch.
    seen = started = exited = session_failed = False
    last_ts = "-"
    failed_launches = 0
    for line in lines:
        m = _LOG_LINE.match(line[:400])
        if not m:
            continue
        ts, level, msg = m.groups()
        if msg.startswith("Initializing server"):
            seen, last_ts = True, ts
            started = exited = session_failed = False
        elif msg.startswith("Server started and connected successfully"):
            seen, started, last_ts = True, True, ts
        elif msg.startswith("Server transport closed unexpectedly") or (
            level == "error" and msg.startswith("Server disconnected")
        ):
            if not exited:
                failed_launches += 1
            seen, exited, last_ts = True, True, ts
        elif level == "error" and msg.startswith("Couldn't start"):
            session_failed = True
    if not seen:
        return ("no_launch_in_log", "-", 0, "na")
    if exited:
        state = "exited"
    elif started:
        state = "started"
    else:
        state = "starting"
    earlier = failed_launches - (1 if exited else 0)
    return (state, last_ts, max(0, earlier), "failed" if session_failed else "ok")


section("Claude Desktop server logs (last launch per server)")
log_targets = []
for n in desktop_names + extension_names:
    if n not in log_targets:
        log_targets.append(n)
if not os.path.isdir(LOG_DIR):
    print("SERVER_LOGS_FOUND: no")
    print("No Claude Desktop log folder at %s" % clean_path(LOG_DIR))
    check("SKIPPED", "claude_desktop_server_logs", "no log folder")
elif not log_targets:
    print("SERVER_LOGS_FOUND: yes")
    print("No Claude Desktop servers to look up.")
    check("SKIPPED", "claude_desktop_server_logs", "no servers configured")
else:
    print("SERVER_LOGS_FOUND: yes")
    print(
        "name | state | last status line (UTC) | earlier unexpected exits | Cowork/Code session copy"
    )
    for name in log_targets:
        try:
            state, ts, earlier, session = log_state(name)
        except Exception:
            state, ts, earlier, session = ("no_log", "-", 0, "na")
        print(
            "SERVER_LOG|%s|%s|%s|%d|%s" % (clean(name, 60), state, ts, earlier, session)
        )
    check("OK", "claude_desktop_server_logs")

# --------------------------------------------------------- Other clients
section("Other MCP client configs detected")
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
    prefix = re.sub(r"[^a-z0-9]+", "_", client.lower())
    try:
        data = load_json(full)
        if not isinstance(data, dict):
            raise ValueError("top-level JSON value is not an object")
        # Claude Desktop/Cursor/Windsurf: "mcpServers"; VS Code mcp.json:
        # top-level "servers" (older settings.json: "mcp": {"servers"}).
        mcp_section = data.get("mcp")
        nested_servers = (
            mcp_section.get("servers") if isinstance(mcp_section, dict) else None
        )
        servers = data.get("mcpServers") or data.get("servers") or nested_servers or {}
        if not isinstance(servers, dict):
            servers = {}
        servers = dict(servers)
        # Claude Code also keeps per-project servers under
        # projects[*].mcpServers. Two projects may use one name for two
        # different servers: both are audited, the second under
        # "<name> (<project folder>)".
        projects = data.get("projects") if client == "Claude Code" else None
        if isinstance(projects, dict):
            # Sorted, so which project keeps the plain name does not depend
            # on the order of the file; a config seen before is not repeated.
            variants = {k: [v] for k, v in servers.items()}
            for proj_path in sorted(projects, key=str)[:2000]:
                proj = projects[proj_path]
                ps = proj.get("mcpServers") if isinstance(proj, dict) else None
                if not isinstance(ps, dict):
                    continue
                folder = os.path.basename(str(proj_path).rstrip("/")) or "project"
                for k, v in ps.items():
                    known = variants.setdefault(k, [])
                    if any(v == seen for seen in known):
                        continue
                    known.append(v)
                    if k not in servers:
                        servers[k] = v
                        continue
                    alias, n = "%s (%s)" % (k, folder), 1
                    while alias in servers:
                        n += 1
                        alias = "%s (%s %d)" % (k, folder, n)
                    servers[alias] = v
    except Exception as e:
        print("OTHER_CLIENT_PARSE_ERROR: %s" % client)
        print(
            "%s: config exists but could not be parsed (%s)" % (client, clean(e, 160))
        )
        check("UNKNOWN", "client_%s" % prefix, "config could not be parsed")
        continue
    names = ", ".join(clean(n, 60) for n in sorted(servers, key=str)[:60]) or "(none)"
    print("%s: %d server(s) — %s" % (client, len(servers), names))
    audit_servers(client, "%s_server" % prefix, servers, runtimes)
    check("OK", "client_%s" % prefix)
    print()
if not found_any:
    print("No other MCP client configs found.")
    check("SKIPPED", "other_client_configs", "none found")

# --------------------------------------------------------------- Runtimes
section("Runtimes the configured servers need")
for tool, binary in (
    ("npx", "npx"),
    ("uvx", "uv"),
    ("docker", "docker"),
    ("ssh", "ssh"),
    ("node", "node"),
):
    found = shutil.which(binary)
    print(
        "%-7s: %s (%d server(s))"
        % (binary, clean_path(found) if found else "NOT FOUND", runtimes[tool])
    )
    if runtimes[tool] == 0:
        check("SKIPPED", "runtime_%s" % tool, "no server uses it")
    elif found:
        check("OK", "runtime_%s" % tool)
    else:
        # Claude builds its own PATH from the login shell, so this is a gap
        # in what the audit could confirm, not proof the server cannot start.
        check(
            "UNKNOWN",
            "runtime_%s" % tool,
            "%s is not on the PATH of this audit" % binary,
        )
if runtimes["uvx"] and shutil.which("uv"):
    try:
        result = subprocess.run(
            ["uv", "tool", "list"], capture_output=True, text=True, timeout=15
        )
        print("\nInstalled uv tools:")
        listed = [ln for ln in result.stdout.splitlines() if ln.strip()][:60]
        for ln in listed:
            print("  " + clean(ln, 120))
        if not listed:
            print("  (none)")
    except Exception as e:
        print("\nuv tool list failed: %s" % clean(type(e).__name__, 40))
PYEOF

finish_report
