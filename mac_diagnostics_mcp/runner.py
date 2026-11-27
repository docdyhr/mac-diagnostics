import os
import re
import signal
import subprocess
from pathlib import Path
from typing import NotRequired

from typing_extensions import TypedDict

from mac_diagnostics_mcp import state
from mac_diagnostics_mcp.state import Delta, Finding

SCRIPTS_DIR = Path(__file__).parent / "scripts"
MAX_OUTPUT_BYTES = 500_000
# Well below the MCP client's ~240s call timeout, leaving margin for process
# teardown and the round trip back through the client.
SCRIPT_TIMEOUT_SECS = 90
MUTATION_TIMEOUT_SECS = 150
# Seconds between SIGTERM and SIGKILL when a timed-out script is killed.
KILL_GRACE_SECS = 2
# Appended (as "[SCRIPT FAILED with exit code N]") when a script exits
# non-zero; the partial report before it is kept.
SCRIPT_FAILED_MARKER = "[SCRIPT FAILED with"

# Scripts emit machine-readable lines via scripts/lib-findings.sh:
#   FINDING:<SEVERITY>:<domain>: <free-text message> [suggest: <tool>(<args>)]
# The trailing "[suggest: ...]" is an optional escalation hint pointing at the
# next tool to run; it is lifted into a structured "suggestion" field.
FINDING_RE = re.compile(
    r"^FINDING:(INFO|WARN|CRIT):([a-z0-9-]+): (.+?)(?:\s\[suggest: ([^\]]*)\])?$",
    re.MULTILINE,
)

# Validated before passing to scripts: relative windows ("30m", "12h", "7d")
# or local timestamps ("2026-05-21", "2026-05-21 22:00", "2026-05-21 22:00:00").
_TIME_ARG_RE = re.compile(
    r"^(?:\d+[smhd]|\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?)$"
)

_SEVERITY_RANK = {"INFO": 0, "WARN": 1, "CRIT": 2}

# GUI MCP hosts (Claude Desktop, Cursor, Windsurf) inherit launchd's minimal
# PATH (/usr/bin:/bin:/usr/sbin:/sbin). Append standard macOS tool prefixes as
# fallbacks so Homebrew, uv, and Bun binaries remain discoverable.
_FALLBACK_PATH_DIRS = (
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
)


class DiagnosticResult(TypedDict):
    script: str
    status: str
    timed_out: bool
    truncated: bool
    failed: bool
    findings: list[Finding]
    report: str
    delta: NotRequired[Delta]


def validate_time_arg(name: str, value: str | None) -> None:
    """Reject malformed or flag-like time window arguments early."""
    if value is None:
        return
    if not _TIME_ARG_RE.match(value.strip()):
        raise ValueError(
            f"Invalid {name}={value!r}; expected relative duration like '12h'/'2d' "
            "or timestamp 'YYYY-MM-DD[ HH:MM[:SS]]'."
        )


def _build_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    current = env.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
    existing = set(current.split(":"))
    extra = [
        *list(_FALLBACK_PATH_DIRS),
        str(Path.home() / ".local" / "bin"),
        str(Path.home() / ".bun" / "bin"),
    ]
    additions = [p for p in extra if p not in existing]
    if additions:
        env["PATH"] = ":".join([current, *additions])
    return env


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Kill the whole session/process group so backgrounded child jobs die too.

    SIGTERM first, then SIGKILL after a short grace period: a timeout
    wrapper that put its child in its own process group (the perl fallback
    in lib-common.sh) can only forward a signal it is allowed to catch, and
    the scripts' EXIT traps clean up their temp dirs on TERM.
    """
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int):
        try:
            os.killpg(pid, signal.SIGTERM)
            try:
                proc.wait(timeout=KILL_GRACE_SECS)
            except (subprocess.TimeoutExpired, AttributeError):
                pass
            os.killpg(pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except (PermissionError, OSError):
            pass
    proc.kill()


def extract_findings(output: str) -> list[Finding]:
    """Pull machine-readable FINDING: lines out of a report.

    A finding carries severity / domain / detail, plus an optional
    "suggestion" key naming the follow-up MCP tool the script recommends
    (e.g. "investigate_disk(verbose=true)"). Suggestions are hints, not
    obligations — the agent decides whether to follow them.
    """
    findings: list[Finding] = []
    for m in FINDING_RE.finditer(output):
        finding: Finding = {
            "severity": m.group(1),
            "domain": m.group(2),
            "detail": m.group(3).strip(),
        }
        suggestion = (m.group(4) or "").strip()
        if suggestion:
            finding["suggestion"] = suggestion
        findings.append(finding)
    return findings


def worst_severity(findings: list[Finding]) -> str:
    """Overall status for a set of findings: ok / info / warn / crit."""
    if not findings:
        return "ok"
    worst = max(_SEVERITY_RANK[f["severity"]] for f in findings)
    return {0: "info", 1: "warn", 2: "crit"}[worst]


def run_diagnostic(
    script_name: str, *, _timeout: int = SCRIPT_TIMEOUT_SECS, **kwargs
) -> str:
    script = SCRIPTS_DIR / script_name
    if not script.exists():
        raise FileNotFoundError(f"Script not found: {script}")

    for time_key in ("since", "until"):
        if time_key in kwargs and isinstance(kwargs[time_key], str):
            validate_time_arg(time_key, kwargs[time_key])

    cmd = [str(script), "--stdout"]
    for k, v in kwargs.items():
        if v is None or v is False:
            continue
        flag = f"--{k.replace('_', '-')}"
        if v is True:
            cmd.append(flag)
        else:
            cmd.extend([flag, str(v)])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env=_build_env(),
    )
    try:
        out, err = proc.communicate(timeout=_timeout)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            out, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out = ""
        return (
            _cap_output(out or "")
            + f"\n[TIMED OUT after {_timeout}s — partial report above]"
        )

    if proc.returncode != 0:
        # Every script runs under `set -euo pipefail`, so one unguarded
        # command aborts it mid-report. Keep whatever it printed (and the
        # findings in it) instead of discarding the partial report.
        tail = (err or "").strip()[-2000:]
        return (
            _cap_output(out or "").strip()
            + f"\n{SCRIPT_FAILED_MARKER} exit code {proc.returncode}]"
            + (f"\nstderr:\n{tail}" if tail else "")
        )

    return _cap_output(out).strip()


def _cap_output(out: str) -> str:
    """Bound output to MAX_OUTPUT_BYTES, marking the cut."""
    encoded = out.encode("utf-8", errors="replace")
    if len(encoded) > MAX_OUTPUT_BYTES:
        out = encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        out += "\n[OUTPUT TRUNCATED AT 500KB]"
    return out


def run_diagnostic_structured(script_name: str, **kwargs) -> DiagnosticResult:
    """Run a diagnostic script and return structured output for agent consumers.

    The full prose report is included by default (`include_report=True`), or
    omitted when `include_report=False` for low-token multi-tool sweeps.
    Agents should look at `findings` first: it is deterministic, small, and
    machine-readable, whereas `report` is large and needs interpretation.

    `compare_last=True` (popped here, never passed to the script) diffs the
    findings against the previous run with identical parameters and adds a
    `delta` key — see mac_diagnostics_mcp/state.py and
    docs/baselines-design.md. Complete runs are recorded so a baseline always
    exists for the next comparison; timed-out or truncated runs report status
    `incomplete`, and a script that exited non-zero reports `error` with its
    partial report (in both cases unless a WARN/CRIT finding was already
    captured). None of these are ever recorded as baselines.
    """
    compare_last = bool(kwargs.pop("compare_last", False))
    include_report = bool(kwargs.pop("include_report", True))
    record_state = bool(kwargs.pop("_record_state", True))
    timeout = int(kwargs.pop("_timeout", SCRIPT_TIMEOUT_SECS))

    report = run_diagnostic(script_name, _timeout=timeout, **kwargs)
    findings = extract_findings(report)
    timed_out = "[TIMED OUT after" in report
    truncated = "[OUTPUT TRUNCATED" in report
    failed = SCRIPT_FAILED_MARKER in report

    status = worst_severity(findings)
    if failed and status in ("ok", "info"):
        status = "error"
    elif (timed_out or truncated) and status in ("ok", "info"):
        status = "incomplete"

    result: DiagnosticResult = {
        "script": script_name,
        "status": status,
        "timed_out": timed_out,
        "truncated": truncated,
        "failed": failed,
        "findings": findings,
        "report": report if include_report else "",
    }
    params = dict(kwargs)
    partial = timed_out or truncated or failed
    if compare_last and partial:
        # Findings a partial run never reached would all diff as "resolved".
        result["delta"] = {
            "error": "partial run (timed out, truncated or failed) — delta skipped"
        }
    elif compare_last:
        delta = state.compute_delta(script_name, params, status, findings)
        if delta is not None:
            result["delta"] = delta
    if record_state and not (timed_out or truncated or failed):
        state.record_run(script_name, params, status, findings)
    return result
