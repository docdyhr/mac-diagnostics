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
# Scripts run under Apple's bash, never one found on PATH: a command gets no
# ARP entries and no TCP socket rows when an ancestor process is an
# ad-hoc-signed program (seen on macOS 27.3), and Homebrew's bash is one.
SYSTEM_BASH = "/bin/bash"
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

# Per-check collection coverage, emitted by lib-common.sh. `ok` means the
# collection command ran, not that the domain is healthy; findings remain the
# health interface. A run with no usable checks is incomplete, while older
# scripts with no CHECK lines retain their existing status behavior.
CHECK_RE = re.compile(
    r"^CHECK:(OK|ISSUE|UNKNOWN|SKIPPED):([a-z][a-z0-9_-]*)(?:: (.*))?$",
    re.MULTILINE,
)

# Validated before passing to scripts: relative windows ("30m", "12h", "7d")
# or local timestamps ("2026-05-21", "2026-05-21 22:00", "2026-05-21 22:00:00").
_TIME_ARG_RE = re.compile(
    r"\A(?:\d+[smhd]|\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?)\Z"
)

# investigate_mail hosts: "host" or "host:port". The leading alphanumeric
# keeps an entry from ever reading as a command-line flag to nc/openssl/dig.
_MAIL_HOST_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::\d{1,5})?\Z")
MAX_MAIL_HOSTS = 8

_SEVERITY_RANK = {"INFO": 0, "WARN": 1, "CRIT": 2}

# Normalized `KEY: value` markers lifted into the structured result as
# `metrics`, per script. Without this the values lived only in the prose
# report, so include_report=False (the low-token mode) lost every one that
# never became a finding. Scalars only; keys are lower-cased.
METRIC_KEYS: dict[str, tuple[str, ...]] = {
    "mac-backup.sh": (
        "DESTINATION",
        "DESTINATION_REACHABILITY",
        "DESTINATION_AVAILABLE_SPACE",
        "DESTINATION_AVAILABLE_SPACE_KB",
        "BACKUP_RUNNING",
        "AUTO_BACKUP",
        "LAST_BACKUP",
        "LAST_BACKUP_AGE_DAYS",
        "LAST_BACKUP_AGE_STATUS",
        "LAST_BACKUP_ERROR",
        "LOCAL_SNAPSHOTS",
        "BACKUP_PRODUCT_COUNT",
        "BACKUP_FAILURE_LOG_STATE",
        "BACKUP_FAILURE_EVENTS",
        "RESTOREABILITY",
    ),
    "mac-storage.sh": (
        "BOOT_PCT",
        "LOCAL_SNAPSHOTS",
        "VOLUME_USED_MB",
        "MEASURED_MB",
        "MEASURED_PCT_OF_USED",
        "UNSIZED_COUNT",
    ),
}
_INT_RE = re.compile(r"\A-?\d+\Z")

# GUI MCP hosts (Claude Desktop, Cursor, Windsurf) inherit launchd's minimal
# PATH (/usr/bin:/bin:/usr/sbin:/sbin). Append standard macOS tool prefixes as
# fallbacks so Homebrew, uv, and Bun binaries remain discoverable.
_FALLBACK_PATH_DIRS = (
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
)


class CheckResult(TypedDict):
    name: str
    result: str
    reason: NotRequired[str]


class CoverageSummary(TypedDict):
    total: int
    ok: int
    issue: int
    unknown: int
    skipped: int


class DiagnosticResult(TypedDict):
    script: str
    status: str
    timed_out: bool
    truncated: bool
    failed: bool
    findings: list[Finding]
    checks: list[CheckResult]
    coverage: CoverageSummary
    metrics: NotRequired[dict[str, str | int]]
    report: str
    delta: NotRequired[Delta]


def validate_time_arg(name: str, value: str | None) -> str | None:
    """Reject malformed or flag-like time window arguments early."""
    if value is None:
        return None
    if "\n" in value or "\r" in value:
        raise ValueError(
            f"Invalid {name}={value!r}; expected relative duration like '12h'/'2d' "
            "or timestamp 'YYYY-MM-DD[ HH:MM[:SS]]'."
        )
    cleaned = value.strip()
    if not _TIME_ARG_RE.match(cleaned):
        raise ValueError(
            f"Invalid {name}={value!r}; expected relative duration like '12h'/'2d' "
            "or timestamp 'YYYY-MM-DD[ HH:MM[:SS]]'."
        )
    return cleaned


def validate_mail_hosts(hosts: list[str] | None) -> str | None:
    """Validate investigate_mail's hosts and join them for the --hosts flag."""
    if not hosts:
        return None
    if len(hosts) > MAX_MAIL_HOSTS:
        raise ValueError(
            f"Too many hosts ({len(hosts)}); pass at most {MAX_MAIL_HOSTS}."
        )
    cleaned = []
    for entry in hosts:
        value = entry.strip() if isinstance(entry, str) else ""
        if not _MAIL_HOST_RE.match(value):
            raise ValueError(
                f"Invalid host {entry!r}; expected 'host' or 'host:port', "
                "e.g. 'imap.example.com:993'."
            )
        cleaned.append(value.lower())
    return ",".join(cleaned)


def validate_log_dir(log_dir: str | None) -> str | None:
    """Reject a log_dir that could not be a single filesystem path."""
    if log_dir is None:
        return None
    if not log_dir.strip() or any(ord(ch) < 32 for ch in log_dir):
        raise ValueError(f"Invalid log_dir={log_dir!r}; expected a folder path.")
    return log_dir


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


def extract_checks(output: str) -> list[CheckResult]:
    """Pull per-check coverage lines out of a report.

    Results are `ok`, `issue`, `unknown`, or `skipped`. Only `ok` and `issue`
    count as usable evidence for deciding whether a run assessed anything.
    Malformed lines are ignored, matching the findings parser's behavior.
    """
    checks: list[CheckResult] = []
    for m in CHECK_RE.finditer(output):
        check: CheckResult = {
            "name": m.group(2),
            "result": m.group(1).lower(),
        }
        reason = (m.group(3) or "").strip()
        if reason:
            check["reason"] = reason
        checks.append(check)
    return checks


def extract_metrics(output: str, script_name: str) -> dict[str, str | int] | None:
    """Lift a script's declared `KEY: value` markers out of its report.

    Returns None for a script that declares no metrics, so the key is only
    present where it means something. The first line that starts with the
    marker wins; command echo lines start with "$ " and never match. Whole
    numbers become ints, everything else (paths, "unknown", "none") stays a
    string, and a marker the run never printed is left out.
    """
    keys = METRIC_KEYS.get(script_name)
    if keys is None:
        return None
    metrics: dict[str, str | int] = {}
    for key in keys:
        m = re.search(rf"^{re.escape(key)}: (.*)$", output, re.MULTILINE)
        if m is None:
            continue
        value = m.group(1).strip()
        metrics[key.lower()] = int(value) if _INT_RE.match(value) else value
    return metrics


def summarize_coverage(checks: list[CheckResult]) -> CoverageSummary:
    """Count check outcomes without conflating them with finding severity."""
    summary: CoverageSummary = {
        "total": len(checks),
        "ok": 0,
        "issue": 0,
        "unknown": 0,
        "skipped": 0,
    }
    for check in checks:
        result = check["result"]
        if result in ("ok", "issue", "unknown", "skipped"):
            summary[result] += 1
    return summary


def coverage_is_incomplete(checks: list[CheckResult]) -> bool:
    """True when CHECK-aware output contains no usable probe evidence."""
    return bool(checks) and not any(
        check["result"] in ("ok", "issue") for check in checks
    )


def worst_severity(findings: list[Finding]) -> str:
    """Overall status for a set of findings: ok / info / warn / crit."""
    if not findings:
        return "ok"
    worst = max(_SEVERITY_RANK[f["severity"]] for f in findings)
    return {0: "info", 1: "warn", 2: "crit"}[worst]


def _run_diagnostic_raw(
    script_name: str, *, _timeout: int = SCRIPT_TIMEOUT_SECS, **kwargs
) -> tuple[str, bool, bool, bool]:
    """Run a diagnostic script, returning (report, timed_out, truncated, failed)."""
    script = SCRIPTS_DIR / script_name
    if not script.exists():
        raise FileNotFoundError(f"Script not found: {script}")

    normalized_kwargs = dict(kwargs)
    for time_key in ("since", "until"):
        if time_key in normalized_kwargs and isinstance(
            normalized_kwargs[time_key], str
        ):
            normalized_kwargs[time_key] = validate_time_arg(
                time_key, normalized_kwargs[time_key]
            )

    cmd = [SYSTEM_BASH, str(script), "--stdout"]
    for k, v in normalized_kwargs.items():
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
        capped, truncated = _cap_output_with_flag(out or "")
        return (
            capped + f"\n[TIMED OUT after {_timeout}s — partial report above]",
            True,
            truncated,
            False,
        )

    if proc.returncode != 0:
        # Every script runs under `set -euo pipefail`, so one unguarded
        # command aborts it mid-report. Keep whatever it printed (and the
        # findings in it) instead of discarding the partial report.
        tail = (err or "").strip()[-2000:]
        capped, truncated = _cap_output_with_flag(out or "")
        return (
            capped.strip()
            + f"\n{SCRIPT_FAILED_MARKER} exit code {proc.returncode}]"
            + (f"\nstderr:\n{tail}" if tail else ""),
            False,
            truncated,
            True,
        )

    capped, truncated = _cap_output_with_flag(out)
    return capped.strip(), False, truncated, False


def run_diagnostic(
    script_name: str, *, _timeout: int = SCRIPT_TIMEOUT_SECS, **kwargs
) -> str:
    report, _, _, _ = _run_diagnostic_raw(script_name, _timeout=_timeout, **kwargs)
    return report


def _cap_output_with_flag(out: str) -> tuple[str, bool]:
    """Bound output to MAX_OUTPUT_BYTES, returning (text, truncated)."""
    encoded = out.encode("utf-8", errors="replace")
    if len(encoded) > MAX_OUTPUT_BYTES:
        capped = encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        return capped + "\n[OUTPUT TRUNCATED AT 500KB]", True
    return out, False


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
    exists for the next comparison; timed-out, truncated, or entirely
    unassessed CHECK-aware runs report `incomplete` unless WARN/CRIT findings
    take precedence, and a script that exited non-zero reports `error` with
    its partial report under the same severity precedence. None of these
    partial runs are recorded as baselines. `checks` and `coverage` expose
    per-probe evidence independently of finding severity. Scripts listed in
    METRIC_KEYS also return `metrics`: their normalized values as a small
    dict, present whether or not the prose report is included.
    """
    compare_last = bool(kwargs.pop("compare_last", False))
    include_report = bool(kwargs.pop("include_report", True))
    record_state = bool(kwargs.pop("_record_state", True))
    timeout = int(kwargs.pop("_timeout", SCRIPT_TIMEOUT_SECS))

    report, timed_out, truncated, failed = _run_diagnostic_raw(
        script_name, _timeout=timeout, **kwargs
    )
    findings = extract_findings(report)
    checks = extract_checks(report)
    incomplete_coverage = coverage_is_incomplete(checks)

    status = worst_severity(findings)
    if failed and status in ("ok", "info"):
        status = "error"
    elif (timed_out or truncated or incomplete_coverage) and status in ("ok", "info"):
        status = "incomplete"

    result: DiagnosticResult = {
        "script": script_name,
        "status": status,
        "timed_out": timed_out,
        "truncated": truncated,
        "failed": failed,
        "findings": findings,
        "checks": checks,
        "coverage": summarize_coverage(checks),
        "report": report if include_report else "",
    }
    metrics = extract_metrics(report, script_name)
    if metrics is not None:
        result["metrics"] = metrics
    params = dict(kwargs)
    partial = timed_out or truncated or failed or incomplete_coverage
    if compare_last and partial:
        # Findings a partial run never reached would all diff as "resolved".
        result["delta"] = {
            "error": (
                "partial or unassessed run (timeout, truncation, failure, "
                "or no usable checks) — delta skipped"
            )
        }
    elif compare_last:
        delta = state.compute_delta(script_name, params, status, findings)
        if delta is not None:
            result["delta"] = delta
    if record_state and not partial:
        state.record_run(script_name, params, status, findings)
    return result
