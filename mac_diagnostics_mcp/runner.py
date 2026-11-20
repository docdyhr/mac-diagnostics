import re
import subprocess
from pathlib import Path

from mac_diagnostics_mcp import state

SCRIPTS_DIR = Path(__file__).parent / "scripts"
MAX_OUTPUT_BYTES = 500_000
# Well below the MCP client's ~240s call timeout, leaving margin for process
# teardown and the round trip back through the client.
SCRIPT_TIMEOUT_SECS = 90

# Scripts emit machine-readable lines via scripts/lib-findings.sh:
#   FINDING:<SEVERITY>:<domain>: <free-text message> [suggest: <tool>(<args>)]
# The trailing "[suggest: ...]" is an optional escalation hint pointing at the
# next tool to run; it is lifted into a structured "suggestion" field.
FINDING_RE = re.compile(
    r"^FINDING:(INFO|WARN|CRIT):([a-z0-9-]+): (.+?)(?:\s\[suggest: ([^\]]*)\])?$",
    re.MULTILINE,
)

_SEVERITY_RANK = {"INFO": 0, "WARN": 1, "CRIT": 2}


def extract_findings(output: str) -> list[dict[str, str]]:
    """Pull machine-readable FINDING: lines out of a report.

    A finding carries severity / domain / detail, plus an optional
    "suggestion" key naming the follow-up MCP tool the script recommends
    (e.g. "investigate_disk(verbose=true)"). Suggestions are hints, not
    obligations — the agent decides whether to follow them.
    """
    findings = []
    for m in FINDING_RE.finditer(output):
        finding = {
            "severity": m.group(1),
            "domain": m.group(2),
            "detail": m.group(3).strip(),
        }
        suggestion = (m.group(4) or "").strip()
        if suggestion:
            finding["suggestion"] = suggestion
        findings.append(finding)
    return findings


def worst_severity(findings: list[dict[str, str]]) -> str:
    """Overall status for a set of findings: ok / info / warn / crit."""
    if not findings:
        return "ok"
    worst = max(_SEVERITY_RANK[f["severity"]] for f in findings)
    return {0: "info", 1: "warn", 2: "crit"}[worst]


def run_diagnostic(script_name: str, **kwargs) -> str:
    script = SCRIPTS_DIR / script_name
    if not script.exists():
        raise FileNotFoundError(f"Script not found: {script}")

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
    )
    try:
        out, err = proc.communicate(timeout=SCRIPT_TIMEOUT_SECS)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            out, _ = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out = ""
        return (
            out or ""
        ) + f"\n[TIMED OUT after {SCRIPT_TIMEOUT_SECS}s — partial report above]"

    if proc.returncode != 0:
        raise RuntimeError(f"Script exited with code {proc.returncode}:\n{err.strip()}")

    encoded = out.encode("utf-8", errors="replace")
    if len(encoded) > MAX_OUTPUT_BYTES:
        out = encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        out += "\n[OUTPUT TRUNCATED AT 500KB]"

    return out.strip()


def run_diagnostic_structured(script_name: str, **kwargs) -> dict:
    """Run a diagnostic script and return structured output for agent consumers.

    The full prose report is still included, but agents should look at
    `findings` first: it is deterministic, small, and machine-readable,
    whereas `report` is large and needs interpretation.

    `compare_last=True` (popped here, never passed to the script) diffs the
    findings against the previous run with identical parameters and adds a
    `delta` key — see mac_diagnostics_mcp/state.py and
    docs/baselines-design.md. Every run is recorded so a baseline always
    exists for the next comparison.
    """
    compare_last = bool(kwargs.pop("compare_last", False))
    report = run_diagnostic(script_name, **kwargs)
    findings = extract_findings(report)
    result = {
        "script": script_name,
        "status": worst_severity(findings),
        "timed_out": "[TIMED OUT after" in report,
        "truncated": "[OUTPUT TRUNCATED" in report,
        "findings": findings,
        "report": report,
    }
    params = dict(kwargs)
    if compare_last:
        delta = state.compute_delta(script_name, params, result["status"], findings)
        if delta is not None:
            result["delta"] = delta
    state.record_run(script_name, params, result["status"], findings)
    return result
