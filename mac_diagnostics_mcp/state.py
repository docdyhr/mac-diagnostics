"""Per-script run history: record findings, diff against the previous run.

Implements docs/baselines-design.md. State lives in
~/.local/state/mac-diagnostics/ (or $XDG_STATE_HOME, or the
MAC_DIAG_STATE_DIR override used by tests), one append-only JSONL file per
script. State must never break a diagnostic run: every function here
degrades quietly on I/O or parse errors.
"""

import json
import os
import re
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = 1
MAX_RECORDS = 100
PRUNE_TO = 50

_DIGITS_RE = re.compile(r"\d+")


def state_dir() -> Path:
    override = os.environ.get("MAC_DIAG_STATE_DIR")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "mac-diagnostics"


def _state_file(script_name: str) -> Path:
    return state_dir() / f"{script_name.removesuffix('.sh')}.jsonl"


def mask_numbers(text: str) -> str:
    """Normalize a finding detail for identity: '92% full' -> '#% full'."""
    return _DIGITS_RE.sub("#", text)


def _finding_key(finding: dict) -> str:
    return (
        f"{finding['severity']}|{finding['domain']}|{mask_numbers(finding['detail'])}"
    )


def _metrics(findings: list[dict]) -> dict[str, int]:
    """Best-effort numeric metrics: first integer in each finding detail."""
    out = {}
    for f in findings:
        m = _DIGITS_RE.search(f["detail"])
        if m:
            out[_finding_key(f)] = int(m.group())
    return out


def record_run(
    script_name: str, params: dict, status: str, findings: list[dict]
) -> None:
    """Append one run record. Failures are swallowed — state is auxiliary."""
    try:
        d = state_dir()
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        record = {
            "v": SCHEMA_VERSION,
            "ts": datetime.now().astimezone().isoformat(),
            "script": script_name,
            "params": params,
            "status": status,
            "findings": findings,
            "metrics": _metrics(findings),
        }
        path = _state_file(script_name)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        os.chmod(path, 0o600)
        _prune(path)
    except OSError:
        pass


def _prune(path: Path) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) > MAX_RECORDS:
            path.write_text("\n".join(lines[-PRUNE_TO:]) + "\n", encoding="utf-8")
            os.chmod(path, 0o600)
    except OSError:
        pass


def load_runs(script_name: str) -> list[dict]:
    """All stored runs for a script, oldest first. Corrupt lines skipped."""
    try:
        lines = _state_file(script_name).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    runs = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("v", 0) <= SCHEMA_VERSION:
            runs.append(rec)
    return runs


def compute_delta(
    script_name: str, params: dict, status: str, findings: list[dict]
) -> dict | None:
    """Diff current findings against the most recent comparable run.

    Comparisons only match runs with identical params; with no param-identical
    run, fall back to the most recent run and flag params_mismatch. Returns
    None when there is no baseline at all.
    """
    runs = load_runs(script_name)
    if not runs:
        return None
    same_params = [r for r in runs if r.get("params") == params]
    params_mismatch = not same_params
    baseline = (same_params or runs)[-1]

    base_by_key = {_finding_key(f): f for f in baseline.get("findings", [])}
    curr_by_key = {_finding_key(f): f for f in findings}

    new = [f for k, f in curr_by_key.items() if k not in base_by_key]
    resolved = [f for k, f in base_by_key.items() if k not in curr_by_key]
    changed = [
        {
            "key": k,
            "was": base_by_key[k]["detail"],
            "now": curr_by_key[k]["detail"],
        }
        for k in curr_by_key
        if k in base_by_key and base_by_key[k]["detail"] != curr_by_key[k]["detail"]
    ]

    delta = {
        "compared_to": baseline.get("ts"),
        "params_mismatch": params_mismatch,
        "new": new,
        "resolved": resolved,
        "changed": changed,
    }
    if baseline.get("status") != status:
        delta["status_change"] = f"{baseline.get('status')} -> {status}"
    return delta
