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
import tempfile
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import NotRequired

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from typing_extensions import TypedDict

SCHEMA_VERSION = 1
MAX_RECORDS = 100
PRUNE_TO = 50

_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}")
_DIGITS_RE = re.compile(r"\d+")
_SAFE_SCRIPT_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z")


class Finding(TypedDict):
    severity: str
    domain: str
    detail: str
    suggestion: NotRequired[str]


class ChangedFinding(TypedDict):
    key: str
    was: str
    now: str
    severity_change: NotRequired[str]


class Delta(TypedDict, total=False):
    compared_to: str | None
    params_mismatch: bool
    new: list[Finding]
    resolved: list[Finding]
    changed: list[ChangedFinding]
    status_change: str
    error: str


class HistoryRun(TypedDict):
    ts: str
    params: dict
    status: str
    findings: list[Finding]


class ScriptHistorySummary(TypedDict):
    script: str
    run_count: int
    latest_ts: str | None
    latest_status: str | None


class HistoryResult(TypedDict):
    script: str | None
    runs: list[HistoryRun]
    available: list[ScriptHistorySummary]
    note: str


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
    """Normalize variable quantities/addresses for identity matching.

    Replaces MAC addresses first (so gateway MAC changes match as `changed`
    rather than `resolved` + `new`) and then runs of digits (`92% full` ->
    `#% full`).
    """
    masked = _MAC_RE.sub("<mac>", text)
    return _DIGITS_RE.sub("#", masked)


def _finding_key(finding: dict) -> str:
    """Identity key excludes severity so WARN -> CRIT diffs as `changed`."""
    return f"{finding['domain']}|{mask_numbers(finding['detail'])}"


def _subject(finding: dict) -> str:
    """What a finding is about: its text before the last ": "."""
    return finding["detail"].rpartition(": ")[0]


def _pair_by_subject(base: list, curr: list) -> list:
    """Order `curr` so that each finding sits opposite the baseline finding
    with the same subject, where there is one.

    Findings whose masked text is equal pair by position. That is right for
    "92% full" against "94% full", and wrong for two servers named db1 and
    db2: with db1 removed, db2 would be compared with db1. Only the order
    changes; findings with no namesake still pair by position, as before
    (an extension whose version, and so its subject, changed is one change).
    """
    if len(base) < 2 and len(curr) < 2:
        return curr
    slots: list = [None] * len(base)
    rest = []
    for c in curr:
        subject = _subject(c)
        idx = next(
            (
                i
                for i, b in enumerate(base)
                if slots[i] is None and subject and _subject(b) == subject
            ),
            None,
        )
        if idx is None:
            rest.append(c)
        else:
            slots[idx] = c
    if not any(s is not None for s in slots):
        return curr
    # Baseline findings left without a namesake are the resolved ones: move
    # them behind the paired ones, in step with `curr`.
    paired_idx = [i for i, s in enumerate(slots) if s is not None]
    unpaired_idx = [i for i, s in enumerate(slots) if s is None]
    base[:] = [base[i] for i in paired_idx] + [base[i] for i in unpaired_idx]
    return [slots[i] for i in paired_idx] + rest


def _exact_tuple(finding: dict) -> tuple[str, str, str]:
    return (finding["severity"], finding["domain"], finding["detail"])


@contextmanager
def _state_lock(path: Path):
    """Advisory lock serializing append + prune across threads and processes."""
    if fcntl is None:
        yield
        return
    lock_path = path.parent / f".{path.name}.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def record_run(
    script_name: str, params: dict, status: str, findings: list[Finding]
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
        }
        path = _state_file(script_name)
        with _state_lock(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            _prune(path)
    except OSError:
        pass


def _prune(path: Path) -> None:
    """Atomically rewrite the state file to its most recent PRUNE_TO lines."""
    tmp_name: str | None = None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) <= MAX_RECORDS:
            return
        payload = "\n".join(lines[-PRUNE_TO:]) + "\n"
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as tmp:
            tmp_name = tmp.name
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(payload)
        os.replace(tmp_name, path)
    except OSError:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _parse_lines(lines: list[str]) -> list[dict]:
    runs = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("v", 0) <= SCHEMA_VERSION:
            runs.append(rec)
    return runs


def load_runs(script_name: str) -> list[dict]:
    """All stored runs for a script, oldest first. Corrupt lines skipped."""
    try:
        lines = _state_file(script_name).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return _parse_lines(lines)


def list_recorded_scripts() -> list[ScriptHistorySummary]:
    """List every script with recorded baseline history."""
    summaries: list[ScriptHistorySummary] = []
    try:
        d = state_dir()
        if not d.is_dir():
            return []
        files = sorted(d.glob("*.jsonl"))
    except OSError:
        return []

    for f in files:
        script_name = f"{f.stem}.sh"
        try:
            runs = _parse_lines(f.read_text(encoding="utf-8").splitlines())
        except OSError:
            continue
        if not runs:
            continue
        latest = runs[-1]
        summaries.append(
            {
                "script": script_name,
                "run_count": len(runs),
                "latest_ts": latest.get("ts"),
                "latest_status": latest.get("status"),
            }
        )
    return summaries


def get_history(
    script: str | None = None,
    limit: int = 10,
    tool_to_script: dict[str, str] | None = None,
) -> HistoryResult:
    """Return stored run history for a script/tool, or list recorded baselines."""
    clamped = max(1, min(int(limit), 50))
    available = list_recorded_scripts()

    if not script or not script.strip():
        note = (
            f"{len(available)} script(s) have recorded baseline history. "
            "Pass `script` (tool name or script name) to inspect runs."
            if available
            else (
                "No baseline history recorded yet. "
                "Run any read-only diagnostic tool first."
            )
        )
        return {
            "script": None,
            "runs": [],
            "available": available,
            "note": note,
        }

    key = script.strip()
    if tool_to_script and key in tool_to_script:
        resolved = tool_to_script[key]
    else:
        if not _SAFE_SCRIPT_RE.match(key) or ".." in key:
            raise ValueError(
                f"Invalid script/tool name {script!r}; pass a registered tool name "
                "(e.g. 'quick_health_check') or script name "
                "(e.g. 'mac-quick-health.sh')."
            )
        resolved = key if key.endswith(".sh") else f"{key}.sh"

    raw_runs = load_runs(resolved)[-clamped:]
    runs: list[HistoryRun] = [
        {
            "ts": str(r.get("ts", "")),
            "params": r.get("params") if isinstance(r.get("params"), dict) else {},
            "status": str(r.get("status", "unknown")),
            "findings": list(r.get("findings", [])),
        }
        for r in raw_runs
    ]
    note = (
        f"Showing {len(runs)} most recent run(s) for {resolved} (oldest to newest)."
        if runs
        else f"No recorded runs found for {resolved}."
    )
    return {
        "script": resolved,
        "runs": runs,
        "available": available,
        "note": note,
    }


def compute_delta(
    script_name: str, params: dict, status: str, findings: list[Finding]
) -> Delta | None:
    """Diff current findings against the most recent comparable run.

    Comparisons prefer runs with identical params; with no param-identical
    run, fall back to the most recent run and flag params_mismatch. Returns
    None when no baseline file exists yet, or `{"error": ...}` if state
    storage is unreadable.
    """
    path = _state_file(script_name)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return {"error": f"state unreadable ({exc.__class__.__name__})"}

    runs = _parse_lines(lines)
    if not runs:
        return None
    same_params = [r for r in runs if r.get("params") == params]
    params_mismatch = not same_params
    baseline = (same_params or runs)[-1]

    base_findings: list[Finding] = list(baseline.get("findings", []))
    curr_findings: list[Finding] = list(findings)

    # 1. Cancel out exact 1-for-1 unchanged findings so multi-item domains
    #    never overwrite each other in a dict comprehension.
    base_remaining = list(base_findings)
    curr_remaining: list[Finding] = []
    for f in curr_findings:
        target = _exact_tuple(f)
        matched_idx = next(
            (i for i, b in enumerate(base_remaining) if _exact_tuple(b) == target),
            None,
        )
        if matched_idx is not None:
            base_remaining.pop(matched_idx)
        else:
            curr_remaining.append(f)

    # 2. Group remaining findings by normalized key (domain + masked detail)
    #    so numeric shifts and severity transitions pair up as `changed`.
    base_by_key: dict[str, list[Finding]] = defaultdict(list)
    for b in base_remaining:
        base_by_key[_finding_key(b)].append(b)

    curr_by_key: dict[str, list[Finding]] = defaultdict(list)
    for c in curr_remaining:
        curr_by_key[_finding_key(c)].append(c)

    new: list[Finding] = []
    resolved: list[Finding] = []
    changed: list[ChangedFinding] = []

    seen_keys = list(dict.fromkeys([*curr_by_key.keys(), *base_by_key.keys()]))
    for k in seen_keys:
        b_list = base_by_key.get(k, [])
        c_list = _pair_by_subject(b_list, curr_by_key.get(k, []))
        paired = min(len(b_list), len(c_list))
        for i in range(paired):
            b_item = b_list[i]
            c_item = c_list[i]
            change: ChangedFinding = {
                "key": k,
                "was": b_item["detail"],
                "now": c_item["detail"],
            }
            if b_item["severity"] != c_item["severity"]:
                change["severity_change"] = (
                    f"{b_item['severity']} -> {c_item['severity']}"
                )
            changed.append(change)
        new.extend(c_list[paired:])
        resolved.extend(b_list[paired:])

    delta: Delta = {
        "compared_to": baseline.get("ts"),
        "params_mismatch": params_mismatch,
        "new": new,
        "resolved": resolved,
        "changed": changed,
    }
    if baseline.get("status") != status:
        delta["status_change"] = f"{baseline.get('status')} -> {status}"
    return delta
