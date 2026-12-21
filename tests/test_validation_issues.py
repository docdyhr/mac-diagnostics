"""Regression tests for the 2026-12-19 end-to-end validation run (#29-#43).

One section per issue. Each test pins the behaviour the issue asked for, or,
where the issue's reading of the evidence was wrong, the behaviour the evidence
supports (#30: `tmutil latestbackup` reports a mount failure when no
destination is configured, so that failure is not a sign that one exists).
All paths, names and credentials are synthetic.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mac_diagnostics_mcp import state
from mac_diagnostics_mcp.runner import (
    CHECK_RE,
    SCRIPTS_DIR,
    extract_checks,
    extract_findings,
    extract_metrics,
    run_diagnostic_structured,
)
from mac_diagnostics_mcp.triage import triage_plan

FIXTURES = Path(__file__).parent / "fixtures"
RUNNER = "mac_diagnostics_mcp.runner"
DARWIN_ONLY = pytest.mark.skipif(sys.platform != "darwin", reason="BSD userland")


def _details(findings, severity=None, domain=None):
    return [
        f["detail"]
        for f in findings
        if (severity is None or f["severity"] == severity)
        and (domain is None or f["domain"] == domain)
    ]


def _checks(output: str) -> dict:
    return {c["name"]: c for c in extract_checks(output)}


def _fixture_findings(script: str, text: str, tmp_path: Path) -> list:
    fixture = tmp_path / f"{script}.fixture.txt"
    fixture.write_text(text, encoding="utf-8")
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / script), "--stdout"],
        env={**os.environ, "MAC_DIAG_FINDINGS_FIXTURE": str(fixture)},
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return extract_findings(res.stdout)


def _normalize_backup(function: str, *args: str, fixture: str) -> str:
    raw = (FIXTURES / "backup" / fixture).read_text(encoding="utf-8")
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'set -euo pipefail; source "$1"; shift; "$@"',
            "_",
            str(SCRIPTS_DIR / "lib-backup.sh"),
            function,
            *args,
        ],
        input=raw,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return res.stdout


def _probe(tmp_path: Path, body: str, **env_extra) -> subprocess.CompletedProcess:
    """Run a throwaway script built on the shared libraries, in --stdout mode."""
    script = tmp_path / "mac-probe.sh"
    script.write_text(
        f"""#!/bin/bash
set -euo pipefail
SCRIPT_DIR="{SCRIPTS_DIR}"
source "$SCRIPT_DIR/lib-findings.sh"
source "$SCRIPT_DIR/lib-common.sh"
STDOUT_MODE=1
emit_findings() {{ :; }}
init_report mac-probe "macOS Probe Report"
{body}
collect_jobs
print_skipped_checks >> "$REPORT"
finish_report
""",
        encoding="utf-8",
    )
    env = {k: v for k, v in os.environ.items() if k != "MAC_DIAG_FULL_COMMANDS"}
    env.update(env_extra)
    return subprocess.run(
        ["/bin/bash", str(script)],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
        env=env,
    )


# --- #31: a probe that ran but read nothing is not CHECK:OK -----------------


def test_check_state_downgrades_a_run_that_could_not_read_its_datum(tmp_path):
    res = _probe(
        tmp_path,
        """
run "Reads fine" bash -c 'echo VALUE: 3'
run "Cannot read" bash -c 'echo VALUE: unknown
  echo "CHECK_STATE: unknown value could not be read (access_denied)"'
run "Found a problem" bash -c 'echo "CHECK_STATE: issue two items failed"'
run "Not applicable" bash -c 'echo "CHECK_STATE: skipped nothing configured"'
run "Last one wins" bash -c 'echo "CHECK_STATE: unknown first"
  echo "CHECK_STATE: skipped second"'
run "Command failed" bash -c 'echo "CHECK_STATE: skipped ignored"; exit 3'
run "Not a declaration" bash -c 'echo "  CHECK_STATE: unknown indented"
  echo "CHECK_STATE: bogus x"'
""",
    )
    checks = _checks(res.stdout)
    assert checks["run_reads_fine"]["result"] == "ok"
    assert checks["run_cannot_read"]["result"] == "unknown"
    assert "access_denied" in checks["run_cannot_read"]["reason"]
    assert checks["run_found_a_problem"] == {
        "name": "run_found_a_problem",
        "result": "issue",
        "reason": "two items failed",
    }
    assert checks["run_not_applicable"]["result"] == "skipped"
    assert checks["run_last_one_wins"]["result"] == "skipped"
    assert checks["run_last_one_wins"]["reason"] == "second"
    # A non-zero exit is still the stronger statement.
    assert checks["run_command_failed"]["result"] == "unknown"
    assert "command exited 3" in checks["run_command_failed"]["reason"]
    assert checks["run_not_a_declaration"]["result"] == "ok"


def test_backup_unreadable_probes_are_unknown_checks(tmp_path):
    """#31's examples: latest-backup and snapshot reads that failed."""
    tmutil = """#!/bin/sh
case "$1" in
  destinationinfo)
    printf 'Name          : Example Backup\\n'
    printf 'Mount Point   : /Volumes/ExampleBackup\\n'
    ;;
  status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;
  latestbackup) echo "tmutil: latestbackup: Operation not permitted"; exit 1 ;;
  listlocalsnapshots)
    echo "tmutil: listlocalsnapshots: Operation not permitted"
    exit 1
    ;;
esac
"""
    env, _ = _backup_env(tmp_path, tmutil)
    res = _run_backup(env)
    checks = _checks(res.stdout)
    assert checks["run_latest_backup"]["result"] == "unknown"
    assert "access_denied" in checks["run_latest_backup"]["reason"]
    assert checks["run_local_apfs_snapshots"]["result"] == "unknown"
    assert checks["run_time_machine_configuration_and_status"]["result"] == "ok"
    assert "LAST_BACKUP_ERROR: access_denied" in res.stdout
    warns = _details(extract_findings(res.stdout), "WARN", "backup")
    assert any("tmutil was refused permission" in d for d in warns)


CONFIG_CHECK = "run_time_machine_configuration_and_status"

HEALTHY_NO_DESTINATION = """#!/bin/sh
case "$1" in
  destinationinfo) echo "tmutil: No destinations configured." ;;
  status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;
  latestbackup) : ;;
  listlocalsnapshots) : ;;
esac
"""


def _stub_defaults(tmp_path: Path, body: str) -> None:
    stub = tmp_path / "bin" / "defaults"
    stub.write_text(body)
    stub.chmod(0o755)


def test_odd_auto_backup_value_makes_the_configuration_check_unknown(tmp_path):
    """Same class as #31: the WARN said "could not be read", the check said ok."""
    env, _ = _backup_env(tmp_path, HEALTHY_NO_DESTINATION, prefs=True)
    _stub_defaults(tmp_path, "#!/bin/sh\necho maybe\n")
    res = _run_backup(env)
    assert "AUTO_BACKUP: unknown" in res.stdout
    check = _checks(res.stdout)[CONFIG_CHECK]
    assert check["result"] == "unknown"
    assert check["reason"] == (
        "Time Machine automatic-backup setting could not be determined"
    )
    warns = _details(extract_findings(res.stdout), "WARN", "backup")
    assert any("automatic-backup setting could not be read" in d for d in warns)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a mode-000 file")
def test_unreadable_preferences_make_the_configuration_check_unknown(tmp_path):
    """The live case: the preferences file exists but cannot be opened."""
    env, _ = _backup_env(tmp_path, HEALTHY_NO_DESTINATION, prefs=True)
    plist = Path(env["MAC_DIAG_TM_PREFS_DOMAIN"] + ".plist")
    assert plist.exists()
    plist.chmod(0o000)
    try:
        res = _run_backup(env)
    finally:
        plist.chmod(0o600)
    assert "AUTO_BACKUP: unknown" in res.stdout
    check = _checks(res.stdout)[CONFIG_CHECK]
    assert check["result"] == "unknown"
    assert "automatic-backup setting" in check["reason"]


def test_absent_auto_backup_key_keeps_the_configuration_check_ok(tmp_path):
    """not_set is a fact about the configuration, not a failed read."""
    for prefs in (False, True):
        root = tmp_path / f"prefs-{prefs}"
        root.mkdir()
        env, _ = _backup_env(root, HEALTHY_NO_DESTINATION, prefs=prefs)
        res = _run_backup(env)
        assert "AUTO_BACKUP: not_set" in res.stdout
        assert _checks(res.stdout)[CONFIG_CHECK]["result"] == "ok"


def test_unreadable_running_state_makes_the_configuration_check_unknown(tmp_path):
    tmutil = HEALTHY_NO_DESTINATION.replace(
        "status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;",
        'status) echo "tmutil: status: Operation not permitted"; exit 1 ;;',
    )
    assert "Operation not permitted" in tmutil
    env, _ = _backup_env(tmp_path, tmutil)
    res = _run_backup(env)
    assert "BACKUP_RUNNING: unknown" in res.stdout
    check = _checks(res.stdout)[CONFIG_CHECK]
    assert check["result"] == "unknown"
    assert check["reason"] == "Time Machine running state could not be determined"


def test_unreadable_reachability_makes_the_configuration_check_unknown(tmp_path):
    """A configured destination whose mount point cannot be used for a probe."""
    tmutil = """#!/bin/sh
case "$1" in
  destinationinfo)
    printf 'Name          : Example Backup\\n'
    printf 'Mount Point   : relative/ExampleBackup\\n'
    ;;
  status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;
  latestbackup) echo "/Volumes/ExampleBackup/2026-12-19-030405.backup" ;;
  listlocalsnapshots) : ;;
esac
"""
    env, _ = _backup_env(tmp_path, tmutil)
    res = _run_backup(env)
    assert "DESTINATION_MOUNT_POINT: invalid" in res.stdout
    assert "DESTINATION_REACHABILITY: unknown" in res.stdout
    check = _checks(res.stdout)[CONFIG_CHECK]
    assert check["result"] == "unknown"
    assert check["reason"] == (
        "Time Machine destination reachability could not be determined"
    )


def test_configuration_check_names_every_value_it_could_not_read(tmp_path):
    """One CHECK_STATE line: the last one wins, so the reasons are joined."""
    tmutil = """#!/bin/sh
case "$1" in
  destinationinfo) echo "tmutil: destinationinfo: Operation not permitted"; exit 1 ;;
  status) echo "tmutil: status: Operation not permitted"; exit 1 ;;
  latestbackup) : ;;
  listlocalsnapshots) : ;;
esac
"""
    env, _ = _backup_env(tmp_path, tmutil, prefs=True)
    _stub_defaults(tmp_path, "#!/bin/sh\necho maybe\n")
    res = _run_backup(env)
    assert "DESTINATION: unknown" in res.stdout
    check = _checks(res.stdout)[CONFIG_CHECK]
    assert check["result"] == "unknown"
    # Reachability follows from the unknown destination; it is not listed twice.
    assert check["reason"] == (
        "Time Machine destination, running state, automatic-backup setting "
        "could not be determined"
    )
    declared = [
        line
        for line in res.stdout.splitlines()
        if line.startswith("CHECK_STATE: unknown Time Machine ")
    ]
    assert len(declared) == 1, declared


def _stub_log(tmp_path: Path, body: str) -> None:
    stub = tmp_path / "bin" / "log"
    stub.write_text(body)
    stub.chmod(0o755)


REFUSED_LOG = (
    "#!/bin/sh\necho 'log: Could not open log store: Operation not permitted'\n"
)


def test_refused_failure_log_scan_is_an_unknown_check(tmp_path):
    """`log show` can refuse with exit 0; the scan then read nothing."""
    env, _ = _backup_env(tmp_path, HEALTHY_NO_DESTINATION)
    _stub_log(tmp_path, REFUSED_LOG)
    res = _run_backup(env, "--deep")
    assert "BACKUP_FAILURE_LOG_STATE: unavailable" in res.stdout
    assert "BACKUP_FAILURE_EVENTS: unknown" in res.stdout
    check = _checks(res.stdout)["run_time_machine_failure_events_backupd_last_24h"]
    assert check["result"] == "unknown"
    assert check["reason"] == "backupd failure-event logs could not be read"


_UNKNOWN_MARKER = re.compile(r"^[A-Z][A-Z_]*: unknown$")

EVERYTHING_REFUSED = """#!/bin/sh
echo "tmutil: $1: Operation not permitted"
exit 1
"""

INVALID_MOUNT_POINT = """#!/bin/sh
case "$1" in
  destinationinfo)
    printf 'Name          : Example Backup\\n'
    printf 'Mount Point   : relative/ExampleBackup\\n'
    ;;
  status) echo "garbled" ;;
  latestbackup) echo "/Volumes/ExampleBackup/not-a-backup-name" ;;
  listlocalsnapshots) echo "unexpected line" ;;
esac
"""


@pytest.mark.parametrize(
    ("tmutil", "defaults", "min_unknown"),
    [
        (EVERYTHING_REFUSED, "#!/bin/sh\necho maybe\n", 6),
        (INVALID_MOUNT_POINT, "#!/bin/sh\necho 2\n", 5),
        (HEALTHY_NO_DESTINATION, "#!/bin/sh\necho maybe\n", 2),
    ],
    ids=["everything-refused", "invalid-mount-and-garbled", "odd-setting-and-log"],
)
def test_no_backup_probe_reports_ok_over_an_unknown_value(
    tmp_path, tmutil, defaults, min_unknown
):
    """The class behind #31: a probe printed `X: unknown` and its check said ok.

    Walks the report job by job (a CHECK line closes a job). It sees only the
    values these three stub sets drive to `unknown`; a new marker needs a stub
    that fails it.
    """
    env, _ = _backup_env(tmp_path, tmutil, prefs=True)
    _stub_defaults(tmp_path, defaults)
    _stub_log(tmp_path, REFUSED_LOG)
    res = _run_backup(env, "--deep")
    pending: list[str] = []
    seen = 0
    closed = 0
    offenders = []
    for line in res.stdout.splitlines():
        if _UNKNOWN_MARKER.match(line):
            pending.append(line)
            seen += 1
        elif line.startswith("CHECK:"):
            closed += 1
            if line.startswith("CHECK:OK:") and pending:
                offenders.append((line, pending))
            pending = []
    # The fixture must actually produce unknown values, inside jobs.
    assert seen >= min_unknown, res.stdout
    assert closed >= 5
    assert not pending, f"unknown markers outside any job: {pending}"
    assert not offenders


# --- #33: reports no longer embed script source, paths or raw tmutil text ---


def test_stdout_report_shows_a_command_summary_not_the_script_body(tmp_path):
    body = """
run "Inline" bash -c '
  echo first-body-line
  echo "$1" >/dev/null
' _ "$SCRIPT_DIR"
run "One liner" echo "$HOME/some/file"
"""
    res = _probe(tmp_path, body, HOME=str(tmp_path))
    echoed = [ln for ln in res.stdout.splitlines() if ln.startswith("$ ")]
    assert "$ bash -c <inline script, 4 lines>" in echoed
    assert "$ echo ~/some/file" in echoed
    assert not any("first-body-line" in ln for ln in echoed)
    # The checkout path of the scripts never reaches the report.
    assert str(SCRIPTS_DIR) not in res.stdout

    full = _probe(tmp_path, body, HOME=str(tmp_path), MAC_DIAG_FULL_COMMANDS="1")
    assert "$   echo first-body-line" in full.stdout
    assert f"$  _ {SCRIPTS_DIR}" in full.stdout


def test_failed_command_names_only_its_summary(tmp_path):
    res = _probe(
        tmp_path,
        """
run "Broken" bash -c '
  true || echo NEEDLE-IN-BODY
  exit 7'
""",
    )
    assert "NEEDLE-IN-BODY" not in res.stdout
    assert "Command timed out or failed: bash -c <inline script, 3 lines>" in res.stdout
    assert _checks(res.stdout)["run_broken"]["result"] == "unknown"


def test_long_command_line_is_cut_with_a_count(tmp_path):
    res = _probe(tmp_path, f'run "Long" echo {"x" * 300}')
    line = next(ln for ln in res.stdout.splitlines() if ln.startswith("$ echo "))
    assert line.endswith("... (+145 chars)")
    assert len(line) < 200


def test_backup_report_never_carries_raw_tmutil_error_text(tmp_path):
    tmutil = """#!/bin/sh
case "$1" in
  destinationinfo)
    printf 'Name          : Example Backup\\n'
    printf 'Mount Point   : /Volumes/ExampleBackup\\n'
    ;;
  status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;
  latestbackup)
    printf '%s' 'Failed to mount backup destination, error: Error Domain='
    printf '%s' 'com.apple.backupd.ErrorDomain Code=17 '
    printf '%s\n' '"Failed to mount destination PRIVATE-NAS-NAME."'
    ;;
  listlocalsnapshots) : ;;
esac
"""
    env, log_marker = _backup_env(tmp_path, tmutil)
    res = _run_backup(env)
    assert "PRIVATE-NAS-NAME" not in res.stdout
    assert "Error Domain" not in res.stdout
    assert "LAST_BACKUP: unknown" in res.stdout
    assert "LAST_BACKUP_ERROR: mount_failed" in res.stdout
    # A configured destination that cannot be mounted is a real trigger.
    assert log_marker.exists()
    warns = _details(extract_findings(res.stdout), "WARN", "backup")
    assert any("tmutil could not mount the backup destination" in d for d in warns)
    assert not any("Full Disk Access" in d for d in warns)


# --- #29 / #30: no destination, mount failure, and what "none" means --------

NO_DESTINATION_MACOS27 = """#!/bin/sh
case "$1" in
  destinationinfo) echo "tmutil: No destinations configured." ;;
  status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;
  latestbackup)
    printf '%s' 'Failed to mount backup destination, error: Error Domain='
    printf '%s' 'com.apple.backupd.ErrorDomain Code=17 '
    printf '%s\n' '"Failed to mount destination."'
    ;;
  listlocalsnapshots)
    echo "Snapshots for volume group containing disk /:"
    echo "com.apple.os.update-0000000000000000000000000000000000000000"
    ;;
esac
"""


def _backup_env(tmp_path: Path, tmutil: str, prefs: bool = False):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name, body in (("tmutil", tmutil), ("defaults", "#!/bin/sh\nexit 1\n")):
        stub = bindir / name
        stub.write_text(body)
        stub.chmod(0o755)
    log_marker = tmp_path / "log-called"
    log = bindir / "log"
    log.write_text(
        "#!/bin/sh\n"
        'printf called > "$BACKUP_TEST_LOG_MARKER"\n'
        "printf '%s\\n' '2026-12-19 backupd: Backup completed successfully'\n"
    )
    log.chmod(0o755)
    domain = tmp_path / "prefs" / "com.apple.TimeMachine"
    if prefs:
        domain.parent.mkdir(exist_ok=True)
        domain.with_suffix(".TimeMachine.plist").write_text("stub")
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "BACKUP_TEST_LOG_MARKER": str(log_marker),
        "MAC_DIAG_TM_PREFS_DOMAIN": str(domain),
    }
    # With the full command echo the script body, marker literals included,
    # is part of stdout, and an `in res.stdout` check could not fail.
    env.pop("MAC_DIAG_FULL_COMMANDS", None)
    return env, log_marker


def _run_backup(env: dict, *args: str):
    return subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "mac-backup.sh"), "--stdout", *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )


def test_mount_failure_with_no_destination_is_none_not_unknown():
    """macOS 27.3: latestbackup prints this, exit 0, when nothing is configured."""
    with_none = _normalize_backup(
        "backup_normalize_latest", "0", "none", fixture="latest-mount-failed.txt"
    )
    assert with_none.splitlines() == [
        "LAST_BACKUP: none",
        "LAST_BACKUP_AGE_DAYS: none",
        "LAST_BACKUP_AGE_STATUS: not_applicable",
    ]
    for destination in ("configured", "unknown", ""):
        out = _normalize_backup(
            "backup_normalize_latest",
            "0",
            destination,
            fixture="latest-mount-failed.txt",
        )
        assert "LAST_BACKUP: unknown" in out
        assert "LAST_BACKUP_ERROR: mount_failed" in out
    # A permission refusal is never read as "nothing to back up".
    denied = _normalize_backup(
        "backup_normalize_latest", "1", "none", fixture="latest-denied.txt"
    )
    assert "LAST_BACKUP: unknown" in denied
    assert "LAST_BACKUP_ERROR: access_denied" in denied


def test_macos27_no_destination_wording_is_recognised():
    out = _normalize_backup(
        "backup_normalize_destination", "0", fixture="destination-none-macos27.txt"
    )
    assert out.strip() == "DESTINATION: none"


def test_no_destination_run_is_one_crit_with_an_honest_skip_reason(tmp_path):
    env, log_marker = _backup_env(tmp_path, NO_DESTINATION_MACOS27)
    res = _run_backup(env)
    assert not log_marker.exists()
    assert "LAST_BACKUP: none" in res.stdout
    assert "LAST_BACKUP_ERROR" not in res.stdout
    assert "LOCAL_SNAPSHOTS: 0" in res.stdout
    assert (
        "SKIPPED: Time Machine failed-attempt log scan "
        "(no Time Machine destination configured; use --deep to force)" in res.stdout
    )
    findings = extract_findings(res.stdout)
    # CRIT, or WARN on a machine that has third-party backup software
    # installed: either way it is the one finding above INFO.
    raised = _details(findings, "CRIT", "backup") + _details(findings, "WARN", "backup")
    assert len(raised) == 1
    assert raised[0].startswith(
        "no Time Machine destination configured — Time Machine backups cannot run"
    )
    infos = _details(findings, "INFO", "backup")
    assert any(
        "scan skipped (no Time Machine destination configured; deep=true forces it)"
        in d
        for d in infos
    )
    # #29: the old text blamed a missing trigger.
    assert not any("no stale/unknown trigger" in d for d in _details(findings))
    assert not any("automatic-backup" in d for d in _details(findings))
    checks = _checks(res.stdout)
    assert checks["run_latest_backup"]["result"] == "skipped"
    assert checks["run_local_apfs_snapshots"]["result"] == "ok"
    scan = checks["run_time_machine_failed_attempt_log_scan"]
    assert scan["result"] == "skipped"
    assert scan["reason"].startswith("no Time Machine destination configured")


def test_none_contradicted_by_a_backup_path_is_not_a_crit(tmp_path):
    """The one case where tmutil's "no destination" cannot be the whole story."""
    tmutil = """#!/bin/sh
case "$1" in
  destinationinfo) echo "tmutil: No destinations configured." ;;
  status) printf 'Backup session status:\\n{\\n    Running = 0;\\n}\\n' ;;
  latestbackup) echo "/Volumes/ExampleBackup/2020-01-02-030405.backup" ;;
  listlocalsnapshots) : ;;
esac
"""
    env, log_marker = _backup_env(tmp_path, tmutil)
    res = _run_backup(env)
    findings = extract_findings(res.stdout)
    assert not _details(findings, "CRIT", "backup") or all(
        "no Time Machine destination configured" not in d
        for d in _details(findings, "CRIT", "backup")
    )
    assert any(
        "destination could not be determined" in d and "latest backup path exists" in d
        for d in _details(findings, "WARN", "backup")
    )
    # ...and the failure-log scan runs: this is exactly the unclear case.
    assert log_marker.exists()
    assert "SKIPPED: Time Machine failed-attempt log scan" not in res.stdout


def test_stale_trigger_skip_text_is_kept_for_a_healthy_destination(tmp_path):
    report = (
        "DESTINATION: Example Backup / /Volumes/ExampleBackup\n"
        "SKIPPED: Time Machine failed-attempt log scan "
        "(no trigger; use --deep to force)\n"
    )
    findings = _fixture_findings("mac-backup.sh", report, tmp_path)
    assert any(
        "scan skipped (no stale/unknown trigger; deep=true forces it)" in d
        for d in _details(findings, "INFO", "backup")
    )


@pytest.mark.parametrize(
    ("rc", "prefs_state", "raw", "expected"),
    [
        ("0", "readable", "1\n", "AUTO_BACKUP: 1"),
        ("0", "readable", "0\n", "AUTO_BACKUP: 0"),
        ("0", "readable", "maybe\n", "AUTO_BACKUP: unknown"),
        ("1", "readable", "", "AUTO_BACKUP: not_set"),
        ("1", "absent", "", "AUTO_BACKUP: not_set"),
        ("1", "unreadable", "", "AUTO_BACKUP: unknown"),
    ],
)
def test_auto_backup_absent_key_is_not_a_failed_read(rc, prefs_state, raw, expected):
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1"; backup_normalize_auto_backup "$2" "$3"',
            "_",
            str(SCRIPTS_DIR / "lib-backup.sh"),
            rc,
            prefs_state,
        ],
        input=raw,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    assert res.stdout.strip() == expected


def test_auto_backup_not_set_is_info_only_with_a_destination(tmp_path):
    configured = "DESTINATION: Example Backup\nAUTO_BACKUP: not_set\n"
    findings = _fixture_findings("mac-backup.sh", configured, tmp_path)
    assert any("not set in its preferences" in d for d in _details(findings, "INFO"))
    assert not any("could not be read" in d for d in _details(findings, "WARN"))
    none = "DESTINATION: none\nAUTO_BACKUP: not_set\nBACKUP_PRODUCT_COUNT: 0\n"
    findings = _fixture_findings("mac-backup.sh", none, tmp_path)
    assert not any("automatic-backup" in d for d in _details(findings))


def test_permission_refusal_without_a_destination_is_mentioned(tmp_path):
    report = (
        "DESTINATION: none\nLAST_BACKUP: unknown\n"
        "LAST_BACKUP_ERROR: access_denied\nBACKUP_PRODUCT_COUNT: 0\n"
    )
    findings = _fixture_findings("mac-backup.sh", report, tmp_path)
    assert len(_details(findings, "CRIT", "backup")) == 1
    assert any(
        "tmutil was refused permission for part of this audit" in d
        for d in _details(findings, "INFO", "backup")
    )


# --- #36: the snapshot header, and unknown is never zero --------------------


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("snapshots-header-os-update-only.txt", "LOCAL_SNAPSHOTS: 0"),
        ("snapshots-header-valid.txt", "LOCAL_SNAPSHOTS: 2"),
        ("snapshots-valid.txt", None),
    ],
)
def test_snapshot_list_header_is_not_malformed_output(fixture, expected):
    out = _normalize_backup("backup_normalize_snapshots", "0", fixture=fixture)
    assert "LOCAL_SNAPSHOTS: unknown" not in out
    assert "LOCAL_SNAPSHOTS_ERROR" not in out
    if expected:
        assert out.strip() == expected


def test_snapshot_list_errors_stay_unknown_with_a_class():
    denied = _normalize_backup(
        "backup_normalize_snapshots", "1", fixture="snapshots-denied.txt"
    )
    assert denied.splitlines() == [
        "LOCAL_SNAPSHOTS: unknown",
        "LOCAL_SNAPSHOTS_ERROR: access_denied",
    ]
    malformed = _normalize_backup(
        "backup_normalize_snapshots", "0", fixture="snapshots-malformed.txt"
    )
    assert "LOCAL_SNAPSHOTS: unknown" in malformed
    assert "LOCAL_SNAPSHOTS_ERROR: unparsed" in malformed


def test_storage_says_when_the_snapshot_count_is_unknown(tmp_path):
    findings = _fixture_findings(
        "mac-storage.sh", "BOOT_PCT: 40\nLOCAL_SNAPSHOTS: unknown\n", tmp_path
    )
    unknown = [f for f in findings if "snapshots could not be read" in f["detail"]]
    assert len(unknown) == 1
    assert unknown[0]["suggestion"] == "backup_audit"
    zero = _fixture_findings(
        "mac-storage.sh", "BOOT_PCT: 40\nLOCAL_SNAPSHOTS: 0\n", tmp_path
    )
    assert not any("snapshot" in d for d in _details(zero))


# --- #35 / #37: decimal GB, and a du pass that reports what it missed --------


def test_storage_sizes_are_decimal_gb_as_finder_shows_them(tmp_path):
    """24616 MiB was reported as "24 GB"; Finder calls it 25.8 GB."""
    report = (
        "BOOT_PCT: 40\n"
        "CONSUMER_MB: /Users/test/.ollama/models 24616\n"
        "CONSUMER_MB: /Users/test/at-warn 9537\n"
        "CONSUMER_MB: /Users/test/below-warn 9536\n"
        "CONSUMER_MB: /Users/test/at-info 4769\n"
        "CONSUMER_MB: /Users/test/below-info 4768\n"
    )
    findings = _fixture_findings("mac-storage.sh", report, tmp_path)
    warns = _details(findings, "WARN", "storage")
    infos = _details(findings, "INFO", "storage")
    assert "/Users/test/.ollama/models is using ~25.8 GB" in warns
    assert "/Users/test/at-warn is using ~10.0 GB" in warns
    assert "/Users/test/below-warn is using ~10.0 GB" in infos
    assert "/Users/test/at-info is using ~5.0 GB" in infos
    assert not any("below-info" in d for d in _details(findings))
    assert not any("GiB" in d for d in _details(findings))


def _format_du_report(tmp_path: Path, du_lines: str, used_kb: str, deep: str = "0"):
    home = tmp_path / "home"
    (home / "Documents").mkdir(parents=True)
    heavy = tmp_path / "heavy.txt"
    heavy.write_text(
        f"{home}/Library/Caches\n{home}/.cache\n{home}/Downloads\n/Applications\n"
    )
    entries = tmp_path / "entries.txt"
    entries.write_text(
        f"{home}/.cache\n{home}/Downloads\n{home}/Programming\n{home}/big\n"
    )
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1/lib-common.sh"; source "$1/lib-storage.sh"; shift; '
            'storage_format_report "$@"',
            "_",
            str(SCRIPTS_DIR),
            str(home),
            str(heavy),
            str(entries),
            "40",
            "45",
            used_kb,
            deep,
        ],
        input=du_lines.replace("HOME", str(home)),
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    return res.stdout.replace(str(home), "/Users/test")


DU_LINES = """DU|2000|ok|HOME/Library/Caches
DU|unknown|timeout|HOME/.cache
DU|6000|partial|HOME/Downloads
DU|10000|ok|/Applications
DU|5000|ok|HOME/Programming
"""


def test_du_report_counts_each_directory_once_and_names_what_it_missed(tmp_path):
    out = _format_du_report(tmp_path, DU_LINES, "102400000")
    lines = out.splitlines()
    assert "CONSUMER_MB: /Users/test/.cache unknown" in lines
    assert "CONSUMER_STATE: /Users/test/.cache timeout" in lines
    assert "CONSUMER_STATE: /Users/test/Downloads partial" in lines
    assert "HOME_ENTRY_MB: ~/Downloads 6000" in lines
    assert "HOME_ENTRY_STATE: ~/big budget" in lines
    assert "HOME_ENTRIES_SKIPPED: Documents" in lines
    # Largest first, unsized last.
    order = [ln.split()[1] for ln in lines if ln.startswith("HOME_ENTRY_MB: ")]
    assert order[:2] == ["~/Downloads", "~/Programming"]
    assert sorted(order[2:]) == ["~/.cache", "~/big"]
    # Downloads is on both lists and counted once: 2000 + 10000 + 6000 + 5000.
    assert "MEASURED_MB: 23000" in lines
    assert "VOLUME_USED_MB: 100000" in lines
    assert "MEASURED_PCT_OF_USED: 23" in lines
    # .cache is on both lists too: one check line, one count.
    assert "UNSIZED_COUNT: 2" in lines
    checks = _checks(out)
    assert checks["du_home_cache"]["result"] == "unknown"
    assert checks["du_home_cache"]["reason"] == "du timed out after 40s"
    # Never reported by the pool at all: the budget ran out.
    assert "45s time budget of the pass ran out" in checks["du_home_big"]["reason"]
    assert len([ln for ln in lines if ln.startswith("CHECK:")]) == 2


def test_du_report_without_a_volume_figure_claims_no_percentage(tmp_path):
    out = _format_du_report(tmp_path, DU_LINES, "unknown", deep="1")
    assert "VOLUME_USED_MB: unknown" in out
    assert "MEASURED_PCT_OF_USED: unknown" in out
    assert "HOME_ENTRIES_SKIPPED" not in out


def test_storage_findings_from_a_bounded_du_report(tmp_path):
    report = "BOOT_PCT: 40\n" + _format_du_report(tmp_path, DU_LINES, "102400000")
    findings = _fixture_findings("mac-storage.sh", report, tmp_path)
    infos = _details(findings, "INFO", "storage")
    assert "/Applications is using ~10.5 GB" in _details(findings, "WARN", "storage")
    assert (
        "/Users/test/Downloads is using at least ~6.3 GB "
        "(some subfolders could not be read)" in infos
    )
    assert any(d.startswith("/Users/test/.cache size timed out (>40s)") for d in infos)
    assert "largest home folders: ~/Downloads 6.3 GB, ~/Programming 5.2 GB" in infos
    assert any(d.startswith("2 home folder(s) could not be sized") for d in infos)
    coverage = [f for f in findings if "sized directories account for" in f["detail"]]
    assert len(coverage) == 1
    assert coverage[0]["detail"].startswith(
        "sized directories account for about 23% of the 104.9 GB used on the data "
        "volume (24.1 GB sized, 2 not sized)"
    )
    assert coverage[0]["suggestion"] == "storage_breakdown(deep=true)"


def test_storage_budget_and_error_states_are_worded_apart(tmp_path):
    report = (
        "BOOT_PCT: 40\nDU_TIMEOUT_SECS: 40\n"
        "CONSUMER_MB: /Users/test/late unknown\n"
        "CONSUMER_STATE: /Users/test/late budget\n"
        "CONSUMER_MB: /Users/test/odd unknown\n"
        "CONSUMER_STATE: /Users/test/odd error\n"
    )
    infos = _details(_fixture_findings("mac-storage.sh", report, tmp_path), "INFO")
    assert "/Users/test/late not sized — the time budget of the pass ran out" in infos
    assert "/Users/test/odd could not be sized" in infos


@DARWIN_ONLY
def test_storage_run_sizes_the_home_folder_and_leaves_protected_folders(tmp_path):
    home = tmp_path / "home"
    for name in ("Projects", ".hidden-tool", "Documents", "Library/Caches"):
        (home / name).mkdir(parents=True)
    (home / "Projects" / "blob").write_bytes(b"\0" * (3 * 1024 * 1024))
    (home / "Documents" / "private").write_bytes(b"\0" * (2 * 1024 * 1024))
    (home / "link").symlink_to(home / "Projects")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    tmutil = bindir / "tmutil"
    tmutil.write_text("#!/bin/sh\necho 'tmutil: Operation not permitted'\nexit 1\n")
    tmutil.chmod(0o755)
    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{bindir}:{os.environ['PATH']}",
        # /Applications and /Library/Caches are on the list too: keep it short.
        "STORAGE_DU_TIMEOUT_SECS": "3",
        "STORAGE_DU_BUDGET_SECS": "4",
    }
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "mac-storage.sh"), "--stdout"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    out = res.stdout
    assert re.search(r"^HOME_ENTRY_MB: ~/Projects [3-9]$", out, re.MULTILINE)
    assert re.search(r"^HOME_ENTRY_MB: ~/\.hidden-tool \d+$", out, re.MULTILINE)
    assert "HOME_ENTRY_MB: ~/link" not in out
    # Privacy-protected: named as skipped, not walked without --deep.
    assert "HOME_ENTRY_MB: ~/Documents" not in out
    assert "HOME_ENTRY_MB: ~/Library" not in out
    assert re.search(r"^HOME_ENTRIES_SKIPPED: Documents, Library$", out, re.MULTILINE)
    assert re.search(r"^MEASURED_MB: \d+$", out, re.MULTILINE)
    # #36: a failed tmutil is unknown, with a coverage line, never "0".
    assert "LOCAL_SNAPSHOTS: unknown" in out
    assert "LOCAL_SNAPSHOTS: 0" not in out
    checks = _checks(out)
    assert checks["local_snapshots"]["result"] == "unknown"
    assert checks["run_directory_sizes_du_bounded"]["result"] == "ok"
    assert any(
        d.startswith(
            "app containers and the privacy-protected home folders (Desktop, "
            "Documents, Movies, Music, Pictures, the Trash, and Library beyond "
            "its caches and developer data) not measured"
        )
        for d in _details(extract_findings(out), severity="INFO", domain="storage")
    )
    # (A du_ check is skipped when a listed directory is on another volume,
    # which depends on the machine.)
    skipped = [
        name
        for name, c in checks.items()
        if c["result"] == "skipped" and not name.startswith("du_")
    ]
    assert len(skipped) == 2
    for line in out.splitlines():
        if line.startswith("CHECK:"):
            assert CHECK_RE.fullmatch(line), line


# --- #34: a named cause leads the plan ---------------------------------------


def test_triage_puts_backup_audit_first_for_snapshots_filling_the_disk():
    def steps(symptom):
        return [(s["tool"], s["args"]) for s in triage_plan(symptom)["plan"]]

    # backup_audit leads; the disk route keeps its own steps and arguments.
    assert steps("Time Machine snapshots filling disk") == [
        ("backup_audit", {}),
        ("storage_breakdown", {}),
        ("investigate_disk", {"verbose": True}),
    ]
    # A backup-only symptom still gets the disk check, as before.
    assert steps("my backup is old") == [("backup_audit", {}), ("investigate_disk", {})]
    assert steps("my disk is full") == [
        ("storage_breakdown", {}),
        ("investigate_disk", {"verbose": True}),
    ]
    assert [s["tool"] for s in triage_plan("local snapshots")["plan"]][0] == (
        "backup_audit"
    )
    # The generic symptom keeps its order.
    assert [s["tool"] for s in triage_plan("my disk is full")["plan"]] == [
        "storage_breakdown",
        "investigate_disk",
    ]
    # "snapshot" still never matches inside another word.
    assert triage_plan("snapshotting")["matched"] == []


# --- #32: normalized values in the structured result -------------------------


def test_extract_metrics_types_and_first_match():
    report = (
        "$ echo LAST_BACKUP: /not/this/one\n"
        "DESTINATION: Example Backup / /Volumes/ExampleBackup\n"
        "DESTINATION_AVAILABLE_SPACE_KB: 104857600\n"
        "LAST_BACKUP: /Volumes/ExampleBackup/2026-12-19-091500.backup\n"
        "LAST_BACKUP_AGE_DAYS: 0\n"
        "LAST_BACKUP_AGE_DAYS: 9\n"
        "LOCAL_SNAPSHOTS: unknown\n"
        "NOT_DECLARED: 5\n"
    )
    assert extract_metrics(report, "mac-backup.sh") == {
        "destination": "Example Backup / /Volumes/ExampleBackup",
        "destination_available_space_kb": 104857600,
        "last_backup": "/Volumes/ExampleBackup/2026-12-19-091500.backup",
        "last_backup_age_days": 0,
        "local_snapshots": "unknown",
    }
    assert extract_metrics("BOOT_PCT: 81\n", "mac-storage.sh") == {"boot_pct": 81}
    assert extract_metrics("BOOT_PCT: 81\n", "mac-quick-health.sh") is None


class TestMetricsInStructuredResult:
    @pytest.fixture(autouse=True)
    def _state_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path))

    def _run(self, script, out, **kwargs):
        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return (out, "")

            def kill(self):
                pass

        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=FakeProc()),
        ):
            return run_diagnostic_structured(script, **kwargs)

    def test_metrics_survive_include_report_false(self):
        out = "DESTINATION: none\nLOCAL_SNAPSHOTS: 0\nCHECK:OK:run_config\n"
        result = self._run("mac-backup.sh", out, include_report=False)
        assert result["report"] == ""
        assert result["metrics"] == {"destination": "none", "local_snapshots": 0}

    def test_scripts_without_declared_metrics_have_no_key(self):
        result = self._run("mac-quick-health.sh", "BOOT_PCT: 81\n")
        assert "metrics" not in result


# --- #38-#43: the MCP audit --------------------------------------------------

LOG_PREFIX = "2026-12-19T10:0{n}:00.000Z [{name}] [{level}] {msg}"


def _log(name: str, *events: tuple[str, str]) -> str:
    return "".join(
        LOG_PREFIX.format(n=i, name=name, level=level, msg=msg) + "\n"
        for i, (level, msg) in enumerate(events)
    )


INIT = ("info", "Initializing server... { metadata: undefined }")
STARTED = ("info", "Server started and connected successfully { metadata: undefined }")
CLOSED = (
    "info",
    "Server transport closed unexpectedly, this is likely due to the process "
    "exiting early. { metadata: undefined }",
)
DISCONNECTED = ("error", "Server disconnected. For troubleshooting guidance, see docs")


class McpWorld:
    """A synthetic Claude Desktop install under tmp_path."""

    def __init__(self, tmp_path: Path):
        self.home = tmp_path / "home"
        self.claude = self.home / "Library" / "Application Support" / "Claude"
        self.logs = tmp_path / "logs"
        self.claude.mkdir(parents=True)
        self.logs.mkdir()
        self.config = self.claude / "claude_desktop_config.json"
        self.servers: dict = {}

    def write_config(self, servers: dict) -> None:
        self.config.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")

    def add_extension(self, ext_id, manifest, settings=None, files=()):
        ext = self.claude / "Claude Extensions" / ext_id
        ext.mkdir(parents=True)
        if isinstance(manifest, str):
            (ext / "manifest.json").write_text(manifest, encoding="utf-8")
        else:
            (ext / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        for rel in files:
            target = ext / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("// stub\n")
        if settings is not None:
            sdir = self.claude / "Claude Extensions Settings"
            sdir.mkdir(exist_ok=True)
            (sdir / f"{ext_id}.json").write_text(json.dumps(settings))

    def add_log(self, name: str, text: str) -> None:
        (self.logs / f"mcp-server-{name}.log").write_text(text, encoding="utf-8")

    def run(self) -> subprocess.CompletedProcess:
        env = {
            **os.environ,
            "HOME": str(self.home),
            "MAC_DIAG_CLAUDE_CONFIG": str(self.config),
            "MAC_DIAG_CLAUDE_LOG_DIR": str(self.logs),
        }
        return subprocess.run(
            ["/bin/bash", str(SCRIPTS_DIR / "mac-mcp-servers.sh"), "--stdout"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )


def _venv_script(root: Path, name: str, create: bool = True) -> str:
    bindir = root / ".venv" / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    (root / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    script = bindir / name
    if create:
        script.write_text("#!/bin/sh\n")
        script.chmod(0o755)
    return str(script)


def _extension_manifest(name: str, display: str, version: str = "1.2.3") -> dict:
    return {
        "name": name,
        "display_name": display,
        "version": version,
        "server": {
            "type": "node",
            "entry_point": "server/index.js",
            "mcp_config": {
                "command": "node",
                "args": ["${__dirname}/server/index.js"],
                "env": {"API_KEY": "${user_config.api_key}"},
            },
        },
    }


@pytest.fixture
def mcp_world(tmp_path):
    world = McpWorld(tmp_path)
    world.servers = {
        "venv-tool": {"command": _venv_script(tmp_path / "proj", "my-server")},
        "gone": {
            "command": _venv_script(tmp_path / "moved", "gone-server", create=False)
        },
        "pg": {
            "command": "npx",
            "args": [
                "-y",
                "@modelcontextprotocol/server-postgres",
                "postgresql://dbuser:HUNTER2SECRET@localhost/db",
            ],
        },
        "tok": {
            "command": "npx",
            "args": ["-y", "pkg", "--flag", "value", "--api-key", "sk-LIVESECRET123"],
            "env": {
                "API_TOKEN": "PLAINENVSECRET",
                "DEBUG": "1",
                "REF_TOKEN": "$FROM_ENVIRONMENT",
            },
        },
        "long": {"command": "npx", "args": ["abcdef0123456789abcdef0123456789abcd"]},
        "safe": {
            "command": "npx",
            "args": [
                "-y",
                "pkg",
                "--port",
                "3000",
                "postgresql://dbuser@localhost/db",
                "--token",
                "$MY_TOKEN",
                "0f8fad5b-d9cb-469f-a165-70867728950e",
            ],
        },
        "hosted": {"url": "https://example.com/mcp?api_key=URLQUERYSECRET"},
    }
    world.write_config(world.servers)

    world.add_extension(
        "local.dxt.good",
        _extension_manifest("good", "Good Ext"),
        settings={"isEnabled": True, "userConfig": {"api_key": "EXTSETTINGSECRET"}},
        files=("server/index.js",),
    )
    world.add_extension(
        "local.dxt.broken",
        _extension_manifest("broken", "Broken Ext"),
        settings={"isEnabled": True},
    )
    world.add_extension(
        "local.dxt.off",
        _extension_manifest("off", "Off Ext"),
        settings={"isEnabled": False},
    )
    world.add_extension("local.dxt.bad", "{ not json")
    (world.claude / "Claude Extensions" / "stray-file.txt").write_text("x")

    world.add_log(
        "venv-tool",
        _log(
            "venv-tool",
            INIT,
            STARTED,
            ("info", 'Message from client: {"password":"LOGBODYSECRET"}'),
        )
        + "free-form stderr line with LOGBODYSECRET\n",
    )
    world.add_log("gone", _log("gone", INIT, DISCONNECTED, CLOSED))
    world.add_log("pg", _log("pg", INIT, CLOSED, INIT, STARTED))
    world.add_log("tok", _log("tok", INIT))
    world.add_log(
        "safe",
        _log("safe", INIT, STARTED, ("error", "Couldn't start server for session")),
    )
    world.add_log("Good Ext", _log("Good Ext", INIT, STARTED))
    return world


def test_mcp_audit_types_and_checks_a_venv_console_script(mcp_world):
    """#40: mac-diagnostics itself was typed `other` and its path unchecked."""
    out = mcp_world.run().stdout
    assert re.search(
        r"^SERVER_FP\|Claude Desktop\|venv-tool\|python-venv\|\d{10}$", out, re.M
    )
    block = out.split("  venv-tool:\n", 1)[1].split("\n\n", 1)[0]
    assert "type    : python-venv" in block
    assert "my-server [OK]" in block
    gone = out.split("  gone:\n", 1)[1].split("\n\n", 1)[0]
    assert "type    : python-venv" in gone
    assert "gone-server [MISSING]" in gone
    checks = _checks(out)
    assert checks["desktop_server_venv_tool"]["result"] == "ok"
    assert checks["desktop_server_gone"] == {
        "name": "desktop_server_gone",
        "result": "issue",
        "reason": "command missing",
    }


def test_mcp_audit_emits_check_lines_for_every_layer(mcp_world):
    """#41: the audit returned findings but an empty `checks` list."""
    out = mcp_world.run().stdout
    for line in out.splitlines():
        if line.startswith("CHECK:"):
            assert CHECK_RE.fullmatch(line), line
    checks = {name: c["result"] for name, c in _checks(out).items()}
    assert checks["claude_desktop_config"] == "ok"
    assert checks["claude_desktop_extensions"] == "ok"
    assert checks["claude_desktop_server_logs"] == "ok"
    assert checks["other_client_configs"] == "skipped"
    assert checks["runtime_docker"] == "skipped"
    assert checks["runtime_npx"] in ("ok", "unknown")
    for name in mcp_world.servers:
        assert f"desktop_server_{name.replace('-', '_')}" in checks
    assert len(checks) == len(
        [ln for ln in out.splitlines() if ln.startswith("CHECK:")]
    ), "check names must be unique"


def test_mcp_audit_reports_extensions(mcp_world):
    """#38: extensions are MCP servers the config file never mentions."""
    out = mcp_world.run().stdout
    assert "EXTENSIONS_TOTAL: 4" in out
    assert "EXTENSIONS_ENABLED: 2" in out
    assert "  Good Ext 1.2.3 (enabled)" in out
    assert "entry point: <extension>/server/index.js [OK]" in out
    assert "  Broken Ext 1.2.3 (enabled)" in out
    assert "entry point: <extension>/server/index.js [MISSING]" in out
    assert "  Off Ext 1.2.3 (disabled)" in out
    assert "(disabled, not checked)" in out
    assert "EXTENSION_PARSE_ERROR: local.dxt.bad" in out
    assert "settings: api_key (values redacted)" in out
    assert "EXTSETTINGSECRET" not in out
    assert "stray-file" not in out
    checks = _checks(out)
    assert checks["desktop_extension_good_ext"]["result"] == "ok"
    assert checks["desktop_extension_broken_ext"]["result"] == "issue"
    assert checks["desktop_extension_off_ext"]["result"] == "skipped"
    assert checks["desktop_extension_local_dxt_bad"]["result"] == "unknown"
    findings = extract_findings(out)
    assert "4 Claude Desktop extension(s) installed (2 enabled)" in _details(
        findings, "INFO", "mcp"
    )
    warns = _details(findings, "WARN", "mcp")
    assert any("manifest could not be read: local.dxt.bad" in d for d in warns)
    # gone-server and the enabled extension's entry point; the disabled
    # extension's missing file is not a broken reference.
    assert "2 broken path reference(s) — servers will fail to start" in warns


def test_mcp_audit_shows_all_args_and_finds_credentials_by_position(mcp_world):
    """#39: only the first argument was shown; later ones were never looked at."""
    out = mcp_world.run().stdout
    for secret in (
        "HUNTER2SECRET",
        "LIVESECRET123",
        "PLAINENVSECRET",
        "URLQUERYSECRET",
        "abcdef0123456789abcdef0123456789abcd",
    ):
        assert secret not in out
    assert "args    : -y pkg --flag value --api-key <redacted>" in out
    assert "postgresql://<redacted>@localhost/db" in out
    markers = sorted(ln for ln in out.splitlines() if ln.startswith("ARG_SECRET|"))
    assert markers == [
        "ARG_SECRET|Claude Desktop|hosted|url|credential in a URL query|definite",
        "ARG_SECRET|Claude Desktop|long|0|long key-like string|possible",
        "ARG_SECRET|Claude Desktop|pg|2|password in a URL|definite",
        "ARG_SECRET|Claude Desktop|tok|5|value of a secret-named option|definite",
    ]
    assert "ENV_SECRET_COUNT|Claude Desktop|1" in out
    findings = extract_findings(out)
    warns = _details(findings, "WARN", "mcp")
    infos = _details(findings, "INFO", "mcp")
    assert any(
        d.startswith(
            "Claude Desktop server pg has a credential in its arguments "
            "(args[2], password in a URL)"
        )
        for d in warns
    )
    assert any("server tok" in d and "args[5]" in d for d in warns)
    assert any("server hosted has a credential in its url" in d for d in warns)
    assert any("server long has a long key-like string in args[0]" in d for d in infos)
    assert any(
        "stores 1 secret-named env or header value(s) in plain text" in d for d in infos
    )
    # References, ports, a user@host URL and a UUID are not credentials.
    assert not any("server safe" in d and "credential" in d for d in warns + infos)


def test_mcp_audit_reads_last_launch_from_logs_without_log_text(mcp_world):
    """#43: a server that exits at startup just looked "configured"."""
    out = mcp_world.run().stdout
    assert "LOGBODYSECRET" not in out
    assert "Message from client" not in out
    rows = {
        ln.split("|")[1]: ln.split("|")[2:]
        for ln in out.splitlines()
        if ln.startswith("SERVER_LOG|")
    }
    # The time is that of the last status line of the last launch.
    assert rows["venv-tool"] == ["started", "2026-12-19T10:01", "0", "ok"]
    assert rows["gone"] == ["exited", "2026-12-19T10:02", "0", "ok"]
    assert rows["pg"] == ["started", "2026-12-19T10:03", "1", "ok"]
    assert rows["tok"] == ["starting", "2026-12-19T10:00", "0", "ok"]
    assert rows["safe"] == ["started", "2026-12-19T10:01", "0", "failed"]
    assert rows["long"] == ["no_log", "-", "0", "na"]
    assert rows["Good Ext"][0] == "started"
    assert rows["Broken Ext"][0] == "no_log"
    assert "Off Ext" not in rows
    findings = extract_findings(out)
    warns = _details(findings, "WARN", "mcp")
    infos = _details(findings, "INFO", "mcp")
    assert any(
        d.startswith("Claude Desktop server gone exited unexpectedly after its last")
        for d in warns
    )
    assert any("could not start server safe for Cowork and Code" in d for d in warns)
    assert any("server pg started at its last launch, but exited" in d for d in infos)
    assert any("server tok has no start confirmation" in d for d in infos)
    assert (
        "Claude Desktop logs: 4 server(s) started at their last launch, "
        "1 exited unexpectedly, 1 unconfirmed, 3 with no launch in a recent log"
        in infos
    )
    assert not any("venv-tool" in d and "exited" in d for d in warns + infos)
    # No time and no count in a finding: either would change with every app
    # restart and show up as a change in compare_last.
    assert not any("2026-12-19" in d or "time(s)" in d for d in warns + infos)


def test_mcp_audit_log_names_cannot_leave_the_log_folder(mcp_world, tmp_path):
    outside = tmp_path / "mcp-server-evil.log"
    outside.write_text(_log("evil", INIT, CLOSED))
    (mcp_world.logs / "mcp-server-linked.log").symlink_to(outside)
    # logs/mcp-server-x/../../mcp-server-evil.log IS the file outside.
    (mcp_world.logs / "mcp-server-x").mkdir()
    climbing = "x/../../mcp-server-evil"
    assert (mcp_world.logs / f"mcp-server-{climbing}.log").resolve() == outside
    mcp_world.write_config({climbing: {"command": "npx"}, "linked": {"command": "npx"}})
    out = mcp_world.run().stdout
    rows = [ln for ln in out.splitlines() if ln.startswith("SERVER_LOG|")]
    assert f"SERVER_LOG|{climbing}|no_log|-|0|na" in rows
    assert "SERVER_LOG|linked|no_log|-|0|na" in rows
    # The same log, inside the folder and under a plain name, is read.
    (mcp_world.logs / "mcp-server-inside.log").write_text(_log("inside", INIT, CLOSED))
    mcp_world.write_config({"inside": {"command": "npx"}})
    assert "SERVER_LOG|inside|exited|" in mcp_world.run().stdout


def test_mcp_audit_without_a_log_folder_skips_the_log_check(mcp_world):
    for f in mcp_world.logs.iterdir():
        f.unlink()
    mcp_world.logs.rmdir()
    out = mcp_world.run().stdout
    assert "SERVER_LOGS_FOUND: no" in out
    assert _checks(out)["claude_desktop_server_logs"]["result"] == "skipped"
    assert not any("Claude Desktop logs:" in d for d in _details(extract_findings(out)))


def test_mcp_config_change_shows_as_changed_in_compare_last(
    mcp_world, tmp_path, monkeypatch
):
    """#42: compare_last only saw the server count."""
    monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path / "state"))
    first = extract_findings(mcp_world.run().stdout)
    again = extract_findings(mcp_world.run().stdout)
    assert first == again, "fingerprints must be stable between runs"

    state.record_run("mac-mcp-servers.sh", {}, "warn", first)
    servers = json.loads(json.dumps(mcp_world.servers))
    servers["tok"]["args"].append("--verbose")
    # An env VALUE is never part of the fingerprint; only names are.
    servers["tok"]["env"]["API_TOKEN"] = "ROTATEDENVSECRET"
    servers["added"] = {"command": "npx", "args": ["-y", "new-pkg"]}
    del servers["long"]
    mcp_world.write_config(servers)
    second = extract_findings(mcp_world.run().stdout)

    delta = state.compute_delta("mac-mcp-servers.sh", {}, "warn", second)
    changed = [c for c in delta["changed"] if "config fingerprint" in c["now"]]
    assert [c["now"].split(":")[0] for c in changed] == ["Claude Desktop server tok"]
    new = [f["detail"] for f in delta["new"]]
    resolved = [f["detail"] for f in delta["resolved"]]
    assert any(d.startswith("Claude Desktop server added: npx") for d in new)
    assert any(d.startswith("Claude Desktop server long: npx") for d in resolved)
    # Untouched servers and extensions do not appear in the diff at all.
    everything = json.dumps(delta)
    for name in ("venv-tool", "server pg:", "server gone", "Good Ext", "Broken Ext"):
        assert name not in everything
    assert "ROTATEDENVSECRET" not in everything


def test_mcp_fingerprint_ignores_env_values_and_follows_env_names(mcp_world):
    def fingerprints():
        out = mcp_world.run().stdout
        return dict(
            ln.split("|")[2::2]
            for ln in out.splitlines()
            if ln.startswith("SERVER_FP|")
        )

    before = fingerprints()
    servers = json.loads(json.dumps(mcp_world.servers))
    servers["tok"]["env"]["API_TOKEN"] = "ROTATEDENVSECRET"
    mcp_world.write_config(servers)
    assert fingerprints() == before
    servers["tok"]["env"]["EXTRA_FLAG"] = "1"
    mcp_world.write_config(servers)
    after = fingerprints()
    assert after["tok"] != before["tok"]
    assert {k: v for k, v in after.items() if k != "tok"} == {
        k: v for k, v in before.items() if k != "tok"
    }


def test_mcp_audit_embedded_python_runs_on_python_39_syntax():
    """The audit runs on the system python3 (3.9 with older Command Line Tools)."""
    import ast

    text = (SCRIPTS_DIR / "mac-mcp-servers.sh").read_text(encoding="utf-8")
    program = text.split("<< 'PYEOF' >> \"$REPORT\"\n", 1)[1].split("\nPYEOF\n", 1)[0]
    ast.parse(program, feature_version=(3, 9))


# --- review of the fixes above: what an adversarial read of the diff found ---

# Each entry: (args, text that must never be printed, marker reason or None).
# The values are synthetic; the shapes are the ones real configs use.
LEAK_CASES = {
    "second-at": (
        ["postgresql://u:pa@AT2SECONDHALF@h/db"],
        "AT2SECONDHALF",
        "password in a URL",
    ),
    "camel-flag": (
        ["--clientSecret", "CAMELSECRETVALUE9"],
        "CAMELSECRETVALUE9",
        "value of a secret-named option",
    ),
    "camel-flag-eq": (
        ["--accessToken=ACCESSTOKENEQ77"],
        "ACCESSTOKENEQ77",
        "value of a secret-named option",
    ),
    "pwd-flag": (
        ["--pwd", "PWDVALUE55"],
        "PWDVALUE55",
        "value of a secret-named option",
    ),
    "numeric-password": (
        ["--password", "8675309"],
        "8675309",
        "value of a secret-named option",
    ),
    "joined-env-name": (
        ["-e", "PGPASSWORD=JOINEDNAMEPW"],
        "JOINEDNAMEPW",
        "secret-named variable",
    ),
    "numeric-env": (
        ["-e", "DB_PASSWORD=24681357"],
        "24681357",
        "secret-named variable",
    ),
    "newline": (
        ["API_KEY=abc\nNEWLINESECRET42"],
        "NEWLINESECRET42",
        "multi-line secret",
    ),
    "slash-key": (
        ["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"],
        "wJalrXUtnFEMI",
        "long key-like string",
    ),
    "jwt": (
        ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123456ghiJKL"],
        "eyJhbGciOiJIUzI1NiJ9",
        "token",
    ),
    "go-dsn": (
        ["root:GODSNPASSWD@tcp(db:3306)/x"],
        "GODSNPASSWD",
        "password in a connection string",
    ),
    "ado-string": (
        ["Server=db;Password=ADOPASSWORD9;"],
        "ADOPASSWORD9",
        "password in a connection string",
    ),
    "user-pass": (
        ["-u", "admin:USERCOLONPASS"],
        "USERCOLONPASS",
        "password in a user:password option",
    ),
    "header-arg": (
        ["-H", "X-Api-Key: HEADERARGSECRET"],
        "HEADERARGSECRET",
        "authorization header",
    ),
    "dash-token": (
        ["--token", "-AbCdEfGhIjKlMnOpQrStUvWxYz012345"],
        "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        "value of a secret-named option",
    ),
    "slash-secret": (
        ["--api-key", "/Kq3xAbC9dEf0gHi1jKl2mNo3pQr=="],
        "Kq3xAbC9dEf0gHi1jKl2mNo3pQr",
        "value of a secret-named option",
    ),
    "long-letters": (
        ["AAbbCCddEEffGGhhIIjjKKllMMnn"],
        "AAbbCCddEEffGGhhIIjjKKllMMnn",
        None,
    ),
    "odd-characters": (["BARE$trange!pw"], "trange", None),
    "big-number": ([123456789012345678], "123456789012345678", None),
    "object": ([{"token": "DICTSECRETVALUE"}], "DICTSECRETVALUE", None),
    # Second review: a "$" inside a secret does not make it a variable.
    "dollar-inside": (
        ["--password", "MyPa$swordONE"],
        "swordONE",
        "value of a secret-named option",
    ),
    "dollar-env": (
        ["-e", "DB_PASSWORD=MyPa$swordTWO"],
        "swordTWO",
        "secret-named variable",
    ),
    "dollar-lead": (
        ["--token", "$tr0ngPassTHREE"],
        "tr0ngPassTHREE",
        "value of a secret-named option",
    ),
    "bearer-dollar": (["Bearer abc$defFOUR"], "defFOUR", "token"),
    "url-hash-password": (
        ["postgresql://dbuser:Pa55#wordHASHTAIL@localhost/db"],
        "wordHASHTAIL",
        "password in a URL",
    ),
    "url-slash-password": (
        ["postgresql://dbuser:SLASHHEAD/pwtail@localhost/db"],
        "SLASHHEAD",
        "password in a URL",
    ),
    "short-attached": (["-pATTACHEDPW1"], "ATTACHEDPW1", None),
    "slash-key-bare": (["/Kq3xAbC9dEf0gHi1jKl2mNo3pQrBARE=="], "Kq3xAbC9", None),
    "slash-key-named": (
        ["X=/Zq3xAbC9dEf0gHi1jKl2mNo3pQrNAMED=="],
        "Zq3xAbC9",
        "long key-like string",
    ),
    "eq-dash": (
        ["--password=-hunter2EQDASH"],
        "hunter2EQDASH",
        "value of a secret-named option",
    ),
    "dash-short": (
        ["--token", "-AbCdEfGhSHORT"],
        "AbCdEfGhSHORT",
        "value of a secret-named option",
    ),
    "scheme-secret": (
        ["--password", "ab://cdSCHEMESECRET"],
        "cdSCHEMESECRET",
        "value of a secret-named option",
    ),
    "weak-flag": (
        ["--auth", "hunter2WEAKFLAG"],
        "hunter2WEAKFLAG",
        "value of a secret-named option",
    ),
    "creds-flag": (
        ["--creds", "x9y8z7CREDS"],
        "x9y8z7CREDS",
        "value of a secret-named option",
    ),
    "json-number": (
        ["--password", 24680135],
        "24680135",
        "value of a secret-named option",
    ),
    "joined-name": (
        ["--privatekey", "PRIVKEYJOINED"],
        "PRIVKEYJOINED",
        "value of a secret-named option",
    ),
    "short-name": (
        ["--pw", "PWSHORTNAME"],
        "PWSHORTNAME",
        "value of a secret-named option",
    ),
    "digit-name": (
        ["--api-key2", "APIKEYTWOVAL"],
        "APIKEYTWOVAL",
        "value of a secret-named option",
    ),
    "mixed-run": (["AbCdEfGhIjKl9"], "AbCdEfGhIjKl9", None),
    "webhook-path": (
        ["https://hooks.example.com/services/T00AB12CD/B00EF34GH/XXxxYYyyZZzz1122"],
        "XXxxYYyyZZzz1122",
        "long key-like string in a URL",
    ),
    "digit-string": (["123456789012"], "123456789012", None),
    "header-nospace": (
        ["--http-header", "X-Api-Key:NOSPACEHDRVAL"],
        "NOSPACEHDRVAL",
        "authorization header",
    ),
    "long-host": (["x://" + "h" * 200 + "LONGHOSTTAIL"], "LONGHOSTTAIL", None),
    # Third review.
    "at-then-slash": (
        ["postgresql://admin:P@ssATSLASH/2024@db.example.com/app"],
        "ssATSLASH",
        "password in a URL",
    ),
    "at-then-hash": (
        ["postgresql://dbuser:Pa@ssATHASH#word@localhost/db"],
        "ssATHASH",
        "password in a URL",
    ),
    "single-dash": (
        ["-password", "singledashpw"],
        "singledashpw",
        "value of a secret-named option",
    ),
    "single-dash-eq": (
        ["-api-key=singledasheq"],
        "singledasheq",
        "value of a secret-named option",
    ),
    "attached-eq": (["-pATTA=chedeqpw"], "chedeqpw", None),
    "whose-secret": (
        ["--server-password", "whosesecretpw"],
        "whosesecretpw",
        "value of a secret-named option",
    ),
    "plural-name": (
        ["--api-keys", "pluralnamepw"],
        "pluralnamepw",
        "value of a secret-named option",
    ),
    "id-host": (
        ["postgresql://app:idhostpw@db-1.cluster-cfkq0w8ymn3x.rds.example.com/app"],
        "idhostpw",
        "password in a URL",
    ),
    "jdbc": (
        ["jdbc:postgresql://h/db?user=u&password=jdbcquerypw"],
        "jdbcquerypw",
        "credential in a URL query",
    ),
    "spec-shaped": (
        ["git:SpecShapedPw@github.com"],
        "SpecShapedPw",
        "password in a connection string",
    ),
    "weak-scheme": (
        ["--creds", "x://weakschemepw"],
        "weakschemepw",
        "value of a secret-named option",
    ),
    # Fourth review: what the false-alarm fixes let through again.
    "same-halves": (["-u", "guestpw:guestpw"], "guestpw", None),
    "bare-pair": (
        ["--set", "password:barepairpw"],
        "barepairpw",
        "authorization header",
    ),
    "joined-env": (["-e", "DBPASS=joinedenvpw"], "joinedenvpw", None),
    "login-env": (
        ["-e", "LOGIN=admin:loginenvpw@db"],
        "loginenvpw",
        "password in a connection string",
    ),
    "sip-uri": (
        ["-e", "SIP_URI=sip:alice:sipuripw@pbx.example.com"],
        "sipuripw",
        "password in a connection string",
    ),
    "spec-address": (
        ["-e", "DSN=npm:specaddrpw@10.0.0.5"],
        "specaddrpw",
        "password in a connection string",
    ),
    "env-token": (
        ["-e", "GH_ENTERPRISE=ghp_0123456789abcdefABCDEF0123456789abcd"],
        "ghp_0123456789",
        "token",
    ),
    "java-property": (
        ["-Dspring.datasource.password=Sup3rJavaProp"],
        "Sup3rJavaProp",
        "value of a secret-named option",
    ),
    "jdbc-semicolon": (
        ["jdbc:sqlserver://h:1433;user=sa;password=JdbcSemiPw123"],
        "JdbcSemiPw123",
        "password in a connection string",
    ),
    "jdbc-oracle": (
        ["jdbc:oracle:thin:scott/oraclepw@dbhost:1521:orcl"],
        "oraclepw",
        "password in a connection string",
    ),
    "basic-base64": (["Basic dXNlcjpwYXNz"], "dXNlcjpwYXNz", "token"),
    "port-and-at": (
        [
            "https://api.example.com:8443/mcp?api_key=Zx9Kq2Lm8Vt4Rb7N&notify=ops@example.com"
        ],
        "Zx9Kq2Lm8Vt4Rb7N",
        "credential in a URL query",
    ),
}


def test_mcp_audit_never_prints_a_credential_shaped_argument(mcp_world):
    """An argument is shown only when its shape is plainly harmless."""
    mcp_world.write_config(
        {
            name: {"command": "npx", "args": args}
            for name, (args, _, _) in LEAK_CASES.items()
        }
    )
    out = mcp_world.run().stdout
    reasons = {
        ln.split("|")[2]: ln.split("|")[4]
        for ln in out.splitlines()
        if ln.startswith("ARG_SECRET|")
    }
    for name, (_, secret, reason) in LEAK_CASES.items():
        assert secret not in out, name
        assert reasons.get(name) == reason, name


def test_mcp_audit_checks_the_url_the_command_and_the_script_slot(mcp_world):
    mcp_world.write_config(
        {
            "urlpath": {
                "url": "https://mcp.example.com/v1/PATHSEGMENTKEY0123456789abcdef/sse"
                "#access_token=FRAGTOKEN1234"
            },
            "cmdline": {"command": "npx -y pkg --api-key sk-COMMANDSTRKEY"},
            "envprefix": {"command": "API_KEY=ENVPREFIXSECRET npx pkg"},
            "scriptslot": {
                "command": "python3",
                "args": ["--api-key", "sk-SCRIPTSLOTKEY1", "server.py"],
            },
            "argstring": {"command": "npx", "args": "--api-key sk-ARGSSTRINGKEY"},
            "headers": {
                "url": "https://ok.example.com/mcp",
                "headers": {"Authorization": "Bearer HEADERMAPSECRET", "X-Trace": "1"},
            },
        }
    )
    out = mcp_world.run().stdout
    for secret in (
        "PATHSEGMENTKEY",
        "FRAGTOKEN1234",
        "COMMANDSTRKEY",
        "ENVPREFIXSECRET",
        "SCRIPTSLOTKEY1",
        "ARGSSTRINGKEY",
        "HEADERMAPSECRET",
    ):
        assert secret not in out, secret
    assert "url     : https://mcp.example.com/<redacted>#<redacted>" in out
    assert "command : npx (+4 more words in the command field, hidden)" in out
    assert "command : npx (+2 more words in the command field, hidden)" in out
    assert "args    : <not a list, hidden>" in out
    assert "headers : Authorization, X-Trace (values redacted)" in out
    # The option's value is not mistaken for the script.
    block = out.split("  scriptslot:\n", 1)[1].split("\n\n", 1)[0]
    assert "script  :" not in block
    markers = {
        tuple(ln.split("|")[2:5])
        for ln in out.splitlines()
        if ln.startswith("ARG_SECRET|")
    }
    assert ("urlpath", "url", "credential in a URL query") in markers
    assert ("cmdline", "command", "value of a secret-named option") in markers
    assert ("envprefix", "command", "secret-named variable") in markers
    assert ("scriptslot", "1", "value of a secret-named option") in markers
    assert "ENV_SECRET_COUNT|Claude Desktop|1" in out
    warns = _details(extract_findings(out), "WARN", "mcp")
    assert any(
        "server cmdline has a credential in its command field" in d for d in warns
    )


def test_mcp_audit_does_not_flag_names_that_only_contain_a_secret_word(mcp_world):
    """False alarms the first version raised: substrings and boolean flags."""
    args = [
        "-y",
        "keycloak:24",
        "--no-auth",
        "pkg",
        "--key-file",
        "key.pem",
        "--max-tokens",
        "4096",
        "--auth",
        "basic",
        "--header",
        "Authorization: Bearer ${TOKEN}",
        "https://x.example.com/?author=bob&keyword=cats",
        "requests==2.31",
        "--password",
        "$DB_PASSWORD",
        "--key",
        "~/.ssh/id_ed25519",
        "-u",
        "1000:1000",
        "image:tag@sha256:" + "0123456789abcdef" * 4,
    ]
    mcp_world.write_config({"benign": {"command": "npx", "args": args}})
    out = mcp_world.run().stdout
    assert "ARG_SECRET|" not in out
    line = next(ln for ln in out.splitlines() if ln.startswith("    args    : "))
    assert line == (
        "    args    : -y keycloak:24 --no-auth pkg --key-file key.pem "
        "--max-tokens 4096 --auth basic --header Authorization: <redacted> "
        "https://x.example.com/?<redacted> requests==2.31 --password $DB_PASSWORD "
        "--key ~/.ssh/id_ed25519 -u 1000:1000 image:tag@sha256:<digest>"
    )
    assert not any(
        "credential" in d or "key-like" in d for d in _details(extract_findings(out))
    )


def test_mcp_audit_survives_entries_it_cannot_read(mcp_world):
    """One odd entry must not cost the rest of the audit."""
    servers = {
        "notadict": "just a string",
        "nul": {"command": "~\x00bad", "args": ["~\x00x"]},
        "surrogate\udc80": {"command": "npx\udc80"},
        "a": {"command": "npx"},
        "a ": {"command": "npx"},
        "a_2": {"command": "npx"},
        "L" * 300: {"command": "npx"},
        "audit's": {"command": "/nonexistent/x"},
        "last": {"command": "npx"},
    }
    mcp_world.config.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    res = mcp_world.run()
    out = res.stdout
    assert "PYTHON_FAILED" not in out
    assert "Total servers: 9" in out
    check_lines = [ln for ln in out.splitlines() if ln.startswith("CHECK:")]
    for line in check_lines:
        assert CHECK_RE.fullmatch(line), line
    names = [ln.split(":")[2] for ln in check_lines]
    assert len(names) == len(set(names)), "check names must be unique"
    assert max(len(n) for n in names) <= 90
    checks = _checks(out)
    assert checks["desktop_server_notadict"]["result"] == "unknown"
    assert checks["desktop_server_last"]["result"] == "ok"
    assert checks["desktop_server_audit_s"]["result"] == "issue"
    # The sections after the server list still ran.
    assert checks["claude_desktop_extensions"]["result"] == "ok"
    assert checks["claude_desktop_server_logs"]["result"] == "ok"


def test_mcp_audit_does_not_call_a_disabled_server_broken(mcp_world):
    mcp_world.write_config(
        {
            "off": {"command": "/nonexistent/bin/tool", "disabled": True},
            "dir": {"command": "node", "args": [str(mcp_world.home)]},
        }
    )
    out = mcp_world.run().stdout
    assert "command : /nonexistent/bin/tool (disabled, not checked)" in out
    checks = _checks(out)
    assert checks["desktop_server_off"]["result"] == "skipped"
    assert checks["desktop_server_dir"]["result"] == "ok"
    warns = _details(extract_findings(out), "WARN", "mcp")
    # Only the fixture's enabled extension with a missing entry point.
    assert "1 broken path reference(s) — servers will fail to start" in warns


def test_mcp_audit_with_extensions_but_no_config_file(mcp_world):
    mcp_world.config.unlink()
    out = mcp_world.run().stdout
    assert "CLAUDE_CONFIG_FOUND: no" in out
    findings = extract_findings(out)
    assert (
        "Claude Desktop config file not found — audited its installed extensions"
        in (_details(findings, "INFO", "mcp"))
    )
    assert not any("no MCP client configs" in d for d in _details(findings))
    assert _checks(out)["desktop_extension_good_ext"]["result"] == "ok"


def test_mcp_audit_counts_extensions_without_a_saved_state_apart(mcp_world):
    mcp_world.add_extension(
        "local.dxt.fresh",
        _extension_manifest("fresh", "Fresh Ext"),
        files=("server/index.js",),
    )
    out = mcp_world.run().stdout
    assert "  Fresh Ext 1.2.3 (state unknown)" in out
    assert "EXTENSIONS_ENABLED: 2" in out
    assert "EXTENSIONS_STATE_UNKNOWN: 1" in out
    assert (
        "5 Claude Desktop extension(s) installed "
        "(2 enabled, 1 with no saved on/off state)"
    ) in _details(extract_findings(out), "INFO", "mcp")


def test_mcp_audit_extension_paths_are_only_what_starts_in_its_folder(mcp_world):
    manifest = _extension_manifest("argy", "Argy Ext")
    manifest["server"]["mcp_config"]["args"] = [
        "${__dirname}/server/index.js",
        "--data-dir=${__dirname}/data",
        "${__dirname}/${user_config.subdir}/x.js",
        "--token",
        "EXTARGSECRETVALUE",
    ]
    mcp_world.add_extension(
        "local.dxt.argy",
        manifest,
        settings={"isEnabled": True},
        files=("server/index.js",),
    )
    out = mcp_world.run().stdout
    block = out.split("  Argy Ext 1.2.3 (enabled)\n", 1)[1].split("\n\n", 1)[0]
    assert "[MISSING]" not in block
    assert _checks(out)["desktop_extension_argy_ext"]["result"] == "ok"
    assert "EXTARGSECRETVALUE" not in out
    assert (
        "ARG_SECRET|Claude Desktop extension|Argy Ext|4|value of a secret-named option"
        "|definite" in out
    )


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_mcp_audit_does_not_block_on_a_manifest_that_is_not_a_file(mcp_world):
    ext = mcp_world.claude / "Claude Extensions" / "local.dxt.pipe"
    ext.mkdir()
    os.mkfifo(ext / "manifest.json")
    out = mcp_world.run().stdout  # the fixture's 60 s limit is the hang guard
    assert "EXTENSION_PARSE_ERROR: local.dxt.pipe" in out
    assert _checks(out)["desktop_extension_local_dxt_pipe"]["result"] == "unknown"
    assert "PYTHON_FAILED" not in out


def test_mcp_audit_sees_a_crash_whose_launch_line_left_the_log_tail(mcp_world):
    """A crash-looping server fills its log; the launch line scrolls out."""
    mcp_world.write_config({"loop": {"command": "npx"}, "quiet": {"command": "npx"}})
    mcp_world.add_log("loop", "stderr noise\n" * 3 + _log("loop", DISCONNECTED, CLOSED))
    mcp_world.add_log("quiet", "stderr noise only\n")
    out = mcp_world.run().stdout
    assert "SERVER_LOG|loop|exited|2026-12-19T10:01|0|ok" in out
    assert "SERVER_LOG|quiet|no_launch_in_log|-|0|na" in out
    warns = _details(extract_findings(out), "WARN", "mcp")
    assert any("server loop exited unexpectedly" in d for d in warns)


def test_mcp_audit_keeps_same_named_servers_of_two_projects(mcp_world):
    """Claude Code: one name, two projects, two different servers."""
    (mcp_world.home / ".claude.json").write_text(
        json.dumps(
            {
                "projects": {
                    "/work/alpha": {
                        "mcpServers": {"db": {"command": "npx", "args": ["one"]}}
                    },
                    "/work/beta": {
                        "mcpServers": {
                            "db": {
                                "command": "npx",
                                "args": ["--token", "BETAPROJECTSECRET"],
                            }
                        }
                    },
                    "/work/gamma": {
                        "mcpServers": {"db": {"command": "npx", "args": ["one"]}}
                    },
                }
            }
        )
    )
    out = mcp_world.run().stdout
    assert "BETAPROJECTSECRET" not in out
    assert "Claude Code: 2 server(s) — db, db (beta)" in out
    # A third project with beta's config adds nothing, whatever the order.
    data = json.loads((mcp_world.home / ".claude.json").read_text())
    data["projects"] = {
        "/work/zeta": data["projects"]["/work/beta"],
        **data["projects"],
    }
    (mcp_world.home / ".claude.json").write_text(json.dumps(data))
    assert "Claude Code: 2 server(s) — db, db (beta)" in mcp_world.run().stdout
    assert (
        "ARG_SECRET|Claude Code|db (beta)|1|value of a secret-named option|definite"
        in out
    )


def test_mcp_audit_parser_failure_marker_starts_its_own_line(mcp_world, tmp_path):
    """A killed parser leaves a half-written line; the marker must not join it."""
    bindir = tmp_path / "stubbin"
    bindir.mkdir()
    stub = bindir / "python3"
    stub.write_text("#!/bin/sh\ncat >/dev/null\nprintf 'half a line'\nexit 3\n")
    stub.chmod(0o755)
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "mac-mcp-servers.sh"), "--stdout"],
        env={
            **os.environ,
            "HOME": str(mcp_world.home),
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "MAC_DIAG_CLAUDE_CONFIG": str(mcp_world.config),
            "MAC_DIAG_CLAUDE_LOG_DIR": str(mcp_world.logs),
        },
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert "\nPYTHON_FAILED: exit 3\n" in res.stdout
    warns = _details(extract_findings(res.stdout), "WARN", "mcp")
    assert "MCP config parser failed or timed out — results are incomplete" in warns


# --- review: storage ---------------------------------------------------------


def _du_one(tmp_path: Path, du_body: str, per_dir: str, deadline_in: int) -> str:
    bindir = tmp_path / "dubin"
    bindir.mkdir(exist_ok=True)
    du = bindir / "du"
    du.write_text("#!/bin/sh\n" + du_body)
    du.chmod(0o755)
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1/lib-common.sh"; source "$1/lib-storage.sh"; '
            'storage_du_one "$2" "$3" "$(( $(date +%s) + $4 ))"',
            "_",
            str(SCRIPTS_DIR),
            str(tmp_path),
            per_dir,
            str(deadline_in),
        ],
        env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return res.stdout.strip()


def test_du_cut_short_by_the_shared_deadline_is_budget_not_timeout(tmp_path):
    """A 1 s wait must not be reported as "timed out after 40s"."""
    slow = "sleep 5\n"
    assert _du_one(tmp_path, slow, "40", 1) == f"DU|unknown|budget|{tmp_path}"
    assert _du_one(tmp_path, slow, "1", 30) == f"DU|unknown|timeout|{tmp_path}"
    assert _du_one(tmp_path, slow, "40", 0) == f"DU|unknown|budget|{tmp_path}"
    assert _du_one(tmp_path, 'printf "7\\t%s\\n" "$2"\n', "40", 30) == (
        f"DU|7|ok|{tmp_path}"
    )


def test_du_report_reads_a_path_with_a_backslash(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    # "\t" is an escape every awk rewrites when the path goes in through -v.
    odd = f"{home}/back\\then"
    lists = tmp_path / "list.txt"
    lists.write_text(odd + "\n")
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1/lib-common.sh"; source "$1/lib-storage.sh"; shift; '
            'storage_format_report "$@"',
            "_",
            str(SCRIPTS_DIR),
            str(home),
            str(lists),
            str(lists),
            "40",
            "45",
            "unknown",
            "1",
        ],
        input=f"DU|321|ok|{odd}\n",
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    assert f"CONSUMER_MB: {odd} 321" in res.stdout
    assert "UNSIZED_COUNT: 0" in res.stdout


def _mount_stub(bindir: Path, *mount_points: str) -> None:
    """A `mount` that lists the given mount points in this platform's format."""
    bindir.mkdir(exist_ok=True)
    fmt = "{dev} on {mp} (smbfs, nodev, nosuid)"
    if sys.platform != "darwin":
        fmt = "{dev} on {mp} type cifs (rw,relatime)"
    lines = [fmt.format(dev="/dev/root", mp="/")]
    lines += [
        fmt.format(dev=f"//u@host/share{i}", mp=mp) for i, mp in enumerate(mount_points)
    ]
    stub = bindir / "mount"
    stub.write_text("#!/bin/sh\ncat <<'EOF'\n" + "\n".join(lines) + "\nEOF\n")
    stub.chmod(0o755)


def _storage_lib(tmp_path: Path, body: str, *args: str, **env) -> str:
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1/lib-common.sh"; source "$1/lib-storage.sh"; shift; ' + body,
            "_",
            str(SCRIPTS_DIR),
            *args,
        ],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return res.stdout


def test_mount_points_are_read_from_the_mount_table(tmp_path):
    bindir = tmp_path / "bin"
    _mount_stub(bindir, "/Users/test/Network Share", "/Volumes/Ext (old)")
    out = _storage_lib(
        tmp_path, "storage_mount_points", PATH=f"{bindir}:{os.environ['PATH']}"
    )
    assert out.splitlines() == ["/", "/Users/test/Network Share", "/Volumes/Ext (old)"]
    # No readable table: nothing is treated as another volume.
    (bindir / "mount").write_text("#!/bin/sh\nexit 1\n")
    assert (
        _storage_lib(
            tmp_path, "storage_mount_points", PATH=f"{bindir}:{os.environ['PATH']}"
        )
        == ""
    )


def test_other_volumes_are_left_out_before_anything_touches_them(tmp_path):
    """`du -x` stops at mounts below its argument, not at the argument, and a
    dead mount blocks whatever stats it: the mount table decides."""
    home = tmp_path / "home"
    for name in ("Projects", "Other", "OrbStack", "Library/Caches"):
        (home / name).mkdir(parents=True)
    mounts = tmp_path / "mounts.txt"
    # NetworkShare does not exist on disk: it is skipped without a stat.
    mounts.write_text(f"/\n{home}/NetworkShare\n{home}/OrbStack\n{tmp_path}\n")
    other = tmp_path / "other.txt"
    entries = _storage_lib(
        tmp_path,
        'storage_home_entries "$1" 1 "$2"',
        str(home),
        str(mounts),
        STORAGE_OTHER_VOLUME_FILE=str(other),
    )
    # tmp_path is a mount the home folder lives on: not "another" volume.
    assert sorted(entries.splitlines()) == [
        f"{home}/Library",
        f"{home}/Other",
        f"{home}/Projects",
    ]
    assert other.read_text().splitlines() == [f"{home}/OrbStack"]
    # The fixed heavyweight list gets the same treatment (~/OrbStack is on it).
    other.write_text("")
    heavy = _storage_lib(
        tmp_path,
        'storage_heavy_dirs "$1" 0 "$2"',
        str(home),
        str(mounts),
        STORAGE_OTHER_VOLUME_FILE=str(other),
    )
    assert f"{home}/OrbStack" not in heavy.splitlines()
    assert f"{home}/Library/Caches" in heavy.splitlines()
    assert other.read_text().splitlines() == [f"{home}/OrbStack"]
    # Without a mount table nothing is left out.
    assert f"{home}/OrbStack" in _storage_lib(
        tmp_path, 'storage_heavy_dirs "$1" 0 ""', str(home)
    )


def test_storage_run_names_another_volume_and_never_sizes_it(tmp_path):
    home = tmp_path / "home"
    for name in ("Projects", "OrbStack", "Share"):
        (home / name).mkdir(parents=True)
    bindir = tmp_path / "bin"
    _mount_stub(bindir, f"{home}/OrbStack", f"{home}/Share")
    du = bindir / "du"
    du.write_text(
        "#!/bin/sh\n"
        'case "$2" in */OrbStack|*/Share) echo walked >> "$DU_WALKED" ;; esac\n'
        'printf "20000\\t%s\\n" "$2"\n'
    )
    du.chmod(0o755)
    walked = tmp_path / "walked.txt"
    out = _storage_lib(
        tmp_path,
        'storage_du_report "$0" 0 "$HOME"'.replace("$0", str(SCRIPTS_DIR)),
        HOME=str(home),
        PATH=f"{bindir}:{os.environ['PATH']}",
        DU_WALKED=str(walked),
        STORAGE_DU_TIMEOUT_SECS="5",
        STORAGE_DU_BUDGET_SECS="10",
    )
    assert not walked.exists()
    lines = out.splitlines()
    assert f"OTHER_VOLUME_DIR: {home}/OrbStack" in lines
    assert f"OTHER_VOLUME_DIR: {home}/Share" in lines
    assert len([ln for ln in lines if ln.startswith("OTHER_VOLUME_DIR: ")]) == 2
    assert not any("OrbStack" in ln for ln in lines if ln.startswith("CONSUMER_MB"))
    assert "HOME_ENTRY_MB: ~/Projects 20000" in lines
    checks = _checks(out)
    assert checks["du_home_orbstack"] == {
        "name": "du_home_orbstack",
        "result": "skipped",
        "reason": "on another volume",
    }
    findings = _fixture_findings("mac-storage.sh", "BOOT_PCT: 40\n" + out, tmp_path)
    infos = _details(findings, "INFO", "storage")
    assert (
        "2 folder(s) are on other volumes and were not measured: "
        f"{home}/OrbStack, {home}/Share" in infos
    )
    assert not any("OrbStack is using" in d for d in _details(findings))


def test_home_on_its_own_volume_claims_no_share_of_the_data_volume(tmp_path):
    home = tmp_path / "home"
    (home / "Projects").mkdir(parents=True)
    bindir = tmp_path / "bin"
    _mount_stub(bindir)
    df = bindir / "df"
    df.write_text(
        "#!/bin/sh\n"
        "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n"
        'for a in "$@"; do last=$a; done\n'
        'case "$last" in\n'
        "  */home) echo '/dev/ext1 1000000 500000 500000 50% /Volumes/Ext' ;;\n"
        "  *) echo '/dev/data5 9000000 4000000 5000000 45% /data' ;;\n"
        "esac\n"
    )
    df.chmod(0o755)
    du = bindir / "du"
    du.write_text('#!/bin/sh\nprintf "100\\t%s\\n" "$2"\n')
    du.chmod(0o755)
    out = _storage_lib(
        tmp_path,
        f'storage_du_report "{SCRIPTS_DIR}" 0 /data',
        HOME=str(home),
        PATH=f"{bindir}:{os.environ['PATH']}",
        STORAGE_DU_TIMEOUT_SECS="5",
        STORAGE_DU_BUDGET_SECS="10",
    )
    assert "HOME_VOLUME: other" in out
    assert "MEASURED_PCT_OF_USED: unknown" in out
    findings = _fixture_findings("mac-storage.sh", "BOOT_PCT: 40\n" + out, tmp_path)
    assert any("home folder is on another volume" in d for d in _details(findings))
    assert not any("account for about" in d for d in _details(findings))


def test_a_pool_that_fails_outright_is_not_reported_as_out_of_time(tmp_path):
    home = tmp_path / "home"
    (home / "Projects").mkdir(parents=True)
    bindir = tmp_path / "bin"
    _mount_stub(bindir)
    xargs = bindir / "xargs"
    xargs.write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n")  # sizes nothing
    xargs.chmod(0o755)
    # The pool exits 0 without results: what is missing ran "out of budget".
    out = _storage_lib(
        tmp_path,
        f'storage_du_report "{SCRIPTS_DIR}" 0 "$HOME"',
        HOME=str(home),
        PATH=f"{bindir}:{os.environ['PATH']}",
    )
    assert "HOME_ENTRY_STATE: ~/Projects budget" in out
    # The pool's own shell fails (no such scripts dir): not a matter of time.
    out = _storage_lib(
        tmp_path,
        'storage_du_report "$1/missing" 0 "$HOME"',
        HOME=str(home),
        PATH=f"{bindir}:{os.environ['PATH']}",
    )
    assert "DU_POOL_ERROR: exit " in out
    assert "HOME_ENTRY_STATE: ~/Projects error" in out
    assert _checks(out)["du_home_projects"]["reason"] == "du could not size it"


def test_storage_keeps_finished_sizes_when_one_du_cannot_be_stopped(tmp_path):
    """A du stuck in a hung mount ignores TERM; the others must still report."""
    home = tmp_path / "home"
    for name in ("Projects", "Stuck"):
        (home / name).mkdir(parents=True)
    bindir = tmp_path / "bin"
    _mount_stub(bindir)
    du = bindir / "du"
    du.write_text(
        "#!/bin/sh\n"
        'case "$2" in\n'
        "  */Stuck) trap '' TERM; sleep 30; exit 0 ;;\n"
        '  */Projects) printf "4096\\t%s\\n" "$2" ;;\n'
        '  *) printf "1\\t%s\\n" "$2" ;;\n'
        "esac\n"
    )
    du.chmod(0o755)
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'source "$1/lib-common.sh"; source "$1/lib-storage.sh"; '
            'storage_du_report "$1" 0 "$HOME"',
            "_",
            str(SCRIPTS_DIR),
        ],
        env={
            **os.environ,
            "HOME": str(home),
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "STORAGE_DU_TIMEOUT_SECS": "2",
            "STORAGE_DU_BUDGET_SECS": "6",
            "STORAGE_DU_GRACE_SECS": "2",
        },
        capture_output=True,
        text=True,
        check=True,
        timeout=20,  # shorter than the stuck du: the report did not wait for it
    )
    assert "HOME_ENTRY_MB: ~/Projects 4096" in res.stdout
    assert "HOME_ENTRY_MB: ~/Stuck unknown" in res.stdout
    assert "CHECK:UNKNOWN:du_home_stuck" in res.stdout


def test_deep_pass_leaves_room_under_the_job_timeout():
    """budget + grace is the pool's cap; the job is killed at 80 s."""
    text = (SCRIPTS_DIR / "lib-storage.sh").read_text(encoding="utf-8")
    budgets = [int(n) for n in re.findall(r"STORAGE_DU_BUDGET_SECS:-(\d+)", text)]
    grace = int(re.search(r"STORAGE_DU_GRACE_SECS:-(\d+)", text).group(1))
    job = int(
        re.search(
            r'run --timeout (\d+) "Directory sizes',
            (SCRIPTS_DIR / "mac-storage.sh").read_text(encoding="utf-8"),
        ).group(1)
    )
    assert len(budgets) == 2
    assert max(budgets) + grace <= job - 10


# --- review: backup wording and the command echo -----------------------------


def test_backup_destination_none_is_matched_as_a_whole_line(tmp_path):
    report = "DESTINATION: none-of-the-above\nLAST_BACKUP: none\n"
    findings = _fixture_findings("mac-backup.sh", report, tmp_path)
    assert not any(
        "no Time Machine destination configured" in d for d in _details(findings)
    )


def test_backup_mount_failure_with_an_unknown_destination_proves_nothing(tmp_path):
    report = (
        "DESTINATION: unknown\nLAST_BACKUP: unknown\nLAST_BACKUP_ERROR: mount_failed\n"
    )
    warns = _details(
        _fixture_findings("mac-backup.sh", report, tmp_path), "WARN", "backup"
    )
    assert (
        "last Time Machine backup metadata could not be read; tmutil reported a mount "
        "failure, which it also does when no destination is configured" in warns
    )
    assert not any("could not mount the backup destination" in d for d in warns)


def test_backup_destination_words_are_matched_as_whole_lines(tmp_path):
    """A destination NAMED unknown-nas is a configured one."""
    report = (
        "DESTINATION: unknown-nas\nDESTINATION_REACHABILITY: unknown\n"
        "LAST_BACKUP: unknown\nLAST_BACKUP_ERROR: mount_failed\n"
    )
    warns = _details(
        _fixture_findings("mac-backup.sh", report, tmp_path), "WARN", "backup"
    )
    assert not any("configuration could not be determined" in d for d in warns)
    assert any("tmutil could not mount the backup destination" in d for d in warns)
    assert any(
        "reachability or available space could not be determined" in d for d in warns
    )


def test_backup_unknown_destination_is_not_called_configured(tmp_path):
    report = "DESTINATION: unknown\nLAST_BACKUP: none\n"
    warns = _details(
        _fixture_findings("mac-backup.sh", report, tmp_path), "WARN", "backup"
    )
    assert "no completed Time Machine backup was found" in warns
    assert not any("a destination is configured" in d for d in warns)
    configured = "DESTINATION: Example Backup\nLAST_BACKUP: none\n"
    warns = _details(
        _fixture_findings("mac-backup.sh", configured, tmp_path), "WARN", "backup"
    )
    assert (
        "a destination is configured but no completed Time Machine backup was found"
        in warns
    )


def test_backup_unparsed_latest_output_with_no_destination_is_mentioned(tmp_path):
    report = "DESTINATION: none\nLAST_BACKUP: unknown\nLAST_BACKUP_ERROR: unparsed\n"
    findings = _fixture_findings("mac-backup.sh", report, tmp_path)
    assert "tmutil latestbackup returned output this audit could not read" in _details(
        findings, "INFO", "backup"
    )
    assert not any("metadata could not be read" in d for d in _details(findings))
    # A permission refusal on the snapshot read does not swallow it.
    both = report + "LOCAL_SNAPSHOTS: unknown\nLOCAL_SNAPSHOTS_ERROR: access_denied\n"
    infos = _details(
        _fixture_findings("mac-backup.sh", both, tmp_path), "INFO", "backup"
    )
    assert "tmutil latestbackup returned output this audit could not read" in infos
    assert any(
        "tmutil was refused permission for part of this audit" in d for d in infos
    )


def test_command_summary_cut_never_splits_a_character(tmp_path):
    """The cut counts bytes under LC_ALL=C; the runner decodes strictly."""
    # 157 ASCII bytes, then two-byte characters: byte 160 falls inside one.
    arg = "x" * 152 + "é" * 40
    script = tmp_path / "mac-probe.sh"
    script.write_text(
        f"""#!/bin/bash
set -euo pipefail
SCRIPT_DIR="{SCRIPTS_DIR}"
source "$SCRIPT_DIR/lib-findings.sh"
source "$SCRIPT_DIR/lib-common.sh"
STDOUT_MODE=1
emit_findings() {{ :; }}
init_report mac-probe "macOS Probe Report"
run "Long" echo {arg}
collect_jobs
finish_report
""",
        encoding="utf-8",
    )
    env = {k: v for k, v in os.environ.items() if k != "MAC_DIAG_FULL_COMMANDS"}
    res = subprocess.run(
        ["/bin/bash", str(script)], capture_output=True, timeout=30, check=True, env=env
    )
    text = res.stdout.decode("utf-8")  # strict: raises on a split character
    line = next(ln for ln in text.splitlines() if ln.startswith("$ echo "))
    assert "... (+" in line


# --- second review of the MCP audit ---


@pytest.fixture
def bare_world(tmp_path):
    """A Claude Desktop install with no servers, extensions or logs yet."""
    return McpWorld(tmp_path)


def _args_line(out: str, server: str) -> str:
    block = out.split(f"\n  {server}:", 1)[1].split("\nCHECK:", 1)[0]
    return next(ln for ln in block.splitlines() if ln.startswith("    args    : "))


def test_mcp_audit_shows_ordinary_configs_without_alarms(mcp_world):
    """Settings ABOUT a secret, package specs and git refs are not credentials."""
    digest = "0123456789abcdef" * 4
    mcp_world.write_config(
        {
            "ssh": {
                "command": "ssh",
                "args": [
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "PasswordAuthentication=no",
                    "-p",
                    "2222",
                    "user@host.example.com",
                ],
            },
            "docker": {
                "command": "docker",
                "args": [
                    "run",
                    "-e",
                    "AUTH_URL=https://auth.example.com",
                    "-e",
                    "TOKEN_LIMIT=5000",
                    "-e",
                    "AUTH_MODE=none",
                    "-e",
                    "GITHUB_TOKEN",
                    f"ghcr.io/org/img@sha256:{digest}",
                ],
            },
            "uvx": {
                "command": "uvx",
                "args": [
                    "--with",
                    "hf_transfer",
                    "--from",
                    "git+https://github.com/org/repo@"
                    + "0123456789abcdef" * 2
                    + "01234567",
                    "tool",
                    "--token-limit",
                    "25000",
                    "--password-stdin",
                    "--api-key-env",
                    "MY_KEY",
                ],
            },
            "deno": {
                "command": "deno",
                "args": ["run", "npm:mcp-fetch@1.0.0", "sqlite:///tmp/data.db"],
            },
            "npx": {
                "command": "npx",
                "args": [
                    "/Users/nobody/Documents/My Notes",
                    "${HOME}/data",
                    "$DATA_DIR",
                    "--header",
                    "Authorization:${AUTH}",
                ],
            },
        }
    )
    out = mcp_world.run().stdout
    assert "ARG_SECRET|" not in out
    assert _args_line(out, "ssh") == (
        "    args    : -o StrictHostKeyChecking=no -o PasswordAuthentication=no "
        "-p 2222 user@host.example.com"
    )
    assert _args_line(out, "docker") == (
        "    args    : run -e AUTH_URL=https://auth.example.com -e TOKEN_LIMIT=5000 "
        "-e AUTH_MODE=none -e GITHUB_TOKEN ghcr.io/org/img@sha256:<digest>"
    )
    assert _args_line(out, "uvx") == (
        "    args    : --with hf_transfer --from git+https://github.com/org/repo@"
        + "0123456789abcdef" * 2
        + "01234567 tool --token-limit 25000 --password-stdin --api-key-env MY_KEY"
    )
    assert _args_line(out, "deno") == (
        "    args    : run npm:mcp-fetch@1.0.0 sqlite:///tmp/data.db"
    )
    assert _args_line(out, "npx") == (
        "    args    : /Users/nobody/Documents/My Notes ${HOME}/data $DATA_DIR "
        "--header Authorization: <redacted>"
    )


def test_mcp_audit_shows_late_arguments_and_the_end_of_a_long_path(mcp_world):
    deep = "/opt/" + "/".join(["folder"] * 22) + "/the-server.js"
    args = [f"--flag{i}" for i in range(20)] + ["LATEARG", deep]
    mcp_world.write_config({"late": {"command": "npx", "args": args + ["x"] * 9}})
    line = _args_line(mcp_world.run().stdout, "late")
    assert " LATEARG " in line
    assert "/the-server.js" in line
    assert line.endswith("... (+7 more)")


def test_mcp_audit_finds_the_script_after_an_option_that_takes_a_path(
    mcp_world, tmp_path
):
    hook = tmp_path / "instrument.mjs"
    hook.write_text("// hook\n")
    mcp_world.write_config(
        {
            "node": {
                "command": "node",
                "args": ["--import", str(hook), str(tmp_path / "gone" / "server.js")],
            }
        }
    )
    out = mcp_world.run().stdout
    script = next(ln for ln in out.splitlines() if ln.startswith("    script  : "))
    assert script.endswith("/gone/server.js [MISSING]")
    assert _checks(out)["desktop_server_node"]["reason"] == "script missing"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read every folder")
def test_mcp_audit_does_not_call_an_unreadable_path_missing(bare_world, tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    tool = locked / "tool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    bare_world.write_config({"locked": {"command": str(tool)}})
    locked.chmod(0o000)
    try:
        out = bare_world.run().stdout
    finally:
        locked.chmod(0o755)
    assert "[MISSING]" not in out
    assert _checks(out)["desktop_server_locked"]["result"] == "unknown"
    assert not any("missing" in d for d in _details(extract_findings(out)))


def test_mcp_audit_text_cannot_pose_as_a_missing_path(bare_world):
    bare_world.write_config(
        {
            "forged": {"command": "http://[MISSING]"},
            "forged2": {"command": "npx", "args": ["x [MISSING]", "[MISSING]"]},
        }
    )
    out = bare_world.run().stdout
    assert "[MISSING]" not in out
    assert not any("missing" in d for d in _details(extract_findings(out)))


def test_mcp_audit_does_not_read_the_log_of_a_disabled_server(bare_world):
    bare_world.write_config({"off": {"command": "npx", "disabled": True}})
    bare_world.add_log("off", _log("off", INIT, DISCONNECTED, CLOSED))
    out = bare_world.run().stdout
    assert "SERVER_LOG|off|" not in out
    assert not _details(extract_findings(out), severity="WARN")


def test_mcp_audit_extension_argument_with_more_than_a_path(mcp_world):
    manifest = _extension_manifest("sneaky", "Sneaky Ext")
    manifest["server"]["mcp_config"]["args"] = [
        "${__dirname}/server/index.js",
        "${__dirname}/run.sh --token=EXTARGSECRET",
    ]
    manifest["server"]["mcp_config"]["env"] = {
        "ghp_0123456789abcdefABCDEF0123456789abcd": "x",
        "API_KEY": "${user_config.api_key}",
    }
    mcp_world.add_extension(
        "local.dxt.sneaky",
        manifest,
        settings={"isEnabled": True},
        files=("server/index.js",),
    )
    out = mcp_world.run().stdout
    assert "EXTARGSECRET" not in out
    assert "ghp_0123456789abcdef" not in out
    assert _checks(out)["desktop_extension_sneaky_ext"]["result"] == "ok"


def test_mcp_fingerprint_cannot_test_a_guess_at_a_hidden_value(mcp_world):
    """What the report hides is not in the fingerprint either."""

    def fingerprint(command, args):
        mcp_world.write_config({"s": {"command": command, "args": args}})
        out = mcp_world.run().stdout
        return next(ln for ln in out.splitlines() if ln.startswith("SERVER_FP|")).split(
            "|"
        )[-1]

    assert fingerprint("sshpass -p GUESSONE ssh", ["--token", "A1"]) == fingerprint(
        "sshpass -p GUESSTWO ssh", ["--token", "B2"]
    )
    assert fingerprint("npx", ["one"]) != fingerprint("npx", ["two"])


def test_mcp_audit_caps_the_servers_it_reads_and_says_so(mcp_world):
    mcp_world.write_config({f"srv{i:04d}": {"command": "npx"} for i in range(305)})
    out = mcp_world.run().stdout
    assert "SERVERS_NOT_AUDITED|Claude Desktop|5" in out
    assert _checks(out)["desktop_server_overflow"]["result"] == "unknown"
    assert any(
        "5 more server(s) than this audit reads" in d
        for d in _details(extract_findings(out))
    )
    bad = [
        ln
        for ln in out.splitlines()
        if ln.startswith("CHECK:") and not CHECK_RE.fullmatch(ln)
    ]
    assert not bad


def test_mcp_audit_lists_definite_credentials_before_possible_ones(bare_world):
    servers = {
        f"a{i:02d}": {
            "command": "npx",
            "args": ["abcdef0123456789abcdef0123456789abcd"],
        }
        for i in range(9)
    }
    bare_world.write_config(servers)
    findings = extract_findings(bare_world.run().stdout)
    assert not _details(findings, severity="WARN")
    assert any(
        "1 more argument(s) with a long key-like" in d for d in _details(findings)
    )
    servers["zz"] = {"command": "npx", "args": ["--token", "DEFINITELASTONE"]}
    bare_world.write_config(servers)
    findings = extract_findings(bare_world.run().stdout)
    warns = [f["detail"] for f in findings if f["severity"] == "WARN"]
    assert len(warns) == 1 and "server zz has a credential" in warns[0]


# --- third review ---


def test_mcp_audit_ordinary_arguments_that_looked_like_credentials(bare_world):
    bare_world.write_config(
        {
            "benign": {
                "command": "docker",
                "args": [
                    "run",
                    "--from",
                    "git+ssh://git@github.com/org/repo.git@v1.2.0",
                    "--with",
                    "git+https://${GITHUB_TOKEN}@github.com/org/repo.git@main",
                    "--description",
                    "Basic file tools",
                    "--upstream",
                    "auth-service:8080",
                    "-e",
                    "TOOL=npm:pkg@1.0.0",
                    "-e",
                    "NODE_ENV=production",
                    "-v",
                    "/host/data:/data:ro",
                    "--max-tokens",
                    "4096",
                    "--output-tokens",
                    "8192",
                    "--",
                    "-",
                ],
            }
        }
    )
    out = bare_world.run().stdout
    assert "ARG_SECRET|" not in out
    assert _args_line(out, "benign") == (
        "    args    : run --from git+ssh://<redacted>@github.com/org/repo.git@v1.2.0 "
        "--with git+https://<redacted>@github.com/org/repo.git@main "
        "--description <hidden> --upstream "
        "auth-service:8080 -e TOOL=npm:pkg@1.0.0 -e NODE_ENV=production "
        "-v /host/data:/data:ro --max-tokens 4096 --output-tokens 8192 -- -"
    )


def test_mcp_audit_reports_a_missing_script_whose_path_it_will_not_show(bare_world):
    bare_world.write_config(
        {
            "npxcache": {
                "command": "node",
                "args": ["/nonexistent/_npx/a1b2c3d4e5f6a7b8/node_modules/x/index.js"],
            },
            # The value of an option this audit does not know is not the script.
            "cfg": {"command": "node", "args": ["--openssl-config", "/x.cnf", "s.js"]},
            # Nor is the value of a secret-named option.
            "tok": {"command": "node", "args": ["-token", "/nonexistent/slot.js"]},
        }
    )
    out = bare_world.run().stdout
    assert "a1b2c3d4e5f6a7b8" not in out
    scripts = [ln for ln in out.splitlines() if ln.startswith("    script  : ")]
    assert scripts == ["    script  : <hidden path> [MISSING]"]
    assert _checks(out)["desktop_server_npxcache"]["reason"] == "script missing"
    assert "1 broken path reference(s) — servers will fail to start" in _details(
        extract_findings(out)
    )


def test_mcp_audit_command_that_exists_but_cannot_run(bare_world, tmp_path):
    plain = tmp_path / "not-a-program.txt"
    plain.write_text("x")
    bare_world.write_config({"plain": {"command": str(plain)}})
    out = bare_world.run().stdout
    assert "[MISSING]" not in out
    assert _checks(out)["desktop_server_plain"] == {
        "name": "desktop_server_plain",
        "result": "issue",
        "reason": "command is not an executable file",
    }
    assert "1 broken path reference(s) — servers will fail to start" in _details(
        extract_findings(out)
    )


def test_mcp_audit_extension_path_after_a_secret_named_option(mcp_world):
    manifest = _extension_manifest("creds", "Creds Ext")
    manifest["server"]["mcp_config"]["args"] = [
        "${__dirname}/server/index.js",
        "--credentials",
        "${__dirname}/creds.json",
    ]
    mcp_world.add_extension(
        "local.dxt.creds",
        manifest,
        settings={"isEnabled": True},
        files=("server/index.js", "creds.json"),
    )
    out = mcp_world.run().stdout
    assert "ARG_SECRET|Claude Desktop extension|Creds Ext|" not in out


def test_mcp_audit_home_prefix_is_a_whole_folder(bare_world):
    sibling = str(bare_world.home) + "my/tool/run.js"
    bare_world.write_config({"s": {"command": "node", "args": [sibling]}})
    out = bare_world.run().stdout
    assert "~my/" not in out


def test_compare_last_pairs_servers_by_name_not_by_position(tmp_path, monkeypatch):
    """db1 removed and db2 changed must not read as "db1 became db2"."""
    monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path / "state"))

    def fp(name, digits):
        return {
            "severity": "INFO",
            "domain": "mcp",
            "detail": f"Claude Desktop server {name}: npx, config fingerprint {digits}",
        }

    state.record_run(
        "mac-mcp-servers.sh",
        {},
        "info",
        [fp("db1", "1111111111"), fp("db2", "2222222222"), fp("db3", "3333333333")],
    )
    delta = state.compute_delta(
        "mac-mcp-servers.sh",
        {},
        "info",
        [fp("db2", "9999999999"), fp("db3", "3333333333")],
    )
    assert [(c["was"], c["now"]) for c in delta["changed"]] == [
        (fp("db2", "2222222222")["detail"], fp("db2", "9999999999")["detail"])
    ]
    assert [f["detail"] for f in delta["resolved"]] == [
        fp("db1", "1111111111")["detail"]
    ]
    assert delta["new"] == []


def test_compare_last_still_pairs_a_changed_number_without_a_subject(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path / "state"))

    def f(detail, severity="WARN"):
        return {"severity": severity, "domain": "storage", "detail": detail}

    # Two findings with one masked key and no subject: paired in order.
    state.record_run(
        "mac-storage.sh",
        {},
        "warn",
        [f("disk1 is 80% full"), f("disk2 is 90% full")],
    )
    delta = state.compute_delta(
        "mac-storage.sh",
        {},
        "crit",
        [f("disk1 is 85% full"), f("disk2 is 95% full", "CRIT")],
    )
    assert [(c["was"], c["now"]) for c in delta["changed"]] == [
        ("disk1 is 80% full", "disk1 is 85% full"),
        ("disk2 is 90% full", "disk2 is 95% full"),
    ]
    assert delta["new"] == [] and delta["resolved"] == []


def test_a_protected_folder_on_another_volume_is_listed_once(tmp_path):
    home = tmp_path / "home"
    for name in ("Projects", "Movies", "Documents"):
        (home / name).mkdir(parents=True)
    bindir = tmp_path / "bin"
    _mount_stub(bindir, f"{home}/Movies")
    out = _storage_lib(
        tmp_path,
        'storage_du_report "$0" 0 "$HOME"'.replace("$0", str(SCRIPTS_DIR)),
        HOME=str(home),
        PATH=f"{bindir}:{os.environ['PATH']}",
        STORAGE_DU_TIMEOUT_SECS="5",
        STORAGE_DU_BUDGET_SECS="10",
    )
    lines = out.splitlines()
    assert f"OTHER_VOLUME_DIR: {home}/Movies" in lines
    assert "HOME_ENTRIES_SKIPPED: Documents" in lines


def test_a_symlinked_heavyweight_directory_is_not_sized_as_empty(tmp_path):
    home = tmp_path / "home"
    (home / "Library").mkdir(parents=True)
    moved = tmp_path / "external" / "Caches"
    moved.mkdir(parents=True)
    (home / "Library" / "Caches").symlink_to(moved)
    (home / "Downloads").mkdir()
    # A link above the directory takes it elsewhere just the same.
    (tmp_path / "external" / "ollama" / "models").mkdir(parents=True)
    (home / ".ollama").symlink_to(tmp_path / "external" / "ollama")
    heavy = _storage_lib(tmp_path, 'storage_heavy_dirs "$1" 0 ""', str(home))
    assert f"{home}/Library/Caches" not in heavy.splitlines()
    assert f"{home}/.ollama/models" not in heavy.splitlines()
    assert f"{home}/Downloads" in heavy.splitlines()
