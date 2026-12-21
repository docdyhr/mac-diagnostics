"""Raw command output -> shared normalizer -> structured findings fixtures.

The older report fixtures remain useful for verdict compatibility. These tests
add the missing collection boundary: empty, denied, malformed, localized, and
timed-out command output must become honest normalized markers before findings
are emitted. All paths and addresses are synthetic documentation values.
"""

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from mac_diagnostics_mcp.runner import SCRIPTS_DIR, extract_checks, extract_findings

FIXTURES = Path(__file__).parent / "fixtures"
DARWIN_ONLY = pytest.mark.skipif(sys.platform != "darwin", reason="BSD date")


def _normalize(domain: str, function: str, *args: str, fixture: str) -> str:
    raw = (FIXTURES / domain / fixture).read_text(encoding="utf-8")
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'set -euo pipefail; source "$1"; shift; "$@"',
            "_",
            str(SCRIPTS_DIR / f"lib-{domain}.sh"),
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


def _fixture_findings(script: str, normalized: str, tmp_path: Path) -> list:
    fixture = tmp_path / f"{script}.raw-normalized.txt"
    fixture.write_text(normalized, encoding="utf-8")
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / script), "--stdout"],
        env={**os.environ, "MAC_DIAG_FINDINGS_FIXTURE": str(fixture)},
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return extract_findings(res.stdout)


def _details(findings, severity=None, domain=None):
    return [
        f["detail"]
        for f in findings
        if severity in (None, f["severity"]) and domain in (None, f["domain"])
    ]


def _failed_network_layers() -> str:
    return "\n".join(
        [
            _normalize(
                "network", "network_normalize_tcp", "1", fixture="ping-empty.txt"
            ),
            _normalize(
                "network", "network_normalize_https", "28", fixture="https-timeout.txt"
            ),
        ]
    )


def _configured_destination() -> str:
    return _normalize(
        "backup",
        "backup_normalize_destination",
        "0",
        fixture="destination-configured.txt",
    )


class TestNetworkRawFixtures:
    def test_all_layers_fail_from_raw_output(self, tmp_path):
        ping_1111 = _normalize(
            "network",
            "network_normalize_ping",
            "2",
            "1111",
            fixture="ping-100-loss.txt",
        )
        ping_8888 = _normalize(
            "network",
            "network_normalize_ping",
            "2",
            "8888",
            fixture="ping-100-loss.txt",
        )
        normalized = "\n".join([ping_1111, ping_8888, _failed_network_layers()])
        assert "PING_1111_LOSS_PCT: 100.0" in normalized
        assert "PING_8888_RESULT: unreachable" in normalized
        assert "HTTPS_RESULT: failed" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        crit = _details(findings, "CRIT", "network")
        assert len(crit) == 1
        assert "ICMP unreachable" in crit[0]
        assert "TCP apple.com:443 failed" in crit[0]
        assert "HTTPS failed (curl exit 28)" in crit[0]

    @pytest.mark.parametrize(
        ("fixture", "rc"),
        [
            ("ping-localized.txt", "2"),
            ("ping-empty.txt", "0"),
            ("ping-denied.txt", "1"),
            ("ping-timeout.txt", "124"),
            ("ping-malformed.txt", "0"),
        ],
    )
    def test_unparseable_ping_never_fabricates_an_outage(self, fixture, rc, tmp_path):
        ping_1111 = _normalize(
            "network", "network_normalize_ping", rc, "1111", fixture=fixture
        )
        ping_8888 = _normalize(
            "network", "network_normalize_ping", rc, "8888", fixture=fixture
        )
        assert "PING_1111_LOSS_PCT: unknown" in ping_1111
        assert "PING_8888_RESULT: unknown" in ping_8888
        findings = _fixture_findings(
            "mac-network.sh",
            "\n".join([ping_1111, ping_8888, _failed_network_layers()]),
            tmp_path,
        )
        assert not _details(findings, "CRIT", "network")
        assert any(
            "ICMP reachability could not be determined" in d
            for d in _details(findings, "WARN", "network")
        )
        assert not any("ICMP unreachable to both" in d for d in _details(findings))

    def test_https_timeout_is_not_http_000_success(self, tmp_path):
        normalized = _normalize(
            "network", "network_normalize_https", "28", fixture="https-timeout.txt"
        )
        assert "HTTPS_RESULT: failed" in normalized
        assert "HTTPS_HTTP_CODE: 000" in normalized
        assert "HTTPS_CURL_EXIT: 28" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(
            "HTTPS request to apple.com failed (curl exit 28)" in d
            for d in _details(findings, "WARN", "network")
        )
        assert not any("HTTP 000" in d or "succeeded" in d for d in _details(findings))

    def test_malformed_https_with_zero_exit_is_explicit_failure(self, tmp_path):
        normalized = _normalize(
            "network", "network_normalize_https", "0", fixture="https-malformed.txt"
        )
        assert "HTTPS_RESULT: failed" in normalized
        assert "HTTPS_PARSE: invalid" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(
            "malformed curl output" in d and "transport outcome unconfirmed" in d
            for d in _details(findings, "WARN", "network")
        )
        assert not any("succeeded" in d for d in _details(findings))

    def test_valid_https_raw_output_completes(self, tmp_path):
        normalized = _normalize(
            "network", "network_normalize_https", "0", fixture="https-ok.txt"
        )
        assert "HTTPS_RESULT: completed" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(
            "succeeded (HTTP 200)" in d for d in _details(findings, "INFO", "network")
        )

    def test_tcp_raw_exit_status_becomes_a_finding(self, tmp_path):
        normalized = _normalize(
            "network", "network_normalize_tcp", "1", fixture="ping-empty.txt"
        )
        assert "TCP_443_RESULT: failed" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(
            "TCP connection to apple.com:443 failed" in d
            for d in _details(findings, "WARN", "network")
        )

    def test_active_interface_raw_output(self, tmp_path):
        normalized = _normalize(
            "network",
            "network_normalize_interface",
            "0",
            "0",
            (FIXTURES / "network/route-active.txt").read_text(encoding="utf-8"),
            (FIXTURES / "network/ifconfig-active.txt").read_text(encoding="utf-8"),
            fixture="ping-empty.txt",
        )
        assert "NET_INTERFACE: en0" in normalized
        assert "NET_LINK: active" in normalized
        assert "NET_IP: yes" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(
            "en0 is active and has an IP address" in d
            for d in _details(findings, "INFO", "network")
        )

    @pytest.mark.parametrize("bad_part", ["route", "ifconfig"])
    def test_malformed_interface_data_is_unknown(self, bad_part, tmp_path):
        route_name = (
            "route-malformed.txt" if bad_part == "route" else "route-active.txt"
        )
        ifconfig_name = (
            "ifconfig-malformed.txt"
            if bad_part == "ifconfig"
            else "ifconfig-active.txt"
        )
        normalized = _normalize(
            "network",
            "network_normalize_interface",
            "0",
            "0",
            (FIXTURES / "network" / route_name).read_text(encoding="utf-8"),
            (FIXTURES / "network" / ifconfig_name).read_text(encoding="utf-8"),
            fixture="ping-empty.txt",
        )
        if bad_part == "route":
            assert "NET_INTERFACE: unknown" in normalized
            expected = "default-route interface could not be determined"
        else:
            assert "NET_INTERFACE: en0" in normalized
            assert "NET_LINK: unknown" in normalized and "NET_IP: unknown" in normalized
            expected = "interface/link/IP assessment incomplete for en0"
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(expected in d for d in _details(findings, "WARN", "network"))
        assert not any("is inactive" in d for d in _details(findings))

    def test_empty_successful_route_output_means_no_default_route(self, tmp_path):
        normalized = _normalize(
            "network",
            "network_normalize_interface",
            "0",
            "0",
            "",
            "",
            fixture="ping-empty.txt",
        )
        assert "NET_INTERFACE: none" in normalized
        findings = _fixture_findings("mac-network.sh", normalized, tmp_path)
        assert any(
            "no default-route interface found" in d
            for d in _details(findings, "WARN", "network")
        )


class TestBackupRawFixtures:
    def test_explicit_no_destination_is_method_specific(self, tmp_path):
        normalized = "\n".join(
            [
                _normalize(
                    "backup",
                    "backup_normalize_destination",
                    "0",
                    fixture="destination-none.txt",
                ),
                _normalize(
                    "backup",
                    "backup_normalize_latest",
                    "1",
                    fixture="latest-denied.txt",
                ),
                "BACKUP_PRODUCT_COUNT: 0",
            ]
        )
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        crit = _details(findings, "CRIT", "backup")
        assert len(crit) == 1
        assert "Time Machine backups cannot run" in crit[0]
        assert "overall backup coverage is unknown" in crit[0]
        assert not any("data is not being backed up" in d for d in crit)
        assert not any("age could not be determined" in d for d in _details(findings))

    @pytest.mark.parametrize(
        ("fixture", "rc"),
        [
            ("destination-empty.txt", "0"),
            ("destination-denied.txt", "1"),
            ("destination-malformed.txt", "0"),
        ],
    )
    def test_unreadable_destination_is_unknown_not_none(self, fixture, rc, tmp_path):
        normalized = _normalize(
            "backup", "backup_normalize_destination", rc, fixture=fixture
        )
        assert "DESTINATION: unknown" in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        assert not _details(findings, "CRIT", "backup")
        assert any(
            "destination configuration could not be determined" in d
            for d in _details(findings, "WARN", "backup")
        )

    def test_running_raw_status_is_preserved(self, tmp_path):
        normalized = _normalize(
            "backup", "backup_normalize_running", "0", fixture="running.txt"
        )
        assert "BACKUP_RUNNING: yes" in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        assert any(
            "running right now" in d for d in _details(findings, "INFO", "backup")
        )

    @DARWIN_ONLY
    def test_valid_latest_backup_raw_path_yields_age_finding(self, tmp_path):
        latest = _normalize(
            "backup", "backup_normalize_latest", "0", fixture="latest-valid.txt"
        )
        assert "LAST_BACKUP_AGE_STATUS: known" in latest
        assert "LAST_BACKUP_AGE_DAYS: unknown" not in latest
        findings = _fixture_findings(
            "mac-backup.sh", "\n".join([_configured_destination(), latest]), tmp_path
        )
        assert any(
            "latest Time Machine backup is" in d
            for d in _details(findings, domain="backup")
        )

    def test_denied_latest_and_snapshots_are_unknown_not_none(self, tmp_path):
        latest = _normalize(
            "backup", "backup_normalize_latest", "1", fixture="latest-denied.txt"
        )
        snapshots = _normalize(
            "backup", "backup_normalize_snapshots", "1", fixture="snapshots-denied.txt"
        )
        assert "LAST_BACKUP: unknown" in latest
        assert "LOCAL_SNAPSHOTS: unknown" in snapshots
        findings = _fixture_findings(
            "mac-backup.sh",
            "\n".join([_configured_destination(), latest, snapshots]),
            tmp_path,
        )
        warns = _details(findings, "WARN", "backup")
        assert any("metadata could not be read" in d for d in warns)
        assert any("snapshots could not be read" in d for d in warns)
        assert not any(
            "no completed" in d or "no local" in d for d in _details(findings)
        )

    def test_empty_latest_with_zero_exit_means_no_completed_backup(self, tmp_path):
        latest = _normalize(
            "backup", "backup_normalize_latest", "0", fixture="latest-empty.txt"
        )
        assert "LAST_BACKUP: none" in latest
        findings = _fixture_findings(
            "mac-backup.sh", "\n".join([_configured_destination(), latest]), tmp_path
        )
        assert any(
            "destination is configured but no completed Time Machine backup" in d
            for d in _details(findings, "WARN", "backup")
        )

    def test_malformed_latest_output_is_unknown(self, tmp_path):
        latest = _normalize(
            "backup", "backup_normalize_latest", "0", fixture="latest-malformed.txt"
        )
        assert "LAST_BACKUP: unknown" in latest
        findings = _fixture_findings(
            "mac-backup.sh", "\n".join([_configured_destination(), latest]), tmp_path
        )
        assert any(
            "metadata could not be read" in d
            for d in _details(findings, "WARN", "backup")
        )

    def test_invalid_latest_timestamp_warns_about_unknown_age(self, tmp_path):
        latest = _normalize(
            "backup",
            "backup_normalize_latest",
            "0",
            fixture="latest-invalid-timestamp.txt",
        )
        assert "LAST_BACKUP_AGE_DAYS: unknown" in latest
        assert "LAST_BACKUP_AGE_STATUS: unknown" in latest
        findings = _fixture_findings(
            "mac-backup.sh", "\n".join([_configured_destination(), latest]), tmp_path
        )
        assert any(
            "age could not be determined" in d
            for d in _details(findings, "WARN", "backup")
        )
        assert not any("latest Time Machine backup is" in d for d in _details(findings))

    def test_valid_snapshots_raw_output_is_counted(self, tmp_path):
        snapshots = _normalize(
            "backup", "backup_normalize_snapshots", "0", fixture="snapshots-valid.txt"
        )
        assert "LOCAL_SNAPSHOTS: 2" in snapshots
        findings = _fixture_findings("mac-backup.sh", snapshots, tmp_path)
        assert any(
            "2 local Time Machine snapshot(s)" in d
            for d in _details(findings, "INFO", "backup")
        )

    def test_malformed_snapshot_output_is_unknown(self, tmp_path):
        snapshots = _normalize(
            "backup",
            "backup_normalize_snapshots",
            "0",
            fixture="snapshots-malformed.txt",
        )
        assert "LOCAL_SNAPSHOTS: unknown" in snapshots
        findings = _fixture_findings("mac-backup.sh", snapshots, tmp_path)
        assert any(
            "snapshots could not be read" in d
            for d in _details(findings, "WARN", "backup")
        )


class TestBackupDestinationAndFailureProbes:
    def test_mounted_destination_reports_measured_free_space(self, tmp_path):
        probe = _normalize(
            "backup",
            "backup_normalize_destination_probe",
            "configured",
            "0",
            "0",
            "/Volumes/ExampleBackup",
            fixture="df-reachable.txt",
        )
        assert "DESTINATION_REACHABILITY: reachable" in probe
        assert "DESTINATION_AVAILABLE_SPACE: measured" in probe
        assert "DESTINATION_AVAILABLE_SPACE_KB: 104857600" in probe
        findings = _fixture_findings(
            "mac-backup.sh",
            "\n".join([_configured_destination(), probe]),
            tmp_path,
        )
        assert any(
            "mounted and reachable with 100.0 GiB available" in d
            for d in _details(findings, "INFO", "backup")
        )

    def test_missing_mount_does_not_claim_server_unreachable(self, tmp_path):
        probe = _normalize(
            "backup",
            "backup_normalize_destination_probe",
            "configured",
            "1",
            "0",
            "/Volumes/ExampleBackup",
            fixture="latest-empty.txt",
        )
        assert "DESTINATION_REACHABILITY: not_mounted" in probe
        findings = _fixture_findings(
            "mac-backup.sh",
            "\n".join([_configured_destination(), probe]),
            tmp_path,
        )
        assert any(
            "not currently mounted" in d and "server reachability was not tested" in d
            for d in _details(findings, "WARN", "backup")
        )
        assert not any("server is unreachable" in d for d in _details(findings))

    def test_parent_volume_free_space_is_not_destination_evidence(self, tmp_path):
        probe = _normalize(
            "backup",
            "backup_normalize_destination_probe",
            "configured",
            "0",
            "0",
            "/Volumes/ExampleBackup",
            fixture="df-parent-volume.txt",
        )
        assert "DESTINATION_REACHABILITY: not_mounted" in probe
        assert "DESTINATION_AVAILABLE_SPACE_KB" not in probe
        findings = _fixture_findings(
            "mac-backup.sh",
            "\n".join([_configured_destination(), probe]),
            tmp_path,
        )
        assert any(
            "not currently mounted" in d for d in _details(findings, "WARN", "backup")
        )
        assert not any(
            "GiB available" in d for d in _details(findings, "INFO", "backup")
        )

    @pytest.mark.parametrize(
        ("rc", "fixture"), [("124", "latest-empty.txt"), ("0", "df-malformed.txt")]
    )
    def test_failed_or_malformed_df_probe_is_unknown(self, rc, fixture, tmp_path):
        probe = _normalize(
            "backup",
            "backup_normalize_destination_probe",
            "configured",
            "0",
            rc,
            "/Volumes/ExampleBackup",
            fixture=fixture,
        )
        assert "DESTINATION_REACHABILITY: unknown" in probe
        assert "DESTINATION_AVAILABLE_SPACE: unknown" in probe
        findings = _fixture_findings(
            "mac-backup.sh",
            "\n".join([_configured_destination(), probe]),
            tmp_path,
        )
        assert any(
            "reachability or available space could not be determined" in d
            for d in _details(findings, "WARN", "backup")
        )

    def test_no_destination_does_not_emit_a_reachability_finding(self, tmp_path):
        probe = _normalize(
            "backup",
            "backup_normalize_destination_probe",
            "none",
            "0",
            "0",
            "none",
            fixture="latest-empty.txt",
        )
        assert "DESTINATION_REACHABILITY: not_configured" in probe
        findings = _fixture_findings(
            "mac-backup.sh",
            "\n".join(
                [
                    _normalize(
                        "backup",
                        "backup_normalize_destination",
                        "0",
                        fixture="destination-none.txt",
                    ),
                    probe,
                    "BACKUP_PRODUCT_COUNT: 0",
                ]
            ),
            tmp_path,
        )
        assert len(_details(findings, "CRIT", "backup")) == 1
        assert not any(
            "reachable" in d or "not currently mounted" in d for d in _details(findings)
        )

    def test_failure_events_are_counted_without_returning_log_text(self, tmp_path):
        normalized = _normalize(
            "backup",
            "backup_normalize_failed_attempts",
            "0",
            "0",
            fixture="backupd-failures.txt",
        )
        assert "BACKUP_FAILURE_LOG_STATE: ok" in normalized
        assert "BACKUP_FAILURE_EVENTS: 2" in normalized
        for private in (
            "PrivateData",
            "fixture-password",
            "fixture-user",
            "backupd[123]",
        ):
            assert private not in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        warns = _details(findings, "WARN", "backup")
        assert any("2 Time Machine failure event(s)" in d for d in warns)
        assert not any("PrivateData" in d or "fixture-password" in d for d in warns)

    def test_clean_failure_log_does_not_overclaim_no_backup_failures(self, tmp_path):
        normalized = _normalize(
            "backup",
            "backup_normalize_failed_attempts",
            "0",
            "0",
            fixture="backupd-clean.txt",
        )
        assert "BACKUP_FAILURE_EVENTS: 0" in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        assert any(
            "no matching Time Machine failure events" in d
            for d in _details(findings, "INFO", "backup")
        )

    def test_denied_failure_log_is_unknown(self, tmp_path):
        normalized = _normalize(
            "backup",
            "backup_normalize_failed_attempts",
            "0",
            "0",
            fixture="backupd-denied.txt",
        )
        assert "BACKUP_FAILURE_LOG_STATE: unavailable" in normalized
        assert "BACKUP_FAILURE_EVENTS: unknown" in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        assert any(
            "recent failed attempts are unknown" in d
            for d in _details(findings, "WARN", "backup")
        )

    def test_timed_out_failure_log_is_unknown(self, tmp_path):
        normalized = _normalize(
            "backup",
            "backup_normalize_failed_attempts",
            "124",
            "0",
            fixture="latest-empty.txt",
        )
        assert "BACKUP_FAILURE_LOG_STATE: timeout" in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        assert any(
            "log scan timed out" in d for d in _details(findings, "WARN", "backup")
        )

    def test_capped_failure_log_is_explicitly_partial(self, tmp_path):
        normalized = _normalize(
            "backup",
            "backup_normalize_failed_attempts",
            "141",
            "1",
            fixture="backupd-failures.txt",
        )
        assert "BACKUP_FAILURE_LOG_STATE: capped" in normalized
        assert "BACKUP_FAILURE_EVENTS: 2" in normalized
        findings = _fixture_findings("mac-backup.sh", normalized, tmp_path)
        assert any(
            "2 Time Machine failure event(s)" in d and "partial" in d
            for d in _details(findings, "WARN", "backup")
        )

    def test_skipped_failure_scan_names_deep_override(self, tmp_path):
        findings = _fixture_findings(
            "mac-backup.sh",
            "SKIPPED: Time Machine failed-attempt log scan "
            "(no trigger; use --deep to force)\n",
            tmp_path,
        )
        assert any(
            "scan skipped" in d and "deep=true" in d
            for d in _details(findings, "INFO", "backup")
        )


NO_DESTINATION_TMUTIL = """#!/bin/sh
case "$1" in
  destinationinfo) echo "No destination configured." ;;
  status) printf 'Backup session status:\n{\n    Running = 0;\n}\n' ;;
  latestbackup) : ;;
  listlocalsnapshots) : ;;
esac
"""


def _backup_stub_env(tmp_path: Path, tmutil: str, df: str | None = None):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("tmutil", tmutil), ("defaults", "#!/bin/sh\nexit 1\n")):
        stub = bindir / name
        stub.write_text(body)
        stub.chmod(0o755)
    if df is not None:
        stub = bindir / "df"
        stub.write_text(df)
        stub.chmod(0o755)
    log_marker = tmp_path / "log-called"
    log = bindir / "log"
    log.write_text(
        "#!/bin/sh\n"
        'printf called > "$BACKUP_TEST_LOG_MARKER"\n'
        "printf '%s\\n' '2026-12-19 backupd: Backup completed successfully'\n"
    )
    log.chmod(0o755)
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "BACKUP_TEST_LOG_MARKER": str(log_marker),
        # Never this Mac's own preferences: unreadable ones (no Full Disk
        # Access) make the configuration check unknown.
        "MAC_DIAG_TM_PREFS_DOMAIN": str(tmp_path / "prefs" / "com.apple.TimeMachine"),
    }
    return env, log_marker


def _run_backup_with_stubs(env: dict, *args: str):
    return subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "mac-backup.sh"), "--stdout", *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )


def test_no_destination_skips_failure_log_by_default(tmp_path):
    env, log_marker = _backup_stub_env(tmp_path, NO_DESTINATION_TMUTIL)
    res = _run_backup_with_stubs(env)
    assert not log_marker.exists()
    assert "DESTINATION_REACHABILITY: not_configured" in res.stdout
    assert "SKIPPED: Time Machine failed-attempt log scan" in res.stdout
    checks = {c["name"]: c["result"] for c in extract_checks(res.stdout)}
    assert checks["run_time_machine_failed_attempt_log_scan"] == "skipped"
    assert checks["run_time_machine_configuration_and_status"] == "ok"


def test_deep_forces_failure_log_even_without_destination(tmp_path):
    env, log_marker = _backup_stub_env(tmp_path, NO_DESTINATION_TMUTIL)
    res = _run_backup_with_stubs(env, "--deep")
    assert log_marker.exists()
    assert "BACKUP_FAILURE_LOG_STATE: ok" in res.stdout
    assert "BACKUP_FAILURE_EVENTS: 0" in res.stdout
    assert "SKIPPED: Time Machine failed-attempt log scan" not in res.stdout
    checks = {c["name"]: c["result"] for c in extract_checks(res.stdout)}
    assert checks["run_time_machine_failure_events_backupd_last_24h"] == "ok"


@DARWIN_ONLY
def test_healthy_mounted_destination_skips_failure_log(tmp_path):
    mount = tmp_path / "Destination With Space"
    mount.mkdir()
    stamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
    tmutil = """#!/bin/sh
case "$1" in
  destinationinfo)
    printf 'Name          : Example Backup\n'
    printf 'Mount Point   : %s\n' "$FIXTURE_MOUNT"
    ;;
  status) printf 'Backup session status:\n{\n    Running = 0;\n}\n' ;;
  latestbackup) printf '%s\n' "$FIXTURE_MOUNT/$FIXTURE_STAMP.backup" ;;
  listlocalsnapshots) : ;;
esac
"""
    df = """#!/bin/sh
printf 'Filesystem   1024-blocks      Used Available Capacity  Mounted on\n'
printf '/dev/disk9s1   209715200 104857600 104857600    51%%    %s\n' "$FIXTURE_MOUNT"
"""
    env, log_marker = _backup_stub_env(tmp_path, tmutil, df)
    env.update(FIXTURE_MOUNT=str(mount), FIXTURE_STAMP=stamp)
    res = _run_backup_with_stubs(env)
    assert not log_marker.exists(), res.stdout
    assert "DESTINATION_AVAILABLE_SPACE_KB: 104857600" in res.stdout
    assert "LAST_BACKUP_AGE_DAYS: 0" in res.stdout
    assert "SKIPPED: Time Machine failed-attempt log scan" in res.stdout
    findings = extract_findings(res.stdout)
    assert any(
        "mounted and reachable with 100.0 GiB available" in f["detail"]
        for f in findings
    )
