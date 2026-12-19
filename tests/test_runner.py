"""Tests for mac_diagnostics_mcp.runner and mac_diagnostics_mcp.state."""

import signal
import subprocess
from unittest.mock import patch

import pytest

from mac_diagnostics_mcp import state
from mac_diagnostics_mcp.runner import (
    MAX_OUTPUT_BYTES,
    MUTATION_TIMEOUT_SECS,
    SCRIPT_TIMEOUT_SECS,
    SCRIPTS_DIR,
    _build_env,
    _kill_process_tree,
    coverage_is_incomplete,
    extract_checks,
    extract_findings,
    run_diagnostic,
    run_diagnostic_structured,
    summarize_coverage,
    validate_time_arg,
    worst_severity,
)

RUNNER = "mac_diagnostics_mcp.runner"


class TestScriptsDir:
    def test_scripts_dir_exists(self):
        assert SCRIPTS_DIR.is_dir(), f"SCRIPTS_DIR not found: {SCRIPTS_DIR}"

    def test_scripts_dir_contains_sh_files(self):
        sh_files = list(SCRIPTS_DIR.glob("*.sh"))
        assert len(sh_files) >= 11, f"Expected >= 11 scripts, found {len(sh_files)}"


class TestRunDiagnosticValidation:
    def test_missing_script_raises_file_not_found(self):
        with pytest.raises(FileNotFoundError, match="Script not found"):
            run_diagnostic("does-not-exist.sh")

    def test_missing_script_message_contains_name(self):
        with pytest.raises(FileNotFoundError, match="totally-fake.sh"):
            run_diagnostic("totally-fake.sh")

    @pytest.mark.parametrize(
        "valid",
        [
            "30s",
            "15m",
            "12h",
            "7d",
            "2026-05-21",
            "2026-05-21 22:00",
            "2026-05-21T22:00:30",
        ],
    )
    def test_validate_time_arg_accepts_valid_inputs(self, valid):
        validate_time_arg("since", valid)

    @pytest.mark.parametrize(
        "invalid", ["--evil", "-h", "yesterday", "12h; rm -rf /", ""]
    )
    def test_validate_time_arg_rejects_malformed_or_flag_injection(self, invalid):
        with pytest.raises(ValueError, match="Invalid since"):
            validate_time_arg("since", invalid)


class TestArgBuilding:
    """Test kwarg-to-flag translation without spawning any process."""

    def _capture_cmd(self, *args, **kwargs):
        captured = []

        def fake_popen(cmd, **_):
            captured.append(cmd)
            raise FileNotFoundError("intentional stop")

        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", side_effect=fake_popen),
        ):
            with pytest.raises(FileNotFoundError, match="intentional stop"):
                run_diagnostic(*args, **kwargs)
        return captured[0]

    def test_bool_true_becomes_flag(self):
        cmd = self._capture_cmd("mac-sleep-investigate.sh", verbose=True, since="12h")
        assert "--verbose" in cmd
        assert "--since" in cmd
        assert "12h" in cmd

    def test_none_kwarg_omitted(self):
        cmd = self._capture_cmd("mac-network.sh", until=None)
        assert "--until" not in cmd

    def test_false_kwarg_omitted(self):
        cmd = self._capture_cmd("mac-disk-health.sh", verbose=False)
        assert "--verbose" not in cmd

    def test_apply_true_becomes_flag(self):
        cmd = self._capture_cmd("mac-node-update.sh", apply=True)
        assert "--apply" in cmd

    def test_apply_false_omitted(self):
        cmd = self._capture_cmd("mac-node-update.sh", apply=False)
        assert "--apply" not in cmd

    def test_include_mcp_venvs_becomes_hyphenated_flag(self):
        cmd = self._capture_cmd("mac-node-update.sh", include_mcp_venvs=True)
        assert "--include-mcp-venvs" in cmd

    def test_list_mcp_servers_only_stdout_flag(self):
        cmd = self._capture_cmd("mac-mcp-servers.sh")
        assert "--stdout" in cmd
        assert len([c for c in cmd if c.startswith("--")]) == 1

    def test_build_env_sets_c_locale_and_fallback_path(self, monkeypatch):
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        monkeypatch.setenv("LC_ALL", "da_DK.UTF-8")
        env = _build_env()
        assert env["LC_ALL"] == "C"
        assert env["LANG"] == "C"
        assert "/opt/homebrew/bin" in env["PATH"].split(":")
        assert "/usr/local/bin" in env["PATH"].split(":")


class TestConstants:
    def test_max_output_bytes(self):
        assert MAX_OUTPUT_BYTES == 500_000

    def test_script_timeout_has_margin_under_client_budget(self):
        assert SCRIPT_TIMEOUT_SECS < 180
        assert MUTATION_TIMEOUT_SECS < 180


class TestTimeoutHandling:
    def test_timeout_returns_partial_output_instead_of_hanging(self):
        class FakeProc:
            returncode = None

            def __init__(self):
                self.calls = 0

            def communicate(self, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)
                return ("partial output", "")

            def kill(self):
                pass

        fake_proc = FakeProc()
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=fake_proc),
        ):
            result = run_diagnostic("mac-sleep-investigate.sh")

        assert "partial output" in result
        assert f"TIMED OUT after {SCRIPT_TIMEOUT_SECS}s" in result

    def test_timeout_survives_hung_kill_communicate(self):
        class FakeProc:
            returncode = None

            def __init__(self):
                self.calls = 0

            def communicate(self, timeout=None):
                self.calls += 1
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)

            def kill(self):
                pass

        fake_proc = FakeProc()
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=fake_proc),
        ):
            result = run_diagnostic("mac-sleep-investigate.sh")

        assert f"TIMED OUT after {SCRIPT_TIMEOUT_SECS}s" in result

    def test_kill_process_tree_uses_killpg_for_session_leader(self):
        class FakeProc:
            pid = 424242
            killed = False

            def kill(self):
                self.killed = True

        proc = FakeProc()
        with patch(f"{RUNNER}.os.killpg") as mock_killpg:
            _kill_process_tree(proc)
        # TERM first (catchable: lets the perl timeout fallback forward it to
        # its own process group), then KILL.
        assert mock_killpg.call_args_list == [
            ((424242, signal.SIGTERM),),
            ((424242, signal.SIGKILL),),
        ]
        assert proc.killed is False


class TestExtractFindings:
    def test_parses_multiple_findings(self):
        output = (
            "some prose\n"
            "FINDING:WARN:disk: / is 92% full\n"
            "more prose\n"
            "FINDING:CRIT:network: no outbound connectivity\n"
        )
        assert extract_findings(output) == [
            {"severity": "WARN", "domain": "disk", "detail": "/ is 92% full"},
            {
                "severity": "CRIT",
                "domain": "network",
                "detail": "no outbound connectivity",
            },
        ]

    def test_no_findings_returns_empty(self):
        assert extract_findings("just a normal report\n") == []

    def test_ignores_malformed_lines(self):
        output = (
            "FINDING:UNKNOWN:disk: bad severity\n"
            "FINDING:WARN:NoDashOk: uppercase domain\n"
            "FINDING:INFO:disk:no space after colon\n"
            "FINDING:INFO:disk: valid line\n"
        )
        findings = extract_findings(output)
        assert findings == [
            {"severity": "INFO", "domain": "disk", "detail": "valid line"}
        ]

    def test_parses_suggestion_hint(self):
        output = (
            "FINDING:CRIT:disk: / is 97% full"
            " [suggest: investigate_disk(verbose=true)]\n"
        )
        assert extract_findings(output) == [
            {
                "severity": "CRIT",
                "domain": "disk",
                "detail": "/ is 97% full",
                "suggestion": "investigate_disk(verbose=true)",
            }
        ]

    def test_no_suggestion_means_no_key(self):
        output = "FINDING:INFO:disk: / is 40% full\n"
        findings = extract_findings(output)
        assert findings == [
            {"severity": "INFO", "domain": "disk", "detail": "/ is 40% full"}
        ]
        assert "suggestion" not in findings[0]

    def test_empty_suggestion_is_dropped(self):
        output = "FINDING:WARN:disk: / is 90% full [suggest: ]\n"
        findings = extract_findings(output)
        assert findings == [
            {"severity": "WARN", "domain": "disk", "detail": "/ is 90% full"}
        ]

    def test_brackets_without_suggest_stay_in_detail(self):
        output = "FINDING:WARN:memory: swap in use: 2048 MB [see vm.swapusage]\n"
        findings = extract_findings(output)
        assert findings == [
            {
                "severity": "WARN",
                "domain": "memory",
                "detail": "swap in use: 2048 MB [see vm.swapusage]",
            }
        ]


class TestExtractChecks:
    def test_parses_all_results_and_reasons(self):
        output = (
            "CHECK:OK:run_disk_free_space\n"
            "CHECK:ISSUE:memory_pressure: sustained pressure\n"
            "CHECK:UNKNOWN:run_wifi: command exited 1\n"
            "CHECK:SKIPPED:run_deep_logs: no trigger; use --deep to force\n"
        )
        assert extract_checks(output) == [
            {"name": "run_disk_free_space", "result": "ok"},
            {
                "name": "memory_pressure",
                "result": "issue",
                "reason": "sustained pressure",
            },
            {
                "name": "run_wifi",
                "result": "unknown",
                "reason": "command exited 1",
            },
            {
                "name": "run_deep_logs",
                "result": "skipped",
                "reason": "no trigger; use --deep to force",
            },
        ]

    def test_ignores_malformed_lines_and_empty_reason(self):
        output = (
            "CHECK:PASS:run_bad: wrong result\n"
            "CHECK:OK:9_bad: invalid name\n"
            "CHECK:OK:run_good:   \n"
            "CHECK:UNKNOWN:run_also_good\n"
        )
        assert extract_checks(output) == [
            {"name": "run_good", "result": "ok"},
            {"name": "run_also_good", "result": "unknown"},
        ]

    def test_summary_counts_outcomes(self):
        checks = extract_checks(
            "CHECK:OK:one\nCHECK:ISSUE:two\n"
            "CHECK:UNKNOWN:three\nCHECK:SKIPPED:four\nCHECK:OK:five\n"
        )
        assert summarize_coverage(checks) == {
            "total": 5,
            "ok": 2,
            "issue": 1,
            "unknown": 1,
            "skipped": 1,
        }

    @pytest.mark.parametrize(
        ("output", "expected"),
        [
            ("", False),
            ("CHECK:SKIPPED:one\nCHECK:UNKNOWN:two\n", True),
            ("CHECK:OK:one\nCHECK:UNKNOWN:two\n", False),
            ("CHECK:ISSUE:one\nCHECK:SKIPPED:two\n", False),
        ],
    )
    def test_incomplete_only_when_no_usable_evidence(self, output, expected):
        assert coverage_is_incomplete(extract_checks(output)) is expected


class TestState:
    """State recording and delta computation (docs/baselines-design.md)."""

    @pytest.fixture(autouse=True)
    def _state_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path))
        return tmp_path

    def _finding(self, detail, severity="WARN", domain="disk"):
        return {"severity": severity, "domain": domain, "detail": detail}

    def test_record_and_load_roundtrip(self):
        state.record_run(
            "mac-x.sh", {"since": "1h"}, "warn", [self._finding("/ is 90% full")]
        )
        runs = state.load_runs("mac-x.sh")
        assert len(runs) == 1
        assert runs[0]["status"] == "warn"
        assert runs[0]["params"] == {"since": "1h"}
        assert runs[0]["v"] == state.SCHEMA_VERSION

    def test_state_file_permissions(self, tmp_path):
        import stat

        state.record_run("mac-x.sh", {}, "ok", [])
        f = tmp_path / "mac-x.jsonl"
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
        assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700

    def test_mask_numbers_and_mac_addresses(self):
        assert state.mask_numbers("/ is 92% full") == "/ is #% full"
        assert (
            state.mask_numbers(
                "default gateway 192.168.1.1 is at MAC a0:b1:c2:d3:e4:f5"
            )
            == "default gateway #.#.#.# is at MAC <mac>"
        )

    def test_delta_changed_uses_number_masking(self):
        state.record_run("mac-x.sh", {}, "warn", [self._finding("/ is 90% full")])
        delta = state.compute_delta(
            "mac-x.sh", {}, "warn", [self._finding("/ is 96% full")]
        )
        assert delta["changed"] == [
            {
                "key": "disk|/ is #% full",
                "was": "/ is 90% full",
                "now": "/ is 96% full",
            }
        ]
        assert delta["new"] == [] and delta["resolved"] == []
        assert delta["params_mismatch"] is False

    def test_delta_severity_escalation_paired_as_changed(self):
        state.record_run(
            "mac-x.sh", {}, "warn", [self._finding("/ is 90% full", severity="WARN")]
        )
        delta = state.compute_delta(
            "mac-x.sh", {}, "crit", [self._finding("/ is 96% full", severity="CRIT")]
        )
        assert delta["new"] == []
        assert delta["resolved"] == []
        assert delta["changed"] == [
            {
                "key": "disk|/ is #% full",
                "was": "/ is 90% full",
                "now": "/ is 96% full",
                "severity_change": "WARN -> CRIT",
            }
        ]
        assert delta["status_change"] == "warn -> crit"

    def test_delta_multiple_findings_same_masked_key_do_not_clobber(self):
        prev = [
            self._finding("TCP port 22 is listening", domain="security"),
            self._finding("TCP port 8000 is listening", domain="security"),
        ]
        curr = [
            self._finding("TCP port 22 is listening", domain="security"),
            self._finding("TCP port 8080 is listening", domain="security"),
        ]
        state.record_run("mac-x.sh", {}, "warn", prev)
        delta = state.compute_delta("mac-x.sh", {}, "warn", curr)
        # Port 22 cancelled out cleanly; port 8000 -> 8080 paired cleanly.
        assert delta["new"] == []
        assert delta["resolved"] == []
        assert len(delta["changed"]) == 1
        assert delta["changed"][0]["was"] == "TCP port 8000 is listening"
        assert delta["changed"][0]["now"] == "TCP port 8080 is listening"

    def test_delta_new_and_resolved(self):
        state.record_run("mac-x.sh", {}, "warn", [self._finding("old problem")])
        delta = state.compute_delta(
            "mac-x.sh", {}, "warn", [self._finding("new problem")]
        )
        assert [f["detail"] for f in delta["new"]] == ["new problem"]
        assert [f["detail"] for f in delta["resolved"]] == ["old problem"]

    def test_delta_status_change(self):
        state.record_run("mac-x.sh", {}, "warn", [self._finding("x")])
        delta = state.compute_delta("mac-x.sh", {}, "ok", [])
        assert delta["status_change"] == "warn -> ok"

    def test_delta_none_without_baseline(self):
        assert state.compute_delta("mac-x.sh", {}, "ok", []) is None

    def test_delta_reports_error_on_unreadable_state_file(self, tmp_path):
        state.record_run("mac-x.sh", {}, "ok", [])
        f = tmp_path / "mac-x.jsonl"
        f.chmod(0o000)
        try:
            delta = state.compute_delta("mac-x.sh", {}, "ok", [])
            assert delta is not None
            assert "error" in delta
        finally:
            f.chmod(0o600)

    def test_delta_params_mismatch_falls_back_to_latest(self):
        state.record_run("mac-x.sh", {"since": "1h"}, "warn", [self._finding("x")])
        delta = state.compute_delta("mac-x.sh", {"since": "24h"}, "ok", [])
        assert delta["params_mismatch"] is True

    def test_corrupt_lines_skipped(self, tmp_path):
        f = tmp_path / "mac-x.jsonl"
        f.write_text(
            '{"v": 1, "params": {}, "status": "ok", "findings": []}\nnot json\n'
        )
        assert len(state.load_runs("mac-x.sh")) == 1

    def test_prune_keeps_recent_records(self, tmp_path):
        f = tmp_path / "mac-x.jsonl"
        rec = '{"v": 1, "params": {}, "status": "ok", "findings": []}'
        f.write_text("\n".join([rec] * 150) + "\n")
        state.record_run("mac-x.sh", {}, "ok", [])
        assert len(state.load_runs("mac-x.sh")) == state.PRUNE_TO

    def test_state_failure_does_not_break_recording(self, tmp_path):
        tmp_path.chmod(0o000)
        try:
            state.record_run("mac-x.sh", {}, "ok", [])  # must not raise
        finally:
            tmp_path.chmod(0o755)


class TestCompareLastIntegration:
    @pytest.fixture(autouse=True)
    def _state_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path))

    def _fake_proc(self, out):
        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return (out, "")

            def kill(self):
                pass

        return FakeProc()

    def test_meta_kwargs_never_reach_script_argv(self):
        captured = []

        def fake_popen(cmd, **_):
            captured.append(cmd)
            return self._fake_proc("report\nFINDING:INFO:disk: / is 40% full\n")

        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", side_effect=fake_popen),
        ):
            res = run_diagnostic_structured(
                "mac-quick-health.sh", compare_last=True, include_report=False
            )

        assert "--compare-last" not in captured[0]
        assert "--include-report" not in captured[0]
        assert res["report"] == ""
        assert len(res["findings"]) == 1

    def test_second_run_with_compare_last_yields_delta(self):
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(
                f"{RUNNER}.subprocess.Popen",
                return_value=self._fake_proc("FINDING:WARN:disk: / is 90% full\n"),
            ),
        ):
            first = run_diagnostic_structured("mac-quick-health.sh")
        assert "delta" not in first  # no baseline yet

        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(
                f"{RUNNER}.subprocess.Popen",
                return_value=self._fake_proc("FINDING:WARN:disk: / is 96% full\n"),
            ),
        ):
            second = run_diagnostic_structured("mac-quick-health.sh", compare_last=True)

        assert second["delta"]["changed"][0]["now"] == "/ is 96% full"


class TestWorstSeverity:
    def test_empty_is_ok(self):
        assert worst_severity([]) == "ok"

    def test_info_only(self):
        assert worst_severity([{"severity": "INFO"}]) == "info"

    def test_crit_wins(self):
        findings = [{"severity": "WARN"}, {"severity": "CRIT"}, {"severity": "INFO"}]
        assert worst_severity(findings) == "crit"

    def test_warn(self):
        assert worst_severity([{"severity": "INFO"}, {"severity": "WARN"}]) == "warn"


class TestRunDiagnosticStructured:
    @pytest.fixture(autouse=True)
    def _state_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path))

    def _fake_proc(self, out, err="", returncode=0):
        class FakeProc:
            def communicate(self, timeout=None):
                return (out, err)

            def kill(self):
                pass

        proc = FakeProc()
        proc.returncode = returncode
        return proc

    def test_structured_shape_and_status(self):
        out = "report text\nFINDING:WARN:disk: / is 90% full\n"
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(
                "mac_diagnostics_mcp.runner.subprocess.Popen",
                return_value=self._fake_proc(out),
            ),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["script"] == "mac-quick-health.sh"
        assert result["status"] == "warn"
        assert result["timed_out"] is False
        assert result["truncated"] is False
        assert result["findings"] == [
            {"severity": "WARN", "domain": "disk", "detail": "/ is 90% full"}
        ]
        assert "report text" in result["report"]
        assert result["checks"] == []
        assert result["coverage"] == {
            "total": 0,
            "ok": 0,
            "issue": 0,
            "unknown": 0,
            "skipped": 0,
        }

    def test_all_unknown_checks_mark_incomplete_and_skip_baseline(self):
        out = "CHECK:UNKNOWN:run_disk: command exited 1\nCHECK:SKIPPED:run_deep\n"
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=self._fake_proc(out)),
        ):
            result = run_diagnostic_structured(
                "mac-quick-health.sh", compare_last=True, include_report=False
            )

        assert result["status"] == "incomplete"
        assert result["coverage"]["unknown"] == 1
        assert result["coverage"]["skipped"] == 1
        assert result["delta"] == {
            "error": (
                "partial or unassessed run (timeout, truncation, failure, "
                "or no usable checks) — delta skipped"
            )
        }
        assert result["report"] == ""
        assert state.load_runs("mac-quick-health.sh") == []

    def test_mixed_coverage_keeps_severity_and_records_baseline(self):
        out = (
            "CHECK:OK:run_disk\nCHECK:UNKNOWN:run_wifi: denied\n"
            "FINDING:INFO:disk: boot data volume is 40% full\n"
        )
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=self._fake_proc(out)),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["status"] == "info"
        assert result["coverage"] == {
            "total": 2,
            "ok": 1,
            "issue": 0,
            "unknown": 1,
            "skipped": 0,
        }
        assert len(state.load_runs("mac-quick-health.sh")) == 1

    def test_warn_precedes_incomplete_coverage_but_baseline_is_skipped(self):
        out = (
            "CHECK:UNKNOWN:run_network: command exited 1\n"
            "FINDING:WARN:network: connectivity could not be verified\n"
        )
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=self._fake_proc(out)),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["status"] == "warn"
        assert result["coverage"]["unknown"] == 1
        assert state.load_runs("mac-quick-health.sh") == []

    def test_issue_is_usable_coverage(self):
        out = "CHECK:ISSUE:memory_pressure: sustained pressure\n"
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=self._fake_proc(out)),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["status"] != "incomplete"
        assert result["coverage"]["issue"] == 1
        assert len(state.load_runs("mac-quick-health.sh")) == 1

    def test_legacy_report_without_checks_keeps_ok_status(self):
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(
                f"{RUNNER}.subprocess.Popen",
                return_value=self._fake_proc("ordinary legacy report\n"),
            ),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["status"] == "ok"
        assert result["coverage"]["total"] == 0

    def test_timeout_marks_status_incomplete_and_skips_baseline_recording(self):
        class TimeoutProc:
            returncode = None

            def __init__(self):
                self.calls = 0

            def communicate(self, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)
                return ("partial", "")

            def kill(self):
                pass

        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=TimeoutProc()),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["timed_out"] is True
        assert result["status"] == "incomplete"
        assert state.load_runs("mac-quick-health.sh") == []

    def test_truncated_run_marks_status_incomplete_and_skips_baseline_recording(self):
        huge = "x" * (MAX_OUTPUT_BYTES + 1024)
        with (
            patch(f"{RUNNER}.Path.exists", return_value=True),
            patch(f"{RUNNER}.subprocess.Popen", return_value=self._fake_proc(huge)),
        ):
            result = run_diagnostic_structured("mac-quick-health.sh")

        assert result["truncated"] is True
        assert result["status"] == "incomplete"
        assert state.load_runs("mac-quick-health.sh") == []
