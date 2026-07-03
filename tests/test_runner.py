"""Smoke tests for mcp.runner."""

import subprocess
from unittest.mock import patch

import pytest

from mcp.runner import (
    MAX_OUTPUT_BYTES,
    SCRIPT_TIMEOUT_SECS,
    SCRIPTS_DIR,
    run_diagnostic,
)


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


class TestArgBuilding:
    """Test kwarg-to-flag translation without spawning any process."""

    def _capture_cmd(self, *args, **kwargs):
        captured = []

        def fake_popen(cmd, **_):
            captured.append(cmd)
            raise FileNotFoundError("intentional stop")

        with (
            patch("mcp.runner.Path.exists", return_value=True),
            patch("mcp.runner.subprocess.Popen", side_effect=fake_popen),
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
        # No extra flags for a no-arg tool
        assert len([c for c in cmd if c.startswith("--")]) == 1


class TestConstants:
    def test_max_output_bytes(self):
        assert MAX_OUTPUT_BYTES == 500_000

    def test_script_timeout_has_margin_under_client_budget(self):
        # The MCP client gives up on a tool call after ~240s. Our own timeout
        # must fire well before that so a (possibly truncated) result can
        # still make it back to the client instead of the call just hanging.
        assert SCRIPT_TIMEOUT_SECS < 180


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
            patch("mcp.runner.Path.exists", return_value=True),
            patch("mcp.runner.subprocess.Popen", return_value=fake_proc),
        ):
            result = run_diagnostic("mac-sleep-investigate.sh")

        assert "partial output" in result
        assert f"TIMED OUT after {SCRIPT_TIMEOUT_SECS}s" in result

    def test_timeout_survives_hung_kill_communicate(self):
        # Even the post-kill communicate() can itself hang (e.g. a
        # grandchild process still holding the pipe open). That must not
        # propagate as an unhandled exception / second hang.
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
            patch("mcp.runner.Path.exists", return_value=True),
            patch("mcp.runner.subprocess.Popen", return_value=fake_proc),
        ):
            result = run_diagnostic("mac-sleep-investigate.sh")

        assert f"TIMED OUT after {SCRIPT_TIMEOUT_SECS}s" in result
