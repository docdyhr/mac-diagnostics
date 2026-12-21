"""Fixture-driven unit tests for bash findings, lib-assess.sh, and temp cleanup."""

import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from mac_diagnostics_mcp.runner import SCRIPTS_DIR, extract_findings


def _run_fixture(script_name: str, fixture_text: str, tmp_path: Path) -> list[dict]:
    fixture = tmp_path / "fixture.txt"
    fixture.write_text(fixture_text, encoding="utf-8")
    env = os.environ.copy()
    env["MAC_DIAG_FINDINGS_FIXTURE"] = str(fixture)
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / script_name), "--stdout"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return extract_findings(res.stdout)


class TestFixtureFindings:
    def test_security_findings_ports_filevault_and_signatures(self, tmp_path):
        report = "\n".join(
            [
                "FILEVAULT: FileVault is Off.",
                "SIP: System Integrity Protection status: enabled.",
                "GATEKEEPER: assessments enabled",
                "FIREWALL_STATE: Firewall is enabled. (State = 1)",
                "FIREWALL_STEALTH: Stealth mode enabled",
                "OPEN_TCP_PORT: 22",
                "OPEN_TCP_PORT: 445",
                "OPEN_TCP_PORT: 5900",
                "USER_WILDCARD_LISTEN: node *:8080",
                (
                    "ITEM_STATUS|user:homebrew.mxcl.ollama.plist"
                    "|/opt/homebrew/opt/ollama/bin/ollama|ADHOC-BREW"
                ),
                "ITEM_STATUS|user:com.custom.helper.plist|/Users/test/bin/helper|ADHOC",
                "ITEM_STATUS|agent:com.shady.plist|/tmp/dropper|TEMP-PATH",
                "ITEM_STATUS|user:com.stale.plist|/Users/test/old/bin|MISSING",
            ]
        )
        findings = _run_fixture("mac-security.sh", report, tmp_path)

        assert any(
            f["severity"] == "CRIT" and "FileVault is off" in f["detail"]
            for f in findings
        )
        assert any(
            f["severity"] == "WARN" and "Remote Login (SSH)" in f["detail"]
            for f in findings
        )
        assert any(
            f["severity"] == "WARN" and "File Sharing (SMB)" in f["detail"]
            for f in findings
        )
        assert any(
            f["severity"] == "WARN" and "Screen Sharing / VNC" in f["detail"]
            for f in findings
        )
        assert any(
            f["severity"] == "INFO"
            and "third-party user process(es) listening on all interfaces"
            in f["detail"]
            for f in findings
        )
        # Homebrew ad-hoc is INFO; non-Homebrew ad-hoc & temp-path are WARN + suggest.
        assert any(
            f["severity"] == "INFO" and "Homebrew persistence binary" in f["detail"]
            for f in findings
        )
        adhoc_warn = [
            f
            for f in findings
            if f["severity"] == "WARN" and "ad-hoc signed" in f["detail"]
        ]
        assert len(adhoc_warn) == 1
        assert adhoc_warn[0].get("suggestion") == "investigate_startup_items"
        assert any(
            f["severity"] == "WARN"
            and "runs from a temp path: /tmp/dropper" in f["detail"]
            and f.get("suggestion") == "investigate_startup_items"
            for f in findings
        )

    def test_battery_desktop_and_capacity_findings(self, tmp_path):
        desktop = _run_fixture("mac-battery.sh", "BATTERY_PRESENT: no\n", tmp_path)
        assert desktop == [
            {
                "severity": "INFO",
                "domain": "battery",
                "detail": "no battery detected — desktop Mac",
            }
        ]

        degraded = _run_fixture(
            "mac-battery.sh",
            "\n".join(
                [
                    "BATTERY_PRESENT: yes",
                    "MAX_CAPACITY_PCT: 76",
                    "CYCLE_COUNT: 850",
                    "BATTERY_CONDITION: Service Recommended",
                ]
            ),
            tmp_path,
        )
        assert any(f["severity"] == "WARN" and "76%" in f["detail"] for f in degraded)
        assert any(f["severity"] == "WARN" and "850" in f["detail"] for f in degraded)
        assert any(
            f["severity"] == "WARN" and "Service Recommended" in f["detail"]
            for f in degraded
        )

    def test_wifi_redacted_ssid_associated_vs_weak_signal(self, tmp_path):
        # macOS 15+ redacts SSID; ASSOCIATED: yes comes from link/network status.
        good = _run_fixture(
            "mac-wifi.sh",
            "ASSOCIATED: yes\nRSSI_DBM: -55\nNOISE_DBM: -90\n",
            tmp_path,
        )
        assert not any(f["severity"] == "WARN" for f in good)
        assert any(
            "signal strength is strong (RSSI -55 dBm)" in f["detail"] for f in good
        )
        assert any("signal-to-noise ratio is 35 dB" in f["detail"] for f in good)

        weak = _run_fixture(
            "mac-wifi.sh",
            "ASSOCIATED: yes\nRSSI_DBM: -78\nNOISE_DBM: -88\n",
            tmp_path,
        )
        assert any(
            f["severity"] == "WARN"
            and "weak Wi-Fi signal (RSSI -78 dBm)" in f["detail"]
            for f in weak
        )
        assert any(
            f["severity"] == "WARN"
            and "low signal-to-noise ratio (10 dB)" in f["detail"]
            for f in weak
        )

    def test_network_partial_packet_loss_and_dns_config(self, tmp_path):
        partial = "\n".join(
            [
                "============================================================",
                "Connectivity: ping 1.1.1.1 (4 packets)",
                "============================================================",
                "4 packets transmitted, 3 packets received, 25.0% packet loss",
                "============================================================",
                "Connectivity: ping 8.8.8.8 (4 packets)",
                "============================================================",
                "4 packets transmitted, 4 packets received, 0.0% packet loss",
                "DNSCFG_SERVICE: Ethernet",
                "DNSCFG_MANUAL: none (DHCP)",
                "DNSCFG_DHCP: 192.168.1.1 1.1.1.1 (interface en5)",
                "DNSCFG_EFFECTIVE: 192.168.1.1 1.1.1.1",
            ]
        )
        findings = _run_fixture("mac-network.sh", partial, tmp_path)
        loss_warn = [
            f
            for f in findings
            if f["severity"] == "WARN" and "packet loss" in f["detail"]
        ]
        assert len(loss_warn) == 1
        assert loss_warn[0].get("suggestion") == "wifi_quality"
        assert any(
            f["severity"] == "INFO"
            and f["detail"] == "effective resolvers match manual/DHCP configuration"
            for f in findings
        )

    def test_quick_health_crash_burst_and_node_outdated(self, tmp_path):
        qh = _run_fixture(
            "mac-quick-health.sh",
            "RECENT_CRASH_REPORTS_24H: 7\nSystem-wide memory free percentage: 65%\n",
            tmp_path,
        )
        assert any(
            f["severity"] == "WARN"
            and f["domain"] == "crashes"
            and f.get("suggestion") == "investigate_crashes"
            for f in qh
        )

        np = _run_fixture(
            "mac-node-packages.sh",
            "  v22.0.0  /opt/homebrew/bin/node  [Homebrew]\nNPM_OUTDATED_COUNT: 4\n",
            tmp_path,
        )
        assert any(
            f["severity"] == "INFO"
            and "4 global npm package(s) have updates available" in f["detail"]
            and f.get("suggestion") == "update_node_packages"
            for f in np
        )

    def test_mcp_servers_and_node_update_error_findings(self, tmp_path):
        mcp_err = _run_fixture(
            "mac-mcp-servers.sh",
            "CLAUDE_CONFIG_FOUND: yes\nCONFIG_PARSE_ERROR: 1\n",
            tmp_path,
        )
        assert any(
            f["severity"] == "WARN" and "could not be parsed" in f["detail"]
            for f in mcp_err
        )

        upd_err = _run_fixture(
            "mac-node-update.sh",
            "MODE: APPLY — update commands will run\nUPDATE_ERRORS: 2\n",
            tmp_path,
        )
        assert any(
            f["severity"] == "WARN" and "2 package update command(s)" in f["detail"]
            for f in upd_err
        )


@pytest.mark.skipif(
    sys.platform != "darwin", reason="lib-assess.sh uses macOS PlistBuddy/codesign"
)
class TestLibAssess:
    def _write_plist(self, path: Path, payload: dict) -> None:
        with open(path, "wb") as f:
            plistlib.dump(payload, f)

    def test_unwraps_interpreters_handles_spaces_and_never_skips_shared_bash(
        self, tmp_path
    ):
        # Keep non-temp script targets outside /tmp and /var/folders so they are
        # not classified as TEMP-PATH (pytest tmp_path is under /var/folders).
        cache_root = Path.home() / "Library" / "Caches"
        cache_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            dir=cache_root, prefix="mac-diag-test-"
        ) as safe_root_str:
            safe_root = Path(safe_root_str)
            user_dir = tmp_path / "UserAgents"
            daemon_dir = tmp_path / "Daemons"
            scripts_dir = safe_root / "dir with spaces"
            user_dir.mkdir()
            daemon_dir.mkdir()
            scripts_dir.mkdir()

            script_a = scripts_dir / "worker one.sh"
            script_a.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            script_b = scripts_dir / "worker two.sh"
            script_b.write_text("#!/bin/sh\necho ok2\n", encoding="utf-8")

            # Two plists sharing /bin/bash must both be inspected (not skipped).
            self._write_plist(
                user_dir / "com.test.one.plist",
                {
                    "Label": "com.test.one",
                    "ProgramArguments": ["/bin/bash", str(script_a)],
                },
            )
            self._write_plist(
                user_dir / "com.test.two.plist",
                {
                    "Label": "com.test.two",
                    "ProgramArguments": ["/bin/bash", str(script_b)],
                },
            )
            # Inline -c script referencing /tmp must trigger TEMP-PATH
            self._write_plist(
                daemon_dir / "com.test.temp.plist",
                {
                    "Label": "com.test.temp",
                    "ProgramArguments": ["/bin/sh", "-c", "/tmp/evil_payload.sh --run"],
                },
            )
            missing_py = safe_root / "does_not_exist.py"
            self._write_plist(
                user_dir / "com.test.missing.plist",
                {
                    "Label": "com.test.missing",
                    "ProgramArguments": ["/usr/bin/env", "python3", str(missing_py)],
                },
            )

            env = os.environ.copy()
            env["MAC_DIAG_LAUNCH_DIRS"] = f"user:{user_dir};daemon:{daemon_dir}"
            res = subprocess.run(
                ["/bin/bash", str(SCRIPTS_DIR / "lib-assess.sh")],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            out = res.stdout
            expected_temp = (
                "ITEM_STATUS|daemon:com.test.temp.plist"
                "|/bin/sh -c (temp-path inline)|TEMP-PATH"
            )
            expected_missing = (
                f"ITEM_STATUS|user:com.test.missing.plist|{missing_py}|MISSING"
            )
            assert f"ITEM_STATUS|user:com.test.one.plist|{script_a}|SCRIPT" in out
            assert f"ITEM_STATUS|user:com.test.two.plist|{script_b}|SCRIPT" in out
            assert expected_temp in out
            assert expected_missing in out


@pytest.mark.skipif(
    sys.platform != "darwin", reason="macOS commands required for live script run"
)
def test_stdout_mode_leaves_zero_temp_dirs_and_omits_cli_interpretation(tmp_path):
    isolated_tmp = tmp_path / "isolated_tmp"
    isolated_tmp.mkdir()
    env = os.environ.copy()
    env["TMPDIR"] = str(isolated_tmp)

    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "mac-backup.sh"), "--stdout"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    assert "Machine-readable findings" in res.stdout
    assert "FINDING:" in res.stdout
    # In --stdout (agent) mode, human CLI interpretation boilerplate is omitted
    assert "Suggested interpretation" not in res.stdout
    # Zero leaked temp directories in TMPDIR!
    leaked = list(isolated_tmp.iterdir())
    assert leaked == [], f"Leaked temp dirs in TMPDIR: {leaked}"

    # Interactive CLI --out mode (no --stdout) keeps Suggested interpretation.
    cli_out = tmp_path / "cli_out"
    subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "mac-backup.sh"), "--out", str(cli_out)],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    saved_report = (cli_out / "report.txt").read_text(encoding="utf-8")
    assert "Suggested interpretation" in saved_report
    shutil.rmtree(cli_out)
