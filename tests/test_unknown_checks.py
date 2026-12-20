"""A data tool that failed is `unknown`: never a definite answer, never CHECK:OK.

PR #45 closed this for backup_audit (#31). A survey on 2026-12-20 ran every
script with its macOS data tools failing and found the same gap elsewhere:
pipelines and `|| true` hide the exit status, so the probe printed a zero or
"none" (or `X: unknown`) and its check still said ok. Each test here fails one
tool with a PATH stub; its partner test gives the tool's real "nothing there"
answer and expects the definite finding and an ok check.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from mac_diagnostics_mcp.runner import SCRIPTS_DIR, extract_checks, extract_findings

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="BSD userland")

REFUSE = '#!/bin/sh\necho "$(basename "$0"): Operation not permitted" >&2\nexit 1\n'
SILENT = "#!/bin/sh\nexit 0\n"


def _say(text: str, rc: int = 0) -> str:
    """A stub that prints `text` and exits `rc`, whatever its arguments."""
    return f"#!/bin/sh\ncat <<'STUB_EOF'\n{text}\nSTUB_EOF\nexit {rc}\n"


def _env(tmp_path: Path, stubs: dict[str, str], **extra: str) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name, body in stubs.items():
        path = bindir / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MAC_DIAG_")}
    env["PATH"] = f"{bindir}:{env['PATH']}"
    env["HOME"] = str(home)
    env["MAC_DIAG_LAUNCH_DIRS"] = f"user:{home}/Library/LaunchAgents"
    env.update(extra)
    return env


def _run(
    script: str, tmp_path: Path, stubs: dict[str, str], *args: str, **extra: str
) -> str:
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / script), "--stdout", *args],
        capture_output=True,
        text=True,
        timeout=120,
        env=_env(tmp_path, stubs, **extra),
    )
    assert res.returncode == 0, res.stderr[-2000:]
    return res.stdout


def _check(output: str, fragment: str) -> dict[str, str]:
    """The one check whose name contains `fragment`."""
    hits = [c for c in extract_checks(output) if fragment in c["name"]]
    assert len(hits) == 1, [c["name"] for c in extract_checks(output)]
    return dict(hits[0])


def _details(output: str, severity: str | None = None) -> list[str]:
    return [
        f["detail"]
        for f in extract_findings(output)
        if severity is None or f["severity"] == severity
    ]


def _fixture_details(script: str, text: str, tmp_path: Path) -> list[tuple[str, str]]:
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
    return [(f["severity"], f["detail"]) for f in extract_findings(res.stdout)]


# --- investigate_battery ------------------------------------------------------

BATTERY_STUBS = {"pmset": SILENT, "system_profiler": SILENT}


def test_battery_ioreg_failure_is_not_a_desktop_mac(tmp_path):
    out = _run("mac-battery.sh", tmp_path, {**BATTERY_STUBS, "ioreg": REFUSE})
    assert "BATTERY_PRESENT: unknown" in out
    check = _check(out, "battery_details")
    assert check["result"] == "unknown"
    assert "ioreg" in check["reason"]
    details = _details(out)
    assert not any("desktop Mac" in d for d in details)
    assert any(
        "battery presence could not be determined" in d for d in _details(out, "WARN")
    )


def test_battery_empty_ioreg_answer_is_still_a_desktop_mac(tmp_path):
    out = _run("mac-battery.sh", tmp_path, {**BATTERY_STUBS, "ioreg": SILENT})
    assert "BATTERY_PRESENT: no" in out
    assert _check(out, "battery_details")["result"] == "ok"
    assert any("desktop Mac" in d for d in _details(out, "INFO"))


# --- wifi_quality -------------------------------------------------------------

ETHERNET_ONLY = (
    "Hardware Port: Ethernet\nDevice: en0\nEthernet Address: 00:00:5e:00:53:01"
)


@pytest.mark.parametrize(
    "networksetup", [REFUSE, SILENT], ids=["refused", "empty-list"]
)
def test_wifi_unreadable_port_list_is_not_missing_hardware(tmp_path, networksetup):
    out = _run("mac-wifi.sh", tmp_path, {"networksetup": networksetup})
    assert "WIFI_DEVICE: unknown" in out
    check = _check(out, "wi_fi_link_state")
    assert check["result"] == "unknown"
    assert "hardware port list" in check["reason"]
    assert not any("no Wi-Fi hardware" in d for d in _details(out))
    assert any(
        "Wi-Fi hardware could not be determined" in d for d in _details(out, "WARN")
    )


def test_wifi_port_list_without_wifi_is_missing_hardware(tmp_path):
    out = _run("mac-wifi.sh", tmp_path, {"networksetup": _say(ETHERNET_ONLY)})
    assert "WIFI_DEVICE: none" in out
    assert _check(out, "wi_fi_link_state")["result"] == "ok"
    assert any("no Wi-Fi hardware" in d for d in _details(out, "INFO"))


# --- investigate_startup_items, investigate_sleep, quick_health_check ---------

LAUNCHCTL_LIST = (
    "PID\tStatus\tLabel\n123\t0\tcom.apple.example\n-\t0\torg.example.agent"
)
STARTUP_STUBS = {"system_profiler": SILENT}


def test_startup_launchctl_failure_is_not_zero_services(tmp_path):
    out = _run("mac-startup-items.sh", tmp_path, {**STARTUP_STUBS, "launchctl": REFUSE})
    assert "THIRD_PARTY_LOADED: unknown" in out
    counts = _check(out, "startup_inventory_counts")
    assert counts["result"] == "unknown"
    assert "launchctl" in counts["reason"]
    assert _check(out, "non_apple_launch_services")["result"] == "unknown"
    assert not any(
        "non-Apple launch services currently loaded" in d for d in _details(out)
    )
    assert any(
        "loaded launch services could not be listed" in d for d in _details(out, "WARN")
    )


def test_startup_launchctl_answer_is_counted(tmp_path):
    out = _run(
        "mac-startup-items.sh",
        tmp_path,
        {**STARTUP_STUBS, "launchctl": _say(LAUNCHCTL_LIST)},
    )
    assert "THIRD_PARTY_LOADED: 1" in out
    assert _check(out, "startup_inventory_counts")["result"] == "ok"
    assert _check(out, "non_apple_launch_services")["result"] == "ok"
    assert "1 non-Apple launch services currently loaded" in _details(out, "INFO")


def _pmset(assertions: str, log: str) -> str:
    return f"""#!/bin/sh
case "$2" in
  assertions) {assertions} ;;
  log) {log} ;;
esac
exit 0
"""


FAIL = 'echo "pmset: Operation not permitted" >&2; exit 1'
NO_ASSERTIONS = (
    'printf "Assertion status system-wide:\\n   PreventUserIdleSystemSleep    0\\n"'
)
# pmset -g log always prints its history; no output at all is not "0 wakes".
LOG_OK = 'printf "Total Sleep/Wakes since boot: 0\\n"'
SLEEP_STUBS = {"launchctl": _say(LAUNCHCTL_LIST), "log": SILENT}
UNIFIED_LOG_CHECKS = (
    "wake_reasons_from_unified_log",
    "sleep_wake_darkwake_events_from_unified_log",
    "powerd_assertions_from_unified_log",
    "login_logout_related_events",
)


def test_sleep_unreadable_assertions_are_not_no_assertions(tmp_path):
    out = _run(
        "mac-sleep-investigate.sh",
        tmp_path,
        {**SLEEP_STUBS, "pmset": _pmset(FAIL, LOG_OK)},
    )
    assert "ASSERTIONS_STATE: unknown" in out
    check = _check(out, "current_sleep_blockers")
    assert check["result"] == "unknown"
    assert "pmset -g assertions" in check["reason"]
    assert not any("no active sleep-prevention assertions" in d for d in _details(out))
    assert any(
        "sleep-prevention assertions could not be read" in d
        for d in _details(out, "WARN")
    )
    # An unread gate input is not "no trigger": the unified log is read.
    for name in UNIFIED_LOG_CHECKS:
        assert _check(out, name)["result"] == "ok", name


def test_sleep_readable_assertions_report_none_active(tmp_path):
    out = _run(
        "mac-sleep-investigate.sh",
        tmp_path,
        {**SLEEP_STUBS, "pmset": _pmset(NO_ASSERTIONS, LOG_OK)},
    )
    assert "ASSERTIONS_STATE: ok" in out
    assert _check(out, "current_sleep_blockers")["result"] == "ok"
    assert _check(out, "wake_events_in_window")["result"] == "ok"
    assert "WAKE_EVENTS_IN_WINDOW: 0" in out
    assert "no active sleep-prevention assertions right now" in _details(out, "INFO")
    # Both gate inputs read and show no trigger: the expensive checks are skipped.
    for name in UNIFIED_LOG_CHECKS:
        assert _check(out, name)["result"] == "skipped", name


def test_sleep_unreadable_pmset_log_is_not_zero_wakes(tmp_path):
    out = _run(
        "mac-sleep-investigate.sh",
        tmp_path,
        {**SLEEP_STUBS, "pmset": _pmset(NO_ASSERTIONS, FAIL)},
    )
    assert "WAKE_EVENTS_IN_WINDOW: unknown" in out
    assert "WAKE_EVENTS_IN_WINDOW: 0" not in out
    check = _check(out, "wake_events_in_window")
    assert check["result"] == "unknown"
    assert "pmset -g log" in check["reason"]
    assert any("wake events could not be counted" in d for d in _details(out, "WARN"))
    for name in UNIFIED_LOG_CHECKS:
        assert _check(out, name)["result"] == "ok", name


def test_sleep_empty_pmset_output_is_not_an_answer(tmp_path):
    out = _run(
        "mac-sleep-investigate.sh",
        tmp_path,
        {**SLEEP_STUBS, "pmset": _pmset(":", ":")},
    )
    assert "ASSERTIONS_STATE: unknown" in out
    assert "WAKE_EVENTS_IN_WINDOW: unknown" in out
    assert _check(out, "current_sleep_blockers")["result"] == "unknown"
    assert _check(out, "wake_events_in_window")["result"] == "unknown"
    warns = _details(out, "WARN")
    assert any("sleep-prevention assertions could not be read" in d for d in warns)
    assert any("wake events could not be counted" in d for d in warns)
    assert not any("no trigger" in d for d in _details(out))
    for name in UNIFIED_LOG_CHECKS:
        assert _check(out, name)["result"] == "ok", name


def test_sleep_marker_survives_a_capture_cut_off_mid_line(tmp_path):
    """A pmset killed mid-line leaves no trailing newline before the marker."""
    cut_off = 'printf "Assertion status system-wide:"; exit 1'
    out = _run(
        "mac-sleep-investigate.sh",
        tmp_path,
        {**SLEEP_STUBS, "pmset": _pmset(cut_off, LOG_OK)},
    )
    assert "\nASSERTIONS_STATE: unknown\n" in out
    assert any(
        "sleep-prevention assertions could not be read" in d
        for d in _details(out, "WARN")
    )
    assert not any("no active sleep-prevention assertions" in d for d in _details(out))


def test_sleep_launchctl_failure_is_an_unknown_check(tmp_path):
    out = _run(
        "mac-sleep-investigate.sh",
        tmp_path,
        {"log": SILENT, "launchctl": REFUSE, "pmset": _pmset(NO_ASSERTIONS, LOG_OK)},
    )
    assert _check(out, "non_apple_launch_services")["result"] == "unknown"


DF_OK = (
    "Filesystem     Size   Used  Avail Capacity iused ifree %iused  Mounted on\n"
    "/dev/disk3s5   994G   400G   500G    42%   1.2M  4.0G    0%   /System/Volumes/Data"
)
QUICK_STUBS = {
    "top": SILENT,
    "memory_pressure": SILENT,
    "pmset": SILENT,
    "ping": SILENT,
    "launchctl": _say(LAUNCHCTL_LIST),
    "df": _say(DF_OK),
}


def test_quick_health_unreadable_disk_usage_is_an_unknown_check(tmp_path):
    out = _run("mac-quick-health.sh", tmp_path, {**QUICK_STUBS, "df": REFUSE})
    assert "BOOT_DISK_PCT: unknown" in out
    check = _check(out, "disk_free_space")
    assert check["result"] == "unknown"
    assert check["reason"] == "boot data volume usage could not be read"
    assert "boot data volume usage could not be read" in _details(out, "WARN")


def test_quick_health_launchctl_failure_is_not_zero_services(tmp_path):
    out = _run("mac-quick-health.sh", tmp_path, {**QUICK_STUBS, "launchctl": REFUSE})
    assert _check(out, "non_apple_launch_services")["result"] == "unknown"
    assert "0 third-party launch services" not in out


def test_quick_health_readable_values_are_ok(tmp_path):
    out = _run("mac-quick-health.sh", tmp_path, QUICK_STUBS)
    assert "BOOT_DISK_PCT: 42" in out
    assert _check(out, "disk_free_space")["result"] == "ok"
    assert _check(out, "non_apple_launch_services")["result"] == "ok"
    assert "1 third-party launch services loaded" in out
    assert "boot data volume is 42% full" in _details(out, "INFO")


# --- investigate_disk ---------------------------------------------------------

TMUTIL_NOTHING = """#!/bin/sh
case "$1" in
  destinationinfo) echo "tmutil: No destinations configured." ;;
  listlocalsnapshots) echo "Snapshots for disk /:" ;;
esac
exit 0
"""
DISK_STUBS = {"diskutil": SILENT, "system_profiler": SILENT, "df": _say(DF_OK)}


def test_disk_tmutil_failure_is_not_zero_snapshots(tmp_path):
    out = _run("mac-disk-health.sh", tmp_path, {**DISK_STUBS, "tmutil": REFUSE})
    assert "LOCAL_TM_SNAPSHOTS: unknown" in out
    assert "LOCAL_TM_SNAPSHOTS: 0" not in out
    assert "No local snapshots" not in out
    snapshots = _check(out, "local_time_machine_snapshots")
    assert snapshots["result"] == "unknown"
    assert snapshots["reason"] == "local snapshot list could not be read"
    assert "TM_DESTINATION: unknown" in out
    destinations = _check(out, "time_machine_destinations")
    assert destinations["result"] == "unknown"
    assert any(
        "local Time Machine snapshots could not be read" in d
        for d in _details(out, "INFO")
    )


def test_disk_tmutil_answers_are_ok_checks(tmp_path):
    out = _run("mac-disk-health.sh", tmp_path, {**DISK_STUBS, "tmutil": TMUTIL_NOTHING})
    assert "LOCAL_TM_SNAPSHOTS: 0" in out
    assert "TM_DESTINATION: none" in out
    assert _check(out, "local_time_machine_snapshots")["result"] == "ok"
    assert _check(out, "time_machine_destinations")["result"] == "ok"
    assert _check(out, "disk_free_space")["result"] == "ok"


def test_disk_unreadable_usage_is_an_unknown_check(tmp_path):
    out = _run(
        "mac-disk-health.sh",
        tmp_path,
        {**DISK_STUBS, "tmutil": TMUTIL_NOTHING, "df": REFUSE},
    )
    check = _check(out, "disk_free_space")
    assert check["result"] == "unknown"
    assert check["reason"] == "boot data volume usage could not be read"
    assert "boot data volume usage could not be read" in _details(out, "WARN")


# --- investigate_network ------------------------------------------------------

NETWORK_TOOLS = (
    "networksetup ifconfig netstat scutil route dig dscacheutil ipconfig profiles arp "
    "systemextensionsctl ping nc nslookup lsof curl system_profiler"
).split()
NETWORK_REFUSED: dict[str, str] = dict.fromkeys(NETWORK_TOOLS, REFUSE)
NETWORK_HEALTHY: dict[str, str] = {
    **dict.fromkeys(NETWORK_TOOLS, SILENT),
    "route": _say("   route to: default\n    gateway: 192.0.2.1\n  interface: en0"),
    "ifconfig": _say(
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n"
        "\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n"
        "\tstatus: active"
    ),
    "scutil": _say("<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}"),
    "ping": _say(
        "PING 192.0.2.2: 56 data bytes\n\n--- ping statistics ---\n"
        "4 packets transmitted, 4 packets received, 0.0% packet loss"
    ),
    "arp": _say("? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]"),
}
NETWORK_CHECKS = (
    "layered_connectivity",
    "ping_1_1_1_1",
    "ping_8_8_8_8",
    "dns_config_sources",
    "effective_proxy_configuration",
    "arp_table",
)


def test_network_failed_tools_are_unknown_checks(tmp_path):
    out = _run("mac-network.sh", tmp_path, NETWORK_REFUSED)
    for fragment in NETWORK_CHECKS:
        check = _check(out, fragment)
        assert check["result"] == "unknown", check
        assert check.get("reason"), check
    assert "PROXY_STATE: unknown" in out
    assert not any("no system proxy configured" in d for d in _details(out))
    assert "system proxy configuration could not be read" in _details(out, "WARN")


def test_network_readable_values_are_ok_checks(tmp_path):
    out = _run("mac-network.sh", tmp_path, NETWORK_HEALTHY)
    for fragment in NETWORK_CHECKS:
        assert _check(out, fragment)["result"] == "ok", fragment
    assert "NET_INTERFACE: en0" in out
    assert "PROXY_STATE: unknown" not in out
    assert "no system proxy configured" in _details(out, "INFO")


def test_network_empty_proxy_answer_is_not_no_proxy(tmp_path):
    """scutil --proxy always prints a dictionary; nothing at all is no answer."""
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "scutil": SILENT})
    assert "PROXY_STATE: unknown" in out
    assert _check(out, "effective_proxy_configuration")["result"] == "unknown"
    assert not any("no system proxy configured" in d for d in _details(out))


def test_network_scutil_without_a_proxy_dictionary_is_not_no_proxy(tmp_path):
    """scutil exits 0 with this message when it could not get the dictionary."""
    stub = _say("No proxy configuration available")
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "scutil": stub})
    assert "PROXY_STATE: unknown" in out
    assert _check(out, "effective_proxy_configuration")["result"] == "unknown"
    assert not any("no system proxy configured" in d for d in _details(out))


NO_ROUTE = 'echo "route: writing to routing socket: not in table" >&2; exit {rc}'


@pytest.mark.parametrize(
    "route",
    [
        SILENT,
        "#!/bin/sh\n" + NO_ROUTE.format(rc=0),
        "#!/bin/sh\n" + NO_ROUTE.format(rc=1),
    ],
    ids=["silent", "not-in-table-exit-0", "not-in-table-exit-1"],
)
def test_network_no_default_route_is_an_answer(route, tmp_path):
    """No default route is "none" and ok, however route reports it."""
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: none" in out
    assert "ARP_GATEWAY_IP: none" in out
    assert "(interface none)" in out
    for name in ("layered_connectivity", "dns_config_sources", "arp_table"):
        assert _check(out, name)["result"] == "ok", name


def test_network_unread_route_leaves_gateway_and_interface_unknown(tmp_path):
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": REFUSE})
    assert "NET_INTERFACE: unknown" in out
    assert "ARP_GATEWAY_IP: unknown" in out
    assert "(interface unknown)" in out


@pytest.mark.parametrize("rc", [0, 1])
def test_interface_normalizer_reads_not_in_table_as_no_default_route(rc):
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'set -euo pipefail; source "$1"; '
            'network_normalize_interface "$2" 0 "$3" ""',
            "_",
            str(SCRIPTS_DIR / "lib-network.sh"),
            str(rc),
            "route: writing to routing socket: not in table",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    assert "NET_INTERFACE: none" in res.stdout.splitlines()


# --- check_network_addons -----------------------------------------------------

LS_SYSEXT = (
    "2 extension(s)\n--- com.apple.system_extension.network_extension\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\tMLZF7K7B5R\tat.obdev.littlesnitch.networkextension (7.0/1)\t"
    "Little Snitch Network Extension\t[activated enabled]\n"
)


def _ls_extensions(rc: int, raw: str) -> str:
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'set -euo pipefail; source "$1"; network_normalize_ls_extensions "$2"',
            "_",
            str(SCRIPTS_DIR / "lib-network.sh"),
            str(rc),
        ],
        input=raw,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return res.stdout


@pytest.mark.parametrize(
    ("rc", "raw", "network", "endpoint"),
    [
        (0, LS_SYSEXT, "activated", "absent"),
        (0, "0 extension(s)\n", "absent", "absent"),
        (1, "", "unknown", "unknown"),
        (1, LS_SYSEXT, "unknown", "unknown"),
        (0, "", "unknown", "unknown"),
    ],
    ids=["active", "none-installed", "failed", "failed-with-output", "empty"],
)
def test_little_snitch_extension_state_from_a_list(rc, raw, network, endpoint):
    out = _ls_extensions(rc, raw)
    assert f"LS_EXT_NETWORK: {network}\n" in out
    assert f"LS_EXT_ENDPOINTSEC: {endpoint}\n" in out


def test_unknown_little_snitch_extension_is_not_reported_inactive(tmp_path):
    findings = _fixture_details(
        "mac-network-addons.sh",
        "LS_PRESENT: yes\nLS_VERSION: 7.0\nLS_PROCESSES: 3\n"
        "LS_EXT_NETWORK: unknown\nLS_EXT_ENDPOINTSEC: unknown\nLS_CLI: ok\n",
        tmp_path,
    )
    details = [d for _, d in findings]
    assert not any("NOT active" in d for d in details)
    assert not any("Endpoint Security extension" in d for d in details)
    assert (
        "WARN",
        "Little Snitch network extension state could not be determined — "
        "systemextensionsctl failed",
    ) in findings


def test_absent_little_snitch_extension_is_still_reported_inactive(tmp_path):
    findings = _fixture_details(
        "mac-network-addons.sh",
        "LS_PRESENT: yes\nLS_VERSION: 7.0\nLS_PROCESSES: 3\n"
        "LS_EXT_NETWORK: absent\nLS_EXT_ENDPOINTSEC: absent\nLS_CLI: ok\n",
        tmp_path,
    )
    assert any(s == "WARN" and "NOT active" in d for s, d in findings)


@pytest.mark.skipif(
    not os.access(
        "/Applications/Little Snitch.app/Contents/Components/littlesnitch", os.X_OK
    ),
    reason="needs Little Snitch installed",
)
def test_little_snitch_probe_declares_an_unreadable_extension_list(tmp_path):
    out = _run("mac-network-addons.sh", tmp_path, {"systemextensionsctl": REFUSE})
    assert "LS_EXT_NETWORK: unknown" in out
    check = _check(out, "little_snitch_status")
    assert check["result"] == "unknown"
    assert check["reason"] == "system extension list could not be read"


# --- security_audit -----------------------------------------------------------

# `defaults read <domain>` succeeds; every `defaults read <domain> <key>` fails.
DEFAULTS_DOMAIN_ONLY = '#!/bin/sh\n[ "$#" -le 2 ] && exit 0\nexit 1\n'
SECURITY_HEALTHY = {
    "fdesetup": _say("FileVault is On."),
    "csrutil": _say("System Integrity Protection status: enabled."),
    # spctl exits 1 when it answers "disabled": an answer, not a failed read.
    "spctl": _say("assessments disabled", rc=1),
    "defaults": DEFAULTS_DOMAIN_ONLY,
    "xprotect": _say("Version: 5380 Installed: 2026-12-19 08:00:00 +0000"),
    "sysadminctl": _say(
        "2026-12-20 08:00:00.000 sysadminctl[1:2] screenLock delay is immediate"
    ),
    "dscl": _say("GroupMembership: root alice"),
    "netstat": SILENT,
    "lsof": SILENT,
    "codesign": SILENT,
}


def _security(tmp_path: Path, **stubs: str) -> str:
    prefs = tmp_path / "loginwindow.plist"
    prefs.write_text("stub", encoding="utf-8")
    return _run(
        "mac-security.sh",
        tmp_path,
        {**SECURITY_HEALTHY, **stubs},
        MAC_DIAG_LOGINWINDOW_PREFS_DOMAIN=str(prefs.with_suffix("")),
    )


def test_security_unreadable_core_protection_is_reported(tmp_path):
    out = _security(tmp_path, fdesetup=REFUSE, csrutil=REFUSE, spctl=REFUSE)
    for marker in ("FILEVAULT: unknown", "SIP: unknown", "GATEKEEPER: unknown"):
        assert marker in out
    check = _check(out, "core_system_protection")
    assert check["result"] == "unknown"
    assert check["reason"] == "FileVault, SIP, Gatekeeper could not be determined"
    warns = _details(out, "WARN")
    for name in ("FileVault", "System Integrity Protection (SIP)", "Gatekeeper"):
        assert f"{name} status could not be determined" in warns


def test_security_names_only_the_protection_it_could_not_read(tmp_path):
    out = _security(tmp_path, csrutil=_say("csrutil: failed to read the configuration"))
    check = _check(out, "core_system_protection")
    assert check["result"] == "unknown"
    assert check["reason"] == "SIP could not be determined"
    assert "  csrutil: failed to read the configuration" in out
    assert "FileVault is on" in _details(out, "INFO")


def test_security_sip_custom_configuration_is_an_answer(tmp_path):
    """csrutil's own "unknown (Custom Configuration)" means SIP is partly off."""
    out = _security(
        tmp_path,
        csrutil=_say(
            "System Integrity Protection status: unknown (Custom Configuration).\n\n"
            "Configuration:\n\tKext Signing: disabled\n"
            "\tFilesystem Protections: enabled"
        ),
    )
    assert _check(out, "core_system_protection")["result"] == "ok"
    assert "SIP: unknown" not in out
    warns = _details(out, "WARN")
    assert any("SIP) has a custom configuration" in d for d in warns)
    assert not any("could not be determined" in d for d in warns)
    assert not any("SIP) is disabled" in d for d in _details(out))


def test_security_sip_enabled_custom_configuration_is_not_plain_enabled(tmp_path):
    out = _security(
        tmp_path,
        csrutil=_say(
            "System Integrity Protection status: enabled (Custom Configuration).\n\n"
            "Configuration:\n\tKext Signing: disabled"
        ),
    )
    assert _check(out, "core_system_protection")["result"] == "ok"
    assert any("SIP) has a custom configuration" in d for d in _details(out, "WARN"))
    assert not any("SIP) is enabled" in d for d in _details(out))


def test_security_answer_must_be_on_the_line_findings_read(tmp_path):
    """The probe and emit_findings agree: a later line is not the answer."""
    out = _security(tmp_path, fdesetup=_say("Warning: deferred\nFileVault is On."))
    assert "FILEVAULT: unknown" in out
    assert _check(out, "core_system_protection")["result"] == "unknown"
    assert "FileVault status could not be determined" in _details(out, "WARN")
    assert "FileVault is on" not in _details(out, "INFO")


def test_security_answers_are_ok_checks_even_when_spctl_exits_one(tmp_path):
    out = _security(tmp_path)
    assert _check(out, "core_system_protection")["result"] == "ok"
    assert _check(out, "account_hygiene")["result"] == "ok"
    assert "GATEKEEPER: assessments disabled" in out
    assert any(
        "Gatekeeper assessments are disabled" in d for d in _details(out, "WARN")
    )
    assert "AUTOLOGIN: not-set" in out
    assert "GUEST: not-set" in out
    assert "SCREENLOCK_DELAY: 0" in out
    assert "2 admin user(s): root alice" in _details(out, "INFO")
    assert not any("could not be" in d for d in _details(out, "WARN"))


def test_security_unreadable_account_settings_are_not_not_set(tmp_path):
    out = _security(tmp_path, defaults=REFUSE, sysadminctl=REFUSE, dscl=REFUSE)
    assert "AUTOLOGIN: unknown" in out
    assert "GUEST: unknown" in out
    assert "SCREENLOCK_DELAY: unknown" in out
    assert "ADMINS: unknown" in out
    check = _check(out, "account_hygiene")
    assert check["result"] == "unknown"
    assert check["reason"] == (
        "login window settings, screen-lock setting, admin group could not be read"
    )
    warns = _details(out, "WARN")
    assert "automatic-login and guest-account settings could not be read" in warns
    assert "screen-lock requirement could not be determined" in warns
    assert "admin group membership could not be read" in warns


def test_security_partly_read_login_settings_report_both(tmp_path):
    """One key answers while the domain read fails: the value and the gap."""
    stub = (
        '#!/bin/sh\ncase "$*" in *autoLoginUser) echo alice; exit 0 ;; esac\nexit 1\n'
    )
    out = _security(tmp_path, defaults=stub)
    assert "AUTOLOGIN: alice" in out
    assert "GUEST: unknown" in out
    warns = _details(out, "WARN")
    assert "automatic-login and guest-account settings could not be read" in warns
    assert any("automatic login is enabled for user 'alice'" in d for d in warns)


def test_security_absent_login_window_preferences_are_not_set(tmp_path):
    out = _run(
        "mac-security.sh",
        tmp_path,
        {**SECURITY_HEALTHY, "defaults": REFUSE},
        MAC_DIAG_LOGINWINDOW_PREFS_DOMAIN=str(tmp_path / "missing"),
    )
    assert "AUTOLOGIN: not-set" in out
    assert "GUEST: not-set" in out


def test_security_unreadable_xprotect_versions_are_an_unknown_check(tmp_path):
    out = _security(tmp_path, defaults=REFUSE, xprotect=REFUSE)
    check = _check(out, "xprotect_definition_versions")
    assert check["result"] == "unknown"
    assert check["reason"] == "XProtect definition versions could not be read"


# --- check_software_updates ---------------------------------------------------

UPDATE_STUBS = {
    "softwareupdate": _say("Software Update Tool\n\nNo new software available."),
    "defaults": DEFAULTS_DOMAIN_ONLY,
    "xprotect": _say("Version: 5380 Installed: 2026-12-19 08:00:00 +0000"),
}


def _updates(tmp_path: Path, prefs_exist: bool = True, **stubs: str) -> str:
    prefs = tmp_path / "SoftwareUpdate.plist"
    if prefs_exist:
        prefs.write_text("stub", encoding="utf-8")
    return _run(
        "mac-software-update.sh",
        tmp_path,
        {**UPDATE_STUBS, **stubs},
        MAC_DIAG_SU_PREFS_DOMAIN=str(prefs.with_suffix("")),
    )


def test_updates_failed_catalog_check_is_an_unknown_check(tmp_path):
    out = _updates(tmp_path, softwareupdate=REFUSE)
    assert "PENDING_COUNT: unknown" in out
    check = _check(out, "pending_updates")
    assert check["result"] == "unknown"
    assert check["reason"] == "pending update list could not be read"


def test_updates_unreadable_settings_are_an_unknown_check(tmp_path):
    out = _updates(tmp_path, defaults=REFUSE)
    for key in (
        "AUTO_CHECK",
        "AUTO_DOWNLOAD",
        "AUTO_INSTALL_MACOS",
        "AUTO_INSTALL_CRITICAL",
    ):
        assert f"{key}: unknown" in out
    check = _check(out, "automatic_update_settings")
    assert check["result"] == "unknown"
    assert check["reason"] == "automatic-update settings could not be read"
    assert "automatic update settings could not be read" in _details(out, "WARN")


def test_updates_unparseable_last_check_date_is_an_unknown_check(tmp_path):
    stub = (
        "#!/bin/sh\n"
        '[ "$#" -le 2 ] && exit 0\n'
        'case "$*" in *LastFullSuccessfulDate) echo "not a date"; exit 0 ;; esac\n'
        "exit 1\n"
    )
    out = _updates(tmp_path, defaults=stub)
    assert "LAST_CHECK_AGE_DAYS: unknown" in out
    assert "AUTO_CHECK: not_set" in out
    check = _check(out, "automatic_update_settings")
    assert check["result"] == "unknown"
    assert check["reason"] == (
        "a parseable last successful check date could not be read"
    )


def test_updates_partly_read_settings_report_both(tmp_path):
    """One key answers while the domain read fails: the value and the gap."""
    stub = (
        "#!/bin/sh\n"
        'case "$*" in *AutomaticCheckEnabled) echo 0; exit 0 ;; esac\n'
        "exit 1\n"
    )
    out = _updates(tmp_path, defaults=stub)
    assert "AUTO_CHECK: 0" in out
    assert "AUTO_DOWNLOAD: unknown" in out
    warns = _details(out, "WARN")
    assert "automatic update settings could not be read" in warns
    assert "automatic update checking is disabled" in warns


@pytest.mark.parametrize(
    "prefs_exist", [True, False], ids=["key-absent", "file-absent"]
)
def test_updates_absent_settings_are_not_set_not_unknown(tmp_path, prefs_exist):
    stubs = {} if prefs_exist else {"defaults": REFUSE}
    out = _updates(tmp_path, prefs_exist=prefs_exist, **stubs)
    assert "AUTO_CHECK: not_set" in out
    assert "PENDING_COUNT: 0" in out
    assert _check(out, "automatic_update_settings")["result"] == "ok"
    assert _check(out, "pending_updates")["result"] == "ok"
    assert not any("could not be read" in d for d in _details(out))


def test_updates_disabled_setting_is_still_a_warning(tmp_path):
    defaults = (
        '#!/bin/sh\n[ "$#" -le 2 ] && exit 0\n'
        'case "$3" in AutomaticCheckEnabled) echo 0 ;; *) exit 1 ;; esac\n'
    )
    out = _updates(tmp_path, defaults=defaults)
    assert "AUTO_CHECK: 0" in out
    assert "automatic update checking is disabled" in _details(out, "WARN")


# --- inspect_node_packages ----------------------------------------------------


def test_npm_outdated_failure_declares_an_unknown_check(tmp_path):
    npm = tmp_path / "npm"
    npm.write_text(
        '#!/bin/sh\necho "npm error network" >&2\nexit 1\n', encoding="utf-8"
    )
    npm.chmod(0o755)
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
run "Npm outdated" bash -c \\
  'source "$1/lib-common.sh"; check_npm_outdated "$2" "$3" 10' \\
  _ "$SCRIPT_DIR" "{npm}" "{tmp_path}"
collect_jobs
finish_report
""",
        encoding="utf-8",
    )
    res = subprocess.run(
        ["/bin/bash", str(script)],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
        env=_env(tmp_path, {}),
    )
    assert "NPM_OUTDATED_COUNT: unknown" in res.stdout
    check = _check(res.stdout, "npm_outdated")
    assert check["result"] == "unknown"
    assert check["reason"] == "npm outdated count could not be read"
