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


# One TCP row: what tells a netstat that was read from one that was given
# nothing (see "what a tool lists to this process" below).
NETSTAT_OPEN = (
    "tcp4       0      0  192.0.2.10.50799       198.51.100.8.993       ESTABLISHED"
)
NETSTAT_READ = _say(NETSTAT_OPEN)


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


def _by_first_arg(answers: dict[str, str], fallback: str | None = None) -> str:
    """A stub that prints answers[$1] and exits 0; for any other first
    argument it prints `fallback`, or nothing when there is none."""
    lines = ["#!/bin/sh", 'case "$1" in']
    for arg, text in answers.items():
        lines += [f"  {arg})", "    cat <<'STUB_EOF'", text, "STUB_EOF", "    ;;"]
    if fallback is not None:
        lines += ["  *)", "    cat <<'STUB_EOF'", fallback, "STUB_EOF", "    ;;"]
    lines += ["esac", "exit 0", ""]
    return "\n".join(lines)


SERVICE_ORDER = (
    "An asterisk (*) denotes that a network service is disabled.\n"
    "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n"
    "(2) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)"
)
PROXY_NONE = "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}"
# `scutil --dns`, shape from macOS 27.3: the default resolver lists the
# router's IPv4 address only (see the DNS-sources tests for IPv6).
SCUTIL_DNS_ROUTER = (
    "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.0.2.1\n"
    "  if_index : 4 (en0)\n\nDNS configuration (for scoped queries)\n\n"
    "resolver #1\n  nameserver[0] : 192.0.2.1\n"
)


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
    "scutil": _by_first_arg(
        {"--proxy": PROXY_NONE, "--dns": SCUTIL_DNS_ROUTER}, fallback=PROXY_NONE
    ),
    "networksetup": _by_first_arg(
        {
            "-getdnsservers": "There aren't any DNS Servers set on Wi-Fi.",
            "-listnetworkserviceorder": SERVICE_ORDER,
        }
    ),
    "ipconfig": _by_first_arg(
        {"getsummary": "domain_name_server (ip_mult): {192.0.2.1}"}
    ),
    "ping": _say(
        "PING 192.0.2.2: 56 data bytes\n\n--- ping statistics ---\n"
        "4 packets transmitted, 4 packets received, 0.0% packet loss"
    ),
    "arp": _say("? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]"),
    "netstat": NETSTAT_READ,
}
NETWORK_CHECKS = (
    "layered_connectivity",
    "ping_1_1_1_1",
    "ping_8_8_8_8",
    "dns_config_sources",
    "effective_proxy_configuration",
    "arp_table",
    "listening_ports",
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


# DNS config sources. On a dual-stack home network the router hands out its
# IPv6 resolvers by DHCPv6 (option 23) and in its router advertisement
# (RDNSS). The job looked for them with `ipconfig getv6summary`, which macOS
# 27.3 does not have, and its getsummary parse matched neither line: the
# router's own IPv6 addresses were reported as a DNS takeover.
GETSUMMARY_DHCP_RA = (
    Path(__file__).parent / "fixtures" / "network" / "ipconfig-getsummary-dhcp-ra.txt"
).read_text(encoding="utf-8")
ROUTER_V6 = ("fd00:db8:1:0:200:5eff:fe00:5301", "2001:db8:0:1:200:5eff:fe00:5301")
IPCONFIG_DUAL = (
    "#!/bin/sh\n"
    'if [ "$1" = getsummary ]; then\n'
    "cat <<'STUB_EOF'\n" + GETSUMMARY_DHCP_RA + "STUB_EOF\nexit 0\nfi\n"
    # What macOS 27.3 answers to `ipconfig getv6summary`.
    'echo "usage: ipconfig <command> <args>" >&2\nexit 1\n'
)


def _scutil_dns(*servers: str) -> str:
    rows = "".join(f"  nameserver[{i}] : {s}\n" for i, s in enumerate(servers))
    dns = (
        f"DNS configuration\n\nresolver #1\n{rows}  if_index : 4 (en0)\n\n"
        f"DNS configuration (for scoped queries)\n\nresolver #1\n{rows}"
    )
    return _by_first_arg({"--proxy": PROXY_NONE, "--dns": dns})


DUAL_STACK = {
    **NETWORK_HEALTHY,
    "ipconfig": IPCONFIG_DUAL,
    "scutil": _scutil_dns("192.0.2.1", *ROUTER_V6),
}
TAKEOVER = "a VPN, profile, or local DNS proxy has taken over DNS"


def _ipconfig(summary: str) -> str:
    return IPCONFIG_DUAL.replace(GETSUMMARY_DHCP_RA, summary)


# A router that announces its resolvers only in the router advertisement
# (SLAAC with RDNSS, no DHCPv6).
GETSUMMARY_RA_ONLY = "".join(
    line
    for line in GETSUMMARY_DHCP_RA.splitlines(keepends=True)
    if "DNS_SERVERS" not in line
)


GETSUMMARY_DHCPV6_ONLY = "".join(
    line for line in GETSUMMARY_DHCP_RA.splitlines(keepends=True) if "rdnss" not in line
)


@pytest.mark.parametrize(
    "summary",
    [GETSUMMARY_DHCP_RA, GETSUMMARY_RA_ONLY, GETSUMMARY_DHCPV6_ONLY],
    ids=["dhcpv6-and-ra", "ra-only", "dhcpv6-only"],
)
def test_router_ipv6_resolvers_from_dhcpv6_and_ra_are_not_a_dns_takeover(
    summary, tmp_path
):
    out = _run(
        "mac-network.sh", tmp_path, {**DUAL_STACK, "ipconfig": _ipconfig(summary)}
    )
    # Exactly these: an extra "known" address could hide a takeover.
    servers = " ".join(["192.0.2.1", *sorted(ROUTER_V6)])
    assert f"DNSCFG_DHCP: {servers} (interface en0)" in out
    assert not any(TAKEOVER in d for d in _details(out))
    assert "effective resolvers match manual/DHCP configuration" in _details(
        out, "INFO"
    )
    assert _check(out, "dns_config_sources")["result"] == "ok"


def test_a_resolver_from_no_source_is_still_a_dns_takeover(tmp_path):
    stubs = {**DUAL_STACK, "scutil": _scutil_dns("198.51.100.53", *ROUTER_V6)}
    out = _run("mac-network.sh", tmp_path, stubs)
    warns = [d for d in _details(out, "WARN") if TAKEOVER in d]
    assert len(warns) == 1, warns
    assert "198.51.100.53" in warns[0]
    assert not any(addr in warns[0] for addr in ROUTER_V6), warns[0]


GETDNS_NONE = "There aren't any DNS Servers set on Wi-Fi."
GETDNS_FAILS = (
    "#!/bin/sh\n"
    'if [ "$1" = -getdnsservers ]; then\n'
    # macOS 27.3, for a service that does not exist: both lines on stdout.
    '  echo "Wi-Fi is not a recognized network service."\n'
    '  echo "** Error: The parameters were not valid."\n  exit 4\nfi\n'
    "exit 0\n"
)


@pytest.mark.parametrize(
    ("tool", "stub", "marker", "reason"),
    [
        ("ipconfig", REFUSE, "DNSCFG_DHCP: unknown (interface en0)", "DHCP DNS"),
        ("networksetup", GETDNS_FAILS, "DNSCFG_MANUAL: unknown", "manual DNS"),
        (
            "scutil",
            _by_first_arg({"--proxy": PROXY_NONE}),
            "DNSCFG_EFFECTIVE: unknown",
            "effective resolvers",
        ),
        # The answer a tool prints counts only with the exit status it gives
        # for it, and only when it has the shape of one.
        (
            "ipconfig",
            IPCONFIG_DUAL.replace("exit 0", "exit 1", 1),
            "DNSCFG_DHCP: unknown (interface en0)",
            "DHCP DNS",
        ),
        (
            "networksetup",
            _by_first_arg({"-getdnsservers": GETDNS_NONE}).replace("exit 0", "exit 1"),
            "DNSCFG_MANUAL: unknown",
            "manual DNS",
        ),
        (
            "networksetup",
            _by_first_arg({"-getdnsservers": "DNS servers: see profile"}),
            "DNSCFG_MANUAL: unknown",
            "manual DNS",
        ),
    ],
    ids=[
        "ipconfig-failed",
        "getdnsservers-failed",
        "scutil-dns-empty",
        "ipconfig-summary-then-exit-1",
        "getdnsservers-none-then-exit-1",
        "getdnsservers-not-addresses",
    ],
)
def test_unread_dns_source_is_unknown_not_an_answer(
    tool, stub, marker, reason, tmp_path
):
    """A failed source was "none (DHCP)" or "none", or fed a takeover WARN."""
    out = _run("mac-network.sh", tmp_path, {**DUAL_STACK, tool: stub})
    assert marker in out
    check = _check(out, "dns_config_sources")
    assert check["result"] == "unknown", check
    assert reason in check.get("reason", ""), check
    assert not any(TAKEOVER in d for d in _details(out))


def test_unmatched_resolver_with_dhcp_unread_is_not_a_takeover(tmp_path):
    out = _run("mac-network.sh", tmp_path, {**DUAL_STACK, "ipconfig": REFUSE})
    infos = [d for d in _details(out, "INFO") if "not matched to a source" in d]
    assert len(infos) == 1, _details(out)
    for addr in ROUTER_V6:
        assert addr in infos[0]


def _networksetup(getdns: str, rc: int = 0, order: str = SERVICE_ORDER) -> str:
    return (
        "#!/bin/sh\n"
        'case "$1" in\n'
        f"  -getdnsservers) cat <<'STUB_EOF'\n{getdns}\nSTUB_EOF\n    exit {rc} ;;\n"
        f"  -listnetworkserviceorder) cat <<'STUB_EOF'\n{order}\nSTUB_EOF\n    ;;\n"
        "esac\nexit 0\n"
    )


def test_manual_dns_servers_are_an_answer(tmp_path):
    stubs = {
        **DUAL_STACK,
        "networksetup": _networksetup("1.1.1.1\n2606:4700:4700::1111"),
        "scutil": _scutil_dns("1.1.1.1", "2606:4700:4700::1111"),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "DNSCFG_MANUAL: 1.1.1.1 2606:4700:4700::1111" in out
    assert _check(out, "dns_config_sources")["result"] == "ok"
    assert any("custom DNS servers configured on Wi-Fi" in d for d in _details(out))
    assert "effective resolvers match manual/DHCP configuration" in _details(out)


def test_resolver_outside_a_manual_list_warns_even_with_dhcp_unread(tmp_path):
    """Manual servers replace DHCP ones: an unread DHCP source explains nothing."""
    stubs = {
        **DUAL_STACK,
        "ipconfig": REFUSE,
        "networksetup": _networksetup("1.1.1.1"),
        "scutil": _scutil_dns("198.51.100.53"),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    warns = [d for d in _details(out, "WARN") if TAKEOVER in d]
    assert len(warns) == 1 and "198.51.100.53" in warns[0], _details(out)


@pytest.mark.parametrize(
    ("tool", "stub", "marker"),
    [
        (
            "ipconfig",
            _by_first_arg({"getsummary": "<dictionary> {\n}"}),
            "DNSCFG_DHCP: none (interface en0)",
        ),
        (
            "scutil",
            _by_first_arg(
                {
                    "--proxy": PROXY_NONE,
                    "--dns": "DNS configuration\n\nresolver #1\n"
                    "  flags : Request A records\n",
                }
            ),
            "DNSCFG_EFFECTIVE: none",
        ),
    ],
    ids=["getsummary-without-dns", "resolver-without-nameserver"],
)
def test_no_dns_server_in_a_read_source_is_an_answer(tool, stub, marker, tmp_path):
    out = _run("mac-network.sh", tmp_path, {**DUAL_STACK, tool: stub})
    assert marker in out
    assert _check(out, "dns_config_sources")["result"] == "ok"


def test_scutil_dns_answer_then_failure_is_unknown(tmp_path):
    stub = _scutil_dns("192.0.2.1").replace("exit 0", "exit 1")
    out = _run("mac-network.sh", tmp_path, {**DUAL_STACK, "scutil": stub})
    assert "DNSCFG_EFFECTIVE: unknown" in out
    assert _check(out, "dns_config_sources")["result"] == "unknown"


@pytest.mark.parametrize(
    "route", [SILENT, REFUSE], ids=["no-default-route", "route-unread"]
)
def test_dns_sources_of_a_guessed_interface_are_not_compared(route, tmp_path):
    """Without a route the job reads Wi-Fi / en0, which may not be the network
    in use: their answers, read or not, are no ground for a takeover WARN."""
    stubs = {
        **DUAL_STACK,
        "route": route,
        "ipconfig": _by_first_arg({"getsummary": "<dictionary> {\n}"}),
        "networksetup": GETDNS_FAILS,
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert not any(TAKEOVER in d for d in _details(out))
    assert not any("not matched to a source" in d for d in _details(out))
    expected = "ok" if route == SILENT else "unknown"
    assert _check(out, "dns_config_sources")["result"] == expected


def test_failed_service_list_is_not_read_as_the_wi_fi_service(tmp_path):
    stubs = {
        **DUAL_STACK,
        "networksetup": _networksetup(GETDNS_NONE, order="").replace(
            "    ;;\nesac", "    exit 1 ;;\nesac"
        ),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "DNSCFG_SERVICE: unknown" in out
    assert "DNSCFG_MANUAL: unknown" in out
    assert _check(out, "dns_config_sources")["result"] == "unknown"


def test_vpn_default_route_resolvers_are_still_a_takeover(tmp_path):
    """A tunnel has no network service and ipconfig does not know it."""
    stubs = {
        **DUAL_STACK,
        "route": _say("   route to: default\n  interface: utun4"),
        "ipconfig": _say(
            "ipconfig_get_summary(utun4) failed: interface doesn't exist", rc=1
        ),
        "scutil": _scutil_dns("100.64.0.53"),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "DNSCFG_SERVICE: none (interface utun4 has no network service)" in out
    assert "DNSCFG_MANUAL: none (no network service)" in out
    assert not any("custom DNS servers" in d for d in _details(out))
    warns = [d for d in _details(out, "WARN") if TAKEOVER in d]
    assert len(warns) == 1 and "100.64.0.53" in warns[0], _details(out)
    assert _check(out, "dns_config_sources")["result"] == "ok"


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
    "netstat": NETSTAT_READ,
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


# --- an answer followed by a failure ------------------------------------------
#
# The tests above fail a tool outright. These cover the narrower case a review
# of PR #47 raised: the tool prints something that reads as an answer and then
# exits with a status that answer never comes with, or prints something that
# is not its answer at all. Each has a partner that keeps the real answer.

FAILED_DF = _say(DF_OK, rc=1)


@pytest.mark.parametrize(
    ("script", "stubs"),
    [
        ("mac-quick-health.sh", QUICK_STUBS),
        ("mac-disk-health.sh", {**DISK_STUBS, "tmutil": TMUTIL_NOTHING}),
    ],
    ids=["quick-health", "disk-health"],
)
def test_failed_df_is_not_a_usage_figure(script, stubs, tmp_path):
    """df printed a row and then failed: the percentage on it is not a reading."""
    out = _run(script, tmp_path, {**stubs, "df": FAILED_DF})
    assert "BOOT_DISK_PCT: unknown" in out
    assert "BOOT_DISK_PCT: 42" not in out
    check = _check(out, "disk_free_space")
    assert check["result"] == "unknown"
    assert check["reason"] == "boot data volume usage could not be read"


TM_DESTINATION = (
    "Name          : Backups\nKind          : Local\nMount Point   : /Volumes/Backups"
)


def _tmutil(destination: str, rc: int = 0) -> str:
    return (
        '#!/bin/sh\ncase "$1" in\n  destinationinfo)\n'
        f"    cat <<'STUB_EOF'\n{destination}\nSTUB_EOF\n    exit {rc} ;;\n"
        '  listlocalsnapshots) echo "Snapshots for disk /:" ;;\nesac\nexit 0\n'
    )


# df works everywhere except on the Data volume itself.
DF_DATA_FAILS = (
    '#!/bin/sh\nfor a in "$@"; do\n'
    '  if [ "$a" = "/System/Volumes/Data" ]; then\n'
    '    echo "df: /System/Volumes/Data: Input/output error" >&2; exit 1\n  fi\n'
    f"done\ncat <<'STUB_EOF'\n{DF_OK}\nSTUB_EOF\n"
)


@pytest.mark.skipif(
    not Path("/System/Volumes/Data").is_dir(), reason="no separate Data volume"
)
def test_unreadable_data_volume_is_not_replaced_by_the_system_volume(tmp_path):
    """A df that fails on the Data volume must not fall back to "/" (42% here)."""
    out = _run("mac-quick-health.sh", tmp_path, {**QUICK_STUBS, "df": DF_DATA_FAILS})
    assert "BOOT_DISK_PCT: unknown" in out
    assert "BOOT_DISK_PCT: 42" not in out
    assert _check(out, "disk_free_space")["result"] == "unknown"


def test_disk_failed_destinationinfo_is_not_a_configured_destination(tmp_path):
    out = _run(
        "mac-disk-health.sh",
        tmp_path,
        {**DISK_STUBS, "tmutil": _tmutil(TM_DESTINATION, rc=1)},
    )
    assert "TM_DESTINATION: unknown" in out
    assert "TM_DESTINATION: configured" not in out
    check = _check(out, "time_machine_destinations")
    assert check["result"] == "unknown"
    assert any(
        "destination configuration could not be determined" in d
        for d in _details(out, "WARN")
    )


def test_disk_failed_destinationinfo_name_is_not_a_no_destination_answer(tmp_path):
    """A listing from a failed tmutil whose name says "no destination"."""
    tmutil = _tmutil("Name          : No Destination Disk", rc=1)
    out = _run("mac-disk-health.sh", tmp_path, {**DISK_STUBS, "tmutil": tmutil})
    assert "TM_DESTINATION: unknown" in out
    assert "TM_DESTINATION: none" not in out
    assert _check(out, "time_machine_destinations")["result"] == "unknown"


@pytest.mark.parametrize(
    ("destination", "rc", "marker"),
    [
        (TM_DESTINATION, 0, "TM_DESTINATION: configured"),
        ("tmutil: No destinations configured.", 0, "TM_DESTINATION: none"),
        # The same rule as backup_audit: tmutil's "no destination" is its
        # answer whatever it exits with.
        ("tmutil: No destinations configured.", 1, "TM_DESTINATION: none"),
        # The words as a destination name are not tmutil's answer.
        ("Name          : No Destination Disk", 0, "TM_DESTINATION: configured"),
    ],
    ids=["configured", "none", "none-exit-1", "named-no-destination"],
)
def test_disk_destinationinfo_answers_are_ok_checks(destination, rc, marker, tmp_path):
    out = _run(
        "mac-disk-health.sh",
        tmp_path,
        {**DISK_STUBS, "tmutil": _tmutil(destination, rc)},
    )
    assert marker in out
    assert _check(out, "time_machine_destinations")["result"] == "ok"


@pytest.mark.parametrize(
    ("tool", "text", "rc", "marker", "label", "answer"),
    [
        # fdesetup documents 0 and 2 (On but busy) for "On"; 1 is "Off" and
        # 11 an authentication error.
        (
            "fdesetup",
            "FileVault is On.",
            11,
            "FILEVAULT",
            "FileVault",
            "FileVault is on",
        ),
        (
            "fdesetup",
            "FileVault is On.",
            1,
            "FILEVAULT",
            "FileVault",
            "FileVault is on",
        ),
        # spctl exits 1 when an operation failed.
        ("spctl", "assessments enabled", 1, "GATEKEEPER", "Gatekeeper", "are enabled"),
        (
            "csrutil",
            "System Integrity Protection status: enabled.",
            1,
            "SIP",
            "SIP",
            "SIP) is enabled",
        ),
        # Any "enabled" line that is not a custom configuration reads as
        # enabled in emit_findings, so it needs the clean exit too.
        (
            "csrutil",
            "System Integrity Protection status: enabled (Apple Internal).",
            1,
            "SIP",
            "SIP",
            "SIP) is enabled",
        ),
    ],
    ids=[
        "filevault-on-exit-11",
        "filevault-on-exit-1",
        "gatekeeper-enabled-exit-1",
        "sip-enabled-exit-1",
        "sip-enabled-with-a-note-exit-1",
    ],
)
def test_security_reassuring_answer_from_a_failed_tool_is_unread(
    tool, text, rc, marker, label, answer, tmp_path
):
    out = _security(tmp_path, **{tool: _say(text, rc=rc)})
    assert f"{marker}: unknown" in out
    assert f"  {text}" in out  # the raw text is kept, indented
    check = _check(out, "core_system_protection")
    assert check["result"] == "unknown"
    assert check["reason"] == f"{label} could not be determined"
    assert not any(answer in d for d in _details(out)), _details(out)


SIP_STATUS = "System Integrity Protection status: "


@pytest.mark.parametrize(
    ("tool", "text", "rc", "severity", "finding"),
    [
        ("fdesetup", "FileVault is On.", 2, "INFO", "FileVault is on"),
        # The alarming answer is kept whatever the tool exits with: a real
        # "off" must never become "unknown". 1 is fdesetup's status for Off
        # and spctl's for "disabled"; the others are not documented.
        ("fdesetup", "FileVault is Off.", 0, "CRIT", "FileVault is off"),
        ("fdesetup", "FileVault is Off.", 1, "CRIT", "FileVault is off"),
        ("fdesetup", "FileVault is Off.", 2, "CRIT", "FileVault is off"),
        ("spctl", "assessments disabled", 2, "WARN", "assessments are disabled"),
        ("csrutil", SIP_STATUS + "disabled.", 1, "CRIT", "SIP) is disabled"),
        ("csrutil", SIP_STATUS + "enabled (Apple Internal).", 0, "INFO", "is enabled"),
        (
            "csrutil",
            SIP_STATUS + "unknown (Custom Configuration).",
            1,
            "WARN",
            "SIP) has a custom configuration",
        ),
        (
            "csrutil",
            SIP_STATUS + "enabled (Custom Configuration).",
            1,
            "WARN",
            "SIP) has a custom configuration",
        ),
    ],
    ids=[
        "filevault-on-busy",
        "filevault-off-exit-0",
        "filevault-off-exit-1",
        "filevault-off-exit-2",
        "gatekeeper-disabled-exit-2",
        "sip-disabled-exit-1",
        "sip-enabled-with-a-note",
        "sip-custom-exit-1",
        "sip-enabled-custom-exit-1",
    ],
)
def test_security_alarming_or_documented_answer_is_kept(
    tool, text, rc, severity, finding, tmp_path
):
    out = _security(tmp_path, **{tool: _say(text, rc=rc)})
    assert _check(out, "core_system_protection")["result"] == "ok"
    assert any(finding in d for d in _details(out, severity)), _details(out)
    assert not any("could not be determined" in d for d in _details(out))


ROUTE_V4 = "   route to: default\n    gateway: 192.0.2.1\n  interface: en0"
ROUTE_V6 = "   route to: ::\n    gateway: fe80::1%en0\n  interface: en0"
ROUTE_CHECKS = ("layered_connectivity", "dns_config_sources", "arp_table")


def _route(v4: str, v6: str) -> str:
    """A route stub with separate bodies for the IPv4 and IPv6 lookups."""
    return (
        '#!/bin/sh\nfor a in "$@"; do\n'
        f'  if [ "$a" = "-inet6" ]; then\n{v6}\n  fi\ndone\n{v4}\n'
    )


def _print(text: str, rc: int = 0) -> str:
    return f"cat <<'STUB_EOF'\n{text}\nSTUB_EOF\nexit {rc}"


NOT_IN_TABLE = 'echo "route: writing to routing socket: not in table" >&2; exit 0'


@pytest.mark.parametrize(
    "route",
    [_say(ROUTE_V4, rc=1), _say("route: unexpected reply from the kernel")],
    ids=["fields-then-exit-1", "exit-0-without-route-fields"],
)
def test_network_route_that_did_not_answer_is_unknown_everywhere(route, tmp_path):
    """The three route readers agree: no partial fields, no inferred "none"."""
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: unknown" in out
    assert "ARP_GATEWAY_IP: unknown" in out
    assert "(interface unknown)" in out
    assert "ARP_GATEWAY_MAC" not in out
    for name in ROUTE_CHECKS:
        assert _check(out, name)["result"] == "unknown", name


def test_network_ipv6_only_default_route_is_found(tmp_path):
    """No IPv4 default route is not "no default route" on an IPv6-only network."""
    route = _route(v4=NOT_IN_TABLE, v6=_print(ROUTE_V6))
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: en0" in out
    assert "NET_ROUTE_FAMILY: inet6" in out
    assert "(interface en0)" in out
    # ARP is IPv4: there is no IPv4 gateway to look up, and that is an answer.
    assert "ARP_GATEWAY_IP: none" in out
    assert "No IPv4 default route; the default route is IPv6 via en0." in out
    for name in ROUTE_CHECKS:
        assert _check(out, name)["result"] == "ok", name
    assert not any("no default-route interface" in d for d in _details(out))
    # The missing IPv4 route stays visible without the prose report.
    assert (
        "no IPv4 default route — the default route is IPv6 only (via en0)"
        in _details(out, "INFO")
    )


def test_network_empty_ipv4_answer_also_asks_for_the_ipv6_route(tmp_path):
    """route exiting 0 with no output is "none" for IPv4, like "not in table"."""
    route = _route(v4="exit 0", v6=_print(ROUTE_V6))
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: en0" in out
    assert "NET_ROUTE_FAMILY: inet6" in out


def test_network_scoped_ipv6_route_is_not_the_default_route(tmp_path):
    """Every utun has an interface-scoped IPv6 default, online or not."""
    scoped = (
        "   route to: ::\n    gateway: fe80::%utun0\n  interface: utun0\n"
        "      flags: <UP,GATEWAY,DONE,PRCLONING,IFSCOPE,GLOBAL>"
    )
    route = _route(v4=NOT_IN_TABLE, v6=_print(scoped))
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: none" in out
    assert "NET_ROUTE_FAMILY" not in out
    assert "(interface none)" in out
    assert any("no default-route interface found" in d for d in _details(out, "WARN"))
    for name in ROUTE_CHECKS:
        assert _check(out, name)["result"] == "ok", name


def test_network_unread_ipv6_route_is_not_no_default_route(tmp_path):
    """IPv4 has none and the IPv6 lookup failed: whether one exists is unread."""
    refused = 'echo "route: Operation not permitted" >&2; exit 1'
    route = _route(v4=NOT_IN_TABLE, v6=refused)
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: unknown" in out
    assert "NET_INTERFACE: none" not in out
    assert "(interface unknown)" in out
    for name in ("layered_connectivity", "dns_config_sources"):
        assert _check(out, name)["result"] == "unknown", name
    # ARP is IPv4, and IPv4 answered: no gateway. The IPv6 failure says
    # nothing about that.
    assert "ARP_GATEWAY_IP: none" in out
    assert _check(out, "arp_table")["result"] == "ok"


def test_network_failing_ipv6_lookup_does_not_change_an_ipv4_route(tmp_path):
    route = _route(v4=_print(ROUTE_V4), v6='echo "route: bad address" >&2; exit 1')
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "NET_INTERFACE: en0" in out
    assert "NET_ROUTE_FAMILY: inet\n" in out
    assert "ARP_GATEWAY_IP: 192.0.2.1" in out
    for name in ROUTE_CHECKS:
        assert _check(out, name)["result"] == "ok", name
    assert not any("no IPv4 default route" in d for d in _details(out))


def test_network_ipv4_route_without_a_gateway_has_no_arp_gateway(tmp_path):
    """An interface route (a tunnel) answers with an interface and no gateway."""
    route = _say("   route to: default\n  interface: utun4")
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "route": route})
    assert "ARP_GATEWAY_IP: none" in out
    assert "ARP_GATEWAY_MAC" not in out
    assert "(interface utun4)" in out
    assert _check(out, "arp_table")["result"] == "ok"
    assert _check(out, "dns_config_sources")["result"] == "ok"


@pytest.mark.parametrize(
    ("v4", "v6", "expected"),
    [
        (_print(ROUTE_V4), "exit 1", "found inet found en0 192.0.2.1"),
        (NOT_IN_TABLE, _print(ROUTE_V6), "found inet6 none en0 fe80::1%en0"),
        (NOT_IN_TABLE, NOT_IN_TABLE, "none inet none - -"),
        (NOT_IN_TABLE, "exit 1", "unknown inet6 none - -"),
        (_print(ROUTE_V4, rc=1), _print(ROUTE_V6), "unknown inet unknown - -"),
        (_print("route: no reply"), _print(ROUTE_V6), "unknown inet unknown - -"),
        (
            NOT_IN_TABLE,
            _print(ROUTE_V6 + "\n      flags: <UP,GATEWAY,DONE,IFSCOPE,GLOBAL>"),
            "none inet none - -",
        ),
    ],
    ids=[
        "ipv4",
        "ipv6-only",
        "no-route",
        "ipv6-unread",
        "ipv4-then-failed",
        "ipv4-no-fields",
        "ipv6-scoped",
    ],
)
def test_default_route_lookup_states(v4, v6, expected, tmp_path):
    """network_default_route under the strict mode the scripts themselves use."""
    res = subprocess.run(
        [
            "/bin/bash",
            "-c",
            'set -euo pipefail; source "$1"; network_default_route; '
            'echo "$ROUTE_STATE $ROUTE_FAMILY $ROUTE_V4_STATE '
            '${ROUTE_INTERFACE:--} ${ROUTE_GATEWAY:--}"',
            "_",
            str(SCRIPTS_DIR / "lib-network.sh"),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        env=_env(tmp_path, {"route": _route(v4=v4, v6=v6)}),
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == expected


def _npm_outdated(tmp_path: Path, npm_body: str, python: bool) -> str:
    """Run check_npm_outdated against a stub npm, with or without Python."""
    npm = tmp_path / "npm"
    npm.write_text(npm_body, encoding="utf-8")
    npm.chmod(0o755)
    no_python = "" if python else "python_usable() { return 1; }; "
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
  'source "$1/lib-common.sh"; {no_python}check_npm_outdated "$2" "$3" 10' \\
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
    return res.stdout


NPM_TWO = (
    '{\n  "alpha": {"current": "1.0.0", "wanted": "1.0.1", "latest": "2.0.0"},\n'
    '  "beta": {"current": "3.0.0", "wanted": "3.0.0", "latest": "3.1.0"}\n}'
)


@pytest.mark.parametrize("python", [True, False], ids=["python", "no-python"])
@pytest.mark.parametrize(
    "npm",
    [
        # npm exits 1 only when it lists outdated packages: an exit 1 with
        # nothing listed is not "all up to date".
        _say("{}", rc=1),
        _say("", rc=1),
        _say("npm warn using --force\nsomething went wrong", rc=1),
        _say("npm warn using --force\nsomething went wrong", rc=0),
        # 1 is the only non-zero status npm gives with a listing.
        _say(NPM_TWO, rc=2),
        # An object, but not one object per package.
        _say('{"alpha": 1}', rc=0),
    ],
    ids=[
        "empty-object-exit-1",
        "blank-exit-1",
        "text-exit-1",
        "text-exit-0",
        "listing-exit-2",
        "not-a-listing",
    ],
)
def test_npm_outdated_without_a_listing_is_not_zero(npm, python, tmp_path):
    out = _npm_outdated(tmp_path, npm, python)
    assert "NPM_OUTDATED_COUNT: unknown" in out
    assert "NPM_OUTDATED_COUNT: 0" not in out
    assert "All global npm packages are up to date." not in out
    assert _check(out, "npm_outdated")["result"] == "unknown"


@pytest.mark.parametrize("python", [True, False], ids=["python", "no-python"])
@pytest.mark.parametrize(
    "npm",
    [
        '#!/bin/sh\nprintf "npm error code E500" >&2\necho "{}"\nexit 1\n',
        '#!/bin/sh\nprintf "npm error code E500" >&2\nexit 1\n',
        '#!/bin/sh\nprintf \'{"error": {"code": "E500"}}\'\nexit 1\n',
    ],
    ids=["stderr-then-empty-object", "stderr-only", "error-object"],
)
def test_npm_outdated_marker_survives_output_without_a_final_newline(
    npm, python, tmp_path
):
    """The marker must start its own line, or the check reads ok."""
    out = _npm_outdated(tmp_path, npm, python)
    assert "\nNPM_OUTDATED_COUNT: unknown\n" in out
    assert _check(out, "npm_outdated")["result"] == "unknown"


@pytest.mark.parametrize("python", [True, False], ids=["python", "no-python"])
@pytest.mark.parametrize(
    ("npm", "count"),
    [
        (_say(NPM_TWO, rc=1), 2),
        (_say(NPM_TWO, rc=0), 2),
        (_say("{}", rc=0), 0),
        (SILENT, 0),
        # npm leaves "current" out for a package that is not installed.
        (_say('{"alpha": {"wanted": "1.0.1", "latest": "2.0.0"}}', rc=1), 1),
        # A package that is itself called "latest" is one package.
        (
            _say(
                '{\n  "latest": {\n    "current": "1.0.0",\n'
                '    "wanted": "1.0.0",\n    "latest": "2.0.0"\n  }\n}',
                rc=1,
            ),
            1,
        ),
        # The whole listing on one line.
        (_say(NPM_TWO.replace("\n", ""), rc=1), 2),
    ],
    ids=[
        "two-exit-1",
        "two-exit-0",
        "empty-object",
        "no-output",
        "not-installed",
        "package-named-latest",
        "one-line",
    ],
)
def test_npm_outdated_answers_are_counted(npm, count, python, tmp_path):
    out = _npm_outdated(tmp_path, npm, python)
    assert f"NPM_OUTDATED_COUNT: {count}" in out
    assert _check(out, "npm_outdated")["result"] == "ok"


# --- what a tool lists to this process ----------------------------------------
#
# Found live on 2026-12-20 (macOS 27.3): a command gets no ARP entries and no
# TCP socket rows when one of its ancestor processes is an ad-hoc-signed
# program. The uv Python that runs the MCP server is one, and so is Homebrew's
# GNU `timeout`. `netstat` and `arp -an` exit 0 there and list nothing, and
# `arp -n <gateway>` says "no entry", so a missing gateway MAC, "no duplicate
# MACs" and "no sharing ports" were reported under ok checks.

ARP_GATEWAY = "? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]"
ARP_OTHER = "? (192.0.2.7) at 0:0:5e:0:53:7 on en0 ifscope [ethernet]"
ARP_NO_ENTRY = "192.0.2.1 (192.0.2.1) -- no entry"
ARP_INCOMPLETE = "? (192.0.2.1) at (incomplete) on en0 ifscope [ethernet]"
ARP_TABLE = f"{ARP_GATEWAY}\n{ARP_OTHER}"


def _arp(host: str, table: str) -> str:
    """An arp stub: `host` answers `arp -n <ip>`, `table` answers `arp -an`."""
    return f'#!/bin/sh\nif [ "$1" = "-an" ]; then\n{table}\nexit 0\nfi\n{host}\n'


IFCONFIG_LAN = (
    "en0: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n"
    "\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n"
    "\tstatus: active"
)
IFCONFIG_LAN_DOWN = (
    "en0: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n"
    "\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n"
    "\tstatus: inactive"
)
IFCONFIG_TUNNEL = (
    "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
    "\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00"
)
ROUTE_TUNNEL_ONLY = _say("   route to: default\n  interface: utun4")
ROUTE_TUNNEL_GATEWAY = _say(
    "   route to: default\n    gateway: 10.8.0.1\n  interface: utun4"
)


def _ifconfig(*blocks: str) -> str:
    """An ifconfig stub: every block with no argument, one interface's with it."""
    cases = "".join(
        f"{b.split(':', 1)[0]}) cat <<'STUB_EOF'\n{b}\nSTUB_EOF\n;;\n" for b in blocks
    )
    everything = "\n".join(blocks)
    return (
        '#!/bin/sh\nif [ -n "$1" ]; then\ncase "$1" in\n'
        f"{cases}*) exit 1 ;;\nesac\nexit 0\nfi\n"
        f"cat <<'STUB_EOF'\n{everything}\nSTUB_EOF\n"
    )


NETSTAT_HEAD = (
    "Active Internet connections (including servers)\n"
    "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)"
)
NETSTAT_UNIX = (
    "Active LOCAL (UNIX) domain sockets\n"
    "4cb6908a9416609f stream      0      0 6dd6b1c502e4b1da                0"
    "                0                0 /var/run/com.apple.launchd.x/Listeners"
)
# The server's view: headers and UNIX sockets, not one TCP row.
NETSTAT_NO_TCP = f"{NETSTAT_HEAD}\n{NETSTAT_UNIX}"
NETSTAT_SSH = (
    "tcp4       0      0  *.22                   *.*                    LISTEN"
)
NETSTAT_DUAL = (
    "tcp46      0      0  *.7000                 *.*                    LISTEN"
)
NETSTAT_LOCAL = (
    "tcp4       0      0  127.0.0.1.5432         *.*                    LISTEN"
)
NETSTAT_LISTENING = (
    f"{NETSTAT_HEAD}\n{NETSTAT_SSH}\n{NETSTAT_DUAL}\n{NETSTAT_LOCAL}\n"
    f"{NETSTAT_OPEN}\n{NETSTAT_UNIX}"
)
NETSTAT_NOT_LISTENING = f"{NETSTAT_HEAD}\n{NETSTAT_OPEN}\n{NETSTAT_UNIX}"
LSOF_LISTENERS = (
    "COMMAND   PID  USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    "AirPlay   901 alice   10u  IPv4 0x1      0t0  TCP *:5000 (LISTEN)\n"
    "postgres  902 alice    7u  IPv4 0x2      0t0  TCP 127.0.0.1:5432 (LISTEN)"
)
GATEWAY_MAC_UNREAD = "MAC address of default gateway 192.0.2.1 could not be read"
NO_ARP_ENTRY = "no ARP entry for default gateway 192.0.2.1"
NO_ARP_REPLY = "default gateway 192.0.2.1 has not answered ARP"
# An interface with an address and no status line (counted as a LAN: it is
# not known to be down), and one that is active with no IPv4 address (not one).
IFCONFIG_NO_STATUS = (
    "vmnet1: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n"
    "\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255"
)
IFCONFIG_NO_INET = (
    "en7: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n"
    "\tether 0:0:5e:0:53:77\n"
    "\tstatus: active"
)


def _section(output: str, title: str) -> str:
    """One report section: from its title to its CHECK line."""
    start = output.index(f"\n{title}\n")
    return output[start : output.index("\nCHECK:", start)]


@pytest.mark.parametrize(
    "host",
    [
        _print(ARP_GATEWAY, rc=1),
        "exit 0",
        "exit 1",
        # Each answer counts only with the exit status arp gives for it.
        _print(ARP_INCOMPLETE, rc=1),
        _print(ARP_NO_ENTRY),
    ],
    ids=[
        "mac-then-exit-1",
        "no-output",
        "no-output-exit-1",
        "incomplete-then-exit-1",
        "no-entry-at-exit-0",
    ],
)
def test_network_gateway_mac_that_was_not_read_is_an_unknown_check(host, tmp_path):
    """arp gave neither the gateway's MAC nor the words that mean it has none."""
    stubs = {**NETWORK_HEALTHY, "arp": _arp(host, _print(ARP_TABLE))}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_IP: 192.0.2.1" in out
    assert "ARP_GATEWAY_MAC: unknown" in out
    check = _check(out, "arp_table")
    assert check["result"] == "unknown", check
    assert check["reason"] == "gateway MAC could not be read"
    assert any(GATEWAY_MAC_UNREAD in d for d in _details(out, "WARN"))
    assert not any("is at MAC" in d for d in _details(out))
    assert not any(NO_ARP_ENTRY in d or NO_ARP_REPLY in d for d in _details(out))


@pytest.mark.parametrize(
    ("host", "marker", "severity", "text"),
    [
        (_print(ARP_NO_ENTRY, rc=1), "none", "INFO", NO_ARP_ENTRY),
        (_print(ARP_INCOMPLETE), "incomplete", "WARN", NO_ARP_REPLY),
    ],
    ids=["no-entry", "incomplete"],
)
def test_network_gateway_missing_from_a_table_that_was_read_is_an_answer(
    host, marker, severity, text, tmp_path
):
    """The table lists other hosts, so arp having no MAC for the gateway is
    what the Mac knows: no entry at all, or a request that got no reply."""
    stubs = {**NETWORK_HEALTHY, "arp": _arp(host, _print(ARP_OTHER))}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert f"ARP_GATEWAY_MAC: {marker}\n" in out
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["result"] == "ok"
    hits = [d for d in _details(out) if NO_ARP_ENTRY in d or NO_ARP_REPLY in d]
    assert len(hits) == 1, hits
    assert text in hits[0]
    assert hits[0] in _details(out, severity)
    assert "gateway identity was not checked" in hits[0]
    assert not any("is at MAC" in d for d in _details(out))
    assert not any("could not be read" in d for d in _details(out))


def test_network_no_entry_on_an_interface_that_was_not_read_is_unknown(tmp_path):
    """Whether the route is point-to-point is not known, so neither is whether
    its gateway should have an ARP entry."""
    stubs = {
        **NETWORK_HEALTHY,
        "ifconfig": SILENT,
        "arp": _arp(_print(ARP_NO_ENTRY, rc=1), _print(ARP_OTHER)),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: unknown" in out
    assert _check(out, "arp_table")["reason"] == "gateway MAC could not be read"


def test_network_unread_route_and_table_are_both_named(tmp_path):
    stubs = {**NETWORK_HEALTHY, "route": REFUSE, "arp": SILENT}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_IP: unknown" in out
    assert "ARP_DUP_MAC: unknown" in out
    assert _check(out, "arp_table")["reason"] == (
        "default gateway could not be determined; ARP table could not be read"
    )


@pytest.mark.parametrize(
    "table",
    ["exit 0", _print(ARP_TABLE, rc=1), "exit 1"],
    ids=["empty", "listed-then-exit-1", "empty-exit-1"],
)
def test_network_arp_table_that_was_not_read_is_not_no_duplicates(table, tmp_path):
    """With a gateway on the link the table is expected to hold that gateway."""
    arp = f'#!/bin/sh\nif [ "$1" = "-an" ]; then\n{table}\nfi\n{_print(ARP_GATEWAY)}\n'
    out = _run("mac-network.sh", tmp_path, {**NETWORK_HEALTHY, "arp": arp})
    assert "ARP_GATEWAY_MAC: 0:0:5e:0:53:1" in out
    assert "ARP_DUP_MAC: unknown" in out
    assert "ARP_DUP_MAC: none" not in out
    check = _check(out, "arp_table")
    assert check["result"] == "unknown", check
    assert check["reason"] == "ARP table could not be read"
    warns = _details(out, "WARN")
    assert any(d.startswith("ARP table could not be read") for d in warns)
    assert not any("answers for multiple IPs" in d for d in _details(out))


def test_network_empty_arp_table_with_a_gateway_is_unread_without_ifconfig(tmp_path):
    """A gateway on the link is enough to expect a row in the table; so is
    an ifconfig that listed nothing, which leaves the LAN unknown."""
    stubs = {
        **NETWORK_HEALTHY,
        "ifconfig": SILENT,
        "arp": _arp(_print(ARP_GATEWAY), ""),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_DUP_MAC: unknown" in out
    check = _check(out, "arp_table")
    assert check["result"] == "unknown", check
    assert check["reason"] == "ARP table could not be read"


def test_network_unread_gateway_mac_and_table_are_both_named(tmp_path):
    """The server's view: "no entry" for the gateway and an empty table."""
    stubs = {**NETWORK_HEALTHY, "arp": _arp(_print(ARP_NO_ENTRY, rc=1), "")}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: unknown" in out
    assert "ARP_DUP_MAC: unknown" in out
    check = _check(out, "arp_table")
    assert check["reason"] == (
        "gateway MAC could not be read; ARP table could not be read"
    )
    # One cause, one finding; an unread table says nothing about the gateway.
    unread = [d for d in _details(out, "WARN") if "could not be read" in d]
    assert len(unread) == 1, unread
    assert GATEWAY_MAC_UNREAD.replace(" could not be read", "") in unread[0]
    assert "and the ARP table could not be read" in unread[0]
    assert not any(NO_ARP_ENTRY in d or NO_ARP_REPLY in d for d in _details(out))


def test_network_arp_answers_are_an_ok_check(tmp_path):
    stubs = {**NETWORK_HEALTHY, "arp": _arp(_print(ARP_GATEWAY), _print(ARP_TABLE))}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: 0:0:5e:0:53:1" in out
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["result"] == "ok"
    assert any("192.0.2.1 is at MAC 0:0:5e:0:53:1" in d for d in _details(out, "INFO"))
    assert not any("could not be read" in d for d in _details(out))
    assert not any(NO_ARP_ENTRY in d or NO_ARP_REPLY in d for d in _details(out))


@pytest.mark.parametrize(
    "mac",
    ["0:0:5e:0:53:1", "2:0:0:0:0:0"],
    ids=["gateway-mac", "locally-administered-mac"],
)
def test_network_duplicate_mac_is_still_reported(mac, tmp_path):
    """Any address two rows share is reported, whatever it looks like."""
    twice = (
        f"? (192.0.2.1) at {mac} on en0 ifscope [ethernet]\n"
        f"? (192.0.2.9) at {mac} on en0 ifscope [ethernet]\n{ARP_OTHER}"
    )
    stubs = {**NETWORK_HEALTHY, "arp": _arp(_print(ARP_GATEWAY), _print(twice))}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert f"ARP_DUP_MAC: {mac}\n" in out
    assert _check(out, "arp_table")["result"] == "ok"
    warns = _details(out, "WARN")
    assert any(f"MAC {mac} answers for multiple IPs" in d for d in warns)


@pytest.mark.parametrize(
    ("route", "ifconfig"),
    [
        (ROUTE_TUNNEL_ONLY, _say(IFCONFIG_LAN)),
        (f"#!/bin/sh\n{NOT_IN_TABLE}\n", _say(IFCONFIG_LAN)),
        # ifconfig always lists lo0: nothing from it leaves the LAN unknown.
        (ROUTE_TUNNEL_ONLY, SILENT),
        (ROUTE_TUNNEL_ONLY, REFUSE),
        # An IPv4 broadcast address with no status line at all: not known to
        # be down, so it counts as a LAN, the cheaper mistake (Sourcery, #49).
        (ROUTE_TUNNEL_ONLY, _ifconfig(IFCONFIG_NO_STATUS, IFCONFIG_TUNNEL)),
        (ROUTE_TUNNEL_ONLY, _ifconfig(IFCONFIG_TUNNEL, IFCONFIG_NO_STATUS)),
    ],
    ids=[
        "tunnel",
        "none",
        "ifconfig-silent",
        "ifconfig-refused",
        "no-status-line",
        "no-status-line-last",
    ],
)
def test_network_empty_arp_table_on_an_active_lan_is_unread(route, ifconfig, tmp_path):
    """No gateway to look up, but the LAN under a tunnel still has ARP rows."""
    stubs = {**NETWORK_HEALTHY, "route": route, "ifconfig": ifconfig, "arp": SILENT}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_IP: none" in out
    assert "ARP_GATEWAY_MAC" not in out
    assert "ARP_DUP_MAC: unknown" in out
    check = _check(out, "arp_table")
    assert check["result"] == "unknown", check
    assert check["reason"] == "ARP table could not be read"
    warns = _details(out, "WARN")
    assert any(d.startswith("ARP table could not be read") for d in warns)


@pytest.mark.parametrize(
    "ifconfig",
    [
        _ifconfig(IFCONFIG_TUNNEL),
        _ifconfig(IFCONFIG_LAN_DOWN, IFCONFIG_TUNNEL),
        # The address and the "active" belong to two different interfaces.
        _ifconfig(IFCONFIG_LAN_DOWN, IFCONFIG_NO_INET, IFCONFIG_TUNNEL),
    ],
    ids=["tunnel-only", "lan-inactive", "address-and-status-apart"],
)
def test_network_empty_arp_table_with_no_active_lan_is_an_answer(ifconfig, tmp_path):
    stubs = {
        **NETWORK_HEALTHY,
        "route": ROUTE_TUNNEL_ONLY,
        "ifconfig": ifconfig,
        "arp": SILENT,
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_IP: none" in out
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["result"] == "ok"
    assert not any("ARP table" in d for d in _details(out))


def _ifconfig_calls(listing: str, one: str) -> str:
    """An ifconfig stub with one shell body for the whole list and another for
    a single interface, so that each can fail on its own."""
    return f'#!/bin/sh\nif [ -n "$1" ]; then\n{one}\nfi\n{listing}\n'


@pytest.mark.parametrize(
    "listing",
    [IFCONFIG_TUNNEL, f"{IFCONFIG_LAN_DOWN}\n{IFCONFIG_TUNNEL}"],
    ids=["tunnel-only", "lan-inactive"],
)
def test_network_interface_list_from_a_failed_ifconfig_is_not_no_lan(listing, tmp_path):
    """What ifconfig printed before it failed is not the whole list: the
    interfaces it shows do not say that no LAN is active."""
    stubs = {
        **NETWORK_HEALTHY,
        "route": ROUTE_TUNNEL_ONLY,
        "ifconfig": _ifconfig_calls(_print(listing, rc=1), _print(IFCONFIG_TUNNEL)),
        "arp": SILENT,
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_DUP_MAC: unknown" in out
    check = _check(out, "arp_table")
    assert check["result"] == "unknown", check
    assert check["reason"] == "ARP table could not be read"
    warns = _details(out, "WARN")
    assert any(d.startswith("ARP table could not be read") for d in warns)


def test_network_arp_rows_are_an_answer_whatever_ifconfig_did(tmp_path):
    """A table with addresses in it was read: a failed ifconfig changes nothing."""
    stubs = {
        **NETWORK_HEALTHY,
        "route": ROUTE_TUNNEL_ONLY,
        "ifconfig": _ifconfig_calls(
            _print(IFCONFIG_TUNNEL, rc=1), _print(IFCONFIG_TUNNEL)
        ),
        "arp": _arp("exit 1", _print(ARP_TABLE)),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["result"] == "ok"


def test_network_route_interface_from_a_failed_ifconfig_is_not_a_tunnel(tmp_path):
    """A first line saying POINTOPOINT, from an ifconfig that then failed, does
    not make the gateway one that has no ARP entry."""
    stubs = {
        **NETWORK_HEALTHY,
        "route": ROUTE_TUNNEL_GATEWAY,
        "ifconfig": _ifconfig_calls(
            _print(IFCONFIG_TUNNEL), _print(IFCONFIG_TUNNEL, rc=1)
        ),
        "arp": _arp(_print(ARP_NO_ENTRY.replace("192.0.2.1", "10.8.0.1"), rc=1), ""),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    title = "ARP table: gateway identity and duplicate MACs"
    assert "point-to-point" not in _section(out, title)
    assert "ARP_GATEWAY_MAC: unknown" in out
    assert "ARP_DUP_MAC: unknown" in out
    check = _check(out, "arp_table")
    assert check["result"] == "unknown", check
    assert check["reason"] == (
        "gateway MAC could not be read; ARP table could not be read"
    )


def test_network_no_entry_on_an_interface_ifconfig_failed_on_is_unknown(tmp_path):
    """arp having no entry is an answer only on an interface that was read."""
    stubs = {
        **NETWORK_HEALTHY,
        "ifconfig": _ifconfig_calls(_print(IFCONFIG_LAN), _print(IFCONFIG_LAN, rc=1)),
        "arp": _arp(_print(ARP_NO_ENTRY, rc=1), _print(ARP_OTHER)),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: unknown" in out
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["reason"] == "gateway MAC could not be read"
    assert not any(NO_ARP_ENTRY in d for d in _details(out))


def test_network_gateway_mac_is_an_answer_whatever_ifconfig_did(tmp_path):
    """An address from an arp that exited 0 needs nothing from ifconfig."""
    stubs = {
        **NETWORK_HEALTHY,
        "ifconfig": _ifconfig_calls(_print(IFCONFIG_LAN), _print(IFCONFIG_LAN, rc=1)),
        "arp": _arp(_print(ARP_GATEWAY), _print(ARP_TABLE)),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: 0:0:5e:0:53:1" in out
    assert _check(out, "arp_table")["result"] == "ok"


@pytest.mark.parametrize(
    ("ifconfig", "table", "result"),
    [
        (_ifconfig(IFCONFIG_TUNNEL), "", "ok"),
        (_ifconfig(IFCONFIG_LAN, IFCONFIG_TUNNEL), _print(ARP_TABLE), "ok"),
        (_ifconfig(IFCONFIG_LAN, IFCONFIG_TUNNEL), "", "unknown"),
    ],
    ids=["no-lan", "lan-read", "lan-unread"],
)
def test_network_point_to_point_gateway_has_no_mac_to_read(
    ifconfig, table, result, tmp_path
):
    """A tunnel's gateway never has an ARP entry: that is not an unread MAC."""
    stubs = {
        **NETWORK_HEALTHY,
        "route": ROUTE_TUNNEL_GATEWAY,
        "ifconfig": ifconfig,
        "arp": _arp(_print(ARP_NO_ENTRY.replace("192.0.2.1", "10.8.0.1"), rc=1), table),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_IP: 10.8.0.1" in out
    assert "ARP_GATEWAY_MAC" not in out
    assert "point-to-point (utun4)" in out
    check = _check(out, "arp_table")
    assert check["result"] == result, check
    assert check.get("reason", "") == (
        "ARP table could not be read" if result == "unknown" else ""
    )
    assert not any("default gateway 10.8.0.1" in d for d in _details(out))


@pytest.mark.parametrize(
    ("netstat", "why"),
    [
        (_say(NETSTAT_NO_TCP), "netstat listed no TCP sockets"),
        (SILENT, "netstat listed no TCP sockets"),
        (_say(NETSTAT_LISTENING, rc=1), "netstat exited 1"),
    ],
    ids=["unix-rows-only", "no-output", "listed-then-exit-1"],
)
@pytest.mark.parametrize(
    "lsof", [_say(LSOF_LISTENERS), SILENT, REFUSE], ids=["lsof", "silent", "refused"]
)
def test_network_listeners_netstat_did_not_list_are_unknown(
    netstat, why, lsof, tmp_path
):
    """A Mac in use is assumed to have TCP sockets: no TCP row is not taken as
    "no listener", whether or not lsof can name this user's."""
    stubs = {**NETWORK_HEALTHY, "netstat": netstat, "lsof": lsof}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "LISTEN_TCP: unknown" in out
    check = _check(out, "listening_ports")
    assert check["result"] == "unknown", check
    assert check["reason"] == f"system-wide TCP listeners could not be read ({why})"
    section = _section(out, "Listening ports")
    listed = lsof == _say(LSOF_LISTENERS)
    assert ("LISTEN_USER: AirPlay *:5000" in section) == listed
    assert ("LISTEN_USER: postgres 127.0.0.1:5432" in section) == listed
    assert section.count("LISTEN_USER: ") == (2 if listed else 0)
    # Nothing from lsof is said as such, not passed off as a list.
    assert ("lsof listed no listener for this user either" in section) != listed
    said = [d for d in _details(out, "INFO") if "listening TCP ports" in d]
    assert len(said) == 1, said
    assert said[0].startswith("listening TCP ports could not be read system-wide")
    assert ("LISTEN_USER lines" in said[0]) == listed
    assert ("lsof listed none for this user (none, or lsof failed)" in said[0]) != (
        listed
    )


@pytest.mark.parametrize(
    ("netstat", "count"),
    [(_say(NETSTAT_LISTENING), 3), (_say(NETSTAT_NOT_LISTENING), 0)],
    ids=["three-listeners", "tcp-but-none-listening"],
)
def test_network_listening_ports_answers_are_ok(netstat, count, tmp_path):
    stubs = {**NETWORK_HEALTHY, "netstat": netstat, "lsof": SILENT}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert f"LISTEN_TCP: {count}\n" in out
    assert _check(out, "listening_ports")["result"] == "ok"
    section = _section(out, "Listening ports")
    for row in ("*.22 ", "*.7000 ", "127.0.0.1.5432 "):
        assert (row in section) == (count == 3)
    # Neither an open connection nor a UNIX socket path is a listener.
    assert "ESTABLISHED" not in section
    assert "/Listeners" not in section
    assert "LISTEN_USER" not in section
    assert not any("listening TCP ports" in d for d in _details(out))


SHARING_UNREAD = "listening TCP ports could not be read"


@pytest.mark.parametrize(
    ("netstat", "why"),
    [
        (_say(NETSTAT_NO_TCP), "netstat listed no TCP sockets"),
        (SILENT, "netstat listed no TCP sockets"),
        (_say(NETSTAT_LISTENING, rc=1), "netstat exited 1"),
    ],
    ids=["unix-rows-only", "no-output", "listed-then-exit-1"],
)
@pytest.mark.parametrize(
    "lsof", [_say(LSOF_LISTENERS), SILENT, REFUSE], ids=["lsof", "silent", "refused"]
)
def test_security_ports_netstat_did_not_list_are_not_no_sharing(
    netstat, why, lsof, tmp_path
):
    out = _security(tmp_path, netstat=netstat, lsof=lsof)
    assert "OPEN_TCP_PORTS: unknown" in out
    check = _check(out, "sharing_services")
    assert check["result"] == "unknown", check
    assert check["reason"] == (
        f"system-wide listening TCP ports could not be read ({why})"
    )
    warns = _details(out, "WARN")
    assert any(SHARING_UNREAD in d and "not assessed" in d for d in warns)
    # lsof's view of this user's listeners is unaffected, and the marker comes
    # after it: a long listener list must not push it out of the report.
    if lsof == _say(LSOF_LISTENERS):
        assert out.index("USER_WILDCARD_LISTEN: AirPlay *:5000") < out.index(
            "OPEN_TCP_PORTS: unknown"
        )


def test_security_port_from_a_failed_netstat_is_kept_and_the_rest_unknown(tmp_path):
    """An open sharing port is alarming: report it, and say the list is partial."""
    out = _security(tmp_path, netstat=_say(NETSTAT_LISTENING, rc=1), lsof=SILENT)
    assert "OPEN_TCP_PORT: 22\n" in out
    assert "OPEN_TCP_PORTS: unknown" in out
    assert _check(out, "sharing_services")["result"] == "unknown"
    warns = _details(out, "WARN")
    assert any("Remote Login (SSH) is on" in d for d in warns)
    assert any(SHARING_UNREAD in d for d in warns)


@pytest.mark.parametrize(
    ("netstat", "ssh"),
    [(_say(NETSTAT_LISTENING), True), (_say(NETSTAT_NOT_LISTENING), False)],
    ids=["ssh-listening", "tcp-but-none-listening"],
)
def test_security_sharing_ports_answers_are_ok(netstat, ssh, tmp_path):
    out = _security(tmp_path, netstat=netstat, lsof=SILENT)
    assert "OPEN_TCP_PORTS: unknown" not in out
    assert _check(out, "sharing_services")["result"] == "ok"
    assert ("OPEN_TCP_PORT: 22\n" in out) == ssh
    assert ("OPEN_TCP_PORT: 7000\n" in out) == ssh
    assert "OPEN_TCP_PORT: 5432" not in out
    details = _details(out)
    assert any("Remote Login (SSH) is on" in d for d in details) == ssh
    assert not any(SHARING_UNREAD in d for d in details)


# --- a tool that hangs --------------------------------------------------------
#
# Sourcery on #49: a probe that hangs until run's own timeout leaves no marker,
# so the job's unread state (and lsof's fallback list) never reaches the
# findings. Each tool is bounded inside the job instead.

HANG = "exec /bin/sleep 60"


ROUTE_UNREAD_WARN = (
    "default-route interface could not be determined — local link and IP"
    " assessment incomplete"
)


def _route_warns(details: list[str]) -> list[str]:
    return [d for d in details if "default" in d or "ARP" in d or "gateway" in d]


def test_network_route_unread_with_a_read_table_is_one_finding(tmp_path):
    """No gateway to look up is not a gateway that was checked; both jobs read
    the same route, so that is one WARN, not two."""
    stubs = {**NETWORK_HEALTHY, "route": REFUSE, "arp": _say(ARP_TABLE)}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_IP: unknown" in out
    assert "ARP_DUP_MAC: none" in out
    check = _check(out, "arp_table")
    assert check["reason"] == "default gateway could not be determined"
    assert _route_warns(_details(out, "WARN")) == [
        f"{ROUTE_UNREAD_WARN}, and gateway identity was not checked"
    ]


def test_network_route_and_table_unread_name_both(tmp_path):
    stubs = {**NETWORK_HEALTHY, "route": REFUSE, "arp": SILENT}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert _route_warns(_details(out, "WARN")) == [
        f"{ROUTE_UNREAD_WARN}, and gateway identity was not checked",
        "ARP table could not be read — duplicate MACs (ARP spoofing) were not checked",
    ]


@pytest.mark.parametrize(
    ("table", "expected"),
    [
        (
            "none",
            "default gateway could not be determined — gateway identity was not"
            " checked",
        ),
        (
            "unknown",
            "default gateway could not be determined and the ARP table could not be"
            " read — gateway identity and duplicate MACs were not checked",
        ),
    ],
    ids=["table-read", "table-unread"],
)
def test_network_gateway_unread_by_the_arp_job_alone_is_a_finding(
    table, expected, tmp_path
):
    """The two jobs read the route separately: when only the ARP job's read
    failed, the interface WARN is not there to say it."""
    fixture = f"NET_INTERFACE: en0\nARP_GATEWAY_IP: unknown\nARP_DUP_MAC: {table}\n"
    findings = _fixture_details("mac-network.sh", fixture, tmp_path)
    warns = [d for s, d in findings if s == "WARN"]
    assert _route_warns(warns) == [expected]


def test_network_interface_unread_with_a_gateway_read_is_unchanged(tmp_path):
    fixture = "NET_INTERFACE: unknown\nARP_GATEWAY_IP: 192.0.2.1\nARP_DUP_MAC: none\n"
    findings = _fixture_details("mac-network.sh", fixture, tmp_path)
    assert _route_warns([d for s, d in findings if s == "WARN"]) == [ROUTE_UNREAD_WARN]


def test_network_hung_arp_table_is_unread_not_a_timed_out_job(tmp_path):
    stubs = {**NETWORK_HEALTHY, "arp": _arp(_print(ARP_GATEWAY), HANG)}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: 0:0:5e:0:53:1" in out
    assert "ARP_DUP_MAC: unknown" in out
    assert _check(out, "arp_table")["reason"] == "ARP table could not be read"
    warns = _details(out, "WARN")
    assert any(d.startswith("ARP table could not be read") for d in warns)


def test_network_hung_gateway_lookup_is_unread_not_a_timed_out_job(tmp_path):
    stubs = {**NETWORK_HEALTHY, "arp": _arp(HANG, _print(ARP_TABLE))}
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: unknown" in out
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["reason"] == "gateway MAC could not be read"
    assert any(GATEWAY_MAC_UNREAD in d for d in _details(out, "WARN"))


def test_network_hung_ifconfig_still_reads_the_arp_table(tmp_path):
    stubs = {
        **NETWORK_HEALTHY,
        "ifconfig": f"#!/bin/sh\n{HANG}\n",
        "arp": _arp(_print(ARP_GATEWAY), _print(ARP_TABLE)),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "ARP_GATEWAY_MAC: 0:0:5e:0:53:1" in out
    assert "ARP_DUP_MAC: none" in out
    assert _check(out, "arp_table")["result"] == "ok"


def test_network_hung_netstat_falls_back_to_lsof(tmp_path):
    stubs = {
        **NETWORK_HEALTHY,
        "netstat": f"#!/bin/sh\n{HANG}\n",
        "lsof": _say(LSOF_LISTENERS),
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "LISTEN_TCP: unknown" in out
    check = _check(out, "listening_ports")
    assert check["reason"] == (
        "system-wide TCP listeners could not be read (netstat timed out)"
    )
    assert "LISTEN_USER: AirPlay *:5000" in _section(out, "Listening ports")


@pytest.mark.parametrize("printed", [False, True], ids=["nothing", "rows-then-hang"])
def test_network_hung_lsof_still_reports_netstat_unread(printed, tmp_path):
    rows = f"cat <<'STUB_EOF'\n{LSOF_LISTENERS}\nSTUB_EOF\n" if printed else ""
    stubs = {
        **NETWORK_HEALTHY,
        "netstat": _say(NETSTAT_NO_TCP),
        "lsof": f"#!/bin/sh\n{rows}{HANG}\n",
    }
    out = _run("mac-network.sh", tmp_path, stubs)
    assert "LISTEN_TCP: unknown" in out
    section = _section(out, "Listening ports")
    # What lsof printed before it was stopped is shown, and said to be partial.
    assert "lsof timed out: the list below may be incomplete." in section
    assert ("LISTEN_USER: AirPlay *:5000" in section) == printed
    assert ("lsof listed no listener for this user either" in section) != printed
    assert _check(out, "listening_ports")["reason"] == (
        "system-wide TCP listeners could not be read (netstat listed no TCP sockets)"
    )


def test_security_hung_netstat_is_not_no_sharing(tmp_path):
    out = _security(tmp_path, netstat=f"#!/bin/sh\n{HANG}\n", lsof=_say(LSOF_LISTENERS))
    assert "OPEN_TCP_PORTS: unknown" in out
    assert "USER_WILDCARD_LISTEN: AirPlay *:5000" in out
    assert _check(out, "sharing_services")["reason"] == (
        "system-wide listening TCP ports could not be read (netstat timed out)"
    )
    assert any(SHARING_UNREAD in d for d in _details(out, "WARN"))


@pytest.mark.parametrize("printed", [False, True], ids=["nothing", "rows-then-hang"])
def test_security_hung_lsof_keeps_netstat_ports(printed, tmp_path):
    rows = f"cat <<'STUB_EOF'\n{LSOF_LISTENERS}\nSTUB_EOF\n" if printed else ""
    out = _security(
        tmp_path, netstat=_say(NETSTAT_LISTENING), lsof=f"#!/bin/sh\n{rows}{HANG}\n"
    )
    assert "lsof timed out: the LISTEN lines below may be incomplete." in out
    assert ("USER_WILDCARD_LISTEN: AirPlay *:5000" in out) == printed
    assert "OPEN_TCP_PORT: 22\n" in out
    assert "OPEN_TCP_PORTS: unknown" not in out
    assert _check(out, "sharing_services")["result"] == "ok"
    assert any("Remote Login (SSH) is on" in d for d in _details(out))


# --- sections that were empty, or had no check, when a tool failed ------------
#
# Each section below used to print nothing (or "not found") under an ok check,
# or had no check line at all, when its tool failed.

MEMP_OK = (
    "The system has 17179869184 (4194304 pages with a page size of 4096).\n"
    "System-wide memory free percentage: 72%"
)
SWAP_OK = "vm.swapusage: total = 2048.00M  used = 512.25M  free = 1535.75M  (encrypted)"
PS_CPU = "  PID  %CPU %MEM COMM\n  901  12.5  1.0 WindowServer\n  902   3.0  0.5 Finder"
PS_MEM = "  PID %MEM    RSS COMM\n  901  1.0  20000 WindowServer"
CPU_HEALTHY: dict[str, str] = {
    "memory_pressure": _say(MEMP_OK),
    "sysctl": _by_first_arg(
        {"vm.swapusage": SWAP_OK, "-n": "Mac15,3"}, fallback="hw.memsize: 17179869184"
    ),
    "top": _say("Processes: 500 total\nCPU usage: 5.0% user"),
    "ps": "#!/bin/sh\ncase \"$1\" in\n  -amcwwwxo) cat <<'STUB_EOF'\n"
    f"{PS_MEM}\nSTUB_EOF\n;;\n  *) cat <<'STUB_EOF'\n{PS_CPU}\nSTUB_EOF\n;;\nesac\n",
    "vm_stat": _say("Pages free: 1000."),
    "pmset": _say("No thermal warning level has been recorded"),
    "notifyutil": _say("com.apple.system.thermalpressurelevel 0"),
    "log": SILENT,
}


def _cpu(tmp_path: Path, **stubs: str) -> str:
    return _run("mac-cpu-memory.sh", tmp_path, {**CPU_HEALTHY, **stubs})


def test_cpu_memory_sections_that_were_read_are_ok(tmp_path):
    out = _cpu(tmp_path)
    for name in ("memory_pressure_status", "swap_usage", "cpu_usage_snapshot"):
        assert _check(out, name)["result"] == "ok", name
    assert _check(out, "by_cpu_right_now")["result"] == "ok"
    assert _check(out, "by_memory_right_now")["result"] == "ok"
    assert "TOP_CPU_PROC: 12 WindowServer" in out
    assert any("memory free is 72%" in d for d in _details(out, "INFO"))
    assert not any("could not be read" in d for d in _details(out))
    # Nothing triggered the unified log.
    assert _check(out, "memory_pressure_events")["result"] == "skipped"


@pytest.mark.parametrize(
    ("stubs", "unread"),
    [
        ({"memory_pressure": REFUSE}, ["memory_pressure_status"]),
        # A percentage from a memory_pressure that then failed is not an answer.
        ({"memory_pressure": _say(MEMP_OK, rc=1)}, ["memory_pressure_status"]),
        (
            {"memory_pressure": _say("System-wide memory free percentage")},
            ["memory_pressure_status"],
        ),
        (
            {"sysctl": _by_first_arg({"vm.swapusage": "x"}, fallback="hw.memsize: 1")},
            ["swap_usage"],
        ),
        (
            # A figure from a sysctl that then failed is not an answer either.
            {
                "sysctl": '#!/bin/sh\nif [ "$1" = vm.swapusage ]; then\n'
                f"{_print(SWAP_OK, rc=1)}\nfi\necho 'hw.memsize: 1'\n"
            },
            ["swap_usage"],
        ),
        (
            {"memory_pressure": REFUSE, "sysctl": _by_first_arg({}, fallback="")},
            ["memory_pressure_status", "swap_usage"],
        ),
    ],
    ids=[
        "memp-refused",
        "memp-exit-1",
        "memp-no-figure",
        "swap-no-figure",
        "swap-exit-1",
        "both",
    ],
)
def test_cpu_memory_figure_not_read_is_unknown_and_opens_the_log(
    stubs, unread, tmp_path
):
    out = _cpu(tmp_path, **stubs)
    for name in unread:
        assert _check(out, name)["result"] == "unknown", name
    assert ("MEMORY_FREE_PCT: unknown" in out) == ("memory_pressure_status" in unread)
    assert ("SWAP_USED: unknown" in out) == ("swap_usage" in unread)
    what = " and ".join(
        {"memory_pressure_status": "memory pressure", "swap_usage": "swap usage"}[n]
        for n in unread
    )
    warns = [d for d in _details(out, "WARN") if "could not be read" in d]
    assert warns == [f"{what} could not be read — not assessed"]
    if "memory_pressure_status" in unread:
        assert not any("memory free is" in d for d in _details(out))
    # An unread trigger is not "no trigger": the unified log is read instead.
    assert _check(out, "memory_pressure_events")["result"] == "ok"


@pytest.mark.parametrize(
    "top",
    [REFUSE, SILENT, _say("Processes: 500 total", rc=1)],
    ids=["refused", "silent", "exit-1"],
)
def test_cpu_top_snapshot_not_read_is_unknown(top, tmp_path):
    out = _cpu(tmp_path, top=top)
    assert _check(out, "cpu_usage_snapshot")["result"] == "unknown"


@pytest.mark.parametrize(
    "ps",
    [REFUSE, _say("  PID  %CPU %MEM COMM"), _say(PS_CPU, rc=1)],
    ids=["refused", "header-only", "exit-1"],
)
def test_cpu_process_lists_not_read_are_unknown(ps, tmp_path):
    out = _cpu(tmp_path, ps=ps)
    for name in ("by_cpu_right_now", "by_memory_right_now"):
        check = _check(out, name)
        assert check["result"] == "unknown", name
        assert check["reason"].startswith("ps failed or listed no process"), check
    assert "TOP_CPU_PROC" not in out


DISKUTIL_LIST = (
    "/dev/disk0 (internal, physical):\n"
    "   #:                       TYPE NAME                    SIZE       IDENTIFIER\n"
    "   0:      GUID_partition_scheme                        *1.0 TB     disk0\n\n"
    "/dev/disk2 (external, physical):\n"
    "   0:      GUID_partition_scheme                        *2.0 TB     disk2\n\n"
    "/dev/disk3 (synthesized):\n"
    "   0:      APFS Container Scheme -                      +1.0 TB     disk3\n\n"
    "/dev/disk4 (disk image):\n"
    "   0:      GUID_partition_scheme                        +1.0 GB     disk4"
)


def _diskinfo(smart: str, device: str) -> str:
    # diskutil's real padding: the regression was a match on one space.
    return (
        f"   Device Identifier:         {device}\n"
        f"   Device Node:               /dev/{device}\n"
        f"   SMART Status:              {smart}"
    )


def _diskutil(list_body: str, info: dict[str, str]) -> str:
    """`info` answers `diskutil info /dev/<disk>`; any other disk, and the boot
    volume (`diskutil info /`), says Verified, which must not count."""
    cases = "".join(f"  /dev/{d}) {body} ;;\n" for d, body in info.items())
    other = _print(_diskinfo("Verified", "disk3"))
    return (
        '#!/bin/sh\nif [ "$1" = list ]; then\n'
        f'{list_body}\nfi\nif [ "$1" = info ]; then\ncase "$2" in\n'
        f"{cases}  *) {other} ;;\nesac\nfi\nexit 0\n"
    )


def _disk(tmp_path: Path, diskutil: str) -> str:
    stubs = {**DISK_STUBS, "tmutil": TMUTIL_NOTHING, "diskutil": diskutil}
    return _run("mac-disk-health.sh", tmp_path, stubs)


def _smart_details(out: str) -> list[tuple[str, str]]:
    return [
        (f["severity"], f["detail"])
        for f in extract_findings(out)
        if "SMART" in f["detail"]
    ]


@pytest.mark.parametrize(
    ("disk0", "disk2", "expected"),
    [
        (
            "Verified",
            "Verified",
            [("INFO", "SMART status verified on 2 physical disk(s)")],
        ),
        (
            "Failing",
            "Verified",
            [("CRIT", "1 disk(s) report SMART Status: Failing — back up immediately")],
        ),
        (
            "Verified",
            "Not Supported",
            [
                ("INFO", "SMART status verified on 1 physical disk(s)"),
                (
                    "INFO",
                    "1 physical disk(s) do not report SMART status (common for"
                    " external USB disks) — not checked",
                ),
            ],
        ),
    ],
    ids=["verified", "failing", "external-not-supported"],
)
def test_disk_smart_status_with_diskutils_padding_is_read(
    disk0, disk2, expected, tmp_path
):
    diskutil = _diskutil(
        _print(DISKUTIL_LIST),
        {
            "disk0": _print(_diskinfo(disk0, "disk0")),
            "disk2": _print(_diskinfo(disk2, "disk2")),
        },
    )
    out = _disk(tmp_path, diskutil)
    assert _check(out, "smart_status")["result"] == "ok"
    # Physical disks only: not the container, not the disk image.
    assert "--- /dev/disk3 ---" not in out
    assert "--- /dev/disk4 ---" not in out
    assert f"SMART_STATUS: /dev/disk0 {disk0}\n" in out
    assert _smart_details(out) == expected


@pytest.mark.parametrize(
    "list_body",
    [
        "exit 1",
        "exit 0",
        _print(DISKUTIL_LIST, rc=1),
        _print(DISKUTIL_LIST.split("\n\n")[3]),
    ],
    ids=["refused", "empty", "exit-1", "images-only"],
)
def test_disk_list_not_read_is_not_no_disks(list_body, tmp_path):
    out = _disk(tmp_path, _diskutil(list_body, {}))
    check = _check(out, "smart_status")
    assert check["result"] == "unknown"
    assert check["reason"].startswith("disk list could not be read")
    # The boot volume section's own "SMART Status: Verified" is not a disk check.
    assert _smart_details(out) == [
        (
            "WARN",
            "SMART status could not be read (all disks) — disk health not checked"
            " there",
        )
    ]


def test_disk_info_not_read_for_one_disk_is_named(tmp_path):
    diskutil = _diskutil(
        _print(DISKUTIL_LIST),
        {"disk0": _print(_diskinfo("Verified", "disk0")), "disk2": "exit 1"},
    )
    out = _disk(tmp_path, diskutil)
    check = _check(out, "smart_status")
    assert check["result"] == "unknown"
    assert check["reason"] == "disk info could not be read for /dev/disk2"
    # "verified" would hide the disk that was not checked.
    assert _smart_details(out) == [
        (
            "WARN",
            "SMART status could not be read (/dev/disk2) — disk health not checked"
            " there",
        )
    ]


def test_disk_smart_job_that_did_not_finish_is_not_verified(tmp_path):
    """A job run stopped printed no marker for the disks it did not reach."""
    findings = _fixture_details(
        "mac-disk-health.sh",
        "SMART_STATUS: /dev/disk0 Verified\n"
        "CHECK:UNKNOWN:run_smart_status_for_all_physical_disks: command exited 124\n",
        tmp_path,
    )
    assert [(s, d) for s, d in findings if "SMART" in d] == [
        (
            "WARN",
            "SMART status could not be read (the SMART check did not finish) — disk"
            " health not checked there",
        )
    ]


@pytest.mark.parametrize(
    ("stubs", "warn"),
    [
        ({}, "memory pressure could not be read — not assessed"),
        (
            {"memory_pressure": _say(MEMP_OK, rc=1)},
            "memory pressure could not be read — not assessed",
        ),
        (
            {"memory_pressure": _say(MEMP_OK), "sysctl": REFUSE},
            "swap usage could not be read — not assessed",
        ),
    ],
    ids=["memp-silent", "memp-exit-1", "swap-refused"],
)
def test_quick_health_memory_figure_not_read_is_unknown(stubs, warn, tmp_path):
    out = _run("mac-quick-health.sh", tmp_path, {**QUICK_STUBS, **stubs})
    unread = "memory_pressure" if "memory" in warn else "swap_usage"
    assert _check(out, unread)["result"] == "unknown"
    warns = [
        d for d in _details(out, "WARN") if "could not be read — not assessed" in d
    ]
    assert warns == [warn]
    if "memory" in warn:
        assert not any("memory free is" in d for d in _details(out))


def test_quick_health_memory_figures_read_are_ok(tmp_path):
    stubs = {**QUICK_STUBS, "memory_pressure": _say(MEMP_OK)}
    out = _run("mac-quick-health.sh", tmp_path, stubs)
    assert _check(out, "memory_pressure")["result"] == "ok"
    assert _check(out, "swap_usage")["result"] == "ok"
    assert any("memory free is 72%" in d for d in _details(out, "INFO"))


def _node_env(tmp_path: Path) -> dict[str, str]:
    """No Homebrew npm, so no run reaches the npm registry."""
    prefix = tmp_path / "brew"
    prefix.mkdir(exist_ok=True)
    return {"MAC_DIAG_BREW_PREFIX": str(prefix)}


NODE_TOOLS_OK = {
    "node": _say("v22.0.0"),
    "npm": _by_first_arg({"--version": "10.0.0", "config": "/tmp/prefix"}),
    "bun": _say("1.1.0"),
    "uv": _by_first_arg({"--version": "uv 0.5.0", "tool": "No tools installed"}),
}


@pytest.mark.parametrize(
    ("tool", "stub", "check", "reason"),
    [
        ("node", REFUSE, "active_node_binary", "node version could not be read"),
        (
            "npm",
            _by_first_arg({"config": "/tmp/prefix"}),
            "active_npm",
            "npm version could not be read",
        ),
        ("npm", REFUSE, "active_npm", "npm version and npm prefix could not be read"),
        ("bun", REFUSE, "bun_version", "bun version could not be read"),
        ("uv", REFUSE, "uv_uvx", "uv version and uv tool list could not be read"),
    ],
    ids=["node", "npm-version-empty", "npm-refused", "bun", "uv"],
)
def test_node_tool_on_path_that_fails_is_unknown_not_missing(
    tool, stub, check, reason, tmp_path
):
    out = _run(
        "mac-node-packages.sh",
        tmp_path,
        {**NODE_TOOLS_OK, tool: stub},
        **_node_env(tmp_path),
    )
    got = _check(out, check)
    assert got["result"] == "unknown", got
    assert got["reason"] == reason
    assert f"({tool} not found)" not in out
    assert f"{tool} not found on PATH" not in out


def test_node_tools_that_answer_are_ok(tmp_path):
    out = _run("mac-node-packages.sh", tmp_path, NODE_TOOLS_OK, **_node_env(tmp_path))
    for check in ("active_node_binary", "active_npm", "bun_version", "uv_uvx"):
        assert _check(out, check)["result"] == "ok", check


def test_node_update_sections_carry_checks(tmp_path):
    out = _run("mac-node-update.sh", tmp_path, NODE_TOOLS_OK, **_node_env(tmp_path))
    assert _check(out, "current_versions")["result"] == "ok"
    assert "npm     : 10.0.0" in out
    outdated = _check(out, "npm_outdated")
    assert outdated == {
        "name": "run_npm_outdated_global_packages",
        "result": "skipped",
        "reason": "Homebrew npm not found",
    }
    assert _check(out, "bun_global_tools")["result"] == "ok"


def test_node_update_version_that_failed_is_not_not_found(tmp_path):
    stubs = {**NODE_TOOLS_OK, "npm": REFUSE, "uv": SILENT}
    out = _run("mac-node-update.sh", tmp_path, stubs, **_node_env(tmp_path))
    assert "npm     : failed (exit 1)" in out
    assert "uv      : failed (exit 0)" in out
    check = _check(out, "current_versions")
    assert check["result"] == "unknown"
    assert check["reason"] == "version could not be read: npm, uv"


LSOF_ESTABLISHED = (
    "COMMAND PID  USER   FD TYPE DEVICE SIZE/OFF NODE NAME\n"
    "Mail    903 alice   20u IPv4 0x3      0t0  TCP 192.0.2.10:50799->198.51.100.8:993"
    " (ESTABLISHED)"
)


@pytest.mark.parametrize(
    ("lsof", "netstat", "shown"),
    [
        (_say(LSOF_ESTABLISHED), SILENT, "Mail    903"),
        (SILENT, NETSTAT_READ, "198.51.100.8.993"),
        (SILENT, _say(NETSTAT_NOT_LISTENING.replace("ESTABLISHED", "TIME_WAIT")), None),
    ],
    ids=["lsof", "netstat-fallback", "netstat-none-established"],
)
def test_network_established_connections_read_are_ok(lsof, netstat, shown, tmp_path):
    out = _run(
        "mac-network.sh",
        tmp_path,
        {**NETWORK_HEALTHY, "lsof": lsof, "netstat": netstat},
    )
    section = _section(out, "Active ESTABLISHED connections (with owning process)")
    assert _check(out, "established_connections")["result"] == "ok"
    if shown:
        assert shown in section
    else:
        assert "No established TCP connection." in section


@pytest.mark.parametrize(
    ("netstat", "why"),
    [
        (_say(NETSTAT_NO_TCP), "netstat listed no TCP sockets"),
        (SILENT, "netstat listed no TCP sockets"),
        (_say(NETSTAT_OPEN, rc=1), "netstat exited 1"),
    ],
    ids=["unix-rows-only", "no-output", "listed-then-exit-1"],
)
def test_network_established_connections_not_read_are_unknown(netstat, why, tmp_path):
    """lsof lists only this user's connections; a netstat with no TCP row is
    the server's view on macOS 27.3, not "no connection"."""
    out = _run(
        "mac-network.sh",
        tmp_path,
        {**NETWORK_HEALTHY, "lsof": SILENT, "netstat": netstat},
    )
    check = _check(out, "established_connections")
    assert check["result"] == "unknown"
    assert check["reason"] == (
        f"established connections could not be read (lsof listed none; {why})"
    )
    section = _section(out, "Active ESTABLISHED connections (with owning process)")
    assert "198.51.100.8" not in section
