"""Interface tests for the MCP server: tools, annotations, prompts, guard."""

import asyncio
import importlib.metadata
import re
from pathlib import Path

import fastmcp
from fastmcp import Client

from mac_diagnostics_mcp.runner import SCRIPTS_DIR
from mac_diagnostics_mcp.server import ALLOW_MUTATIONS_ENV, mcp

READ_ONLY_TOOLS = {
    "quick_health_check",
    "investigate_sleep",
    "investigate_cpu_memory",
    "investigate_disk",
    "investigate_network",
    "investigate_crashes",
    "investigate_battery",
    "investigate_startup_items",
    "list_mcp_servers",
    "inspect_node_packages",
    "security_audit",
    "triage",
    "diagnostic_history",
    "backup_audit",
    "storage_breakdown",
    "wifi_quality",
    "check_software_updates",
    "check_network_addons",
    "investigate_mail",
}


def run(coro_factory):
    """Run an async test body against an in-process client."""

    async def _main():
        async with Client(mcp) as client:
            return await coro_factory(client)

    return asyncio.run(_main())


def test_server_info_reports_package_version():
    # Regression: without an explicit version FastMCP reports its own
    # (serverInfo.version was "4.2.10" for the 0.8.1 release).
    async def body(client):
        # FastMCP 4 negotiates server/discover (no InitializeResult) and
        # exposes era-neutral `server_info`; older 3.x only has the handshake.
        info = getattr(client, "server_info", None)
        if info is None:
            info = client.initialize_result.serverInfo
        return info.version

    reported = run(body)
    assert reported == importlib.metadata.version("mac-diagnostics-mcp")
    assert reported != fastmcp.__version__


def test_all_tools_registered():
    async def body(client):
        return {t.name for t in await client.list_tools()}

    assert run(body) == READ_ONLY_TOOLS | {"update_node_packages"}


def test_read_only_annotations():
    async def body(client):
        return {t.name: t for t in await client.list_tools()}

    tools = run(body)
    for name in READ_ONLY_TOOLS:
        ann = tools[name].annotations
        assert ann is not None, f"{name}: missing annotations"
        assert ann.readOnlyHint is True, f"{name}: should be read-only"
        assert ann.destructiveHint is False, f"{name}: should be non-destructive"


def test_mutating_tool_annotated():
    async def body(client):
        return {t.name: t for t in await client.list_tools()}

    ann = run(body)["update_node_packages"].annotations
    assert ann is not None
    assert ann.readOnlyHint is False
    assert ann.destructiveHint is True
    assert ann.openWorldHint is True


def test_open_world_annotations():
    async def body(client):
        return {t.name: t for t in await client.list_tools()}

    tools = run(body)
    expected_open_world = {
        "quick_health_check",
        "investigate_network",
        "investigate_mail",
        "check_software_updates",
        "inspect_node_packages",
        "update_node_packages",
    }
    for name, tool in tools.items():
        ann = tool.annotations
        assert ann is not None, f"{name}: missing annotations"
        assert ann.openWorldHint is (name in expected_open_world), (
            f"{name}: expected openWorldHint={name in expected_open_world}"
        )


def test_apply_refused_without_mutation_env(monkeypatch):
    monkeypatch.delenv(ALLOW_MUTATIONS_ENV, raising=False)

    async def body(client):
        return await client.call_tool("update_node_packages", {"apply": True})

    result = run(body)
    assert result.structured_content["status"] == "refused"
    assert result.structured_content["findings"][0]["domain"] == "security"


def test_prompts_registered():
    async def body(client):
        return {p.name for p in await client.list_prompts()}

    assert {
        "diagnose_slow_mac",
        "investigate_sleep_issues",
        "weekly_maintenance",
        "security_review",
        "pre_travel_check",
    } <= run(body)


def test_prompt_renders_workflow():
    async def body(client):
        return await client.get_prompt("diagnose_slow_mac")

    result = run(body)
    text = result.messages[0].content.text
    assert "quick_health_check" in text
    assert "findings" in text


def test_all_read_only_tools_accept_compare_last_and_include_report():
    async def body(client):
        return {t.name: t for t in await client.list_tools()}

    tools = run(body)
    # triage and diagnostic_history run no diagnostic script
    for name in READ_ONLY_TOOLS - {"triage", "diagnostic_history"}:
        props = tools[name].inputSchema.get("properties", {})
        assert "compare_last" in props, f"{name}: missing compare_last parameter"
        assert "include_report" in props, f"{name}: missing include_report parameter"
        assert tools[name].outputSchema is not None, f"{name}: missing outputSchema"


class TestDiagnosticHistory:
    def test_registered_read_only_and_has_output_schema(self):
        async def body(client):
            return {t.name: t for t in await client.list_tools()}

        tools = run(body)
        assert "diagnostic_history" in tools
        assert tools["diagnostic_history"].annotations.readOnlyHint is True
        assert tools["diagnostic_history"].outputSchema is not None

    def test_lists_and_queries_recorded_baselines(self, tmp_path, monkeypatch):
        from mac_diagnostics_mcp import state

        monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path))

        empty = run(lambda c: c.call_tool("diagnostic_history", {})).structured_content
        assert empty["available"] == []
        assert empty["runs"] == []

        state.record_run(
            "mac-quick-health.sh",
            {},
            "info",
            [
                {
                    "severity": "INFO",
                    "domain": "disk",
                    "detail": "boot data volume is 40% full",
                }
            ],
        )
        state.record_run(
            "mac-quick-health.sh",
            {},
            "warn",
            [
                {
                    "severity": "WARN",
                    "domain": "disk",
                    "detail": "boot data volume is 88% full",
                }
            ],
        )

        listing = run(
            lambda c: c.call_tool("diagnostic_history", {})
        ).structured_content
        assert len(listing["available"]) == 1
        assert listing["available"][0]["script"] == "mac-quick-health.sh"
        assert listing["available"][0]["run_count"] == 2
        assert listing["available"][0]["latest_status"] == "warn"

        by_tool = run(
            lambda c: c.call_tool(
                "diagnostic_history", {"script": "quick_health_check", "limit": 1}
            )
        ).structured_content
        assert by_tool["script"] == "mac-quick-health.sh"
        assert len(by_tool["runs"]) == 1
        assert by_tool["runs"][0]["status"] == "warn"

    def test_rejects_path_traversal(self, tmp_path, monkeypatch):
        import pytest

        monkeypatch.setenv("MAC_DIAG_STATE_DIR", str(tmp_path))
        with pytest.raises(Exception, match="Invalid script/tool name"):
            run(
                lambda c: c.call_tool("diagnostic_history", {"script": "../etc/passwd"})
            )


class TestTriage:
    def test_registered_and_read_only(self):
        async def body(client):
            return {t.name: t for t in await client.list_tools()}

        tools = run(body)
        assert "triage" in tools
        assert tools["triage"].annotations.readOnlyHint is True
        assert tools["triage"].outputSchema is not None

    def test_battery_symptom_routes_battery_first(self):
        result = run(
            lambda c: c.call_tool("triage", {"symptom": "battery drains overnight"})
        )
        plan = result.structured_content["plan"]
        assert plan[0]["tool"] == "investigate_battery"
        assert "investigate_sleep" in [s["tool"] for s in plan]

    def test_word_boundaries_prevent_substring_false_matches(self):
        # "hotspot" must not hit "hot" (slow), and "snapshots" must not hit "nap".
        hotspot = run(
            lambda c: c.call_tool(
                "triage", {"symptom": "my iPhone hotspot has no internet"}
            )
        ).structured_content
        assert "hot" not in hotspot["matched"]
        assert hotspot["plan"][0]["tool"] == "investigate_network"

        snaps = run(
            lambda c: c.call_tool(
                "triage", {"symptom": "Time Machine snapshots filling disk"}
            )
        ).structured_content
        assert "nap" not in snaps["matched"]
        assert "investigate_sleep" not in [s["tool"] for s in snaps["plan"]]

    def test_routes_network_addons_mcp_and_node_tools(self):
        addons = run(
            lambda c: c.call_tool(
                "triage", {"symptom": "Little Snitch DNS spoofing check"}
            )
        ).structured_content
        assert "check_network_addons" in [s["tool"] for s in addons["plan"]]

        mcp_res = run(
            lambda c: c.call_tool("triage", {"symptom": "Claude Desktop MCP broken"})
        ).structured_content
        assert mcp_res["plan"][0]["tool"] == "list_mcp_servers"

        node_res = run(
            lambda c: c.call_tool("triage", {"symptom": "npm global packages outdated"})
        ).structured_content
        assert node_res["plan"][0]["tool"] == "inspect_node_packages"

    def test_routes_mail_and_extension_symptoms(self):
        mail = run(
            lambda c: c.call_tool("triage", {"symptom": "Mail cannot connect to IMAP"})
        ).structured_content
        tools = [s["tool"] for s in mail["plan"]]
        assert tools[0] == "investigate_mail"
        assert "check_network_addons" in tools

        # "email" must not match inside other words, and vice versa.
        gmail = run(
            lambda c: c.call_tool("triage", {"symptom": "gmail website is slow"})
        ).structured_content
        assert "investigate_mail" not in [s["tool"] for s in gmail["plan"]]

        ext = run(
            lambda c: c.call_tool(
                "triage", {"symptom": "a system extension is stuck after an upgrade"}
            )
        ).structured_content
        assert "check_network_addons" in [s["tool"] for s in ext["plan"]]

    def test_unknown_symptom_falls_back_to_quick_health(self):
        result = run(lambda c: c.call_tool("triage", {"symptom": "it is being weird"}))
        plan = result.structured_content["plan"]
        assert plan == [
            {"tool": "quick_health_check", "args": {}, "why": "default starting point"}
        ]

    def test_every_plan_step_names_a_registered_tool(self):
        async def body(client):
            return {t.name for t in await client.list_tools()}

        registered = run(body)
        from mac_diagnostics_mcp.triage import _ROUTES

        for _keywords, steps in _ROUTES:
            for tool, _args, _why in steps:
                assert tool in registered, (
                    f"triage routes to unregistered tool {tool!r}"
                )


class TestReadmeToolTable:
    """Every registered tool must appear in the README's tool table.

    The README drifted behind the tool list twice (0.3.0, 0.4.0); this makes
    the drift a CI failure instead of a manual catch.
    """

    def test_every_tool_has_a_readme_row(self):
        async def body(client):
            return {t.name for t in await client.list_tools()}

        registered = run(body)
        readme = (Path(__file__).parent.parent / "README.md").read_text()
        rows = set(re.findall(r"^\| `([a-z_]+)` \|", readme, re.MULTILINE))
        missing = registered - rows
        assert not missing, f"tools missing from README tool table: {missing}"

    def test_every_prompt_mentioned_in_readme(self):
        async def body(client):
            return {p.name for p in await client.list_prompts()}

        registered = run(body)
        readme = (Path(__file__).parent.parent / "README.md").read_text()
        missing = {p for p in registered if f"`{p}`" not in readme}
        assert not missing, f"workflow prompts missing from README: {missing}"


class TestSuggestionHints:
    """Every --suggest hint in the scripts must name a registered tool.

    Hints are how the agent decides what to check next; a stale hint pointing
    at a renamed or removed tool silently breaks that chain, so validate the
    tool registry at test time.
    """

    # Hints appear as `finding --suggest "tool(args)"` or as the suggest
    # argument of a shared emitter: `emit_*_findings "$report_file" "tool(args)"`.
    HINT_RE = re.compile(
        r"""(?:finding\s+--suggest|emit_\w+_findings\s+"\$report_file")\s+"""
        r""""([a-z_]+)(?:\(((?:[^)"\\]|\\.)*)\))?"""
    )

    def _hints(self):
        found = []
        for script in sorted(SCRIPTS_DIR.glob("*.sh")):
            for lineno, line in enumerate(script.read_text().splitlines(), start=1):
                if line.lstrip().startswith("#"):
                    continue
                for m in self.HINT_RE.finditer(line):
                    found.append((script.name, lineno, m.group(1), m.group(2) or ""))
        return found

    def test_hint_params_exist_on_the_tool(self):
        async def body(client):
            return {
                t.name: set((t.inputSchema or {}).get("properties", {}))
                for t in await client.list_tools()
            }

        params = run(body)
        for script, lineno, tool, args in self._hints():
            for arg in filter(None, (a.strip() for a in args.split(","))):
                key = arg.split("=", 1)[0]
                assert key in params[tool], (
                    f"{script}:{lineno}: {tool}({args}) — {key!r} is not a parameter"
                )

    def test_hints_exist(self):
        assert self._hints(), "expected at least one --suggest hint in scripts"

    def test_hints_reference_registered_tools(self):
        async def body(client):
            return {t.name for t in await client.list_tools()}

        registered = run(body)
        for script, lineno, tool, _args in self._hints():
            assert tool in registered, (
                f"{script}:{lineno}: --suggest names unregistered tool {tool!r}"
            )


class TestInvestigateMailTool:
    """The tool's arguments reach the script as validated flags."""

    def _call(self, monkeypatch, args):
        captured = {}

        def fake(script_name, **kwargs):
            captured["script"] = script_name
            captured.update(kwargs)
            return {
                "script": script_name,
                "status": "ok",
                "timed_out": False,
                "truncated": False,
                "failed": False,
                "findings": [],
                "checks": [],
                "coverage": {
                    "total": 0,
                    "ok": 0,
                    "issue": 0,
                    "unknown": 0,
                    "skipped": 0,
                },
                "report": "",
            }

        monkeypatch.setattr(
            "mac_diagnostics_mcp.server.run_diagnostic_structured", fake
        )
        run(lambda c: c.call_tool("investigate_mail", args))
        return captured

    def test_defaults_probe_and_leave_hosts_to_the_logs(self, monkeypatch):
        got = self._call(monkeypatch, {})
        assert got["script"] == "mac-mail.sh"
        assert got["hosts"] is None and got["log_dir"] is None
        assert got["no_probe"] is False

    def test_hosts_log_dir_and_probe_off(self, monkeypatch):
        got = self._call(
            monkeypatch,
            {
                "hosts": ["imap.example.com:993", "smtp.example.com"],
                "log_dir": "/tmp/mail-logs",
                "probe": False,
            },
        )
        assert got["hosts"] == "imap.example.com:993,smtp.example.com"
        assert got["log_dir"] == "/tmp/mail-logs"
        assert got["no_probe"] is True

    def test_flag_like_host_is_refused(self, monkeypatch):
        import pytest

        with pytest.raises(Exception, match="Invalid host"):
            self._call(monkeypatch, {"hosts": ["-oProxyCommand=id"]})
