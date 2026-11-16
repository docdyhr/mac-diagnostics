"""Interface tests for the MCP server: tools, annotations, prompts, guard."""

import asyncio

from fastmcp import Client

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
}


def run(coro_factory):
    """Run an async test body against an in-process client."""

    async def _main():
        async with Client(mcp) as client:
            return await coro_factory(client)

    return asyncio.run(_main())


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
    } <= run(body)


def test_prompt_renders_workflow():
    async def body(client):
        return await client.get_prompt("diagnose_slow_mac")

    result = run(body)
    text = result.messages[0].content.text
    assert "quick_health_check" in text
    assert "findings" in text
