import asyncio
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from mcp.types import CallToolResult, TextContent, Tool

from oghidra_workflows import connections
from oghidra_workflows.config import AppConfig


@pytest.fixture
def evidence_peer(monkeypatch):
    """Expose synthetic Obsidian MCP envelopes through the real DSPy conversion."""

    class Session:
        def __init__(self, *args):
            self.calls = []
            self.responses = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def initialize(self):
            return SimpleNamespace(
                serverInfo=SimpleNamespace(name="fixture", version="1"),
                protocolVersion="fixture",
            )

        async def list_tools(self, params=None):
            return SimpleNamespace(
                tools=[
                    Tool(
                        name="vault_read",
                        inputSchema={
                            "type": "object",
                            "properties": {"path": {"type": "string"}},
                        },
                    ),
                    Tool(
                        name="search_simple",
                        inputSchema={
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                        },
                    ),
                ],
                nextCursor=None,
            )

        async def call_tool(self, name, arguments=None, **kwargs):
            self.calls.append((name, arguments))
            value = arguments["path"] if name == "vault_read" else arguments["query"]
            response = self.responses[(name, value)]
            if isinstance(response, asyncio.Event):
                await response.wait()
            return response

    @asynccontextmanager
    async def transport(*args, **kwargs):
        yield object(), object()

    monkeypatch.setattr(connections, "ClientSession", Session)
    monkeypatch.setattr(connections, "stdio_client", transport)
    return AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {"transport": "stdio", "command": "fixture"},
                "obsidian": {
                    "transport": "stdio",
                    "command": "fixture",
                    "evidence_tools": ["vault_read", "search_simple"],
                },
            },
        }
    ).mcp_servers


def envelope(data, structured=False):
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(data))],
        structuredContent=data if structured else None,
    )


@pytest.mark.parametrize("structured", [False, True])
async def test_obsidian_evidence_filters_notes_without_changing_direct_reads(
    evidence_peer, structured
):
    note = "## Behavior Analysis\nUseful.\n## Workflow Status\nSecret diagnostic.\n## Human Notes\nKeep.\n"
    response = envelope({"content": note}, structured)
    async with connections.connect(evidence_peer) as (sessions, _, tools):
        session = sessions["obsidian"]
        session.responses[("vault_read", "functions/a.md")] = response
        tool = next(tool for tool in tools if tool.name == "obsidian__vault_read")
        result = await tool.acall(path="functions/a.md")
        assert "Useful." in result and "Keep." in result
        assert "Secret diagnostic" not in result and "Workflow Status" not in result
        assert (
            await session.call_tool("vault_read", {"path": "functions/a.md"})
            is response
        )
        assert "Secret diagnostic" in response.content[0].text


@pytest.mark.parametrize("structured", [False, True])
async def test_obsidian_search_rebuilds_snippets_and_drops_status_only_hits(
    evidence_peer, structured
):
    hits = {
        "result": [
            {
                "filename": "functions/a.md",
                "matches": [{"context": "needle diagnostic without heading"}],
            },
            {
                "filename": "functions/b.md",
                "matches": [{"context": "needle diagnostic without heading"}],
            },
        ]
    }
    async with connections.connect(evidence_peer) as (sessions, _, tools):
        session = sessions["obsidian"]
        session.responses[("search_simple", "needle")] = envelope(hits, structured)
        session.responses[("vault_read", "functions/a.md")] = envelope(
            {
                "content": "## Behavior Analysis\nNeedle useful evidence.\n## Workflow Status\nneedle diagnostic\n"
            },
            structured,
        )
        session.responses[("vault_read", "functions/b.md")] = envelope(
            {"content": "## Workflow Status\nneedle diagnostic\n"}, structured
        )
        tool = next(tool for tool in tools if tool.name == "obsidian__search_simple")
        result = await tool.acall(query="needle")
        assert "a.md" in result and "Needle useful evidence." in result
        assert "b.md" not in result and "diagnostic" not in result
        assert (
            hits["result"][0]["matches"][0]["context"]
            == "needle diagnostic without heading"
        )


async def test_obsidian_evidence_preserves_errors_and_cancellation(evidence_peer):
    async with connections.connect(evidence_peer) as (sessions, _, tools):
        session = sessions["obsidian"]
        session.responses[("vault_read", "missing.md")] = CallToolResult(
            content=[TextContent(type="text", text="file not found")],
            isError=True,
        )
        read = next(tool for tool in tools if tool.name == "obsidian__vault_read")
        with pytest.raises(RuntimeError, match="file not found"):
            await read.acall(path="missing.md")
        session.responses[("search_simple", "needle")] = envelope(
            [{"filename": "functions/a.md"}]
        )
        session.responses[("vault_read", "functions/a.md")] = asyncio.Event()
        search = next(tool for tool in tools if tool.name == "obsidian__search_simple")
        task = asyncio.create_task(search.acall(query="needle"))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.parametrize("raw", ["plain", "contradictory"])
async def test_obsidian_read_uses_complete_note_and_replaces_all_text(
    evidence_peer, raw
):
    note = "## Behavior Analysis\nUseful.\n## Workflow Status\nDiagnostic.\n"
    response = CallToolResult(content=[TextContent(type="text", text=note)])
    if raw == "contradictory":
        response.structuredContent = {"content": note}
        response.content = [TextContent(type="text", text="Unheaded diagnostic")]
    async with connections.connect(evidence_peer) as (sessions, _, tools):
        sessions["obsidian"].responses[("vault_read", "a.md")] = response
        read = next(tool for tool in tools if tool.name == "obsidian__vault_read")
        result = await read.acall(path="a.md")
        assert "Useful." in result and "diagnostic" not in result.lower()


@pytest.mark.parametrize("path", ["../outside.md", "/outside.md", "C:\\outside.md"])
async def test_obsidian_search_rejects_unsafe_followup_reads(evidence_peer, path):
    async with connections.connect(evidence_peer) as (sessions, _, tools):
        session = sessions["obsidian"]
        session.responses[("search_simple", "needle")] = envelope([{"filename": path}])
        search = next(tool for tool in tools if tool.name == "obsidian__search_simple")
        with pytest.raises(ValueError, match="filename"):
            await search.acall(query="needle")
        assert session.calls == [("search_simple", {"query": "needle"})]


async def test_obsidian_search_rejects_unfilterable_notes_and_does_not_reset_deadline(
    evidence_peer,
):
    from oghidra_workflows.workflow import (
        WorkflowDeadlineExceeded,
        WorkflowRun,
        workflow_run,
    )

    async with connections.connect(evidence_peer) as (sessions, _, tools):
        session = sessions["obsidian"]
        session.responses[("search_simple", "needle")] = envelope(
            [{"filename": "a.md"}]
        )
        session.responses[("vault_read", "a.md")] = envelope(
            {"snippet": "needle diagnostic"}
        )
        search = next(tool for tool in tools if tool.name == "obsidian__search_simple")
        with pytest.raises(TypeError, match="format"):
            await search.acall(query="needle")
        run = WorkflowRun(deadline=asyncio.get_running_loop().time() - 1)
        token = workflow_run.set(run)
        calls = list(session.calls)
        try:
            with pytest.raises(WorkflowDeadlineExceeded):
                await search.acall(query="needle")
            assert session.calls == calls
        finally:
            workflow_run.reset(token)


async def test_direct_and_evidence_calls_share_ghidra_serialization(monkeypatch):
    entered = asyncio.Event()
    release = asyncio.Event()
    active = 0
    peak = 0

    class Session:
        def __init__(self, *args):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            assert active == 0

        async def initialize(self):
            return SimpleNamespace(
                serverInfo=SimpleNamespace(name="fixture", version="1"),
                protocolVersion="fixture",
            )

        async def list_tools(self, params=None):
            return SimpleNamespace(
                tools=[
                    Tool(
                        name="evidence",
                        inputSchema={"type": "object", "properties": {}},
                    )
                ],
                nextCursor=None,
            )

        async def call_tool(self, name, arguments=None, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            entered.set()
            try:
                await release.wait()
                return CallToolResult(content=[], structuredContent={"ok": True})
            finally:
                active -= 1

    @asynccontextmanager
    async def transport(*args, **kwargs):
        yield object(), object()

    monkeypatch.setattr(connections, "ClientSession", Session)
    monkeypatch.setattr(connections, "stdio_client", transport)
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {
                    "transport": "stdio",
                    "command": "fixture",
                    "evidence_tools": ["evidence"],
                }
            },
        }
    )
    async with connections.connect(config.mcp_servers, serialize_ghidra=True) as (
        sessions,
        _,
        tools,
    ):
        direct = asyncio.create_task(sessions["ghidra"].call_tool("direct", {}))
        await asyncio.wait_for(entered.wait(), 2)
        evidence = asyncio.create_task(tools[0].acall())
        await asyncio.sleep(0)
        assert active == 1
        release.set()
        await asyncio.gather(direct, evidence)
        assert peak == 1


async def test_cancelled_serialized_call_releases_lock():
    entered = asyncio.Event()

    class Session:
        async def call_tool(self, name, arguments=None, **kwargs):
            if name == "blocked":
                entered.set()
                await asyncio.Event().wait()
            return CallToolResult(content=[])

    session = connections.SerializedSession(Session())
    task = asyncio.create_task(session.call_tool("blocked"))
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wait_for(session.call_tool("next"), 2)
