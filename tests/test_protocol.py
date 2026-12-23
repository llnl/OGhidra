import asyncio
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import dspy
import pytest
from dspy.utils import DummyLM
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from oghidra_workflows import connections, server
from oghidra_workflows.config import AppConfig
from oghidra_workflows.workflow import GatherEvidence, rename_all


@pytest.mark.parametrize(
    "workers,limit", [(2, 5), (4, 5), (5, 5), (6, 6), (25, 5), (25, 25)]
)
async def test_bulk_server_creates_independent_compiled_predictors(
    monkeypatch, workers, limit
):
    constructed = []
    loaded = []
    evidence_tools = [object()]

    class Program:
        def __init__(self, tools, max_iters):
            assert tools is evidence_tools
            assert max_iters == 6
            constructed.append(self)
            self.analyze = SimpleNamespace(
                load=lambda path: loaded.append((self, path))
            )

    @asynccontextmanager
    async def fake_connect(servers, *, serialize_ghidra):
        assert serialize_ghidra is True
        yield {"ghidra": object()}, {"ghidra": {}}, evidence_tools

    async def fake_rename_all(session, catalog, program, **kwargs):
        assert program is constructed[0]
        assert kwargs["analysis_programs"] == constructed
        assert len({id(worker) for worker in constructed}) == min(workers, limit)
        return SimpleNamespace(status="previewed", detail="", counts={})

    monkeypatch.setattr(server, "RenameProgram", Program)
    monkeypatch.setattr(server, "connect", fake_connect)
    monkeypatch.setattr(server, "rename_all", fake_rename_all)
    monkeypatch.setattr(dspy, "LM", lambda **kwargs: DummyLM([]))
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {"ghidra": {"transport": "stdio", "command": "fixture"}},
            "bulk_analysis_concurrency": workers,
            "compiled_predictor": "fixture.json",
        }
    )
    tool = server.build_server(config)._tool_manager._tools["rename_all_functions"]
    await tool.run({"limit": limit})
    assert loaded == [(worker, "fixture.json") for worker in constructed]


async def test_bulk_mcp_contract_defaults_to_preview_and_exposes_cursor(monkeypatch):
    observed = []

    @asynccontextmanager
    async def fake_connect(servers, **kwargs):
        yield {"ghidra": object()}, {"ghidra": {}}, []

    async def fake_rename_all(
        session,
        catalog,
        program,
        apply,
        limit,
        cursor,
        obsidian_session,
        vault_path,
        analysis_programs,
        progress_callback,
    ):
        observed.append((apply, limit, cursor))
        return SimpleNamespace(
            status="previewed", detail="", counts={}, next_cursor="next"
        )

    monkeypatch.setattr(server, "connect", fake_connect)
    monkeypatch.setattr(server, "rename_all", fake_rename_all)
    monkeypatch.setattr(dspy, "LM", lambda **kwargs: DummyLM([]))
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {"transport": "stdio", "command": sys.executable}
            },
        }
    )
    tool = server.build_server(config)._tool_manager._tools["rename_all_functions"]

    await tool.run({})
    await tool.run({"apply": True, "limit": 2, "cursor": "previous"})

    properties = tool.parameters["properties"]
    assert properties["apply"]["default"] is False
    assert properties["limit"]["default"] == 5
    assert properties["limit"]["minimum"] == 1
    assert properties["limit"]["maximum"] == 25
    assert "ctx" not in properties
    assert "may take minutes" in tool.description
    assert observed == [(False, 5, None), (True, 2, "previous")]


@pytest.mark.parametrize("request_progress", [False, True])
async def test_bulk_progress_crosses_mcp_transport_only_when_requested(
    request_progress,
):
    events = []

    async def progress(progress, total, message):
        events.append((progress, total, message))

    params = StdioServerParameters(
        command=sys.executable,
        args=[str(Path(__file__).with_name("fixture_workflow_server.py"))],
    )
    async with (
        asyncio.timeout(30),
        stdio_client(params) as (read, write),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        response = await session.call_tool(
            "rename_all_functions",
            {"apply": False},
            progress_callback=progress if request_progress else None,
        )
        assert not response.isError
        assert response.structuredContent["status"] == "previewed"
    if request_progress:
        assert [event[0] for event in events] == list(range(7))
        assert events[0][1] is None
        assert events[-1] == (6, 6, "Batch finished: previewed")
        assert any("Analyzed 1 of 1" in event[2] for event in events)
    else:
        assert events == []


async def test_mcp_apply_contract_preserves_existing_defaults(monkeypatch):
    observed = []

    @asynccontextmanager
    async def fake_connect(servers):
        yield {"ghidra": object()}, {"ghidra": {}}, []

    async def fake_rename_current(
        session, catalog, program, apply, obsidian_session=None, vault_path=None
    ):
        observed.append(apply)
        return SimpleNamespace(status="renamed" if apply else "proposed", detail="")

    monkeypatch.setattr(server, "connect", fake_connect)
    monkeypatch.setattr(server, "rename_current", fake_rename_current)
    monkeypatch.setattr(dspy, "LM", lambda **kwargs: DummyLM([]))
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {"transport": "stdio", "command": sys.executable}
            },
        }
    )
    tool = server.build_server(config)._tool_manager._tools["rename_current_function"]

    await tool.run({})
    await tool.run({"apply": False})

    assert tool.parameters["properties"]["apply"]["default"] is True
    assert observed == [True, False]


async def test_bulk_job_tools_cross_real_mcp_transport_without_progress_token():
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(Path(__file__).with_name("fixture_workflow_server.py"))],
    )
    async with (
        asyncio.timeout(30),
        stdio_client(params) as (read, write),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        started = await session.call_tool(
            "start_bulk_rename", {"request_key": "preview-batch"}
        )
        assert not started.isError
        job_id = started.structuredContent["job_id"]
        duplicate = await session.call_tool(
            "start_bulk_rename", {"request_key": "preview-batch"}
        )
        assert not duplicate.isError and duplicate.structuredContent["job_id"] == job_id
        status = await session.call_tool("get_rename_job_status", {"job_id": job_id})
        assert not status.isError and status.structuredContent["state"] == "completed"
        assert status.structuredContent["processed_count"] == 1
        assert status.structuredContent["result_available"] is True
        assert (
            "items" not in status.structuredContent
            and "result" not in status.structuredContent
        )
        final = await session.call_tool("get_rename_job_result", {"job_id": job_id})
        assert not final.isError
        assert final.structuredContent["result"]["status"] == "previewed"
        assert final.structuredContent["result"]["items"][0]["status"] == "proposed"
        cancelled = await session.call_tool("cancel_rename_job", {"job_id": job_id})
        assert (
            not cancelled.isError
            and cancelled.structuredContent["state"] == "completed"
        )
        malformed = await session.call_tool(
            "get_rename_job_status", {"job_id": job_id, "wait_sec": 21}
        )
        assert malformed.isError


async def test_dspy_react_calls_native_mcp_tool():
    config = {
        "ghidra": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(Path(__file__).with_name("fake_ghidra.py"))],
            "evidence_tools": ["list_xrefs"],
        }
    }
    config = AppConfig.model_validate(
        {"lm": {"model": "fixture"}, "mcp_servers": config}
    )
    async with connections.connect(config.mcp_servers) as (_, _, tools):
        lm = DummyLM(
            [
                {
                    "next_thought": "Inspect callers",
                    "next_tool_name": "ghidra__list_xrefs",
                    "next_tool_args": {
                        "binary_name": "/app.exe",
                        "name_or_address": "00401008",
                    },
                },
                {
                    "next_thought": "Enough evidence",
                    "next_tool_name": "finish",
                    "next_tool_args": {},
                },
                {"reasoning": "No callers found", "evidence": "No callers"},
            ]
        )
        with dspy.context(lm=lm):
            result = await dspy.ReAct(GatherEvidence, tools=tools).acall(
                target="FUN_00401000 at 401000", decompiled_code="return x+1;"
            )
        assert "cross_references" in str(result.trajectory)
        assert result.evidence == "No callers"


async def test_bulk_rename_uses_native_mcp_function_search_and_write():
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": [str(Path(__file__).with_name("fake_ghidra.py"))],
                }
            },
        }
    )

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(
                proposal={
                    "suggested_name": "incrementValue",
                    "analysis": "Adds one.",
                    "behavior_summary": "Returns input plus one.",
                    "rationale": "Matches arithmetic.",
                }
            )

    async with connections.connect(config.mcp_servers) as (sessions, catalogs, _):
        result = await rename_all(
            sessions["ghidra"], catalogs["ghidra"], Program(), apply=True
        )
    assert result.status == "completed"
    assert [item.status for item in result.items] == ["renamed"]
    assert result.items[0].observed_name == "incrementValue"


async def test_optional_obsidian_taskgroup_failure_keeps_ghidra_session(monkeypatch):
    @asynccontextmanager
    async def ghidra_stream(*args, **kwargs):
        yield object(), object()

    @asynccontextmanager
    async def failed_obsidian(*args, **kwargs):
        raise ExceptionGroup(
            "unhandled errors in a TaskGroup", [ConnectionError("down")]
        )
        yield  # pragma: no cover

    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def initialize(self):
            return SimpleNamespace(
                serverInfo=SimpleNamespace(name="fixture", version="1"),
                protocolVersion="1",
            )

        async def list_tools(self, params=None):
            return SimpleNamespace(tools=[], nextCursor=None)

    monkeypatch.setattr(connections, "stdio_client", ghidra_stream)
    monkeypatch.setattr(connections, "streamablehttp_client", failed_obsidian)
    monkeypatch.setattr(connections, "ClientSession", lambda *args: Session())
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {"transport": "stdio", "command": sys.executable},
                "obsidian": {
                    "transport": "streamable-http",
                    "url": "http://127.0.0.1:1/mcp",
                },
            },
        }
    )

    async with connections.connect(config.mcp_servers) as (sessions, _, _):
        assert list(sessions) == ["ghidra"]

    with pytest.raises(ExceptionGroup):
        async with connections.connect({"ghidra": config.mcp_servers["obsidian"]}):
            pass


async def test_optional_connection_does_not_swallow_caller_timeout(monkeypatch):
    @asynccontextmanager
    async def ghidra_stream(*args, **kwargs):
        yield "ghidra", object()

    @asynccontextmanager
    async def obsidian_stream(*args, **kwargs):
        yield "obsidian", object()

    class Session:
        def __init__(self, peer):
            self.peer = peer

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def initialize(self):
            if self.peer == "obsidian":
                await asyncio.sleep(1)
            return SimpleNamespace(
                serverInfo=SimpleNamespace(name="fixture", version="1"),
                protocolVersion="1",
            )

        async def list_tools(self, params=None):
            return SimpleNamespace(tools=[], nextCursor=None)

    monkeypatch.setattr(connections, "stdio_client", ghidra_stream)
    monkeypatch.setattr(connections, "streamablehttp_client", obsidian_stream)
    monkeypatch.setattr(connections, "ClientSession", lambda read, write: Session(read))
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {"transport": "stdio", "command": sys.executable},
                "obsidian": {
                    "transport": "streamable-http",
                    "url": "http://127.0.0.1:1/mcp",
                },
            },
        }
    )

    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.01):
            async with connections.connect(config.mcp_servers):
                pass
