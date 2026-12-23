import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import dspy
import pytest
from dspy.utils import DummyLM
from test_bulk_workflow import CATALOG, PROPOSAL, Session, symbol

from oghidra_workflows import server
from oghidra_workflows.config import AppConfig


def build_tool(
    monkeypatch,
    session,
    program,
    *,
    cleanup=None,
    budget=0.05,
    vault=None,
    single=False,
):
    @asynccontextmanager
    async def connect(servers, **kwargs):
        try:
            yield {"ghidra": session, "obsidian": vault}, {"ghidra": CATALOG}, []
        finally:
            if cleanup:
                await cleanup()

    monkeypatch.setattr(server, "connect", connect)
    monkeypatch.setattr(server, "RenameProgram", lambda *args, **kwargs: program)
    monkeypatch.setattr(dspy, "LM", lambda **kwargs: DummyLM([]))
    data = {
        "lm": {"model": "fixture"},
        "mcp_servers": {"ghidra": {"transport": "stdio", "command": "fixture"}},
        "rename_timeout_sec": budget,
        "bulk_rename_timeout_sec": budget,
    }
    if vault:
        data["mcp_servers"]["obsidian"] = {
            "transport": "streamable-http",
            "url": "http://localhost/mcp",
            "vault_path": "/vault",
        }
    config = AppConfig.model_validate(data)
    return server.build_server(config)._tool_manager._tools[
        "rename_current_function" if single else "rename_all_functions"
    ]


async def test_deadline_retains_proposals_and_drains_interrupted_analysis(monkeypatch):
    drained = asyncio.Event()

    class Program:
        async def acall(self, **kwargs):
            if kwargs["address"] == "00000002":
                try:
                    await asyncio.Event().wait()
                finally:
                    drained.set()
            return SimpleNamespace(proposal=PROPOSAL)

    session = Session([symbol("00000001", "FUN_1"), symbol("00000002", "FUN_2")])
    tool = build_tool(monkeypatch, session, Program())
    result = await tool.run({"apply": True})
    assert result.status == "aborted"
    assert [item.status for item in result.items] == ["proposed", "failed"]
    assert result.items[0].proposal is not None
    assert "incomplete" in result.items[1].detail.lower()
    assert "analysis" in result.detail and "request_id=" in result.detail
    assert result.next_cursor is None
    assert drained.is_set()
    assert not any(name == "rename_function" for name, _ in session.calls)


async def test_deadline_retains_verified_rename_and_marks_inflight_write_uncertain(
    monkeypatch,
):
    class SlowWrite(Session):
        async def call_tool(self, name, arguments):
            if name == "rename_function" and arguments["name_or_address"] == "00000002":
                await super().call_tool(name, arguments)
                await asyncio.Event().wait()
            return await super().call_tool(name, arguments)

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    session = SlowWrite([symbol("00000001", "FUN_1"), symbol("00000002", "FUN_2")])
    result = await build_tool(monkeypatch, session, Program()).run({"apply": True})
    assert [item.status for item in result.items] == ["renamed", "verification_failed"]
    assert "uncertain" in result.items[1].detail.lower()
    assert result.next_cursor is None
    assert result.counts == {"renamed": 1, "verification_failed": 1}


async def test_cleanup_failure_does_not_hide_completed_result(monkeypatch):
    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    async def cleanup():
        raise RuntimeError("fixture cleanup failure")

    session = Session([symbol("00000001", "FUN_1")])
    result = await build_tool(monkeypatch, session, Program(), cleanup=cleanup).run({})
    assert result.status == "previewed"
    assert result.items[0].status == "proposed"


async def test_external_cancellation_is_not_reported_as_timeout(monkeypatch):
    started = asyncio.Event()

    class Program:
        async def acall(self, **kwargs):
            started.set()
            await asyncio.Event().wait()

    tool = build_tool(monkeypatch, Session([symbol("00000001", "FUN_1")]), Program())
    task = asyncio.create_task(tool.run({}))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_deadline_releases_lock_for_next_call(monkeypatch):
    started = asyncio.Event()

    class Program:
        async def acall(self, **kwargs):
            started.set()
            await asyncio.Event().wait()

    tool = build_tool(
        monkeypatch, Session([symbol("00000001", "FUN_1")]), Program(), budget=0.15
    )
    first = asyncio.create_task(tool.run({}))
    await started.wait()
    assert (await first).status == "aborted"
    # The next call enters analysis, proving expiry did not leak the workflow lock.
    assert (await tool.run({})).status == "aborted"


async def test_deadline_expires_while_waiting_for_lock_without_connecting(monkeypatch):
    lock = asyncio.Lock()
    await lock.acquire()
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {"ghidra": {"transport": "stdio", "command": "fixture"}},
            "bulk_rename_timeout_sec": 0.01,
        }
    )

    def connect(*args, **kwargs):
        pytest.fail("must not connect while workflow access is locked")

    monkeypatch.setattr(server, "connect", connect)
    with pytest.raises(TimeoutError, match="waiting for workflow lock"):
        async with server._workflow_execution(config, lock, "fixture", bulk=True):
            pytest.fail("must not start work")
    assert lock.locked()
    lock.release()


async def test_deadline_during_setup_reports_error_and_does_not_leak_lock(monkeypatch):
    lock = asyncio.Lock()
    closed = asyncio.Event()

    @asynccontextmanager
    async def connect(*args, **kwargs):
        try:
            await asyncio.Event().wait()
            yield
        finally:
            closed.set()

    monkeypatch.setattr(server, "connect", connect)
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {"ghidra": {"transport": "stdio", "command": "fixture"}},
            "bulk_rename_timeout_sec": 0.01,
        }
    )
    with pytest.raises(TimeoutError, match="MCP setup"):
        async with server._workflow_execution(config, lock, "fixture", bulk=True):
            pytest.fail("setup never completed")
    assert closed.is_set() and not lock.locked()


async def test_timeout_before_program_identity_is_a_tool_error(monkeypatch):
    class Session:
        async def call_tool(self, *args):
            await asyncio.Event().wait()

    tool = build_tool(monkeypatch, Session(), object())
    with pytest.raises(Exception, match="Timed out.*discovery.*request_id="):
        await tool.run({})


@pytest.mark.parametrize("stage", ["preparation", "rename verification"])
async def test_timeout_reports_interrupted_stage(monkeypatch, stage):
    class Slow(Session):
        async def call_tool(self, name, arguments):
            if (stage == "preparation" and name == "decompile_function") or (
                stage == "rename verification"
                and name == "search_symbols_by_name"
                and arguments["query"] == "^incrementValue$"
            ):
                await asyncio.Event().wait()
            return await super().call_tool(name, arguments)

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    result = await build_tool(
        monkeypatch, Slow([symbol("00000001", "FUN_1")]), Program()
    ).run({"apply": True})
    assert stage in result.detail
    assert result.items[0].status == (
        "failed" if stage == "preparation" else "verification_failed"
    )


@pytest.mark.parametrize("have_proposal", [False, True])
async def test_single_deadline_returns_only_available_result(
    monkeypatch, have_proposal
):
    from test_workflow import Session

    class Slow(Session):
        async def call_tool(self, name, arguments):
            if name == "rename_function":
                await asyncio.Event().wait()
            return await super().call_tool(name, arguments)

    class Program:
        async def acall(self, **kwargs):
            if not have_proposal:
                await asyncio.Event().wait()
            return SimpleNamespace(proposal=PROPOSAL)

    tool = build_tool(monkeypatch, Slow(), Program(), single=True)
    if not have_proposal:
        with pytest.raises(Exception, match="Timed out.*analysis"):
            await tool.run({})
    else:
        result = await tool.run({})
        assert result.status == "verification_failed"
        assert "uncertain" in result.detail.lower()
        assert result.proposal.suggested_name == "incrementValue"


async def test_note_timeout_keeps_verified_rename_and_starts_no_later_writes(
    monkeypatch,
):
    from test_obsidian_notes import reply

    from oghidra_workflows import workflow

    class Vault:
        async def call_tool(self, name, arguments):
            if name == "vault_read":
                return reply("file not found", error=True)
            return reply("[]")

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    async def slow_note(*args, **kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(workflow, "_write_analysis_note", slow_note)
    session = Session([symbol("00000001", "FUN_1"), symbol("00000002", "FUN_2")])
    result = await build_tool(monkeypatch, session, Program(), vault=Vault()).run(
        {"apply": True}
    )
    assert [item.status for item in result.items] == ["renamed", "proposed"]
    assert result.items[0].note_status == "failed"
    assert "uncertain" in result.items[0].note_detail
    assert result.items[1].note_status == "not_attempted"
    assert result.next_cursor is not None
    assert sum(name == "rename_function" for name, _ in session.calls) == 1


async def test_note_write_checks_expiry_even_if_previous_await_did_not_yield(
    monkeypatch,
):
    from oghidra_workflows import workflow

    run = workflow.WorkflowRun(deadline=asyncio.get_running_loop().time() - 1)

    class Vault:
        async def call_tool(self, *args, **kwargs):
            pytest.fail("expired workflow must not start a vault operation")

    session = workflow._DeadlineNoteSession(Vault(), run)
    with pytest.raises(workflow.WorkflowDeadlineExceeded):
        await session.call_tool(
            "vault_write", {"path": "fixture", "content": "fixture"}
        )


async def test_single_note_timeout_preserves_verified_rename(monkeypatch):
    from test_obsidian_notes import StatusVault
    from test_workflow import Session

    from oghidra_workflows import workflow

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    async def slow_note(*args, **kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(workflow, "_write_analysis_note", slow_note)
    tool = build_tool(
        monkeypatch, Session(), Program(), single=True, vault=StatusVault()
    )
    result = await tool.run({})
    assert result.status == "renamed"
    assert "notes" in result.detail and "uncertain" in result.detail


async def test_later_timeout_preserves_previous_note_failure_detail(monkeypatch):
    from test_obsidian_notes import StatusVault

    from oghidra_workflows import workflow

    class SlowWrite(Session):
        async def call_tool(self, name, arguments):
            if name == "rename_function" and arguments["name_or_address"] == "00000002":
                await asyncio.Event().wait()
            return await super().call_tool(name, arguments)

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    async def failed_note(*args, **kwargs):
        raise RuntimeError("fixture vault denied access")

    monkeypatch.setattr(workflow, "_write_analysis_note", failed_note)
    session = SlowWrite([symbol("00000001", "FUN_1"), symbol("00000002", "FUN_2")])
    result = await build_tool(monkeypatch, session, Program(), vault=StatusVault()).run(
        {"apply": True}
    )
    assert result.items[0].note_status == "failed"
    assert "fixture vault denied access" in result.items[0].note_detail
