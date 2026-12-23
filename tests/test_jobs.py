import asyncio
from contextlib import asynccontextmanager
from contextvars import ContextVar
from types import SimpleNamespace

import dspy
import pytest
from dspy.utils import DummyLM
from pydantic import ValidationError
from test_bulk_workflow import CATALOG, PROPOSAL, Session, symbol

from oghidra_workflows import jobs as jobs_module
from oghidra_workflows import server
from oghidra_workflows.config import AppConfig
from oghidra_workflows.jobs import BulkJobArguments, RenameJobs
from oghidra_workflows.workflow import BulkRenameResult


def result():
    return BulkRenameResult(
        status="previewed", binary_name="fixture", items=[], counts={}
    )


async def test_start_returns_without_waiting_for_worker_and_deduplicates():
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def runner(job):
        calls.append(job.job_id)
        entered.set()
        await release.wait()
        return result()

    jobs = RenameJobs(runner)
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    assert not entered.is_set()
    assert jobs.start(owner, "request", BulkJobArguments()).job_id == started.job_id
    with pytest.raises(ValueError, match="different arguments"):
        jobs.start(owner, "request", BulkJobArguments(limit=2))
    with pytest.raises(ValueError, match="busy"):
        jobs.start(owner, "another", BulkJobArguments())
    await entered.wait()
    status = await jobs.status(owner, started.job_id, 0)
    assert status.state == "running" and not status.result_available
    assert "result" not in status.model_dump() and "proposal" not in status.model_dump()
    release.set()
    status = await jobs.status(owner, started.job_id, 1)
    assert status.state == "completed" and status.result_available
    assert jobs.result(owner, started.job_id).result == result()
    copy = jobs.result(owner, started.job_id).result
    copy.detail = "modified by client"
    assert jobs.result(owner, started.job_id).result == result()
    assert calls == [started.job_id]
    await jobs.close()


async def test_other_session_cannot_read_or_cancel_a_job():
    async def runner(job):
        return result()

    jobs = RenameJobs(runner)
    owner = object()
    job = jobs.start(owner, "request", BulkJobArguments())
    for job_id in (job.job_id, "unknown"):
        with pytest.raises(ValueError, match="Unknown rename job"):
            await jobs.status(object(), job_id, 0)
        with pytest.raises(ValueError, match="Unknown rename job"):
            jobs.result(object(), job_id)
        with pytest.raises(ValueError, match="Unknown rename job"):
            jobs.cancel(object(), job_id)
    await jobs.close()


async def test_cancelling_status_wait_does_not_cancel_job():
    entered, release = asyncio.Event(), asyncio.Event()

    async def runner(job):
        entered.set()
        await release.wait()
        return result()

    jobs = RenameJobs(runner)
    owner = object()
    job = jobs.start(owner, "request", BulkJobArguments())
    await entered.wait()
    poll = asyncio.create_task(jobs.status(owner, job.job_id, 15))
    await asyncio.sleep(0)
    poll.cancel()
    with pytest.raises(asyncio.CancelledError):
        await poll
    assert (await jobs.status(owner, job.job_id, 0)).state == "running"
    release.set()
    assert (await jobs.status(owner, job.job_id, 1)).state == "completed"
    await jobs.close()


async def test_cancel_before_worker_starts_and_shutdown_rejects_new_jobs():
    async def runner(job):
        pytest.fail("cancelled queued job must not execute")

    jobs = RenameJobs(runner)
    owner = object()
    job = jobs.start(owner, "request", BulkJobArguments())
    assert jobs.cancel(owner, job.job_id).state == "cancelling"
    status = await jobs.status(owner, job.job_id, 1)
    assert status.state == "cancelled" and not status.result_available
    assert jobs.cancel(owner, job.job_id).state == "cancelled"
    await jobs.close()
    with pytest.raises(ValueError, match="stopping"):
        jobs.start(owner, "new", BulkJobArguments())


async def test_cancel_during_cleanup_retains_result_until_worker_finishes():
    entered, cleanup, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def runner(job):
        job.run.result = result()
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleanup.set()
            await release.wait()

    jobs = RenameJobs(runner)
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    await entered.wait()
    assert jobs.cancel(owner, started.job_id).state == "cancelling"
    await cleanup.wait()
    assert (await jobs.status(owner, started.job_id, 0)).state == "cancelling"
    assert jobs.cancel(owner, started.job_id).state == "cancelling"
    release.set()
    status = await jobs.status(owner, started.job_id, 1)
    assert status.state == "cancelled" and status.result_available
    assert jobs.result(owner, started.job_id).result.status == "aborted"
    await jobs.close()


async def test_unrequested_worker_cancellation_is_a_failure():
    async def runner(job):
        raise asyncio.CancelledError()

    jobs = RenameJobs(runner)
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    status = await jobs.status(owner, started.job_id, 1)
    assert status.state == "failed" and status.error
    await jobs.close()


async def test_worker_does_not_inherit_initiating_request_context():
    request = ContextVar("fixture_request", default=None)
    token = request.set("initiating MCP request")

    async def runner(job):
        assert request.get() is None
        return result()

    try:
        jobs = RenameJobs(runner)
        owner = object()
        started = jobs.start(owner, "request", BulkJobArguments())
        assert (await jobs.status(owner, started.job_id, 1)).state == "completed"
        await jobs.close()
    finally:
        request.reset(token)


async def test_retention_capacity_and_retry_key_expiry():
    async def runner(job):
        return result()

    jobs = RenameJobs(runner)
    owner = object()
    ids = []
    for index in range(21):
        started = jobs.start(owner, str(index), BulkJobArguments())
        ids.append(started.job_id)
        await jobs.status(owner, started.job_id, 1)
    assert len(jobs.jobs) == 20
    with pytest.raises(ValueError, match="Unknown"):
        jobs.result(owner, ids[0])
    jobs.jobs[ids[1]].finished_at -= jobs_module.RETENTION_SEC
    restarted = jobs.start(owner, "1", BulkJobArguments())
    assert restarted.job_id != ids[1]
    await jobs.close()


@pytest.mark.parametrize("wait", [True, -1, 21, float("inf"), float("nan"), "15"])
async def test_status_rejects_invalid_wait(wait):
    jobs = RenameJobs(None)
    with pytest.raises(ValueError, match="finite number"):
        await jobs.status(object(), "unknown", wait)


@pytest.mark.parametrize("key", ["", "x" * 129, None])
async def test_start_rejects_invalid_request_key(key):
    jobs = RenameJobs(None)
    with pytest.raises(ValueError, match="request_key"):
        jobs.start(object(), key, BulkJobArguments())


@pytest.mark.parametrize(
    "arguments",
    [{"limit": 0}, {"limit": 26}, {"apply": "true"}, {"cursor": "x" * 4097}],
)
def test_start_arguments_are_bounded_and_strict(arguments):
    with pytest.raises(ValidationError):
        BulkJobArguments(**arguments)


def workflow_jobs(monkeypatch, session, program, *, cleanup=None, budget=1):
    @asynccontextmanager
    async def connect(servers, **kwargs):
        try:
            yield {"ghidra": session}, {"ghidra": CATALOG}, []
        finally:
            if cleanup:
                await cleanup()

    monkeypatch.setattr(server, "connect", connect)
    monkeypatch.setattr(server, "RenameProgram", lambda *args, **kwargs: program)
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {"ghidra": {"transport": "stdio", "command": "fixture"}},
            "bulk_rename_timeout_sec": budget,
        }
    )
    lock = asyncio.Lock()

    async def runner(job):
        return await server._run_bulk(
            config,
            DummyLM([]),
            lock,
            job.arguments,
            job.job_id,
            progress_callback=job.report_progress,
            run=job.run,
        )

    return RenameJobs(runner, budget), lock


async def test_cancel_analysis_retains_partial_results_and_drains_workers(monkeypatch):
    entered, drained = asyncio.Event(), asyncio.Event()

    class Program:
        async def acall(self, **kwargs):
            if kwargs["address"] == "00000002":
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    drained.set()
            return SimpleNamespace(proposal=PROPOSAL)

    session = Session([symbol("00000001", "FUN_1"), symbol("00000002", "FUN_2")])
    jobs, lock = workflow_jobs(monkeypatch, session, Program())
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments(apply=True))
    await entered.wait()
    live = await jobs.status(owner, started.job_id, 0)
    assert live.selected_count == 2 and live.analyzed_count == 1
    assert live.processed_count == 0 and live.last_progress_at
    jobs.cancel(owner, started.job_id)
    status = await jobs.status(owner, started.job_id, 1)
    retained = jobs.result(owner, started.job_id).result
    assert status.state == "cancelled"
    assert [item.status for item in retained.items] == ["proposed", "failed"]
    assert "cancellation" in retained.items[1].detail
    assert retained.next_cursor is None
    assert drained.is_set() and not lock.locked()
    assert not any(name == "rename_function" for name, _ in session.calls)
    await jobs.close()


async def test_shutdown_preserves_verified_and_uncertain_writes(monkeypatch):
    issued = asyncio.Event()

    class SlowWrite(Session):
        async def call_tool(self, name, arguments):
            response = await super().call_tool(name, arguments)
            if name == "rename_function" and arguments["name_or_address"] == "00000002":
                issued.set()
                await asyncio.Event().wait()
            return response

    class Program:
        async def acall(self, **kwargs):
            return SimpleNamespace(proposal=PROPOSAL)

    session = SlowWrite([symbol(f"{i:08}", f"FUN_{i}") for i in range(1, 4)])
    jobs, lock = workflow_jobs(monkeypatch, session, Program())
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments(apply=True))
    await issued.wait()
    await jobs.close()
    assert (await jobs.status(owner, started.job_id, 0)).state == "cancelled"
    retained = jobs.result(owner, started.job_id).result
    assert [item.status for item in retained.items] == [
        "renamed",
        "verification_failed",
        "proposed",
    ]
    assert "uncertain" in retained.items[1].detail
    assert retained.next_cursor is None and not lock.locked()
    assert sum(name == "rename_function" for name, _ in session.calls) == 2


async def test_acceptance_deadline_includes_wait_for_shared_lock(monkeypatch):
    jobs, lock = workflow_jobs(monkeypatch, Session([]), None, budget=0.02)
    await lock.acquire()
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    status = await jobs.status(owner, started.job_id, 1)
    assert status.state == "timed_out" and not status.result_available
    assert "waiting for workflow lock" in status.error
    assert lock.locked()  # This job never acquired someone else's lock.
    lock.release()
    await jobs.close()


async def test_timeout_during_discovery_keeps_selection_unknown(monkeypatch):
    class SlowDiscovery(Session):
        async def call_tool(self, name, arguments):
            if name == "search_symbols_by_name":
                await asyncio.Event().wait()
            return await super().call_tool(name, arguments)

    jobs, _ = workflow_jobs(monkeypatch, SlowDiscovery([]), None, budget=0.02)
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    status = await jobs.status(owner, started.job_id, 1)
    assert status.state == "timed_out" and status.result_available
    assert status.selected_count is None
    await jobs.close()


async def test_timeout_retains_analysis_and_wins_over_later_cleanup_cancel(monkeypatch):
    cleaning, release = asyncio.Event(), asyncio.Event()

    class Program:
        async def acall(self, **kwargs):
            if kwargs["address"] == "00000002":
                await asyncio.Event().wait()
            return SimpleNamespace(proposal=PROPOSAL)

    async def cleanup():
        cleaning.set()
        await release.wait()

    session = Session([symbol("00000001", "FUN_1"), symbol("00000002", "FUN_2")])
    jobs, lock = workflow_jobs(
        monkeypatch, session, Program(), cleanup=cleanup, budget=0.05
    )
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    await cleaning.wait()
    jobs.cancel(owner, started.job_id)
    release.set()
    status = await jobs.status(owner, started.job_id, 1)
    assert status.state == "timed_out" and status.result_available
    retained = jobs.result(owner, started.job_id).result
    assert [item.status for item in retained.items] == ["proposed", "failed"]
    assert "timeout" in retained.items[1].detail
    assert not lock.locked()
    await jobs.close()


async def test_workflow_cancellation_keeps_cancelling_state_through_cleanup(
    monkeypatch,
):
    entered, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    class Program:
        async def acall(self, **kwargs):
            entered.set()
            await asyncio.Event().wait()

    async def cleanup():
        cleaning.set()
        await release.wait()

    jobs, lock = workflow_jobs(
        monkeypatch, Session([symbol("00000001", "FUN_1")]), Program(), cleanup=cleanup
    )
    owner = object()
    started = jobs.start(owner, "request", BulkJobArguments())
    await entered.wait()
    jobs.cancel(owner, started.job_id)
    await cleaning.wait()
    assert (await jobs.status(owner, started.job_id, 0)).state == "cancelling"
    assert lock.locked()
    release.set()
    assert (await jobs.status(owner, started.job_id, 1)).state == "cancelled"
    assert not lock.locked()
    await jobs.close()


async def test_tool_contract_injects_session_and_keeps_poll_responses_small(
    monkeypatch,
):
    monkeypatch.setattr(dspy, "LM", lambda **kwargs: DummyLM([]))
    entered, release = asyncio.Event(), asyncio.Event()

    async def run_bulk(*args, **kwargs):
        entered.set()
        await release.wait()
        return result()

    monkeypatch.setattr(server, "_run_bulk", run_bulk)
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {"ghidra": {"transport": "stdio", "command": "fixture"}},
        }
    )
    tools = server.build_server(config)._tool_manager._tools
    for name in (
        "start_bulk_rename",
        "get_rename_job_status",
        "get_rename_job_result",
        "cancel_rename_job",
    ):
        assert "ctx" not in tools[name].parameters["properties"]
    assert (
        tools["get_rename_job_status"].parameters["properties"]["wait_sec"]["default"]
        == 15
    )
    ctx = SimpleNamespace(session=object())
    started = await tools["start_bulk_rename"].fn(
        ctx=ctx, request_key="request", apply=False, limit=5, cursor=None
    )
    await entered.wait()
    with pytest.raises(ValueError, match="Unknown"):
        await tools["get_rename_job_result"].fn(
            ctx=SimpleNamespace(session=object()), job_id=started.job_id
        )
    release.set()
    status = await tools["get_rename_job_status"].fn(
        ctx=ctx, job_id=started.job_id, wait_sec=1
    )
    assert status.state == "completed"
    assert (
        await tools["get_rename_job_result"].fn(ctx=ctx, job_id=started.job_id)
    ).result == result()
