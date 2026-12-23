"""Session-owned, bounded in-memory jobs for the existing bulk rename workflow."""

import asyncio
import contextvars
import math
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from .diagnostics import log_context, logger, redact
from .states import AnalysisState, InterruptionReason, JobState, WorkflowPhase
from .workflow import BulkRenameResult, WorkflowRun

MAX_JOBS = 20
RETENTION_SEC = 30 * 60
TERMINAL_STATES = {
    JobState.COMPLETED,
    JobState.TIMED_OUT,
    JobState.CANCELLED,
    JobState.FAILED,
}


class BulkJobArguments(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    apply: bool = False
    limit: int = Field(default=5, ge=1, le=25)
    cursor: str | None = Field(default=None, max_length=4096)


class RenameJobStatus(BaseModel):
    job_id: str
    state: JobState
    phase: WorkflowPhase
    elapsed_sec: float
    selected_count: int | None
    analyzed_count: int
    processed_count: int
    counts: dict[str, int]
    last_progress_at: str | None
    message: str
    result_available: bool
    error: str = ""


class RenameJobResult(BaseModel):
    job_id: str
    state: JobState
    result: BulkRenameResult | None = None
    error: str = ""


@dataclass
class RenameJob:
    """Retain ownership, workflow state, and a final result independently of tool requests."""

    job_id: str
    owner: object
    request_key: str
    arguments: BulkJobArguments
    run: WorkflowRun
    created_at: float
    state: JobState = JobState.QUEUED
    task: asyncio.Task | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    finished_at: float | None = None
    last_progress_at: str | None = None
    message: str = "Waiting for background execution"
    final_result: BulkRenameResult | None = None
    error: str = ""

    async def report_progress(self, progress, total, message):
        """Store a small progress message without using the initiating MCP request."""
        self.last_progress_at = datetime.now(UTC).isoformat()
        self.message = redact(message)[:300]

    def snapshot(self) -> RenameJobStatus:
        """Copy compact live counters without exposing analysis content or mutable results."""
        attempts = self.run.prepared
        processed = [ready for ready in attempts if ready.processed]
        selected = (
            self.run.selected_count
            if self.run.result is not None and self.run.phase != WorkflowPhase.DISCOVERY
            else None
        )
        return RenameJobStatus(
            job_id=self.job_id,
            state=self.state,
            phase=self.run.phase,
            elapsed_sec=round(
                (self.finished_at or asyncio.get_running_loop().time())
                - self.created_at,
                1,
            ),
            selected_count=selected,
            analyzed_count=sum(
                ready.item.proposal is not None
                or (
                    ready.analysis_state == AnalysisState.FAILED
                    and ready.function is not None
                )
                for ready in attempts
            ),
            processed_count=len(processed),
            counts=dict(Counter(str(ready.item.status) for ready in processed)),
            last_progress_at=self.last_progress_at,
            message=self.message,
            result_available=self.final_result is not None,
            error=self.error,
        )


class RenameJobs:
    """Manage admission, session access, polling, and shutdown for background bulk calls."""

    def __init__(
        self,
        runner: Callable[[RenameJob], Awaitable[BulkRenameResult]],
        budget: float = 600,
    ):
        self.runner = runner
        self.budget = budget
        self.jobs: dict[str, RenameJob] = {}
        self.stopping = False

    def _prune(self):
        """Expire terminal records, including their retry keys, without evicting active work."""
        now = asyncio.get_running_loop().time()
        for job_id, job in list(self.jobs.items()):
            if job.finished_at is not None and now - job.finished_at >= RETENTION_SEC:
                del self.jobs[job_id]

    def _owned(self, owner, job_id) -> RenameJob:
        """Deny missing and foreign-session IDs with the same error."""
        self._prune()
        job = self.jobs.get(job_id)
        if job is None or job.owner is not owner:
            raise ValueError("Unknown rename job")
        return job

    def start(
        self, owner, request_key: str, arguments: BulkJobArguments
    ) -> RenameJobStatus:
        """Deduplicate and admit a job synchronously before scheduling any workflow work."""
        if self.stopping:
            raise ValueError("Rename job server is stopping")
        if not isinstance(request_key, str) or not 1 <= len(request_key) <= 128:
            raise ValueError("request_key must contain 1–128 characters")
        self._prune()
        for job in self.jobs.values():
            if job.owner is owner and job.request_key == request_key:
                if job.arguments != arguments:
                    raise ValueError(
                        "request_key was already used with different arguments"
                    )
                return job.snapshot()
        if any(job.state not in TERMINAL_STATES for job in self.jobs.values()):
            raise ValueError(
                "Background rename is busy; poll the existing job before starting another"
            )
        if len(self.jobs) >= MAX_JOBS:
            oldest = min(self.jobs.values(), key=lambda job: job.finished_at)
            del self.jobs[oldest.job_id]
        job_id = uuid4().hex
        now = asyncio.get_running_loop().time()
        job = RenameJob(
            job_id,
            owner,
            request_key,
            arguments,
            WorkflowRun(
                request_id=job_id, budget=self.budget, deadline=now + self.budget
            ),
            now,
        )
        self.jobs[job_id] = job
        job.task = asyncio.create_task(
            self._execute(job), context=contextvars.Context()
        )
        return job.snapshot()

    async def _execute(self, job):
        """Run in an independent context and publish terminal state only after workflow cleanup."""
        with log_context(request_id=job.job_id):
            try:
                if job.run.cancel_requested:
                    job.state = JobState.CANCELLED
                    job.error = "Cancelled before workflow execution"
                    return
                job.state = JobState.RUNNING
                logger.info("job.started")
                result = await self.runner(job)
                job.final_result = result.model_copy(deep=True)
                job.state = JobState(job.run.stop_reason or JobState.COMPLETED)
            except asyncio.CancelledError:
                if job.run.cancel_requested or job.run.stop_reason:
                    job.state = JobState(job.run.stop_reason or JobState.CANCELLED)
                    if job.run.result is not None:
                        recovered = job.run.interrupted_result(
                            InterruptionReason(job.state)
                        )
                        job.final_result = recovered.model_copy(deep=True)
                    else:
                        job.error = "Job interrupted before a result was captured"
                else:
                    job.state = JobState.FAILED
                    job.error = "Background worker was unexpectedly cancelled"
            except Exception as exc:  # noqa: BLE001 - retain terminal errors for later retrieval.
                job.state = JobState(job.run.stop_reason or JobState.FAILED)
                job.error = redact(str(exc))[:500]
            finally:
                job.finished_at = asyncio.get_running_loop().time()
                job.done.set()
                logger.info("job.finished", extra={"status": job.state})

    async def status(self, owner, job_id: str, wait_sec: float = 15) -> RenameJobStatus:
        """Wait only on completion, so polling costs stay bounded and caller cancellation stays local."""
        if (
            isinstance(wait_sec, bool)
            or not isinstance(wait_sec, (int, float))
            or not math.isfinite(wait_sec)
            or not 0 <= wait_sec <= 20
        ):
            raise ValueError("wait_sec must be a finite number between 0 and 20")
        job = self._owned(owner, job_id)
        if wait_sec and not job.done.is_set():
            try:
                await asyncio.wait_for(job.done.wait(), wait_sec)
            except TimeoutError:
                pass
        return job.snapshot()

    def result(self, owner, job_id: str) -> RenameJobResult:
        """Return an independent copy of the terminal result without consuming or rerunning it."""
        job = self._owned(owner, job_id)
        return RenameJobResult(
            job_id=job_id,
            state=job.state,
            result=job.final_result.model_copy(deep=True) if job.final_result else None,
            error=job.error
            if job.done.is_set()
            else "Result not ready; poll job status",
        )

    def cancel(self, owner, job_id: str) -> RenameJobStatus:
        """Request cancellation once; keep the job active until its owning worker finishes cleanup."""
        job = self._owned(owner, job_id)
        if job.state not in TERMINAL_STATES and not job.run.cancel_requested:
            job.run.cancel_requested = True
            previous = job.state
            job.state = JobState.CANCELLING
            if previous == JobState.RUNNING:
                job.task.cancel()
        return job.snapshot()

    async def close(self):
        """Stop admission and drain every active worker during the server lifespan's shutdown."""
        self.stopping = True
        tasks = []
        for job in list(self.jobs.values()):
            if job.state not in TERMINAL_STATES:
                self.cancel(job.owner, job.job_id)
                tasks.append(job.task)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
