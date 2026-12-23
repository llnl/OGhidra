"""MCP entry point. No provider-specific clients or Ghidra proxy endpoints."""

# Import ordering below intentionally initializes the system trust store first.
import truststore

# Use the operating system's certificate trust configuration.
# Must run before importing DSPy, LiteLLM, or other HTTP clients.
truststore.inject_into_ssl()

import argparse
import asyncio
import logging
import os
import platform
import sys
from contextlib import asynccontextmanager
from importlib.metadata import version
from pathlib import Path

import dspy
from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from .config import AppConfig, LMConfig, load_config
from .connections import connect
from .diagnostics import (
    DSPyLoggingCallback,
    configure_logging,
    endpoint,
    install_async_exception_handler,
    install_exception_hooks,
    logger,
    operation,
    redact,
    register_secret,
    request_context,
    resolve_log_file,
)
from .jobs import BulkJobArguments, RenameJobResult, RenameJobs, RenameJobStatus
from .states import BulkStatus, InterruptionReason, RenameStatus, WorkflowPhase
from .workflow import (
    BulkRenameResult,
    RenameProgram,
    RenameResult,
    WorkflowDeadlineExceeded,
    WorkflowRun,
    rename_all,
    rename_current,
    workflow_run,
)


@asynccontextmanager
async def _workflow_execution(
    config, lock, request_id, *, bulk=False, progress_callback=None, run=None
):
    """Bound lock/setup/workflow time and close MCP sessions in their owning task."""
    budget = config.bulk_rename_timeout_sec if bulk else config.rename_timeout_sec
    run = run or WorkflowRun(request_id=request_id, budget=budget)
    if run.deadline is None:
        run.deadline = asyncio.get_running_loop().time() + budget
    deadline = asyncio.timeout_at(run.deadline)
    token = workflow_run.set(run)
    connection = None
    acquired = False
    try:
        try:
            async with deadline:
                run.check_deadline()
                if progress_callback is not None:
                    await progress_callback(
                        0,
                        None,
                        "Bulk rename may take minutes; waiting for workflow access, then connecting to Ghidra",
                    )
                await lock.acquire()
                acquired = True
                run.phase = WorkflowPhase.MCP_SETUP
                connection = (
                    connect(config.mcp_servers, serialize_ghidra=True)
                    if bulk
                    else connect(config.mcp_servers)
                )
                sessions, catalogs, tools = await connection.__aenter__()
                run.phase = WorkflowPhase.MODEL_SETUP
                yield run, sessions, catalogs, tools
                run.check_deadline()
        except WorkflowDeadlineExceeded:
            run.result = run.timeout_result()
        except asyncio.CancelledError:
            if not run.cancel_requested:
                raise
            run.result = run.interrupted_result(InterruptionReason.CANCELLED)
        except TimeoutError:
            if not deadline.expired():
                raise
            run.result = run.timeout_result()
    finally:
        try:
            if connection is not None:
                try:
                    # Do not create another task: MCP owns task-local AnyIO cancel scopes.
                    async with asyncio.timeout(5):
                        await connection.__aexit__(None, None, None)
                except Exception as exc:  # noqa: BLE001 - cleanup cannot erase collected results.
                    logger.warning(
                        "mcp.cleanup_failed", extra={"error": redact(str(exc))}
                    )
        finally:
            if acquired:
                lock.release()
            workflow_run.reset(token)


async def _run_bulk(
    config, lm, lock, arguments, request_id, *, progress_callback=None, run=None
):
    """Use identical predictors, locking, and recovery for synchronous and background bulk calls."""
    with operation("workflow.rename_all", apply=arguments.apply):
        async with _workflow_execution(
            config,
            lock,
            request_id,
            bulk=True,
            progress_callback=progress_callback,
            run=run,
        ) as (active_run, sessions, catalogs, tools):
            programs = [
                RenameProgram(tools, max_iters=config.max_iters)
                for _ in range(min(config.bulk_analysis_concurrency, arguments.limit))
            ]
            if artifact := config.compiled_predictor:
                with operation("predictor.load", workers=len(programs)):
                    for program in programs:
                        program.analyze.load(artifact)
            with dspy.context(lm=lm, callbacks=[DSPyLoggingCallback()]):
                obsidian_config = config.mcp_servers.get("obsidian")
                active_run.result = await rename_all(
                    sessions["ghidra"],
                    catalogs["ghidra"],
                    programs[0],
                    analysis_programs=programs,
                    progress_callback=progress_callback,
                    apply=arguments.apply,
                    limit=arguments.limit,
                    cursor=arguments.cursor,
                    obsidian_session=sessions.get("obsidian"),
                    vault_path=obsidian_config.vault_path if obsidian_config else None,
                )
    return active_run.result


def make_lm(config: LMConfig) -> dspy.LM:
    kwargs = config.model_dump(
        mode="json",
        exclude={"api_key_env"},
        exclude_none=True,
    )

    # Remove trailing slash from api_base to avoid double-slash issues with litellm
    if "api_base" in kwargs and kwargs["api_base"] is not None:
        api_base_str = str(kwargs["api_base"])
        if api_base_str.endswith("/"):
            kwargs["api_base"] = api_base_str.rstrip("/")
    if config.api_key_env is not None:
        key = os.environ.get(config.api_key_env)
        if not key:
            raise ValueError(
                f"Required model credential environment variable is missing or empty: {config.api_key_env}"
            )
        register_secret(key)
        kwargs["api_key"] = key
    else:
        # For self-hosted VLLM servers or other endpoints that don't require authentication,
        # provide a dummy key that satisfies OpenAI client validation (must start with 'sk-').
        # The server will ignore this key if authentication is not configured.
        kwargs["api_key"] = "sk-no-key-required"
    if "/" not in config.model:
        logger.warning(
            "model.provider_prefix_missing",
            extra={
                "model": config.model,
                "hint": "DSPy/LiteLLM may require a provider prefix, e.g. ollama_chat/MODEL or openai/MODEL",
            },
        )
    # Pass ssl_verify to LiteLLM via DSPy LM kwargs
    # Default to verification when omitted; preserve an explicit setting.
    kwargs.setdefault("ssl_verify", True)
    with operation(
        "model.initialize",
        model=config.model,
        api_base=endpoint(config.api_base) if config.api_base else None,
    ):
        return dspy.LM(**kwargs)


@asynccontextmanager
async def server_lifespan(server):
    install_async_exception_handler()
    logger.info("server.ready", extra={"transport": "stdio"})
    try:
        yield {}
    finally:
        logger.info("server.stopped")


def build_server(config: AppConfig) -> FastMCP:
    lm = make_lm(config.lm)
    lock = asyncio.Lock()

    async def run_job(job):
        return await _run_bulk(
            config,
            lm,
            lock,
            job.arguments,
            job.job_id,
            progress_callback=job.report_progress,
            run=job.run,
        )

    jobs = RenameJobs(run_job, budget=config.bulk_rename_timeout_sec)

    @asynccontextmanager
    async def lifespan(server):
        async with server_lifespan(server) as state:
            try:
                yield state
            finally:
                await jobs.close()

    server = FastMCP("OGhidra Workflows", log_level=config.log_level, lifespan=lifespan)

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    async def rename_current_function(apply: bool = True) -> RenameResult:
        """Analyze the function selected in Ghidra and rename it using DSPy.

        apply=False returns a proposal without writing. apply=True runs a fresh
        analysis and applies its result; it does not commit a previous proposal.
        Requires the configured Ghidra GUI to remain on the same program.
        """
        with request_context() as request_id:
            logger.info(
                "workflow.started",
                extra={"tool": "rename_current_function", "apply": apply},
            )
            try:
                with operation("workflow.rename", apply=apply):
                    async with _workflow_execution(config, lock, request_id) as (
                        run,
                        sessions,
                        catalogs,
                        tools,
                    ):
                        program = RenameProgram(tools, max_iters=config.max_iters)
                        if artifact := config.compiled_predictor:
                            with operation("predictor.load", artifact=artifact):
                                program.analyze.load(artifact)
                        # Get Obsidian session and vault path if configured
                        obsidian_session = sessions.get("obsidian")
                        obsidian_config = config.mcp_servers.get("obsidian")
                        vault_path = (
                            obsidian_config.vault_path if obsidian_config else None
                        )

                        with dspy.context(lm=lm, callbacks=[DSPyLoggingCallback()]):
                            result = await rename_current(
                                sessions["ghidra"],
                                catalogs["ghidra"],
                                program,
                                apply,
                                obsidian_session=obsidian_session,
                                vault_path=vault_path,
                            )
                        run.result = result
                result = run.result
                if result.status == RenameStatus.VERIFICATION_FAILED:
                    result.detail += f" [request_id={request_id}]"
                logger.log(
                    (
                        logging.WARNING
                        if result.status == RenameStatus.VERIFICATION_FAILED
                        else logging.INFO
                    ),
                    "workflow.completed",
                    extra={"status": result.status},
                )
                return result
            except Exception as exc:
                # The operation scope recorded the traceback before FastMCP turns
                # this exception into an MCP error. Return its correlation ID too.
                raise RuntimeError(
                    f"OGhidra workflow failed [request_id={request_id}]: {redact(str(exc))}"
                ) from exc

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    async def rename_all_functions(
        ctx: Context,
        apply: bool = False,
        limit: int = Field(default=5, ge=1, le=25),
        cursor: str | None = None,
    ) -> BulkRenameResult:
        """Preview or rename one batch of generic functions in the active program.

        Use next_cursor in the following call to continue. apply=True performs
        fresh analysis and writes; a preview is never committed directly.

        This is a long-running tool: discovery may scan the whole program and
        model analysis may take minutes, even for a small batch. Tell the user
        before calling and relay progress when available. All batch analysis
        finishes before the first rename; writes are sequential and verified.
        Clients requesting MCP progress receive stage and completion updates.
        Do not retry an applied call solely because it is slow. For regular
        user updates, use start_bulk_rename and poll get_rename_job_status.
        """

        async def report_progress(progress, total, message):
            if ctx is not None:
                try:
                    await ctx.report_progress(progress, total, message)
                except Exception:  # noqa: BLE001 - reporting must not affect writes.
                    logger.warning("bulk.progress_unavailable")

        with request_context() as request_id:
            logger.info(
                "workflow.started",
                extra={"tool": "rename_all_functions", "apply": apply, "limit": limit},
            )
            try:
                result = await _run_bulk(
                    config,
                    lm,
                    lock,
                    BulkJobArguments(apply=apply, limit=limit, cursor=cursor),
                    request_id,
                    progress_callback=report_progress,
                )
                if result.status in {BulkStatus.PARTIAL, BulkStatus.ABORTED}:
                    result.detail += f" [request_id={request_id}]"
                logger.info(
                    "workflow.completed",
                    extra={
                        "tool": "rename_all_functions",
                        "status": result.status,
                        "counts": result.counts,
                    },
                )
                return result
            except Exception as exc:
                raise RuntimeError(
                    f"OGhidra bulk workflow failed [request_id={request_id}]: {redact(str(exc))}"
                ) from exc

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    async def start_bulk_rename(
        ctx: Context,
        request_key: str = Field(min_length=1, max_length=128),
        apply: bool = False,
        limit: int = Field(default=5, ge=1, le=25),
        cursor: str | None = Field(default=None, max_length=4096),
    ) -> RenameJobStatus:
        """Start one bulk rename job and immediately return its ID.

        Use this for bulk work when the user wants regular updates. Generate a
        unique request_key per intended batch; reuse it with identical arguments
        if the start response is lost. Keys deduplicate only retained jobs in this
        MCP session; never automatically resubmit after expiry or an uncertain write.
        apply=False previews; apply=True performs fresh analysis and writes.
        Poll get_rename_job_status with its default 15-second wait, explain
        meaningful changes to the user, and fetch get_rename_job_result once at
        completion. Do not start another job while one is active. Jobs are lost
        when the server restarts; use cancel_rename_job to stop active work.
        """
        return jobs.start(
            ctx.session,
            request_key,
            BulkJobArguments(apply=apply, limit=limit, cursor=cursor),
        )

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    async def get_rename_job_status(
        ctx: Context,
        job_id: str = Field(min_length=1, max_length=128),
        wait_sec: float = Field(
            default=15, ge=0, le=20, allow_inf_nan=False, strict=True
        ),
    ) -> RenameJobStatus:
        """Poll a bulk job with a small status response and no additional analysis.

        The default wait returns after up to 15 seconds, or immediately when
        complete. Use the default instead of repeatedly requesting wait_sec=0.
        Relay meaningful phase/count changes; during a slow model call, report
        that analysis is still running with its elapsed time. Completion means
        execution ended, not that every rename succeeded. Fetch the final result
        once; timed_out and cancelled jobs may also have partial results. Cancelling
        this status call does not stop the job. User narration is not automatic.
        """
        return await jobs.status(ctx.session, job_id, wait_sec)

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    async def get_rename_job_result(
        ctx: Context,
        job_id: str = Field(min_length=1, max_length=128),
    ) -> RenameJobResult:
        """Retrieve a bulk job's preserved final result or terminal error.

        While running, returns a small not-ready response. Fetch once after a
        terminal status to limit tokens; retrieval is repeatable and never reruns
        analysis or writes. Inspect partial results and uncertain-write warnings
        before deciding on further work. Records expire after 30 minutes and can
        be evicted sooner when the 20-record capacity is reached.
        """
        return jobs.result(ctx.session, job_id)

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    async def cancel_rename_job(
        ctx: Context,
        job_id: str = Field(min_length=1, max_length=128),
    ) -> RenameJobStatus:
        """Request cancellation without waiting for worker and connection cleanup.

        Poll until cancelling becomes cancelled or another terminal state. Already
        accepted Ghidra/vault writes cannot be undone; inspect retained results and
        uncertain-write warnings. Repeated cancellation is safe and terminal jobs
        are left unchanged.
        """
        return jobs.cancel(ctx.session, job_id)

    return server


def main():
    configure_logging()  # stderr still works if config/file setup fails
    install_exception_hooks()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=Path("./config.yaml"), type=Path)
    args = parser.parse_args()
    config_path = args.config.resolve()
    config = None
    try:
        with operation(
            "config.load", config_path=str(config_path), cwd=str(Path.cwd())
        ):
            config = load_config(config_path)
        log_file = resolve_log_file(config_path, config.log_file)
        configure_logging(
            config.log_level, log_file, config.log_max_bytes, config.log_backup_count
        )
        logger.info(
            "server.starting",
            extra={
                "config_path": str(config_path),
                "cwd": str(Path.cwd()),
                "executable": sys.executable,
                "python": platform.python_version(),
                "log_file": str(log_file) if log_file else None,
                "versions": {
                    p: version(p)
                    for p in ("dspy", "mcp", "pydantic", "python-json-logger")
                },
            },
        )
        build_server(config).run(transport="stdio")
        logger.info(
            "server.exited",
            extra={
                "reason": "MCP stdio transport returned; host may have closed stdin"
            },
        )
    except KeyboardInterrupt:
        logger.info("server.interrupted")
    except Exception:  # noqa: BLE001 - log every unexpected startup failure.
        if config is None:
            try:
                configure_logging(
                    log_file=resolve_log_file(
                        config_path, "logs/oghidra-{timestamp}.jsonl"
                    )
                )
            except OSError:
                logger.exception("logging.bootstrap_file_unavailable")
        logger.critical("server.failed", exc_info=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
