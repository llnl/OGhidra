"""Standard MCP sessions and DSPy's native tool conversion, for any MCP server."""

import asyncio
import json
import os
import re
from collections.abc import AsyncIterator, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import PurePosixPath

import dspy
from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client
from mcp.types import CallToolResult, PaginatedRequestParams, TextContent, Tool

from .config import MCPServerConfig, StdioServerConfig
from .diagnostics import endpoint, logger, operation, redact, register_secret
from .obsidian import analysis_note_content
from .workflow import workflow_run


def _evidence_data(result: CallToolResult) -> object:
    """Decode successful MCP note evidence without assuming JSON text.

    Args:
        result (CallToolResult): Structured data or text-only note/search output.

    Returns:
        object: Structured value, decoded JSON, or plain Markdown.

    Raises:
        RuntimeError: The upstream request failed.
    """
    text = "\n".join(block.text for block in result.content if block.type == "text")
    if result.isError:
        raise RuntimeError(f"Obsidian evidence read failed: {text}")
    if result.structuredContent is not None:
        return result.structuredContent
    try:
        return json.loads(text)
    except ValueError:
        return text


def _filtered_note(result: CallToolResult) -> str:
    """Decode and filter a complete note before it becomes model evidence.

    Args:
        result (CallToolResult): Plain note text or a content-string envelope.

    Returns:
        str: Note text without automated Workflow Status sections.

    Raises:
        TypeError: The response does not contain a complete text note.
        RuntimeError: The upstream read failed.
    """
    data = _evidence_data(result)
    content = data.get("content") if isinstance(data, dict) else data
    if not isinstance(content, str):
        raise TypeError("Unsupported Obsidian note evidence format")
    return analysis_note_content(content)


class ObsidianEvidenceSession:
    """Filter supported model-facing note tools without changing storage sessions."""

    def __init__(self, session: ClientSession):
        """Retain the upstream session for evidence requests.

        Args:
            session (ClientSession): Original Obsidian MCP session.
        """
        self.session = session

    async def call_tool(self, name, arguments=None, **kwargs) -> CallToolResult:
        """Read sanitized notes or rebuild simple-search hits from sanitized text.

        Args:
            name (str): vault_read or search_simple; other tools pass through.
            arguments (dict | None): Upstream tool arguments, including path/query.
            **kwargs: Additional MCP call options passed to the initial request.

        Returns:
            CallToolResult: Fresh text/structured evidence, or the upstream error.

        Raises:
            ValueError: A supported search response or filename cannot be filtered.
            TypeError: A full-note response is not text.
            RuntimeError: A full-note read needed to filter search evidence failed.
        """
        if run := workflow_run.get():
            run.check_deadline()
        result = await self.session.call_tool(name, arguments, **kwargs)
        if result.isError or name not in {"vault_read", "search_simple"}:
            return result
        if name == "vault_read":
            data = {"content": _filtered_note(result)}
        else:
            raw = _evidence_data(result)
            hits = raw.get("result") if isinstance(raw, dict) else raw
            query = (arguments or {}).get("query")
            if not isinstance(hits, list) or not isinstance(query, str):
                raise ValueError("Unsupported Obsidian search evidence format")
            filtered = []
            for hit in hits:
                path = hit.get("filename") if isinstance(hit, dict) else None
                if (
                    not isinstance(path, str)
                    or not path
                    or PurePosixPath(path).is_absolute()
                    or ".." in PurePosixPath(path).parts
                    or "\\" in path
                    or ":" in path
                ):
                    raise ValueError("Unsupported Obsidian search filename")
                if run := workflow_run.get():
                    run.check_deadline()
                note = _filtered_note(
                    await self.session.call_tool("vault_read", {"path": path})
                )
                match = re.search(re.escape(query), note, re.IGNORECASE)
                if match is None or not note.strip():
                    continue
                # Discard upstream snippets and scores: either can reflect status-only matches.
                excerpt = note[max(0, match.start() - 200) : match.end() + 1000]
                filtered.append({"filename": path, "matches": [{"context": excerpt}]})
            data = {"result": filtered}
        return result.model_copy(
            update={
                "content": [TextContent(type="text", text=json.dumps(data))],
                "structuredContent": data,
            }
        )


class _ConnectionStack(AsyncExitStack):
    """Bound cleanup of partially initialized connections as well as ready sessions."""

    def __init__(self):
        super().__init__()
        self.cleanup_deadline = None

    def start_cleanup(self):
        """Share one cleanup allowance across a cancelled peer and the remaining stack."""
        if self.cleanup_deadline is None:
            self.cleanup_deadline = asyncio.get_running_loop().time() + 5
        return self.cleanup_deadline

    async def __aexit__(self, *exc):
        try:
            async with asyncio.timeout_at(self.start_cleanup()):
                return await super().__aexit__(*exc)
        except Exception as error:  # noqa: BLE001 - preserve the original operation outcome.
            logger.warning("mcp.cleanup_failed", extra={"error": redact(str(error))})
            return False


class SerializedSession:
    """Serialize workflow and evidence calls through the same MCP session."""

    def __init__(self, session: ClientSession):
        self.session = session
        self.lock = asyncio.Lock()

    async def call_tool(self, name, arguments=None, **kwargs) -> CallToolResult:
        async with self.lock:
            with operation("ghidra.call", tool=name):
                return await self.session.call_tool(name, arguments, **kwargs)


async def _close_optional(stack: AsyncExitStack, name: str) -> None:
    """Keep an optional peer's cleanup failure from hiding a Ghidra result."""
    try:
        await stack.aclose()
    except Exception as exc:  # noqa: BLE001 - optional transport cleanup.
        logger.warning(
            "mcp.optional_cleanup_failed",
            extra={"mcp_server": name, "error": redact(str(exc))},
        )


@asynccontextmanager
async def connect(
    servers: Mapping[str, MCPServerConfig],
    *,
    serialize_ghidra: bool = False,
) -> AsyncIterator[
    tuple[
        dict[str, ClientSession | SerializedSession],
        dict[str, dict[str, Tool]],
        list[dspy.Tool],
    ]
]:
    """Connect MCP peers and expose configured tools with an evidence-only note filter.

    Args:
        servers (Mapping[str, MCPServerConfig]): Named peer configurations.
        serialize_ghidra (bool): Serialize Ghidra workflow and evidence requests
            through one lock; defaults to false.

    Yields:
        tuple: Direct storage/workflow sessions, tool catalogs, and DSPy evidence
            tools. Supported Obsidian evidence uses filtered notes; direct vault
            sessions retain complete contents. Optional peer failure is tolerated.
    """
    # The outer scope also captures ExceptionGroups raised by SDK cleanup.
    with operation("mcp.session_lifecycle"):
        async with _ConnectionStack() as stack:
            sessions: dict[str, ClientSession | SerializedSession] = {}
            catalogs: dict[str, dict[str, Tool]] = {}
            evidence_tools: list[dspy.Tool] = []
            for name, config in servers.items():
                optional = name == "obsidian"
                peer_stack = AsyncExitStack() if optional else stack
                if optional:
                    stack.push_async_callback(_close_optional, peer_stack, name)
                try:
                    fields = {"mcp_server": name, "transport": config.transport}
                    if isinstance(config, StdioServerConfig):
                        fields["command"] = (
                            config.command
                        )  # never log args or env values
                        for key, value in config.env.items():
                            if any(
                                word in key.lower()
                                for word in ("key", "token", "secret", "password")
                            ):
                                register_secret(value)
                        with operation("mcp.connect", **fields):
                            streams = await peer_stack.enter_async_context(
                                stdio_client(
                                    StdioServerParameters(
                                        command=config.command,
                                        args=config.args,
                                        env={**os.environ, **config.env},
                                    )
                                )
                            )
                    else:
                        fields["endpoint"] = endpoint(config.url)
                        for key, value in config.headers.items():
                            if any(
                                word in key.lower()
                                for word in (
                                    "authorization",
                                    "key",
                                    "token",
                                    "secret",
                                    "password",
                                )
                            ):
                                register_secret(value)
                        factory = (
                            sse_client
                            if config.transport == "sse"
                            else streamablehttp_client
                        )
                        with operation("mcp.connect", **fields):
                            streams = await peer_stack.enter_async_context(
                                factory(str(config.url), headers=config.headers or None)
                            )
                    with operation("mcp.initialize", **fields):
                        session = await peer_stack.enter_async_context(
                            ClientSession(streams[0], streams[1])
                        )
                        initialized = await session.initialize()
                        logger.info(
                            "mcp.initialized",
                            extra={
                                **fields,
                                "server_name": initialized.serverInfo.name,
                                "server_version": initialized.serverInfo.version,
                                "protocol_version": initialized.protocolVersion,
                            },
                        )
                    with operation("mcp.discover_tools", **fields):
                        catalog = {}
                        params = None
                        while True:
                            page = await session.list_tools(params=params)
                            catalog.update({tool.name: tool for tool in page.tools})
                            if not page.nextCursor:
                                break
                            params = PaginatedRequestParams(cursor=page.nextCursor)
                        logger.debug(
                            "mcp.tools_discovered",
                            extra={**fields, "tools": sorted(catalog)},
                        )
                        tool_session = (
                            SerializedSession(session)
                            if name == "ghidra" and serialize_ghidra
                            else session
                        )
                        peer_tools = []
                        evidence_session = (
                            ObsidianEvidenceSession(tool_session)
                            if name == "obsidian"
                            else tool_session
                        )
                        for tool_name in config.evidence_tools:
                            if tool_name not in catalog:
                                raise ValueError(
                                    f"{name} does not advertise {tool_name}; available tools: {sorted(catalog)}"
                                )
                            tool = dspy.Tool.from_mcp_tool(
                                evidence_session, catalog[tool_name]
                            )
                            tool.name = f"{name}__{tool_name}"
                            peer_tools.append(tool)
                    sessions[name], catalogs[name] = tool_session, catalog
                    evidence_tools.extend(peer_tools)
                except (Exception, asyncio.CancelledError) as exc:
                    if not optional:
                        raise
                    if isinstance(exc, asyncio.CancelledError):
                        try:
                            async with asyncio.timeout_at(stack.start_cleanup()):
                                await _close_optional(peer_stack, name)
                        except TimeoutError:
                            logger.warning("mcp.optional_cleanup_timeout")
                    else:
                        await _close_optional(peer_stack, name)
                    # MCP can cancel this task on connection failure; preserve
                    # cancellation only when the caller still has one pending.
                    if (
                        isinstance(exc, asyncio.CancelledError)
                        and asyncio.current_task().cancelling()
                    ):
                        raise
                    # A peer's own cancelled scope has now been closed; later
                    # normal workflow cleanup receives its own allowance.
                    stack.cleanup_deadline = None
                    logger.warning(
                        "mcp.optional_unavailable",
                        extra={"mcp_server": name, "error": redact(str(exc))},
                    )
            logger.debug("mcp.connections_ready")
            try:
                yield sessions, catalogs, evidence_tools
            finally:
                logger.debug("mcp.connections_closing")
        logger.debug("mcp.connections_closed")
