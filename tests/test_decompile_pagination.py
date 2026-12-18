import contextlib
import io
import json
import unittest
from unittest.mock import MagicMock, patch

from src.bridge import Bridge
from src.cag.manager import CAGManager
from src.config import BridgeConfig

SOURCE_LINES = [f"  line_{i:04d};" for i in range(1, 1201)]


def _paginate(offset: int, limit: int) -> str:
    """Mirror of GhidraMCPPlugin.paginateString for the decompile endpoint."""
    total = len(SOURCE_LINES)
    start, end = max(0, offset), min(total, offset + limit)
    out = [f"[Total Lines: {total}] [Showing Lines: {start + 1}-{end}]", *SOURCE_LINES[start:end]]
    if end < total:
        out.append(f"... [Next: offset={end}, limit={limit}]")
    return "\n".join(out)


def _text(result) -> str:
    if isinstance(result, str) and result.startswith("{"):
        result = json.loads(result)  # results the bridge served from a cache are stored as JSON
    return str(result["result"] if isinstance(result, dict) else result)


def _source_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip().startswith("line_")]


class DecompilePaginationTests(unittest.TestCase):
    def assertLines(self, text: str, expected: list[str]) -> None:
        # Avoid assertEqual on 1200-item lists: unittest's diff of them takes minutes.
        actual = _source_lines(text)
        if actual != expected:
            first = next((i for i, (a, e) in enumerate(zip(actual, expected)) if a != e), min(len(actual), len(expected)))
            self.fail(f"got {len(actual)} lines, expected {len(expected)}; first mismatch at index {first}")

    def _bridge(self, enable_cag: bool) -> Bridge:
        with (
            patch("src.bridge.setup_logging", return_value=MagicMock()),
            patch.object(CAGManager, "_check_ollama_availability", return_value=False),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            bridge = Bridge(BridgeConfig(), enable_cag=enable_cag)
        self.assertEqual(bridge.cag_manager is not None, enable_cag, "CAG did not start; is numpy installed?")
        bridge.ghidra_client._http_post_text = lambda endpoint, data, *, params=None: _paginate(
            int(params["offset"]), int(params["limit"])
        )
        return bridge

    def _run_loop(self, bridge: Bridge, command: str = 'decompile_function(name="big_func")') -> str:
        """Run one agent query that issues `command`, and return the full result the agent got."""
        script = iter([f"EXECUTE: {command}", "INVESTIGATION COMPLETE"])
        bridge.ollama.generate_with_phase = lambda *a, **k: next(script)
        bridge.current_loop_number += 1
        with contextlib.redirect_stdout(io.StringIO()):
            results = bridge._execution_loop("plan", max_steps=3)
        full = results.tool_executions[0].result
        if bridge.context_manager:
            full = bridge.context_manager.result_cache.get_full_result(f"step_L{bridge.current_loop_number}_1") or full
        return _text(full)

    def test_second_page_is_fetched(self):
        for enable_cag in (True, False):
            with self.subTest(enable_cag=enable_cag):
                bridge = self._bridge(enable_cag)
                bridge.execute_command("decompile_function", {"name": "big_func"})
                page = bridge.execute_command("decompile_function", {"name": "big_func", "offset": 500, "limit": 500})
                self.assertLines(_text(page), SOURCE_LINES[500:1000])

    def test_first_page_is_still_returned_after_a_later_page(self):
        for enable_cag in (True, False):
            with self.subTest(enable_cag=enable_cag):
                bridge = self._bridge(enable_cag)
                bridge.execute_command("decompile_function", {"name": "big_func"})
                bridge.execute_command("decompile_function", {"name": "big_func", "offset": 500, "limit": 500})
                page = bridge.execute_command("decompile_function", {"name": "big_func"})
                self.assertLines(_text(page), SOURCE_LINES[:500])

    def test_offset_and_limit_each_select_the_page(self):
        for enable_cag in (True, False):
            with self.subTest(enable_cag=enable_cag):
                bridge = self._bridge(enable_cag)
                bridge.execute_command("decompile_function", {"name": "big_func", "offset": 0, "limit": 100})
                by_offset = bridge.execute_command("decompile_function", {"name": "big_func", "offset": 100, "limit": 100})
                by_limit = bridge.execute_command("decompile_function", {"name": "big_func", "offset": 0, "limit": 200})
                self.assertLines(_text(by_offset), SOURCE_LINES[100:200])
                self.assertLines(_text(by_limit), SOURCE_LINES[:200])

    def test_first_page_after_agent_read_a_later_page(self):
        for enable_cag in (True, False):
            with self.subTest(enable_cag=enable_cag):
                bridge = self._bridge(enable_cag)
                bridge.execute_command("decompile_function", {"name": "big_func"})
                self._run_loop(bridge, 'decompile_function(name="big_func", offset="1000", limit="200")')
                page = bridge.execute_command("decompile_function", {"name": "big_func"})
                self.assertLines(_text(page), SOURCE_LINES[:500])

    def test_auto_continuation_returns_whole_function(self):
        for enable_cag in (True, False):
            with self.subTest(enable_cag=enable_cag):
                self.assertLines(self._run_loop(self._bridge(enable_cag)), SOURCE_LINES)

    def test_auto_continuation_extends_a_cached_first_page(self):
        for enable_cag in (True, False):
            with self.subTest(enable_cag=enable_cag):
                bridge = self._bridge(enable_cag)
                bridge.execute_command("decompile_function", {"name": "big_func"})
                self.assertLines(self._run_loop(bridge), SOURCE_LINES)


if __name__ == "__main__":
    unittest.main()
