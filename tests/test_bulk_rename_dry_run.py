"""Tests for dry-run support in bulk rename and enumerate-binary (Issue #56)."""

import io
import threading
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import main
from src.gui.tool_buttons_panel import ToolButtonsPanel

SAMPLE_AI_RESPONSE = """**Function Analysis:**
Reads a configuration buffer and validates its magic header bytes.

**Behavior Summary:**
Parses the configuration header and returns the parsed payload length.

**Suggested Name:** parseConfigHeader
**Rationale:** Clearly reflects parsing the configuration header.
"""


def _make_panel(ai_response: str = SAMPLE_AI_RESPONSE):
    panel = ToolButtonsPanel.__new__(ToolButtonsPanel)
    panel._decompilation_cache = {}
    panel._cache_max_size = 100
    panel._cache_hits = 0
    panel._cache_misses = 0
    panel.tool_running = False
    panel.should_stop = False

    panel.bridge = SimpleNamespace(
        ghidra=MagicMock(),
        ollama=MagicMock(),
        execute_command=MagicMock(return_value="Renamed"),
        function_summaries={},
        function_address_mapping={},
        current_binary_path="/tmp/sample.bin",
    )
    panel.bridge.ghidra.list_functions.return_value = [
        "FUN_00401000 at 0x00401000",
        "initLogger at 0x00402000",
    ]
    panel.bridge.ghidra.decompile_function_by_address.return_value = "int f(void) { return 1; }"
    panel.bridge.ghidra.get_xrefs_to.return_value = []
    panel.bridge.ghidra.get_xrefs_from.return_value = []
    panel.bridge.ollama.generate.return_value = ai_response

    panel.response_panel = MagicMock()
    panel.workflow_diagram = MagicMock()
    panel.renamed_functions_panel = MagicMock()
    panel.renamed_functions_panel.dict_lock = threading.RLock()
    panel.renamed_functions_panel.batch_operation_in_progress = False
    panel.renamed_functions_panel.functions = {}
    panel._set_tool_running = MagicMock()
    return panel


def _make_cli_bridge(ai_response: str = SAMPLE_AI_RESPONSE):
    bridge = SimpleNamespace(
        ghidra=MagicMock(),
        ollama=MagicMock(),
        execute_command=MagicMock(return_value="Renamed"),
        function_summaries={},
        enable_cag=False,
        cag_manager=None,
        logger=MagicMock(),
    )
    bridge.ghidra.list_functions.return_value = ["FUN_00401000 at 0x00401000"]
    bridge.ghidra.decompile_function.return_value = "int f(void) { return 1; }"
    bridge.ghidra.get_xrefs_to.return_value = []
    bridge.ghidra.get_xrefs_from.return_value = []
    bridge.ollama.generate.return_value = ai_response
    return bridge


class TestBulkRenameDryRun(unittest.TestCase):
    def test_single_function_dry_run_rename_only_does_not_mutate(self):
        panel = _make_panel()

        result = panel._process_single_function_for_bulk_rename(1, "FUN_00401000 at 0x00401000", "rename_only", 1, dry_run=True)

        self.assertTrue(result["success"])
        self.assertEqual(result["result_type"], "proposed")
        self.assertEqual(result["suggested_name"], "parseConfigHeader")
        panel.bridge.execute_command.assert_not_called()
        self.assertEqual(panel.bridge.function_summaries, {})
        self.assertEqual(panel.bridge.function_address_mapping, {})

    def test_single_function_dry_run_full_enumeration_distinguishes_generic_and_named(self):
        panel = _make_panel()

        generic_result = panel._process_single_function_for_bulk_rename(
            1, "FUN_00401000 at 0x00401000", "full_enumeration", 2, dry_run=True
        )
        named_result = panel._process_single_function_for_bulk_rename(
            2, "initLogger at 0x00402000", "full_enumeration", 2, dry_run=True
        )

        self.assertEqual(generic_result["result_type"], "proposed")
        self.assertEqual(generic_result["suggested_name"], "parseConfigHeader")
        self.assertEqual(named_result["result_type"], "enumerated")
        self.assertEqual(named_result["suggested_name"], "initLogger")
        panel.bridge.execute_command.assert_not_called()
        self.assertEqual(panel.bridge.function_summaries, {})
        self.assertEqual(panel.bridge.function_address_mapping, {})

    def test_single_function_normal_mode_renames_and_records_state(self):
        panel = _make_panel()

        result = panel._process_single_function_for_bulk_rename(
            1, "FUN_00401000 at 0x00401000", "rename_only", 1, dry_run=False
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["result_type"], "renamed")
        self.assertEqual(result["suggested_name"], "parseConfigHeader")
        panel.bridge.execute_command.assert_called_once_with(
            "rename_function", {"old_name": "FUN_00401000", "new_name": "parseConfigHeader"}
        )
        self.assertIn("0x00401000", panel.bridge.function_summaries)
        self.assertEqual(panel.bridge.function_address_mapping["0x00401000"]["new_name"], "parseConfigHeader")

    def _run_workflow_sync(self, panel, display_name: str, *, enumeration_mode: str = "rename_only", dry_run: bool = False):
        spawned = []
        real_thread = threading.Thread

        def _capture_thread(*args, **kwargs):
            thread = real_thread(*args, **kwargs)
            spawned.append(thread)
            return thread

        with patch("src.gui.tool_buttons_panel.threading.Thread", side_effect=_capture_thread):
            panel._run_bulk_rename_workflow(display_name, enumeration_mode=enumeration_mode, dry_run=dry_run)

        for thread in spawned:
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())

    def test_workflow_dry_run_reports_candidates_without_side_effects(self):
        panel = _make_panel()
        panel._create_batch_rag_vectors = MagicMock()
        panel.session_manager = MagicMock()

        self._run_workflow_sync(panel, "Rename All Functions (Dry Run)", enumeration_mode="rename_only", dry_run=True)

        panel.bridge.execute_command.assert_not_called()
        panel.renamed_functions_panel.add_function_with_summary.assert_not_called()
        self.assertFalse(panel.renamed_functions_panel.batch_operation_in_progress)
        panel._create_batch_rag_vectors.assert_not_called()
        panel.session_manager.create_session.assert_not_called()
        panel.session_manager.save_current_session.assert_not_called()
        self.assertEqual(panel.bridge.function_summaries, {})
        self.assertEqual(panel.bridge.function_address_mapping, {})

        summaries = [
            call.args[1] for call in panel.response_panel.add_response.call_args_list if call.args[0] == "🏁 Final Summary"
        ]
        self.assertEqual(len(summaries), 1)
        self.assertIn("Proposed renames: 1", summaries[0])
        self.assertIn("FUN_00401000 (0x00401000) → parseConfigHeader", summaries[0])

    def test_workflow_normal_mode_renames_creates_vectors_and_saves_session(self):
        panel = _make_panel()
        panel._create_batch_rag_vectors = MagicMock(return_value=1)
        panel.session_manager = MagicMock()
        panel.session_manager.save_current_session.return_value = True

        self._run_workflow_sync(panel, "Rename All Functions", enumeration_mode="rename_only", dry_run=False)

        panel.bridge.execute_command.assert_called_once_with(
            "rename_function", {"old_name": "FUN_00401000", "new_name": "parseConfigHeader"}
        )
        self.assertTrue(panel.renamed_functions_panel.batch_operation_in_progress)
        panel.renamed_functions_panel.add_function_with_summary.assert_called_once()
        panel._create_batch_rag_vectors.assert_called_once()
        panel.session_manager.create_session.assert_called_once()
        panel.session_manager.save_current_session.assert_called_once()

    def test_interactive_enumerate_binary_dry_run_skips_rename_and_state(self):
        bridge = _make_cli_bridge()
        config = SimpleNamespace(ghidra=SimpleNamespace(backend="http"), ollama=SimpleNamespace(model="test-model"))
        buf = io.StringIO()

        with (
            patch("builtins.input", side_effect=["enumerate-binary --dry-run", "yes", "exit"]),
            redirect_stdout(buf),
        ):
            main.run_interactive_mode(bridge, config)

        output = buf.getvalue()
        self.assertIn("BINARY ENUMERATION DRY RUN COMPLETE", output)
        self.assertIn("Proposed renames: 1", output)
        self.assertIn("FUN_00401000 (0x00401000) → parseConfigHeader", output)
        self.assertIn("Skipping vector store loading (dry run)", output)
        bridge.execute_command.assert_not_called()
        bridge.ghidra.rename_function_by_address.assert_not_called()
        self.assertEqual(bridge.function_summaries, {})

    def test_interactive_enumerate_binary_normal_mode_renames_function(self):
        bridge = _make_cli_bridge()
        config = SimpleNamespace(ghidra=SimpleNamespace(backend="http"), ollama=SimpleNamespace(model="test-model"))
        buf = io.StringIO()

        with (
            patch("builtins.input", side_effect=["enumerate-binary", "yes", "exit"]),
            redirect_stdout(buf),
        ):
            main.run_interactive_mode(bridge, config)

        bridge.execute_command.assert_called_once_with(
            "rename_function_by_address",
            {"function_address": "0x00401000", "new_name": "parseConfigHeader"},
        )
        self.assertIn("0x00401000", bridge.function_summaries)


if __name__ == "__main__":
    unittest.main()
