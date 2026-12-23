"""Enum refactoring preserves public model construction and wire strings."""

import json

import pytest
from pydantic import ValidationError

from oghidra_workflows.jobs import RenameJobResult, RenameJobStatus
from oghidra_workflows.states import (
    BulkItemStatus,
    BulkStatus,
    JobState,
    NoteStatus,
    RenameStatus,
    WorkflowPhase,
)
from oghidra_workflows.workflow import BulkRenameItem, BulkRenameResult, RenameResult


@pytest.mark.parametrize(
    "model,field,data,enum_type,values",
    [
        (
            RenameResult,
            "status",
            {
                "binary_name": "fixture",
                "address": "1",
                "old_name": "FUN_1",
                "proposal": {
                    "suggested_name": "incrementValue",
                    "analysis": "Adds one.",
                    "behavior_summary": "Adds one.",
                    "rationale": "Arithmetic.",
                },
            },
            RenameStatus,
            ["proposed", "unchanged", "renamed", "verification_failed"],
        ),
        (
            BulkRenameItem,
            "status",
            {"address": "1", "old_name": "FUN_1"},
            BulkItemStatus,
            [
                "proposed",
                "renamed",
                "unchanged",
                "failed",
                "stale",
                "verification_failed",
            ],
        ),
        (
            BulkRenameResult,
            "status",
            {"binary_name": "fixture", "items": [], "counts": {}},
            BulkStatus,
            ["previewed", "completed", "partial", "aborted"],
        ),
        (
            BulkRenameItem,
            "note_status",
            {"status": "proposed", "address": "1", "old_name": "FUN_1"},
            NoteStatus,
            ["not_attempted", "written", "unavailable", "failed"],
        ),
        (
            RenameJobResult,
            "state",
            {"job_id": "fixture"},
            JobState,
            [
                "queued",
                "running",
                "cancelling",
                "completed",
                "timed_out",
                "cancelled",
                "failed",
            ],
        ),
    ],
)
def test_enum_models_preserve_string_inputs_json_and_schema(
    model, field, data, enum_type, values
):
    for value in values:
        result = model.model_validate({**data, field: value})
        assert isinstance(getattr(result, field), enum_type)
        assert str(getattr(result, field)) == value
        assert json.loads(result.model_dump_json())[field] == value
    schema = model.model_json_schema()
    reference = schema["properties"][field]["$ref"].rsplit("/", 1)[-1]
    assert schema["$defs"][reference]["enum"] == values
    with pytest.raises(ValidationError):
        model.model_validate({**data, field: "invalid"})


def test_job_phase_and_null_defaults_remain_wire_compatible():
    status = RenameJobStatus(
        job_id="fixture",
        state="queued",
        phase="waiting for workflow lock",
        elapsed_sec=0,
        selected_count=None,
        analyzed_count=0,
        processed_count=0,
        counts={},
        last_progress_at=None,
        message="Waiting",
        result_available=False,
    )
    assert status.phase is WorkflowPhase.WAITING_FOR_LOCK
    wire = json.loads(status.model_dump_json())
    assert wire["phase"] == "waiting for workflow lock"
    assert wire["selected_count"] is None and wire["last_progress_at"] is None
    assert RenameJobResult(job_id="fixture", state="queued").result is None
    item = BulkRenameItem(status="proposed", address="1", old_name="FUN_1")
    assert json.loads(item.model_dump_json())["note_status"] == "not_attempted"
    assert item.proposal is None and item.observed_name is None
