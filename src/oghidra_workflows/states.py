"""Finite workflow domains with stable strings for MCP, diagnostics, and notes."""

from enum import StrEnum


class JobState(StrEnum):
    """Lifecycle of a retained background rename job."""

    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    COMPLETED = "completed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    FAILED = "failed"


class WorkflowPhase(StrEnum):
    """Current operation, including setup and optional note persistence."""

    WAITING_FOR_LOCK = "waiting for workflow lock"
    MCP_SETUP = "MCP setup"
    MODEL_SETUP = "model setup"
    TARGET_CAPTURE = "target capture"
    DISCOVERY = "discovery"
    PREPARATION = "preparation"
    ANALYSIS = "analysis"
    PREWRITE_CHECK = "prewrite check"
    RENAME_ISSUANCE = "rename issuance"
    RENAME_VERIFICATION = "rename verification"
    NOTES = "notes"


class AnalysisState(StrEnum):
    """Whether a captured function's naming analysis finished."""

    INCOMPLETE = "incomplete"
    COMPLETE = "complete"
    FAILED = "failed"


class InterruptionReason(StrEnum):
    """Reasons that stop a workflow while retaining captured work."""

    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


class RenameStatus(StrEnum):
    """Outcomes of a single function rename with a captured proposal."""

    PROPOSED = "proposed"
    UNCHANGED = "unchanged"
    RENAMED = "renamed"
    VERIFICATION_FAILED = "verification_failed"


class BulkItemStatus(StrEnum):
    """Outcomes of one selected function, including preparation failures."""

    PROPOSED = "proposed"
    RENAMED = "renamed"
    UNCHANGED = "unchanged"
    FAILED = "failed"
    STALE = "stale"
    VERIFICATION_FAILED = "verification_failed"


class BulkStatus(StrEnum):
    """Execution outcome of a bulk batch, independent of individual failures."""

    PREVIEWED = "previewed"
    COMPLETED = "completed"
    PARTIAL = "partial"
    ABORTED = "aborted"


class NoteStatus(StrEnum):
    """Outcome of optional note persistence for a function attempt."""

    NOT_ATTEMPTED = "not_attempted"
    WRITTEN = "written"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
