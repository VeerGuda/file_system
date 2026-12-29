"""
Actions package: structured, validated cleanup action models, planner, validator,
history storage, reversible executor, and undo engine.
"""

import importlib
from typing import Any, Dict, List, Tuple

from Actions.models import (
    ALLOWED_ACTION_TYPES,
    VALID_RISK_LEVELS,
    ActionResult,
    ProposedAction,
    ValidationResult,
)

# Lazily resolve planner/validator/history/executor exports so importing Actions.models
# from models.cleanup_candidate or Analysis.recipes never triggers a circular import.
_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    "EXECUTABLE_ACTION_TYPES": ("Actions.validator", "EXECUTABLE_ACTION_TYPES"),
    "validate_action": ("Actions.validator", "validate_action"),
    "plan_action_from_candidate": ("Actions.planner", "plan_action_from_candidate"),
    "plan_actions": ("Actions.planner", "plan_actions"),
    "format_dry_run_preview": ("Actions.planner", "format_dry_run_preview"),
    "preview_action": ("Actions.planner", "preview_action"),
    "ALLOWED_NATIVE_CLEANUP_COMMANDS": ("Actions.executor", "ALLOWED_NATIVE_CLEANUP_COMMANDS"),
    "execute_action": ("Actions.executor", "execute_action"),
    "VALID_ACTION_STATES": ("Actions.history", "VALID_ACTION_STATES"),
    "INCOMPLETE_ACTION_STATES": ("Actions.history", "INCOMPLETE_ACTION_STATES"),
    "get_history_path": ("Actions.history", "get_history_path"),
    "get_lock_path": ("Actions.history", "get_lock_path"),
    "acquire_action_lock": ("Actions.history", "acquire_action_lock"),
    "load_history": ("Actions.history", "load_history"),
    "append_history_record": ("Actions.history", "append_history_record"),
    "begin_journal_entry": ("Actions.history", "begin_journal_entry"),
    "finalize_journal_entry": ("Actions.history", "finalize_journal_entry"),
    "update_journal_state": ("Actions.history", "update_journal_state"),
    "find_incomplete_journal_entries": ("Actions.history", "find_incomplete_journal_entries"),
    "get_record_by_id": ("Actions.history", "get_record_by_id"),
    "get_last_reversible_record": ("Actions.history", "get_last_reversible_record"),
    "mark_record_undone": ("Actions.history", "mark_record_undone"),
    "REVERSIBLE_UNDO_ACTION_TYPES": ("Actions.undo", "REVERSIBLE_UNDO_ACTION_TYPES"),
    "validate_undo": ("Actions.undo", "validate_undo"),
    "undo_action": ("Actions.undo", "undo_action"),
    "undo_last_action": ("Actions.undo", "undo_last_action"),
    "collect_recovery_summary": ("Actions.recovery", "collect_recovery_summary"),
    "format_recovery_report": ("Actions.recovery", "format_recovery_report"),
}

__all__ = [
    "ALLOWED_ACTION_TYPES",
    "ALLOWED_NATIVE_CLEANUP_COMMANDS",
    "EXECUTABLE_ACTION_TYPES",
    "VALID_RISK_LEVELS",
    "ProposedAction",
    "ValidationResult",
    "ActionResult",
    "validate_action",
    "plan_action_from_candidate",
    "plan_actions",
    "format_dry_run_preview",
    "preview_action",
    "execute_action",
    "VALID_ACTION_STATES",
    "INCOMPLETE_ACTION_STATES",
    "get_history_path",
    "get_lock_path",
    "acquire_action_lock",
    "load_history",
    "append_history_record",
    "begin_journal_entry",
    "finalize_journal_entry",
    "update_journal_state",
    "find_incomplete_journal_entries",
    "get_record_by_id",
    "get_last_reversible_record",
    "mark_record_undone",
    "REVERSIBLE_UNDO_ACTION_TYPES",
    "validate_undo",
    "undo_action",
    "undo_last_action",
    "collect_recovery_summary",
    "format_recovery_report",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> List[str]:
    return sorted(set(globals()) | set(__all__))
