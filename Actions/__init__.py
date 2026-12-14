"""
Actions package: structured, validated cleanup action models, planner, and validator.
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

# Lazily resolve planner/validator exports so importing Actions.models from
# models.cleanup_candidate or Analysis.recipes never triggers a circular import.
_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    "EXECUTABLE_ACTION_TYPES": ("Actions.validator", "EXECUTABLE_ACTION_TYPES"),
    "validate_action": ("Actions.validator", "validate_action"),
    "plan_action_from_candidate": ("Actions.planner", "plan_action_from_candidate"),
    "plan_actions": ("Actions.planner", "plan_actions"),
    "format_dry_run_preview": ("Actions.planner", "format_dry_run_preview"),
    "preview_action": ("Actions.planner", "preview_action"),
}

__all__ = [
    "ALLOWED_ACTION_TYPES",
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
