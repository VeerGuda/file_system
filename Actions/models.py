"""
Actions/models.py

OS-independent, read-only data models for proposed cleanup actions,
pre-execution validation results, and execution results.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

ALLOWED_ACTION_TYPES = frozenset({
    "move_to_trash",
    "quarantine_file",
    "clear_cache",
    "native_cleanup",
    "disable_startup",
    "offload",
    "archive",
    "open_native_management",
    "review",
})

VALID_RISK_LEVELS = frozenset({"low", "medium", "high"})

_REQUIRED_PROPOSED_ACTION_FIELDS = (
    "id",
    "action_type",
    "target",
    "source_recommendation_id",
)


@dataclass
class ProposedAction:
    """Represents a single structured, validated cleanup action proposal."""

    id: str
    action_type: str
    target: str
    source_recommendation_id: str
    risk: str = "low"
    reversible: bool = True
    requires_admin: bool = False
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for field_name in ("id", "target", "source_recommendation_id"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")

        # Explicitly reject unlisted action types (e.g. permanent delete or arbitrary shell commands).
        if not isinstance(self.action_type, str) or self.action_type not in ALLOWED_ACTION_TYPES:
            raise ValueError(
                f"Invalid action_type {self.action_type!r}; "
                f"allowed types are: {sorted(ALLOWED_ACTION_TYPES)}"
            )

        if not isinstance(self.risk, str) or self.risk not in VALID_RISK_LEVELS:
            raise ValueError(
                f"Invalid risk {self.risk!r}; "
                f"valid levels are: {sorted(VALID_RISK_LEVELS)}"
            )

        if not isinstance(self.reversible, bool):
            raise ValueError("reversible must be a bool")

        if not isinstance(self.requires_admin, bool):
            raise ValueError("requires_admin must be a bool")

        if not isinstance(self.description, str):
            raise ValueError("description must be a str")

        if not isinstance(self.metadata, dict):
            raise ValueError("metadata must be a dict")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type,
            "target": self.target,
            "source_recommendation_id": self.source_recommendation_id,
            "risk": self.risk,
            "reversible": self.reversible,
            "requires_admin": self.requires_admin,
            "description": self.description,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProposedAction":
        if not isinstance(data, dict):
            raise ValueError("ProposedAction.from_dict expects a dict")

        missing = [k for k in _REQUIRED_PROPOSED_ACTION_FIELDS if k not in data]
        if missing:
            raise ValueError(f"Missing required field(s): {', '.join(missing)}")

        raw_metadata = data.get("metadata", {})
        metadata = dict(raw_metadata) if isinstance(raw_metadata, dict) else raw_metadata

        return cls(
            id=data["id"],
            action_type=data["action_type"],
            target=data["target"],
            source_recommendation_id=data["source_recommendation_id"],
            risk=data.get("risk", "low"),
            reversible=data.get("reversible", True),
            requires_admin=data.get("requires_admin", False),
            description=data.get("description", ""),
            metadata=metadata,
        )


@dataclass
class ValidationResult:
    """Result of validating a ProposedAction immediately prior to execution."""

    valid: bool
    reason: Optional[str] = None
    checks: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "checks": dict(self.checks),
        }


@dataclass
class ActionResult:
    """Outcome of a dry-run or executed ProposedAction."""

    success: bool
    dry_run: bool
    action_id: str
    action_type: str
    target: str
    message: str
    original_path: Optional[str] = None
    new_path: Optional[str] = None
    reversible: bool = True
    error: Optional[str] = None
    actual_recovered_bytes: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "dry_run": self.dry_run,
            "action_id": self.action_id,
            "action_type": self.action_type,
            "target": self.target,
            "message": self.message,
            "original_path": self.original_path,
            "new_path": self.new_path,
            "reversible": self.reversible,
            "error": self.error,
            "actual_recovered_bytes": self.actual_recovered_bytes,
        }
