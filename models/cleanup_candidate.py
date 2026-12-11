"""
models/cleanup_candidate.py

OS-independent data model representing a candidate item for cleanup evaluation,
scoring, disposition, and safe action planning.
"""

from dataclasses import dataclass, field
import math
from typing import Any, Dict, List, Optional

from Actions.models import ALLOWED_ACTION_TYPES

VALID_TARGET_TYPES = frozenset({
    "file",
    "directory",
    "app",
    "startup_item",
    "vendor_resource",
})

VALID_CATEGORIES = frozenset({
    "temporary",
    "cache",
    "vendor_managed_cache",
    "developer_cache",
    "installer",
    "archive",
    "trash",
    "log",
    "orphaned_cache",
    "installed_app",
    "app_support",
    "device_backup",
    "cloud_backed",
    "personal_file",
    "startup_item",
    "unknown",
})

VALID_SAFETY_TIERS = frozenset({"A", "B", "C", "D"})

VALID_DISPOSITIONS = frozenset({
    "actionable",
    "review",
    "informational",
    "blocked",
})

_REQUIRED_FIELDS = ("id", "target", "target_type")

_REQUIRED_BOOL_FIELDS = (
    "protected",
    "native_cleanup_available",
    "reversible",
)

_OPTIONAL_BOOL_FIELDS = (
    "installed_app",
    "app_running",
    "startup_enabled",
    "reconstructible",
    "user_generated",
    "persistent_state",
)

_NON_NEG_INT_FIELDS = (
    "size_bytes",
    "estimated_reclaim_bytes",
)

_OPTIONAL_NON_NEG_INT_FIELDS = (
    "age_days",
    "last_used_days",
)

_SCORE_FIELDS = (
    "confidence",
    "risk",
    "benefit",
    "actionability",
)


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _append_unique_note(items: List[str], msg: str, label: str) -> None:
    if not isinstance(msg, str):
        raise ValueError(f"{label} entry must be a str")
    cleaned = msg.strip()
    if cleaned and cleaned not in items:
        items.append(cleaned)


@dataclass
class CleanupCandidate:
    """Structured, validated representation of a single cleanup candidate."""

    id: str
    target: str
    target_type: str
    category: str = "unknown"
    safety_tier: Optional[str] = None
    source: Optional[str] = None
    size_bytes: int = 0
    estimated_reclaim_bytes: int = 0
    age_days: Optional[int] = None
    last_used_days: Optional[int] = None
    installed_app: Optional[bool] = None
    app_running: Optional[bool] = None
    startup_enabled: Optional[bool] = None
    reconstructible: Optional[bool] = None
    user_generated: Optional[bool] = None
    persistent_state: Optional[bool] = None
    protected: bool = False
    native_cleanup_available: bool = False
    native_cleanup_id: Optional[str] = None
    reversible: bool = False
    confidence: Optional[float] = None
    risk: Optional[float] = None
    benefit: Optional[float] = None
    actionability: Optional[float] = None
    recommended_action: Optional[str] = None
    disposition: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        for field_name in ("id", "target"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")

        if not isinstance(self.target_type, str) or self.target_type not in VALID_TARGET_TYPES:
            raise ValueError(
                f"Invalid target_type {self.target_type!r}; "
                f"valid types are: {sorted(VALID_TARGET_TYPES)}"
            )

        if not isinstance(self.category, str) or self.category not in VALID_CATEGORIES:
            raise ValueError(
                f"Invalid category {self.category!r}; "
                f"valid categories are: {sorted(VALID_CATEGORIES)}"
            )

        if self.safety_tier is not None and (
            not isinstance(self.safety_tier, str) or self.safety_tier not in VALID_SAFETY_TIERS
        ):
            raise ValueError(
                f"Invalid safety_tier {self.safety_tier!r}; "
                f"valid tiers are: {sorted(VALID_SAFETY_TIERS)}"
            )

        for field_name in ("source", "native_cleanup_id"):
            value = getattr(self, field_name)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"{field_name} must be a str or None")

        if self.recommended_action is not None and (
            not isinstance(self.recommended_action, str)
            or self.recommended_action not in ALLOWED_ACTION_TYPES
        ):
            raise ValueError(
                f"Invalid recommended_action {self.recommended_action!r}; "
                f"allowed actions are: {sorted(ALLOWED_ACTION_TYPES)}"
            )

        if self.disposition is not None and (
            not isinstance(self.disposition, str) or self.disposition not in VALID_DISPOSITIONS
        ):
            raise ValueError(
                f"Invalid disposition {self.disposition!r}; "
                f"valid dispositions are: {sorted(VALID_DISPOSITIONS)}"
            )

        for field_name in _NON_NEG_INT_FIELDS:
            value = getattr(self, field_name)
            if not _is_non_bool_int(value) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative int")

        for field_name in _OPTIONAL_NON_NEG_INT_FIELDS:
            value = getattr(self, field_name)
            if value is not None and (not _is_non_bool_int(value) or value < 0):
                raise ValueError(f"{field_name} must be a non-negative int or None")

        for field_name in _REQUIRED_BOOL_FIELDS:
            if not isinstance(getattr(self, field_name), bool):
                raise ValueError(f"{field_name} must be a bool")

        for field_name in _OPTIONAL_BOOL_FIELDS:
            value = getattr(self, field_name)
            if value is not None and not isinstance(value, bool):
                raise ValueError(f"{field_name} must be a bool or None")

        for field_name in _SCORE_FIELDS:
            value = getattr(self, field_name)
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError(f"{field_name} must be a float in [0.0, 1.0] or None")
                fval = float(value)
                if math.isnan(fval) or math.isinf(fval) or not (0.0 <= fval <= 1.0):
                    raise ValueError(f"{field_name} must be between 0.0 and 1.0")
                setattr(self, field_name, fval)

        for field_name in ("evidence", "blockers"):
            value = getattr(self, field_name)
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError(f"{field_name} must be a list of strings")

    def add_evidence(self, msg: str) -> None:
        """Append a non-empty evidence note, deduplicating while preserving order."""
        _append_unique_note(self.evidence, msg, "evidence")

    def add_blocker(self, msg: str) -> None:
        """Append a non-empty blocker note, deduplicating while preserving order."""
        _append_unique_note(self.blockers, msg, "blocker")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "target_type": self.target_type,
            "category": self.category,
            "safety_tier": self.safety_tier,
            "source": self.source,
            "size_bytes": self.size_bytes,
            "estimated_reclaim_bytes": self.estimated_reclaim_bytes,
            "age_days": self.age_days,
            "last_used_days": self.last_used_days,
            "installed_app": self.installed_app,
            "app_running": self.app_running,
            "startup_enabled": self.startup_enabled,
            "reconstructible": self.reconstructible,
            "user_generated": self.user_generated,
            "persistent_state": self.persistent_state,
            "protected": self.protected,
            "native_cleanup_available": self.native_cleanup_available,
            "native_cleanup_id": self.native_cleanup_id,
            "reversible": self.reversible,
            "confidence": self.confidence,
            "risk": self.risk,
            "benefit": self.benefit,
            "actionability": self.actionability,
            "recommended_action": self.recommended_action,
            "disposition": self.disposition,
            "evidence": list(self.evidence),
            "blockers": list(self.blockers),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CleanupCandidate":
        if not isinstance(data, dict):
            raise ValueError("CleanupCandidate.from_dict expects a dict")

        missing = [k for k in _REQUIRED_FIELDS if k not in data]
        if missing:
            raise ValueError(f"Missing required field(s): {', '.join(missing)}")

        raw_evidence = data.get("evidence", [])
        evidence = list(raw_evidence) if isinstance(raw_evidence, list) else raw_evidence

        raw_blockers = data.get("blockers", [])
        blockers = list(raw_blockers) if isinstance(raw_blockers, list) else raw_blockers

        return cls(
            id=data["id"],
            target=data["target"],
            target_type=data["target_type"],
            category=data.get("category", "unknown"),
            safety_tier=data.get("safety_tier"),
            source=data.get("source"),
            size_bytes=data.get("size_bytes", 0),
            estimated_reclaim_bytes=data.get("estimated_reclaim_bytes", 0),
            age_days=data.get("age_days"),
            last_used_days=data.get("last_used_days"),
            installed_app=data.get("installed_app"),
            app_running=data.get("app_running"),
            startup_enabled=data.get("startup_enabled"),
            reconstructible=data.get("reconstructible"),
            user_generated=data.get("user_generated"),
            persistent_state=data.get("persistent_state"),
            protected=data.get("protected", False),
            native_cleanup_available=data.get("native_cleanup_available", False),
            native_cleanup_id=data.get("native_cleanup_id"),
            reversible=data.get("reversible", False),
            confidence=data.get("confidence"),
            risk=data.get("risk"),
            benefit=data.get("benefit"),
            actionability=data.get("actionability"),
            recommended_action=data.get("recommended_action"),
            disposition=data.get("disposition"),
            evidence=evidence,
            blockers=blockers,
        )
