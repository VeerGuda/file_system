"""
benchmarks/comparison.py

Structured, strictly read-only comparison schema for comparing this tool against
manually recorded observations from macOS Storage Management, BleachBit, or
future Windows Disk Cleanup / Storage Sense under equivalent starting machine
states.

Explicitly refuses any automated execution of third-party cleaner tools.
"""

from dataclasses import dataclass, field
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

VALID_RISK_LEVELS = frozenset({"low", "medium", "high"})

ALLOWED_OBSERVATION_SOURCES = frozenset({
    "manual_observation",
    "local_readonly_benchmark",
    "documented_baseline",
})


class AutomatedToolExecutionError(RuntimeError):
    """Raised whenever code attempts to execute a third-party cleaner automatically."""


def refuse_automated_cleaner_execution(tool_name: str = "third-party cleaner") -> None:
    """
    Explicitly refuse automated invocation of any external or third-party cleaner.
    External tool baselines must only be recorded via manual observations.
    """
    raise AutomatedToolExecutionError(
        f"Automated execution of '{tool_name}' is strictly forbidden. "
        "Record third-party cleaner results only as manual observations in "
        "ToolComparisonEntry under an equivalent starting machine state."
    )


def _format_bytes(num_bytes: Optional[int]) -> str:
    if num_bytes is None:
        return "N/A"
    val = float(max(0, num_bytes))
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.1f} MB"
    if val >= 1024:
        return f"{val / 1024:.1f} KB"
    return f"{int(val)} B"


def _validate_non_neg_int(value: Any, field_name: str, *, allow_none: bool = False) -> None:
    if value is None and allow_none:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        suffix = " or None" if allow_none else ""
        raise ValueError(f"{field_name} must be a non-negative int{suffix}")


def _validate_str_sequence(value: Any, field_name: str) -> Tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        cleaned: List[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"{field_name} entries must be non-empty strings")
            norm = item.strip()
            if norm not in cleaned:
                cleaned.append(norm)
        return tuple(cleaned)
    raise ValueError(f"{field_name} must be a list or tuple of strings")


@dataclass(frozen=True)
class ToolComparisonEntry:
    """Manually recorded or local read-only observation of a cleanup tool."""

    tool_name: str
    platform: str
    starting_state_id: str
    categories_supported: Tuple[str, ...] = field(default_factory=tuple)
    unique_opportunities: Tuple[str, ...] = field(default_factory=tuple)
    estimated_reclaim_bytes: int = 0
    actual_reclaimed_bytes: Optional[int] = None
    scan_duration_seconds: Optional[float] = None
    false_positives: Optional[int] = None
    risk_level: str = "low"
    reversibility: str = "reversible_staged"
    observation_source: str = "manual_observation"
    notes: str = ""

    def __post_init__(self) -> None:
        for fname in ("tool_name", "platform", "starting_state_id", "reversibility"):
            val = getattr(self, fname)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{fname} must be a non-empty string")
            object.__setattr__(self, fname, val.strip())

        if (
            not isinstance(self.observation_source, str)
            or self.observation_source.strip() not in ALLOWED_OBSERVATION_SOURCES
        ):
            raise AutomatedToolExecutionError(
                f"Invalid or forbidden observation_source {self.observation_source!r}. "
                f"Allowed read-only sources: {sorted(ALLOWED_OBSERVATION_SOURCES)}"
            )
        object.__setattr__(self, "observation_source", self.observation_source.strip())

        if not isinstance(self.risk_level, str) or self.risk_level.strip().lower() not in VALID_RISK_LEVELS:
            raise ValueError(
                f"Invalid risk_level {self.risk_level!r}; "
                f"valid levels are: {sorted(VALID_RISK_LEVELS)}"
            )
        object.__setattr__(self, "risk_level", self.risk_level.strip().lower())

        object.__setattr__(
            self,
            "categories_supported",
            _validate_str_sequence(self.categories_supported, "categories_supported"),
        )
        object.__setattr__(
            self,
            "unique_opportunities",
            _validate_str_sequence(self.unique_opportunities, "unique_opportunities"),
        )

        _validate_non_neg_int(self.estimated_reclaim_bytes, "estimated_reclaim_bytes")
        _validate_non_neg_int(
            self.actual_reclaimed_bytes, "actual_reclaimed_bytes", allow_none=True
        )

        if self.scan_duration_seconds is not None:
            if isinstance(self.scan_duration_seconds, bool) or not isinstance(
                self.scan_duration_seconds, (int, float)
            ):
                raise ValueError("scan_duration_seconds must be a non-negative float or None")
            fval = float(self.scan_duration_seconds)
            if not math.isfinite(fval) or fval < 0.0:
                raise ValueError("scan_duration_seconds must be a finite non-negative float or None")
            object.__setattr__(self, "scan_duration_seconds", fval)

        _validate_non_neg_int(self.false_positives, "false_positives", allow_none=True)

        if not isinstance(self.notes, str):
            raise ValueError("notes must be a str")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "platform": self.platform,
            "starting_state_id": self.starting_state_id,
            "categories_supported": list(self.categories_supported),
            "unique_opportunities": list(self.unique_opportunities),
            "estimated_reclaim_bytes": self.estimated_reclaim_bytes,
            "actual_reclaimed_bytes": self.actual_reclaimed_bytes,
            "scan_duration_seconds": self.scan_duration_seconds,
            "false_positives": self.false_positives,
            "risk_level": self.risk_level,
            "reversibility": self.reversibility,
            "observation_source": self.observation_source,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ToolComparisonEntry":
        if not isinstance(data, dict):
            raise ValueError("ToolComparisonEntry.from_dict expects a dict")
        if data.get("auto_execute") or data.get("execute_command"):
            refuse_automated_cleaner_execution(str(data.get("tool_name", "third-party cleaner")))
        return cls(
            tool_name=data["tool_name"],
            platform=data["platform"],
            starting_state_id=data["starting_state_id"],
            categories_supported=tuple(data.get("categories_supported", ())),
            unique_opportunities=tuple(data.get("unique_opportunities", ())),
            estimated_reclaim_bytes=data.get("estimated_reclaim_bytes", 0),
            actual_reclaimed_bytes=data.get("actual_reclaimed_bytes"),
            scan_duration_seconds=data.get("scan_duration_seconds"),
            false_positives=data.get("false_positives"),
            risk_level=data.get("risk_level", "low"),
            reversibility=data.get("reversibility", "reversible_staged"),
            observation_source=data.get("observation_source", "manual_observation"),
            notes=data.get("notes", ""),
        )


def compare_tools(
    entries: Sequence[Any],
    *,
    execute_external_tools: bool = False,
) -> Dict[str, Any]:
    """
    Compare manually recorded observations across cleanup tools in a strictly
    read-only, deterministic manner.

    Raises AutomatedToolExecutionError if `execute_external_tools=True`.
    """
    if execute_external_tools:
        refuse_automated_cleaner_execution("external cleanup tools")

    normalized: List[ToolComparisonEntry] = []
    for raw in entries or []:
        if isinstance(raw, ToolComparisonEntry):
            normalized.append(raw)
        elif isinstance(raw, dict):
            normalized.append(ToolComparisonEntry.from_dict(raw))
        else:
            raise ValueError(
                "Each entry must be a ToolComparisonEntry or a dict"
            )

    state_ids: List[str] = []
    for entry in normalized:
        if entry.starting_state_id not in state_ids:
            state_ids.append(entry.starting_state_id)
    equivalent_starting_states = len(state_ids) <= 1

    category_coverage: Dict[str, List[str]] = {}
    for entry in normalized:
        for cat in entry.categories_supported:
            category_coverage.setdefault(cat, [])
            if entry.tool_name not in category_coverage[cat]:
                category_coverage[cat].append(entry.tool_name)

    all_categories = sorted(category_coverage.keys())
    unique_categories_by_tool: Dict[str, List[str]] = {}
    for entry in normalized:
        unique_cats = sorted(
            cat
            for cat in entry.categories_supported
            if len(category_coverage.get(cat, [])) == 1
        )
        unique_categories_by_tool[entry.tool_name] = unique_cats

    tools_payload: List[Dict[str, Any]] = []
    for entry in normalized:
        row = entry.to_dict()
        if (
            entry.actual_reclaimed_bytes is not None
            and entry.estimated_reclaim_bytes > 0
        ):
            row["estimation_accuracy_ratio"] = round(
                entry.actual_reclaimed_bytes / entry.estimated_reclaim_bytes, 4
            )
        else:
            row["estimation_accuracy_ratio"] = None
        row["unique_categories"] = unique_categories_by_tool[entry.tool_name]
        tools_payload.append(row)

    timed_entries = [e for e in normalized if e.scan_duration_seconds is not None]
    fastest_scan_tool = (
        min(timed_entries, key=lambda e: e.scan_duration_seconds).tool_name  # type: ignore[arg-type]
        if timed_entries
        else None
    )

    fp_entries = [e for e in normalized if e.false_positives is not None]
    lowest_false_positives_tool = (
        min(fp_entries, key=lambda e: e.false_positives).tool_name  # type: ignore[arg-type]
        if fp_entries
        else None
    )

    return {
        "read_only_only": True,
        "tool_count": len(normalized),
        "starting_state_ids": state_ids,
        "equivalent_starting_states": equivalent_starting_states,
        "all_categories": all_categories,
        "category_coverage": {cat: category_coverage[cat] for cat in all_categories},
        "unique_categories_by_tool": unique_categories_by_tool,
        "fastest_scan_tool": fastest_scan_tool,
        "lowest_false_positives_tool": lowest_false_positives_tool,
        "tools": tools_payload,
    }


def format_comparison_table(report: Dict[str, Any]) -> str:
    """Render a compare_tools() report as a crisp, aligned text table."""
    tools = report.get("tools") or []
    width = 112
    lines: List[str] = [
        "=" * width,
        " CLEANUP TOOL COMPARISON (READ-ONLY MANUAL OBSERVATIONS)",
        "=" * width,
    ]

    state_ids = report.get("starting_state_ids") or []
    if report.get("equivalent_starting_states", True):
        state_label = state_ids[0] if state_ids else "none"
        lines.append(f"  Starting Machine State: {state_label} (equivalent across entries)")
    else:
        lines.append(
            "  WARNING: Entries come from DIFFERENT starting machine states: "
            + ", ".join(state_ids)
        )

    if not tools:
        lines.append("  No tool comparison entries provided.")
        lines.append("=" * width)
        return "\n".join(lines)

    lines.append("")
    lines.append(
        f"  {'TOOL':<24} {'PLATFORM':<10} {'CATS':>4} {'EST. RECLAIM':>13} "
        f"{'ACTUAL':>11} {'SCAN (s)':>9} {'FP':>4} {'RISK':<7} {'REVERSIBILITY'}"
    )
    lines.append("  " + "-" * (width - 4))

    for row in tools:
        tool_name = str(row.get("tool_name", ""))[:23]
        platform = str(row.get("platform", ""))[:9]
        cat_count = len(row.get("categories_supported") or [])
        est_str = _format_bytes(row.get("estimated_reclaim_bytes"))
        act_str = _format_bytes(row.get("actual_reclaimed_bytes"))
        scan_dur = row.get("scan_duration_seconds")
        scan_str = (
            f"{scan_dur:.2f}s"
            if isinstance(scan_dur, (int, float)) and not isinstance(scan_dur, bool)
            else "N/A"
        )
        fp_val = row.get("false_positives")
        fp_str = (
            str(fp_val)
            if isinstance(fp_val, int) and not isinstance(fp_val, bool)
            else "N/A"
        )
        risk = str(row.get("risk_level", ""))[:6]
        rev = str(row.get("reversibility", ""))
        lines.append(
            f"  {tool_name:<24} {platform:<10} {cat_count:>4} {est_str:>13} "
            f"{act_str:>11} {scan_str:>9} {fp_str:>4} {risk:<7} {rev}"
        )

    any_unique = any(row.get("unique_opportunities") for row in tools)
    if any_unique:
        lines.append("")
        lines.append("  UNIQUE OPPORTUNITIES:")
        for row in tools:
            opps = row.get("unique_opportunities") or []
            if opps:
                lines.append(f"    • {row['tool_name']}: {', '.join(opps)}")

    lines.append("=" * width)
    return "\n".join(lines)
