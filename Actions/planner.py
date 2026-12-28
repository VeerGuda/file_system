"""
Actions/planner.py

Strictly read-only action planner and dry-run preview engine.

Converts eligible, scored CleanupCandidate objects into structured ProposedAction
objects and renders validated dry-run previews without executing commands or
mutating the filesystem.
"""

import math
import os
import re
import stat
from typing import Any, Dict, List, Optional, Sequence

from Actions.models import ActionResult, ProposedAction, ValidationResult
from Actions.validator import (
    EXECUTABLE_ACTION_TYPES,
    _is_virtual_vendor_target,
    validate_action,
)
from Analysis.policy import (
    DEFAULT_POLICY,
    PolicyConfig,
    _has_raw_parent_traversal,
    _normalize_path,
)
from Analysis.recipes import get_recipe
from models.cleanup_candidate import CleanupCandidate

_ELIGIBLE_TIERS = frozenset({"A", "B"})
_ADMIN_LAUNCH_PREFIXES = (
    "/library/launchdaemons/",
    "/library/launchagents/",
)
_VIRTUAL_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_DISK_PRESSURE_USED_PCT = 85.0
_DISK_PRESSURE_FREE_GB = 20.0
_APPROXIMATE_RECLAIM_RECIPES = frozenset({"npm_cache_verify"})
_STORAGE_EFFECT_BY_ACTION: Dict[str, str] = {
    "native_cleanup": "immediate_vendor_reclaim",
    "move_to_trash": "staged_for_undo",
    "clear_cache": "staged_for_undo",
    "quarantine_file": "staged_for_undo",
    "disable_startup": "no_storage_change",
}


def _compute_storage_effect(
    action_type: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    if isinstance(metadata, dict):
        explicit = metadata.get("storage_effect")
        if explicit in ("immediate_vendor_reclaim", "staged_for_undo", "no_storage_change"):
            return explicit
    return _STORAGE_EFFECT_BY_ACTION.get(action_type, "no_storage_change")


def _is_approximate_reclaim(
    action_type: str,
    native_cleanup_id: Optional[str] = None,
    source: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> bool:
    if isinstance(metadata, dict):
        if metadata.get("reclaim_is_approximate") is True:
            return True
        if native_cleanup_id is None:
            raw_id = metadata.get("native_cleanup_id")
            if isinstance(raw_id, str):
                native_cleanup_id = raw_id
        if source is None:
            raw_source = metadata.get("source")
            if isinstance(raw_source, str):
                source = raw_source
    if native_cleanup_id in _APPROXIMATE_RECLAIM_RECIPES:
        return True
    if action_type == "native_cleanup" and isinstance(source, str) and source.strip().lower() == "npm":
        return True
    return False


def _format_bytes_human(num_bytes: int) -> str:
    if num_bytes >= 1024 ** 3:
        return f"{num_bytes / (1024 ** 3):.2f} GB"
    if num_bytes >= 1024 ** 2:
        return f"{num_bytes / (1024 ** 2):.1f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024.0:.1f} KB"
    return f"{num_bytes} B"


def _map_risk_level(risk: Optional[float]) -> str:
    if risk is None or isinstance(risk, bool) or not isinstance(risk, (int, float)):
        return "medium"
    fval = float(risk)
    if not math.isfinite(fval):
        return "medium"
    if fval <= 0.25:
        return "low"
    if fval <= 0.60:
        return "medium"
    return "high"


def _requires_admin_for_action(action_type: str, target: str) -> bool:
    if action_type != "disable_startup":
        return False

    norm = _normalize_path(os.path.expanduser(target))
    candidates = [norm]
    try:
        candidates.append(_normalize_path(os.path.realpath(norm)))
    except OSError:
        return True

    for cand in candidates:
        lowered = cand.lower()
        if any(lowered.startswith(prefix) for prefix in _ADMIN_LAUNCH_PREFIXES):
            return True
    return False


def _extract_finite_number(mapping: Optional[Dict[str, Any]], key: str) -> Optional[float]:
    if not isinstance(mapping, dict):
        return None
    val = mapping.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    fval = float(val)
    return fval if math.isfinite(fval) else None


def _compute_impact_type(
    candidate: CleanupCandidate,
    disk_context: Optional[Dict[str, Any]] = None,
) -> str:
    if candidate.category == "startup_item" or candidate.target_type == "startup_item":
        return "performance"

    used_percent = _extract_finite_number(disk_context, "used_percent")
    free_gb = _extract_finite_number(disk_context, "free_gb")
    under_pressure = (
        (used_percent is not None and used_percent >= _DISK_PRESSURE_USED_PCT)
        or (free_gb is not None and free_gb < _DISK_PRESSURE_FREE_GB)
    )
    if under_pressure and candidate.estimated_reclaim_bytes > 0:
        return "performance_and_storage"

    return "storage"


def _capture_scan_stat(target: str) -> Dict[str, Any]:
    """
    Capture scan-time expected_mtime (and expected_size_bytes for regular files)
    via read-only os.lstat ONLY when target is an existing non-symlink local path.
    """
    if not isinstance(target, str) or not target.strip() or "\x00" in target:
        return {}
    if _VIRTUAL_URI_RE.match(target.strip()) or _has_raw_parent_traversal(target):
        return {}

    norm_target = _normalize_path(os.path.expanduser(target))
    if not os.path.isabs(norm_target):
        return {}

    try:
        st = os.lstat(norm_target)
    except OSError:
        return {}

    if stat.S_ISLNK(st.st_mode):
        return {}

    captured: Dict[str, Any] = {"expected_mtime": st.st_mtime}
    if stat.S_ISREG(st.st_mode):
        captured["expected_size_bytes"] = st.st_size
    return captured


def _build_description(
    candidate: CleanupCandidate,
    planned_command: Optional[List[str]],
) -> str:
    action_type = candidate.recommended_action
    label = candidate.source or os.path.basename(candidate.target.rstrip("/")) or candidate.target
    reclaim_suffix = (
        f" (~{_format_bytes_human(candidate.estimated_reclaim_bytes)})"
        if candidate.estimated_reclaim_bytes > 0
        else ""
    )

    if action_type == "move_to_trash":
        return f"Move {candidate.category} '{label}' to Trash{reclaim_suffix}"
    if action_type == "quarantine_file":
        return f"Quarantine {candidate.category} '{label}'{reclaim_suffix}"
    if action_type == "clear_cache":
        return f"Clear {candidate.category} for '{label}'{reclaim_suffix}"
    if action_type == "disable_startup":
        return f"Disable startup item '{label}'"
    if action_type == "native_cleanup":
        cmd_note = f" ({' '.join(planned_command)})" if planned_command else ""
        return f"Run vendor-native cleanup for '{label}'{cmd_note}{reclaim_suffix}"
    return f"Execute {action_type} on '{candidate.target}'"


def plan_action_from_candidate(
    candidate: CleanupCandidate,
    disk_context: Optional[Dict[str, Any]] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Optional[ProposedAction]:
    """
    Convert an eligible, actionable CleanupCandidate into a ProposedAction.

    Returns None unless ALL eligibility gates pass:
    - disposition == "actionable"
    - not protected
    - safety_tier in ("A", "B")
    - no blockers
    - recommended_action in EXECUTABLE_ACTION_TYPES
    """
    del policy

    if not isinstance(candidate, CleanupCandidate):
        return None

    if candidate.disposition != "actionable":
        return None
    if candidate.protected:
        return None
    if candidate.safety_tier not in _ELIGIBLE_TIERS:
        return None
    if candidate.blockers:
        return None
    if candidate.recommended_action not in EXECUTABLE_ACTION_TYPES:
        return None

    action_type = candidate.recommended_action
    recipe = get_recipe(candidate.native_cleanup_id) if candidate.native_cleanup_id else None
    planned_command: Optional[List[str]] = (
        list(recipe.native_cleanup_command)
        if (
            candidate.native_cleanup_available
            and recipe is not None
            and recipe.native_cleanup_command is not None
        )
        else None
    )

    impact_type = _compute_impact_type(candidate, disk_context=disk_context)
    storage_effect = _compute_storage_effect(action_type)
    reclaim_is_approximate = _is_approximate_reclaim(
        action_type,
        native_cleanup_id=candidate.native_cleanup_id,
        source=candidate.source,
    )
    requires_admin = _requires_admin_for_action(action_type, candidate.target)

    metadata: Dict[str, Any] = {
        "category": candidate.category,
        "safety_tier": candidate.safety_tier,
        "source": candidate.source,
        "confidence": candidate.confidence,
        "risk_score": candidate.risk,
        "benefit": candidate.benefit,
        "actionability": candidate.actionability,
        "estimated_reclaim_bytes": candidate.estimated_reclaim_bytes,
        "storage_effect": storage_effect,
        "reclaim_is_approximate": reclaim_is_approximate,
        "native_cleanup_id": candidate.native_cleanup_id,
        "planned_command": planned_command,
        "impact_type": impact_type,
        "evidence": list(candidate.evidence),
    }
    metadata.update(_capture_scan_stat(candidate.target))

    return ProposedAction(
        id=f"act-{candidate.id}",
        action_type=action_type,
        target=candidate.target,
        source_recommendation_id=candidate.id,
        risk=_map_risk_level(candidate.risk),
        reversible=candidate.reversible,
        requires_admin=requires_admin,
        description=_build_description(candidate, planned_command),
        metadata=metadata,
    )


def plan_actions(
    candidates: Sequence[CleanupCandidate],
    disk_context: Optional[Dict[str, Any]] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> List[ProposedAction]:
    """Plan ProposedAction objects for all eligible candidates in deterministic order."""
    planned: List[ProposedAction] = []
    for candidate in candidates:
        action = plan_action_from_candidate(
            candidate,
            disk_context=disk_context,
            policy=policy,
        )
        if action is not None:
            planned.append(action)
    return planned


def _planned_destination_path(
    action: ProposedAction,
    home_dir: Optional[str] = None,
) -> Optional[str]:
    if action.action_type not in ("move_to_trash", "quarantine_file"):
        return None
    effective_home = (
        os.path.normpath(os.path.expanduser(home_dir))
        if home_dir is not None
        else os.path.expanduser("~")
    )
    base = os.path.basename(action.target.rstrip("/")) or action.target
    subdir = ".Trash" if action.action_type == "move_to_trash" else os.path.join(".file_cleanup", "quarantine")
    return os.path.join(effective_home, subdir, base)


def format_dry_run_preview(
    action: ProposedAction,
    validation: ValidationResult,
    home_dir: Optional[str] = None,
) -> str:
    """
    Format a clear, multi-line dry-run preview describing what would happen
    or why the action is blocked. Strictly read-only.
    """
    lines: List[str] = []

    if not validation.valid:
        reason = validation.reason or "Validation failed"
        lines.append(f"BLOCKED: {reason}")
        lines.append(f"  Action ID:  {action.id}")
        lines.append(f"  Action:     {action.action_type}")
        lines.append(f"  Target:     {action.target}")
        lines.append(
            f"  Risk:       {action.risk} | Reversible: {action.reversible} "
            f"| Admin: {action.requires_admin}"
        )
        return "\n".join(lines)

    base = os.path.basename(action.target.rstrip("/")) or action.target
    dest_path = _planned_destination_path(action, home_dir=home_dir)

    if action.action_type == "move_to_trash":
        lines.append(f"WOULD MOVE {action.target} TO ~/.Trash/{base}")
        if home_dir is not None and dest_path is not None:
            lines.append(f"  Destination: {dest_path}")
    elif action.action_type == "quarantine_file":
        lines.append(f"WOULD QUARANTINE {action.target} TO ~/.file_cleanup/quarantine/{base}")
        if home_dir is not None and dest_path is not None:
            lines.append(f"  Destination: {dest_path}")
    elif action.action_type == "native_cleanup":
        planned_cmd = action.metadata.get("planned_command")
        if not planned_cmd:
            recipe = get_recipe(action.metadata.get("native_cleanup_id"))
            if recipe is not None and recipe.native_cleanup_command is not None:
                planned_cmd = list(recipe.native_cleanup_command)
        cmd_text = (
            " ".join(planned_cmd)
            if isinstance(planned_cmd, (list, tuple))
            and planned_cmd
            and all(isinstance(part, str) for part in planned_cmd)
            else action.target
        )
        lines.append(f"WOULD RUN (vendor-native): {cmd_text}")
    elif action.action_type == "clear_cache":
        lines.append(f"WOULD CLEAR CACHE: {action.target}")
    elif action.action_type == "disable_startup":
        lines.append(f"WOULD DISABLE STARTUP: {action.target}")
    else:
        lines.append(f"WOULD EXECUTE ({action.action_type}): {action.target}")

    lines.append(f"  Action ID:  {action.id}")
    lines.append(f"  Target:     {action.target}")

    reclaim_bytes = action.metadata.get("estimated_reclaim_bytes")
    if isinstance(reclaim_bytes, int) and not isinstance(reclaim_bytes, bool) and reclaim_bytes > 0:
        storage_effect = _compute_storage_effect(action.action_type, action.metadata)
        human_size = _format_bytes_human(reclaim_bytes)
        if storage_effect == "staged_for_undo":
            lines.append(
                f"  Staged:     ~{human_size} "
                "(moves on same volume; retained for undo until finalized/emptied)"
            )
        elif storage_effect == "immediate_vendor_reclaim":
            if _is_approximate_reclaim(action.action_type, metadata=action.metadata):
                lines.append(
                    f"  Reclaim:    ~{human_size} (approximate vendor-native free)"
                )
            else:
                lines.append(f"  Reclaim:    ~{human_size} (vendor-native)")
        else:
            lines.append(f"  Reclaim:    ~{human_size} ({reclaim_bytes:,} bytes)")

    impact_type = action.metadata.get("impact_type")
    meta_parts = [
        f"Risk: {action.risk}",
        f"Reversible: {action.reversible}",
        f"Admin: {action.requires_admin}",
    ]
    if isinstance(impact_type, str) and impact_type:
        meta_parts.append(f"Impact: {impact_type}")
    lines.append(f"  Details:    {' | '.join(meta_parts)}")
    lines.append("  Mode:       DRY-RUN ONLY (no filesystem changes or commands executed)")

    return "\n".join(lines)


def _build_preview_result(
    action: ProposedAction,
    validation: ValidationResult,
    home_dir: Optional[str] = None,
) -> ActionResult:
    message = format_dry_run_preview(action, validation, home_dir=home_dir)
    is_virtual = _is_virtual_vendor_target(action)
    original_path = None if is_virtual else action.target
    new_path = (
        _planned_destination_path(action, home_dir=home_dir)
        if validation.valid and not is_virtual
        else None
    )

    return ActionResult(
        success=validation.valid,
        dry_run=True,
        action_id=action.id,
        action_type=action.action_type,
        target=action.target,
        message=message,
        original_path=original_path,
        new_path=new_path,
        reversible=action.reversible,
        error=None if validation.valid else validation.reason,
    )


def preview_action(
    action: ProposedAction,
    snapshot: Optional[Dict[str, Any]] = None,
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
) -> ActionResult:
    """
    Validate a ProposedAction immediately and return a dry-run ActionResult
    with zero filesystem mutations and zero subprocess invocations.
    """
    validation = validate_action(
        action,
        snapshot=snapshot,
        home_dir=home_dir,
        allow_admin=allow_admin,
    )
    return _build_preview_result(action, validation, home_dir=home_dir)
