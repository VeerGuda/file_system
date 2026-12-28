#!/usr/bin/env python3
"""
main.py

Central Orchestrator and Diagnostic / Safe Cleanup CLI for the
File Cleanup / System Inspector (macOS Prototype).

Default operation (--scan, --dry-run, --actions, --history) is strictly
read-only: zero filesystem mutations, zero cleanup commands executed, and
zero history writes. Explicit single-action execution (--execute ACTION_ID)
and restore (--undo / --undo-last) are strictly opt-in, validated immediately
before execution, and logged to action history.
"""

import argparse
import inspect
import json
import math
import os
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# Add workspace directory to sys.path
WORKSPACE_DIR = os.path.dirname(os.path.abspath(__file__))
if WORKSPACE_DIR not in sys.path:
    sys.path.insert(0, WORKSPACE_DIR)

from Actions.executor import execute_action
from Actions.history import get_history_path, get_record_by_id, load_history
from Actions.models import ActionResult, ProposedAction, ValidationResult
from Actions.planner import (
    _build_preview_result,
    _compute_storage_effect,
    _is_approximate_reclaim,
    format_dry_run_preview,
    plan_actions,
)
from Actions.undo import undo_action, undo_last_action
from Actions.validator import validate_action
from Analysis.cleanup import (
    REVERSIBLE_STAGED_ACTIONS,
    analyze_cleanup,
    analyze_cleanup_intelligence,
)
from Analysis.performance import analyze_performance
from Analysis.policy import DEFAULT_POLICY, PolicyConfig
from Analysis.recipes import get_recipe
from Analysis.security import analyze_security
from models.recommendation import sort_recommendations
from models.snapshot import build_snapshot

_CATEGORY_LABELS: Dict[str, str] = {
    "vendor_managed_cache": "Vendor Cache",
    "developer_cache": "Developer Cache",
    "orphaned_cache": "Orphaned Cache",
    "cache": "Application Cache",
    "installer": "Leftover Installer",
    "temporary": "Temporary Data",
    "log": "Log Files",
    "trash": "Trash",
    "archive": "Archive",
    "startup_item": "Startup Item",
    "installed_app": "Installed App",
    "app_support": "Application Support",
    "device_backup": "Device Backup",
    "cloud_backed": "Cloud-Backed Data",
    "personal_file": "Personal File",
    "unknown": "Item",
}

_REVIEW_DEFAULT_LIMIT = 6
_INFORMATIONAL_DEFAULT_LIMIT = 5
_BLOCKED_DEFAULT_LIMIT = 5
_EVIDENCE_DEFAULT_LIMIT = 3
_HISTORY_DEFAULT_LIMIT = 20

_INTERNAL_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "Score summary:",
    "Confidence factors:",
    "Risk factors:",
    "Benefit factors:",
    "Actionability factors:",
    "Disposition ",
    "Matched cleanup recipe ",
)

_INVISIBLE_DIRECTIONALITY_CHARS = (
    "\u061c"
    "\u200e"
    "\u200f"
    "\u202a"
    "\u202b"
    "\u202c"
    "\u202d"
    "\u202e"
    "\u2066"
    "\u2067"
    "\u2068"
    "\u2069"
    "\ufeff"
)
_DISPLAY_TRANSLATION_TABLE = str.maketrans("", "", _INVISIBLE_DIRECTIONALITY_CHARS)


def format_bytes(bytes_val: Any) -> str:
    """Formats a byte count into a human-readable B, KB, MB, or GB string."""
    if bytes_val is None or isinstance(bytes_val, bool):
        return "0 B"
    try:
        val = float(bytes_val)
    except (TypeError, ValueError):
        return "0 B"
    if not math.isfinite(val) or val <= 0:
        return "0 B"
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.1f} MB"
    if val >= 1024:
        return f"{val / 1024:.1f} KB"
    return f"{int(round(val))} B"


def _scaled_to_bytes(val: Any, multiplier: int) -> int:
    if val is None or isinstance(val, bool):
        return 0
    try:
        fval = float(val)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(fval) or fval <= 0:
        return 0
    return int(round(fval * multiplier))


def _mb_to_bytes(mb_val: Any) -> int:
    return _scaled_to_bytes(mb_val, 1024 ** 2)


def _gb_to_bytes(gb_val: Any) -> int:
    return _scaled_to_bytes(gb_val, 1024 ** 3)


def _extract_bytes(mapping: Dict[str, Any], bytes_key: str, gb_key: str) -> Any:
    raw = mapping.get(bytes_key)
    return raw if raw is not None else _gb_to_bytes(mapping.get(gb_key, 0.0))


def _extract_optional_bytes(
    mapping: Dict[str, Any],
    bytes_key: str,
    gb_key: str,
) -> Optional[int]:
    """Return a non-negative byte count if bytes_key or gb_key is validly present, else None."""
    for key, scale in ((bytes_key, 1), (gb_key, 1024 ** 3)):
        raw = mapping.get(key)
        if (
            raw is not None
            and not isinstance(raw, bool)
            and isinstance(raw, (int, float))
            and math.isfinite(float(raw))
            and float(raw) >= 0.0
        ):
            return int(round(float(raw) * scale))
    return None


def _sanitize_display_text(value: Any) -> str:
    """Strip invisible Unicode directionality/formatting marks for clean terminal alignment."""
    if value is None:
        return ""
    return str(value).translate(_DISPLAY_TRANSLATION_TABLE)


def _filter_evidence_for_display(
    evidence: Optional[Sequence[Any]],
    show_all: bool = False,
) -> List[str]:
    """
    Filter internal scoring/debug/recipe-URL evidence lines for concise default terminal output.
    Returns all evidence lines unchanged when show_all=True, and falls back to the first
    non-empty line if filtering would otherwise hide all explanations.
    """
    items = [str(item) for item in (evidence or []) if item is not None]
    if show_all or not items:
        return items

    filtered = [
        note
        for note in items
        if note.strip() and not note.lstrip().startswith(_INTERNAL_EVIDENCE_PREFIXES)
    ]
    if filtered:
        return filtered

    for note in items:
        if note.strip():
            return [note]
    return []


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _get_int_field(obj: Any, name: str, default: int = 0) -> int:
    val = _get_field(obj, name, default)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    if not math.isfinite(float(val)) or val < 0:
        return default
    return int(round(val))


def _format_confidence(score: Any) -> str:
    if score is None or isinstance(score, bool) or not isinstance(score, (int, float)):
        return "Unknown"
    fval = float(score)
    if not math.isfinite(fval):
        return "Unknown"
    if fval >= 0.85:
        level = "High"
    elif fval >= 0.50:
        level = "Medium"
    else:
        level = "Low"
    return f"{level} ({fval:.2f})"


def _format_risk(score: Any) -> str:
    if score is None or isinstance(score, bool) or not isinstance(score, (int, float)):
        return "Unknown"
    fval = float(score)
    if not math.isfinite(fval):
        return "Unknown"
    if fval <= 0.25:
        level = "Low"
    elif fval <= 0.60:
        level = "Medium"
    else:
        level = "High"
    return f"{level} ({fval:.2f})"


def _format_candidate_label(candidate: Any) -> str:
    source = _get_field(candidate, "source")
    target = str(_get_field(candidate, "target", "") or "")
    category = str(_get_field(candidate, "category", "unknown") or "unknown")
    cat_label = _CATEGORY_LABELS.get(category, category.replace("_", " ").title())

    cleaned_source = _sanitize_display_text(source).strip() if isinstance(source, str) else ""
    if cleaned_source:
        name = cleaned_source
    elif "://" in target:
        name = _sanitize_display_text(target).strip()
    else:
        raw_name = os.path.basename(target.rstrip("/")) or target or "Unknown"
        name = _sanitize_display_text(raw_name).strip() or "Unknown"

    if cat_label.lower() in name.lower():
        return name
    return f"{name} ({cat_label})"


def _format_action_method(candidate: Any) -> str:
    action = _get_field(candidate, "recommended_action")
    native_id = _get_field(candidate, "native_cleanup_id")
    category = _get_field(candidate, "category")

    if action == "native_cleanup":
        recipe = get_recipe(native_id) if isinstance(native_id, str) and native_id else None
        if recipe is not None and recipe.native_cleanup_command:
            cmd = " ".join(recipe.native_cleanup_command)
            return f"Vendor-native cleanup ({cmd})"
        return "Vendor-native cleanup"
    if action == "move_to_trash":
        return "Move to Trash"
    if action == "clear_cache":
        return "Clear cache"
    if action == "quarantine_file":
        return "Quarantine file"
    if action == "disable_startup":
        return "Disable startup item"
    if action == "open_native_management":
        return "Review using native management"
    if action == "offload":
        return "Consider offloading"
    if action == "archive":
        return "Consider archiving"
    if action == "review":
        if category == "installed_app":
            return "Consider uninstalling"
        if category == "trash":
            return "Review Trash (empty manually if ready)"
        return "Review"
    if action is None:
        return "No cleanup action recommended"
    return str(action).replace("_", " ").capitalize()


def print_header(title: str, width: int = 80) -> None:
    """Prints a section header."""
    print("\n" + "=" * width)
    print(f" {title}")
    print("=" * width)


def _print_sub_header(title: str, width: int = 76) -> None:
    print(f"\n  {title}")
    print("  " + "-" * width)


def _emit_progress(stream: Optional[Any], message: str) -> None:
    if stream is not None:
        stream.write(f"{message}\n")
        stream.flush()


def _call_with_supported_kwargs(func: Callable[..., Any], **candidate_kwargs: Any) -> Any:
    """Invoke func passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(func)
    except (ValueError, TypeError):
        return func()

    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return func(**candidate_kwargs)

    accepted = {
        name: value
        for name, value in candidate_kwargs.items()
        if (param := sig.parameters.get(name)) is not None
        and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return func(**accepted)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser (read-only by default; opt-in execution & undo)."""
    parser = argparse.ArgumentParser(
        description=(
            "System Cleanup & Diagnostics Engine "
            "(macOS Prototype — read-only by default; opt-in reversible execution & undo)"
        )
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Run system diagnostics and cleanup intelligence scan (default behavior)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Preview validated read-only cleanup actions (or preview --execute / --undo) "
            "without modifying any files"
        ),
    )
    parser.add_argument(
        "--actions",
        action="store_true",
        help="Show planned safe actions with their exact Action ID (read-only preview list)",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="Display recorded action execution history (read-only; skips full system scan)",
    )
    parser.add_argument(
        "--undo-last",
        action="store_true",
        help=(
            "Undo the most recent reversible executed action "
            "(supports --dry-run and --json; skips full system scan)"
        ),
    )
    parser.add_argument(
        "--undo",
        metavar="ACTION_ID",
        type=str,
        default=None,
        help=(
            "Undo a specific reversible action by history ID or action ID "
            "(supports --dry-run and --json; skips full system scan)"
        ),
    )
    parser.add_argument(
        "--execute",
        metavar="ACTION_ID",
        type=str,
        default=None,
        help=(
            "Explicitly opt in to execute ONE planned safe action by its Action ID "
            "from a fresh scan (prompts for 'yes' confirmation unless --yes is passed; "
            "supports --dry-run)"
        ),
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip interactive confirmation prompt when paired with --execute (ignored otherwise)",
    )
    parser.add_argument(
        "--all",
        "-a",
        action="store_true",
        help="Show all candidates or history records without truncation",
    )
    parser.add_argument(
        "--json",
        "-j",
        action="store_true",
        help=(
            "Print complete report, planned actions, history, execution, or undo result "
            "as structured JSON"
        ),
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default=None,
        help="Save complete diagnostic report to a JSON file",
    )
    parser.add_argument(
        "--no-vendor-probes",
        action="store_true",
        help="Skip read-only vendor CLI probes (brew, npm, pip, docker) for faster/offline scans",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help=(
            "Fast scan mode: uses cached app metadata, high-value caches/Downloads/Trash, "
            "and vendor probes; skips broad large-file walks and deep associated-data walks"
        ),
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help=(
            "Full deep scan mode (default): full software inventory, associated data, "
            "broad large-file scan, orphaned Application Support, and all vendor inspectors"
        ),
    )
    parser.add_argument(
        "--workers",
        metavar="N",
        type=int,
        default=4,
        help=(
            "Bounded worker count for read-only parallel collection/probes "
            "(integer >= 1, default: 4; use 1 for single-threaded)"
        ),
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable selective app metadata caching for a fresh uncached scan",
    )
    return parser


def run_diagnostics(
    snapshot: Optional[Dict[str, Any]] = None,
    *,
    include_vendor_probes: bool = True,
    include_local_inspections: bool = True,
    dry_run: bool = False,
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    progress_stream: Optional[Any] = None,
    mode: str = "deep",
    max_workers: int = 4,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """
    Execute the strictly read-only diagnostic, cleanup intelligence, and optional
    dry-run action preview pipeline. Never mutates files or runs cleanup commands.
    """
    if mode not in ("quick", "deep"):
        raise ValueError(f"Invalid scan mode: {mode!r}. Expected 'quick' or 'deep'.")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be an integer >= 1")

    if snapshot is None:
        _emit_progress(
            progress_stream,
            f"[1/4] Collecting system telemetry, processes, software, startup, and storage ({mode} scan)...",
        )

        def _on_snapshot_stage(stage_label: str) -> None:
            _emit_progress(progress_stream, f"    ✓ {stage_label}")

        snapshot = _call_with_supported_kwargs(
            build_snapshot,
            mode=mode,
            use_cache=use_cache,
            max_workers=max_workers,
            home_dir=home_dir,
            progress_callback=_on_snapshot_stage,
        )
    else:
        _emit_progress(progress_stream, "[1/4] Using provided system snapshot...")

    _emit_progress(progress_stream, "[2/4] Running performance, cleanup, and security analyzers...")
    perf_findings = analyze_performance(snapshot)
    cleanup_findings = analyze_cleanup(snapshot)
    sec_findings = analyze_security(snapshot)
    all_recommendations = sort_recommendations(perf_findings + cleanup_findings + sec_findings)

    probe_note = "" if include_vendor_probes else " (vendor probes skipped)"
    _emit_progress(
        progress_stream,
        f"[3/4] Running read-only cleanup intelligence pipeline{probe_note}...",
    )
    intelligence = analyze_cleanup_intelligence(
        snapshot,
        home_dir=home_dir,
        policy=policy,
        include_vendor_probes=include_vendor_probes,
        include_local_inspections=include_local_inspections,
        max_workers=max_workers,
        mode=mode,
    )

    stage4_msg = (
        "[4/4] Planning and validating dry-run action previews (read-only)..."
        if dry_run
        else "[4/4] Planning read-only cleanup actions..."
    )
    _emit_progress(progress_stream, stage4_msg)
    planned_actions = plan_actions(
        intelligence["actionable"],
        disk_context=intelligence.get("disk_context"),
        policy=policy,
    )

    dry_run_entries: List[Tuple[ProposedAction, ValidationResult, ActionResult]] = []
    dry_run_results: List[ActionResult] = []
    if dry_run:
        for action in planned_actions:
            validation = validate_action(action, snapshot=snapshot, home_dir=home_dir)
            result = _build_preview_result(action, validation, home_dir=home_dir)
            dry_run_entries.append((action, validation, result))
            dry_run_results.append(result)

    return {
        "scan_mode": mode,
        "snapshot": snapshot,
        "perf_findings": perf_findings,
        "cleanup_findings": cleanup_findings,
        "sec_findings": sec_findings,
        "all_recommendations": all_recommendations,
        "intelligence": intelligence,
        "planned_actions": planned_actions,
        "dry_run_entries": dry_run_entries,
        "dry_run_results": dry_run_results,
    }


def serialize_cleanup_intelligence(intelligence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Serialize cleanup intelligence buckets and summaries into JSON-safe structures."""
    intel = intelligence if isinstance(intelligence, dict) else {}

    def _serialize_candidates(items: Any) -> List[Dict[str, Any]]:
        return [
            item.to_dict() if hasattr(item, "to_dict") else item
            for item in (items or [])
        ]

    return {
        "summary": dict(intel.get("summary", {})),
        "disk_context": dict(intel.get("disk_context", {})),
        "actionable": _serialize_candidates(intel.get("actionable", [])),
        "review": _serialize_candidates(intel.get("review", [])),
        "informational": _serialize_candidates(intel.get("informational", [])),
        "blocked": _serialize_candidates(intel.get("blocked", [])),
        "top_recommendations": _serialize_candidates(intel.get("top_recommendations", [])),
        "previews": list(intel.get("previews", [])),
    }


def build_json_report(diagnostics: Dict[str, Any]) -> Dict[str, Any]:
    """Build the complete backward-compatible JSON report payload."""
    snapshot = diagnostics.get("snapshot", {})
    perf_findings = diagnostics.get("perf_findings", [])
    cleanup_findings = diagnostics.get("cleanup_findings", [])
    sec_findings = diagnostics.get("sec_findings", [])
    all_recommendations = diagnostics.get("all_recommendations")
    if all_recommendations is None:
        all_recommendations = sort_recommendations(
            list(perf_findings) + list(cleanup_findings) + list(sec_findings)
        )

    planned_actions = diagnostics.get("planned_actions", [])
    dry_run_results = diagnostics.get("dry_run_results", [])

    return {
        "timestamp": snapshot.get("timestamp"),
        "scan_mode": diagnostics.get("scan_mode", "deep"),
        "system_vitals": snapshot.get("system"),
        "recommendations": {
            "total_count": len(all_recommendations),
            "performance": perf_findings,
            "cleanup": cleanup_findings,
            "security": sec_findings,
        },
        "cleanup_intelligence": serialize_cleanup_intelligence(diagnostics.get("intelligence")),
        "planned_actions": [
            a.to_dict() if hasattr(a, "to_dict") else a for a in planned_actions
        ],
        "dry_run_results": [
            r.to_dict() if hasattr(r, "to_dict") else r for r in dry_run_results
        ],
        "snapshot": snapshot,
    }


def _coerce_validation(item: Any) -> Optional[ValidationResult]:
    if isinstance(item, ValidationResult):
        return item
    if isinstance(item, ActionResult):
        return ValidationResult(valid=item.success, reason=item.error)
    return None


def _resolve_dry_run_pairs(
    planned_actions: Sequence[ProposedAction],
    dry_run_entries: Optional[Any],
    home_dir: Optional[str] = None,
) -> List[Tuple[ProposedAction, ValidationResult]]:
    """Normalize supported dry_run_entries shapes into (ProposedAction, ValidationResult) pairs."""
    actions = list(planned_actions or [])
    if dry_run_entries is None:
        return [(action, validate_action(action, home_dir=home_dir)) for action in actions]

    if isinstance(dry_run_entries, dict):
        return [
            (
                action,
                _coerce_validation(dry_run_entries.get(action.id))
                or validate_action(action, home_dir=home_dir),
            )
            for action in actions
        ]

    entries = list(dry_run_entries)
    if not entries:
        return []

    resolved: List[Tuple[ProposedAction, ValidationResult]] = []
    for idx, entry in enumerate(entries):
        if isinstance(entry, tuple) and len(entry) >= 2:
            val = _coerce_validation(entry[1])
            if val is not None:
                resolved.append((entry[0], val))
        elif isinstance(entry, dict) and "action" in entry:
            action = entry["action"]
            val = (
                _coerce_validation(entry.get("validation"))
                or _coerce_validation(entry.get("result"))
                or validate_action(action, home_dir=home_dir)
            )
            resolved.append((action, val))
        elif idx < len(actions):
            val = _coerce_validation(entry)
            if val is not None:
                resolved.append((actions[idx], val))

    return resolved


def render_planned_actions(
    planned_actions: Sequence[ProposedAction],
    dry_run_entries: Optional[Any] = None,
    home_dir: Optional[str] = None,
) -> None:
    """
    Render the strictly read-only list of planned safe actions along with their
    exact Action IDs for explicit opt-in preview or execution.
    """
    print_header("PLANNED SAFE ACTIONS (READ-ONLY — NO FILES MODIFIED)")

    pairs = _resolve_dry_run_pairs(planned_actions, dry_run_entries, home_dir=home_dir)
    if not pairs:
        print("  No planned safe actions available.")
        return

    ready_count = 0
    blocked_count = 0
    for idx, (action, validation) in enumerate(pairs, 1):
        if validation.valid:
            ready_count += 1
            status = "READY"
        else:
            blocked_count += 1
            status = f"BLOCKED: {validation.reason or 'Validation failed'}"

        desc = _sanitize_display_text(action.description or action.action_type)
        print(f"  {idx}. [{status}] {desc}")
        print(f"     Action ID:  {action.id}")
        print(f"     Action:     {action.action_type}")
        print(f"     Target:     {action.target}")
        reclaim_bytes = _get_int_field(action.metadata, "estimated_reclaim_bytes")
        if reclaim_bytes > 0:
            storage_effect = _compute_storage_effect(action.action_type, action.metadata)
            if storage_effect == "staged_for_undo":
                print(
                    f"     Staged:     ~{format_bytes(reclaim_bytes)} "
                    "(moves on same volume; retained for undo until finalized/emptied)"
                )
            elif storage_effect == "immediate_vendor_reclaim":
                is_approx = _is_approximate_reclaim(action.action_type, metadata=action.metadata)
                suffix = "(approximate vendor-native free)" if is_approx else "(vendor-native)"
                print(f"     Reclaim:    ~{format_bytes(reclaim_bytes)} {suffix}")
            else:
                print(f"     Reclaim:    ~{format_bytes(reclaim_bytes)}")
        print(
            f"     Details:    Risk: {action.risk} | Reversible: {action.reversible} "
            f"| Admin: {action.requires_admin}"
        )
        print()

    print(
        f"  Summary: {ready_count} ready, {blocked_count} blocked "
        "(0 files modified, 0 commands executed)."
    )
    if ready_count > 0:
        print("  Tip: preview one action with: python main.py --execute <ACTION_ID> --dry-run")
        print("  Tip: execute one action with: python main.py --execute <ACTION_ID>")


def render_history(
    records: Sequence[Dict[str, Any]],
    show_all: bool = False,
) -> None:
    """Render recorded action execution history in read-only terminal format."""
    print_header("ACTION EXECUTION HISTORY (READ-ONLY)")

    items = list(records or [])
    if not items:
        print("  No recorded actions found in history.")
        return

    # Display newest records first.
    ordered = list(reversed(items))
    limit = len(ordered) if show_all else _HISTORY_DEFAULT_LIMIT
    displayed = ordered[:limit]

    undoable_count = sum(
        1
        for rec in items
        if rec.get("success") is True
        and rec.get("reversible") is True
        and rec.get("undone") is False
    )

    for idx, rec in enumerate(displayed, 1):
        if rec.get("undone") is True:
            status = "UNDONE"
        elif rec.get("success") is True:
            status = "SUCCESS"
        else:
            status = "FAILED"

        rec_id = rec.get("id") or "-"
        act_id = rec.get("action_id") or "-"
        ts = rec.get("timestamp") or "Unknown"
        act_type = rec.get("action_type") or "unknown"
        reversible = bool(rec.get("reversible"))

        print(f"  {idx}. [{status}] {act_type}  ({ts})")
        print(f"     History ID: {rec_id}")
        print(f"     Action ID:  {act_id}")
        if rec.get("target"):
            print(f"     Target:     {rec['target']}")
        if rec.get("original_path") and rec.get("original_path") != rec.get("target"):
            print(f"     Original:   {rec['original_path']}")
        if rec.get("new_path"):
            print(f"     Moved To:   {rec['new_path']}")
        print(f"     Reversible: {reversible}")
        if rec.get("message"):
            print(f"     Message:    {rec['message']}")
        if rec.get("error"):
            print(f"     Error:      {rec['error']}")
        if rec.get("undone") is True and rec.get("undone_at"):
            print(f"     Undone At:  {rec['undone_at']}")
        print()

    if len(ordered) > limit:
        print(f"  ... and {len(ordered) - limit} older record(s) (use --all to view all)")

    print(f"  Summary: {len(items)} recorded action(s), {undoable_count} reversible and undoable.")
    if undoable_count > 0:
        print("  Tip: preview undo with: python main.py --undo-last --dry-run")
        print("  Tip: undo specific record with: python main.py --undo <HISTORY_ID>")


def _emit_cli_error(message: str, as_json: bool = False, extra: Optional[Dict[str, Any]] = None) -> None:
    if as_json:
        payload: Dict[str, Any] = {"success": False, "error": message}
        if extra:
            payload.update(extra)
        print(json.dumps(payload, indent=2, default=str))
    else:
        print(f"Error: {message}", file=sys.stderr)


def handle_history_command(
    as_json: bool = False,
    show_all: bool = False,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
) -> int:
    """Strictly read-only handler for `--history`. Never runs a system scan."""
    try:
        records = load_history(history_path=history_path, home_dir=home_dir)
    except (ValueError, OSError) as exc:
        err = str(exc) or exc.__class__.__name__
        _emit_cli_error(f"Failed to read action history: {err}", as_json=as_json)
        return 1

    if as_json:
        effective_path = history_path if history_path is not None else get_history_path(home_dir=home_dir)
        payload = {
            "history_path": effective_path,
            "count": len(records),
            "records": records,
        }
        print(json.dumps(payload, indent=2, default=str))
        return 0

    render_history(records, show_all=show_all)
    return 0


def handle_undo_command(
    action_id: Optional[str] = None,
    dry_run: bool = False,
    as_json: bool = False,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
) -> int:
    """Handler for `--undo-last` and `--undo ACTION_ID`. Never runs a system scan."""
    if action_id is None:
        result = undo_last_action(
            dry_run=dry_run,
            home_dir=home_dir,
            history_path=history_path,
        )
    else:
        if not isinstance(action_id, str) or not action_id.strip():
            _emit_cli_error("Action ID for --undo must be a non-empty string.", as_json=as_json)
            return 1
        result = undo_action(
            action_id.strip(),
            dry_run=dry_run,
            home_dir=home_dir,
            history_path=history_path,
        )

    if as_json:
        print(json.dumps(result.to_dict(), indent=2, default=str))
        return 0 if result.success else 1

    if dry_run:
        print_header("UNDO ACTION PREVIEW (DRY-RUN — NO FILES MODIFIED)")
    else:
        print_header("UNDO ACTION RESULT")

    if result.success:
        status = "DRY-RUN OK" if dry_run else "RESTORED"
    else:
        status = "FAILED"

    print(f"  Status:     {status}")
    if result.action_id:
        print(f"  Record ID:  {result.action_id}")
    print(f"  Action:     {result.action_type}")
    if result.original_path:
        print(f"  From:       {result.original_path}")
    if result.new_path:
        print(f"  To:         {result.new_path}")
    print(f"  Message:    {result.message}")
    if result.error:
        print(f"  Error:      {result.error}")
    if dry_run and result.success:
        print("  Tip: re-run without --dry-run to restore this item.")

    return 0 if result.success else 1


def handle_execute_command(
    action_id: str,
    dry_run: bool = False,
    assume_yes: bool = False,
    as_json: bool = False,
    include_vendor_probes: bool = True,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
    input_fn: Callable[[str], str] = input,
    mode: str = "deep",
    max_workers: int = 4,
    use_cache: bool = True,
) -> int:
    """
    Explicitly opt in to execute ONE planned safe action matching `action_id`
    from a fresh scan. Validates before execution and requires explicit 'yes'
    confirmation unless `assume_yes=True` or `dry_run=True`.
    """
    if not isinstance(action_id, str) or not action_id.strip():
        _emit_cli_error("Action ID for --execute must be a non-empty string.", as_json=as_json)
        return 1

    target_action_id = action_id.strip()
    progress_stream = sys.stderr
    _emit_progress(
        progress_stream,
        f"Running fresh read-only scan to locate planned action '{target_action_id}'...",
    )

    diagnostics = run_diagnostics(
        include_vendor_probes=include_vendor_probes,
        dry_run=True,
        home_dir=home_dir,
        progress_stream=progress_stream,
        mode=mode,
        max_workers=max_workers,
        use_cache=use_cache,
    )

    matched_entry: Optional[Tuple[ProposedAction, ValidationResult, ActionResult]] = None
    for entry in diagnostics["dry_run_entries"]:
        if entry[0].id == target_action_id:
            matched_entry = entry
            break

    if matched_entry is None:
        err = (
            f"Action ID '{target_action_id}' was not found among current planned actionable "
            "proposals (it may be invalid, stale, or not actionable/blocked). "
            "Run with --actions to view current Action IDs."
        )
        _emit_cli_error(
            err,
            as_json=as_json,
            extra={"dry_run": dry_run, "action_id": target_action_id, "message": err},
        )
        return 1

    action, validation, preview_result = matched_entry
    preview_text = format_dry_run_preview(action, validation, home_dir=home_dir)

    if not validation.valid:
        if as_json:
            print(json.dumps(preview_result.to_dict(), indent=2, default=str))
        else:
            print_header("ACTION EXECUTION BLOCKED (NO FILES MODIFIED)")
            print(preview_text)
            print(
                f"\n  Action '{action.id}' failed pre-execution validation and was not executed."
            )
        return 1

    if not as_json:
        print_header("PLANNED ACTION PREVIEW")
        print(preview_text)
    elif not dry_run and not assume_yes:
        # Keep stdout reserved for JSON while still showing the user what they are confirming.
        sys.stderr.write(f"{preview_text}\n")
        sys.stderr.flush()

    if dry_run:
        if as_json:
            print(json.dumps(preview_result.to_dict(), indent=2, default=str))
        else:
            print("\n  Dry-run only — action was NOT executed (0 files modified, 0 commands executed).")
        return 0

    if not assume_yes:
        prompt = "Type 'yes' to execute this action: "
        try:
            if as_json and input_fn is input:
                sys.stderr.write(prompt)
                sys.stderr.flush()
                response = input()
            else:
                response = input_fn(prompt)
        except (EOFError, KeyboardInterrupt):
            response = ""

        if not isinstance(response, str) or response.strip().lower() != "yes":
            cancel_msg = "Execution cancelled by user (0 files modified, 0 commands executed)."
            if as_json:
                print(
                    json.dumps(
                        {
                            "success": False,
                            "cancelled": True,
                            "dry_run": False,
                            "action_id": action.id,
                            "action_type": action.action_type,
                            "target": action.target,
                            "message": cancel_msg,
                            "error": None,
                        },
                        indent=2,
                        default=str,
                    )
                )
            else:
                print(f"\n  {cancel_msg}")
            return 1

    result = execute_action(
        action,
        dry_run=False,
        snapshot=diagnostics["snapshot"],
        home_dir=home_dir,
        history_path=history_path,
    )

    history_id: Optional[str] = None
    if result.success:
        try:
            rec = get_record_by_id(action.id, history_path=history_path, home_dir=home_dir)
            if (
                isinstance(rec, dict)
                and rec.get("action_id") == action.id
                and rec.get("undone") is False
                and rec.get("new_path") == result.new_path
                and isinstance(rec.get("id"), str)
                and rec["id"].strip()
            ):
                history_id = rec["id"]
        except (ValueError, OSError):
            history_id = None

    undo_ref = history_id or result.action_id

    if as_json:
        payload = result.to_dict()
        if history_id is not None:
            payload["history_id"] = history_id
        print(json.dumps(payload, indent=2, default=str))
        return 0 if result.success else 1

    print_header("ACTION EXECUTION RESULT")
    print(f"  Status:     {'SUCCESS' if result.success else 'FAILED'}")
    print(f"  Action ID:  {result.action_id}")
    if history_id is not None:
        print(f"  History ID: {history_id}")
    print(f"  Action:     {result.action_type}")
    print(f"  Target:     {result.target}")
    if result.original_path:
        print(f"  From:       {result.original_path}")
    if result.new_path:
        print(f"  To:         {result.new_path}")
    print(f"  Reversible: {result.reversible}")
    print(f"  Message:    {result.message}")
    if result.error:
        print(f"  Error:      {result.error}")
    if result.success and result.reversible:
        print(f"  Tip: undo with: python main.py --undo {undo_ref}")

    return 0 if result.success else 1


def render_dry_run_preview(
    planned_actions: Sequence[ProposedAction],
    dry_run_entries: Optional[Any] = None,
    home_dir: Optional[str] = None,
) -> None:
    """
    Render the strictly read-only dry-run action preview section using
    format_dry_run_preview(action, validation) for each planned action.
    """
    print_header("DRY-RUN ACTION PREVIEW (READ-ONLY — NO FILES MODIFIED)")

    pairs = _resolve_dry_run_pairs(planned_actions, dry_run_entries, home_dir=home_dir)
    if not pairs:
        print("  No actionable cleanup actions to preview.")
        return

    valid_count = 0
    blocked_count = 0
    for idx, (action, validation) in enumerate(pairs, 1):
        if validation.valid:
            valid_count += 1
        else:
            blocked_count += 1

        preview_text = format_dry_run_preview(action, validation, home_dir=home_dir)
        lines = preview_text.splitlines()
        if lines:
            print(f"  {idx}. {lines[0]}")
            for line in lines[1:]:
                print(f"     {line}")
        print()

    print(
        f"  Summary: {valid_count} validated preview(s), {blocked_count} blocked "
        "(0 files modified, 0 commands executed)."
    )


def render_report(
    snapshot: Dict[str, Any],
    perf_findings: Sequence[Dict[str, Any]],
    cleanup_findings: Sequence[Dict[str, Any]],
    sec_findings: Sequence[Dict[str, Any]],
    intelligence: Optional[Dict[str, Any]] = None,
    show_all: bool = False,
    dry_run: bool = False,
    planned_actions: Optional[Sequence[ProposedAction]] = None,
    dry_run_entries: Optional[Any] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    home_dir: Optional[str] = None,
) -> None:
    """
    Render the executive and Section 28 tiered terminal diagnostic report to stdout.
    Strictly read-only.
    """
    del cleanup_findings  # Preserved in signature for backward compatibility; Section 6 uses intelligence.

    system = snapshot.get("system", {})
    cpu_pct = system.get("cpu_percent", 0.0)
    mem = system.get("memory", {})
    disk = system.get("disk", {})
    uptime_info = system.get("uptime", {})

    app_inventory = snapshot.get("application_inventory", [])
    files_summary = snapshot.get("files", {}).get("summary", {})
    startup_entries = snapshot.get("startup_entries", [])

    intel = intelligence if isinstance(intelligence, dict) else {}
    actionable = list(intel.get("actionable", []))
    review = list(intel.get("review", []))
    informational = list(intel.get("informational", []))
    blocked = list(intel.get("blocked", []))
    summary = intel.get("summary") or {}

    actionable_count = summary.get("actionable_count", len(actionable))
    review_count = summary.get("review_count", len(review))
    informational_count = summary.get("informational_count", len(informational))
    blocked_count = summary.get("blocked_count", len(blocked))
    actionable_reclaim_bytes = summary.get(
        "actionable_reclaim_bytes",
        sum(_get_int_field(c, "estimated_reclaim_bytes") for c in actionable),
    )
    immediate_reclaim_bytes = summary.get(
        "immediate_reclaim_bytes",
        sum(
            _get_int_field(c, "estimated_reclaim_bytes")
            for c in actionable
            if _get_field(c, "recommended_action") == "native_cleanup"
        ),
    )
    staged_for_undo_bytes = summary.get(
        "staged_for_undo_bytes",
        sum(
            _get_int_field(c, "estimated_reclaim_bytes")
            for c in actionable
            if _get_field(c, "recommended_action") in REVERSIBLE_STAGED_ACTIONS
        ),
    )
    review_reclaim_bytes = summary.get(
        "review_reclaim_bytes",
        sum(_get_int_field(c, "estimated_reclaim_bytes") for c in review),
    )

    # 1. System Health & Vitals
    print_header("1. SYSTEM HEALTH & VITALS")
    mem_used_bytes = _extract_bytes(mem, "used_bytes", "used_gb")
    mem_total_bytes = _extract_bytes(mem, "total_bytes", "total_gb")
    mem_avail_bytes = _extract_optional_bytes(mem, "available_bytes", "available_gb")
    mem_comp_bytes = _extract_bytes(mem, "compressed_bytes", "compressed_gb")
    disk_used_bytes = _extract_bytes(disk, "used_bytes", "used_gb")
    disk_free_bytes = _extract_bytes(disk, "free_bytes", "free_gb")

    mem_parts = [f"{format_bytes(mem_used_bytes)} used / {format_bytes(mem_total_bytes)} total"]
    if mem_avail_bytes is not None:
        mem_parts.append(f"{format_bytes(mem_avail_bytes)} available")
    mem_parts.append(f"{format_bytes(mem_comp_bytes)} compressed")
    mem_detail = ", ".join(mem_parts)

    print(f"  • CPU Utilization:   {cpu_pct:.1f}%")
    print(f"  • Memory Usage:      {mem.get('used_percent', 0.0):.1f}% ({mem_detail})")
    print(
        f"  • Primary Storage:   {disk.get('used_percent', 0.0):.1f}% full "
        f"({format_bytes(disk_used_bytes)} used / {format_bytes(disk_free_bytes)} free)"
    )
    print(f"  • System Uptime:     {uptime_info.get('formatted', 'Unknown')}")

    # 2. Top Active Applications
    print_header("2. ACTIVE RESOURCE-CONSUMING APPLICATIONS")
    running_apps = [a for a in app_inventory if a.get("running")]
    running_sorted = sorted(
        running_apps,
        key=lambda x: (x.get("cpu_percent", 0.0), x.get("mem_percent", 0.0)),
        reverse=True,
    )

    print(f"{'APPLICATION':<28} {'CPU%':<8} {'MEM%':<8} {'PROCS':<8} {'STORAGE FOOTPRINT':<18} {'STATUS'}")
    print("-" * 80)
    app_limit = len(running_sorted) if show_all else 6
    for a in running_sorted[:app_limit]:
        raw_name = a.get("name")
        name = (
            _sanitize_display_text(raw_name if raw_name is not None else "Unknown").strip()[:26]
            or "Unknown"
        )
        cpu = f"{a.get('cpu_percent', 0.0):.1f}%"
        mem_str = f"{a.get('mem_percent', 0.0):.1f}%"
        procs = str(a.get("process_count", 1))
        total_mb = a.get("total_size_mb", 0.0)
        footprint_bytes = _mb_to_bytes(total_mb)
        if footprint_bytes == 0:
            footprint_bytes = int(
                round((a.get("app_size_bytes") or 0) + (a.get("data_size_bytes") or 0))
            )
        tot_sz = format_bytes(footprint_bytes)
        status = "Installed App" if a.get("installed") else "System/CLI"
        print(f"{name:<28} {cpu:<8} {mem_str:<8} {procs:<8} {tot_sz:<18} {status}")
    if len(running_sorted) > app_limit:
        print(f"  ... and {len(running_sorted) - app_limit} more (use --all to view all)")

    # 3. Startup & Persistence Daemons
    print_header("3. STARTUP & PERSISTENCE SERVICES")
    active_daemons = [s for s in startup_entries if s.get("is_running")]
    auto_start_total = len([s for s in startup_entries if s.get("run_at_load") or s.get("keep_alive")])

    print(f"  • Total Configured Services:  {len(startup_entries)}")
    print(f"  • Auto-Start on Boot/Login:   {auto_start_total}")
    print(f"  • Currently Executing in RAM: {len(active_daemons)}")

    if active_daemons:
        print(f"\n  {'ACTIVE DAEMON':<35} {'TYPE':<15} {'PID':<8} {'DEVELOPER'}")
        print("  " + "-" * 75)
        for d in active_daemons:
            label = _sanitize_display_text(d.get("label", "")).strip()[:33]
            stype = str(d.get("type", ""))
            pid = str(d.get("pid", "-"))
            dev = _sanitize_display_text(d.get("developer", "Unknown")).strip()[:22]
            print(f"  {label:<35} {stype:<15} {pid:<8} {dev}")

    # 4. Storage Hygiene Summary (strictly separated buckets)
    print_header("4. STORAGE HYGIENE SUMMARY")
    print(
        f"  • High-Confidence Actionable Space: "
        f"{format_bytes(actionable_reclaim_bytes)} ({actionable_count} items)"
    )
    print(
        f"  ├─ Immediate Vendor Reclaim:     ~{format_bytes(immediate_reclaim_bytes)} "
        "(frees disk space immediately; approximate for GC tools)"
    )
    print(
        f"  └─ Staged for Undo (Reversible): {format_bytes(staged_for_undo_bytes)} "
        "(stays on same volume until emptied/finalized)"
    )
    print(
        f"  • Manual Review Space:              "
        f"{format_bytes(review_reclaim_bytes)} ({review_count} items)"
    )
    print(f"  • Blocked Candidates:               {blocked_count} items")
    if informational_count:
        print(f"  • Informational Items:              {informational_count} items")

    dev_caches_bytes = _mb_to_bytes(files_summary.get("dev_caches_mb", 0.0))
    large_files_bytes = _mb_to_bytes(files_summary.get("large_files_total_mb", 0.0))
    installers_count = len(snapshot.get("files", {}).get("downloads", {}).get("installers", []))
    print(f"  • Rebuildable Developer Caches:     {format_bytes(dev_caches_bytes)}")
    print(f"  • Leftover Installers in Downloads: {installers_count} files")
    print(
        f"  • Tracked Large Files (>=100 MB):   "
        f"{files_summary.get('large_files_count', 0)} files ({format_bytes(large_files_bytes)})"
    )

    # 5. Performance Findings
    print_header("5. PERFORMANCE FINDINGS & BOTTLENECK DIAGNOSIS")
    if perf_findings:
        for i, f in enumerate(perf_findings, 1):
            sev = str(f.get("severity", "info")).upper()
            title = _sanitize_display_text(f.get("title", ""))
            reason = f.get("reason", "")
            print(f"  {i}. [{sev}] {title}")
            print(f"     Why: {reason}")
            print()
    else:
        print("  No critical performance bottlenecks identified.")

    # 6. Cleanup Intelligence Report (Section 28 Format)
    print_header("6. CLEANUP INTELLIGENCE REPORT")

    # 6a. TOP CLEANUP OPPORTUNITIES
    _print_sub_header(f"TOP CLEANUP OPPORTUNITIES ({len(actionable)})")
    if actionable:
        act_limit = len(actionable) if show_all else policy.top_recommendations_limit
        for i, cand in enumerate(actionable[:act_limit], 1):
            label = _format_candidate_label(cand)
            reclaim_bytes = _get_int_field(cand, "estimated_reclaim_bytes")
            conf_str = _format_confidence(_get_field(cand, "confidence"))
            risk_str = _format_risk(_get_field(cand, "risk"))
            action_str = _format_action_method(cand)
            target = _get_field(cand, "target", "")
            evidence = _filter_evidence_for_display(
                _get_field(cand, "evidence", []),
                show_all=show_all,
            )
            ev_items = evidence if show_all else evidence[:_EVIDENCE_DEFAULT_LIMIT]

            print(f"  {i}. {label}")
            print(f"     Reclaimable:     {format_bytes(reclaim_bytes)}")
            print(f"     Confidence:      {conf_str}  |  Risk: {risk_str}")
            print(f"     Action / Method: {action_str}")
            print(f"     Target:          {target}")
            if ev_items:
                print("     Evidence:")
                for note in ev_items:
                    print(f"       - {note}")
            print()

        if len(actionable) > act_limit:
            print(f"  ... and {len(actionable) - act_limit} more (use --all to view all)")
        if not dry_run:
            print("  Tip: run with --dry-run to preview validated actions (read-only).")
    else:
        print("  No high-confidence actionable cleanup opportunities found.")

    # 6b. REVIEW
    _print_sub_header(f"REVIEW ({len(review)})")
    if review:
        rev_limit = len(review) if show_all else _REVIEW_DEFAULT_LIMIT
        for i, cand in enumerate(review[:rev_limit], 1):
            label = _format_candidate_label(cand)
            size_bytes = _get_int_field(cand, "size_bytes")
            reclaim_bytes = _get_int_field(cand, "estimated_reclaim_bytes")
            risk_str = _format_risk(_get_field(cand, "risk"))
            action_str = _format_action_method(cand)
            target = _get_field(cand, "target", "")
            evidence = _filter_evidence_for_display(
                _get_field(cand, "evidence", []),
                show_all=show_all,
            )
            ev_items = evidence if show_all else evidence[:1]

            if size_bytes > 0 and reclaim_bytes > 0 and size_bytes != reclaim_bytes:
                size_line = (
                    f"Size: {format_bytes(size_bytes)} | "
                    f"Reclaimable: {format_bytes(reclaim_bytes)}"
                )
            else:
                size_line = f"Size / Reclaimable: {format_bytes(reclaim_bytes or size_bytes)}"

            print(f"  {i}. {label}")
            print(f"     {size_line}  |  Risk: {risk_str}")
            print(f"     Action: {action_str}")
            print(f"     Target: {target}")
            if ev_items:
                if len(ev_items) == 1:
                    print(f"     Evidence: {ev_items[0]}")
                else:
                    print("     Evidence:")
                    for note in ev_items:
                        print(f"       - {note}")
            print()

        if len(review) > rev_limit:
            print(f"  ... and {len(review) - rev_limit} more (use --all to view all)")
    else:
        print("  No manual review candidates.")

    # 6c. INFORMATIONAL
    _print_sub_header(f"INFORMATIONAL ({len(informational)})")
    if informational:
        info_limit = len(informational) if show_all else _INFORMATIONAL_DEFAULT_LIMIT
        for i, cand in enumerate(informational[:info_limit], 1):
            label = _format_candidate_label(cand)
            size_bytes = _get_int_field(cand, "size_bytes")
            target = _get_field(cand, "target", "")
            evidence = _filter_evidence_for_display(
                _get_field(cand, "evidence", []),
                show_all=show_all,
            )
            reason = evidence[0] if evidence else "Informational only; below cleanup threshold."

            print(f"  {i}. {label} — Size: {format_bytes(size_bytes)}")
            print("     Action: No cleanup action recommended")
            print(f"     Target: {target}")
            print(f"     Reason: {reason}")
            print()

        if len(informational) > info_limit:
            print(f"  ... and {len(informational) - info_limit} more (use --all to view all)")
    else:
        print("  No informational items.")

    # 6d. BLOCKED
    _print_sub_header(f"BLOCKED ({len(blocked)})")
    if blocked:
        blk_limit = len(blocked) if show_all else _BLOCKED_DEFAULT_LIMIT
        for i, cand in enumerate(blocked[:blk_limit], 1):
            label = _format_candidate_label(cand)
            size_bytes = _get_int_field(cand, "size_bytes")
            target = _get_field(cand, "target", "")
            blockers = list(_get_field(cand, "blockers", []) or [])
            if not blockers:
                blockers = ["Protected or ineligible under safety policy."]

            print(f"  {i}. {label} — Size: {format_bytes(size_bytes)}")
            print(f"     Target: {target}")
            print("     Blocker(s):")
            for blocker in blockers:
                print(f"       - {blocker}")
            print()

        if len(blocked) > blk_limit:
            print(f"  ... and {len(blocked) - blk_limit} more (use --all to view all)")
    else:
        print("  No blocked candidates.")

    # Optional Dry-Run Action Preview Section (strictly read-only)
    if dry_run:
        render_dry_run_preview(
            planned_actions or [],
            dry_run_entries=dry_run_entries,
            home_dir=home_dir,
        )

    # 7. Security & Configuration Audit
    print_header("7. SECURITY & CONFIGURATION AUDIT")
    if sec_findings:
        for i, s in enumerate(sec_findings, 1):
            sev = str(s.get("severity", "info")).upper()
            title = _sanitize_display_text(s.get("title", ""))
            reason = s.get("reason", "")
            print(f"  {i}. [{sev}] {title}")
            print(f"     Detail: {reason}")
            print()
    else:
        print("  All persistence and application signatures appear standard.")

    print("\n" + "=" * 80)
    print(" END OF DIAGNOSTIC REPORT (Strictly read-only — no files modified)")
    print("=" * 80 + "\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    has_execute = args.execute is not None
    has_undo = args.undo is not None
    has_undo_last = bool(args.undo_last)
    has_history = bool(args.history)

    # Refuse conflicting scan mode or invalid worker flags cleanly.
    if args.quick and args.deep:
        _emit_cli_error(
            "Cannot combine --quick and --deep.",
            as_json=args.json,
        )
        return 1
    if args.workers < 1:
        _emit_cli_error(
            "--workers must be an integer >= 1.",
            as_json=args.json,
        )
        return 1

    scan_mode = "quick" if args.quick else "deep"
    max_workers = args.workers
    use_cache = not args.no_cache

    # Refuse conflicting primary action modes cleanly.
    if has_execute and (has_undo or has_undo_last):
        _emit_cli_error(
            "Cannot combine --execute with --undo or --undo-last.",
            as_json=args.json,
        )
        return 1
    if has_undo and has_undo_last:
        _emit_cli_error(
            "Cannot combine --undo with --undo-last.",
            as_json=args.json,
        )
        return 1
    if has_history and (has_execute or has_undo or has_undo_last):
        _emit_cli_error(
            "Cannot combine --history with --execute, --undo, or --undo-last.",
            as_json=args.json,
        )
        return 1

    # Read-only history view (skips full system scan).
    if has_history:
        return handle_history_command(
            as_json=args.json,
            show_all=args.all,
        )

    # Opt-in undo/restore modes (skip full system scan; support --dry-run and --json).
    if has_undo_last:
        return handle_undo_command(
            action_id=None,
            dry_run=args.dry_run,
            as_json=args.json,
        )
    if has_undo:
        return handle_undo_command(
            action_id=args.undo,
            dry_run=args.dry_run,
            as_json=args.json,
        )

    # Opt-in single-action execution mode (fresh scan + confirmation unless --yes / --dry-run).
    if has_execute:
        return handle_execute_command(
            action_id=args.execute,
            dry_run=args.dry_run,
            assume_yes=args.yes,
            as_json=args.json,
            include_vendor_probes=not args.no_vendor_probes,
            mode=scan_mode,
            max_workers=max_workers,
            use_cache=use_cache,
        )

    # Emit stage progress to stderr so stdout remains clean for terminal or --json output.
    progress_stream = sys.stderr

    # Read-only planned actions listing mode (when --actions is used without --scan).
    if args.actions and not args.scan:
        _emit_progress(progress_stream, "Running read-only scan to list planned safe actions...")
        diagnostics = run_diagnostics(
            include_vendor_probes=not args.no_vendor_probes,
            dry_run=True,
            progress_stream=progress_stream,
            mode=scan_mode,
            max_workers=max_workers,
            use_cache=use_cache,
        )
        if args.json or args.output:
            actions_payload = {
                "timestamp": diagnostics["snapshot"].get("timestamp"),
                "scan_mode": scan_mode,
                "planned_actions": [
                    a.to_dict() if hasattr(a, "to_dict") else a
                    for a in diagnostics["planned_actions"]
                ],
                "dry_run_results": [
                    r.to_dict() if hasattr(r, "to_dict") else r
                    for r in diagnostics["dry_run_results"]
                ],
            }
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fp:
                    json.dump(actions_payload, fp, indent=2, default=str)
                _emit_progress(
                    progress_stream,
                    f"Planned actions report saved to: {args.output}",
                )
            if args.json:
                print(json.dumps(actions_payload, indent=2, default=str))
                return 0

        render_planned_actions(
            diagnostics["planned_actions"],
            diagnostics["dry_run_entries"],
        )
        if args.dry_run:
            render_dry_run_preview(
                diagnostics["planned_actions"],
                dry_run_entries=diagnostics["dry_run_entries"],
            )
        return 0

    _emit_progress(
        progress_stream,
        f"Running comprehensive read-only system diagnostics scan ({scan_mode} mode)...",
    )

    diagnostics = run_diagnostics(
        include_vendor_probes=not args.no_vendor_probes,
        dry_run=(args.dry_run or args.actions),
        progress_stream=progress_stream,
        mode=scan_mode,
        max_workers=max_workers,
        use_cache=use_cache,
    )

    if args.json or args.output:
        report_data = build_json_report(diagnostics)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as fp:
                json.dump(report_data, fp, indent=2, default=str)
            _emit_progress(
                progress_stream,
                f"Complete diagnostic report saved to: {args.output}",
            )

        if args.json:
            print(json.dumps(report_data, indent=2, default=str))
            return 0

    render_report(
        diagnostics["snapshot"],
        diagnostics["perf_findings"],
        diagnostics["cleanup_findings"],
        diagnostics["sec_findings"],
        intelligence=diagnostics["intelligence"],
        show_all=args.all,
        dry_run=args.dry_run,
        planned_actions=diagnostics["planned_actions"],
        dry_run_entries=diagnostics["dry_run_entries"],
    )
    if args.actions:
        render_planned_actions(
            diagnostics["planned_actions"],
            diagnostics["dry_run_entries"],
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
