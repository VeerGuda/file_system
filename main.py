#!/usr/bin/env python3
"""
main.py

Central Orchestrator and Diagnostic / Safe Cleanup CLI for the
File Cleanup / System Inspector (macOS Prototype).

Default operation (--scan, --dry-run, --actions, --history, --recovery) is
strictly read-only on user targets: zero user-file mutations, zero cleanup
commands executed, and zero history writes. Explicit execution
(--execute ACTION_ID [ACTION_ID ...]) and restore (--undo / --undo-last) are
strictly opt-in, validated live immediately before execution, and logged to
action history.
"""

import argparse
import inspect
import json
import math
import os
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

# Add workspace directory to sys.path
WORKSPACE_DIR = os.path.dirname(os.path.abspath(__file__))
if WORKSPACE_DIR not in sys.path:
    sys.path.insert(0, WORKSPACE_DIR)

from Actions.executor import execute_action
from Actions.history import (
    find_incomplete_journal_entries,
    get_history_path,
    get_record_by_id,
    load_history,
)
from Actions.models import ActionResult, ProposedAction, ValidationResult
from Actions.planner import (
    _build_preview_result,
    _compute_storage_effect,
    _is_approximate_reclaim,
    format_dry_run_preview,
    plan_actions,
)
from Actions.recovery import collect_recovery_summary, format_recovery_report
from Actions.undo import undo_action, undo_last_action
from Actions.validator import validate_action
from Analysis.app_manager import (
    ApplicationProfile,
    build_app_profiles,
    get_app_profile,
    summarize_applications,
)
from Analysis.cleanup import (
    REVERSIBLE_STAGED_ACTIONS,
    analyze_cleanup,
    analyze_cleanup_intelligence,
)
from Analysis.dev_environments import scan_abandoned_dev_environments
from Analysis.duplicates import (
    DEFAULT_MIN_DUPLICATE_BYTES,
    find_duplicate_files,
    format_duplicates_report,
)
from Analysis.performance import analyze_performance
from Analysis.policy import DEFAULT_POLICY, PolicyConfig
from Analysis.recipes import get_recipe
from Analysis.security import analyze_security
from System_Inspector.processes import get_processes
from models.recommendation import sort_recommendations
from models.scan_session import (
    ScanSession,
    create_scan_session,
    get_session_action,
    is_session_expired,
    load_latest_session,
    load_scan_session,
    record_session_execution,
    save_scan_session,
)
from models.snapshot import build_snapshot
from models.telemetry_store import (
    compute_trends,
    list_snapshots,
    record_maintenance_event,
    record_snapshot,
)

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
_DUPLICATES_DEFAULT_LIMIT = 20
_DEV_ENVS_DEFAULT_LIMIT = 10
_DEFAULT_DEV_ENV_MIN_BYTES = 100 * 1024 * 1024
_APPS_DEFAULT_LIMIT = 25
_TRENDS_RECENT_SNAPSHOTS_LIMIT = 5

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


_FINDING_TYPE_TAGS: Dict[str, str] = {
    "confirmed_problem": "[CONFIRMED]",
    "suspected_cause": "[SUSPECTED]",
    "observation": "[OBSERVATION]",
}

_SECURITY_POSTURE_LABELS: Tuple[Tuple[str, str], ...] = (
    ("sip", "SIP"),
    ("filevault", "FileVault"),
    ("gatekeeper", "Gatekeeper"),
    ("firewall", "Firewall"),
    ("defender_realtime", "Defender"),
    ("windows_firewall", "Firewall"),
    ("bitlocker", "BitLocker"),
    ("uac_enabled", "UAC"),
)


def _format_security_posture_value(val: Any) -> str:
    if isinstance(val, bool):
        return "enabled" if val else "disabled"
    return str(val)


def _format_finding_type_tag(finding_type: Any) -> str:
    if not isinstance(finding_type, str):
        return ""
    return _FINDING_TYPE_TAGS.get(finding_type.strip().lower(), "")


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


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
        "--recovery",
        action="store_true",
        help=(
            "Display read-only recovery & undo-retained storage summary across Trash, "
            "quarantine, cache backups, and startup backups (supports --json; skips full system scan)"
        ),
    )
    parser.add_argument(
        "--duplicates",
        action="store_true",
        help=(
            "Run staged read-only duplicate file detection (review-only; supports --json, "
            "--all, --min-mb, and --scan-dir; skips full system scan)"
        ),
    )
    parser.add_argument(
        "--dev-envs",
        action="store_true",
        help=(
            "Scan for abandoned local development environments such as node_modules, .venv, "
            "and target/build/dist (read-only, review-only; supports --json, --all, --min-mb, "
            "and --scan-dir; skips full system scan)"
        ),
    )
    parser.add_argument(
        "--min-mb",
        metavar="FLOAT",
        type=float,
        default=None,
        help=(
            "Minimum size threshold in MB for --duplicates (default: 10 MB) "
            "or --dev-envs (default: 100 MB)"
        ),
    )
    parser.add_argument(
        "--scan-dir",
        metavar="PATH",
        action="append",
        default=None,
        help=(
            "Scope --duplicates or --dev-envs to specific directory path(s) "
            "(repeatable)"
        ),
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
        nargs="+",
        type=str,
        default=None,
        help=(
            "Explicitly opt in to execute one or more planned safe actions by Action ID "
            "(uses matching saved session or fresh scan; re-validates live before execution; "
            "prompts for 'yes' confirmation unless --yes is passed; supports --dry-run)"
        ),
    )
    parser.add_argument(
        "--session",
        metavar="SESSION_ID",
        type=str,
        default=None,
        help=(
            "Use a specific saved scan session for --execute "
            "(avoids rescanning unrelated collectors; still re-validates live)"
        ),
    )
    parser.add_argument(
        "--no-session",
        action="store_true",
        help="Skip saving a scan session file after --scan, --dry-run, or --actions",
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
    parser.add_argument(
        "--apps",
        action="store_true",
        help=(
            "Display unified Application Manager summary and table (read-only; "
            "supports --session, --all, and --json)"
        ),
    )
    parser.add_argument(
        "--app",
        metavar="QUERY",
        type=str,
        default=None,
        help=(
            "Inspect a single application profile in detail by name or bundle ID "
            "(read-only; supports --session and --json)"
        ),
    )
    parser.add_argument(
        "--trends",
        action="store_true",
        help=(
            "Display longitudinal system health & maintenance trends from local telemetry "
            "(read-only; skips full system scan; supports --json)"
        ),
    )
    parser.add_argument(
        "--no-telemetry",
        action="store_true",
        help="Skip recording scan summary and maintenance metrics to ~/.file_cleanup/telemetry.db",
    )
    parser.add_argument(
        "--tui",
        action="store_true",
        help="Launch the interactive terminal interface (requires textual).",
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

    report: Dict[str, Any] = {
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
    session_id = diagnostics.get("session_id")
    if isinstance(session_id, str) and session_id.strip():
        report["session_id"] = session_id
    return report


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
    incomplete_entries: Optional[Sequence[Dict[str, Any]]] = None,
) -> None:
    """Render recorded action execution history in read-only terminal format."""
    print_header("ACTION EXECUTION HISTORY (READ-ONLY)")

    incomplete = list(incomplete_entries or [])
    if incomplete:
        print(
            f"  [WARNING] {len(incomplete)} incomplete/recovery-required journal "
            "entry(ies) detected — run --recovery to inspect.\n"
        )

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

    try:
        incomplete_entries = find_incomplete_journal_entries(
            history_path=history_path,
            home_dir=home_dir,
        )
    except (ValueError, OSError):
        incomplete_entries = []

    if as_json:
        effective_path = history_path if history_path is not None else get_history_path(home_dir=home_dir)
        payload = {
            "history_path": effective_path,
            "count": len(records),
            "incomplete_count": len(incomplete_entries),
            "records": records,
        }
        print(json.dumps(payload, indent=2, default=str))
        return 0

    render_history(records, show_all=show_all, incomplete_entries=incomplete_entries)
    return 0


def handle_recovery_command(
    as_json: bool = False,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
) -> int:
    """Strictly read-only handler for `--recovery`. Never runs a system scan."""
    summary = collect_recovery_summary(home_dir=home_dir, history_path=history_path)
    if as_json:
        print(json.dumps(summary, indent=2, default=str))
    else:
        print(format_recovery_report(summary))
    return 1 if summary.get("errors") else 0


def _resolve_min_mb_bytes(
    min_mb: Optional[float],
    default_bytes: int,
) -> Tuple[Optional[int], Optional[str]]:
    if min_mb is None:
        return default_bytes, None
    if (
        isinstance(min_mb, bool)
        or not isinstance(min_mb, (int, float))
        or not math.isfinite(float(min_mb))
        or float(min_mb) < 0.0
    ):
        return None, "--min-mb must be a non-negative finite number."
    return int(round(float(min_mb) * (1024 ** 2))), None


def handle_duplicates_command(
    scan_dirs: Optional[Sequence[str]] = None,
    min_mb: Optional[float] = None,
    as_json: bool = False,
    home_dir: Optional[str] = None,
    show_all: bool = False,
) -> int:
    """Strictly read-only handler for `--duplicates`. Never runs a full system scan."""
    min_size_bytes, err = _resolve_min_mb_bytes(min_mb, DEFAULT_MIN_DUPLICATE_BYTES)
    if err is not None or min_size_bytes is None:
        _emit_cli_error(err or "Invalid --min-mb value.", as_json=as_json)
        return 1

    report = find_duplicate_files(
        scan_dirs=scan_dirs,
        home_dir=home_dir,
        min_size_bytes=min_size_bytes,
    )

    if as_json:
        print(json.dumps(report, indent=2, default=str))
        return 0

    groups = report.get("groups", [])
    if not show_all and len(groups) > _DUPLICATES_DEFAULT_LIMIT:
        truncated_report = dict(report)
        truncated_report["groups"] = groups[:_DUPLICATES_DEFAULT_LIMIT]
        print(format_duplicates_report(truncated_report))
        print(
            f"... and {len(groups) - _DUPLICATES_DEFAULT_LIMIT} more duplicate group(s) "
            "(use --all to view all)"
        )
    else:
        print(format_duplicates_report(report))
    return 0


def handle_dev_envs_command(
    scan_dirs: Optional[Sequence[str]] = None,
    min_mb: Optional[float] = None,
    as_json: bool = False,
    show_all: bool = False,
    home_dir: Optional[str] = None,
) -> int:
    """
    Strictly read-only handler for `--dev-envs`. Skips full system scan and
    only collects lightweight live processes for active-project blocker checks.
    """
    min_size_bytes, err = _resolve_min_mb_bytes(min_mb, _DEFAULT_DEV_ENV_MIN_BYTES)
    if err is not None or min_size_bytes is None:
        _emit_cli_error(err or "Invalid --min-mb value.", as_json=as_json)
        return 1

    try:
        live_processes = get_processes()
        if not isinstance(live_processes, list):
            live_processes = []
    except Exception:
        live_processes = []

    candidates = scan_abandoned_dev_environments(
        scan_dirs=scan_dirs,
        snapshot={"processes": live_processes},
        home_dir=home_dir,
        min_size_bytes=min_size_bytes,
    )
    total_reclaim_bytes = sum(c.estimated_reclaim_bytes for c in candidates)

    if as_json:
        payload = {
            "count": len(candidates),
            "total_reclaimable_bytes": total_reclaim_bytes,
            "scan_dirs": list(scan_dirs) if scan_dirs is not None else None,
            "min_size_bytes": min_size_bytes,
            "candidates": [c.to_dict() for c in candidates],
        }
        print(json.dumps(payload, indent=2, default=str))
        return 0

    print_header("ABANDONED DEVELOPMENT ENVIRONMENTS (READ-ONLY — REVIEW ONLY)")
    if not candidates:
        print("  No abandoned development environments found matching criteria.")
        return 0

    print(
        f"  Found: {len(candidates)} review-only artifact(s) | "
        f"Potential reclaim: {format_bytes(total_reclaim_bytes)}\n"
    )

    limit = len(candidates) if show_all else _DEV_ENVS_DEFAULT_LIMIT
    for idx, cand in enumerate(candidates[:limit], 1):
        label = _format_candidate_label(cand)
        age_str = f"{cand.age_days} day(s)" if cand.age_days is not None else "Unknown"
        print(f"  {idx}. {label}")
        print(
            f"     Size:    {format_bytes(cand.size_bytes)}  |  "
            f"Inactive: {age_str}  |  Tier: {cand.safety_tier} (Review only)"
        )
        print(f"     Target:  {cand.target}")
        if cand.blockers:
            print("     Blockers:")
            for blocker in cand.blockers:
                print(f"       - {blocker}")
        ev_items = cand.evidence if show_all else cand.evidence[:_EVIDENCE_DEFAULT_LIMIT]
        if ev_items:
            print("     Evidence:")
            for note in ev_items:
                print(f"       - {note}")
        print()

    if len(candidates) > limit:
        print(
            f"  ... and {len(candidates) - limit} more artifact(s) "
            "(use --all to view all)"
        )
    print(
        "  Note: Review-only report (0 files modified). Source code, project configs, "
        ".env files, and local databases are never targeted."
    )
    return 0


def _persist_scan_session(
    diagnostics: Dict[str, Any],
    home_dir: Optional[str] = None,
    progress_stream: Optional[Any] = None,
) -> Optional[str]:
    """
    Create and atomically save a ScanSession for a completed read-only scan.
    Fails gracefully so unwritable or symlinked `.file_cleanup` never breaks a scan.
    """
    try:
        session = create_scan_session(
            snapshot=diagnostics.get("snapshot", {}),
            recommendations=diagnostics.get("all_recommendations", []),
            proposed_actions=diagnostics.get("planned_actions", []),
            scan_mode=diagnostics.get("scan_mode", "deep"),
        )
        save_scan_session(session, home_dir=home_dir)
        diagnostics["session_id"] = session.session_id
        return session.session_id
    except (OSError, ValueError) as exc:
        _emit_progress(
            progress_stream,
            f"Note: unable to save scan session ({exc}); continuing read-only scan.",
        )
        return None


def _get_telemetry_db_path(home_dir: Optional[str] = None) -> str:
    """Resolve the local telemetry SQLite DB path under the active home directory."""
    base_home = home_dir if home_dir is not None else os.path.expanduser("~")
    return os.path.join(base_home, ".file_cleanup", "telemetry.db")


def _record_telemetry_snapshot(
    diagnostics: Dict[str, Any],
    home_dir: Optional[str] = None,
    db_path: Optional[str] = None,
    progress_stream: Optional[Any] = None,
) -> Optional[int]:
    """
    Best-effort local recording of aggregate scan summary metrics to SQLite.
    Never fatal so read-only environments or tests never crash.
    """
    try:
        snapshot = diagnostics.get("snapshot", {})
        intelligence = diagnostics.get("intelligence")
        perf_findings = diagnostics.get("perf_findings")
        scan_mode = diagnostics.get("scan_mode", "deep")
        profile_dicts: List[Dict[str, Any]] = []
        for prof in build_app_profiles(snapshot):
            entry = prof.to_dict()
            entry["cache_bytes"] = prof.cache_size_bytes
            profile_dicts.append(entry)
        effective_db_path = (
            db_path if db_path is not None else _get_telemetry_db_path(home_dir=home_dir)
        )
        return record_snapshot(
            snapshot=snapshot,
            cleanup_report=intelligence,
            perf_findings=perf_findings,
            app_profiles=profile_dicts,
            scan_mode=scan_mode,
            db_path=effective_db_path,
        )
    except Exception as exc:
        _emit_progress(
            progress_stream,
            f"Note: unable to record telemetry snapshot ({exc}); continuing read-only scan.",
        )
        return None


def _record_telemetry_maintenance(
    action: ProposedAction,
    result: ActionResult,
    session_id: Optional[str] = None,
    home_dir: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Optional[int]:
    """
    Best-effort local recording of an executed maintenance action outcome.
    Never fatal and never stores personal file paths.
    """
    try:
        effective_db_path = (
            db_path if db_path is not None else _get_telemetry_db_path(home_dir=home_dir)
        )
        metadata = action.metadata if isinstance(action.metadata, dict) else {}
        target_category = metadata.get("category")
        raw_est = _get_int_field(metadata, "estimated_reclaim_bytes")
        estimated_reclaim_bytes = raw_est if raw_est > 0 else None
        return record_maintenance_event(
            result,
            session_id=session_id,
            target_category=target_category,
            estimated_reclaim_bytes=estimated_reclaim_bytes,
            db_path=effective_db_path,
        )
    except Exception:
        return None


def _format_signed_bytes(delta: Optional[int]) -> str:
    if delta is None or isinstance(delta, bool):
        return "N/A"
    if delta > 0:
        return f"+{format_bytes(delta)}"
    if delta < 0:
        return f"-{format_bytes(abs(delta))}"
    return "0 B"


def _format_signed_percent(delta: Optional[float]) -> str:
    if delta is None or isinstance(delta, bool) or not _is_finite_number(delta):
        return "N/A"
    val = float(delta)
    if val > 0:
        return f"+{val:.2f}%"
    if val < 0:
        return f"-{abs(val):.2f}%"
    return "0.00%"


def _load_snapshot_for_app_query(
    session_id: Optional[str] = None,
    *,
    home_dir: Optional[str] = None,
    mode: str = "deep",
    max_workers: int = 4,
    use_cache: bool = True,
    progress_stream: Optional[Any] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    """
    Load a system snapshot from a saved ScanSession or a fresh read-only scan.
    Returns (snapshot, resolved_session_id, error_message).
    """
    if session_id is not None:
        if not isinstance(session_id, str) or not session_id.strip():
            return None, None, "Session ID for --session must be a non-empty string."
        req_sid = session_id.strip()
        try:
            loaded = load_scan_session(req_sid, home_dir=home_dir)
        except (FileNotFoundError, ValueError, OSError) as exc:
            return (
                None,
                None,
                f"Scan session '{req_sid}' could not be loaded ({exc}). "
                "Please run a fresh scan with --scan.",
            )
        _emit_progress(
            progress_stream,
            f"Loaded snapshot from scan session '{loaded.session_id}'...",
        )
        return loaded.snapshot, loaded.session_id, None

    _emit_progress(
        progress_stream,
        f"Collecting read-only application & runtime telemetry ({mode} scan)...",
    )
    snapshot = _call_with_supported_kwargs(
        build_snapshot,
        mode=mode,
        use_cache=use_cache,
        max_workers=max_workers,
        home_dir=home_dir,
    )
    return snapshot, None, None


def render_apps_report(
    profiles: Sequence[ApplicationProfile],
    summary: Dict[str, Any],
    show_all: bool = False,
) -> None:
    """Render the read-only Application Manager summary and table."""
    print_header("APPLICATION MANAGER (READ-ONLY)")

    print(
        f"  • Total Applications:   {summary.get('total_apps', len(profiles))} "
        f"({summary.get('running_apps', 0)} running, "
        f"{summary.get('startup_enabled_apps', 0)} startup-enabled, "
        f"{summary.get('system_apps', 0)} system, "
        f"{summary.get('stale_apps_count', 0)} stale >=180d)"
    )
    print(
        f"  • Total Footprint:      {format_bytes(summary.get('total_footprint_bytes', 0))}"
    )
    print(
        f"  ├─ Disposable Cache:    {format_bytes(summary.get('total_cache_bytes', 0))}"
    )
    print(
        f"  └─ Persistent Data:     {format_bytes(summary.get('total_associated_data_bytes', 0))} "
        "(non-disposable)"
    )

    items = list(profiles)
    if not items:
        print("\n  No applications detected in snapshot.")
        return

    print()
    print(
        f"  {'APPLICATION':<26} {'FOOTPRINT':<12} {'CACHE':<11} "
        f"{'CPU%':<7} {'MEM%':<7} {'STATE':<9} {'STARTUP'}"
    )
    print("  " + "-" * 78)

    limit = len(items) if show_all else _APPS_DEFAULT_LIMIT
    for prof in items[:limit]:
        name = _sanitize_display_text(prof.name).strip()[:24] or "Unknown"
        footprint = format_bytes(prof.total_footprint_bytes)
        cache_sz = format_bytes(prof.cache_size_bytes)
        cpu_str = f"{prof.cpu_percent:.1f}%" if prof.running else "-"
        mem_str = f"{prof.memory_percent:.1f}%" if prof.running else "-"
        state = "Running" if prof.running else "Idle"
        startup = "Yes" if prof.startup_enabled else "No"
        print(
            f"  {name:<26} {footprint:<12} {cache_sz:<11} "
            f"{cpu_str:<7} {mem_str:<7} {state:<9} {startup}"
        )

    if len(items) > limit:
        print(f"\n  ... and {len(items) - limit} more application(s) (use --all to view all)")
    print('\n  Tip: inspect one app with: python main.py --app "<APP_NAME_OR_BUNDLE_ID>"')


def handle_apps_command(
    *,
    session_id: Optional[str] = None,
    show_all: bool = False,
    as_json: bool = False,
    home_dir: Optional[str] = None,
    mode: str = "deep",
    max_workers: int = 4,
    use_cache: bool = True,
) -> int:
    """Strictly read-only handler for `--apps`."""
    snapshot, resolved_session_id, err = _load_snapshot_for_app_query(
        session_id=session_id,
        home_dir=home_dir,
        mode=mode,
        max_workers=max_workers,
        use_cache=use_cache,
        progress_stream=sys.stderr,
    )
    if err is not None or snapshot is None:
        _emit_cli_error(err or "Failed to load system snapshot.", as_json=as_json)
        return 1

    profiles = build_app_profiles(snapshot, sort_by="footprint")
    summary = summarize_applications(profiles)

    if as_json:
        payload: Dict[str, Any] = {
            "timestamp": snapshot.get("timestamp"),
            "summary": summary,
            "count": len(profiles),
            "applications": [p.to_dict() for p in profiles],
        }
        if resolved_session_id is not None:
            payload["session_id"] = resolved_session_id
        print(json.dumps(payload, indent=2, default=str))
        return 0

    render_apps_report(profiles, summary, show_all=show_all)
    return 0


def render_app_detail(profile: ApplicationProfile) -> None:
    """Render a detailed read-only profile for a single application."""
    display_name = _sanitize_display_text(profile.name).strip() or profile.name
    print_header(f"APPLICATION PROFILE: {display_name} (READ-ONLY)")

    # Identity & metadata
    _print_sub_header("IDENTITY & INSTALL METADATA")
    print(f"  • Name:              {display_name}")
    print(f"  • Version:           {profile.version or 'Unknown'}")
    print(f"  • Bundle ID:         {profile.bundle_id or 'Unknown'}")
    print(f"  • Architecture:      {profile.architecture or 'Unknown'}")
    print(f"  • Developer:         {_sanitize_display_text(profile.developer) if profile.developer else 'Unknown'}")
    print(f"  • Signature Status:  {profile.signature_status or 'unknown'}")
    print(f"  • System App:        {'Yes' if profile.is_system_app else 'No'}")
    print(f"  • Install Location:  {profile.install_location or 'Unknown'}")
    if profile.last_used:
        days_suffix = (
            f" ({profile.last_used_days}d ago)"
            if profile.last_used_days is not None
            else ""
        )
        print(f"  • Last Used:         {profile.last_used}{days_suffix}")
    else:
        print("  • Last Used:         Unknown")

    # Storage breakdown
    _print_sub_header("STORAGE BREAKDOWN")
    print(f"  • App Size:          {format_bytes(profile.app_size_bytes)}")
    print(f"  • Cache Size:        {format_bytes(profile.cache_size_bytes)} (disposable)")
    print(
        f"  • Associated Data:   {format_bytes(profile.associated_data_bytes)} "
        "(persistent — non-disposable)"
    )
    print(f"  • Total Footprint:   {format_bytes(profile.total_footprint_bytes)}")

    # Associated paths
    _print_sub_header(f"ASSOCIATED PATHS ({len(profile.associated_paths)})")
    if profile.associated_paths:
        for entry in profile.associated_paths:
            tag = "[disposable]" if entry.get("disposable") else "[persistent]"
            role = entry.get("role") or "other"
            size_str = (
                format_bytes(entry.get("size_bytes"))
                if entry.get("size_bytes") is not None
                else "Unknown size"
            )
            print(f"  • {tag} ({role}) {size_str:<10}  {entry.get('path', '')}")
    else:
        print("  None detected.")

    # Live runtime processes
    _print_sub_header("LIVE PROCESSES")
    if profile.running:
        pids_str = ", ".join(str(pid) for pid in profile.pids) if profile.pids else "Unknown"
        print(f"  • Status:            Running ({profile.process_count} process(es))")
        print(f"  • PIDs:              {pids_str}")
        print(
            f"  • Resource Usage:    CPU {profile.cpu_percent:.1f}%  |  "
            f"MEM {profile.memory_percent:.1f}%"
        )
    else:
        print("  • Status:            Not running")

    # Startup entries & background services
    _print_sub_header("STARTUP ENTRIES & BACKGROUND SERVICES")
    print(f"  • Startup Enabled:   {'Yes' if profile.startup_enabled else 'No'}")
    if profile.startup_entries:
        print("  • Startup Entries:")
        for entry in profile.startup_entries:
            label = _sanitize_display_text(
                entry.get("label") or entry.get("name") or "Unknown"
            ).strip()
            stype = entry.get("type") or "startup"
            running_tag = " [running]" if entry.get("is_running") else ""
            print(f"      - {label} ({stype}){running_tag}")
    if profile.background_services:
        print("  • Background Services:")
        for svc in profile.background_services:
            sname = _sanitize_display_text(
                svc.get("display_name") or svc.get("name") or svc.get("label") or "Unknown"
            ).strip()
            status = svc.get("status") or svc.get("type") or "service"
            print(f"      - {sname} ({status})")
    if not profile.startup_entries and not profile.background_services:
        print("  • Entries/Services:  None detected.")

    # Maintenance / uninstall guidance (informational ONLY)
    _print_sub_header("MAINTENANCE & UNINSTALL GUIDANCE (INFORMATIONAL ONLY)")
    print(f"  • Mechanism:         {profile.maintenance_mechanism}")
    print(
        f"  • Uninstall Hint:    {profile.uninstall_hint or 'Manual review'} "
        "(informational only — never auto-executed)"
    )
    if profile.cleanup_candidate_ids:
        print(f"  • Cleanup Candidates: {', '.join(profile.cleanup_candidate_ids)}")


def handle_app_detail_command(
    query: str,
    *,
    session_id: Optional[str] = None,
    as_json: bool = False,
    home_dir: Optional[str] = None,
    mode: str = "deep",
    max_workers: int = 4,
    use_cache: bool = True,
) -> int:
    """Strictly read-only handler for `--app QUERY`. Exits non-zero if not found."""
    if not isinstance(query, str) or not query.strip():
        _emit_cli_error("Query for --app must be a non-empty string.", as_json=as_json)
        return 1

    cleaned_query = query.strip()
    snapshot, resolved_session_id, err = _load_snapshot_for_app_query(
        session_id=session_id,
        home_dir=home_dir,
        mode=mode,
        max_workers=max_workers,
        use_cache=use_cache,
        progress_stream=sys.stderr,
    )
    if err is not None or snapshot is None:
        _emit_cli_error(err or "Failed to load system snapshot.", as_json=as_json)
        return 1

    profile = get_app_profile(snapshot, cleaned_query)
    if profile is None:
        _emit_cli_error(
            f"Application matching '{cleaned_query}' was not found.",
            as_json=as_json,
            extra={"query": cleaned_query},
        )
        return 1

    if as_json:
        payload = profile.to_dict()
        if resolved_session_id is not None:
            payload["session_id"] = resolved_session_id
        print(json.dumps(payload, indent=2, default=str))
        return 0

    render_app_detail(profile)
    return 0


def render_trends_report(
    trends: Dict[str, Any],
    recent_snapshots: Sequence[Dict[str, Any]],
) -> None:
    """Render read-only longitudinal system health and maintenance trends."""
    print_header("SYSTEM HEALTH & MAINTENANCE TRENDS (READ-ONLY)")

    maint = trends.get("maintenance_summary") or {}

    if trends.get("insufficient_data"):
        msg = trends.get("message") or "At least 2 recorded scans are required to compute trends."
        print(f"  {msg}")
        print(f"  Recorded scans: {trends.get('snapshot_count', 0)}")
        if recent_snapshots:
            latest = recent_snapshots[0]
            print(
                f"  Latest scan:    {latest.get('recorded_at', 'Unknown')} "
                f"(mode: {latest.get('scan_mode', 'unknown')})"
            )
        if maint.get("event_count", 0) > 0:
            print(
                f"\n  Maintenance History: {maint.get('event_count', 0)} event(s) "
                f"({maint.get('successful_count', 0)} succeeded), "
                f"total recovered: {format_bytes(maint.get('total_actual_recovered_bytes', 0))}"
            )
        print("  Tip: run `python main.py --scan` over time to build local trend history.")
        return

    print(
        f"  • Scans Analyzed:     {trends.get('snapshot_count', 0)} "
        f"({trends.get('oldest_recorded_at', 'Unknown')} -> "
        f"{trends.get('latest_recorded_at', 'Unknown')})"
    )
    print(
        f"  • Disk Free Delta:    {_format_signed_bytes(trends.get('disk_free_delta_bytes'))}"
    )
    print(
        f"  • Disk Used % Delta:  {_format_signed_percent(trends.get('disk_used_percent_delta'))}"
    )
    avg_cpu = trends.get("avg_cpu_percent")
    avg_mem = trends.get("avg_mem_used_percent")
    print(
        f"  • Average CPU / Mem:  "
        f"{f'{float(avg_cpu):.1f}%' if _is_finite_number(avg_cpu) else 'N/A'} CPU  |  "
        f"{f'{float(avg_mem):.1f}%' if _is_finite_number(avg_mem) else 'N/A'} Memory"
    )
    print(
        f"  • Memory Pressure:    {trends.get('recurring_memory_pressure_count', 0)} "
        "scan(s) with warn/critical pressure"
    )

    growing_caches = trends.get("growing_caches") or []
    _print_sub_header(f"GROWING CACHES ({len(growing_caches)})")
    if growing_caches:
        for item in growing_caches:
            app_name = _sanitize_display_text(item.get("app_name", "Unknown")).strip()
            print(
                f"  • {app_name}: +{format_bytes(item.get('delta_bytes'))} "
                f"({format_bytes(item.get('oldest_cache_bytes'))} -> "
                f"{format_bytes(item.get('latest_cache_bytes'))})"
            )
    else:
        print("  None detected.")

    growing_mem = trends.get("growing_memory_apps") or []
    if growing_mem:
        _print_sub_header(f"GROWING MEMORY APPS ({len(growing_mem)})")
        for item in growing_mem:
            app_name = _sanitize_display_text(item.get("app_name", "Unknown")).strip()
            print(
                f"  • {app_name}: +{float(item.get('delta_percent', 0.0)):.1f}% "
                f"({float(item.get('oldest_memory_percent', 0.0)):.1f}% -> "
                f"{float(item.get('latest_memory_percent', 0.0)):.1f}%)"
            )

    _print_sub_header("APPLICATION & STARTUP CHANGES")
    newly_installed = trends.get("newly_installed_apps") or []
    removed_apps = trends.get("removed_apps") or []
    new_startup = trends.get("new_startup_apps") or []
    print(f"  • Newly Installed:    {', '.join(newly_installed) if newly_installed else 'None'}")
    print(f"  • Removed Apps:       {', '.join(removed_apps) if removed_apps else 'None'}")
    print(f"  • New Startup Apps:   {', '.join(new_startup) if new_startup else 'None'}")

    _print_sub_header("MAINTENANCE RECOVERY SUMMARY")
    print(
        f"  • Executed Events:    {maint.get('event_count', 0)} total "
        f"({maint.get('successful_count', 0)} succeeded)"
    )
    print(
        f"  • Actual Recovered:   {format_bytes(maint.get('total_actual_recovered_bytes', 0))}"
    )

    if recent_snapshots:
        _print_sub_header(f"RECENT RECORDED SCANS (LAST {len(recent_snapshots)})")
        print(f"  {'RECORDED AT':<22} {'MODE':<7} {'CPU%':<7} {'MEM%':<7} {'DISK%':<8} {'FREE'}")
        print("  " + "-" * 68)
        for snap in recent_snapshots:
            ts = str(snap.get("recorded_at") or "Unknown")[:20]
            mode_s = str(snap.get("scan_mode") or "-")[:6]
            cpu_s = (
                f"{float(snap['cpu_avg_percent']):.1f}%"
                if _is_finite_number(snap.get("cpu_avg_percent"))
                else "-"
            )
            mem_s = (
                f"{float(snap['mem_used_percent']):.1f}%"
                if _is_finite_number(snap.get("mem_used_percent"))
                else "-"
            )
            disk_s = (
                f"{float(snap['disk_used_percent']):.1f}%"
                if _is_finite_number(snap.get("disk_used_percent"))
                else "-"
            )
            free_s = (
                format_bytes(snap.get("disk_free_bytes"))
                if snap.get("disk_free_bytes") is not None
                else "-"
            )
            print(f"  {ts:<22} {mode_s:<7} {cpu_s:<7} {mem_s:<7} {disk_s:<8} {free_s}")


def handle_trends_command(
    *,
    as_json: bool = False,
    home_dir: Optional[str] = None,
    db_path: Optional[str] = None,
) -> int:
    """Strictly read-only handler for `--trends`. Never runs a system scan."""
    effective_db_path = (
        db_path if db_path is not None else _get_telemetry_db_path(home_dir=home_dir)
    )
    try:
        trends = compute_trends(db_path=effective_db_path)
        recent_snapshots = list_snapshots(
            limit=_TRENDS_RECENT_SNAPSHOTS_LIMIT,
            db_path=effective_db_path,
        )
    except (ValueError, OSError) as exc:
        err = str(exc) or exc.__class__.__name__
        _emit_cli_error(f"Failed to read local telemetry trends: {err}", as_json=as_json)
        return 1

    if as_json:
        payload = {
            "db_path": effective_db_path,
            "trends": trends,
            "recent_snapshots": recent_snapshots,
        }
        print(json.dumps(payload, indent=2, default=str))
        return 0

    render_trends_report(trends, recent_snapshots)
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


def _normalize_execute_action_ids(
    raw_ids: Optional[Union[str, Sequence[str]]],
) -> Optional[List[str]]:
    """Normalize a single Action ID or sequence of Action IDs, deduplicating in order."""
    if isinstance(raw_ids, str):
        cleaned = raw_ids.strip()
        return [cleaned] if cleaned else None
    if isinstance(raw_ids, Sequence) and not isinstance(raw_ids, (bytes, bytearray)):
        normalized: List[str] = []
        seen = set()
        for item in raw_ids:
            if not isinstance(item, str) or not item.strip():
                return None
            cleaned = item.strip()
            if cleaned not in seen:
                seen.add(cleaned)
                normalized.append(cleaned)
        return normalized if normalized else None
    return None


def handle_execute_command(
    action_ids: Optional[Union[str, Sequence[str]]] = None,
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
    session_id: Optional[str] = None,
    live_process_check: Optional[bool] = None,
    record_telemetry: bool = True,
    *,
    action_id: Optional[Union[str, Sequence[str]]] = None,
) -> int:
    """
    Explicitly opt in to execute one or more planned safe actions matching
    `action_ids` (from an active saved ScanSession or a fresh scan). Re-validates
    every selected action live before execution and requires explicit 'yes'
    confirmation unless `assume_yes=True` or `dry_run=True`.
    """
    raw_ids = action_ids if action_ids is not None else action_id
    requested_ids = _normalize_execute_action_ids(raw_ids)
    if not requested_ids:
        _emit_cli_error(
            "Action ID(s) for --execute must be non-empty string(s).",
            as_json=as_json,
        )
        return 1

    progress_stream = sys.stderr
    active_session: Optional[ScanSession] = None
    resolved_session_id: Optional[str] = None
    snapshot: Optional[Dict[str, Any]] = None
    selected_actions: List[ProposedAction] = []

    if session_id is not None:
        if not isinstance(session_id, str) or not session_id.strip():
            _emit_cli_error(
                "Session ID for --session must be a non-empty string.",
                as_json=as_json,
            )
            return 1
        req_sid = session_id.strip()

        def _emit_session_error(err_msg: str, aid: str) -> int:
            _emit_cli_error(
                err_msg,
                as_json=as_json,
                extra={
                    "dry_run": dry_run,
                    "session_id": req_sid,
                    "action_id": aid,
                    "action_ids": requested_ids,
                    "message": err_msg,
                },
            )
            return 1

        try:
            loaded = load_scan_session(req_sid, home_dir=home_dir)
        except (FileNotFoundError, ValueError, OSError) as exc:
            return _emit_session_error(
                f"Scan session '{req_sid}' could not be loaded ({exc}). "
                "Please run a fresh scan with --scan.",
                requested_ids[0],
            )

        if loaded.status == "invalidated":
            return _emit_session_error(
                f"Scan session '{req_sid}' has been invalidated. "
                "Please run a fresh scan with --scan.",
                requested_ids[0],
            )

        if loaded.status != "active" or is_session_expired(loaded):
            return _emit_session_error(
                f"Scan session '{req_sid}' has expired (status='{loaded.status}'). "
                "Please run a fresh scan with --scan.",
                requested_ids[0],
            )

        for aid in requested_ids:
            act, lookup_err = get_session_action(loaded, aid)
            if act is None:
                return _emit_session_error(
                    f"{lookup_err or f'Action {aid!r} was not found in scan session {req_sid!r}.'} "
                    "Please run a fresh scan with --scan.",
                    aid,
                )
            selected_actions.append(act)

        active_session = loaded
        resolved_session_id = loaded.session_id
        snapshot = loaded.snapshot
        _emit_progress(
            progress_stream,
            f"Loaded scan session '{resolved_session_id}' (re-validating live before execution)...",
        )
    else:
        latest_session: Optional[ScanSession] = None
        try:
            latest_session = load_latest_session(home_dir=home_dir)
        except (ValueError, OSError):
            latest_session = None

        if (
            latest_session is not None
            and latest_session.status == "active"
            and not is_session_expired(latest_session)
        ):
            matched_actions: List[ProposedAction] = []
            for aid in requested_ids:
                act, _ = get_session_action(latest_session, aid)
                if act is None:
                    matched_actions = []
                    break
                matched_actions.append(act)
            if len(matched_actions) == len(requested_ids):
                active_session = latest_session
                resolved_session_id = latest_session.session_id
                snapshot = latest_session.snapshot
                selected_actions = matched_actions
                _emit_progress(
                    progress_stream,
                    f"Using active scan session '{resolved_session_id}' "
                    "(re-validating live before execution)...",
                )

        if active_session is None:
            id_summary = (
                f"'{requested_ids[0]}'"
                if len(requested_ids) == 1
                else f"{len(requested_ids)} actions"
            )
            _emit_progress(
                progress_stream,
                f"Running fresh read-only scan to locate planned action {id_summary}...",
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
            snapshot = diagnostics["snapshot"]
            actions_by_id = {act.id: act for act in diagnostics["planned_actions"]}
            missing_ids = [aid for aid in requested_ids if aid not in actions_by_id]
            if missing_ids:
                if len(requested_ids) == 1:
                    err = (
                        f"Action ID '{missing_ids[0]}' was not found among current planned actionable "
                        "proposals (it may be invalid, stale, or not actionable/blocked). "
                        "Run with --actions to view current Action IDs."
                    )
                else:
                    missing_str = ", ".join(missing_ids)
                    err = (
                        f"Action ID(s) not found among current planned actionable proposals: "
                        f"{missing_str}. Run with --actions to view current Action IDs."
                    )
                _emit_cli_error(
                    err,
                    as_json=as_json,
                    extra={
                        "dry_run": dry_run,
                        "action_id": missing_ids[0],
                        "action_ids": requested_ids,
                        "missing_action_ids": missing_ids,
                        "message": err,
                    },
                )
                return 1
            selected_actions = [actions_by_id[aid] for aid in requested_ids]

    use_live_check = True if live_process_check is None else bool(live_process_check)
    is_single = len(selected_actions) == 1

    # Always re-validate every selected action live before preview or execution.
    validated_items: List[Tuple[ProposedAction, ValidationResult, ActionResult, str]] = []
    for action in selected_actions:
        validation = validate_action(
            action,
            snapshot=snapshot,
            home_dir=home_dir,
            live_process_check=use_live_check,
        )
        preview_result = _build_preview_result(action, validation, home_dir=home_dir)
        preview_text = format_dry_run_preview(action, validation, home_dir=home_dir)
        validated_items.append((action, validation, preview_result, preview_text))

    blocked_items = [item for item in validated_items if not item[1].valid]
    if blocked_items:
        if is_single:
            action, _, preview_result, preview_text = validated_items[0]
            if as_json:
                payload = preview_result.to_dict()
                if resolved_session_id is not None:
                    payload["session_id"] = resolved_session_id
                print(json.dumps(payload, indent=2, default=str))
            else:
                print_header("ACTION EXECUTION BLOCKED (NO FILES MODIFIED)")
                print(preview_text)
                print(
                    f"\n  Action '{action.id}' failed pre-execution validation and was not executed."
                )
        else:
            if as_json:
                payload = {
                    "success": False,
                    "dry_run": True,
                    "executed": False,
                    "cancelled": False,
                    "total_count": len(validated_items),
                    "succeeded_count": 0,
                    "failed_count": len(blocked_items),
                    "blocked_count": len(blocked_items),
                    "results": [item[2].to_dict() for item in validated_items],
                    "error": (
                        f"{len(blocked_items)} of {len(validated_items)} action(s) failed "
                        "pre-execution validation; no actions were executed."
                    ),
                }
                if resolved_session_id is not None:
                    payload["session_id"] = resolved_session_id
                print(json.dumps(payload, indent=2, default=str))
            else:
                print_header("ACTION EXECUTION BLOCKED (NO FILES MODIFIED)")
                for idx, (act, _, _, ptext) in enumerate(validated_items, 1):
                    print(f"  {idx}. [{act.id}]")
                    for line in ptext.splitlines():
                        print(f"     {line}")
                    print()
                print(
                    f"  {len(blocked_items)} of {len(validated_items)} action(s) failed "
                    "pre-execution validation; 0 actions were executed."
                )
        return 1

    if is_single:
        action, _, preview_result, preview_text = validated_items[0]
        if not as_json:
            print_header("PLANNED ACTION PREVIEW")
            print(preview_text)
        elif not dry_run and not assume_yes:
            # Keep stdout reserved for JSON while still showing the user what they are confirming.
            sys.stderr.write(f"{preview_text}\n")
            sys.stderr.flush()
    else:
        if not as_json:
            print_header(f"PLANNED ACTIONS PREVIEW ({len(validated_items)} ACTIONS)")
            for idx, (act, _, _, ptext) in enumerate(validated_items, 1):
                print(f"  {idx}. [{act.id}]")
                for line in ptext.splitlines():
                    print(f"     {line}")
                print()
        elif not dry_run and not assume_yes:
            for idx, (act, _, _, ptext) in enumerate(validated_items, 1):
                sys.stderr.write(f"{idx}. [{act.id}]\n{ptext}\n")
            sys.stderr.flush()

    if dry_run:
        if is_single:
            _, _, preview_result, _ = validated_items[0]
            if as_json:
                payload = preview_result.to_dict()
                if resolved_session_id is not None:
                    payload["session_id"] = resolved_session_id
                print(json.dumps(payload, indent=2, default=str))
            else:
                print(
                    "\n  Dry-run only — action was NOT executed "
                    "(0 files modified, 0 commands executed)."
                )
        else:
            if as_json:
                payload = {
                    "success": True,
                    "dry_run": True,
                    "executed": False,
                    "cancelled": False,
                    "total_count": len(validated_items),
                    "succeeded_count": len(validated_items),
                    "failed_count": 0,
                    "results": [item[2].to_dict() for item in validated_items],
                }
                if resolved_session_id is not None:
                    payload["session_id"] = resolved_session_id
                print(json.dumps(payload, indent=2, default=str))
            else:
                print(
                    f"\n  Dry-run only — {len(validated_items)} action(s) were NOT executed "
                    "(0 files modified, 0 commands executed)."
                )
        return 0

    has_irreversible = any(
        (not act.reversible) or act.action_type == "native_cleanup"
        for act, _, _, _ in validated_items
    )

    if not assume_yes:
        if has_irreversible:
            warning_banner = "[WARNING: IRREVERSIBLE VENDOR-NATIVE CLEANUP — CANNOT BE UNDONE]"
            if as_json:
                sys.stderr.write(f"\n{warning_banner}\n")
                sys.stderr.flush()
            else:
                print(f"\n  {warning_banner}")
            prompt = "Type 'yes' to execute (includes irreversible vendor cleanup): "
        elif is_single:
            prompt = "Type 'yes' to execute this action: "
        else:
            prompt = f"Type 'yes' to execute {len(validated_items)} actions: "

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
                if is_single:
                    action = validated_items[0][0]
                    cancel_payload: Dict[str, Any] = {
                        "success": False,
                        "cancelled": True,
                        "executed": False,
                        "dry_run": False,
                        "action_id": action.id,
                        "action_type": action.action_type,
                        "target": action.target,
                        "message": cancel_msg,
                        "error": None,
                    }
                else:
                    cancel_payload = {
                        "success": False,
                        "cancelled": True,
                        "executed": False,
                        "dry_run": False,
                        "total_count": len(validated_items),
                        "succeeded_count": 0,
                        "failed_count": 0,
                        "action_ids": [item[0].id for item in validated_items],
                        "results": [],
                        "message": cancel_msg,
                        "error": None,
                    }
                if resolved_session_id is not None:
                    cancel_payload["session_id"] = resolved_session_id
                print(json.dumps(cancel_payload, indent=2, default=str))
            else:
                print(f"\n  {cancel_msg}")
            return 1

    executed_items: List[Tuple[ProposedAction, ActionResult, Optional[str]]] = []
    for action, _, _, _ in validated_items:
        result = execute_action(
            action,
            dry_run=False,
            snapshot=snapshot,
            home_dir=home_dir,
            history_path=history_path,
            live_process_check=use_live_check,
        )

        if record_telemetry:
            _record_telemetry_maintenance(
                action,
                result,
                session_id=resolved_session_id,
                home_dir=home_dir,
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

        if resolved_session_id is not None:
            try:
                session_rec = result.to_dict()
                if history_id is not None:
                    session_rec["history_id"] = history_id
                record_session_execution(
                    resolved_session_id,
                    session_rec,
                    home_dir=home_dir,
                )
            except (OSError, ValueError) as exc:
                _emit_progress(
                    progress_stream,
                    f"Warning: unable to record execution in session '{resolved_session_id}': {exc}",
                )

        executed_items.append((action, result, history_id))

    if is_single:
        action, result, history_id = executed_items[0]
        undo_ref = history_id or result.action_id

        if as_json:
            payload = result.to_dict()
            payload["executed"] = True
            payload["cancelled"] = False
            payload["action"] = action.to_dict()
            payload["result"] = result.to_dict()
            if history_id is not None:
                payload["history_id"] = history_id
            if resolved_session_id is not None:
                payload["session_id"] = resolved_session_id
            print(json.dumps(payload, indent=2, default=str))
            return 0 if result.success else 1

        print_header("ACTION EXECUTION RESULT")
        print(f"  Status:     {'SUCCESS' if result.success else 'FAILED'}")
        if resolved_session_id is not None:
            print(f"  Session ID: {resolved_session_id}")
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

    succeeded_count = sum(1 for _, res, _ in executed_items if res.success)
    failed_count = len(executed_items) - succeeded_count
    all_succeeded = failed_count == 0

    if as_json:
        results_list: List[Dict[str, Any]] = []
        for _, res, hid in executed_items:
            entry = res.to_dict()
            if hid is not None:
                entry["history_id"] = hid
            results_list.append(entry)
        payload = {
            "success": all_succeeded,
            "dry_run": False,
            "executed": True,
            "cancelled": False,
            "total_count": len(executed_items),
            "succeeded_count": succeeded_count,
            "failed_count": failed_count,
            "results": results_list,
        }
        if resolved_session_id is not None:
            payload["session_id"] = resolved_session_id
        print(json.dumps(payload, indent=2, default=str))
        return 0 if all_succeeded else 1

    print_header(f"ACTION EXECUTION RESULTS ({succeeded_count}/{len(executed_items)} SUCCEEDED)")
    if resolved_session_id is not None:
        print(f"  Session ID: {resolved_session_id}\n")
    for idx, (_, res, hid) in enumerate(executed_items, 1):
        status = "SUCCESS" if res.success else "FAILED"
        undo_ref = hid or res.action_id
        print(f"  {idx}. [{status}] {res.action_type}  (Action ID: {res.action_id})")
        if hid is not None:
            print(f"     History ID: {hid}")
        print(f"     Target:     {res.target}")
        if res.original_path:
            print(f"     From:       {res.original_path}")
        if res.new_path:
            print(f"     To:         {res.new_path}")
        print(f"     Reversible: {res.reversible}")
        print(f"     Message:    {res.message}")
        if res.error:
            print(f"     Error:      {res.error}")
        if res.success and res.reversible:
            print(f"     Tip: undo with: python main.py --undo {undo_ref}")
        print()

    print(
        f"  Summary: {succeeded_count} succeeded, {failed_count} failed "
        f"out of {len(executed_items)} action(s)."
    )
    return 0 if all_succeeded else 1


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

    os_info = system.get("os_info") if isinstance(system.get("os_info"), dict) else {}
    hardware = system.get("hardware") if isinstance(system.get("hardware"), dict) else {}
    os_name = os_info.get("os_name")
    os_version = os_info.get("os_version")
    os_build = os_info.get("os_build")
    os_str = " ".join(str(x).strip() for x in (os_name, os_version) if x)
    if os_str and os_build:
        os_str = f"{os_str} ({os_build})"
    elif not os_str and os_build:
        os_str = f"Build {os_build}"

    cpu_brand = hardware.get("cpu_brand")
    cores = hardware.get("logical_cores") or hardware.get("physical_cores")
    cores_int = (
        cores if isinstance(cores, int) and not isinstance(cores, bool) and cores > 0 else None
    )
    arch = hardware.get("architecture")
    hw_base = str(cpu_brand).strip() if cpu_brand else (str(arch).strip() if arch else "")
    if hw_base and cores_int is not None:
        hw_str = f"{hw_base} ({cores_int} cores)"
    elif hw_base:
        hw_str = hw_base
    elif cores_int is not None:
        hw_str = f"{cores_int} cores"
    else:
        hw_str = ""

    hw_os_line = f"{os_str} on {hw_str}" if (os_str and hw_str) else (os_str or hw_str)
    if hw_os_line:
        print(f"  • Hardware & OS:     {_sanitize_display_text(hw_os_line)}")

    cpu_sampling = (
        system.get("cpu_sampling") if isinstance(system.get("cpu_sampling"), dict) else {}
    )
    display_cpu = cpu_sampling.get("current_percent")
    if not _is_finite_number(display_cpu):
        display_cpu = cpu_pct if _is_finite_number(cpu_pct) else 0.0
    cpu_line = f"{float(display_cpu):.1f}%"
    sample_count = cpu_sampling.get("sample_count")
    if (
        isinstance(sample_count, int)
        and not isinstance(sample_count, bool)
        and sample_count >= 2
        and _is_finite_number(cpu_sampling.get("avg_percent"))
        and _is_finite_number(cpu_sampling.get("min_percent"))
        and _is_finite_number(cpu_sampling.get("max_percent"))
    ):
        cpu_line += (
            f" (avg {float(cpu_sampling['avg_percent']):.1f}%, "
            f"range {float(cpu_sampling['min_percent']):.1f}–"
            f"{float(cpu_sampling['max_percent']):.1f}% across {sample_count} samples)"
        )
        if cpu_sampling.get("sustained_high") is True:
            cpu_line += " [sustained]"
        elif cpu_sampling.get("transient_spike") is True:
            cpu_line += " [transient spike]"
    print(f"  • CPU Utilization:   {cpu_line}")

    print(f"  • Memory Usage:      {mem.get('used_percent', 0.0):.1f}% ({mem_detail})")
    mem_extras: List[str] = []
    pressure_level = mem.get("pressure_level")
    if isinstance(pressure_level, str) and pressure_level.strip():
        mem_extras.append(f"Pressure: {pressure_level.strip()}")
    swap_used_mb = mem.get("swap_used_mb")
    if _is_finite_number(swap_used_mb):
        swap_total_mb = mem.get("swap_total_mb")
        if _is_finite_number(swap_total_mb):
            mem_extras.append(
                f"Swap: {float(swap_used_mb):.1f} / {float(swap_total_mb):.1f} MB"
            )
        else:
            mem_extras.append(f"Swap: {float(swap_used_mb):.1f} MB")
    if mem_extras:
        print(f"  • Memory Status:     {' | '.join(mem_extras)}")

    print(
        f"  • Primary Storage:   {disk.get('used_percent', 0.0):.1f}% full "
        f"({format_bytes(disk_used_bytes)} used / {format_bytes(disk_free_bytes)} free)"
    )
    disk_io = system.get("disk_io") if isinstance(system.get("disk_io"), dict) else {}
    if disk_io.get("available") is True and _is_finite_number(disk_io.get("mb_per_sec")):
        io_mb_s = float(disk_io["mb_per_sec"])
        tps = disk_io.get("tps")
        if _is_finite_number(tps):
            print(f"  • Disk I/O:          {io_mb_s:.1f} MB/s ({int(round(float(tps)))} tps)")
        else:
            print(f"  • Disk I/O:          {io_mb_s:.1f} MB/s")

    battery = system.get("battery") if isinstance(system.get("battery"), dict) else {}
    if battery.get("battery_present") is True:
        batt_pct = battery.get("battery_percent")
        batt_meta = [
            str(v).strip()
            for v in (battery.get("charging_state"), battery.get("power_source"))
            if isinstance(v, str) and v.strip()
        ]
        if _is_finite_number(batt_pct):
            batt_str = f"{int(round(float(batt_pct)))}%"
            if batt_meta:
                batt_str += f" ({', '.join(batt_meta)})"
            print(f"  • Battery:           {_sanitize_display_text(batt_str)}")
        elif batt_meta:
            print(f"  • Battery:           {_sanitize_display_text(', '.join(batt_meta))}")

    thermal = system.get("thermal") if isinstance(system.get("thermal"), dict) else {}
    cpu_speed_limit = thermal.get("cpu_speed_limit")
    if _is_finite_number(cpu_speed_limit):
        therm_str = f"CPU speed limit {int(round(float(cpu_speed_limit)))}%"
        if thermal.get("thermal_throttling") is True:
            therm_str += " [THROTTLED]"
        print(f"  • Thermal:           {therm_str}")

    sec_posture = (
        system.get("security_posture")
        if isinstance(system.get("security_posture"), dict)
        else {}
    )
    sec_parts = [
        f"{label}={_format_security_posture_value(sec_posture[key])}"
        for key, label in _SECURITY_POSTURE_LABELS
        if sec_posture.get(key) is not None
    ]
    if sec_parts:
        print(f"  • Security:          {_sanitize_display_text(', '.join(sec_parts))}")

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
            ftag = _format_finding_type_tag(f.get("finding_type"))
            tag_prefix = f" {ftag}" if ftag else ""
            title = _sanitize_display_text(f.get("title", ""))
            reason = f.get("reason", "")
            print(f"  {i}. [{sev}]{tag_prefix} {title}")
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
            ftag = _format_finding_type_tag(s.get("finding_type"))
            tag_prefix = f" {ftag}" if ftag else ""
            title = _sanitize_display_text(s.get("title", ""))
            reason = s.get("reason", "")
            print(f"  {i}. [{sev}]{tag_prefix} {title}")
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
    has_recovery = bool(args.recovery)
    has_duplicates = bool(args.duplicates)
    has_dev_envs = bool(args.dev_envs)
    has_apps = bool(args.apps)
    has_app = args.app is not None
    has_trends = bool(args.trends)
    has_session = args.session is not None
    has_tui = bool(args.tui)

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
    save_session = not args.no_session
    save_telemetry = (not args.no_telemetry) and (not args.no_session)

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
    if has_recovery and (has_execute or has_undo or has_undo_last or has_history):
        _emit_cli_error(
            "Cannot combine --recovery with --execute, --undo, --undo-last, or --history.",
            as_json=args.json,
        )
        return 1
    if has_duplicates and (
        has_execute or has_undo or has_undo_last or has_history or has_recovery or has_dev_envs
    ):
        _emit_cli_error(
            "Cannot combine --duplicates with --execute, --undo, --undo-last, "
            "--history, --recovery, or --dev-envs.",
            as_json=args.json,
        )
        return 1
    if has_dev_envs and (
        has_execute or has_undo or has_undo_last or has_history or has_recovery
    ):
        _emit_cli_error(
            "Cannot combine --dev-envs with --execute, --undo, --undo-last, "
            "--history, or --recovery.",
            as_json=args.json,
        )
        return 1
    if has_session and (
        has_history
        or has_recovery
        or has_undo
        or has_undo_last
        or has_duplicates
        or has_dev_envs
        or has_trends
    ):
        _emit_cli_error(
            "Cannot combine --session with --history, --recovery, --undo, --undo-last, "
            "--duplicates, --dev-envs, or --trends.",
            as_json=args.json,
        )
        return 1
    if has_apps and (
        has_app
        or has_trends
        or has_execute
        or has_undo
        or has_undo_last
        or has_history
        or has_recovery
        or has_duplicates
        or has_dev_envs
    ):
        _emit_cli_error(
            "Cannot combine --apps with --app, --trends, --execute, --undo, "
            "--undo-last, --history, --recovery, --duplicates, or --dev-envs.",
            as_json=args.json,
        )
        return 1
    if has_app and (
        has_trends
        or has_execute
        or has_undo
        or has_undo_last
        or has_history
        or has_recovery
        or has_duplicates
        or has_dev_envs
    ):
        _emit_cli_error(
            "Cannot combine --app with --trends, --execute, --undo, "
            "--undo-last, --history, --recovery, --duplicates, or --dev-envs.",
            as_json=args.json,
        )
        return 1
    if has_trends and (
        has_execute
        or has_undo
        or has_undo_last
        or has_history
        or has_recovery
        or has_duplicates
        or has_dev_envs
    ):
        _emit_cli_error(
            "Cannot combine --trends with --execute, --undo, --undo-last, "
            "--history, --recovery, --duplicates, or --dev-envs.",
            as_json=args.json,
        )
        return 1

    if has_tui and (
        has_execute
        or has_undo
        or has_undo_last
        or has_history
        or has_recovery
        or has_trends
        or has_apps
        or has_app
        or has_duplicates
        or has_dev_envs
        or args.json
    ):
        _emit_cli_error(
            "Cannot combine --tui with --execute, --undo, --undo-last, --history, "
            "--recovery, --trends, --apps, --app, --duplicates, --dev-envs, or --json.",
            as_json=args.json,
        )
        return 1

    # Interactive Textual TUI (lazy import so CLI works even without textual installed).
    if has_tui:
        try:
            from ui.tui import launch_tui
        except ImportError:
            sys.stderr.write(
                "Interactive TUI requires 'textual'. Install with: pip install textual\n"
            )
            return 1
        launch_tui(
            initial_session_id=args.session,
            initial_mode="deep" if args.deep else "quick",
            include_vendor_probes=not args.no_vendor_probes,
            record_telemetry=not args.no_telemetry,
            auto_scan=False,
        )
        return 0

    # Read-only local telemetry trends (skips full system scan).
    if has_trends:
        return handle_trends_command(
            as_json=args.json,
        )

    # Read-only unified Application Manager table / single-app inspector.
    if has_apps:
        return handle_apps_command(
            session_id=args.session,
            show_all=args.all,
            as_json=args.json,
            mode=scan_mode,
            max_workers=max_workers,
            use_cache=use_cache,
        )
    if has_app:
        return handle_app_detail_command(
            args.app,
            session_id=args.session,
            as_json=args.json,
            mode=scan_mode,
            max_workers=max_workers,
            use_cache=use_cache,
        )

    # Read-only duplicate file detection (skips full system scan).
    if has_duplicates:
        return handle_duplicates_command(
            scan_dirs=args.scan_dir,
            min_mb=args.min_mb,
            as_json=args.json,
            show_all=args.all,
        )

    # Read-only abandoned development environments scan (skips full system scan).
    if has_dev_envs:
        return handle_dev_envs_command(
            scan_dirs=args.scan_dir,
            min_mb=args.min_mb,
            as_json=args.json,
            show_all=args.all,
        )

    # Read-only history view (skips full system scan).
    if has_history:
        return handle_history_command(
            as_json=args.json,
            show_all=args.all,
        )

    # Read-only recovery & undo-retained storage summary (skips full system scan).
    if has_recovery:
        return handle_recovery_command(
            as_json=args.json,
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

    # Opt-in execution mode (uses saved session or fresh scan + live re-validation).
    if has_execute:
        return handle_execute_command(
            action_ids=args.execute,
            dry_run=args.dry_run,
            assume_yes=args.yes,
            as_json=args.json,
            include_vendor_probes=not args.no_vendor_probes,
            mode=scan_mode,
            max_workers=max_workers,
            use_cache=use_cache,
            session_id=args.session,
            record_telemetry=not args.no_telemetry,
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
        saved_session_id = (
            _persist_scan_session(diagnostics, progress_stream=progress_stream)
            if save_session
            else None
        )
        if args.json or args.output:
            actions_payload: Dict[str, Any] = {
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
            if saved_session_id is not None:
                actions_payload["session_id"] = saved_session_id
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
        if saved_session_id is not None:
            print(
                f"Session ID: {saved_session_id} "
                f"(valid 30m — use with --execute <action_id> --session {saved_session_id})"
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
    saved_session_id = (
        _persist_scan_session(diagnostics, progress_stream=progress_stream)
        if save_session
        else None
    )
    if save_telemetry:
        _record_telemetry_snapshot(diagnostics, progress_stream=progress_stream)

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
    if saved_session_id is not None:
        print(
            f"Session ID: {saved_session_id} "
            f"(valid 30m — use with --execute <action_id> --session {saved_session_id})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
