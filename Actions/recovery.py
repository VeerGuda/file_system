"""
Actions/recovery.py

Strictly read-only recovery and retained-storage inspector for reversible
cleanup actions.

Safety invariants:
- 100% READ-ONLY: zero deletions, zero filesystem mutations, zero directory
  creations.
- NEVER follows symbolic links when inspecting managed directories or measuring
  retained storage.
- NEVER performs automatic permanent deletion.
"""

import os
import stat
from typing import Any, Dict, List, Optional, Set, Tuple

from Actions.history import find_incomplete_journal_entries, load_history
from Actions.undo import REVERSIBLE_UNDO_ACTION_TYPES, validate_undo
from Analysis.policy import (
    _canonicalize_parent,
    _normalize_path,
    _resolve_home_roots,
)
from cleaners.base import measure_directory_bytes

_ACTION_TYPE_TO_CATEGORY: Dict[str, str] = {
    "move_to_trash": "trash",
    "quarantine_file": "quarantine",
    "clear_cache": "cache_backup",
    "disable_startup": "startup_backup",
}

_MANAGED_SUBDIRS: Tuple[Tuple[str, str], ...] = (
    ("quarantine", "quarantine"),
    ("cache_backup", "cache_backup"),
    ("disabled_startup", "startup_backup"),
    ("startup_backups", "startup_backup"),
)

_CATEGORY_LABELS: Tuple[Tuple[str, str], ...] = (
    ("trash", "Trash"),
    ("quarantine", "Quarantine"),
    ("cache_backup", "Cache Backups"),
    ("startup_backup", "Startup Backups"),
)


def _format_bytes(num_bytes: Any) -> str:
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, (int, float)) or num_bytes < 0:
        return "0 B"
    val = int(num_bytes)
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.1f} MB"
    if val >= 1024:
        return f"{val / 1024.0:.1f} KB"
    return f"{val} B"


def _is_real_dir_no_symlink(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _path_match_keys(path: Optional[str]) -> Set[str]:
    keys: Set[str] = set()
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return keys
    norm = _normalize_path(path)
    keys.add(norm)
    keys.add(norm.lower())
    try:
        canon = _canonicalize_parent(norm)
        keys.add(canon)
        keys.add(canon.lower())
    except OSError:
        pass
    return keys


def _scan_untracked_managed_items(
    home_dir: Optional[str],
    tracked_keys: Set[str],
    errors: List[str],
) -> List[Dict[str, Any]]:
    """
    Scan `<home>/.file_cleanup/{quarantine,cache_backup,disabled_startup,startup_backups}`
    strictly read-only without following symlinks and return entries not referenced
    by any active recoverable item.
    """
    home_logical, _ = _resolve_home_roots(home_dir)
    managed_root = _normalize_path(os.path.join(home_logical, ".file_cleanup"))
    if not _is_real_dir_no_symlink(managed_root):
        return []

    untracked: List[Dict[str, Any]] = []
    for subdir_name, category in _MANAGED_SUBDIRS:
        subdir_path = _normalize_path(os.path.join(managed_root, subdir_name))
        if not _is_real_dir_no_symlink(subdir_path):
            continue

        try:
            with os.scandir(subdir_path) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            errors.append(f"Unable to inspect managed directory '{subdir_path}': {exc}")
            continue

        for entry in entries:
            entry_path = _normalize_path(entry.path)
            if _path_match_keys(entry_path) & tracked_keys:
                continue

            try:
                is_symlink = entry.is_symlink()
            except OSError:
                is_symlink = False

            allocated_bytes = 0 if is_symlink else measure_directory_bytes(entry_path)
            untracked.append({
                "path": entry_path,
                "category": category,
                "allocated_bytes": allocated_bytes,
                "is_symlink": is_symlink,
            })

    return untracked


def collect_recovery_summary(
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspect action history and all managed undo storage locations strictly
    read-only and return a structured recovery & retained-storage summary.

    Never creates directories, mutates files, follows symlinks, or deletes data.
    """
    errors: List[str] = []
    records: List[Dict[str, Any]] = []
    incomplete_journal_entries: List[Dict[str, Any]] = []

    history_loaded = False
    try:
        records = load_history(history_path=history_path, home_dir=home_dir)
        history_loaded = True
    except (ValueError, OSError) as exc:
        errors.append(str(exc) or exc.__class__.__name__)

    if history_loaded:
        try:
            incomplete_journal_entries = find_incomplete_journal_entries(
                history_path=history_path,
                home_dir=home_dir,
            )
        except (ValueError, OSError) as exc:
            errors.append(str(exc) or exc.__class__.__name__)

    recoverable_items: List[Dict[str, Any]] = []
    tracked_keys: Set[str] = set()
    by_category_bytes: Dict[str, int] = {
        "trash": 0,
        "quarantine": 0,
        "cache_backup": 0,
        "startup_backup": 0,
    }

    for record in records:
        if not isinstance(record, dict):
            continue
        action_type = record.get("action_type")
        if (
            action_type not in REVERSIBLE_UNDO_ACTION_TYPES
            or record.get("success") is not True
            or record.get("reversible") is not True
            or record.get("undone") is not False
        ):
            continue

        raw_new = record.get("new_path")
        backup_path = raw_new if isinstance(raw_new, str) and raw_new.strip() else None

        raw_meta = record.get("metadata")
        meta = raw_meta if isinstance(raw_meta, dict) else {}
        raw_secondary = meta.get("backup_path") or meta.get("quarantine_meta_path")
        secondary_backup_path = (
            raw_secondary
            if isinstance(raw_secondary, str) and raw_secondary.strip()
            else None
        )

        if backup_path is not None and "\x00" not in backup_path:
            try:
                exists_on_disk = os.path.lexists(backup_path)
            except OSError:
                exists_on_disk = False
            allocated_bytes = measure_directory_bytes(backup_path)
        else:
            exists_on_disk = False
            allocated_bytes = 0

        validation = validate_undo(record, home_dir=home_dir)
        undo_available = bool(validation.valid)
        undo_blocker = None if validation.valid else validation.reason

        raw_id = record.get("id")
        raw_action_id = record.get("action_id")
        history_id = (
            raw_id
            if isinstance(raw_id, str) and raw_id.strip()
            else (raw_action_id if isinstance(raw_action_id, str) and raw_action_id.strip() else "")
        )

        item = {
            "history_id": history_id,
            "action_id": raw_action_id,
            "action_type": action_type,
            "timestamp": record.get("timestamp"),
            "state": record.get("state"),
            "original_path": record.get("original_path"),
            "backup_path": backup_path,
            "secondary_backup_path": secondary_backup_path,
            "allocated_bytes": allocated_bytes,
            "exists_on_disk": exists_on_disk,
            "undo_available": undo_available,
            "undo_blocker": undo_blocker,
        }
        recoverable_items.append(item)

        category = _ACTION_TYPE_TO_CATEGORY.get(action_type)
        if category is not None:
            by_category_bytes[category] += allocated_bytes

        tracked_keys.update(_path_match_keys(backup_path))
        tracked_keys.update(_path_match_keys(secondary_backup_path))

    untracked_managed_items = _scan_untracked_managed_items(
        home_dir=home_dir,
        tracked_keys=tracked_keys,
        errors=errors,
    )
    for untracked in untracked_managed_items:
        cat = untracked.get("category")
        if cat in by_category_bytes:
            by_category_bytes[cat] += int(untracked.get("allocated_bytes", 0))

    retained_tracked_bytes = sum(int(item["allocated_bytes"]) for item in recoverable_items)
    retained_untracked_bytes = sum(int(item["allocated_bytes"]) for item in untracked_managed_items)
    undo_ready_count = sum(1 for item in recoverable_items if item["undo_available"])

    return {
        "recoverable_items": recoverable_items,
        "incomplete_journal_entries": incomplete_journal_entries,
        "untracked_managed_items": untracked_managed_items,
        "totals": {
            "recoverable_count": len(recoverable_items),
            "undo_ready_count": undo_ready_count,
            "incomplete_count": len(incomplete_journal_entries),
            "untracked_count": len(untracked_managed_items),
            "retained_tracked_bytes": retained_tracked_bytes,
            "retained_untracked_bytes": retained_untracked_bytes,
            "total_retained_bytes": retained_tracked_bytes + retained_untracked_bytes,
            "by_category_bytes": by_category_bytes,
        },
        "errors": errors,
    }


def format_recovery_report(summary: Dict[str, Any]) -> str:
    """Render a clean, human-readable terminal report from `collect_recovery_summary`."""
    totals = summary.get("totals") if isinstance(summary.get("totals"), dict) else {}
    by_cat = (
        totals.get("by_category_bytes")
        if isinstance(totals.get("by_category_bytes"), dict)
        else {}
    )
    recoverable_items = summary.get("recoverable_items") or []
    incomplete_entries = summary.get("incomplete_journal_entries") or []
    untracked_items = summary.get("untracked_managed_items") or []
    errors = summary.get("errors") or []

    lines: List[str] = [
        "=== Recovery & Retained Storage Summary ===",
        (
            f"Total Storage Retained for Undo: "
            f"{_format_bytes(totals.get('total_retained_bytes', 0))} "
            f"(Tracked: {_format_bytes(totals.get('retained_tracked_bytes', 0))}, "
            f"Untracked: {_format_bytes(totals.get('retained_untracked_bytes', 0))})"
        ),
        "Retained Storage by Location:",
    ]
    for key, label in _CATEGORY_LABELS:
        lines.append(f"  - {label}: {_format_bytes(by_cat.get(key, 0))}")

    lines.append(
        f"Items: {totals.get('recoverable_count', len(recoverable_items))} recoverable "
        f"({totals.get('undo_ready_count', 0)} ready to undo), "
        f"{totals.get('incomplete_count', len(incomplete_entries))} incomplete journal, "
        f"{totals.get('untracked_count', len(untracked_items))} untracked managed"
    )

    if errors or incomplete_entries:
        lines.append("")
        lines.append("WARNING: Recovery Issues Detected")
        for err in errors:
            lines.append(f"  [ERROR] {err}")
        for entry in incomplete_entries:
            rec_id = entry.get("id") or entry.get("action_id") or "<unknown>"
            act_type = entry.get("action_type") or "<unknown>"
            state = entry.get("state") or "<unknown>"
            target = entry.get("target") or entry.get("original_path") or "<unknown>"
            detail = entry.get("error") or entry.get("message") or "Operation did not finish cleanly"
            lines.append(
                f"  [INCOMPLETE] {rec_id} | {act_type} | state={state} | target={target} | {detail}"
            )

    lines.append("")
    lines.append("Recoverable Items:")
    if not recoverable_items:
        lines.append("  (none)")
    else:
        for item in recoverable_items:
            hist_id = item.get("history_id") or "<unknown>"
            act_type = item.get("action_type") or "<unknown>"
            ts = item.get("timestamp") or "<unknown>"
            orig = item.get("original_path") or "<unknown>"
            backup = item.get("backup_path") or "<missing>"
            size_str = _format_bytes(item.get("allocated_bytes", 0))
            if item.get("undo_available"):
                status = "READY"
            else:
                blocker = item.get("undo_blocker") or "Undo validation failed"
                status = f"BLOCKED ({blocker})"
            lines.append(f"  - [{hist_id}] {act_type} | {ts} | {size_str} | {status}")
            lines.append(f"      {orig} -> {backup}")
            secondary = item.get("secondary_backup_path")
            if secondary:
                lines.append(f"      secondary backup: {secondary}")

    if untracked_items:
        lines.append("")
        lines.append("Untracked Items Under .file_cleanup/:")
        for item in untracked_items:
            path = item.get("path") or "<unknown>"
            cat = item.get("category") or "<unknown>"
            size_str = _format_bytes(item.get("allocated_bytes", 0))
            sym_tag = " [symlink]" if item.get("is_symlink") else ""
            lines.append(f"  - [{cat}] {path} ({size_str}){sym_tag}")

    lines.append("")
    lines.append(
        "Note: No automatic permanent deletion is performed. "
        "Use '--undo <id>' or '--undo-last' to restore recoverable items."
    )
    return "\n".join(lines)
