"""
Actions/history.py

Atomic, append-only-friendly JSON action history storage for executed cleanup
actions and undo tracking.

Never permanently deletes user files and never silently overwrites corrupt
history files.
"""

import copy
from datetime import datetime, timezone
import json
import os
import tempfile
from typing import Any, Dict, List, Optional, Tuple
import uuid

from Analysis.policy import (
    _canonicalize_parent,
    _expand_user_path,
    _has_raw_parent_traversal,
    _is_same_or_descendant,
    _is_strict_descendant,
    _normalize_path,
    _relative_after_prefix,
    _resolve_home_roots,
    _safe_realpath,
    check_path_protection,
)

_REQUIRED_RECORD_FIELDS = (
    "action_id",
    "action_type",
    "target",
    "success",
    "reversible",
    "source_recommendation_id",
)

_SAFE_MACOS_TEMP_ROOTS: Tuple[str, ...] = (
    "/private/var/folders",
    "/var/folders",
    "/private/tmp",
    "/tmp",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_record_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"hist-{ts}-{uuid.uuid4().hex[:8]}"


def get_history_path(home_dir: Optional[str] = None) -> str:
    """Return the default history file path (<home>/.file_cleanup/history.json)."""
    home_logical, _ = _resolve_home_roots(home_dir)
    return _normalize_path(os.path.join(home_logical, ".file_cleanup", "history.json"))


def _resolve_history_path(
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    if history_path is None:
        return get_history_path(home_dir=home_dir)

    if not isinstance(history_path, str) or not history_path.strip() or "\x00" in history_path:
        raise ValueError("history_path must be a non-empty string without null bytes")
    if _has_raw_parent_traversal(history_path):
        raise ValueError("history_path must not contain parent directory traversal ('..')")

    home_logical, _ = _resolve_home_roots(home_dir)
    expanded = _expand_user_path(history_path, home_logical)
    if not os.path.isabs(expanded):
        expanded = os.path.abspath(expanded)
    return _normalize_path(expanded)


def _walk_existing_components_no_symlinks(root_resolved: str, rel_path: str) -> None:
    """
    Walk every existing component of `rel_path` beneath `root_resolved` without
    creating any directory, rejecting any symlink or non-directory ancestor.
    """
    parts = [part for part in rel_path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise ValueError(f"Invalid relative history path: '{rel_path}'")

    current = root_resolved
    for part in parts[:-1]:
        current = os.path.join(current, part)
        if not os.path.lexists(current):
            return
        if os.path.islink(current):
            raise ValueError(f"History path component must not be a symbolic link: '{current}'")
        if not os.path.isdir(current):
            raise ValueError(f"History parent component is not a directory: '{current}'")

    leaf = os.path.join(current, parts[-1])
    if os.path.islink(leaf):
        raise ValueError(f"History file path must not be a symbolic link: '{leaf}'")
    if os.path.isdir(leaf):
        raise ValueError(f"History file path must not be a directory: '{leaf}'")


def _is_safe_explicit_macos_temp_history_path(path: str, home_resolved: str) -> bool:
    """
    Return True ONLY when an explicit custom history_path resides under a
    standard macOS temporary root (/var/folders, /private/var/folders, /tmp,
    /private/tmp) with zero symlink components below that root and without
    resolving into home or any protected location.
    """
    matched_logical_root: Optional[str] = None
    for root in _SAFE_MACOS_TEMP_ROOTS:
        if _is_strict_descendant(path, root, case_insensitive=True):
            matched_logical_root = root
            break
    if matched_logical_root is None:
        return False

    try:
        resolved_root = _safe_realpath(matched_logical_root)
        canonical_logical = _canonicalize_parent(path)
        resolved_path = _safe_realpath(path)
    except OSError:
        return False

    if not _is_strict_descendant(canonical_logical, resolved_root, case_insensitive=True):
        return False
    if not _is_strict_descendant(resolved_path, resolved_root, case_insensitive=True):
        return False
    if home_resolved != "/" and _is_same_or_descendant(
        resolved_path, home_resolved, case_insensitive=True
    ):
        return False

    rel_path = _relative_after_prefix(path, matched_logical_root)
    try:
        _walk_existing_components_no_symlinks(resolved_root, rel_path)
    except ValueError:
        return False

    return True


def _validate_history_path_safety(
    path: str,
    history_path_was_explicit: bool,
    home_dir: Optional[str] = None,
) -> None:
    """
    Strictly read-only safety validation for a resolved history file path.

    Never creates directories or modifies disk. Rejects symlinks at the file
    itself, in any existing component under `home_dir` (including `.file_cleanup`),
    at the immediate parent directory, or paths resolving into protected locations.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ValueError("Invalid history path")
    if _has_raw_parent_traversal(path):
        raise ValueError("History path must not contain parent directory traversal ('..')")

    if os.path.islink(path):
        raise ValueError(f"History file path must not be a symbolic link: '{path}'")
    if os.path.isdir(path):
        raise ValueError(f"History file path must not be a directory: '{path}'")

    parent = os.path.dirname(path) or "/"
    if os.path.islink(parent):
        raise ValueError(f"History parent directory must not be a symbolic link: '{parent}'")
    if os.path.lexists(parent) and not os.path.isdir(parent):
        raise ValueError(f"History parent path exists and is not a directory: '{parent}'")

    home_logical, home_resolved = _resolve_home_roots(home_dir)

    in_home_logical = home_logical != "/" and _is_strict_descendant(
        path, home_logical, case_insensitive=True
    )
    in_home_resolved = home_resolved != "/" and _is_strict_descendant(
        path, home_resolved, case_insensitive=True
    )
    is_under_home = (not history_path_was_explicit) or in_home_logical or in_home_resolved

    if is_under_home:
        if home_resolved == "/":
            raise ValueError("Home directory cannot be filesystem root '/'")
        if in_home_logical:
            rel_path = _relative_after_prefix(path, home_logical)
        elif in_home_resolved:
            rel_path = _relative_after_prefix(path, home_resolved)
        else:
            raise ValueError(f"Default history path must reside inside home directory: '{path}'")

        _walk_existing_components_no_symlinks(home_resolved, rel_path)

        try:
            canonical_logical = _canonicalize_parent(path)
            resolved_path = _safe_realpath(path)
        except OSError as exc:
            raise ValueError(f"Unable to resolve history path safely: {exc}") from exc

        if not _is_strict_descendant(
            canonical_logical, home_resolved, case_insensitive=True
        ) or not _is_strict_descendant(resolved_path, home_resolved, case_insensitive=True):
            raise ValueError(f"History path resolves outside home directory: '{path}'")

        is_protected, prot_reason = check_path_protection(path, home_dir=home_dir)
        if is_protected:
            raise ValueError(prot_reason or f"History path is protected: '{path}'")
        return

    # Explicit custom history_path outside home_dir: reject protected locations
    # while allowing non-symlinked macOS temp directories (/var/folders, /tmp).
    is_protected, prot_reason = check_path_protection(path, home_dir=home_dir)
    if is_protected and not _is_safe_explicit_macos_temp_history_path(path, home_resolved):
        raise ValueError(prot_reason or f"History path is protected: '{path}'")


def _ensure_safe_default_history_dir(home_dir: Optional[str]) -> None:
    """Verify <home>/.file_cleanup is not a symlink escaping home and create with 0o700."""
    _, home_resolved = _resolve_home_roots(home_dir)
    if home_resolved == "/":
        raise ValueError("Home directory cannot be filesystem root '/'")

    managed_dir = _normalize_path(os.path.join(home_resolved, ".file_cleanup"))
    if os.path.lexists(managed_dir):
        if os.path.islink(managed_dir):
            raise ValueError(f"History directory must not be a symbolic link: {managed_dir}")
        if not os.path.isdir(managed_dir):
            raise ValueError(f"History directory path exists and is not a directory: {managed_dir}")
    else:
        try:
            os.mkdir(managed_dir, 0o700)
        except FileExistsError:
            if os.path.islink(managed_dir) or not os.path.isdir(managed_dir):
                raise ValueError(f"Invalid history directory: {managed_dir}")
        os.chmod(managed_dir, 0o700)

    resolved_managed = _safe_realpath(managed_dir)
    if not _is_strict_descendant(resolved_managed, home_resolved, case_insensitive=True):
        raise ValueError(f"History directory resolves outside home directory: {managed_dir}")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not allowed")


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"History record field '{field_name}' must be a non-empty string")
    return value


def _validate_optional_str(value: Any, field_name: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"History record field '{field_name}' must be a str or None")
    return value


def _normalize_and_validate_record(record: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("History record must be a dict")

    missing = [key for key in _REQUIRED_RECORD_FIELDS if key not in record]
    if missing:
        raise ValueError(f"History record missing required field(s): {', '.join(missing)}")

    record_id = (
        _validate_non_empty_str(record["id"], "id")
        if "id" in record
        else generate_record_id()
    )
    action_id = _validate_non_empty_str(record["action_id"], "action_id")
    timestamp = (
        _validate_non_empty_str(record["timestamp"], "timestamp")
        if "timestamp" in record
        else _utc_now_iso()
    )
    action_type = _validate_non_empty_str(record["action_type"], "action_type")
    target = _validate_non_empty_str(record["target"], "target")
    source_recommendation_id = _validate_non_empty_str(
        record["source_recommendation_id"], "source_recommendation_id"
    )

    if not isinstance(record["success"], bool):
        raise ValueError("History record field 'success' must be a bool")
    if not isinstance(record["reversible"], bool):
        raise ValueError("History record field 'reversible' must be a bool")

    undone = record.get("undone", False)
    if not isinstance(undone, bool):
        raise ValueError("History record field 'undone' must be a bool")

    undone_at = _validate_optional_str(record.get("undone_at", None), "undone_at")
    original_path = _validate_optional_str(record.get("original_path", None), "original_path")
    new_path = _validate_optional_str(record.get("new_path", None), "new_path")
    error = _validate_optional_str(record.get("error", None), "error")

    message = record.get("message", "")
    if not isinstance(message, str):
        raise ValueError("History record field 'message' must be a str")

    raw_metadata = record.get("metadata", {})
    if not isinstance(raw_metadata, dict):
        raise ValueError("History record field 'metadata' must be a dict")

    normalized: Dict[str, Any] = {
        "id": record_id,
        "action_id": action_id,
        "timestamp": timestamp,
        "action_type": action_type,
        "target": target,
        "original_path": original_path,
        "new_path": new_path,
        "success": record["success"],
        "reversible": record["reversible"],
        "undone": undone,
        "undone_at": undone_at,
        "source_recommendation_id": source_recommendation_id,
        "message": message,
        "error": error,
        "metadata": copy.deepcopy(raw_metadata),
    }

    try:
        json.dumps(normalized, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"History record is not strictly JSON-serializable: {exc}") from exc

    return normalized


def _write_history_atomic(
    path: str,
    records: List[Dict[str, Any]],
    home_dir: Optional[str] = None,
    history_path_was_explicit: bool = True,
) -> None:
    """Atomically write history records JSON to path with 0o600 permissions."""
    _validate_history_path_safety(
        path,
        history_path_was_explicit=history_path_was_explicit,
        home_dir=home_dir,
    )

    parent = os.path.dirname(path) or "."
    parent_existed = os.path.exists(parent)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    if not parent_existed:
        os.chmod(parent, 0o700)

    payload = json.dumps(records, indent=2, allow_nan=False) + "\n"

    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=".history.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _read_history_records(path: str) -> List[Dict[str, Any]]:
    if not os.path.lexists(path):
        return []

    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Corrupt history file at '{path}': {exc}") from exc

    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise ValueError(
            f"Corrupt history file at '{path}': expected a JSON array of record objects"
        )

    return copy.deepcopy(raw)


def load_history(
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Load action history records from disk.

    Returns [] if the history file does not yet exist. Raises ValueError on
    unsafe/symlinked paths, corrupt JSON, non-standard JSON constants, or
    invalid structure without modifying or clobbering the file.
    """
    path = _resolve_history_path(history_path=history_path, home_dir=home_dir)
    _validate_history_path_safety(
        path,
        history_path_was_explicit=(history_path is not None),
        home_dir=home_dir,
    )
    return _read_history_records(path)


def append_history_record(
    record: Dict[str, Any],
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validate a history record, append it to history storage atomically, and
    return a copy of the stored record.
    """
    normalized = _normalize_and_validate_record(record)
    explicit = history_path is not None
    path = _resolve_history_path(history_path=history_path, home_dir=home_dir)
    _validate_history_path_safety(path, history_path_was_explicit=explicit, home_dir=home_dir)

    records = _read_history_records(path)
    if not explicit:
        _ensure_safe_default_history_dir(home_dir)

    records.append(normalized)
    _write_history_atomic(
        path,
        records,
        home_dir=home_dir,
        history_path_was_explicit=explicit,
    )
    return copy.deepcopy(normalized)


def _find_matching_record_index(records: List[Dict[str, Any]], record_id: str) -> Optional[int]:
    """Find most recent match by exact `id` first, then by `action_id`."""
    if not isinstance(record_id, str) or not record_id.strip():
        return None

    for idx in range(len(records) - 1, -1, -1):
        if records[idx].get("id") == record_id:
            return idx

    for idx in range(len(records) - 1, -1, -1):
        if records[idx].get("action_id") == record_id:
            return idx

    return None


def get_record_by_id(
    record_id: str,
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Return the most recent history record matching `id` or `action_id`, or None.
    """
    if not isinstance(record_id, str) or not record_id.strip():
        return None

    records = load_history(history_path=history_path, home_dir=home_dir)
    idx = _find_matching_record_index(records, record_id)
    if idx is None:
        return None
    return copy.deepcopy(records[idx])


def get_last_reversible_record(
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Return the most recent history record with success=True, reversible=True,
    and undone=False, or None if no such record exists.
    """
    records = load_history(history_path=history_path, home_dir=home_dir)
    for idx in range(len(records) - 1, -1, -1):
        rec = records[idx]
        if (
            rec.get("success") is True
            and rec.get("reversible") is True
            and rec.get("undone") is False
        ):
            return copy.deepcopy(rec)
    return None


def mark_record_undone(
    record_id: str,
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
    undone_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Atomically mark a matching history record as undone.

    Raises KeyError if no record matches `record_id`, or ValueError if the
    record is already marked undone, path is unsafe, or `undone_at` is invalid.
    """
    if not isinstance(record_id, str) or not record_id.strip():
        raise KeyError(f"History record not found: {record_id!r}")

    effective_undone_at = (
        _utc_now_iso()
        if undone_at is None
        else _validate_non_empty_str(undone_at, "undone_at")
    )

    explicit = history_path is not None
    path = _resolve_history_path(history_path=history_path, home_dir=home_dir)
    _validate_history_path_safety(path, history_path_was_explicit=explicit, home_dir=home_dir)

    records = _read_history_records(path)
    idx = _find_matching_record_index(records, record_id)
    if idx is None:
        raise KeyError(f"History record not found: {record_id!r}")

    target_record = records[idx]
    if target_record.get("undone") is True:
        raise ValueError(
            f"History record '{target_record.get('id', record_id)}' is already undone"
        )

    if not explicit:
        _ensure_safe_default_history_dir(home_dir)

    target_record["undone"] = True
    target_record["undone_at"] = effective_undone_at
    _write_history_atomic(
        path,
        records,
        home_dir=home_dir,
        history_path_was_explicit=explicit,
    )
    return copy.deepcopy(target_record)
