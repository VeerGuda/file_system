"""
Actions/history.py

Atomic, append-only-friendly JSON action history storage for executed cleanup
actions and undo tracking.

Never permanently deletes user files and never silently overwrites corrupt
history files.
"""

import contextlib
import copy
from datetime import datetime, timezone
import errno
import fcntl
import json
import math
import os
import stat
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple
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

VALID_ACTION_STATES = frozenset({
    "planned",
    "validated",
    "executing",
    "completed",
    "failed",
    "partially_completed",
    "undoing",
    "undone",
    "recovery_required",
})

INCOMPLETE_ACTION_STATES = frozenset({
    "executing",
    "undoing",
    "partially_completed",
    "recovery_required",
})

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


def get_lock_path(home_dir: Optional[str] = None) -> str:
    """Return the default execution lock path (<home>/.file_cleanup/action.lock)."""
    home_logical, _ = _resolve_home_roots(home_dir)
    return _normalize_path(os.path.join(home_logical, ".file_cleanup", "action.lock"))


def _resolve_managed_file_path(
    explicit_path: Optional[str],
    default_fn: Any,
    param_name: str,
    home_dir: Optional[str] = None,
) -> str:
    if explicit_path is None:
        return default_fn(home_dir=home_dir)

    if not isinstance(explicit_path, str) or not explicit_path.strip() or "\x00" in explicit_path:
        raise ValueError(f"{param_name} must be a non-empty string without null bytes")
    if _has_raw_parent_traversal(explicit_path):
        raise ValueError(f"{param_name} must not contain parent directory traversal ('..')")

    home_logical, _ = _resolve_home_roots(home_dir)
    expanded = _expand_user_path(explicit_path, home_logical)
    if not os.path.isabs(expanded):
        expanded = os.path.abspath(expanded)
    return _normalize_path(expanded)


def _resolve_history_path(
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    return _resolve_managed_file_path(
        history_path, get_history_path, "history_path", home_dir=home_dir
    )


def _resolve_lock_path(
    lock_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    return _resolve_managed_file_path(
        lock_path, get_lock_path, "lock_path", home_dir=home_dir
    )


def _walk_existing_components_no_symlinks(
    root_resolved: str,
    rel_path: str,
    label: str = "History",
) -> None:
    """
    Walk every existing component of `rel_path` beneath `root_resolved` without
    creating any directory, rejecting any symlink or non-directory ancestor.
    """
    parts = [part for part in rel_path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise ValueError(f"Invalid relative {label.lower()} path: '{rel_path}'")

    current = root_resolved
    for part in parts[:-1]:
        current = os.path.join(current, part)
        if not os.path.lexists(current):
            return
        if os.path.islink(current):
            raise ValueError(f"{label} path component must not be a symbolic link: '{current}'")
        if not os.path.isdir(current):
            raise ValueError(f"{label} parent component is not a directory: '{current}'")

    leaf = os.path.join(current, parts[-1])
    if os.path.islink(leaf):
        raise ValueError(f"{label} file path must not be a symbolic link: '{leaf}'")
    if os.path.isdir(leaf):
        raise ValueError(f"{label} file path must not be a directory: '{leaf}'")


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


def _validate_managed_file_path_safety(
    path: str,
    path_was_explicit: bool,
    home_dir: Optional[str] = None,
    label: str = "History",
) -> None:
    """
    Strictly read-only safety validation for a resolved history or lock file path.

    Never creates directories or modifies disk. Rejects symlinks at the file
    itself, in any existing component under `home_dir` (including `.file_cleanup`),
    at the immediate parent directory, or paths resolving into protected locations.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ValueError(f"Invalid {label.lower()} path")
    if _has_raw_parent_traversal(path):
        raise ValueError(f"{label} path must not contain parent directory traversal ('..')")

    if os.path.islink(path):
        raise ValueError(f"{label} file path must not be a symbolic link: '{path}'")
    if os.path.isdir(path):
        raise ValueError(f"{label} file path must not be a directory: '{path}'")

    parent = os.path.dirname(path) or "/"
    if os.path.islink(parent):
        raise ValueError(f"{label} parent directory must not be a symbolic link: '{parent}'")
    if os.path.lexists(parent) and not os.path.isdir(parent):
        raise ValueError(f"{label} parent path exists and is not a directory: '{parent}'")

    home_logical, home_resolved = _resolve_home_roots(home_dir)

    in_home_logical = home_logical != "/" and _is_strict_descendant(
        path, home_logical, case_insensitive=True
    )
    in_home_resolved = home_resolved != "/" and _is_strict_descendant(
        path, home_resolved, case_insensitive=True
    )
    is_under_home = (not path_was_explicit) or in_home_logical or in_home_resolved

    if is_under_home:
        if home_resolved == "/":
            raise ValueError("Home directory cannot be filesystem root '/'")
        if in_home_logical:
            rel_path = _relative_after_prefix(path, home_logical)
        elif in_home_resolved:
            rel_path = _relative_after_prefix(path, home_resolved)
        else:
            raise ValueError(
                f"Default {label.lower()} path must reside inside home directory: '{path}'"
            )

        _walk_existing_components_no_symlinks(home_resolved, rel_path, label=label)

        try:
            canonical_logical = _canonicalize_parent(path)
            resolved_path = _safe_realpath(path)
        except OSError as exc:
            raise ValueError(f"Unable to resolve {label.lower()} path safely: {exc}") from exc

        if not _is_strict_descendant(
            canonical_logical, home_resolved, case_insensitive=True
        ) or not _is_strict_descendant(resolved_path, home_resolved, case_insensitive=True):
            raise ValueError(f"{label} path resolves outside home directory: '{path}'")

        is_protected, prot_reason = check_path_protection(path, home_dir=home_dir)
        if is_protected:
            raise ValueError(prot_reason or f"{label} path is protected: '{path}'")
        return

    # Explicit custom path outside home_dir: reject protected locations
    # while allowing non-symlinked macOS temp directories (/var/folders, /tmp).
    is_protected, prot_reason = check_path_protection(path, home_dir=home_dir)
    if is_protected and not _is_safe_explicit_macos_temp_history_path(path, home_resolved):
        raise ValueError(prot_reason or f"{label} path is protected: '{path}'")


def _validate_history_path_safety(
    path: str,
    history_path_was_explicit: bool,
    home_dir: Optional[str] = None,
) -> None:
    _validate_managed_file_path_safety(
        path,
        path_was_explicit=history_path_was_explicit,
        home_dir=home_dir,
        label="History",
    )


@contextlib.contextmanager
def acquire_action_lock(
    home_dir: Optional[str] = None,
    lock_path: Optional[str] = None,
    timeout: float = 5.0,
    poll_interval: float = 0.05,
) -> Iterator[str]:
    """
    Acquire an exclusive process lock on `<home>/.file_cleanup/action.lock`
    (or an explicit safe `lock_path`) using non-blocking `fcntl.flock` with
    bounded retry up to `timeout` seconds.

    Never follows symlinked directories or symlinked lock files. Raises
    `TimeoutError` if the lock cannot be acquired within `timeout`.
    """
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) < 0.0
    ):
        raise ValueError("timeout must be a non-negative finite number")
    if (
        isinstance(poll_interval, bool)
        or not isinstance(poll_interval, (int, float))
        or not math.isfinite(float(poll_interval))
        or float(poll_interval) <= 0.0
    ):
        raise ValueError("poll_interval must be a positive finite number")

    explicit = lock_path is not None
    path = _resolve_lock_path(lock_path=lock_path, home_dir=home_dir)
    _validate_managed_file_path_safety(
        path, path_was_explicit=explicit, home_dir=home_dir, label="Lock"
    )

    if not explicit:
        _ensure_safe_default_history_dir(home_dir)
    else:
        parent = os.path.dirname(path) or "."
        parent_existed = os.path.exists(parent)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        if not parent_existed:
            os.chmod(parent, 0o700)

    _validate_managed_file_path_safety(
        path, path_was_explicit=explicit, home_dir=home_dir, label="Lock"
    )

    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, open_flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Lock file path must not be a symbolic link: '{path}'") from exc
        if exc.errno == errno.EISDIR:
            raise ValueError(f"Lock file path must not be a directory: '{path}'") from exc
        raise

    acquired = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Lock file path must be a regular file: '{path}'")
        os.fchmod(fd, 0o600)

        deadline = time.monotonic() + float(timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as exc:
                if isinstance(exc, BlockingIOError) or exc.errno in (
                    errno.EACCES,
                    errno.EAGAIN,
                    errno.EWOULDBLOCK,
                ):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        raise TimeoutError(
                            "Another cleanup or undo operation is currently in progress"
                        ) from exc
                    time.sleep(min(float(poll_interval), remaining))
                else:
                    raise

        yield path
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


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


def _derive_record_state(record: Dict[str, Any]) -> str:
    if record.get("undone") is True:
        return "undone"
    if record.get("success") is True:
        return "completed"
    return "failed"


def _validate_action_state(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_ACTION_STATES:
        raise ValueError(
            f"History record field 'state' must be one of {sorted(VALID_ACTION_STATES)}"
        )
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

    state = (
        _validate_action_state(record["state"])
        if "state" in record
        else _derive_record_state({"undone": undone, "success": record["success"]})
    )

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
        "state": state,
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

    records = copy.deepcopy(raw)
    for item in records:
        if "state" not in item:
            item["state"] = _derive_record_state(item)
        else:
            _validate_action_state(item["state"])
    return records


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
    undone=False, and state=='completed', or None if no such record exists.
    """
    records = load_history(history_path=history_path, home_dir=home_dir)
    for idx in range(len(records) - 1, -1, -1):
        rec = records[idx]
        if (
            rec.get("success") is True
            and rec.get("reversible") is True
            and rec.get("undone") is False
            and rec.get("state") == "completed"
        ):
            return copy.deepcopy(rec)
    return None


def begin_journal_entry(
    record: Dict[str, Any],
    state: str = "executing",
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Atomically persist a pre-mutation journal intent record BEFORE any disk
    mutation occurs and return a copy of the stored record (including its `id`).
    """
    if not isinstance(record, dict):
        raise ValueError("History record must be a dict")
    validated_state = _validate_action_state(state)

    entry = copy.deepcopy(record)
    entry["state"] = validated_state
    if validated_state in ("planned", "validated", "executing"):
        entry["success"] = False
    else:
        entry.setdefault("success", False)
    entry.setdefault("undone", False)
    entry.setdefault("undone_at", None)
    return append_history_record(entry, history_path=history_path, home_dir=home_dir)


def finalize_journal_entry(
    record_id: str,
    *,
    state: str,
    success: bool,
    new_path: Optional[str] = None,
    message: Optional[str] = None,
    error: Optional[str] = None,
    reversible: Optional[bool] = None,
    metadata_updates: Optional[Dict[str, Any]] = None,
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Atomically update a matching journal entry after verifying the real
    operation outcome.
    """
    if not isinstance(record_id, str) or not record_id.strip():
        raise KeyError(f"History record not found: {record_id!r}")

    validated_state = _validate_action_state(state)
    if not isinstance(success, bool):
        raise ValueError("History record field 'success' must be a bool")
    if new_path is not None:
        _validate_optional_str(new_path, "new_path")
    if message is not None and not isinstance(message, str):
        raise ValueError("History record field 'message' must be a str")
    if error is not None and not isinstance(error, str):
        raise ValueError("History record field 'error' must be a str or None")
    if reversible is not None and not isinstance(reversible, bool):
        raise ValueError("History record field 'reversible' must be a bool")
    if metadata_updates is not None and not isinstance(metadata_updates, dict):
        raise ValueError("metadata_updates must be a dict or None")

    explicit = history_path is not None
    path = _resolve_history_path(history_path=history_path, home_dir=home_dir)
    _validate_history_path_safety(path, history_path_was_explicit=explicit, home_dir=home_dir)

    records = _read_history_records(path)
    idx = _find_matching_record_index(records, record_id)
    if idx is None:
        raise KeyError(f"History record not found: {record_id!r}")

    target_record = records[idx]
    target_record["state"] = validated_state
    target_record["success"] = success
    if new_path is not None:
        target_record["new_path"] = new_path
    if message is not None:
        target_record["message"] = message
    target_record["error"] = error
    if reversible is not None:
        target_record["reversible"] = reversible
    if metadata_updates is not None:
        existing_meta = target_record.get("metadata")
        if not isinstance(existing_meta, dict):
            existing_meta = {}
        merged = copy.deepcopy(existing_meta)
        merged.update(copy.deepcopy(metadata_updates))
        target_record["metadata"] = merged

    try:
        json.dumps(target_record, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"History record is not strictly JSON-serializable: {exc}") from exc

    if not explicit:
        _ensure_safe_default_history_dir(home_dir)

    _write_history_atomic(
        path,
        records,
        home_dir=home_dir,
        history_path_was_explicit=explicit,
    )
    return copy.deepcopy(target_record)


def update_journal_state(
    record_id: str,
    state: str,
    *,
    error: Optional[str] = None,
    message: Optional[str] = None,
    undone: Optional[bool] = None,
    undone_at: Optional[str] = None,
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Atomically transition a matching journal record's state (e.g.,
    'completed' -> 'undoing' -> 'undone' or 'recovery_required').
    """
    if not isinstance(record_id, str) or not record_id.strip():
        raise KeyError(f"History record not found: {record_id!r}")

    validated_state = _validate_action_state(state)
    if error is not None and not isinstance(error, str):
        raise ValueError("History record field 'error' must be a str or None")
    if message is not None and not isinstance(message, str):
        raise ValueError("History record field 'message' must be a str")
    if undone is not None and not isinstance(undone, bool):
        raise ValueError("History record field 'undone' must be a bool")
    if undone_at is not None:
        _validate_non_empty_str(undone_at, "undone_at")

    explicit = history_path is not None
    path = _resolve_history_path(history_path=history_path, home_dir=home_dir)
    _validate_history_path_safety(path, history_path_was_explicit=explicit, home_dir=home_dir)

    records = _read_history_records(path)
    idx = _find_matching_record_index(records, record_id)
    if idx is None:
        raise KeyError(f"History record not found: {record_id!r}")

    target_record = records[idx]
    target_record["state"] = validated_state
    if error is not None:
        target_record["error"] = error
    if message is not None:
        target_record["message"] = message
    if undone is not None:
        target_record["undone"] = undone
    if undone_at is not None:
        target_record["undone_at"] = undone_at

    try:
        json.dumps(target_record, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"History record is not strictly JSON-serializable: {exc}") from exc

    if not explicit:
        _ensure_safe_default_history_dir(home_dir)

    _write_history_atomic(
        path,
        records,
        home_dir=home_dir,
        history_path_was_explicit=explicit,
    )
    return copy.deepcopy(target_record)


def find_incomplete_journal_entries(
    history_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return all history records whose state is in `INCOMPLETE_ACTION_STATES`.

    Strictly read-only: never creates directories or clobbers history.
    """
    records = load_history(history_path=history_path, home_dir=home_dir)
    return [
        copy.deepcopy(rec)
        for rec in records
        if rec.get("state") in INCOMPLETE_ACTION_STATES
    ]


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
    target_record["state"] = "undone"
    _write_history_atomic(
        path,
        records,
        home_dir=home_dir,
        history_path_was_explicit=explicit,
    )
    return copy.deepcopy(target_record)
