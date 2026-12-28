"""
Actions/undo.py

Safe, strictly validated undo/restore engine for reversible cleanup actions.

Safety invariants:
- NEVER permanently deletes any file, directory, audit sidecar, or backup.
- NEVER overwrites an existing file, directory, or symlink at `original_path`.
- Validates BOTH the staged source (`new_path`, strictly inside its expected
  managed directory) and the restore destination (`original_path`, unprotected,
  within allowed scope for `action_type`, no symlinked ancestors, no conflict).
- NEVER silently escalates administrator privileges and NEVER restores into `/System`.
- Re-validates filesystem safety immediately before moving and marks history
  records undone atomically.
"""

import contextlib
import os
import stat
from typing import Any, Dict, Optional, Tuple

from Actions.executor import _safe_move_no_overwrite
from Actions.history import (
    INCOMPLETE_ACTION_STATES,
    acquire_action_lock,
    get_last_reversible_record,
    get_record_by_id,
    mark_record_undone,
    update_journal_state,
)
from Actions.models import ActionResult, ValidationResult
from Actions.validator import (
    _check_startup_location,
    _is_in_allowed_dev_cache_dir,
    _is_strictly_inside_home,
)
from Analysis.policy import (
    _canonicalize_parent,
    _has_raw_parent_traversal,
    _is_same_or_descendant,
    _is_strict_descendant,
    _normalize_path,
    _relative_after_prefix,
    _resolve_home_roots,
    _safe_realpath,
    check_path_protection,
    is_in_standard_cache_dir,
)

REVERSIBLE_UNDO_ACTION_TYPES = frozenset({
    "move_to_trash",
    "quarantine_file",
    "clear_cache",
    "disable_startup",
})

_MANAGED_SOURCE_SUBDIRS: Dict[str, str] = {
    "move_to_trash": ".Trash",
    "quarantine_file": os.path.join(".file_cleanup", "quarantine"),
    "clear_cache": os.path.join(".file_cleanup", "cache_backup"),
    "disable_startup": os.path.join(".file_cleanup", "disabled_startup"),
}


def _extract_record_identifier(record: Dict[str, Any]) -> Optional[str]:
    for key in ("id", "action_id"):
        val = record.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return None


def _is_valid_absolute_path_str(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if "\x00" in value:
        return False
    if _has_raw_parent_traversal(value):
        return False
    if not os.path.isabs(value):
        return False
    return True


def _record_requires_admin(record: Dict[str, Any]) -> bool:
    if record.get("requires_admin") is True:
        return True
    meta = record.get("metadata")
    if isinstance(meta, dict) and meta.get("requires_admin") is True:
        return True
    return False


def _relative_under_home(
    norm_path: str,
    home_logical: str,
    home_resolved: str,
) -> Optional[str]:
    if home_resolved == "/":
        return None
    if home_logical != "/" and _is_strict_descendant(norm_path, home_logical, case_insensitive=True):
        return _relative_after_prefix(norm_path, home_logical)
    if _is_strict_descendant(norm_path, home_resolved, case_insensitive=True):
        return _relative_after_prefix(norm_path, home_resolved)
    return None


def _check_existing_ancestors_no_symlinks(
    root_dir: str,
    rel_path: str,
    label: str,
) -> Tuple[bool, Optional[str]]:
    """
    Walk every existing ancestor component (all components except the leaf) of
    `rel_path` beneath `root_dir`, rejecting any symlink or non-directory ancestor.
    Strictly read-only.
    """
    parts = [part for part in rel_path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        return False, f"Invalid relative {label} path: '{rel_path}'"

    current = root_dir
    for part in parts[:-1]:
        current = os.path.join(current, part)
        if not os.path.lexists(current):
            return True, None
        if os.path.islink(current):
            return False, f"Refusing to traverse symbolic link {label} ancestor: '{current}'"
        if not os.path.isdir(current):
            return False, f"Existing {label} ancestor is not a directory: '{current}'"
    return True, None


def _check_source_in_managed_location(
    new_norm: str,
    action_type: str,
    home_dir: Optional[str] = None,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Verify `new_norm` is strictly inside the expected managed directory for
    `action_type` with zero symlink components inside `home_dir` along its path.

    Returns (ok, reason, managed_resolved).
    """
    managed_subdir = _MANAGED_SOURCE_SUBDIRS.get(action_type)
    if managed_subdir is None:
        return False, f"No managed source location defined for action type '{action_type}'", None

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    if home_resolved == "/":
        return False, "Home directory cannot be filesystem root '/'", None

    managed_logical = _normalize_path(os.path.join(home_logical, managed_subdir))
    managed_resolved = _normalize_path(os.path.join(home_resolved, managed_subdir))

    in_managed = _is_strict_descendant(
        new_norm, managed_logical, case_insensitive=True
    ) or _is_strict_descendant(new_norm, managed_resolved, case_insensitive=True)
    if not in_managed:
        return (
            False,
            f"Source path '{new_norm}' is not strictly inside expected managed directory "
            f"for '{action_type}' ('{managed_logical}')",
            managed_resolved,
        )

    rel_from_home = _relative_under_home(new_norm, home_logical, home_resolved)
    if rel_from_home is None:
        return False, f"Source path '{new_norm}' does not reside inside home directory", managed_resolved

    ancestors_ok, ancestor_reason = _check_existing_ancestors_no_symlinks(
        home_resolved, rel_from_home, label="source"
    )
    if not ancestors_ok:
        return False, ancestor_reason, managed_resolved

    try:
        canonical_parent_path = _canonicalize_parent(new_norm)
    except OSError as exc:
        return False, f"Unable to resolve source path safely: {exc}", managed_resolved

    if not _is_strict_descendant(canonical_parent_path, managed_resolved, case_insensitive=True):
        return (
            False,
            f"Source path '{new_norm}' resolves outside expected managed directory '{managed_resolved}'",
            managed_resolved,
        )

    return True, None, managed_resolved


def _check_destination_not_managed(
    orig_norm: str,
    home_dir: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """Refuse restoring into `<home>/.file_cleanup` or `<home>/.Trash` (or descendants)."""
    home_logical, home_resolved = _resolve_home_roots(home_dir)
    try:
        dest_canon = _canonicalize_parent(orig_norm)
        dest_real = _safe_realpath(orig_norm)
    except OSError as exc:
        return False, f"Unable to resolve destination path safely: {exc}"

    dest_candidates = (orig_norm, dest_canon, dest_real)

    managed_roots = (
        _normalize_path(os.path.join(home_logical, ".file_cleanup")),
        _normalize_path(os.path.join(home_resolved, ".file_cleanup")),
    )
    for managed_root in managed_roots:
        for cand in dest_candidates:
            if _is_same_or_descendant(cand, managed_root, case_insensitive=True):
                return (
                    False,
                    "Refusing to restore into managed '.file_cleanup' directory or its contents",
                )

    trash_roots = (
        _normalize_path(os.path.join(home_logical, ".Trash")),
        _normalize_path(os.path.join(home_resolved, ".Trash")),
    )
    for trash_root in trash_roots:
        for cand in dest_candidates:
            if _is_same_or_descendant(cand, trash_root, case_insensitive=True):
                return (
                    False,
                    "Refusing to restore into managed '.Trash' directory or its contents",
                )

    return True, None


def _check_destination_allowed_scope(
    orig_norm: str,
    action_type: str,
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
) -> Tuple[bool, Optional[str]]:
    if action_type == "disable_startup":
        return _check_startup_location(orig_norm, home_dir=home_dir, allow_admin=allow_admin)

    if action_type == "clear_cache":
        if is_in_standard_cache_dir(orig_norm, home_dir=home_dir) or _is_in_allowed_dev_cache_dir(
            orig_norm, home_dir=home_dir
        ):
            return True, None
        return (
            False,
            "Restore destination for 'clear_cache' is outside allowed cache directories",
        )

    if action_type in ("move_to_trash", "quarantine_file"):
        if _is_strictly_inside_home(orig_norm, home_dir=home_dir):
            return True, None
        return (
            False,
            f"Restore destination for '{action_type}' must reside strictly inside the user home directory",
        )

    return False, f"No allowed restore destination policy for action type '{action_type}'"


def _check_destination_ancestors(
    orig_norm: str,
    home_dir: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    home_logical, home_resolved = _resolve_home_roots(home_dir)
    rel_from_home = _relative_under_home(orig_norm, home_logical, home_resolved)
    if rel_from_home is not None:
        return _check_existing_ancestors_no_symlinks(
            home_resolved, rel_from_home, label="destination"
        )

    # Paths outside home_dir (e.g. /Library/LaunchAgents when allow_admin=True):
    # verify existing ancestors from '/' contain no symlinks and are directories.
    rel_from_root = orig_norm.lstrip("/")
    return _check_existing_ancestors_no_symlinks("/", rel_from_root, label="destination")


def _check_dest_safe_and_allowed(
    orig_norm: str,
    action_type: str,
    requires_admin: bool,
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
) -> Tuple[bool, Optional[str]]:
    if requires_admin and not allow_admin:
        return (
            False,
            "Action requires administrator privileges; silent escalation is prohibited",
        )

    is_protected, prot_reason = check_path_protection(orig_norm, home_dir=home_dir)
    if is_protected:
        return False, prot_reason or f"Destination path is protected: '{orig_norm}'"

    managed_ok, managed_reason = _check_destination_not_managed(orig_norm, home_dir=home_dir)
    if not managed_ok:
        return False, managed_reason

    scope_ok, scope_reason = _check_destination_allowed_scope(
        orig_norm,
        action_type=action_type,
        home_dir=home_dir,
        allow_admin=allow_admin,
    )
    if not scope_ok:
        return False, scope_reason

    ancestors_ok, ancestor_reason = _check_destination_ancestors(orig_norm, home_dir=home_dir)
    if not ancestors_ok:
        return False, ancestor_reason

    return True, None


def _check_source_exists_and_not_symlink(
    new_norm: str,
    action_type: str,
    managed_resolved: Optional[str],
) -> Tuple[bool, Optional[str]]:
    if not os.path.lexists(new_norm):
        return False, f"Staged source path no longer exists on disk: '{new_norm}'"
    if os.path.islink(new_norm):
        return False, f"Refusing to restore symbolic link source: '{new_norm}'"
    try:
        src_real = _safe_realpath(new_norm)
        src_st = os.lstat(new_norm)
    except OSError as exc:
        return False, f"Unable to inspect source path safely: {exc}"
    if managed_resolved is None or not _is_strict_descendant(
        src_real, managed_resolved, case_insensitive=True
    ):
        return False, f"Source path resolves outside managed directory: '{new_norm}'"
    if action_type == "disable_startup" and not stat.S_ISREG(src_st.st_mode):
        return False, "Disabled startup source must be a regular non-symlink .plist file"
    return True, None


def _undo_failure_result(
    *,
    dry_run: bool,
    message: str,
    error: str,
    action_id: str = "",
    action_type: str = "undo",
    target: str = "",
    original_path: Optional[str] = None,
    new_path: Optional[str] = None,
) -> ActionResult:
    return ActionResult(
        success=False,
        dry_run=dry_run,
        action_id=action_id,
        action_type=action_type,
        target=target,
        original_path=original_path,
        new_path=new_path,
        reversible=False,
        message=message,
        error=error,
    )


def validate_undo(
    record: Dict[str, Any],
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
) -> ValidationResult:
    """
    Validate a history record immediately prior to previewing or performing an undo.

    Strictly read-only. Evaluates ordered safety gates and fails closed on the
    first violated gate, recording named booleans in `ValidationResult.checks`.
    """
    checks: Dict[str, Any] = {}

    # Gate 1: Record structure
    if not isinstance(record, dict):
        checks["record_valid"] = False
        return ValidationResult(
            valid=False,
            reason="Invalid history record; expected a dict",
            checks=checks,
        )

    record_id = _extract_record_identifier(record)
    raw_action_type = record.get("action_type")
    if record_id is None or not isinstance(raw_action_type, str) or not raw_action_type.strip():
        checks["record_valid"] = False
        return ValidationResult(
            valid=False,
            reason="History record must contain non-empty 'id' (or 'action_id') and 'action_type'",
            checks=checks,
        )
    action_type = raw_action_type
    checks["record_valid"] = True

    # Gate 2: Action originally succeeded
    if record.get("success") is not True:
        checks["action_succeeded"] = False
        return ValidationResult(
            valid=False,
            reason="Cannot undo an action that did not succeed",
            checks=checks,
        )
    checks["action_succeeded"] = True

    # Gate 3: Action is reversible and supported for undo
    if action_type == "native_cleanup":
        checks["action_reversible"] = False
        return ValidationResult(
            valid=False,
            reason="Action type 'native_cleanup' is not reversible and cannot be undone",
            checks=checks,
        )
    if record.get("reversible") is not True:
        checks["action_reversible"] = False
        return ValidationResult(
            valid=False,
            reason="Action is not marked reversible and cannot be undone",
            checks=checks,
        )
    if action_type not in REVERSIBLE_UNDO_ACTION_TYPES:
        checks["action_reversible"] = False
        return ValidationResult(
            valid=False,
            reason=f"Action type '{action_type}' is not reversible via undo",
            checks=checks,
        )
    checks["action_reversible"] = True

    # Gate 4: Action has not already been undone (fail closed on non-bool tampered values)
    undone_val = record.get("undone", False)
    if undone_val is not False:
        checks["not_already_undone"] = False
        reason = (
            f"Action '{record_id}' has already been undone"
            if undone_val is True
            else f"Invalid non-boolean 'undone' value ({undone_val!r}) in history record '{record_id}'"
        )
        return ValidationResult(
            valid=False,
            reason=reason,
            checks=checks,
        )
    record_state = record.get("state")
    if record_state in INCOMPLETE_ACTION_STATES:
        checks["not_already_undone"] = False
        return ValidationResult(
            valid=False,
            reason=(
                f"Action '{record_id}' is in incomplete state '{record_state}' "
                f"and requires recovery before undo"
            ),
            checks=checks,
        )
    checks["not_already_undone"] = True

    # Gate 5: Both original_path and new_path are valid absolute paths without '..' or null bytes
    raw_original = record.get("original_path")
    raw_new = record.get("new_path")
    if not _is_valid_absolute_path_str(raw_original) or not _is_valid_absolute_path_str(raw_new):
        checks["paths_present"] = False
        return ValidationResult(
            valid=False,
            reason=(
                "History record must contain valid absolute 'original_path' and 'new_path' "
                "without '..' or null bytes"
            ),
            checks=checks,
        )
    orig_norm = _normalize_path(raw_original)
    new_norm = _normalize_path(raw_new)
    checks["paths_present"] = True

    # Gate 6: Source resides strictly inside the expected managed directory without symlink ancestors
    src_loc_ok, src_loc_reason, managed_resolved = _check_source_in_managed_location(
        new_norm, action_type=action_type, home_dir=home_dir
    )
    checks["source_in_managed_location"] = src_loc_ok
    if not src_loc_ok:
        return ValidationResult(
            valid=False,
            reason=src_loc_reason or "Source path is outside expected managed directory",
            checks=checks,
        )

    # Gate 7: Source exists and is not a symbolic link
    src_ok, src_reason = _check_source_exists_and_not_symlink(
        new_norm, action_type=action_type, managed_resolved=managed_resolved
    )
    checks["source_exists_and_not_symlink"] = src_ok
    if not src_ok:
        return ValidationResult(
            valid=False,
            reason=src_reason or f"Invalid source path: '{new_norm}'",
            checks=checks,
        )

    # Gate 8: Destination is unprotected, allowed for action_type, and has no symlinked ancestors
    dest_ok, dest_reason = _check_dest_safe_and_allowed(
        orig_norm,
        action_type=action_type,
        requires_admin=_record_requires_admin(record),
        home_dir=home_dir,
        allow_admin=allow_admin,
    )
    checks["dest_safe_and_allowed"] = dest_ok
    if not dest_ok:
        return ValidationResult(
            valid=False,
            reason=dest_reason or "Restore destination is not allowed",
            checks=checks,
        )

    # Gate 9: Never overwrite any existing file, directory, or symlink at original_path
    if os.path.lexists(orig_norm):
        checks["no_destination_conflict"] = False
        return ValidationResult(
            valid=False,
            reason=f"Destination path already exists; refusing to overwrite '{orig_norm}'",
            checks=checks,
        )
    checks["no_destination_conflict"] = True

    return ValidationResult(valid=True, reason=None, checks=checks)


def _ensure_restore_parent_dir(orig_norm: str, home_dir: Optional[str]) -> None:
    """
    Verify destination parent directory safety immediately prior to restoring.

    Creates missing intermediate directories ONLY under `home_dir` when every
    existing ancestor is a real directory (never a symlink). For paths outside
    `home_dir` (e.g. admin /Library/Launch*), requires an existing real parent.
    """
    home_logical, home_resolved = _resolve_home_roots(home_dir)
    rel_from_home = _relative_under_home(orig_norm, home_logical, home_resolved)

    if rel_from_home is not None:
        parts = [part for part in rel_from_home.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            raise ValueError(f"Invalid restore destination path: '{orig_norm}'")

        # First verify ALL existing ancestors before creating any directory so a
        # deeper symlink is never partially preceded by newly created directories.
        ancestors_ok, ancestor_reason = _check_existing_ancestors_no_symlinks(
            home_resolved, rel_from_home, label="destination"
        )
        if not ancestors_ok:
            raise ValueError(ancestor_reason or "Invalid destination ancestor directory")

        current = home_resolved
        for part in parts[:-1]:
            current = os.path.join(current, part)
            if os.path.lexists(current):
                if os.path.islink(current):
                    raise ValueError(
                        f"Refusing to restore into symbolic link parent directory: '{current}'"
                    )
                if not os.path.isdir(current):
                    raise ValueError(
                        f"Restore parent path exists and is not a directory: '{current}'"
                    )
            else:
                try:
                    os.mkdir(current)
                except FileExistsError:
                    if os.path.islink(current) or not os.path.isdir(current):
                        raise ValueError(f"Invalid restore parent directory: '{current}'")

        resolved_parent = _safe_realpath(current)
        if not _is_same_or_descendant(resolved_parent, home_resolved, case_insensitive=True):
            raise ValueError(
                f"Restore parent directory resolves outside home directory: '{orig_norm}'"
            )
        return

    # Admin destination outside home_dir: never auto-create system directories.
    ancestors_ok, ancestor_reason = _check_destination_ancestors(orig_norm, home_dir=home_dir)
    if not ancestors_ok:
        raise ValueError(ancestor_reason or "Invalid destination ancestor directory")

    parent = os.path.dirname(orig_norm) or "/"
    if os.path.islink(parent):
        raise ValueError(f"Refusing to restore into symbolic link parent directory: '{parent}'")
    if not os.path.isdir(parent):
        raise FileNotFoundError(f"Restore parent directory does not exist: '{parent}'")


def _reverify_restore_immediately_before_move(
    new_norm: str,
    orig_norm: str,
    action_type: str,
    requires_admin: bool,
    home_dir: Optional[str],
    allow_admin: bool,
) -> None:
    """Close TOCTOU gaps immediately before moving `new_norm` -> `orig_norm`."""
    src_loc_ok, src_loc_reason, managed_resolved = _check_source_in_managed_location(
        new_norm, action_type=action_type, home_dir=home_dir
    )
    if not src_loc_ok:
        raise ValueError(src_loc_reason or "Source path is outside expected managed directory")

    src_ok, src_reason = _check_source_exists_and_not_symlink(
        new_norm, action_type=action_type, managed_resolved=managed_resolved
    )
    if not src_ok:
        raise ValueError(src_reason or f"Invalid source path: '{new_norm}'")

    dest_ok, dest_reason = _check_dest_safe_and_allowed(
        orig_norm,
        action_type=action_type,
        requires_admin=requires_admin,
        home_dir=home_dir,
        allow_admin=allow_admin,
    )
    if not dest_ok:
        raise ValueError(dest_reason or "Restore destination is not allowed")

    parent = os.path.dirname(orig_norm) or "/"
    if os.path.islink(parent) or not os.path.isdir(parent):
        raise ValueError(f"Restore parent directory is missing or unsafe: '{parent}'")

    if os.path.lexists(orig_norm):
        raise FileExistsError(f"Destination path already exists: '{orig_norm}'")


def undo_action(
    action_id: str,
    dry_run: bool = False,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
    allow_admin: bool = False,
    lock_path: Optional[str] = None,
    lock_timeout: float = 5.0,
) -> ActionResult:
    """
    Validate and restore a previously executed reversible action by record `id`
    or `action_id`.

    When `dry_run=True`, performs zero locks, zero filesystem mutations, and
    zero history mutations.
    """
    if not isinstance(dry_run, bool):
        raise ValueError("dry_run must be a bool")
    if not isinstance(action_id, str) or not action_id.strip():
        raise ValueError("action_id must be a non-empty string")

    try:
        record = get_record_by_id(action_id, history_path=history_path, home_dir=home_dir)
    except (ValueError, OSError) as exc:
        err = str(exc) or exc.__class__.__name__
        return _undo_failure_result(
            dry_run=dry_run,
            action_id=action_id,
            message=f"ABORTED: Cannot read action history: {err}",
            error=err,
        )

    if record is None:
        err = f"Action record '{action_id}' not found in history"
        return _undo_failure_result(
            dry_run=dry_run,
            action_id=action_id,
            message=f"UNDO FAILED: {err}",
            error=err,
        )

    validation = validate_undo(record, home_dir=home_dir, allow_admin=allow_admin)
    record_id = _extract_record_identifier(record) or action_id
    record_action_type = (
        record["action_type"]
        if isinstance(record.get("action_type"), str) and record["action_type"].strip()
        else "undo"
    )
    raw_orig = record.get("original_path") if isinstance(record.get("original_path"), str) else None
    raw_new = record.get("new_path") if isinstance(record.get("new_path"), str) else None

    if not validation.valid:
        reason = validation.reason or "Undo validation failed"
        return ActionResult(
            success=False,
            dry_run=dry_run,
            action_id=record_id,
            action_type=record_action_type,
            target=raw_orig or "",
            original_path=raw_new,
            new_path=raw_orig,
            reversible=False,
            message=f"BLOCKED: {reason}",
            error=reason,
        )

    assert raw_orig is not None and raw_new is not None
    original_path = _normalize_path(raw_orig)
    new_path = _normalize_path(raw_new)

    if dry_run:
        return ActionResult(
            success=True,
            dry_run=True,
            action_id=record_id,
            action_type=record_action_type,
            target=original_path,
            original_path=new_path,
            new_path=original_path,
            reversible=False,
            message=f"WOULD RESTORE {new_path} TO {original_path}",
            error=None,
        )

    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(
                acquire_action_lock(
                    home_dir=home_dir,
                    lock_path=lock_path,
                    timeout=lock_timeout,
                )
            )
        except TimeoutError as exc:
            err = str(exc) or "Another cleanup or undo operation is currently in progress"
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=original_path,
                original_path=new_path,
                new_path=None,
                reversible=False,
                message=f"ABORTED: {err}",
                error=err,
            )
        except (ValueError, OSError) as exc:
            err = str(exc) or exc.__class__.__name__
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=original_path,
                original_path=new_path,
                new_path=None,
                reversible=False,
                message=f"ABORTED: Cannot acquire action lock: {err}",
                error=err,
            )

        # Re-read and re-validate inside the exclusive lock to prevent concurrent races.
        try:
            record = get_record_by_id(action_id, history_path=history_path, home_dir=home_dir)
        except (ValueError, OSError) as exc:
            err = str(exc) or exc.__class__.__name__
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=original_path,
                original_path=new_path,
                new_path=None,
                reversible=False,
                message=f"ABORTED: Cannot undo action because history file is unreadable: {err}",
                error=err,
            )

        if record is None:
            err = f"Action record '{action_id}' not found in history"
            return _undo_failure_result(
                dry_run=False,
                action_id=action_id,
                message=f"UNDO FAILED: {err}",
                error=err,
            )

        validation = validate_undo(record, home_dir=home_dir, allow_admin=allow_admin)
        record_id = _extract_record_identifier(record) or action_id
        record_action_type = (
            record["action_type"]
            if isinstance(record.get("action_type"), str) and record["action_type"].strip()
            else "undo"
        )
        raw_orig = (
            record.get("original_path") if isinstance(record.get("original_path"), str) else None
        )
        raw_new = record.get("new_path") if isinstance(record.get("new_path"), str) else None

        if not validation.valid:
            reason = validation.reason or "Undo validation failed"
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=raw_orig or "",
                original_path=raw_new,
                new_path=raw_orig,
                reversible=False,
                message=f"BLOCKED: {reason}",
                error=reason,
            )

        assert raw_orig is not None and raw_new is not None
        original_path = _normalize_path(raw_orig)
        new_path = _normalize_path(raw_new)

        # Transition journal record to 'undoing' BEFORE moving on disk.
        try:
            update_journal_state(
                record_id,
                "undoing",
                history_path=history_path,
                home_dir=home_dir,
            )
        except (KeyError, ValueError, OSError) as exc:
            err = str(exc) or exc.__class__.__name__
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=original_path,
                original_path=new_path,
                new_path=None,
                reversible=False,
                message=f"ABORTED: Cannot update action journal before undo: {err}",
                error=err,
            )

        requires_admin = _record_requires_admin(record)
        move_attempted = False
        try:
            if not os.path.lexists(new_path):
                raise FileNotFoundError(f"Staged source path no longer exists: '{new_path}'")
            if os.path.islink(new_path):
                raise ValueError(f"Refusing to restore symbolic link source: '{new_path}'")
            if os.path.lexists(original_path):
                raise FileExistsError(f"Destination path already exists: '{original_path}'")
            _ensure_restore_parent_dir(original_path, home_dir=home_dir)
            _reverify_restore_immediately_before_move(
                new_norm=new_path,
                orig_norm=original_path,
                action_type=record_action_type,
                requires_admin=requires_admin,
                home_dir=home_dir,
                allow_admin=allow_admin,
            )
            move_attempted = True
            _safe_move_no_overwrite(new_path, original_path, check_protection=False)
            if not os.path.lexists(original_path):
                raise OSError(
                    f"Post-restore verification failed: '{original_path}' does not exist after move"
                )
        except (OSError, ValueError) as exc:
            err = str(exc) or exc.__class__.__name__
            staged_exists = os.path.lexists(new_path)
            orig_exists = os.path.lexists(original_path) if move_attempted else False
            if (not move_attempted and staged_exists) or (not orig_exists and staged_exists):
                try:
                    update_journal_state(
                        record_id,
                        "completed",
                        error=f"Undo failed before move: {err}",
                        history_path=history_path,
                        home_dir=home_dir,
                    )
                except (KeyError, ValueError, OSError):
                    pass
            else:
                try:
                    update_journal_state(
                        record_id,
                        "recovery_required",
                        error=f"Undo left ambiguous filesystem state: {err}",
                        history_path=history_path,
                        home_dir=home_dir,
                    )
                except (KeyError, ValueError, OSError):
                    pass
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=original_path,
                original_path=new_path,
                new_path=original_path if orig_exists else None,
                reversible=False,
                message=f"UNDO FAILED: {err}",
                error=err,
            )

        try:
            mark_record_undone(record_id, history_path=history_path, home_dir=home_dir)
        except (KeyError, ValueError, OSError) as exc:
            err = str(exc) or exc.__class__.__name__
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=record_id,
                action_type=record_action_type,
                target=original_path,
                original_path=new_path,
                new_path=original_path,
                reversible=False,
                message=(
                    f"PARTIAL: Restored '{original_path}' from '{new_path}', "
                    f"but failed to mark history record '{record_id}' as undone: {err}"
                ),
                error=f"Restored file on disk, but failed to update history: {err}",
            )

        return ActionResult(
            success=True,
            dry_run=False,
            action_id=record_id,
            action_type=record_action_type,
            target=original_path,
            original_path=new_path,
            new_path=original_path,
            reversible=False,
            message=f"Restored '{original_path}' from '{new_path}'",
            error=None,
        )


def undo_last_action(
    dry_run: bool = False,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
    allow_admin: bool = False,
    lock_path: Optional[str] = None,
    lock_timeout: float = 5.0,
) -> ActionResult:
    """
    Find the most recent succeeded, reversible, not-yet-undone history record
    and undo it via `undo_action`.
    """
    if not isinstance(dry_run, bool):
        raise ValueError("dry_run must be a bool")

    try:
        record = get_last_reversible_record(history_path=history_path, home_dir=home_dir)
    except (ValueError, OSError) as exc:
        err = str(exc) or exc.__class__.__name__
        return _undo_failure_result(
            dry_run=dry_run,
            message=f"ABORTED: Cannot read action history: {err}",
            error=err,
        )

    if record is None:
        err = "No reversible actions available to undo."
        return _undo_failure_result(
            dry_run=dry_run,
            message=f"UNDO FAILED: {err}",
            error=err,
        )

    record_id = _extract_record_identifier(record)
    if record_id is None:
        err = "Most recent reversible history record is missing a valid 'id' or 'action_id'"
        return _undo_failure_result(
            dry_run=dry_run,
            message=f"UNDO FAILED: {err}",
            error=err,
        )

    return undo_action(
        record_id,
        dry_run=dry_run,
        home_dir=home_dir,
        history_path=history_path,
        allow_admin=allow_admin,
        lock_path=lock_path,
        lock_timeout=lock_timeout,
    )
