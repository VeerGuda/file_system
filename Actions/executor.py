"""
Actions/executor.py

Reversible, allowlisted, opt-in action executor.

Safety invariants:
- Default `dry_run=True` everywhere; real execution is strictly opt-in.
- ALWAYS validates via `validate_action(...)` immediately before execution.
- NEVER permanently deletes any user file or directory.
- NEVER overwrites existing files on move or backup.
- NEVER executes shell commands or arbitrary recommendation commands (always `shell=False`).
- NEVER silently escalates administrator privileges.
- Logs every real execution attempt to atomic action history.
"""

import contextlib
from datetime import datetime, timezone
import errno
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple
import uuid

from Actions.history import (
    _resolve_history_path,
    _utc_now_iso,
    acquire_action_lock,
    append_history_record,
    begin_journal_entry,
    finalize_journal_entry,
    generate_record_id,
    load_history,
)
from Actions.models import ActionResult, ProposedAction
from Actions.planner import _build_preview_result
from Actions.validator import _is_virtual_vendor_target, validate_action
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
from Analysis.recipes import CleanupRecipe, get_recipe
from cleaners.base import FORBIDDEN_FLAGS

ALLOWED_NATIVE_CLEANUP_COMMANDS: FrozenSet[Tuple[str, ...]] = frozenset({
    ("brew", "cleanup"),
    ("npm", "cache", "verify"),
    ("pip3", "cache", "purge"),
    ("pip", "cache", "purge"),
    ("docker", "builder", "prune"),
    ("uv", "cache", "prune"),
    ("pnpm", "store", "prune"),
})

_FORBIDDEN_SHORT_FLAGS = frozenset(
    flag[1] for flag in FORBIDDEN_FLAGS if len(flag) == 2 and flag.startswith("-")
)
_MAX_UNIQUE_ALLOCATION_ATTEMPTS = 100_000
_MAX_OUTPUT_CHARS = 200_000

NativeRunner = Callable[[Sequence[str]], Tuple[int, str, str]]


class _PartialMoveError(OSError):
    """Raised when a target was moved to `moved_path` but a follow-up step and rollback failed."""

    def __init__(self, message: str, moved_path: str) -> None:
        super().__init__(message)
        self.moved_path = moved_path


def _utc_filename_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _short_id() -> str:
    return uuid.uuid4().hex[:8]


def _measure_volume_free_bytes(path: str) -> Optional[int]:
    """Read-only helper returning available bytes on the volume containing `path`, or None."""
    try:
        st = os.statvfs(path)
        return int(st.f_bavail * st.f_frsize)
    except (OSError, AttributeError, TypeError, ValueError):
        return None


def _coerce_and_truncate(raw: Any, max_chars: int = _MAX_OUTPUT_CHARS) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    return text[:max_chars]


def _validate_filename(filename: str) -> str:
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("Filename must be a non-empty string")
    if "\x00" in filename:
        raise ValueError("Filename must not contain null bytes")
    if "/" in filename or "\\" in filename:
        raise ValueError("Filename must be a basename without path separators")
    if filename in (".", ".."):
        raise ValueError("Filename must not be '.' or '..'")
    if os.path.basename(filename) != filename:
        raise ValueError("Filename must be a plain basename")
    return filename


def _allocate_unique_path(dest_dir: str, filename: str) -> str:
    """
    Allocate a collision-safe destination path inside `dest_dir` without ever
    overwriting an existing entry. Rejects traversal, separators, null bytes,
    and empty filenames.
    """
    if not isinstance(dest_dir, str) or not dest_dir.strip() or "\x00" in dest_dir:
        raise ValueError("dest_dir must be a non-empty path without null bytes")

    safe_name = _validate_filename(filename)
    norm_dir = _normalize_path(dest_dir)

    candidate = os.path.join(norm_dir, safe_name)
    if not os.path.lexists(candidate):
        return candidate

    stem, ext = os.path.splitext(safe_name)
    for counter in range(1, _MAX_UNIQUE_ALLOCATION_ATTEMPTS + 1):
        numbered = f"{stem} ({counter}){ext}"
        candidate = os.path.join(norm_dir, numbered)
        if not os.path.lexists(candidate):
            return candidate

    raise OSError(f"Unable to allocate unique destination path in '{norm_dir}' for '{safe_name}'")


def _allocate_unique_quarantine_path(dest_dir: str, filename: str) -> Tuple[str, str]:
    """Allocate a unique quarantine path whose `.meta.json` sidecar is also unused."""
    safe_name = _validate_filename(filename)
    norm_dir = _normalize_path(dest_dir)

    candidate = os.path.join(norm_dir, safe_name)
    meta_candidate = f"{candidate}.meta.json"
    if not os.path.lexists(candidate) and not os.path.lexists(meta_candidate):
        return candidate, meta_candidate

    stem, ext = os.path.splitext(safe_name)
    for counter in range(1, _MAX_UNIQUE_ALLOCATION_ATTEMPTS + 1):
        candidate = os.path.join(norm_dir, f"{stem} ({counter}){ext}")
        meta_candidate = f"{candidate}.meta.json"
        if not os.path.lexists(candidate) and not os.path.lexists(meta_candidate):
            return candidate, meta_candidate

    raise OSError(f"Unable to allocate unique quarantine path in '{norm_dir}' for '{safe_name}'")


def _ensure_safe_managed_dir(dir_path: str, home_dir: Optional[str]) -> str:
    """
    Verify `dir_path` and every ancestor inside `home_dir` are real directories
    (never symlinks escaping home), creating missing directories with 0o700.
    """
    if not isinstance(dir_path, str) or not dir_path.strip() or "\x00" in dir_path:
        raise ValueError("Managed directory path must be a non-empty string without null bytes")
    if _has_raw_parent_traversal(dir_path):
        raise ValueError("Managed directory path must not contain parent traversal ('..')")

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    if home_resolved == "/":
        raise ValueError("Home directory cannot be filesystem root '/'")

    logical_dir = _normalize_path(_expand_user_path(dir_path, home_logical))
    if not os.path.isabs(logical_dir):
        raise ValueError("Managed directory path must be absolute")

    if _is_strict_descendant(logical_dir, home_logical, case_insensitive=True):
        rel_path = _relative_after_prefix(logical_dir, home_logical)
    elif _is_strict_descendant(logical_dir, home_resolved, case_insensitive=True):
        rel_path = _relative_after_prefix(logical_dir, home_resolved)
    else:
        raise ValueError(
            f"Managed directory '{logical_dir}' must reside strictly inside home directory"
        )

    parts = [part for part in rel_path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise ValueError(f"Invalid managed directory path: '{logical_dir}'")

    # Walk each component inside home_resolved so macOS /var -> /private/var aliases
    # on temporary home dirs work seamlessly while catching any symlink inside home.
    current = home_resolved
    for part in parts:
        current = os.path.join(current, part)
        if os.path.lexists(current):
            if os.path.islink(current):
                raise ValueError(f"Managed directory component must not be a symlink: '{current}'")
            if not os.path.isdir(current):
                raise ValueError(f"Managed directory path exists and is not a directory: '{current}'")
        else:
            try:
                os.mkdir(current, 0o700)
            except FileExistsError:
                if os.path.islink(current) or not os.path.isdir(current):
                    raise ValueError(f"Invalid managed directory component: '{current}'")
            os.chmod(current, 0o700)

    resolved_final = _safe_realpath(current)
    if not _is_strict_descendant(resolved_final, home_resolved, case_insensitive=True):
        raise ValueError(f"Managed directory resolves outside home directory: '{logical_dir}'")
    if _safe_realpath(logical_dir).lower() != resolved_final.lower():
        raise ValueError(f"Managed directory logical/real path mismatch: '{logical_dir}'")

    return logical_dir


def _check_executor_managed_target_protection(
    target_path: str,
    home_dir: Optional[str],
    history_path: Optional[str] = None,
) -> None:
    """
    Refuse any mutating action targeting `<home>/.file_cleanup` (or descendants),
    `<home>/.Trash` itself, or the active history file (or any ancestor directory
    containing it).
    """
    home_logical, home_resolved = _resolve_home_roots(home_dir)
    target_norm = _normalize_path(target_path)
    target_canon = _canonicalize_parent(target_norm)
    target_real = _safe_realpath(target_norm)
    target_candidates = (target_norm, target_canon, target_real)

    managed_roots = (
        _normalize_path(os.path.join(home_logical, ".file_cleanup")),
        _normalize_path(os.path.join(home_resolved, ".file_cleanup")),
    )
    for managed_root in managed_roots:
        for cand in target_candidates:
            if _is_same_or_descendant(cand, managed_root, case_insensitive=True):
                raise ValueError(
                    "Refusing to act on managed '.file_cleanup' directory or its contents"
                )

    trash_roots = (
        _normalize_path(os.path.join(home_logical, ".Trash")),
        _normalize_path(os.path.join(home_resolved, ".Trash")),
    )
    for trash_root in trash_roots:
        for cand in target_candidates:
            if cand.lower() == trash_root.lower():
                raise ValueError("Refusing to act on the '.Trash' directory itself")

    effective_history = _resolve_history_path(history_path=history_path, home_dir=home_dir)
    hist_candidates = (
        effective_history,
        _canonicalize_parent(effective_history),
        _safe_realpath(effective_history),
    )
    for hist_cand in hist_candidates:
        for target_cand in target_candidates:
            if _is_same_or_descendant(hist_cand, target_cand, case_insensitive=True):
                raise ValueError(
                    "Refusing to act on action history file or its containing directory"
                )


def _reverify_target_path_safety(target_path: str, home_dir: Optional[str]) -> None:
    """
    Re-check path protection and walk all path components inside `home_dir`
    immediately before a filesystem mutation to close parent-symlink TOCTOU gaps.
    """
    is_protected, prot_reason = check_path_protection(target_path, home_dir=home_dir)
    if is_protected:
        raise ValueError(prot_reason or f"Target path is protected: '{target_path}'")

    norm_target = _normalize_path(target_path)
    if os.path.islink(norm_target):
        raise ValueError("Refusing to act on symbolic link target")

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    in_home_logical = home_logical != "/" and _is_strict_descendant(
        norm_target, home_logical, case_insensitive=True
    )
    in_home_resolved = home_resolved != "/" and _is_strict_descendant(
        norm_target, home_resolved, case_insensitive=True
    )

    if in_home_logical or in_home_resolved:
        rel_path = (
            _relative_after_prefix(norm_target, home_logical)
            if in_home_logical
            else _relative_after_prefix(norm_target, home_resolved)
        )
        parts = [part for part in rel_path.split("/") if part]
        current = home_resolved
        for part in parts:
            current = os.path.join(current, part)
            if os.path.islink(current):
                raise ValueError(
                    f"Refusing to act across symbolic link path component: '{current}'"
                )
    else:
        parent = os.path.dirname(norm_target) or "/"
        if os.path.islink(parent):
            raise ValueError(f"Refusing to act inside symbolic link parent directory: '{parent}'")


def _validate_native_command(command: Sequence[str]) -> Tuple[str, ...]:
    if isinstance(command, (str, bytes, bytearray)) or not isinstance(command, Sequence):
        raise ValueError("Native cleanup command must be a sequence of strings")

    cmd_tuple = tuple(command)
    if not cmd_tuple or not all(isinstance(part, str) and part.strip() for part in cmd_tuple):
        raise ValueError("Native cleanup command must contain only non-empty strings")

    for part in cmd_tuple:
        if part in FORBIDDEN_FLAGS:
            raise ValueError(f"Forbidden flag {part!r} is never permitted in native cleanup")
        if part.startswith("--") and "=" in part and part.split("=", 1)[0] in FORBIDDEN_FLAGS:
            raise ValueError(f"Forbidden flag {part!r} is never permitted in native cleanup")
        if part.startswith("-") and not part.startswith("--") and len(part) > 1:
            short_cluster = part[1:].split("=", 1)[0]
            if short_cluster.isalpha() and any(ch in _FORBIDDEN_SHORT_FLAGS for ch in short_cluster):
                raise ValueError(f"Forbidden short flag {part!r} is never permitted in native cleanup")

    if len(cmd_tuple) >= 3 and cmd_tuple[:3] in (
        ("npm", "cache", "clean"),
        ("docker", "system", "prune"),
    ):
        raise ValueError(f"Command {cmd_tuple!r} is explicitly forbidden")

    if cmd_tuple not in ALLOWED_NATIVE_CLEANUP_COMMANDS:
        raise ValueError(
            f"Native cleanup command {cmd_tuple!r} is not in ALLOWED_NATIVE_CLEANUP_COMMANDS"
        )

    return cmd_tuple


def _run_allowlisted_native_command(
    command: Sequence[str],
    timeout: float = 120.0,
) -> Tuple[int, str, str]:
    """
    Execute an explicitly allowlisted vendor-native cleanup command without a shell.

    Re-validates the hard allowlist and forbidden flags immediately before running.
    """
    cmd_tuple = _validate_native_command(command)

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0.0
    ):
        raise ValueError("timeout must be a positive finite number")

    resolved = shutil.which(cmd_tuple[0])
    if resolved is None:
        raise FileNotFoundError(f"Executable not found on PATH: {cmd_tuple[0]}")

    completed = subprocess.run(
        [resolved, *cmd_tuple[1:]],
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return (
        int(completed.returncode),
        _coerce_and_truncate(completed.stdout),
        _coerce_and_truncate(completed.stderr),
    )


def _safe_move_no_overwrite(
    src: str,
    dst: str,
    home_dir: Optional[str] = None,
    check_protection: bool = False,
) -> None:
    """Move `src` to `dst` without ever overwriting an existing destination or following symlinks."""
    if check_protection or home_dir is not None:
        _reverify_target_path_safety(src, home_dir=home_dir)

    if os.path.islink(src):
        raise ValueError("Refusing to move symbolic link target")
    if not os.path.lexists(src):
        raise FileNotFoundError(f"Source path no longer exists: {src}")
    if os.path.lexists(dst):
        raise FileExistsError(f"Destination path already exists: {dst}")

    src_norm = _normalize_path(src)
    dst_norm = _normalize_path(dst)
    src_real = _safe_realpath(src_norm)
    dst_canon = _canonicalize_parent(dst_norm)
    if _is_same_or_descendant(dst_norm, src_norm, case_insensitive=True) or _is_same_or_descendant(
        dst_canon, src_real, case_insensitive=True
    ):
        raise ValueError(f"Refusing to move '{src}' into itself or a descendant '{dst}'")

    try:
        os.rename(src, dst)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        if os.path.lexists(dst):
            raise FileExistsError(f"Destination path already exists: {dst}") from exc
        shutil.move(src, dst)


def _write_json_atomic(path: str, payload: Dict[str, Any]) -> None:
    """Atomically write a JSON metadata file with 0o600 permissions without overwriting."""
    if os.path.lexists(path):
        raise FileExistsError(f"Metadata path already exists: {path}")

    parent = os.path.dirname(path) or "."
    serialized = json.dumps(payload, indent=2, allow_nan=False) + "\n"

    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=".meta.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.chmod(tmp_path, 0o600)
        if os.path.lexists(path):
            raise FileExistsError(f"Metadata path already exists: {path}")
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _copy_regular_file_atomic(
    src: str,
    dst: str,
    home_dir: Optional[str] = None,
    check_protection: bool = False,
) -> None:
    """Atomically copy a regular non-symlink file to `dst` without overwriting."""
    if check_protection or home_dir is not None:
        _reverify_target_path_safety(src, home_dir=home_dir)

    st = os.lstat(src)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("Source must be a regular non-symlink file")
    if os.path.lexists(dst):
        raise FileExistsError(f"Backup destination already exists: {dst}")

    parent = os.path.dirname(dst) or "."
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

    tmp_path: Optional[str] = None
    try:
        fd = os.open(src, open_flags)
        try:
            src_fh = os.fdopen(fd, "rb")
        except Exception:
            os.close(fd)
            raise

        with src_fh:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=parent,
                prefix=".backup.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = tmp_file.name
                shutil.copyfileobj(src_fh, tmp_file)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

        os.chmod(tmp_path, 0o600)
        if os.path.lexists(dst):
            raise FileExistsError(f"Backup destination already exists: {dst}")
        os.replace(tmp_path, dst)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _resolve_target_path(target: str, home_dir: Optional[str]) -> str:
    home_logical, _ = _resolve_home_roots(home_dir)
    return _normalize_path(_expand_user_path(target, home_logical))


_FILE_MOVING_ACTION_TYPES: FrozenSet[str] = frozenset({
    "move_to_trash",
    "quarantine_file",
    "clear_cache",
    "disable_startup",
})


def _record_execution_history(
    result: ActionResult,
    action: ProposedAction,
    metadata: Dict[str, Any],
    timestamp: str,
    history_path: Optional[str],
    home_dir: Optional[str],
    state: Optional[str] = None,
) -> None:
    record: Dict[str, Any] = {
        "id": generate_record_id(),
        "action_id": action.id,
        "timestamp": timestamp,
        "action_type": action.action_type,
        "target": action.target,
        "original_path": result.original_path,
        "new_path": result.new_path,
        "success": result.success,
        "reversible": result.reversible,
        "undone": False,
        "undone_at": None,
        "source_recommendation_id": action.source_recommendation_id,
        "message": result.message,
        "error": result.error,
        "metadata": metadata,
    }
    if state is not None:
        record["state"] = state
    append_history_record(record, history_path=history_path, home_dir=home_dir)


def _execute_move_to_trash(
    action: ProposedAction,
    target_path: str,
    home_dir: Optional[str],
    exec_ctx: Optional[Dict[str, Optional[str]]] = None,
) -> Tuple[ActionResult, Dict[str, Any]]:
    home_logical, _ = _resolve_home_roots(home_dir)
    trash_dir = _ensure_safe_managed_dir(os.path.join(home_logical, ".Trash"), home_dir=home_dir)
    base = _validate_filename(os.path.basename(target_path.rstrip("/")))
    dest_path = _allocate_unique_path(trash_dir, base)
    if exec_ctx is not None:
        exec_ctx["dest_path"] = dest_path
    _safe_move_no_overwrite(target_path, dest_path, home_dir=home_dir, check_protection=True)

    result = ActionResult(
        success=True,
        dry_run=False,
        action_id=action.id,
        action_type=action.action_type,
        target=action.target,
        message=f"Moved '{target_path}' to Trash at '{dest_path}'",
        original_path=target_path,
        new_path=dest_path,
        reversible=True,
        error=None,
        actual_recovered_bytes=0,
    )
    meta: Dict[str, Any] = {"actual_recovered_bytes": 0}
    if action.description:
        meta["reason"] = action.description
    return result, meta


def _execute_quarantine_file(
    action: ProposedAction,
    target_path: str,
    timestamp_iso: str,
    home_dir: Optional[str],
    exec_ctx: Optional[Dict[str, Optional[str]]] = None,
) -> Tuple[ActionResult, Dict[str, Any]]:
    home_logical, _ = _resolve_home_roots(home_dir)
    quarantine_dir = _ensure_safe_managed_dir(
        os.path.join(home_logical, ".file_cleanup", "quarantine"),
        home_dir=home_dir,
    )
    base = _validate_filename(os.path.basename(target_path.rstrip("/")))
    prefixed_name = f"{_utc_filename_timestamp()}_{_short_id()}_{base}"
    dest_path, meta_path = _allocate_unique_quarantine_path(quarantine_dir, prefixed_name)
    if exec_ctx is not None:
        exec_ctx["dest_path"] = dest_path

    raw_reason = action.metadata.get("reason")
    reason = (
        raw_reason
        if isinstance(raw_reason, str) and raw_reason.strip()
        else (action.description or f"Quarantined by action {action.id}")
    )

    _safe_move_no_overwrite(target_path, dest_path, home_dir=home_dir, check_protection=True)
    meta_payload = {
        "original_path": target_path,
        "quarantine_path": dest_path,
        "timestamp": timestamp_iso,
        "reason": reason,
        "action_id": action.id,
        "source_recommendation_id": action.source_recommendation_id,
    }
    try:
        _write_json_atomic(meta_path, meta_payload)
    except Exception as meta_exc:
        if os.path.lexists(dest_path):
            if os.path.lexists(target_path):
                raise _PartialMoveError(
                    f"Quarantine metadata write failed ({meta_exc}); rollback skipped because "
                    f"original path '{target_path}' already exists; file remains at '{dest_path}'",
                    moved_path=dest_path,
                ) from meta_exc
            try:
                _safe_move_no_overwrite(dest_path, target_path)
            except (OSError, ValueError) as rollback_exc:
                raise _PartialMoveError(
                    f"Quarantine metadata write failed ({meta_exc}) and rollback failed "
                    f"({rollback_exc}); file remains at '{dest_path}'",
                    moved_path=dest_path,
                ) from meta_exc
        raise

    result = ActionResult(
        success=True,
        dry_run=False,
        action_id=action.id,
        action_type=action.action_type,
        target=action.target,
        message=f"Quarantined '{target_path}' to '{dest_path}'",
        original_path=target_path,
        new_path=dest_path,
        reversible=True,
        error=None,
        actual_recovered_bytes=0,
    )
    meta = {
        "quarantine_meta_path": meta_path,
        "reason": reason,
        "actual_recovered_bytes": 0,
    }
    return result, meta


def _execute_clear_cache(
    action: ProposedAction,
    target_path: str,
    home_dir: Optional[str],
    exec_ctx: Optional[Dict[str, Optional[str]]] = None,
) -> Tuple[ActionResult, Dict[str, Any]]:
    home_logical, _ = _resolve_home_roots(home_dir)
    backup_dir = _ensure_safe_managed_dir(
        os.path.join(home_logical, ".file_cleanup", "cache_backup"),
        home_dir=home_dir,
    )
    base = _validate_filename(os.path.basename(target_path.rstrip("/")))
    prefixed_name = f"{_utc_filename_timestamp()}_{_short_id()}_{base}"
    dest_path = _allocate_unique_path(backup_dir, prefixed_name)
    if exec_ctx is not None:
        exec_ctx["dest_path"] = dest_path
    _safe_move_no_overwrite(target_path, dest_path, home_dir=home_dir, check_protection=True)

    result = ActionResult(
        success=True,
        dry_run=False,
        action_id=action.id,
        action_type=action.action_type,
        target=action.target,
        message=f"Moved cache '{target_path}' to reversible backup at '{dest_path}'",
        original_path=target_path,
        new_path=dest_path,
        reversible=True,
        error=None,
        actual_recovered_bytes=0,
    )
    meta: Dict[str, Any] = {"actual_recovered_bytes": 0}
    if action.description:
        meta["reason"] = action.description
    return result, meta


def _execute_disable_startup(
    action: ProposedAction,
    target_path: str,
    home_dir: Optional[str],
    exec_ctx: Optional[Dict[str, Optional[str]]] = None,
) -> Tuple[ActionResult, Dict[str, Any]]:
    st = os.lstat(target_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("Startup disable target must be a real non-symlink .plist file")

    base = _validate_filename(os.path.basename(target_path))
    if not base.lower().endswith(".plist") or base.lower() == ".plist":
        raise ValueError("Startup disable target must be a .plist file")

    home_logical, _ = _resolve_home_roots(home_dir)
    backups_dir = _ensure_safe_managed_dir(
        os.path.join(home_logical, ".file_cleanup", "startup_backups"),
        home_dir=home_dir,
    )
    disabled_dir = _ensure_safe_managed_dir(
        os.path.join(home_logical, ".file_cleanup", "disabled_startup"),
        home_dir=home_dir,
    )

    prefixed_name = f"{_utc_filename_timestamp()}_{_short_id()}_{base}"
    backup_path = _allocate_unique_path(backups_dir, prefixed_name)
    disabled_path = _allocate_unique_path(disabled_dir, prefixed_name)
    if exec_ctx is not None:
        exec_ctx["dest_path"] = disabled_path

    _copy_regular_file_atomic(target_path, backup_path, home_dir=home_dir, check_protection=True)
    _safe_move_no_overwrite(target_path, disabled_path, home_dir=home_dir, check_protection=True)

    result = ActionResult(
        success=True,
        dry_run=False,
        action_id=action.id,
        action_type=action.action_type,
        target=action.target,
        message=(
            f"Disabled startup item '{target_path}' "
            f"(moved to '{disabled_path}', backup at '{backup_path}')"
        ),
        original_path=target_path,
        new_path=disabled_path,
        reversible=True,
        error=None,
        actual_recovered_bytes=0,
    )
    meta: Dict[str, Any] = {
        "new_path": disabled_path,
        "backup_path": backup_path,
        "actual_recovered_bytes": 0,
    }
    if action.description:
        meta["reason"] = action.description
    return result, meta


def _execute_native_cleanup(
    action: ProposedAction,
    home_dir: Optional[str],
    native_runner: Optional[NativeRunner],
) -> Tuple[ActionResult, Dict[str, Any]]:
    raw_recipe_id = action.metadata.get("native_cleanup_id")
    recipe: Optional[CleanupRecipe] = (
        get_recipe(raw_recipe_id)
        if isinstance(raw_recipe_id, str) and raw_recipe_id.strip()
        else None
    )
    if recipe is None or recipe.native_cleanup_command is None:
        raise ValueError(
            f"Native cleanup requires a valid recipe with a command (got {raw_recipe_id!r})"
        )

    cmd = _validate_native_command(recipe.native_cleanup_command)
    _, home_resolved = _resolve_home_roots(home_dir)
    runner = native_runner if native_runner is not None else _run_allowlisted_native_command
    free_before = _measure_volume_free_bytes(home_resolved)
    rc, stdout, stderr = runner(cmd)
    free_after = _measure_volume_free_bytes(home_resolved)

    is_virtual = _is_virtual_vendor_target(action, recipe=recipe)
    original_path = None if is_virtual else _resolve_target_path(action.target, home_dir)

    is_valid_rc = isinstance(rc, int) and not isinstance(rc, bool)
    success = is_valid_rc and rc == 0
    cmd_display = " ".join(cmd)
    if success:
        message = f"Executed vendor-native cleanup '{cmd_display}' successfully"
        error = None
    elif not is_valid_rc:
        message = f"Vendor-native cleanup '{cmd_display}' failed (invalid return code)"
        error = f"Invalid return code from native runner: {rc!r}"
    else:
        detail = (stderr or "").strip() or (stdout or "").strip() or f"exit code {rc}"
        message = f"Vendor-native cleanup '{cmd_display}' failed (exit code {rc})"
        error = detail[:1000]

    actual_recovered_bytes: Optional[int] = None
    if success and isinstance(free_before, int) and isinstance(free_after, int):
        actual_recovered_bytes = max(0, free_after - free_before)

    result = ActionResult(
        success=success,
        dry_run=False,
        action_id=action.id,
        action_type=action.action_type,
        target=action.target,
        message=message,
        original_path=original_path,
        new_path=None,
        reversible=False,
        error=error,
        actual_recovered_bytes=actual_recovered_bytes,
    )
    meta: Dict[str, Any] = {
        "native_cleanup_id": recipe.id,
        "returncode": rc if is_valid_rc else None,
        "actual_recovered_bytes": actual_recovered_bytes,
    }
    if actual_recovered_bytes is not None:
        meta["disk_free_bytes_before"] = free_before
        meta["disk_free_bytes_after"] = free_after
    if action.description:
        meta["reason"] = action.description
    return result, meta


def _verify_post_move_result(
    action: ProposedAction,
    result: ActionResult,
) -> Tuple[ActionResult, str]:
    """
    Verify on-disk move state before marking a file-moving action completed.

    Returns (verified_result, final_state).
    """
    if action.action_type not in _FILE_MOVING_ACTION_TYPES or not result.success:
        return result, ("completed" if result.success else "failed")

    orig_path = result.original_path
    new_path = result.new_path
    new_exists = bool(new_path and os.path.lexists(new_path))
    orig_exists = bool(orig_path and os.path.lexists(orig_path))

    if new_exists and not orig_exists:
        return result, "completed"

    if new_exists and orig_exists:
        err = (
            f"Post-move verification failed: both original '{orig_path}' "
            f"and destination '{new_path}' exist on disk"
        )
        return (
            ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"FAILED: {err}",
                original_path=orig_path,
                new_path=new_path,
                reversible=False,
                error=err,
            ),
            "recovery_required",
        )

    if not new_exists and not orig_exists:
        err = (
            f"Post-move verification failed: neither original '{orig_path}' "
            f"nor destination '{new_path}' exists on disk"
        )
        return (
            ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"FAILED: {err}",
                original_path=orig_path,
                new_path=None,
                reversible=False,
                error=err,
            ),
            "recovery_required",
        )

    err = (
        f"Post-move verification failed: destination '{new_path}' missing "
        f"while original '{orig_path}' still exists"
    )
    return (
        ActionResult(
            success=False,
            dry_run=False,
            action_id=action.id,
            action_type=action.action_type,
            target=action.target,
            message=f"FAILED: {err}",
            original_path=orig_path,
            new_path=None,
            reversible=False,
            error=err,
        ),
        "failed",
    )


def execute_action(
    action: ProposedAction,
    dry_run: bool = True,
    snapshot: Optional[Dict[str, Any]] = None,
    home_dir: Optional[str] = None,
    history_path: Optional[str] = None,
    allow_admin: bool = False,
    native_runner: Optional[NativeRunner] = None,
    lock_path: Optional[str] = None,
    lock_timeout: float = 5.0,
    live_process_check: bool = False,
    process_collector: Optional[Callable[[], List[Dict[str, Any]]]] = None,
) -> ActionResult:
    """
    Validate and (when `dry_run=False`) execute a ProposedAction safely.

    Defaults to `dry_run=True`, performing zero locks, zero filesystem
    mutations, zero history writes, and zero command executions.
    """
    if not isinstance(dry_run, bool):
        raise ValueError("dry_run must be a bool")

    if not isinstance(action, ProposedAction):
        validation = validate_action(
            action,
            snapshot=snapshot,
            home_dir=home_dir,
            allow_admin=allow_admin,
            live_process_check=live_process_check,
            process_collector=process_collector,
        )
        return ActionResult(
            success=False,
            dry_run=dry_run,
            action_id="",
            action_type="",
            target="",
            message=f"BLOCKED: {validation.reason or 'Invalid action object'}",
            original_path=None,
            new_path=None,
            reversible=False,
            error=validation.reason or "Invalid action object; expected ProposedAction",
        )

    if dry_run:
        validation = validate_action(
            action,
            snapshot=snapshot,
            home_dir=home_dir,
            allow_admin=allow_admin,
            live_process_check=live_process_check,
            process_collector=process_collector,
        )
        return _build_preview_result(action, validation, home_dir=home_dir)

    if sys.platform == "win32":
        err_msg = "Windows cleanup execution is not enabled yet (read-only mode)."
        return ActionResult(
            success=False,
            dry_run=False,
            action_id=action.id,
            action_type=action.action_type,
            target=action.target,
            message=f"BLOCKED: {err_msg}",
            original_path=None,
            new_path=None,
            reversible=False,
            error=err_msg,
        )

    is_virtual = _is_virtual_vendor_target(action)
    orig_path_for_error: Optional[str] = None
    if not is_virtual:
        try:
            orig_path_for_error = _resolve_target_path(action.target, home_dir)
        except Exception:
            orig_path_for_error = action.target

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
            err_msg = str(exc) or "Another cleanup or undo operation is currently in progress"
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"ABORTED: {err_msg}",
                original_path=orig_path_for_error,
                new_path=None,
                reversible=False,
                error=err_msg,
            )
        except (ValueError, OSError) as exc:
            err_msg = str(exc) or exc.__class__.__name__
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"ABORTED: Cannot acquire action lock: {err_msg}",
                original_path=orig_path_for_error,
                new_path=None,
                reversible=False,
                error=err_msg,
            )

        validation = validate_action(
            action,
            snapshot=snapshot,
            home_dir=home_dir,
            allow_admin=allow_admin,
            live_process_check=live_process_check,
            process_collector=process_collector,
        )
        timestamp_iso = _utc_now_iso()

        if not validation.valid:
            reason = validation.reason or "Validation failed"
            result = ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"BLOCKED: {reason}",
                original_path=orig_path_for_error,
                new_path=None,
                reversible=False,
                error=reason,
            )
            try:
                _record_execution_history(
                    result=result,
                    action=action,
                    metadata={"reason": reason},
                    timestamp=timestamp_iso,
                    history_path=history_path,
                    home_dir=home_dir,
                    state="failed",
                )
            except (ValueError, OSError):
                pass
            return result

        # Verify history path safety and readability BEFORE mutating anything on disk so a
        # symlinked/corrupt history file is never clobbered and no real mutation goes unlogged.
        try:
            load_history(history_path=history_path, home_dir=home_dir)
        except (ValueError, OSError) as exc:
            orig_path = None if is_virtual else _resolve_target_path(action.target, home_dir)
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"ABORTED: Cannot execute action because history file is unreadable: {exc}",
                original_path=orig_path,
                new_path=None,
                reversible=False,
                error=str(exc),
            )

        target_path = None if is_virtual else _resolve_target_path(action.target, home_dir)

        if target_path is not None and action.action_type != "native_cleanup":
            try:
                _check_executor_managed_target_protection(
                    target_path,
                    home_dir=home_dir,
                    history_path=history_path,
                )
            except ValueError as exc:
                err_msg = str(exc) or exc.__class__.__name__
                result = ActionResult(
                    success=False,
                    dry_run=False,
                    action_id=action.id,
                    action_type=action.action_type,
                    target=action.target,
                    message=f"FAILED: {err_msg}",
                    original_path=target_path,
                    new_path=None,
                    reversible=False,
                    error=err_msg,
                )
                try:
                    _record_execution_history(
                        result=result,
                        action=action,
                        metadata={"reason": err_msg},
                        timestamp=timestamp_iso,
                        history_path=history_path,
                        home_dir=home_dir,
                        state="failed",
                    )
                except (ValueError, OSError):
                    pass
                return result

        initial_meta: Dict[str, Any] = {}
        if action.description:
            initial_meta["reason"] = action.description
        if action.action_type == "native_cleanup" and action.metadata.get("native_cleanup_id"):
            initial_meta["native_cleanup_id"] = action.metadata["native_cleanup_id"]

        try:
            journal_entry = begin_journal_entry(
                {
                    "action_id": action.id,
                    "timestamp": timestamp_iso,
                    "action_type": action.action_type,
                    "target": action.target,
                    "original_path": target_path,
                    "new_path": None,
                    "success": False,
                    "reversible": False,
                    "undone": False,
                    "undone_at": None,
                    "source_recommendation_id": action.source_recommendation_id,
                    "message": f"Executing {action.action_type} on '{action.target}'",
                    "error": None,
                    "metadata": initial_meta,
                },
                state="executing",
                history_path=history_path,
                home_dir=home_dir,
            )
            journal_id = journal_entry["id"]
        except (ValueError, OSError) as exc:
            err_msg = str(exc) or exc.__class__.__name__
            return ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"ABORTED: Cannot write pre-mutation action journal: {err_msg}",
                original_path=target_path,
                new_path=None,
                reversible=False,
                error=err_msg,
            )

        history_meta: Dict[str, Any] = {}
        exec_ctx: Dict[str, Optional[str]] = {"dest_path": None}
        final_state = "failed"

        try:
            if action.action_type == "move_to_trash":
                assert target_path is not None
                result, history_meta = _execute_move_to_trash(
                    action, target_path, home_dir, exec_ctx=exec_ctx
                )
            elif action.action_type == "quarantine_file":
                assert target_path is not None
                result, history_meta = _execute_quarantine_file(
                    action, target_path, timestamp_iso, home_dir, exec_ctx=exec_ctx
                )
            elif action.action_type == "clear_cache":
                assert target_path is not None
                result, history_meta = _execute_clear_cache(
                    action, target_path, home_dir, exec_ctx=exec_ctx
                )
            elif action.action_type == "disable_startup":
                assert target_path is not None
                result, history_meta = _execute_disable_startup(
                    action, target_path, home_dir, exec_ctx=exec_ctx
                )
            elif action.action_type == "native_cleanup":
                result, history_meta = _execute_native_cleanup(action, home_dir, native_runner)
            else:
                raise ValueError(f"Unsupported executable action_type: {action.action_type!r}")

            result, final_state = _verify_post_move_result(action, result)
        except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
            if isinstance(exc, subprocess.TimeoutExpired):
                err_msg = f"Native cleanup command timed out after {exc.timeout}s"
            else:
                err_msg = str(exc) or exc.__class__.__name__

            if isinstance(exc, _PartialMoveError):
                moved_path: Optional[str] = exc.moved_path
                final_state = "partially_completed"
            else:
                candidate_dest = exec_ctx.get("dest_path")
                if (
                    action.action_type in _FILE_MOVING_ACTION_TYPES
                    and target_path is not None
                    and candidate_dest is not None
                    and not os.path.lexists(target_path)
                    and os.path.lexists(candidate_dest)
                ):
                    moved_path = candidate_dest
                    final_state = "recovery_required"
                else:
                    moved_path = None
                    final_state = "failed"

            result = ActionResult(
                success=False,
                dry_run=False,
                action_id=action.id,
                action_type=action.action_type,
                target=action.target,
                message=f"FAILED: {err_msg}",
                original_path=target_path,
                new_path=moved_path,
                reversible=False,
                error=err_msg,
            )
            history_meta = {"reason": err_msg}
            if moved_path is not None:
                history_meta["quarantine_path"] = moved_path
            if action.action_type == "native_cleanup" and action.metadata.get("native_cleanup_id"):
                history_meta["native_cleanup_id"] = action.metadata["native_cleanup_id"]

        try:
            finalize_journal_entry(
                journal_id,
                state=final_state,
                success=result.success,
                new_path=result.new_path,
                message=result.message,
                error=result.error,
                reversible=result.reversible,
                metadata_updates=history_meta,
                history_path=history_path,
                home_dir=home_dir,
            )
        except (KeyError, ValueError, OSError) as fin_exc:
            fin_err = str(fin_exc) or fin_exc.__class__.__name__
            if result.success:
                return ActionResult(
                    success=False,
                    dry_run=False,
                    action_id=action.id,
                    action_type=action.action_type,
                    target=action.target,
                    message=(
                        f"PARTIAL: Executed action '{action.id}', but failed to finalize "
                        f"journal record '{journal_id}': {fin_err}"
                    ),
                    original_path=result.original_path,
                    new_path=result.new_path,
                    reversible=False,
                    error=f"Action executed on disk, but failed to update history: {fin_err}",
                )

        return result
