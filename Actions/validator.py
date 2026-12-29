"""
Actions/validator.py

Strictly read-only pre-execution validator for ProposedAction objects.

Validates every action immediately prior to preview or execution against
action-type allowlists, privilege boundaries, registered native recipes,
centralized path protection, symlink guards, location allowlists, metadata
freshness (staleness), and running application state.

Performs zero filesystem mutations; only invokes a targeted read-only process
check when `live_process_check=True`.
"""

import math
import os
import re
import stat
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

from Actions.models import ProposedAction, ValidationResult
from Analysis.classify import _lookup_owner, build_ownership_index
from Analysis.policy import (
    _canonicalize_parent,
    _expand_user_path,
    _has_raw_parent_traversal,
    _is_same_or_descendant,
    _is_strict_descendant,
    _normalize_path,
    _resolve_home_roots,
    _safe_realpath,
    check_path_protection,
    is_in_standard_cache_dir,
)
from Analysis.recipes import CleanupRecipe, get_recipe

EXECUTABLE_ACTION_TYPES = frozenset({
    "move_to_trash",
    "clear_cache",
    "native_cleanup",
    "disable_startup",
    "quarantine_file",
})

ALLOWED_DEV_CACHE_HOME_SUBDIRS: Tuple[str, ...] = (
    "Library/Developer/Xcode/DerivedData",
    ".npm",
    ".local/share/pnpm",
    ".yarn/berry/cache",
    ".cache/uv",
    ".gradle/caches",
    "Library/Caches/Yarn",
    "Library/Caches/CocoaPods",
    ".m2/repository",
    ".cargo/registry/cache",
    ".cargo/git/checkouts",
)

_VIRTUAL_VENDOR_TARGET_RE = re.compile(r"^([a-z][a-z0-9+.-]*)://([a-z0-9._-]+)$", re.IGNORECASE)
_VIRTUAL_VENDOR_SCHEMES = frozenset({"docker"})
_VIRTUAL_RECIPE_SCHEMES: Dict[str, str] = {
    "docker_build_cache": "docker",
    "docker_unused_images_containers": "docker",
    "docker_volumes": "docker",
}
_ADMIN_LAUNCH_DIRS: Tuple[str, ...] = (
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
)
_MTIME_TOLERANCE_SECONDS = 1.0


def _is_virtual_vendor_target(
    action: ProposedAction,
    recipe: Optional[CleanupRecipe] = None,
) -> bool:
    """
    Return True ONLY for well-formed virtual vendor targets (e.g. docker://build_cache)
    under native_cleanup paired with a recipe that operates on that virtual scheme.
    """
    if action.action_type != "native_cleanup":
        return False
    cleaned = action.target.strip()
    if "\x00" in cleaned or _has_raw_parent_traversal(cleaned):
        return False
    match = _VIRTUAL_VENDOR_TARGET_RE.match(cleaned)
    if match is None:
        return False
    scheme = match.group(1).lower()
    resource_body = match.group(2)
    if scheme not in _VIRTUAL_VENDOR_SCHEMES or not resource_body or ".." in resource_body:
        return False

    effective_recipe = recipe
    if effective_recipe is None:
        raw_recipe_id = action.metadata.get("native_cleanup_id")
        if isinstance(raw_recipe_id, str) and raw_recipe_id.strip():
            effective_recipe = get_recipe(raw_recipe_id)
    if effective_recipe is None:
        return False
    return _VIRTUAL_RECIPE_SCHEMES.get(effective_recipe.id) == scheme


def _resolve_logical_and_real(
    path: str,
    home_dir: Optional[str] = None,
) -> Optional[Tuple[str, str, str, str]]:
    """
    Return (logical_path, canonical_logical, resolved_path, home_resolved)
    or None if the path syntax or symlink resolution fails.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return None
    if _has_raw_parent_traversal(path):
        return None

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    logical_path = _normalize_path(_expand_user_path(path, home_logical))
    if not os.path.isabs(logical_path):
        return None

    try:
        canonical_logical = _canonicalize_parent(logical_path)
        resolved_path = _safe_realpath(logical_path)
    except OSError:
        return None

    return logical_path, canonical_logical, resolved_path, home_resolved


def _is_in_allowed_dev_cache_dir(path: str, home_dir: Optional[str] = None) -> bool:
    resolved = _resolve_logical_and_real(path, home_dir=home_dir)
    if resolved is None:
        return False
    _, canonical_logical, resolved_path, home_resolved = resolved
    if home_resolved == "/":
        return False

    for subdir in ALLOWED_DEV_CACHE_HOME_SUBDIRS:
        root_resolved = _normalize_path(os.path.join(home_resolved, subdir))
        if _is_same_or_descendant(
            canonical_logical, root_resolved, case_insensitive=True
        ) and _is_same_or_descendant(
            resolved_path, root_resolved, case_insensitive=True
        ):
            return True
    return False


def _is_strictly_inside_home(path: str, home_dir: Optional[str] = None) -> bool:
    resolved = _resolve_logical_and_real(path, home_dir=home_dir)
    if resolved is None:
        return False
    _, canonical_logical, resolved_path, home_resolved = resolved
    if home_resolved == "/":
        return False

    return _is_strict_descendant(
        canonical_logical, home_resolved, case_insensitive=True
    ) and _is_strict_descendant(
        resolved_path, home_resolved, case_insensitive=True
    )


def _check_startup_location(
    path: str,
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
) -> Tuple[bool, Optional[str]]:
    resolved = _resolve_logical_and_real(path, home_dir=home_dir)
    if resolved is None:
        return False, "Startup target path could not be resolved safely"

    logical_path, canonical_logical, resolved_path, home_resolved = resolved
    base = os.path.basename(logical_path)
    if not base.lower().endswith(".plist") or base.lower() == ".plist":
        return False, "Startup disable target must be a .plist file"

    # Never allow /System regardless of allow_admin.
    for candidate in (logical_path, canonical_logical, resolved_path):
        if _is_same_or_descendant(candidate, "/System", case_insensitive=True):
            return False, "System startup items under /System cannot be disabled"

    if home_resolved != "/":
        user_agents = _normalize_path(os.path.join(home_resolved, "Library/LaunchAgents"))
        if _is_strict_descendant(
            canonical_logical, user_agents, case_insensitive=True
        ) and _is_strict_descendant(
            resolved_path, user_agents, case_insensitive=True
        ):
            return True, None

    for admin_dir in _ADMIN_LAUNCH_DIRS:
        admin_resolved = _safe_realpath(admin_dir)
        in_admin_dir = _is_strict_descendant(
            canonical_logical, admin_resolved, case_insensitive=True
        ) and _is_strict_descendant(
            resolved_path, admin_resolved, case_insensitive=True
        )
        if in_admin_dir:
            if allow_admin:
                return True, None
            return (
                False,
                "Action requires administrator privileges; silent escalation is prohibited",
            )

    return (
        False,
        "Startup disable target must reside inside ~/Library/LaunchAgents "
        "(or /Library/LaunchAgents|/Library/LaunchDaemons when admin is allowed)",
    )


def _check_allowed_location(
    action: ProposedAction,
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
) -> Tuple[bool, Optional[str]]:
    action_type = action.action_type
    target = action.target

    if action_type == "clear_cache":
        if is_in_standard_cache_dir(target, home_dir=home_dir) or _is_in_allowed_dev_cache_dir(
            target, home_dir=home_dir
        ):
            return True, None
        return (
            False,
            "Cache cleanup target is outside allowed standard or developer cache directories",
        )

    if action_type in ("move_to_trash", "quarantine_file"):
        if _is_strictly_inside_home(target, home_dir=home_dir):
            return True, None
        return (
            False,
            f"Target for '{action_type}' must reside strictly inside the user home directory",
        )

    if action_type == "disable_startup":
        return _check_startup_location(target, home_dir=home_dir, allow_admin=allow_admin)

    if action_type == "native_cleanup":
        return True, None

    return False, f"Action type '{action_type}' has no allowed filesystem target policy"


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _check_metadata_freshness(
    target_path: str,
    metadata: Dict[str, Any],
) -> Tuple[bool, Optional[str]]:
    try:
        st = os.lstat(target_path)
    except OSError:
        return False, "Target metadata changed since scan; rescan required"

    if "expected_mtime" in metadata and metadata["expected_mtime"] is not None:
        expected_mtime = metadata["expected_mtime"]
        if not _is_finite_number(expected_mtime):
            return False, "Target metadata changed since scan; rescan required"
        if abs(st.st_mtime - float(expected_mtime)) > _MTIME_TOLERANCE_SECONDS:
            return False, "Target metadata changed since scan; rescan required"

    if stat.S_ISREG(st.st_mode):
        if "expected_size_bytes" in metadata and metadata["expected_size_bytes"] is not None:
            expected_size = metadata["expected_size_bytes"]
            if isinstance(expected_size, bool) or not isinstance(expected_size, int):
                return False, "Target metadata changed since scan; rescan required"
            if st.st_size != expected_size:
                return False, "Target metadata changed since scan; rescan required"

    return True, None


def _find_owner_by_source(
    ownership_index: Dict[str, Dict[str, Any]],
    source: str,
) -> Optional[Dict[str, Any]]:
    source_lower = source.strip().lower()
    if not source_lower:
        return None

    direct = ownership_index.get(source_lower)
    if direct is not None:
        return direct

    looked_up = _lookup_owner(ownership_index, name=source, bundle_id=source)
    if looked_up is not None:
        return looked_up

    for record in ownership_index.values():
        rec_source = record.get("source")
        if isinstance(rec_source, str) and rec_source.strip().lower() == source_lower:
            return record
    return None


def _find_running_owner_label(
    action: ProposedAction,
    snapshot: Dict[str, Any],
    target_path: Optional[str] = None,
) -> Optional[str]:
    """
    Return the running owning application's display label if matched via
    metadata['source'] or, as a fallback for filesystem targets, via target basename.
    """
    ownership_index = build_ownership_index(snapshot)
    if not ownership_index:
        return None

    source = action.metadata.get("source")
    source_clean = source.strip() if isinstance(source, str) else ""
    if source_clean:
        owner = _find_owner_by_source(ownership_index, source_clean)
        if owner is not None:
            return source_clean if owner.get("running") is True else None

    if target_path is not None:
        basename = os.path.basename(target_path)
        raw_bid = action.metadata.get("bundle_id")
        bundle_id = raw_bid.strip() if isinstance(raw_bid, str) and raw_bid.strip() else basename
        owner = _lookup_owner(ownership_index, name=basename, bundle_id=bundle_id)
        if owner is not None and owner.get("running") is True:
            rec_source = owner.get("source")
            if isinstance(rec_source, str) and rec_source.strip():
                return rec_source.strip()
            return basename

    return None


def _normalize_live_processes(raw_processes: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw_processes, list):
        return []
    normalized: List[Dict[str, Any]] = []
    for proc in raw_processes:
        if not isinstance(proc, dict):
            continue
        cmd = proc.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        normalized.append({
            "pid": proc.get("pid", 0),
            "ppid": proc.get("ppid", 0),
            "cpu": float(proc.get("cpu", 0.0) or 0.0),
            "mem": float(proc.get("mem", 0.0) or 0.0),
            "command": cmd,
        })
    return normalized


def _build_live_running_snapshot(
    snapshot: Optional[Dict[str, Any]],
    live_processes: List[Dict[str, Any]],
    grouped_apps: List[Dict[str, Any]],
) -> Dict[str, Any]:
    merged: Dict[str, Any] = {
        "processes": live_processes,
        "grouped_apps": grouped_apps,
    }
    if isinstance(snapshot, dict):
        if "applications" in snapshot:
            merged["applications"] = snapshot["applications"]
        if isinstance(snapshot.get("application_inventory"), list):
            inv_copy: List[Dict[str, Any]] = []
            for item in snapshot["application_inventory"]:
                if isinstance(item, dict):
                    entry = dict(item)
                    entry["running"] = False
                    inv_copy.append(entry)
            merged["application_inventory"] = inv_copy
        if isinstance(snapshot.get("startup_entries"), list):
            startup_copy: List[Dict[str, Any]] = []
            for entry in snapshot["startup_entries"]:
                if isinstance(entry, dict):
                    item = dict(entry)
                    item["running"] = False
                    item["is_running"] = False
                    item["pid"] = None
                    startup_copy.append(item)
            merged["startup_entries"] = startup_copy
    return merged


def validate_action(
    action: ProposedAction,
    snapshot: Optional[Dict[str, Any]] = None,
    home_dir: Optional[str] = None,
    allow_admin: bool = False,
    live_process_check: bool = False,
    process_collector: Optional[Callable[[], List[Dict[str, Any]]]] = None,
) -> ValidationResult:
    """
    Validate a ProposedAction immediately prior to preview or execution.

    Strictly read-only. Evaluates ordered safety gates and fails closed on
    the first violated gate, recording named booleans/details in `checks`.
    """
    checks: Dict[str, Any] = {}

    if not isinstance(action, ProposedAction):
        checks["valid_action_object"] = False
        return ValidationResult(
            valid=False,
            reason="Invalid action object; expected ProposedAction",
            checks=checks,
        )

    # Gate 1: Executable action type allowlist
    is_executable = action.action_type in EXECUTABLE_ACTION_TYPES
    checks["action_type_executable"] = is_executable
    if not is_executable:
        return ValidationResult(
            valid=False,
            reason=(
                f"Action type '{action.action_type}' is not executable; "
                "manual review or native guidance only"
            ),
            checks=checks,
        )

    # Gate 2: Privilege boundary (no silent escalation)
    if action.requires_admin and not allow_admin:
        checks["admin_permission"] = False
        return ValidationResult(
            valid=False,
            reason="Action requires administrator privileges; silent escalation is prohibited",
            checks=checks,
        )
    checks["admin_permission"] = True

    # Gate 3: Registered native cleanup recipe & anti-tampering command check
    recipe: Optional[CleanupRecipe] = None
    raw_recipe_id = action.metadata.get("native_cleanup_id")
    if isinstance(raw_recipe_id, str) and raw_recipe_id.strip():
        recipe = get_recipe(raw_recipe_id)

    if action.action_type == "native_cleanup":
        if recipe is None:
            checks["native_recipe_valid"] = False
            return ValidationResult(
                valid=False,
                reason=(
                    "Native cleanup requires a valid registered recipe "
                    f"(unknown native_cleanup_id={raw_recipe_id!r})"
                ),
                checks=checks,
            )
        if recipe.native_cleanup_command is None:
            checks["native_recipe_valid"] = False
            return ValidationResult(
                valid=False,
                reason=(
                    f"Recipe '{recipe.id}' does not define an executable "
                    "native cleanup command"
                ),
                checks=checks,
            )
        if "planned_command" in action.metadata:
            planned_cmd = action.metadata["planned_command"]
            expected_cmd = list(recipe.native_cleanup_command)
            if (
                not isinstance(planned_cmd, (list, tuple))
                or not all(isinstance(part, str) for part in planned_cmd)
                or list(planned_cmd) != expected_cmd
            ):
                checks["native_recipe_valid"] = False
                return ValidationResult(
                    valid=False,
                    reason=(
                        f"Planned command {planned_cmd!r} does not match validated recipe "
                        f"'{recipe.id}' command {expected_cmd!r}"
                    ),
                    checks=checks,
                )
        checks["native_recipe_valid"] = True

    # Gate 4: Filesystem target checks (skipped only for virtual vendor targets under native_cleanup)
    is_virtual = _is_virtual_vendor_target(action, recipe=recipe)
    target_path: Optional[str] = None
    if not is_virtual:
        # 4a. Centralized path protection
        is_protected, prot_reason = check_path_protection(action.target, home_dir=home_dir)
        checks["path_protected"] = is_protected
        if is_protected:
            return ValidationResult(
                valid=False,
                reason=prot_reason or "Path is protected by centralized safety policy",
                checks=checks,
            )

        home_logical, _ = _resolve_home_roots(home_dir)
        # Normalize without dereferencing so trailing slashes cannot mask leaf symlinks.
        target_path = _normalize_path(_expand_user_path(action.target, home_logical))

        # 4b. Refuse symbolic links
        if os.path.islink(target_path):
            checks["not_symlink"] = False
            return ValidationResult(
                valid=False,
                reason="Target is a symbolic link; refusing to act on symlinks",
                checks=checks,
            )
        checks["not_symlink"] = True

        # 4c. Target must still exist on disk
        if not os.path.lexists(target_path):
            checks["target_exists"] = False
            return ValidationResult(
                valid=False,
                reason="Target no longer exists on disk (scan may be stale); rescan required",
                checks=checks,
            )
        checks["target_exists"] = True

        # 4d. Location allowlist for this action type
        loc_ok, loc_reason = _check_allowed_location(
            action, home_dir=home_dir, allow_admin=allow_admin
        )
        checks["in_allowed_location"] = loc_ok
        if not loc_ok:
            return ValidationResult(
                valid=False,
                reason=loc_reason or "Target is outside allowed locations for this action",
                checks=checks,
            )

        # 4e. Scan-time metadata freshness (staleness check)
        fresh_ok, fresh_reason = _check_metadata_freshness(target_path, action.metadata)
        checks["metadata_fresh"] = fresh_ok
        if not fresh_ok:
            return ValidationResult(
                valid=False,
                reason=fresh_reason or "Target metadata changed since scan; rescan required",
                checks=checks,
            )

    # Gate 5: Running application safety guard
    requires_app_stopped = action.action_type == "clear_cache" or (
        recipe is not None and recipe.requires_app_stopped
    )
    if requires_app_stopped:
        effective_snapshot: Optional[Dict[str, Any]] = (
            snapshot if isinstance(snapshot, dict) else None
        )
        if live_process_check:
            from System_Inspector.processes import get_processes, group_by_application

            collector = process_collector or get_processes
            try:
                raw_live_processes = collector()
                live_processes = _normalize_live_processes(raw_live_processes)
                grouped_apps = group_by_application(live_processes)
                effective_snapshot = _build_live_running_snapshot(
                    effective_snapshot,
                    live_processes,
                    grouped_apps,
                )
                checks["live_process_check"] = True
            except (OSError, subprocess.SubprocessError):
                checks["live_process_check"] = False

        if isinstance(effective_snapshot, dict):
            running_label = _find_running_owner_label(
                action,
                effective_snapshot,
                target_path=None if is_virtual else target_path,
            )
            if running_label is not None:
                checks["app_not_running"] = False
                return ValidationResult(
                    valid=False,
                    reason=(
                        f"Owning application '{running_label}' is currently running; "
                        "close it before cleaning"
                    ),
                    checks=checks,
                )
    checks["app_not_running"] = True

    return ValidationResult(valid=True, reason=None, checks=checks)
