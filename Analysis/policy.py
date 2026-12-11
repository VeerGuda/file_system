"""
Analysis/policy.py

Centralized protection policy, read-only path safety helpers, and configurable
scoring/disposition thresholds for cleanup analysis.

All path checks are strictly read-only and never mutate the filesystem.
"""

from dataclasses import dataclass
import os
from typing import Dict, Optional, Tuple

PROTECTED_SYSTEM_PREFIXES: Tuple[str, ...] = (
    "/System",
    "/bin",
    "/sbin",
    "/usr",
    "/private",
)

PROTECTED_HOME_SUBDIRS: Tuple[str, ...] = (
    "Documents",
    "Desktop",
    "Music",
    "Pictures/Photos Library.photoslibrary",
    "Library/Keychains",
    "Library/Safari",
    "Library/Mobile Documents",
    "Library/CloudStorage",
    "Library/Application Support/MobileSync/Backup",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox/Profiles",
    "Library/Application Support/Arc",
    "Library/Application Support/BraveSoftware",
)

PROTECTED_PASSWORD_EXTENSIONS: Tuple[str, ...] = (".kdbx",)

PROTECTED_PASSWORD_INDICATORS: Tuple[str, ...] = (
    "1Password",
    "Bitwarden",
)

PROTECTED_CATEGORIES = frozenset({
    "device_backup",
    "cloud_backed",
    "personal_file",
})

PERSISTENT_CATEGORIES = frozenset({
    "app_support",
})

# Project policy defaults (tunable heuristics, not vendor guarantees).
# Values lie in [0.0, 1.0] and align with VALID_CATEGORIES in models.cleanup_candidate.
CATEGORY_BASE_RISK: Dict[str, float] = {
    "temporary": 0.05,
    "trash": 0.10,
    "cache": 0.10,
    "log": 0.10,
    "developer_cache": 0.12,
    "installer": 0.15,
    "vendor_managed_cache": 0.20,
    "orphaned_cache": 0.25,
    "archive": 0.35,
    "startup_item": 0.35,
    "installed_app": 0.55,
    "app_support": 0.70,
    "unknown": 0.75,
    "cloud_backed": 0.85,
    "device_backup": 0.90,
    "personal_file": 0.95,
}

# Project policy defaults mapping each category to its baseline safety tier (A/B/C/D).
CATEGORY_DEFAULT_TIER: Dict[str, str] = {
    "temporary": "A",
    "trash": "A",
    "cache": "A",
    "log": "A",
    "developer_cache": "A",
    "installer": "A",
    "vendor_managed_cache": "B",
    "orphaned_cache": "B",
    "archive": "B",
    "startup_item": "B",
    "installed_app": "C",
    "app_support": "C",
    "unknown": "C",
    "cloud_backed": "D",
    "device_backup": "D",
    "personal_file": "D",
}


@dataclass(frozen=True)
class PolicyConfig:
    """Centralized, immutable policy weights and heuristic thresholds."""

    # Actionability weights
    w_confidence: float = 0.45
    w_benefit: float = 0.30
    w_reversibility: float = 0.10
    w_native_support: float = 0.15
    w_risk_penalty: float = 0.50

    # Disposition thresholds
    actionable_min_confidence: float = 0.85
    actionable_max_risk: float = 0.25
    actionable_min_reclaim_bytes: int = 50 * 1024 * 1024
    review_min_confidence: float = 0.50
    review_high_benefit: float = 0.60
    top_recommendations_limit: int = 8

    # Heuristic defaults
    trash_ignore_days: int = 7
    trash_strong_days: int = 30
    unused_app_min_mb: float = 500.0
    unused_app_min_days: int = 180
    unused_app_strong_mb: float = 2048.0
    unused_app_strong_days: int = 365
    cache_min_meaningful_bytes: int = 50 * 1024 * 1024
    large_file_review_mb: float = 1024.0
    large_file_recent_days: int = 30


DEFAULT_POLICY = PolicyConfig()


def _normalize_path(path: str) -> str:
    norm = os.path.normpath(path)
    # POSIX normpath preserves leading '//' (2 slashes); collapse to a single '/'.
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _safe_realpath(path: str) -> str:
    """Resolve symlinks, allowing missing targets while failing closed on ELOOP/PermissionError."""
    try:
        return _normalize_path(os.path.realpath(path, strict=True))
    except FileNotFoundError:
        return _normalize_path(os.path.realpath(path, strict=False))


def _canonicalize_parent(logical_path: str) -> str:
    """Canonicalize the parent directory without dereferencing a leaf symlink."""
    if logical_path == "/":
        return "/"
    parent, base = os.path.split(logical_path)
    if not base:
        return logical_path
    return _normalize_path(os.path.join(_safe_realpath(parent), base))


def _has_raw_parent_traversal(path: str) -> bool:
    return ".." in path.replace("\\", "/").split("/")


def _is_same_or_descendant(path: str, root: str, case_insensitive: bool = False) -> bool:
    p = path.lower() if case_insensitive else path
    r = root.lower() if case_insensitive else root
    if r == "/":
        return p.startswith("/")
    r = r.rstrip("/")
    return p == r or p.startswith(r + "/")


def _is_strict_descendant(path: str, root: str, case_insensitive: bool = False) -> bool:
    p = path.lower() if case_insensitive else path
    r = root.lower() if case_insensitive else root
    if r == "/":
        return p.startswith("/") and p != "/"
    r = r.rstrip("/")
    return p.startswith(r + "/")


def _relative_after_prefix(path: str, root: str) -> str:
    """Slice off a matched root prefix without case-sensitive os.path.relpath()."""
    root_parts = root.rstrip("/").split("/")
    path_parts = path.split("/")
    return "/".join(path_parts[len(root_parts):])


def _find_matching_home(path: str, home_roots: Tuple[str, ...]) -> Optional[str]:
    for hroot in home_roots:
        if hroot == "/":
            continue
        if _is_strict_descendant(path, hroot, case_insensitive=True):
            return hroot
    return None


def _resolve_home_roots(home_dir: Optional[str]) -> Tuple[str, str]:
    effective_home = home_dir if home_dir is not None else os.path.expanduser("~")
    home_logical = _normalize_path(os.path.expanduser(effective_home))
    home_resolved = _normalize_path(os.path.realpath(home_logical))
    return home_logical, home_resolved


def _expand_user_path(path: str, home_logical: str) -> str:
    if path == "~":
        return home_logical
    if path.startswith("~/"):
        return os.path.join(home_logical, path[2:])
    return os.path.expanduser(path)


def _match_protected_home_subdir(rel_path: str) -> Optional[str]:
    norm_rel = rel_path.replace("\\", "/").strip("/")
    for subdir in PROTECTED_HOME_SUBDIRS:
        if _is_same_or_descendant(norm_rel, subdir, case_insensitive=True):
            return subdir
    return None


def _match_password_indicator(rel_or_abs_path: str) -> Optional[str]:
    parts = [p for p in rel_or_abs_path.replace("\\", "/").split("/") if p]
    if not parts:
        return None

    for part in parts:
        lower_part = part.lower()
        for ext in PROTECTED_PASSWORD_EXTENSIONS:
            if lower_part.endswith(ext.lower()):
                return f"password database extension ({ext})"
        for indicator in PROTECTED_PASSWORD_INDICATORS:
            if indicator.lower() in lower_part:
                return f"password manager indicator ({indicator})"
    return None


def _match_system_prefix(path: str) -> Optional[str]:
    for prefix in PROTECTED_SYSTEM_PREFIXES:
        if _is_same_or_descendant(path, prefix, case_insensitive=True):
            return prefix
    return None


def _is_symlink_redirect(
    source_path: str,
    target_path: str,
    source_home_roots: Tuple[str, ...],
    target_home_resolved: str,
    check_leaf_islink: bool = True,
) -> bool:
    if check_leaf_islink and os.path.islink(source_path):
        return True

    source_home = _find_matching_home(source_path, source_home_roots)
    if source_home is not None:
        source_rel = _relative_after_prefix(source_path, source_home)
        if target_home_resolved == "/" or not _is_strict_descendant(
            target_path, target_home_resolved, case_insensitive=True
        ):
            return True
        target_rel = _relative_after_prefix(target_path, target_home_resolved)
        return target_rel.lower() != source_rel.lower()

    # Pure OS root alias (e.g. /var/folders/... -> /private/var/folders/...) where
    # target lands inside home_resolved with the same relative tail is not a redirect.
    if target_home_resolved != "/" and _is_strict_descendant(
        target_path, target_home_resolved, case_insensitive=True
    ):
        target_rel = _relative_after_prefix(target_path, target_home_resolved)
        if source_path.lower().endswith("/" + target_rel.lower()):
            return False

    return target_path.lower() != source_path.lower()


def _check_single_path(
    candidate_path: str,
    home_roots: Tuple[str, ...],
    via_symlink: bool,
) -> Tuple[bool, Optional[str]]:
    if candidate_path == "/":
        if via_symlink:
            return True, "Symlink resolves to root filesystem path '/'"
        return True, "Root filesystem path '/' is protected"

    for hroot in home_roots:
        if hroot == "/":
            continue
        if candidate_path.lower() == hroot.lower():
            if via_symlink:
                return True, "Symlink resolves to user home directory root"
            return True, "User home directory root is protected"

    matched_home = _find_matching_home(candidate_path, home_roots)
    if matched_home is not None:
        rel_path = _relative_after_prefix(candidate_path, matched_home)
        subdir = _match_protected_home_subdir(rel_path)
        if subdir is not None:
            if via_symlink:
                return True, f"Symlink resolves into protected home directory: {subdir}"
            return True, f"Path is inside protected home directory: {subdir}"

        # Scope password-indicator checks to home-relative components so test
        # fixture parent paths (e.g. pytest tmp_path names) do not trigger false hits.
        pw_match = _match_password_indicator(rel_path)
        if pw_match is not None:
            if via_symlink:
                return True, f"Symlink resolves to protected {pw_match}"
            return True, f"Path matches protected {pw_match}"

        return False, None

    # Outside home_resolved: strictly enforce protected system prefixes and password checks.
    sys_prefix = _match_system_prefix(candidate_path)
    if sys_prefix is not None:
        if via_symlink:
            return True, f"Symlink resolves into protected system path: {sys_prefix}"
        return True, f"Path is inside protected system prefix: {sys_prefix}"

    pw_match = _match_password_indicator(candidate_path)
    if pw_match is not None:
        if via_symlink:
            return True, f"Symlink resolves to protected {pw_match}"
        return True, f"Path matches protected {pw_match}"

    return False, None


def check_path_protection(
    path: str,
    home_dir: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Determine whether a path is protected from cleanup actions.

    Strictly read-only. Checks both the logical normalized path (including with
    canonicalized parent for macOS /var and /tmp aliases) and the resolved
    realpath so symlinks pointing into protected locations are always caught.
    When both logical and resolved paths remain strictly inside home_resolved,
    home-relative protection rules apply without triggering '/private' for
    macOS test directories under '/private/var/folders/...'. Any path or symlink
    target outside home_resolved strictly enforces PROTECTED_SYSTEM_PREFIXES.
    """
    if not isinstance(path, str) or not path.strip():
        return True, "Empty or invalid path"

    if "\x00" in path:
        return True, "Path contains null byte"

    if _has_raw_parent_traversal(path):
        return True, "Path contains parent directory traversal ('..')"

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    expanded = _expand_user_path(path, home_logical)
    logical_path = _normalize_path(expanded)

    if not os.path.isabs(logical_path):
        return True, "Path must be absolute"

    # 1. Check logical normalized path first (catches protected paths even if they
    #    are symlinks pointing out to an unprotected location).
    logical_home_roots = (
        (home_logical, home_resolved) if home_logical.lower() != home_resolved.lower() else (home_resolved,)
    )
    protected, reason = _check_single_path(logical_path, logical_home_roots, via_symlink=False)
    if protected:
        return True, reason

    # 2. Canonicalize parent directory before dereferencing any leaf symlink so
    #    macOS /var -> /private/var and /tmp -> /private/tmp aliases map consistently.
    try:
        canonical_logical = _canonicalize_parent(logical_path)
    except OSError as exc:
        return True, f"Unable to resolve path safely: {exc}"

    if canonical_logical.lower() != logical_path.lower():
        parent_via_symlink = _is_symlink_redirect(
            logical_path,
            canonical_logical,
            logical_home_roots,
            home_resolved,
            check_leaf_islink=False,
        )
        protected, reason = _check_single_path(
            canonical_logical, (home_resolved,), via_symlink=parent_via_symlink
        )
        if protected:
            return True, reason

    # 3. Check fully resolved realpath (catches leaf symlinks and symlink loops).
    try:
        resolved_path = _safe_realpath(logical_path)
    except OSError as exc:
        return True, f"Unable to resolve path safely: {exc}"

    via_symlink = _is_symlink_redirect(
        canonical_logical,
        resolved_path,
        (home_resolved,),
        home_resolved,
        check_leaf_islink=True,
    )
    return _check_single_path(resolved_path, (home_resolved,), via_symlink=via_symlink)


def _is_strictly_inside_home_subdir(
    path: str,
    subdir: str,
    home_dir: Optional[str] = None,
) -> bool:
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return False
    if _has_raw_parent_traversal(path):
        return False

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    if home_resolved == "/":
        return False
    expanded = _expand_user_path(path, home_logical)
    logical_path = _normalize_path(expanded)
    if not os.path.isabs(logical_path):
        return False

    root_resolved = _normalize_path(os.path.join(home_resolved, subdir))

    try:
        canonical_logical = _canonicalize_parent(logical_path)
        resolved_path = _safe_realpath(logical_path)
    except OSError:
        return False

    return _is_strict_descendant(
        canonical_logical, root_resolved, case_insensitive=True
    ) and _is_strict_descendant(resolved_path, root_resolved, case_insensitive=True)


def is_in_standard_cache_dir(path: str, home_dir: Optional[str] = None) -> bool:
    """Return True if path resides strictly inside ~/Library/Caches without symlink escape."""
    return _is_strictly_inside_home_subdir(path, "Library/Caches", home_dir=home_dir)


def is_in_application_support(path: str, home_dir: Optional[str] = None) -> bool:
    """Return True if path resides strictly inside ~/Library/Application Support without symlink escape."""
    return _is_strictly_inside_home_subdir(path, "Library/Application Support", home_dir=home_dir)


def is_in_trash(path: str, home_dir: Optional[str] = None) -> bool:
    """Return True if path resides strictly inside ~/.Trash without symlink escape."""
    return _is_strictly_inside_home_subdir(path, ".Trash", home_dir=home_dir)


def is_in_downloads(path: str, home_dir: Optional[str] = None) -> bool:
    """Return True if path resides strictly inside ~/Downloads without symlink escape."""
    return _is_strictly_inside_home_subdir(path, "Downloads", home_dir=home_dir)
