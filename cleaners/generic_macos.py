"""
cleaners/generic_macos.py

Strictly read-only macOS-specific cleanup inspectors, recipe enrichment, and
structured preview summaries.

NEVER mutates the filesystem and NEVER deletes files. When precomputed directory
sizes are not provided to `inspect_orphaned_app_support`, it may invoke a single
read-only `du` batch-sizing fallback via `System_Inspector.cache.batch_dir_sizes_du`
(falling back cleanly to Python `measure_directory_bytes`).
"""

import datetime
import os
import re
import stat
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from Analysis.classify import (
    build_ownership_index,
    classify_application_support,
    is_apple_bundle_id,
    is_reverse_dns_bundle_id,
)
from Analysis.policy import (
    DEFAULT_POLICY,
    PROTECTED_HOME_SUBDIRS,
    PolicyConfig,
    check_path_protection,
    is_in_application_support,
)
from Analysis.recipes import get_recipe, match_recipe_for_candidate
from cleaners.base import lookup_precomputed_size, measure_directory_bytes
from models.cleanup_candidate import CleanupCandidate

_SYSTEM_APP_SUPPORT_EXCLUSIONS: FrozenSet[str] = frozenset({
    "apple",
    "mobilesync",
    "crashreporter",
    "clouddocs",
    "fileprovider",
    "syncservices",
    "addressbook",
    "dock",
    "knowledge",
})

_DEVICE_BACKUP_RECIPE_ID = "macos_device_backups"
_DU_SMALL_FALLBACK_BYTES = 64 * 1024


def _normalize_precomputed_map(
    precomputed_sizes: Optional[Dict[str, int]],
) -> Dict[str, int]:
    if not isinstance(precomputed_sizes, dict) or not precomputed_sizes:
        return {}
    normalized: Dict[str, int] = {}
    for raw_path, raw_size in precomputed_sizes.items():
        if (
            isinstance(raw_path, str)
            and raw_path.strip()
            and "\x00" not in raw_path
            and isinstance(raw_size, int)
            and not isinstance(raw_size, bool)
            and raw_size >= 0
        ):
            normalized[raw_path] = raw_size
            normalized[os.path.normpath(raw_path)] = raw_size
    return normalized


def _has_entries_under(
    size_map: Dict[str, int],
    root_logical: str,
    root_resolved: str,
) -> bool:
    if not size_map:
        return False
    norm_logical = os.path.normpath(root_logical)
    norm_resolved = os.path.normpath(root_resolved)
    if norm_logical in size_map or norm_resolved in size_map:
        return True
    roots_lower = {
        norm_logical.rstrip("/").lower(),
        norm_resolved.rstrip("/").lower(),
    }
    prefixes = {root + "/" for root in roots_lower}
    for key in size_map:
        key_lower = os.path.normpath(key).rstrip("/").lower()
        if key_lower in roots_lower or any(key_lower.startswith(prefix) for prefix in prefixes):
            return True
    return False


def _load_app_support_batch_sizes(app_support_root: str) -> Dict[str, int]:
    try:
        from System_Inspector.cache import batch_dir_sizes_du
    except Exception:
        return {}
    try:
        raw = batch_dir_sizes_du(app_support_root)
    except Exception:
        return {}
    return _normalize_precomputed_map(raw)


def _resolve_home(home_dir: Optional[str]) -> Tuple[str, str]:
    effective = home_dir if home_dir is not None else os.path.expanduser("~")
    home_logical = os.path.normpath(os.path.expanduser(effective))
    home_resolved = os.path.normpath(os.path.realpath(home_logical))
    return home_logical, home_resolved


def _coerce_now(now: Optional[datetime.datetime]) -> datetime.datetime:
    if now is None:
        return datetime.datetime.now()
    if isinstance(now, datetime.datetime):
        return now
    if isinstance(now, datetime.date):
        return datetime.datetime(now.year, now.month, now.day)
    return datetime.datetime.now()


def _age_days_from_mtime(
    mtime: float,
    now: Optional[datetime.datetime] = None,
) -> int:
    ref = _coerce_now(now)
    if ref.tzinfo is not None:
        modified_dt = datetime.datetime.fromtimestamp(
            mtime, tz=datetime.timezone.utc
        ).astimezone(ref.tzinfo)
    else:
        modified_dt = datetime.datetime.fromtimestamp(mtime)
    return max(0, (ref - modified_dt).days)


def _safe_lstat_dir(path: str) -> Optional[os.stat_result]:
    """Return lstat result only if path exists as a real (non-symlink) directory."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None
    return st


def _is_within_home(path: str, home_resolved: str) -> bool:
    if home_resolved == "/":
        return False
    try:
        resolved = os.path.normpath(os.path.realpath(path, strict=True))
    except OSError:
        return False
    prefix = home_resolved.rstrip("/").lower()
    return resolved.lower().startswith(prefix + "/")


def _compact_token(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _is_active_owner(owner: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(owner, dict):
        return False
    return bool(
        owner.get("installed")
        or owner.get("running")
        or owner.get("startup_enabled")
    )


def _is_owned_directory(
    name: str,
    ownership_index: Dict[str, Dict[str, Any]],
) -> bool:
    """Return True if a top-level Application Support name matches an active owner."""
    if not ownership_index:
        return False

    name_lower = name.strip().lower()
    if not name_lower:
        return False

    lookup_keys = [name_lower]
    for suffix in (".shipit", ".savedstate", ".app"):
        if name_lower.endswith(suffix) and len(name_lower) > len(suffix):
            lookup_keys.append(name_lower[: -len(suffix)])

    for key in lookup_keys:
        if _is_active_owner(ownership_index.get(key)):
            return True

    name_compact = _compact_token(name_lower)
    is_rdns = is_reverse_dns_bundle_id(name)

    seen_ids = set()
    for owner in ownership_index.values():
        oid = id(owner)
        if oid in seen_ids:
            continue
        seen_ids.add(oid)
        if not _is_active_owner(owner):
            continue

        bid = owner.get("bundle_id")
        if isinstance(bid, str) and bid.strip():
            bid_lower = bid.strip().lower()
            for key in lookup_keys:
                if (
                    key == bid_lower
                    or key.startswith(bid_lower + ".")
                    or key.startswith(bid_lower + "-")
                    or (is_rdns and bid_lower.startswith(key + "."))
                ):
                    return True

        for attr in ("source", "_folder_name"):
            val = owner.get(attr)
            if not isinstance(val, str) or not val.strip():
                continue
            val_lower = val.strip().lower()
            if val_lower in lookup_keys:
                return True
            if len(name_compact) >= 3 and _compact_token(val_lower) == name_compact:
                return True

    return False


def _find_protected_descendant_subdir(
    entry_name: str,
    home_resolved: str,
) -> Optional[str]:
    """
    Detect whether ~/Library/Application Support/<entry_name> contains an
    existing protected subdirectory (e.g. Google/Chrome or Firefox/Profiles).
    """
    prefix = f"library/application support/{entry_name.lower()}/"
    for subdir in PROTECTED_HOME_SUBDIRS:
        if subdir.lower().startswith(prefix):
            full_path = os.path.join(home_resolved, subdir)
            try:
                os.lstat(full_path)
                return subdir
            except OSError:
                continue
    return None


def _build_device_backup_candidate(
    name: str,
    target_path: str,
    size_bytes: int,
    age_days: Optional[int],
    effective_home: str,
    now: Optional[datetime.datetime],
) -> Optional[CleanupCandidate]:
    candidate = classify_application_support(
        {
            "name": name,
            "path": target_path,
            "size_bytes": size_bytes,
            "age_days": age_days,
            "kind": "device_backup",
        },
        ownership_index={},
        home_dir=effective_home,
        now=now,
    )
    if candidate is None:
        return None

    candidate.native_cleanup_available = False
    candidate.native_cleanup_id = _DEVICE_BACKUP_RECIPE_ID

    candidate.add_blocker(
        "Automatic cleanup is prohibited for local Apple device backups; "
        "manage backups via Finder or macOS Storage Management."
    )
    candidate.add_evidence(
        "Local iPhone/iPad backup may be the only copy of device data and "
        "should be reviewed via Finder or macOS native storage management."
    )

    recipe = get_recipe(_DEVICE_BACKUP_RECIPE_ID)
    if recipe is not None:
        candidate.add_evidence(
            f"Matched cleanup recipe '{recipe.id}' (documentation: {recipe.documentation})."
        )

    return candidate


def inspect_device_backups(
    home_dir: Optional[str] = None,
    now: Optional[datetime.datetime] = None,
) -> List[CleanupCandidate]:
    """
    Inspect ~/Library/Application Support/MobileSync/Backup strictly read-only
    and return Tier D protected device_backup candidates.
    """
    home_logical, _ = _resolve_home(home_dir)
    backup_root = os.path.join(
        home_logical, "Library", "Application Support", "MobileSync", "Backup"
    )

    root_stat = _safe_lstat_dir(backup_root)
    if root_stat is None:
        return []
    if not is_in_application_support(backup_root, home_dir=home_logical):
        return []

    subdirs: List[os.DirEntry] = []
    has_regular_files = False
    try:
        with os.scandir(backup_root) as entries:
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirs.append(entry)
                    elif entry.is_file(follow_symlinks=False):
                        has_regular_files = True
                except OSError:
                    continue
    except OSError:
        return []

    candidates: List[CleanupCandidate] = []
    if subdirs:
        subdirs.sort(key=lambda e: (e.name.lower(), e.name))
        for entry in subdirs:
            size_bytes = measure_directory_bytes(entry.path)
            age_days: Optional[int] = None
            try:
                entry_stat = entry.stat(follow_symlinks=False)
                age_days = _age_days_from_mtime(entry_stat.st_mtime, now=now)
            except OSError:
                age_days = None

            cand = _build_device_backup_candidate(
                name=entry.name,
                target_path=entry.path,
                size_bytes=size_bytes,
                age_days=age_days,
                effective_home=home_logical,
                now=now,
            )
            if cand is not None:
                candidates.append(cand)
        return candidates

    if has_regular_files:
        size_bytes = measure_directory_bytes(backup_root)
        age_days = _age_days_from_mtime(root_stat.st_mtime, now=now)
        cand = _build_device_backup_candidate(
            name="MobileSync Backup",
            target_path=backup_root,
            size_bytes=size_bytes,
            age_days=age_days,
            effective_home=home_logical,
            now=now,
        )
        if cand is not None:
            candidates.append(cand)

    return candidates


def inspect_orphaned_app_support(
    snapshot: Dict[str, Any],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
    precomputed_sizes: Optional[Dict[str, int]] = None,
) -> List[CleanupCandidate]:
    """
    Inspect top-level ~/Library/Application Support directories strictly
    read-only and emit review-only Tier C (or Tier D if protected) candidates
    for clearly orphaned third-party directories exceeding the meaningful size
    threshold.
    """
    home_logical, home_resolved = _resolve_home(home_dir)
    app_support_root = os.path.join(home_logical, "Library", "Application Support")

    if _safe_lstat_dir(app_support_root) is None:
        return []
    if not _is_within_home(app_support_root, home_resolved):
        return []

    app_support_resolved = os.path.join(home_resolved, "Library", "Application Support")
    normalized_precomputed = _normalize_precomputed_map(precomputed_sizes)
    batch_sizes: Dict[str, int] = {}
    if not _has_entries_under(normalized_precomputed, app_support_root, app_support_resolved):
        batch_sizes = _load_app_support_batch_sizes(app_support_root)

    safe_snapshot = snapshot if isinstance(snapshot, dict) else {}
    ownership_index = build_ownership_index(safe_snapshot, now=now)

    dir_entries: List[os.DirEntry] = []
    try:
        with os.scandir(app_support_root) as entries:
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        dir_entries.append(entry)
                except OSError:
                    continue
    except OSError:
        return []

    dir_entries.sort(key=lambda e: (e.name.lower(), e.name))

    candidates: List[CleanupCandidate] = []
    for entry in dir_entries:
        name = entry.name
        if name.lower() in _SYSTEM_APP_SUPPORT_EXCLUSIONS or is_apple_bundle_id(name):
            continue

        if _is_owned_directory(name, ownership_index):
            continue

        entry_stat = _safe_lstat_dir(entry.path)
        if entry_stat is None:
            continue

        # Enforce path protection and lstat checks before ever trusting precomputed sizes
        is_protected, _ = check_path_protection(entry.path, home_dir=home_logical)
        size_bytes: Optional[int] = None
        if not is_protected:
            size_bytes = lookup_precomputed_size(entry.path, normalized_precomputed)
            if size_bytes is None and batch_sizes:
                du_bytes = lookup_precomputed_size(entry.path, batch_sizes)
                # Guard against APFS block-granularity / sparse-file discrepancies on small du values
                if du_bytes is not None and du_bytes > _DU_SMALL_FALLBACK_BYTES:
                    size_bytes = du_bytes

        if size_bytes is None:
            size_bytes = measure_directory_bytes(entry.path)

        if size_bytes < policy.cache_min_meaningful_bytes:
            continue

        age_days: Optional[int] = _age_days_from_mtime(entry_stat.st_mtime, now=now)

        candidate = classify_application_support(
            {
                "name": name,
                "path": entry.path,
                "size_bytes": size_bytes,
                "age_days": age_days,
            },
            ownership_index,
            home_dir=home_logical,
            policy=policy,
            now=now,
        )
        if candidate is None:
            continue

        if candidate.source is None:
            candidate.source = name

        # Guard parent directories of protected browser profiles (e.g. Google/Chrome, Firefox/Profiles).
        if not candidate.protected:
            protected_child = _find_protected_descendant_subdir(name, home_resolved)
            if protected_child is not None:
                candidate.protected = True
                candidate.safety_tier = "D"
                candidate.recommended_action = None
                msg = f"Directory contains protected path: {protected_child}"
                candidate.add_blocker(msg)
                candidate.add_evidence(f"Protected path: {msg}")

        candidates.append(candidate)

    return candidates


def enrich_candidates_with_recipes(
    candidates: Sequence[CleanupCandidate],
) -> List[CleanupCandidate]:
    """
    Return copies of candidates enriched with matching recipe metadata
    (native_cleanup_id and documentation evidence) without ever overriding
    Tier D protection, blockers, or recommended_action=None.
    """
    enriched_list: List[CleanupCandidate] = []
    for candidate in candidates:
        if not isinstance(candidate, CleanupCandidate):
            raise TypeError("Every item in candidates must be a CleanupCandidate")

        enriched = CleanupCandidate.from_dict(candidate.to_dict())
        recipe = match_recipe_for_candidate(enriched)
        if recipe is not None:
            if not enriched.native_cleanup_id:
                enriched.native_cleanup_id = recipe.id
            enriched.add_evidence(
                f"Matched cleanup recipe '{recipe.id}' (documentation: {recipe.documentation})."
            )

        enriched_list.append(enriched)

    return enriched_list


def _classify_reversibility(candidate: CleanupCandidate) -> str:
    if candidate.reversible:
        return "reversible"
    if candidate.protected:
        return "irreversible"
    if candidate.reconstructible is True:
        return "reconstructible"
    return "irreversible"


def build_preview_summary(candidate: CleanupCandidate) -> Dict[str, Any]:
    """
    Build a structured, strictly read-only preview record for a CleanupCandidate.

    planned_command is display-only metadata sourced from the validated recipe
    registry when native_cleanup_available is True; it is NEVER executed.
    """
    if not isinstance(candidate, CleanupCandidate):
        raise TypeError("candidate must be a CleanupCandidate")

    planned_command: Optional[List[str]] = None
    if (
        candidate.native_cleanup_available
        and not candidate.protected
        and candidate.safety_tier != "D"
        and candidate.native_cleanup_id
    ):
        recipe = get_recipe(candidate.native_cleanup_id)
        if recipe is not None and recipe.native_cleanup_command is not None:
            planned_command = list(recipe.native_cleanup_command)

    uses_native_vendor_tooling = planned_command is not None

    return {
        "exact_target": candidate.target,
        "category": candidate.category,
        "source": candidate.source,
        "safety_tier": candidate.safety_tier,
        "evidence": list(candidate.evidence),
        "blockers": list(candidate.blockers),
        "estimated_reclaim_bytes": candidate.estimated_reclaim_bytes,
        "confidence": candidate.confidence,
        "risk": candidate.risk,
        "reversibility": _classify_reversibility(candidate),
        "planned_action": candidate.recommended_action,
        "uses_native_vendor_tooling": uses_native_vendor_tooling,
        "native_cleanup_id": candidate.native_cleanup_id,
        "planned_command": planned_command,
    }
