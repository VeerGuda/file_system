"""
Analysis/cleanup.py

Analyzes snapshot data to detect safe cleanup opportunities: leftover installers,
rebuildable developer caches, abandoned software, and large stale files.
Also provides the read-only cleanup intelligence pipeline combining snapshot
classification, local macOS inspections, vendor-native read-only probes,
recipe enrichment, scoring, and preview summaries.
"""

from concurrent.futures import ThreadPoolExecutor
import datetime
import math
import os
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from Analysis.classify import classify_snapshot
from Analysis.policy import (
    DEFAULT_POLICY,
    PolicyConfig,
    _expand_user_path,
    _has_raw_parent_traversal,
    _normalize_path,
    _resolve_home_roots,
)
from Analysis.scoring import score_and_rank_candidates
from cleaners.base import CommandOutput, run_readonly_probe
from cleaners.dev_tools import inspect_all_dev_tools
from cleaners.docker import inspect_docker
from cleaners.generic_macos import (
    build_preview_summary,
    enrich_candidates_with_recipes,
    inspect_device_backups,
    inspect_orphaned_app_support,
)
from cleaners.homebrew import inspect_homebrew
from cleaners.npm import inspect_npm
from cleaners.pip import inspect_pip
from models.cleanup_candidate import CleanupCandidate
from models.recommendation import create_recommendation, sort_recommendations

ProbeRunner = Callable[[str, Sequence[str]], CommandOutput]

REVERSIBLE_STAGED_ACTIONS = frozenset({
    "move_to_trash",
    "clear_cache",
    "quarantine_file",
})

APPROXIMATE_RECLAIM_RECIPES = frozenset({
    "npm_cache_verify",
})


def is_approximate_reclaim_candidate(candidate: CleanupCandidate) -> bool:
    """
    Return True when a candidate's estimated reclaimable bytes is an upper-bound
    approximation (for example, GC-based vendor cleanup like `npm cache verify`
    which preserves valid referenced cache entries).
    """
    if candidate.native_cleanup_id in APPROXIMATE_RECLAIM_RECIPES:
        return True
    if (
        candidate.recommended_action == "native_cleanup"
        and (candidate.source or "").strip().lower() == "npm"
    ):
        return True
    return False


def _positive_number(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        fval = float(value)
        if math.isfinite(fval) and fval > 0:
            return fval
    return None


def _extract_app_bytes(
    app: Dict[str, Any],
    total_mb: Any,
    associated_paths: Sequence[Dict[str, Any]],
) -> int:
    raw_size_bytes = _positive_number(app.get("size_bytes"))
    if raw_size_bytes is not None:
        return int(round(raw_size_bytes))

    raw_app_size_bytes = _positive_number(app.get("app_size_bytes"))
    if raw_app_size_bytes is not None:
        return int(round(raw_app_size_bytes))

    raw_app_size_mb = _positive_number(app.get("app_size_mb"))
    if raw_app_size_mb is not None:
        return int(round(raw_app_size_mb * (1024 ** 2)))

    valid_total_mb = _positive_number(total_mb)
    if valid_total_mb is not None and not associated_paths:
        return int(round(valid_total_mb * (1024 ** 2)))

    return 0


def analyze_installers_and_downloads(snapshot):
    """
    Identifies leftover disk images (.dmg), package installers (.pkg), and stale downloads.
    """
    findings = []
    files_data = snapshot.get("files", {})
    downloads = files_data.get("downloads", {})
    installers = downloads.get("installers", [])

    for inst in installers:
        name = inst.get("name")
        sz_bytes = inst.get("size_bytes", 0)
        sz_mb = inst.get("size_mb", 0.0)
        days_old = inst.get("days_old", 0)
        path = inst.get("path")

        if sz_mb < 5.0:
            continue

        if days_old >= 90:
            severity = "high"
            reason = (
                f"Disk image/installer '{name}' ({sz_mb:.1f} MB) has been sitting in ~/Downloads for "
                f"{days_old} days. Applications installed from disk images do not need the original installer."
            )
        elif days_old >= 30:
            severity = "medium"
            reason = f"Leftover installer '{name}' ({sz_mb:.1f} MB) was downloaded {days_old} days ago."
        else:
            severity = "low"
            reason = f"Recent installer file '{name}' ({sz_mb:.1f} MB) found in ~/Downloads."

        findings.append(create_recommendation(
            rec_id=f"cleanup-installer-{name.lower().replace(' ', '-').replace('.', '-')}",
            category="cleanup",
            severity=severity,
            title=f"Leftover Installer: {name}",
            reason=reason,
            target=path,
            action="move_to_trash",
            reclaimable_bytes=sz_bytes,
            reversible=True
        ))

    return findings


def analyze_developer_caches(snapshot):
    """
    Identifies rebuildable developer caches (pip, npm, Homebrew, Xcode DerivedData).
    """
    findings = []
    files_data = snapshot.get("files", {})
    dev_caches = files_data.get("developer_caches", [])

    for cache in dev_caches:
        name = cache.get("name")
        sz_bytes = cache.get("size_bytes", 0)
        sz_mb = cache.get("size_mb", 0.0)
        path = cache.get("path")

        if sz_mb < 200.0:
            continue

        severity = "high" if sz_mb >= 1000.0 else "medium"
        reason = (
            f"Developer cache '{name}' is consuming {sz_mb:.1f} MB ({sz_mb/1024:.2f} GB). "
            "These package and build caches are safely rebuildable on demand."
        )

        findings.append(create_recommendation(
            rec_id=f"cleanup-dev-cache-{name.lower().replace(' ', '-')}",
            category="cleanup",
            severity=severity,
            title=f"Rebuildable Developer Cache: {name}",
            reason=reason,
            target=path,
            action="clear_cache_directory",
            reclaimable_bytes=sz_bytes,
            reversible=True
        ))

    return findings


def analyze_unused_applications(snapshot):
    """
    Identifies installed applications consuming significant storage that have never been
    launched or have been abandoned for > 90 days.
    """
    findings = []
    apps = snapshot.get("applications", [])

    for app in apps:
        if app.get("type") == "system":
            continue

        name = app.get("name")
        total_mb = app.get("total_size_mb", 0.0)
        associated_paths = app.get("associated_paths") or []
        app_bytes = _extract_app_bytes(app, total_mb, associated_paths)
        data_bytes = sum(p.get("size_mb", 0) for p in associated_paths) * (1024 ** 2)
        total_bytes = app_bytes + int(data_bytes)
        last_used = app.get("last_used", "Unknown")
        path = app.get("path")

        if total_mb < 300.0:
            continue

        if last_used == "Never":
            findings.append(create_recommendation(
                rec_id=f"cleanup-unused-app-never-{name.lower().replace(' ', '-')}",
                category="cleanup",
                severity="high" if total_mb >= 1000.0 else "medium",
                title=f"Unused Application: {name} (Never Opened)",
                reason=(
                    f"'{name}' occupies {total_mb:.1f} MB ({total_mb/1024:.2f} GB) of storage "
                    "but has never been opened on this system."
                ),
                target=path,
                action="review_for_uninstall",
                reclaimable_bytes=total_bytes,
                reversible=True
            ))
        elif last_used not in ("Unknown", "None", "Running"):
            # Check if inactive > 180 days
            try:
                dt = datetime.datetime.strptime(last_used, "%Y-%m-%d")
                days_ago = (datetime.datetime.now() - dt).days
                if days_ago >= 180 and total_mb >= 500.0:
                    findings.append(create_recommendation(
                        rec_id=f"cleanup-unused-app-stale-{name.lower().replace(' ', '-')}",
                        category="cleanup",
                        severity="medium",
                        title=f"Abandoned Application: {name}",
                        reason=(
                            f"'{name}' occupies {total_mb:.1f} MB ({total_mb/1024:.2f} GB) "
                            f"and was last used {days_ago} days ago ({last_used})."
                        ),
                        target=path,
                        action="review_for_uninstall",
                        reclaimable_bytes=total_bytes,
                        reversible=True
                    ))
            except Exception:
                pass

    return findings


def analyze_application_cache_bloat(snapshot):
    """
    Identifies unusually large application cache directories and stale updater staging folders.
    """
    findings = []
    files_data = snapshot.get("files", {})
    caches = files_data.get("caches", [])

    for c in caches:
        name = c.get("name")
        sz_bytes = c.get("size_bytes", 0)
        sz_mb = c.get("size_mb", 0.0)
        path = c.get("path")

        if sz_mb < 400.0:
            continue

        # Check for .ShipIt updater staging bloat
        if ".ShipIt" in name or "ShipIt" in name:
            findings.append(create_recommendation(
                rec_id=f"cleanup-shipit-cache-{name.lower().replace(' ', '-')}",
                category="cleanup",
                severity="medium",
                title=f"Stale Auto-Updater Cache: {name}",
                reason=(
                    f"Auto-update staging folder '{name}' holds {sz_mb:.1f} MB of temporary installer files "
                    "left over after application updates."
                ),
                target=path,
                action="clear_cache_directory",
                reclaimable_bytes=sz_bytes,
                reversible=True
            ))
        elif sz_mb >= 1500.0:
            findings.append(create_recommendation(
                rec_id=f"cleanup-large-app-cache-{name.lower().replace(' ', '-')}",
                category="cleanup",
                severity="medium",
                title=f"Large Application Cache: {name}",
                reason=f"Application cache '{name}' has grown to {sz_mb:.1f} MB ({sz_mb/1024:.2f} GB).",
                target=path,
                action="review_app_cache",
                reclaimable_bytes=sz_bytes,
                reversible=True
            ))

    return findings


def analyze_large_stale_files(snapshot):
    """
    Identifies very large files (>= 1 GB) in user directories that are candidates for archival or review.
    """
    findings = []
    files_data = snapshot.get("files", {})
    large_files = files_data.get("large_files", [])

    for lf in large_files:
        name = lf.get("name")
        sz_bytes = lf.get("size_bytes", 0)
        sz_mb = lf.get("size_mb", 0.0)
        days_old = lf.get("days_old", 0)
        location = lf.get("location")
        path = lf.get("path")

        if sz_mb >= 1000.0:  # >= 1 GB
            severity = "high" if sz_mb >= 10000.0 else "medium"
            reason = (
                f"File '{name}' ({sz_mb:.1f} MB / {sz_mb/1024:.2f} GB) located at {location} "
                f"was modified {days_old} days ago."
            )
            findings.append(create_recommendation(
                rec_id=f"cleanup-large-file-{name.lower().replace(' ', '-').replace('.', '-')}",
                category="cleanup",
                severity=severity,
                title=f"Large File Review: {name} ({sz_mb/1024:.1f} GB)",
                reason=reason,
                target=path,
                action="review_file",
                reclaimable_bytes=sz_bytes,
                reversible=True
            ))

    return findings


def analyze_cleanup(snapshot):
    """
    Main entry point for cleanup analysis.
    Consumes snapshot data and returns prioritized cleanup recommendations.
    """
    findings = []
    findings.extend(analyze_installers_and_downloads(snapshot))
    findings.extend(analyze_developer_caches(snapshot))
    findings.extend(analyze_unused_applications(snapshot))
    findings.extend(analyze_application_cache_bloat(snapshot))
    findings.extend(analyze_large_stale_files(snapshot))
    return sort_recommendations(findings)


def _canonical_target_key(target: str, home_dir: Optional[str] = None) -> str:
    """
    Canonicalize a candidate target into a deterministic deduplication key.
    Preserves URI-style vendor targets (e.g. docker://build_cache) and avoids
    collapsing symlinks onto their destinations.
    """
    cleaned = target.strip()
    if "://" in cleaned:
        return cleaned.lower().rstrip("/")

    if _has_raw_parent_traversal(cleaned):
        return cleaned.lower()

    home_logical, home_resolved = _resolve_home_roots(home_dir)
    norm = _normalize_path(_expand_user_path(cleaned, home_logical))

    if home_logical != "/" and home_logical.lower() != home_resolved.lower():
        hl_stripped = home_logical.rstrip("/")
        hl_lower = hl_stripped.lower()
        norm_lower = norm.lower()
        if norm_lower == hl_lower:
            norm = home_resolved
        elif norm_lower.startswith(hl_lower + "/"):
            tail = norm[len(hl_stripped):]
            norm = home_resolved.rstrip("/") + tail

    try:
        if os.path.islink(norm):
            parent = os.path.dirname(norm)
            base = os.path.basename(norm)
            resolved = _normalize_path(os.path.join(os.path.realpath(parent), base))
        else:
            resolved = _normalize_path(os.path.realpath(norm))
    except OSError:
        resolved = norm

    return resolved.lower()


def _candidate_precedence(candidate: CleanupCandidate, origin: str) -> int:
    """Return deduplication priority for a candidate on an identical canonical target."""
    if (
        origin == "vendor"
        or candidate.category == "vendor_managed_cache"
        or candidate.target_type == "vendor_resource"
    ):
        return 40
    if origin == "dev_tools":
        return 38
    if candidate.category == "device_backup":
        return 35 if origin == "local_inspection" else 30
    if origin == "local_inspection":
        return 25
    if candidate.category == "developer_cache":
        return 22
    return 20


def _overlaps_device_backup(app_support_key: str, device_backup_keys: Sequence[str]) -> bool:
    """
    Return True if an app_support canonical path equals, descends from, or is a
    MobileSync ancestor of any device_backup candidate.
    """
    for db_key in device_backup_keys:
        if app_support_key == db_key:
            return True
        if app_support_key.startswith(db_key + "/"):
            return True
        if db_key.startswith(app_support_key + "/") and (
            app_support_key.endswith("/mobilesync")
            or app_support_key.endswith("/mobilesync/backup")
            or "/mobilesync/" in app_support_key
        ):
            return True
    return False


def _merge_and_deduplicate_candidates(
    tagged_candidates: Sequence[Tuple[str, CleanupCandidate]],
    home_dir: Optional[str] = None,
) -> List[CleanupCandidate]:
    """
    Deduplicate candidates by canonical target path with explicit precedence:
    vendor-native candidates supersede generic caches/developer caches, and
    device_backup candidates supersede overlapping app_support entries.
    """
    selected: Dict[str, Tuple[int, CleanupCandidate]] = {}
    order: List[str] = []

    for origin, candidate in tagged_candidates:
        key = _canonical_target_key(candidate.target, home_dir=home_dir)
        prio = _candidate_precedence(candidate, origin)
        if key not in selected:
            selected[key] = (prio, candidate)
            order.append(key)
        elif prio > selected[key][0]:
            selected[key] = (prio, candidate)

    device_backup_keys = [
        key
        for key in order
        if selected[key][1].category == "device_backup" and "://" not in key
    ]

    merged: List[CleanupCandidate] = []
    for key in order:
        candidate = selected[key][1]
        if (
            device_backup_keys
            and candidate.category == "app_support"
            and "://" not in key
            and _overlaps_device_backup(key, device_backup_keys)
        ):
            continue
        merged.append(candidate)

    return merged


def _record_precomputed_size(
    sizes: Dict[str, int],
    raw_path: Any,
    raw_size: Any,
    home_logical: str,
) -> None:
    if (
        not isinstance(raw_path, str)
        or not raw_path.strip()
        or "\x00" in raw_path
        or _has_raw_parent_traversal(raw_path)
    ):
        return
    if not isinstance(raw_size, int) or isinstance(raw_size, bool) or raw_size < 0:
        return

    expanded = _expand_user_path(raw_path.strip(), home_logical)
    norm = _normalize_path(expanded)
    sizes[norm] = raw_size

    try:
        if not os.path.islink(norm):
            resolved = _normalize_path(os.path.realpath(norm))
            sizes[resolved] = raw_size
    except OSError:
        pass


def _build_precomputed_sizes(
    snapshot: Dict[str, Any],
    home_dir: Optional[str] = None,
) -> Dict[str, int]:
    """Extract reusable directory sizes from snapshot['files'] to avoid redundant disk walks."""
    files_data = snapshot.get("files")
    if not isinstance(files_data, dict):
        return {}

    home_logical, _ = _resolve_home_roots(home_dir)
    sizes: Dict[str, int] = {}

    raw_dir_sizes = files_data.get("_dir_sizes")
    if isinstance(raw_dir_sizes, dict):
        for raw_path, raw_size in raw_dir_sizes.items():
            _record_precomputed_size(sizes, raw_path, raw_size, home_logical)

    for section in ("caches", "developer_caches"):
        entries = files_data.get(section)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            _record_precomputed_size(
                sizes,
                entry.get("path"),
                entry.get("size_bytes"),
                home_logical,
            )

    return sizes


def _has_app_support_precomputed_sizes(
    precomputed_sizes: Dict[str, int],
    home_dir: Optional[str] = None,
) -> bool:
    if not precomputed_sizes:
        return False
    home_logical, home_resolved = _resolve_home_roots(home_dir)
    prefixes = {
        _normalize_path(os.path.join(home_logical, "Library", "Application Support")).rstrip("/").lower() + "/",
        _normalize_path(os.path.join(home_resolved, "Library", "Application Support")).rstrip("/").lower() + "/",
    }
    for key in precomputed_sizes:
        key_lower = _normalize_path(key).lower()
        if any(key_lower.startswith(prefix) for prefix in prefixes):
            return True
    return False


def analyze_cleanup_intelligence(
    snapshot: Optional[Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    include_vendor_probes: bool = True,
    include_local_inspections: bool = True,
    probe_runner: Optional[ProbeRunner] = None,
    now: Optional[datetime.datetime] = None,
    max_workers: int = 4,
    mode: str = "deep",
) -> Dict[str, Any]:
    """
    Execute the full strictly read-only cleanup intelligence pipeline:
    snapshot classification, optional local macOS inspections, optional
    vendor-native read-only probes, deduplication, recipe enrichment,
    scoring/ranking, read-only preview summaries, and separated reclaim totals.
    """
    if mode not in ("quick", "deep"):
        raise ValueError(f"Invalid mode: {mode!r}. Expected 'quick' or 'deep'.")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int):
        raise ValueError("max_workers must be an integer")

    safe_snapshot = snapshot if isinstance(snapshot, dict) else {}
    precomputed_sizes = _build_precomputed_sizes(safe_snapshot, home_dir=home_dir)
    shared_sizes = precomputed_sizes or None
    tagged_candidates: List[Tuple[str, CleanupCandidate]] = []

    if include_vendor_probes:
        runner = probe_runner or run_readonly_probe
        vendor_tasks: Sequence[Tuple[str, str, Callable[[], List[CleanupCandidate]]]] = (
            ("homebrew", "vendor", lambda: inspect_homebrew(
                home_dir=home_dir,
                probe_runner=runner,
                precomputed_sizes=shared_sizes,
            )),
            ("npm", "vendor", lambda: inspect_npm(
                home_dir=home_dir,
                probe_runner=runner,
                precomputed_sizes=shared_sizes,
            )),
            ("pip", "vendor", lambda: inspect_pip(
                home_dir=home_dir,
                probe_runner=runner,
                precomputed_sizes=shared_sizes,
            )),
            ("docker", "vendor", lambda: inspect_docker(probe_runner=runner)),
            ("dev_tools", "dev_tools", lambda: inspect_all_dev_tools(
                snapshot=safe_snapshot,
                home_dir=home_dir,
                probe_runner=runner,
                precomputed_sizes=shared_sizes,
            )),
        )

        if max_workers > 1:
            worker_count = min(max_workers, len(vendor_tasks))
            vendor_results: Dict[str, List[CleanupCandidate]] = {}
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                future_map = {
                    name: executor.submit(fn) for name, _, fn in vendor_tasks
                }
                for name, _, _ in vendor_tasks:
                    vendor_results[name] = future_map[name].result()
            ordered_vendor_lists = [
                (origin, vendor_results[name]) for name, origin, _ in vendor_tasks
            ]
        else:
            ordered_vendor_lists = [
                (origin, fn()) for _, origin, fn in vendor_tasks
            ]

        for origin, vendor_cands in ordered_vendor_lists:
            tagged_candidates.extend((origin, cand) for cand in vendor_cands)

    if include_local_inspections:
        tagged_candidates.extend(
            ("local_inspection", cand)
            for cand in inspect_device_backups(home_dir=home_dir, now=now)
        )

    tagged_candidates.extend(
        ("snapshot", cand)
        for cand in classify_snapshot(
            safe_snapshot,
            home_dir=home_dir,
            policy=policy,
            now=now,
        )
    )

    run_orphaned_app_support = include_local_inspections and (
        mode == "deep"
        or _has_app_support_precomputed_sizes(precomputed_sizes, home_dir=home_dir)
    )
    if run_orphaned_app_support:
        tagged_candidates.extend(
            ("local_inspection", cand)
            for cand in inspect_orphaned_app_support(
                safe_snapshot,
                home_dir=home_dir,
                policy=policy,
                now=now,
                precomputed_sizes=shared_sizes,
            )
        )

    merged_candidates = _merge_and_deduplicate_candidates(
        tagged_candidates,
        home_dir=home_dir,
    )
    enriched_candidates = enrich_candidates_with_recipes(merged_candidates)
    ranked = score_and_rank_candidates(
        enriched_candidates,
        snapshot=safe_snapshot,
        policy=policy,
    )

    actionable: List[CleanupCandidate] = ranked["actionable"]
    review: List[CleanupCandidate] = ranked["review"]
    informational: List[CleanupCandidate] = ranked["informational"]
    blocked: List[CleanupCandidate] = ranked["blocked"]
    all_scored: List[CleanupCandidate] = ranked["all_scored"]

    previews = [build_preview_summary(cand) for cand in actionable + review]

    immediate_reclaim_bytes = sum(
        c.estimated_reclaim_bytes
        for c in actionable
        if c.recommended_action == "native_cleanup"
    )
    staged_for_undo_bytes = sum(
        c.estimated_reclaim_bytes
        for c in actionable
        if c.recommended_action in REVERSIBLE_STAGED_ACTIONS
    )
    approximate_reclaim_count = sum(
        1 for c in actionable if is_approximate_reclaim_candidate(c)
    )

    summary = {
        "actionable_count": len(actionable),
        "review_count": len(review),
        "informational_count": len(informational),
        "blocked_count": len(blocked),
        "actionable_reclaim_bytes": sum(c.estimated_reclaim_bytes for c in actionable),
        "immediate_reclaim_bytes": immediate_reclaim_bytes,
        "staged_for_undo_bytes": staged_for_undo_bytes,
        "approximate_reclaim_count": approximate_reclaim_count,
        "review_reclaim_bytes": sum(c.estimated_reclaim_bytes for c in review),
        "total_candidates": len(all_scored),
    }

    return {
        "actionable": actionable,
        "review": review,
        "informational": informational,
        "blocked": blocked,
        "top_recommendations": ranked["top_recommendations"],
        "all_scored": all_scored,
        "previews": previews,
        "disk_context": ranked["disk_context"],
        "summary": summary,
    }
