#!/usr/bin/env python3
"""
benchmarks/scan_performance.py

Strictly read-only stage-by-stage performance profiler for the full system
diagnostics and cleanup intelligence pipeline.

Measures wall time (time.perf_counter), Python heap allocations (tracemalloc),
process CPU time and peak RSS (resource.getrusage), and optional cProfile
cumulative hotspots without ever mutating user files or running cleanup commands.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import cProfile
import datetime
import inspect
import json
import math
import os
import pstats
import resource
import sys
import time
import tracemalloc
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

WORKSPACE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if WORKSPACE_DIR not in sys.path:
    sys.path.insert(0, WORKSPACE_DIR)

from Actions.planner import plan_actions
from Analysis.classify import classify_snapshot
from Analysis.cleanup import (
    _has_app_support_precomputed_sizes,
    _merge_and_deduplicate_candidates,
)
from Analysis.performance import analyze_performance
from Analysis.scoring import score_and_rank_candidates
from Analysis.security import analyze_security
from cleaners.base import CommandOutput, run_readonly_probe
from cleaners.docker import inspect_docker
from cleaners.generic_macos import (
    enrich_candidates_with_recipes,
    inspect_device_backups,
    inspect_orphaned_app_support,
)
from cleaners.homebrew import inspect_homebrew
from cleaners.npm import inspect_npm
from cleaners.pip import inspect_pip
from models.cleanup_candidate import CleanupCandidate
from models.snapshot import build_application_inventory, match_startup_to_processes
from System_Inspector.files import (
    scan_developer_caches,
    scan_downloads_junk,
    scan_large_files,
    scan_system_logs,
    scan_trash,
    scan_user_caches,
)
from System_Inspector.processes import get_processes, group_by_application
from System_Inspector.software import get_installed_software
from System_Inspector.startup import get_startup_items
from System_Inspector.system_stats import get_system_stats

T = TypeVar("T")
ProbeRunner = Callable[[str, Sequence[str]], CommandOutput]


def _rusage_maxrss_bytes(usage: resource.struct_rusage) -> int:
    """Convert ru_maxrss to bytes (macOS reports bytes; Linux reports KiB)."""
    raw = int(usage.ru_maxrss)
    if sys.platform == "darwin":
        return raw
    return raw * 1024


def _format_bytes_compact(num_bytes: int) -> str:
    sign = "-" if num_bytes < 0 else ""
    val = float(abs(num_bytes))
    if val >= 1024 ** 3:
        return f"{sign}{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{sign}{val / (1024 ** 2):.2f} MB"
    if val >= 1024:
        return f"{sign}{val / 1024:.1f} KB"
    return f"{sign}{int(val)} B"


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


def _record_size_entries(
    size_cache: Dict[str, int],
    entries: Sequence[Dict[str, Any]],
) -> None:
    """Harvest path -> size_bytes mappings from collector entries into size_cache."""
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_path = entry.get("path")
        raw_size = entry.get("size_bytes")
        if (
            isinstance(raw_path, str)
            and raw_path
            and isinstance(raw_size, int)
            and not isinstance(raw_size, bool)
            and raw_size >= 0
        ):
            size_cache[os.path.normpath(raw_path)] = raw_size


def _build_precomputed_lookup(size_cache: Dict[str, int]) -> Optional[Dict[str, int]]:
    """Build a normalized + realpath lookup dictionary for cleaners from size_cache."""
    if not size_cache:
        return None
    lookup: Dict[str, int] = {}
    for raw_path, raw_size in size_cache.items():
        if (
            not isinstance(raw_path, str)
            or not raw_path
            or isinstance(raw_size, bool)
            or not isinstance(raw_size, int)
            or raw_size < 0
        ):
            continue
        norm = os.path.normpath(raw_path)
        lookup[norm] = raw_size
        try:
            if not os.path.islink(norm):
                lookup[os.path.normpath(os.path.realpath(norm))] = raw_size
        except OSError:
            pass
    return lookup or None


def _skipped_stage_metrics(group: str) -> Dict[str, Any]:
    return {
        "group": group,
        "wall_seconds": 0.0,
        "pct_of_total": 0.0,
        "cpu_seconds": 0.0,
        "user_cpu_seconds": 0.0,
        "sys_cpu_seconds": 0.0,
        "peak_traced_bytes": 0,
        "delta_traced_bytes": 0,
        "peak_rss_bytes": 0,
        "skipped": True,
    }


def _measure_stage(
    group: str,
    fn: Callable[[], T],
    *,
    reset_peak: bool = True,
) -> Tuple[T, Dict[str, Any]]:
    """Run a single read-only stage and capture wall time, CPU time, and memory."""
    if reset_peak:
        tracemalloc.reset_peak()
    traced_before, _ = tracemalloc.get_traced_memory()
    ru_before = resource.getrusage(resource.RUSAGE_SELF)
    t0 = time.perf_counter()

    result = fn()

    wall = max(0.0, time.perf_counter() - t0)
    ru_after = resource.getrusage(resource.RUSAGE_SELF)
    traced_after, traced_peak = tracemalloc.get_traced_memory()

    user_cpu = max(0.0, ru_after.ru_utime - ru_before.ru_utime)
    sys_cpu = max(0.0, ru_after.ru_stime - ru_before.ru_stime)
    metrics: Dict[str, Any] = {
        "group": group,
        "wall_seconds": round(wall, 6),
        "pct_of_total": 0.0,
        "cpu_seconds": round(user_cpu + sys_cpu, 6),
        "user_cpu_seconds": round(user_cpu, 6),
        "sys_cpu_seconds": round(sys_cpu, 6),
        "peak_traced_bytes": int(traced_peak),
        "delta_traced_bytes": int(traced_after - traced_before),
        "peak_rss_bytes": _rusage_maxrss_bytes(ru_after),
        "skipped": False,
    }
    return result, metrics


def _measure_stage_concurrent(group: str, fn: Callable[[], T]) -> Tuple[T, Dict[str, Any]]:
    """Measure a concurrently executing stage without resetting process-global tracemalloc peak."""
    return _measure_stage(group, fn, reset_peak=False)


def _extract_cprofile_top(profiler: cProfile.Profile, limit: int = 15) -> List[Dict[str, Any]]:
    """Extract top cumulative hotspots from a cProfile.Profile instance."""
    stats = pstats.Stats(profiler)
    rows: List[Tuple[float, Dict[str, Any]]] = []
    for func_key, stat_tuple in stats.stats.items():
        ccalls, ncalls, tt, ct, _ = stat_tuple
        filename, lineno, funcname = func_key
        rel_file = (
            os.path.relpath(filename, WORKSPACE_DIR)
            if isinstance(filename, str) and filename.startswith(WORKSPACE_DIR + os.sep)
            else str(filename)
        )
        rows.append(
            (
                float(ct),
                {
                    "function": f"{rel_file}:{lineno}({funcname})",
                    "ncalls": int(ncalls),
                    "primitive_calls": int(ccalls),
                    "tottime_seconds": round(float(tt), 6),
                    "cumtime_seconds": round(float(ct), 6),
                },
            )
        )
    rows.sort(key=lambda item: item[0], reverse=True)
    return [entry for _, entry in rows[:limit]]


def _assemble_files_snapshot(
    cache_bytes: int,
    cache_entries: List[Dict[str, Any]],
    downloads_data: Dict[str, Any],
    dev_bytes: int,
    dev_entries: List[Dict[str, Any]],
    log_bytes: int,
    log_entries: List[Dict[str, Any]],
    trash_bytes: int,
    trash_entries: List[Dict[str, Any]],
    large_files: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Assemble the exact files snapshot schema returned by get_file_cleanup_snapshot()."""
    installer_bytes = sum(i.get("size_bytes", 0) for i in downloads_data.get("installers", []))
    safe_cleanable_bytes = trash_bytes + installer_bytes + dev_bytes + log_bytes

    return {
        "summary": {
            "safe_cleanable_mb": round(safe_cleanable_bytes / (1024 ** 2), 2),
            "safe_cleanable_gb": round(safe_cleanable_bytes / (1024 ** 3), 2),
            "total_caches_mb": round(cache_bytes / (1024 ** 2), 2),
            "total_caches_gb": round(cache_bytes / (1024 ** 3), 2),
            "trash_mb": round(trash_bytes / (1024 ** 2), 2),
            "downloads_mb": downloads_data.get("total_size_mb", 0.0),
            "dev_caches_mb": round(dev_bytes / (1024 ** 2), 2),
            "logs_mb": round(log_bytes / (1024 ** 2), 2),
            "large_files_count": len(large_files),
            "large_files_total_mb": round(sum(f.get("size_mb", 0.0) for f in large_files), 2),
        },
        "caches": cache_entries,
        "downloads": downloads_data,
        "developer_caches": dev_entries,
        "logs": log_entries,
        "trash": trash_entries,
        "large_files": large_files,
    }


def benchmark_scan(
    include_vendor_probes: bool = True,
    include_local_inspections: bool = True,
    enable_cprofile: bool = False,
    home_dir: Optional[str] = None,
    probe_runner: Optional[ProbeRunner] = None,
    mode: str = "deep",
    max_workers: int = 4,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """
    Execute and measure every stage of the strictly read-only scan, vendor/local
    inspection, analysis, scoring, and action-planning pipeline.

    Mirrors the real optimized pipeline: shares directory size_cache across
    files -> software -> cleaners, applies quick vs deep scope, supports optional
    metadata caching (use_cache), and uses bounded concurrency when max_workers > 1.
    """
    if mode not in ("quick", "deep"):
        raise ValueError(f"Invalid mode: {mode!r}. Expected 'quick' or 'deep'.")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be an integer >= 1")

    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    effective_home = (
        os.path.expanduser(home_dir) if home_dir is not None else os.path.expanduser("~")
    )
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()

    profiler: Optional[cProfile.Profile] = cProfile.Profile() if enable_cprofile else None
    stages: Dict[str, Dict[str, Any]] = {}
    shared_size_cache: Dict[str, int] = {}

    ru_total_before = resource.getrusage(resource.RUSAGE_SELF)
    total_t0 = time.perf_counter()

    try:
        if profiler is not None:
            profiler.enable()

        # --- Collectors ---
        sys_cpu_samples = 2 if mode == "quick" else 3
        sys_include_io = mode != "quick"
        system_data, stages["system_stats"] = _measure_stage(
            "collectors",
            lambda: _call_with_supported_kwargs(
                get_system_stats,
                cpu_samples=sys_cpu_samples,
                include_io=sys_include_io,
            ),
        )

        def _collect_processes() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            procs = get_processes()
            grouped = group_by_application(procs)
            return procs, grouped

        (processes_data, grouped_apps), stages["processes"] = _measure_stage(
            "collectors", _collect_processes
        )

        def _collect_startup() -> List[Dict[str, Any]]:
            items = _call_with_supported_kwargs(
                get_startup_items,
                use_cache=use_cache,
                max_workers=max_workers,
                home_dir=home_dir,
            )
            match_startup_to_processes(items, processes_data)
            return items

        startup_data, stages["startup"] = _measure_stage("collectors", _collect_startup)

        # Files collector runs before software so size_cache flows: files -> software -> cleaners.
        large_scan_dirs = (
            [os.path.join(effective_home, "Downloads")] if mode == "quick" else None
        )

        def _run_user_caches() -> Tuple[int, List[Dict[str, Any]]]:
            return _call_with_supported_kwargs(
                scan_user_caches,
                size_cache=shared_size_cache,
                max_workers=max_workers,
            )

        def _run_dev_caches() -> Tuple[int, List[Dict[str, Any]]]:
            return _call_with_supported_kwargs(
                scan_developer_caches, size_cache=shared_size_cache
            )

        def _run_large_files() -> List[Dict[str, Any]]:
            if large_scan_dirs is not None:
                return _call_with_supported_kwargs(
                    scan_large_files, scan_dirs=large_scan_dirs
                )
            return scan_large_files()

        files_sub_stages: Dict[str, Dict[str, Any]] = {}
        if max_workers > 1:
            tracemalloc.reset_peak()
            files_traced_before, _ = tracemalloc.get_traced_memory()
            files_ru_before = resource.getrusage(resource.RUSAGE_SELF)
            files_t0 = time.perf_counter()

            def _run_caches_then_dev() -> Tuple[
                Tuple[int, List[Dict[str, Any]]],
                Dict[str, Any],
                Tuple[int, List[Dict[str, Any]]],
                Dict[str, Any],
            ]:
                c_res, c_m = _measure_stage_concurrent(
                    "collectors.files", _run_user_caches
                )
                d_res, d_m = _measure_stage_concurrent(
                    "collectors.files", _run_dev_caches
                )
                return c_res, c_m, d_res, d_m

            with ThreadPoolExecutor(max_workers=min(max_workers, 5)) as pool:
                f_caches = pool.submit(_run_caches_then_dev)
                f_downloads = pool.submit(
                    _measure_stage_concurrent, "collectors.files", scan_downloads_junk
                )
                f_logs = pool.submit(
                    _measure_stage_concurrent, "collectors.files", scan_system_logs
                )
                f_trash = pool.submit(
                    _measure_stage_concurrent, "collectors.files", scan_trash
                )
                f_large = pool.submit(
                    _measure_stage_concurrent, "collectors.files", _run_large_files
                )

                (cache_bytes, cache_entries), m_caches, (dev_bytes, dev_entries), m_dev = (
                    f_caches.result()
                )
                downloads_data, m_downloads = f_downloads.result()
                (log_bytes, log_entries), m_logs = f_logs.result()
                (trash_bytes, trash_entries), m_trash = f_trash.result()
                large_files, m_large = f_large.result()

            files_wall = max(0.0, time.perf_counter() - files_t0)
            files_ru_after = resource.getrusage(resource.RUSAGE_SELF)
            files_traced_after, files_traced_peak = tracemalloc.get_traced_memory()
            files_user_cpu = max(0.0, files_ru_after.ru_utime - files_ru_before.ru_utime)
            files_sys_cpu = max(0.0, files_ru_after.ru_stime - files_ru_before.ru_stime)

            files_sub_stages = {
                "user_caches": m_caches,
                "downloads": m_downloads,
                "developer_caches": m_dev,
                "system_logs": m_logs,
                "trash": m_trash,
                "large_files": m_large,
            }
            files_stage_metrics: Dict[str, Any] = {
                "group": "collectors",
                "wall_seconds": round(files_wall, 6),
                "pct_of_total": 0.0,
                "cpu_seconds": round(files_user_cpu + files_sys_cpu, 6),
                "user_cpu_seconds": round(files_user_cpu, 6),
                "sys_cpu_seconds": round(files_sys_cpu, 6),
                "peak_traced_bytes": int(files_traced_peak),
                "delta_traced_bytes": int(files_traced_after - files_traced_before),
                "peak_rss_bytes": _rusage_maxrss_bytes(files_ru_after),
                "skipped": False,
                "sub_stages": files_sub_stages,
            }
        else:
            (cache_bytes, cache_entries), files_sub_stages["user_caches"] = _measure_stage(
                "collectors.files", _run_user_caches
            )
            downloads_data, files_sub_stages["downloads"] = _measure_stage(
                "collectors.files", scan_downloads_junk
            )
            (dev_bytes, dev_entries), files_sub_stages["developer_caches"] = _measure_stage(
                "collectors.files", _run_dev_caches
            )
            (log_bytes, log_entries), files_sub_stages["system_logs"] = _measure_stage(
                "collectors.files", scan_system_logs
            )
            (trash_bytes, trash_entries), files_sub_stages["trash"] = _measure_stage(
                "collectors.files", scan_trash
            )
            large_files, files_sub_stages["large_files"] = _measure_stage(
                "collectors.files", _run_large_files
            )
            files_stage_metrics = {
                "group": "collectors",
                "wall_seconds": round(
                    sum(s["wall_seconds"] for s in files_sub_stages.values()), 6
                ),
                "pct_of_total": 0.0,
                "cpu_seconds": round(
                    sum(s["cpu_seconds"] for s in files_sub_stages.values()), 6
                ),
                "user_cpu_seconds": round(
                    sum(s["user_cpu_seconds"] for s in files_sub_stages.values()), 6
                ),
                "sys_cpu_seconds": round(
                    sum(s["sys_cpu_seconds"] for s in files_sub_stages.values()), 6
                ),
                "peak_traced_bytes": max(
                    (s["peak_traced_bytes"] for s in files_sub_stages.values()), default=0
                ),
                "delta_traced_bytes": sum(
                    s["delta_traced_bytes"] for s in files_sub_stages.values()
                ),
                "peak_rss_bytes": max(
                    (s["peak_rss_bytes"] for s in files_sub_stages.values()), default=0
                ),
                "skipped": False,
                "sub_stages": files_sub_stages,
            }

        _record_size_entries(shared_size_cache, cache_entries)
        _record_size_entries(shared_size_cache, dev_entries)

        files_data = _assemble_files_snapshot(
            cache_bytes,
            cache_entries,
            downloads_data,
            dev_bytes,
            dev_entries,
            log_bytes,
            log_entries,
            trash_bytes,
            trash_entries,
            large_files,
        )

        # Software collector reuses shared_size_cache and populates Application Support sizes in deep mode.
        software_data, stages["software"] = _measure_stage(
            "collectors",
            lambda: _call_with_supported_kwargs(
                get_installed_software,
                size_cache=shared_size_cache,
                use_cache=use_cache,
                max_workers=max_workers,
                mode=mode,
                home_dir=home_dir,
            ),
        )
        stages["files"] = files_stage_metrics

        if shared_size_cache:
            files_data["_dir_sizes"] = dict(shared_size_cache)

        shared_precomputed = _build_precomputed_lookup(shared_size_cache)

        app_inventory, stages["application_inventory"] = _measure_stage(
            "collectors",
            lambda: build_application_inventory(software_data, grouped_apps, startup_data),
        )

        snapshot: Dict[str, Any] = {
            "timestamp": timestamp,
            "system": system_data,
            "processes": processes_data,
            "grouped_apps": grouped_apps,
            "applications": software_data,
            "application_inventory": app_inventory,
            "startup_entries": startup_data,
            "files": files_data,
        }

        # --- Vendor & Local Inspectors ---
        tagged_candidates: List[Tuple[str, CleanupCandidate]] = []

        if include_vendor_probes:
            runner = probe_runner or run_readonly_probe
            vendor_tasks: Sequence[Tuple[str, Callable[[], List[CleanupCandidate]]]] = (
                (
                    "homebrew",
                    lambda: _call_with_supported_kwargs(
                        inspect_homebrew,
                        home_dir=home_dir,
                        probe_runner=runner,
                        precomputed_sizes=shared_precomputed,
                    ),
                ),
                (
                    "npm",
                    lambda: _call_with_supported_kwargs(
                        inspect_npm,
                        home_dir=home_dir,
                        probe_runner=runner,
                        precomputed_sizes=shared_precomputed,
                    ),
                ),
                (
                    "pip",
                    lambda: _call_with_supported_kwargs(
                        inspect_pip,
                        home_dir=home_dir,
                        probe_runner=runner,
                        precomputed_sizes=shared_precomputed,
                    ),
                ),
                (
                    "docker",
                    lambda: _call_with_supported_kwargs(
                        inspect_docker,
                        probe_runner=runner,
                    ),
                ),
            )

            if max_workers > 1:
                vendor_results: Dict[str, Tuple[List[CleanupCandidate], Dict[str, Any]]] = {}
                with ThreadPoolExecutor(max_workers=min(max_workers, 4)) as pool:
                    future_map = {
                        name: pool.submit(_measure_stage_concurrent, "vendor_probes", fn)
                        for name, fn in vendor_tasks
                    }
                    for name, _ in vendor_tasks:
                        vendor_results[name] = future_map[name].result()

                for name, _ in vendor_tasks:
                    cands, metrics = vendor_results[name]
                    stages[name] = metrics
                    tagged_candidates.extend(("vendor", cand) for cand in cands)
            else:
                for name, fn in vendor_tasks:
                    cands, stages[name] = _measure_stage("vendor_probes", fn)
                    tagged_candidates.extend(("vendor", cand) for cand in cands)
        else:
            for name in ("homebrew", "npm", "pip", "docker"):
                stages[name] = _skipped_stage_metrics("vendor_probes")

        if include_local_inspections:
            backup_cands, stages["device_backups"] = _measure_stage(
                "local_inspections",
                lambda: inspect_device_backups(home_dir=home_dir),
            )
            tagged_candidates.extend(("local_inspection", cand) for cand in backup_cands)

            run_orphaned_app_support = mode == "deep" or _has_app_support_precomputed_sizes(
                shared_precomputed or {}, home_dir=home_dir
            )
            if run_orphaned_app_support:
                orphan_cands, stages["orphaned_app_support"] = _measure_stage(
                    "local_inspections",
                    lambda: _call_with_supported_kwargs(
                        inspect_orphaned_app_support,
                        snapshot=snapshot,
                        home_dir=home_dir,
                        precomputed_sizes=shared_precomputed,
                    ),
                )
                tagged_candidates.extend(("local_inspection", cand) for cand in orphan_cands)
            else:
                stages["orphaned_app_support"] = _skipped_stage_metrics("local_inspections")
        else:
            stages["device_backups"] = _skipped_stage_metrics("local_inspections")
            stages["orphaned_app_support"] = _skipped_stage_metrics("local_inspections")

        # --- Analysis ---
        perf_findings, stages["performance"] = _measure_stage(
            "analysis", lambda: analyze_performance(snapshot)
        )
        sec_findings, stages["security"] = _measure_stage(
            "analysis", lambda: analyze_security(snapshot)
        )
        classified_cands, stages["classify"] = _measure_stage(
            "analysis", lambda: classify_snapshot(snapshot, home_dir=home_dir)
        )
        tagged_candidates.extend(("snapshot", cand) for cand in classified_cands)

        def _dedup_and_enrich() -> List[CleanupCandidate]:
            merged = _merge_and_deduplicate_candidates(
                tagged_candidates, home_dir=home_dir
            )
            return enrich_candidates_with_recipes(merged)

        enriched_cands, stages["recipe_enrichment"] = _measure_stage(
            "analysis", _dedup_and_enrich
        )

        ranked, stages["scoring"] = _measure_stage(
            "analysis",
            lambda: score_and_rank_candidates(enriched_cands, snapshot=snapshot),
        )

        planned_actions, stages["planning"] = _measure_stage(
            "analysis",
            lambda: plan_actions(
                ranked["actionable"], disk_context=ranked.get("disk_context")
            ),
        )
    finally:
        if profiler is not None:
            profiler.disable()
        if not was_tracing:
            tracemalloc.stop()

    total_wall_seconds = max(0.0, time.perf_counter() - total_t0)
    ru_total_after = resource.getrusage(resource.RUSAGE_SELF)
    total_user_cpu = max(0.0, ru_total_after.ru_utime - ru_total_before.ru_utime)
    total_sys_cpu = max(0.0, ru_total_after.ru_stime - ru_total_before.ru_stime)
    total_cpu_seconds = total_user_cpu + total_sys_cpu
    peak_rss_bytes = _rusage_maxrss_bytes(ru_total_after)

    # Populate % of total wall time and compute overall traced memory peak.
    denom = total_wall_seconds if total_wall_seconds > 0 else 1.0
    overall_peak_traced = 0
    leaf_entries: List[Dict[str, Any]] = []

    for stage_name, info in stages.items():
        info["pct_of_total"] = round((info["wall_seconds"] / denom) * 100.0, 2)
        overall_peak_traced = max(overall_peak_traced, int(info["peak_traced_bytes"]))
        if "sub_stages" in info:
            for sub_name, sub_info in info["sub_stages"].items():
                sub_info["pct_of_total"] = round(
                    (sub_info["wall_seconds"] / denom) * 100.0, 2
                )
                overall_peak_traced = max(
                    overall_peak_traced, int(sub_info["peak_traced_bytes"])
                )
                if not sub_info.get("skipped"):
                    leaf_entries.append(
                        {
                            "stage": f"{stage_name}.{sub_name}",
                            "group": sub_info["group"],
                            "wall_seconds": sub_info["wall_seconds"],
                            "pct_of_total": sub_info["pct_of_total"],
                            "cpu_seconds": sub_info["cpu_seconds"],
                            "peak_traced_bytes": sub_info["peak_traced_bytes"],
                        }
                    )
        elif not info.get("skipped"):
            leaf_entries.append(
                {
                    "stage": stage_name,
                    "group": info["group"],
                    "wall_seconds": info["wall_seconds"],
                    "pct_of_total": info["pct_of_total"],
                    "cpu_seconds": info["cpu_seconds"],
                    "peak_traced_bytes": info["peak_traced_bytes"],
                }
            )

    bottlenecks = sorted(
        leaf_entries, key=lambda item: item["wall_seconds"], reverse=True
    )
    cprofile_top = _extract_cprofile_top(profiler, limit=15) if profiler is not None else None

    return {
        "timestamp": timestamp,
        "platform": sys.platform,
        "read_only": True,
        "mode": mode,
        "max_workers": int(max_workers),
        "use_cache": bool(use_cache),
        "options": {
            "mode": mode,
            "max_workers": int(max_workers),
            "use_cache": bool(use_cache),
            "include_vendor_probes": bool(include_vendor_probes),
            "include_local_inspections": bool(include_local_inspections),
            "enable_cprofile": bool(enable_cprofile),
            "home_dir": home_dir,
        },
        "total_wall_seconds": round(total_wall_seconds, 6),
        "total_cpu_seconds": round(total_cpu_seconds, 6),
        "total_user_cpu_seconds": round(total_user_cpu, 6),
        "total_sys_cpu_seconds": round(total_sys_cpu, 6),
        "peak_traced_bytes": int(overall_peak_traced),
        "peak_rss_bytes": int(peak_rss_bytes),
        "stages": stages,
        "bottlenecks": bottlenecks,
        "counts": {
            "processes": len(processes_data),
            "applications": len(software_data),
            "startup_entries": len(startup_data),
            "performance_findings": len(perf_findings),
            "security_findings": len(sec_findings),
            "candidates_total": len(ranked["all_scored"]),
            "actionable": len(ranked["actionable"]),
            "review": len(ranked["review"]),
            "planned_actions": len(planned_actions),
        },
        "cprofile_top": cprofile_top,
    }


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    fval = float(value)
    return fval if math.isfinite(fval) else default


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    fval = float(value)
    return int(round(fval)) if math.isfinite(fval) else default


def _percent_change(before: float, after: float) -> Optional[float]:
    if before > 0.0:
        return round(((after - before) / before) * 100.0, 2)
    if after == 0.0:
        return 0.0
    return None


def _speedup_factor(before: float, after: float) -> Optional[float]:
    if before > 0.0 and after > 0.0:
        return round(before / after, 4)
    if before == 0.0 and after == 0.0:
        return 1.0
    return None


def _extract_run_config(run: Dict[str, Any]) -> Dict[str, Any]:
    opts = run.get("options") if isinstance(run.get("options"), dict) else {}
    mode = run.get("mode") if run.get("mode") is not None else opts.get("mode", "deep")
    max_workers = (
        run.get("max_workers")
        if run.get("max_workers") is not None
        else opts.get("max_workers")
    )
    use_cache = (
        run.get("use_cache")
        if run.get("use_cache") is not None
        else opts.get("use_cache")
    )
    return {
        "mode": mode,
        "max_workers": max_workers,
        "use_cache": use_cache,
    }


def _compare_stage_entry(
    base_stage: Optional[Dict[str, Any]],
    curr_stage: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    base = base_stage if isinstance(base_stage, dict) else {}
    curr = curr_stage if isinstance(curr_stage, dict) else {}

    base_wall = _safe_float(base.get("wall_seconds", 0.0))
    curr_wall = _safe_float(curr.get("wall_seconds", 0.0))
    base_cpu = _safe_float(base.get("cpu_seconds", 0.0))
    curr_cpu = _safe_float(curr.get("cpu_seconds", 0.0))
    base_traced = _safe_int(base.get("peak_traced_bytes", 0))
    curr_traced = _safe_int(curr.get("peak_traced_bytes", 0))

    entry: Dict[str, Any] = {
        "baseline_wall_seconds": round(base_wall, 6),
        "current_wall_seconds": round(curr_wall, 6),
        "delta_wall_seconds": round(curr_wall - base_wall, 6),
        "wall_percent_change": _percent_change(base_wall, curr_wall),
        "speedup_factor": _speedup_factor(base_wall, curr_wall),
        "baseline_cpu_seconds": round(base_cpu, 6),
        "current_cpu_seconds": round(curr_cpu, 6),
        "delta_cpu_seconds": round(curr_cpu - base_cpu, 6),
        "baseline_peak_traced_bytes": base_traced,
        "current_peak_traced_bytes": curr_traced,
        "delta_peak_traced_bytes": curr_traced - base_traced,
        "baseline_skipped": bool(base.get("skipped", base_stage is None)),
        "current_skipped": bool(curr.get("skipped", curr_stage is None)),
    }

    base_subs = base.get("sub_stages") if isinstance(base.get("sub_stages"), dict) else {}
    curr_subs = curr.get("sub_stages") if isinstance(curr.get("sub_stages"), dict) else {}
    if base_subs or curr_subs:
        ordered_sub_keys = list(dict.fromkeys([*base_subs.keys(), *curr_subs.keys()]))
        entry["sub_stages"] = {
            sub_key: _compare_stage_entry(base_subs.get(sub_key), curr_subs.get(sub_key))
            for sub_key in ordered_sub_keys
        }

    return entry


def compare_performance_runs(
    baseline: Dict[str, Any],
    current: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Compare a baseline benchmark_scan() payload against a current run.

    Computes total wall-time delta (seconds, percent_change, speedup_factor),
    CPU delta, peak memory deltas (traced heap and RSS), and per-stage
    before/after deltas (including files sub-stages).
    """
    if not isinstance(baseline, dict) or not isinstance(current, dict):
        raise ValueError("Both baseline and current benchmark runs must be dicts")

    base_wall = _safe_float(baseline.get("total_wall_seconds", 0.0))
    curr_wall = _safe_float(current.get("total_wall_seconds", 0.0))
    wall_delta = round(curr_wall - base_wall, 6)

    base_cpu = _safe_float(baseline.get("total_cpu_seconds", 0.0))
    curr_cpu = _safe_float(current.get("total_cpu_seconds", 0.0))
    cpu_delta = round(curr_cpu - base_cpu, 6)

    base_traced = _safe_int(baseline.get("peak_traced_bytes", 0))
    curr_traced = _safe_int(current.get("peak_traced_bytes", 0))

    base_rss = _safe_int(baseline.get("peak_rss_bytes", 0))
    curr_rss = _safe_int(current.get("peak_rss_bytes", 0))

    base_stages = baseline.get("stages") if isinstance(baseline.get("stages"), dict) else {}
    curr_stages = current.get("stages") if isinstance(current.get("stages"), dict) else {}
    ordered_stage_keys = list(dict.fromkeys([*base_stages.keys(), *curr_stages.keys()]))
    stage_deltas = {
        stage_name: _compare_stage_entry(
            base_stages.get(stage_name),
            curr_stages.get(stage_name),
        )
        for stage_name in ordered_stage_keys
    }

    return {
        "baseline_timestamp": baseline.get("timestamp"),
        "current_timestamp": current.get("timestamp"),
        "baseline_config": _extract_run_config(baseline),
        "current_config": _extract_run_config(current),
        "wall_time": {
            "baseline_seconds": round(base_wall, 6),
            "current_seconds": round(curr_wall, 6),
            "seconds": wall_delta,
            "delta_seconds": wall_delta,
            "percent_change": _percent_change(base_wall, curr_wall),
            "speedup_factor": _speedup_factor(base_wall, curr_wall),
        },
        "cpu_time": {
            "baseline_seconds": round(base_cpu, 6),
            "current_seconds": round(curr_cpu, 6),
            "seconds": cpu_delta,
            "delta_seconds": cpu_delta,
            "percent_change": _percent_change(base_cpu, curr_cpu),
            "speedup_factor": _speedup_factor(base_cpu, curr_cpu),
        },
        "peak_memory": {
            "traced_bytes": {
                "baseline_bytes": base_traced,
                "current_bytes": curr_traced,
                "delta_bytes": curr_traced - base_traced,
                "percent_change": _percent_change(float(base_traced), float(curr_traced)),
            },
            "rss_bytes": {
                "baseline_bytes": base_rss,
                "current_bytes": curr_rss,
                "delta_bytes": curr_rss - base_rss,
                "percent_change": _percent_change(float(base_rss), float(curr_rss)),
            },
        },
        "stages": stage_deltas,
    }


def _format_signed_seconds(delta: float) -> str:
    sign = "+" if delta > 0 else ""
    return f"{sign}{delta:.4f}"


def _format_pct(pct: Optional[float]) -> str:
    if pct is None:
        return "n/a"
    sign = "+" if pct > 0 else ""
    return f"{sign}{pct:.1f}%"


def _format_speedup(speedup: Optional[float]) -> str:
    if speedup is None:
        return "n/a"
    return f"{speedup:.2f}x"


def _format_signed_bytes(delta: int) -> str:
    prefix = "+" if delta > 0 else ""
    return f"{prefix}{_format_bytes_compact(delta)}"


def format_comparison_report(comparison: Dict[str, Any]) -> str:
    """Format a compare_performance_runs() dictionary into a human-readable report."""
    lines: List[str] = []
    width = 92
    lines.append("=" * width)
    lines.append(" SCAN PERFORMANCE COMPARISON REPORT (READ-ONLY)")
    lines.append("=" * width)

    base_cfg = comparison.get("baseline_config") or {}
    curr_cfg = comparison.get("current_config") or {}
    lines.append(
        f"  Baseline Config:   mode={base_cfg.get('mode', 'unknown')}, "
        f"workers={base_cfg.get('max_workers', 'unknown')}, "
        f"cache={base_cfg.get('use_cache', 'unknown')}"
    )
    lines.append(
        f"  Current Config:    mode={curr_cfg.get('mode', 'unknown')}, "
        f"workers={curr_cfg.get('max_workers', 'unknown')}, "
        f"cache={curr_cfg.get('use_cache', 'unknown')}"
    )

    wall = comparison.get("wall_time") or {}
    cpu = comparison.get("cpu_time") or {}
    mem = comparison.get("peak_memory") or {}
    traced = mem.get("traced_bytes") or {}
    rss = mem.get("rss_bytes") or {}

    lines.append(
        f"  Total Wall Time:   {_safe_float(wall.get('baseline_seconds')):.4f} s -> "
        f"{_safe_float(wall.get('current_seconds')):.4f} s  "
        f"(delta: {_format_signed_seconds(_safe_float(wall.get('seconds')))} s, "
        f"{_format_pct(wall.get('percent_change'))}, "
        f"speedup: {_format_speedup(wall.get('speedup_factor'))})"
    )
    lines.append(
        f"  Total CPU Time:    {_safe_float(cpu.get('baseline_seconds')):.4f} s -> "
        f"{_safe_float(cpu.get('current_seconds')):.4f} s  "
        f"(delta: {_format_signed_seconds(_safe_float(cpu.get('seconds')))} s, "
        f"{_format_pct(cpu.get('percent_change'))})"
    )
    lines.append(
        f"  Peak Traced Heap:  {_format_bytes_compact(_safe_int(traced.get('baseline_bytes')))} -> "
        f"{_format_bytes_compact(_safe_int(traced.get('current_bytes')))}  "
        f"(delta: {_format_signed_bytes(_safe_int(traced.get('delta_bytes')))}, "
        f"{_format_pct(traced.get('percent_change'))})"
    )
    lines.append(
        f"  Peak Process RSS:  {_format_bytes_compact(_safe_int(rss.get('baseline_bytes')))} -> "
        f"{_format_bytes_compact(_safe_int(rss.get('current_bytes')))}  "
        f"(delta: {_format_signed_bytes(_safe_int(rss.get('delta_bytes')))}, "
        f"{_format_pct(rss.get('percent_change'))})"
    )

    stages = comparison.get("stages") or {}
    if stages:
        lines.append("")
        lines.append(
            f"  {'STAGE':<30} {'BEFORE (s)':>11} {'AFTER (s)':>11} "
            f"{'DELTA (s)':>11} {'CHANGE':>10} {'SPEEDUP':>9}"
        )
        lines.append("  " + "-" * (width - 4))
        for stage_name, info in stages.items():
            lines.append(
                f"  {stage_name:<30} "
                f"{_safe_float(info.get('baseline_wall_seconds')):>11.4f} "
                f"{_safe_float(info.get('current_wall_seconds')):>11.4f} "
                f"{_format_signed_seconds(_safe_float(info.get('delta_wall_seconds'))):>11} "
                f"{_format_pct(info.get('wall_percent_change')):>10} "
                f"{_format_speedup(info.get('speedup_factor')):>9}"
            )
            sub_stages = info.get("sub_stages")
            if isinstance(sub_stages, dict):
                sub_items = list(sub_stages.items())
                for idx, (sub_name, sub_info) in enumerate(sub_items):
                    branch = "└─" if idx == len(sub_items) - 1 else "├─"
                    label = f"  {branch} {sub_name}"
                    lines.append(
                        f"  {label:<30} "
                        f"{_safe_float(sub_info.get('baseline_wall_seconds')):>11.4f} "
                        f"{_safe_float(sub_info.get('current_wall_seconds')):>11.4f} "
                        f"{_format_signed_seconds(_safe_float(sub_info.get('delta_wall_seconds'))):>11} "
                        f"{_format_pct(sub_info.get('wall_percent_change')):>10} "
                        f"{_format_speedup(sub_info.get('speedup_factor')):>9}"
                    )

    lines.append("=" * width)
    return "\n".join(lines)


def format_performance_report(result: Dict[str, Any]) -> str:
    """Format a benchmark_scan() result into an aligned, human-readable table."""
    lines: List[str] = []
    width = 86
    lines.append("=" * width)
    lines.append(" SCAN PERFORMANCE BENCHMARK REPORT (READ-ONLY)")
    lines.append("=" * width)
    cfg = _extract_run_config(result)
    if cfg["max_workers"] is not None or cfg["use_cache"] is not None:
        cache_str = "on" if cfg["use_cache"] else "off"
        lines.append(
            f"  Scan Config:       mode={cfg['mode']}, "
            f"workers={cfg['max_workers']}, cache={cache_str}"
        )
    lines.append(
        f"  Total Wall Time:   {result.get('total_wall_seconds', 0.0):.4f} s"
    )
    lines.append(
        f"  Total CPU Time:    {result.get('total_cpu_seconds', 0.0):.4f} s "
        f"(user: {result.get('total_user_cpu_seconds', 0.0):.4f} s, "
        f"sys: {result.get('total_sys_cpu_seconds', 0.0):.4f} s)"
    )
    lines.append(
        f"  Peak Traced Heap:  {_format_bytes_compact(int(result.get('peak_traced_bytes', 0)))}"
    )
    lines.append(
        f"  Peak Process RSS:  {_format_bytes_compact(int(result.get('peak_rss_bytes', 0)))}"
    )
    lines.append("")
    lines.append(
        f"  {'STAGE':<30} {'WALL (s)':>10} {'% TOTAL':>9} {'CPU (s)':>10} {'PEAK HEAP':>12}  {'STATUS'}"
    )
    lines.append("  " + "-" * (width - 4))

    stages = result.get("stages", {})
    for name, info in stages.items():
        status = "skipped" if info.get("skipped") else "ok"
        lines.append(
            f"  {name:<30} {info.get('wall_seconds', 0.0):>10.4f} "
            f"{info.get('pct_of_total', 0.0):>8.1f}% "
            f"{info.get('cpu_seconds', 0.0):>10.4f} "
            f"{_format_bytes_compact(int(info.get('peak_traced_bytes', 0))):>12}  {status}"
        )
        sub_stages = info.get("sub_stages")
        if isinstance(sub_stages, dict):
            sub_items = list(sub_stages.items())
            for idx, (sub_name, sub_info) in enumerate(sub_items):
                branch = "└─" if idx == len(sub_items) - 1 else "├─"
                label = f"  {branch} {sub_name}"
                sub_status = "skipped" if sub_info.get("skipped") else "ok"
                lines.append(
                    f"  {label:<30} {sub_info.get('wall_seconds', 0.0):>10.4f} "
                    f"{sub_info.get('pct_of_total', 0.0):>8.1f}% "
                    f"{sub_info.get('cpu_seconds', 0.0):>10.4f} "
                    f"{_format_bytes_compact(int(sub_info.get('peak_traced_bytes', 0))):>12}  {sub_status}"
                )

    bottlenecks = result.get("bottlenecks") or []
    if bottlenecks:
        lines.append("")
        lines.append("  TOP BOTTLENECKS:")
        for idx, item in enumerate(bottlenecks[:5], 1):
            lines.append(
                f"    {idx}. {item['stage']:<28} "
                f"{item['wall_seconds']:.4f} s ({item['pct_of_total']:.1f}%)"
            )

    cprofile_top = result.get("cprofile_top")
    if isinstance(cprofile_top, list) and cprofile_top:
        lines.append("")
        lines.append("  CPROFILE TOP 15 CUMULATIVE HOTSPOTS:")
        lines.append(
            f"  {'CUMTIME (s)':>11} {'TOTTIME (s)':>11} {'NCALLS':>9}  {'FUNCTION'}"
        )
        lines.append("  " + "-" * (width - 4))
        for entry in cprofile_top:
            lines.append(
                f"  {entry['cumtime_seconds']:>11.4f} "
                f"{entry['tottime_seconds']:>11.4f} "
                f"{entry['ncalls']:>9}  {entry['function']}"
            )

    lines.append("=" * width)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only stage-by-stage scan performance benchmark."
    )
    parser.add_argument(
        "--mode",
        choices=("quick", "deep"),
        default="deep",
        help="Scan mode to benchmark: 'quick' (fast scan) or 'deep' (default full scan)",
    )
    parser.add_argument(
        "--workers",
        metavar="N",
        type=int,
        default=4,
        help="Bounded worker count for concurrent stages (integer >= 1, default: 4; 1 = single-threaded)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable selective app metadata caching (use_cache=False)",
    )
    parser.add_argument(
        "--compare",
        metavar="BASELINE_JSON",
        type=str,
        default=None,
        help="Compare this benchmark run against a saved baseline JSON report",
    )
    parser.add_argument(
        "--no-vendor-probes",
        action="store_true",
        help="Skip read-only vendor probes (brew, npm, pip, docker)",
    )
    parser.add_argument(
        "--profile",
        action="store_true",
        help="Enable cProfile and include top 15 cumulative hotspots",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print benchmark results as JSON",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default=None,
        help="Write benchmark results as JSON to the specified file path",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.workers < 1:
        msg = "--workers must be an integer >= 1."
        if args.json:
            print(json.dumps({"success": False, "error": msg}, indent=2))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 1

    baseline_data: Optional[Dict[str, Any]] = None
    if args.compare:
        try:
            with open(args.compare, "r", encoding="utf-8") as fp:
                loaded = json.load(fp)
            if not isinstance(loaded, dict):
                raise ValueError("Baseline JSON must be an object.")
            baseline_data = loaded
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            msg = f"Failed to load baseline JSON '{args.compare}': {exc}"
            if args.json:
                print(json.dumps({"success": False, "error": msg}, indent=2))
            else:
                print(f"Error: {msg}", file=sys.stderr)
            return 1

    bench_kwargs: Dict[str, Any] = {
        "include_vendor_probes": not args.no_vendor_probes,
        "enable_cprofile": bool(args.profile),
    }
    if args.mode != "deep":
        bench_kwargs["mode"] = args.mode
    if args.workers != 4:
        bench_kwargs["max_workers"] = args.workers
    if args.no_cache:
        bench_kwargs["use_cache"] = False

    result = benchmark_scan(**bench_kwargs)

    comparison: Optional[Dict[str, Any]] = None
    if baseline_data is not None:
        comparison = compare_performance_runs(baseline_data, result)

    output_payload: Dict[str, Any] = result
    if comparison is not None:
        output_payload = dict(result)
        output_payload["comparison"] = comparison

    if args.output:
        parent = os.path.dirname(os.path.abspath(args.output))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fp:
            json.dump(output_payload, fp, indent=2, default=str)
        print(f"Benchmark report saved to: {args.output}", file=sys.stderr)

    if args.json:
        print(json.dumps(output_payload, indent=2, default=str))
    else:
        print(format_performance_report(result))
        if comparison is not None:
            print()
            print(format_comparison_report(comparison))

    return 0


if __name__ == "__main__":
    sys.exit(main())
