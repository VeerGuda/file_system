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
import cProfile
import datetime
import json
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
from Analysis.cleanup import _merge_and_deduplicate_candidates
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
    val = float(max(0, num_bytes))
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):.2f} GB"
    if val >= 1024 ** 2:
        return f"{val / (1024 ** 2):.2f} MB"
    if val >= 1024:
        return f"{val / 1024:.1f} KB"
    return f"{int(val)} B"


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


def _measure_stage(group: str, fn: Callable[[], T]) -> Tuple[T, Dict[str, Any]]:
    """Run a single read-only stage and capture wall time, CPU time, and memory."""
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
) -> Dict[str, Any]:
    """
    Execute and measure every stage of the strictly read-only scan, vendor/local
    inspection, analysis, scoring, and action-planning pipeline.
    """
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()

    profiler: Optional[cProfile.Profile] = cProfile.Profile() if enable_cprofile else None
    stages: Dict[str, Dict[str, Any]] = {}

    ru_total_before = resource.getrusage(resource.RUSAGE_SELF)
    total_t0 = time.perf_counter()

    try:
        if profiler is not None:
            profiler.enable()

        # --- Collectors ---
        system_data, stages["system_stats"] = _measure_stage("collectors", get_system_stats)

        def _collect_processes() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            procs = get_processes()
            grouped = group_by_application(procs)
            return procs, grouped

        (processes_data, grouped_apps), stages["processes"] = _measure_stage(
            "collectors", _collect_processes
        )

        def _collect_startup() -> List[Dict[str, Any]]:
            items = get_startup_items()
            match_startup_to_processes(items, processes_data)
            return items

        startup_data, stages["startup"] = _measure_stage("collectors", _collect_startup)

        software_data, stages["software"] = _measure_stage("collectors", get_installed_software)

        # Files collector broken down by sub-stage
        files_sub_stages: Dict[str, Dict[str, Any]] = {}
        (cache_bytes, cache_entries), files_sub_stages["user_caches"] = _measure_stage(
            "collectors.files", scan_user_caches
        )
        downloads_data, files_sub_stages["downloads"] = _measure_stage(
            "collectors.files", scan_downloads_junk
        )
        (dev_bytes, dev_entries), files_sub_stages["developer_caches"] = _measure_stage(
            "collectors.files", scan_developer_caches
        )
        (log_bytes, log_entries), files_sub_stages["system_logs"] = _measure_stage(
            "collectors.files", scan_system_logs
        )
        (trash_bytes, trash_entries), files_sub_stages["trash"] = _measure_stage(
            "collectors.files", scan_trash
        )
        large_files, files_sub_stages["large_files"] = _measure_stage(
            "collectors.files", scan_large_files
        )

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

        stages["files"] = {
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
            brew_cands, stages["homebrew"] = _measure_stage(
                "vendor_probes",
                lambda: inspect_homebrew(home_dir=home_dir, probe_runner=runner),
            )
            npm_cands, stages["npm"] = _measure_stage(
                "vendor_probes",
                lambda: inspect_npm(home_dir=home_dir, probe_runner=runner),
            )
            pip_cands, stages["pip"] = _measure_stage(
                "vendor_probes",
                lambda: inspect_pip(home_dir=home_dir, probe_runner=runner),
            )
            docker_cands, stages["docker"] = _measure_stage(
                "vendor_probes",
                lambda: inspect_docker(probe_runner=runner),
            )
            for cands in (brew_cands, npm_cands, pip_cands, docker_cands):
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

            orphan_cands, stages["orphaned_app_support"] = _measure_stage(
                "local_inspections",
                lambda: inspect_orphaned_app_support(snapshot, home_dir=home_dir),
            )
            tagged_candidates.extend(("local_inspection", cand) for cand in orphan_cands)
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
        "options": {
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


def format_performance_report(result: Dict[str, Any]) -> str:
    """Format a benchmark_scan() result into an aligned, human-readable table."""
    lines: List[str] = []
    width = 86
    lines.append("=" * width)
    lines.append(" SCAN PERFORMANCE BENCHMARK REPORT (READ-ONLY)")
    lines.append("=" * width)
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

    result = benchmark_scan(
        include_vendor_probes=not args.no_vendor_probes,
        enable_cprofile=bool(args.profile),
    )

    if args.output:
        parent = os.path.dirname(os.path.abspath(args.output))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fp:
            json.dump(result, fp, indent=2, default=str)
        print(f"Benchmark report saved to: {args.output}", file=sys.stderr)

    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(format_performance_report(result))

    return 0


if __name__ == "__main__":
    sys.exit(main())
