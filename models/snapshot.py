"""
models/snapshot.py

Unified System Snapshot model.
Collects data once across all 5 system collectors and cross-references
processes, software, and startup entries into an integrated machine state.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import inspect
import json
import os
import sys
from typing import Any, Callable, Dict, Optional

from collectors import get_platform_collector
from System_Inspector.system_stats import get_system_stats
from System_Inspector.processes import get_processes, group_by_application
from System_Inspector.startup import get_startup_items
from System_Inspector.software import get_installed_software
from System_Inspector.files import get_file_cleanup_snapshot

_ORIG_GET_INSTALLED_SOFTWARE = get_installed_software
_ORIG_GET_FILE_CLEANUP_SNAPSHOT = get_file_cleanup_snapshot


def match_startup_to_processes(startup_entries, processes):
    """
    Cross-references startup entries with live running processes.
    Enriches startup items with matching PIDs and running status.
    """
    # Create lookup map of running command basenames and full paths to PIDs
    cmd_to_pids = {}
    for p in processes:
        cmd = p.get("command", "")
        pid = p.get("pid")
        basename = os.path.basename(cmd.replace("\\", "/"))

        if cmd not in cmd_to_pids:
            cmd_to_pids[cmd] = []
        cmd_to_pids[cmd].append(pid)

        if basename not in cmd_to_pids:
            cmd_to_pids[basename] = []
        cmd_to_pids[basename].append(pid)

    for entry in startup_entries:
        matching_pids = []
        exec_path = entry.get("executable")

        if exec_path:
            # Check full executable path
            if exec_path in cmd_to_pids:
                matching_pids.extend(cmd_to_pids[exec_path])
            # Check executable basename
            exec_base = os.path.basename(exec_path.replace("\\", "/"))
            if exec_base in cmd_to_pids:
                matching_pids.extend(cmd_to_pids[exec_base])

        # If already matched via launchctl list, include it
        if entry.get("pid") and entry["pid"] not in matching_pids:
            matching_pids.append(entry["pid"])

        unique_pids = sorted(list(set(matching_pids)))
        entry["matching_pids"] = unique_pids
        entry["running"] = len(unique_pids) > 0


def build_application_inventory(installed_apps, grouped_running_apps, startup_entries):
    """
    Merges installed apps, running apps, and startup entries into a unified
    application inventory to answer:
    'Is this app installed? Is it running? Does it start automatically? How much CPU/RAM/Disk does it use?'
    """
    inventory = {}

    # 1. Index installed applications
    for app in installed_apps:
        name = app.get("name") or ""
        app_path = app.get("path", "")
        folder_name = os.path.basename(app_path.replace("\\", "/")).replace(".app", "") if app_path else name

        entry = {
            "name": folder_name if folder_name else name,
            "display_name": name,
            "bundle_id": app.get("bundle_id"),
            "version": app.get("version"),
            "path": app_path,
            "installed": True,
            "running": False,
            "startup": False,
            "cpu_percent": 0.0,
            "mem_percent": 0.0,
            "process_count": 0,
            "app_size_bytes": app.get("app_size_bytes", 0),
            "data_size_bytes": sum(p.get("size_mb", 0) for p in app.get("associated_paths", [])) * (1024 ** 2),
            "total_size_mb": app.get("total_size_mb", 0.0),
            "architecture": app.get("architecture", "Unknown"),
            "developer": app.get("developer", "Unknown"),
            "last_used": app.get("last_used", "Unknown"),
            "type": app.get("type", "user_app"),
            "startup_labels": [],
            "matching_pids": []
        }

        # Index under both keys for flexible matching
        inventory[name.lower()] = entry
        if folder_name and folder_name.lower() != name.lower():
            inventory[folder_name.lower()] = entry

    # 2. Merge running applications
    for gapp in grouped_running_apps:
        name = gapp.get("name")
        key = name.lower()
        if key not in inventory:
            # Running process not in /Applications (e.g. system daemon, CLI tool)
            inventory[key] = {
                "name": name,
                "bundle_id": None,
                "version": None,
                "path": gapp.get("command"),
                "installed": False,
                "running": True,
                "startup": False,
                "cpu_percent": round(gapp.get("cpu", 0.0), 2),
                "mem_percent": round(gapp.get("mem", 0.0), 2),
                "process_count": gapp.get("count", 1),
                "app_size_bytes": 0,
                "data_size_bytes": 0,
                "total_size_mb": 0.0,
                "architecture": "Unknown",
                "developer": "Unknown",
                "last_used": "Running",
                "type": gapp.get("type", "other"),
                "startup_labels": [],
                "matching_pids": []
            }
        else:
            inventory[key]["running"] = True
            inventory[key]["cpu_percent"] = round(gapp.get("cpu", 0.0), 2)
            inventory[key]["mem_percent"] = round(gapp.get("mem", 0.0), 2)
            inventory[key]["process_count"] = gapp.get("count", 1)

    # 3. Merge startup entries
    for sentry in startup_entries:
        label = sentry.get("label", "")
        exec_path = sentry.get("executable") or ""

        matched = False
        seen_item_ids = set()
        # Deduplicate by object identity because installed apps may be indexed under two keys
        for item in inventory.values():
            item_id = id(item)
            if item_id in seen_item_ids:
                continue
            seen_item_ids.add(item_id)

            app_name = (item.get("name") or "").lower()
            if (app_name and app_name in label.lower()) or (item["path"] and item["path"] in exec_path):
                item["startup"] = True
                if label not in item["startup_labels"]:
                    item["startup_labels"].append(label)
                if sentry.get("matching_pids"):
                    existing_pids = set(item["matching_pids"])
                    for pid in sentry["matching_pids"]:
                        if pid not in existing_pids:
                            item["matching_pids"].append(pid)
                            existing_pids.add(pid)
                matched = True

        if not matched:
            # Standalone background daemon
            key = label.lower()
            inventory[key] = {
                "name": label,
                "bundle_id": label,
                "version": None,
                "path": exec_path,
                "installed": True,
                "running": sentry.get("is_running", False),
                "startup": True,
                "cpu_percent": round(sentry.get("cpu", 0.0), 2),
                "mem_percent": round(sentry.get("mem", 0.0), 2),
                "process_count": 1 if sentry.get("is_running") else 0,
                "app_size_bytes": 0,
                "data_size_bytes": 0,
                "total_size_mb": 0.0,
                "architecture": "Unknown",
                "developer": sentry.get("developer", "Unknown"),
                "last_used": "Unknown",
                "type": sentry.get("type", "daemon"),
                "startup_labels": [label],
                "matching_pids": list(dict.fromkeys(sentry.get("matching_pids", [])))
            }

    # Deduplicate objects
    unique_inventory = []
    seen_ids = set()
    for item in inventory.values():
        item_id = id(item)
        if item_id not in seen_ids:
            seen_ids.add(item_id)
            unique_inventory.append(item)

    return unique_inventory


def _accepts_kwarg(func: Callable[..., Any], kwarg_name: str) -> bool:
    """Return True if func explicitly accepts kwarg_name (safe for 0-arg test stubs)."""
    try:
        sig = inspect.signature(func)
    except (ValueError, TypeError):
        return False
    param = sig.parameters.get(kwarg_name)
    if param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    ):
        return True
    return False


def _call_collector(func: Callable[..., Any], **candidate_kwargs: Any) -> Any:
    """Invoke a collector passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(func)
    except (ValueError, TypeError):
        return func()

    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return func(**candidate_kwargs)

    accepted = {}
    for name, value in candidate_kwargs.items():
        param = sig.parameters.get(name)
        if param is not None and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            accepted[name] = value
    return func(**accepted)


def _get_batch_dir_sizes_du() -> Optional[Callable[..., Any]]:
    try:
        from System_Inspector.cache import batch_dir_sizes_du
        return batch_dir_sizes_du
    except Exception:
        return None


def _is_valid_size_entry(raw_path: Any, raw_size: Any) -> bool:
    return (
        isinstance(raw_path, str)
        and bool(raw_path)
        and isinstance(raw_size, int)
        and not isinstance(raw_size, bool)
        and raw_size >= 0
    )


def _populate_batch_dir_sizes_result(
    batch_fn: Callable[..., Any],
    directory: str,
    max_workers: int = 1,
) -> Dict[str, int]:
    populated: Dict[str, int] = {}
    if not directory or not os.path.isdir(directory):
        return populated
    try:
        if _accepts_kwarg(batch_fn, "max_workers"):
            result = batch_fn(directory, max_workers=max_workers)
        else:
            result = batch_fn(directory)
    except Exception:
        return populated

    if isinstance(result, dict):
        for raw_path, raw_size in result.items():
            if _is_valid_size_entry(raw_path, raw_size):
                populated[os.path.normpath(raw_path)] = raw_size
    return populated


def _harvest_files_dir_sizes(files_data: Any, dir_sizes: Dict[str, int]) -> None:
    if not isinstance(files_data, dict):
        return

    existing_map = files_data.get("_dir_sizes")
    if isinstance(existing_map, dict):
        for raw_path, raw_size in existing_map.items():
            if _is_valid_size_entry(raw_path, raw_size):
                dir_sizes[os.path.normpath(raw_path)] = raw_size

    for section in ("caches", "developer_caches"):
        entries = files_data.get(section)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw_path = entry.get("path")
            raw_size = entry.get("size_bytes")
            if _is_valid_size_entry(raw_path, raw_size):
                dir_sizes[os.path.normpath(raw_path)] = raw_size


def _notify_progress(
    progress_callback: Optional[Callable[[str], Any]],
    stage_label: str,
) -> None:
    if progress_callback is not None:
        progress_callback(stage_label)


def _group_windows_processes(processes_data: Any) -> list:
    try:
        from collectors.windows.processes import (
            group_by_application as win_group_by_application,
        )
        return win_group_by_application(processes_data)
    except Exception:
        return group_by_application(processes_data)


def _build_windows_snapshot(
    *,
    timestamp: str,
    scan_dirs: Any,
    mode: str,
    use_cache: bool,
    max_workers: int,
    effective_workers: int,
    home_dir: Any,
    progress_callback: Optional[Callable[[str], Any]],
    sys_cpu_samples: int,
    sys_include_io: bool,
) -> Dict[str, Any]:
    collector = get_platform_collector("windows")

    tasks: Dict[str, Callable[[], Any]] = {
        "system_stats": lambda: _call_collector(
            collector.get_system_stats,
            cpu_samples=sys_cpu_samples,
            include_io=sys_include_io,
        ),
        "processes": lambda: _call_collector(collector.get_processes),
        "startup": lambda: _call_collector(
            collector.get_startup_items,
            use_cache=use_cache,
            max_workers=max_workers,
            home_dir=home_dir,
        ),
        "files": lambda: _call_collector(
            collector.get_file_cleanup_snapshot,
            mode=mode,
            use_cache=use_cache,
            home_dir=home_dir,
            max_workers=effective_workers,
        ),
        "software": lambda: _call_collector(
            collector.get_installed_software,
            scan_dirs=scan_dirs,
            mode=mode,
            use_cache=use_cache,
            home_dir=home_dir,
            max_workers=max_workers,
        ),
    }

    if hasattr(collector, "get_services"):
        tasks["services"] = lambda: _call_collector(collector.get_services)
    if hasattr(collector, "get_defender_detections"):
        tasks["defender_detections"] = lambda: _call_collector(
            collector.get_defender_detections
        )
    if hasattr(collector, "get_event_log_summary"):
        tasks["event_logs"] = lambda: _call_collector(collector.get_event_log_summary)
    elif hasattr(collector, "get_event_logs"):
        tasks["event_logs"] = lambda: _call_collector(collector.get_event_logs)

    collected: Dict[str, Any] = {}
    if max_workers > 1:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_stage = {
                executor.submit(fn): stage for stage, fn in tasks.items()
            }
            for future in as_completed(future_to_stage):
                stage = future_to_stage[future]
                collected[stage] = future.result()
                _notify_progress(progress_callback, stage)
    else:
        for stage, fn in tasks.items():
            collected[stage] = fn()
            _notify_progress(progress_callback, stage)

    system_data = collected.get("system_stats") or {}
    raw_processes = collected.get("processes")
    if isinstance(raw_processes, dict):
        processes_data = raw_processes.get("processes", [])
        grouped_apps = raw_processes.get("applications")
    else:
        processes_data = raw_processes if isinstance(raw_processes, list) else []
        grouped_apps = None

    raw_startup = collected.get("startup")
    if isinstance(raw_startup, dict):
        startup_data = raw_startup.get("startup_entries", raw_startup.get("items", []))
    else:
        startup_data = raw_startup if isinstance(raw_startup, list) else []

    raw_software = collected.get("software")
    software_data = raw_software if isinstance(raw_software, list) else []

    raw_files = collected.get("files")
    files_data = raw_files if isinstance(raw_files, dict) else {}

    services_data = collected.get("services")
    if services_data is None:
        services_data = {}
    defender_detections = collected.get("defender_detections")
    if not isinstance(defender_detections, list):
        defender_detections = []
    event_logs = collected.get("event_logs")
    if event_logs is None:
        event_logs = {}

    if grouped_apps is None:
        grouped_apps = _group_windows_processes(processes_data)

    match_startup_to_processes(startup_data, processes_data)
    app_inventory = build_application_inventory(software_data, grouped_apps, startup_data)

    return {
        "platform": "windows",
        "timestamp": timestamp,
        "system": system_data,
        "processes": processes_data,
        "grouped_apps": grouped_apps,
        "applications": software_data,
        "application_inventory": app_inventory,
        "startup_entries": startup_data,
        "files": files_data,
        "services": services_data,
        "defender_detections": defender_detections,
        "event_logs": event_logs,
    }


def build_snapshot(
    scan_dirs=None,
    mode="deep",
    use_cache=True,
    max_workers=4,
    home_dir=None,
    progress_callback=None,
    platform_name: Optional[str] = None,
):
    """
    Executes all read-only system collectors and builds a unified machine snapshot.
    Supports 'quick' and 'deep' modes, bounded concurrency when max_workers > 1,
    shared directory-size caching across files/software, and stage progress callbacks.
    """
    if mode not in ("quick", "deep"):
        raise ValueError(f"Invalid snapshot mode: {mode!r}. Expected 'quick' or 'deep'.")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int):
        raise ValueError("max_workers must be an integer")

    effective_platform = (
        ("windows" if sys.platform == "win32" else "macos")
        if platform_name is None
        else str(platform_name).strip()
    ).lower()
    timestamp = datetime.datetime.now().isoformat()
    effective_workers = max(1, max_workers)
    sys_cpu_samples = 2 if mode == "quick" else 3
    sys_include_io = mode != "quick"

    if effective_platform in ("windows", "win32"):
        return _build_windows_snapshot(
            timestamp=timestamp,
            scan_dirs=scan_dirs,
            mode=mode,
            use_cache=use_cache,
            max_workers=max_workers,
            effective_workers=effective_workers,
            home_dir=home_dir,
            progress_callback=progress_callback,
            sys_cpu_samples=sys_cpu_samples,
            sys_include_io=sys_include_io,
        )

    if effective_platform not in ("macos", "darwin"):
        raise NotImplementedError(f"Unsupported platform: {effective_platform!r}")

    dir_sizes: Dict[str, int] = {}
    using_real_fs_collectors = (
        get_file_cleanup_snapshot is _ORIG_GET_FILE_CLEANUP_SNAPSHOT
        or get_installed_software is _ORIG_GET_INSTALLED_SOFTWARE
    )

    if mode == "deep" and using_real_fs_collectors:
        effective_home = (
            os.path.expanduser(home_dir)
            if home_dir is not None
            else os.path.expanduser("~")
        )
        pre_roots = [
            os.path.join(effective_home, "Library", "Application Support"),
            os.path.join(effective_home, "Library", "Caches"),
        ]
        existing_roots = [root for root in pre_roots if os.path.isdir(root)]
        batch_fn = _get_batch_dir_sizes_du() if existing_roots else None
        if batch_fn is not None:
            if max_workers > 1 and len(existing_roots) > 1:
                with ThreadPoolExecutor(max_workers=min(max_workers, len(existing_roots))) as pool:
                    for root_result in pool.map(
                        lambda r: _populate_batch_dir_sizes_result(
                            batch_fn, r, max_workers=effective_workers
                        ),
                        existing_roots,
                    ):
                        dir_sizes.update(root_result)
            else:
                for root in existing_roots:
                    dir_sizes.update(
                        _populate_batch_dir_sizes_result(
                            batch_fn, root, max_workers=effective_workers
                        )
                    )

    if max_workers > 1:
        # Give concurrent collectors isolated copies of pre-populated dir_sizes to avoid dict races
        files_dir_sizes = dict(dir_sizes)
        software_dir_sizes = dict(dir_sizes)

        tasks = {
            "system_stats": lambda: _call_collector(
                get_system_stats,
                cpu_samples=sys_cpu_samples,
                include_io=sys_include_io,
            ),
            "processes": lambda: _call_collector(get_processes),
            "startup": lambda: _call_collector(
                get_startup_items,
                use_cache=use_cache,
                max_workers=max_workers,
                home_dir=home_dir,
            ),
            "files": lambda: _call_collector(
                get_file_cleanup_snapshot,
                mode=mode,
                use_cache=use_cache,
                home_dir=home_dir,
                size_cache=files_dir_sizes,
                max_workers=effective_workers,
            ),
            "software": lambda: _call_collector(
                get_installed_software,
                scan_dirs=scan_dirs,
                mode=mode,
                use_cache=use_cache,
                home_dir=home_dir,
                size_cache=software_dir_sizes,
                max_workers=max_workers,
            ),
        }

        collected: Dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_stage = {
                executor.submit(fn): stage for stage, fn in tasks.items()
            }
            for future in as_completed(future_to_stage):
                stage = future_to_stage[future]
                collected[stage] = future.result()
                _notify_progress(progress_callback, stage)

        system_data = collected["system_stats"]
        processes_data = collected["processes"]
        startup_data = collected["startup"]
        files_data = collected["files"]
        software_data = collected["software"]

        dir_sizes.update(files_dir_sizes)
        dir_sizes.update(software_dir_sizes)
    else:
        system_data = _call_collector(
            get_system_stats,
            cpu_samples=sys_cpu_samples,
            include_io=sys_include_io,
        )
        _notify_progress(progress_callback, "system_stats")

        processes_data = _call_collector(get_processes)
        _notify_progress(progress_callback, "processes")

        startup_data = _call_collector(
            get_startup_items,
            use_cache=use_cache,
            max_workers=max_workers,
            home_dir=home_dir,
        )
        _notify_progress(progress_callback, "startup")

        files_data = _call_collector(
            get_file_cleanup_snapshot,
            mode=mode,
            use_cache=use_cache,
            home_dir=home_dir,
            size_cache=dir_sizes,
            max_workers=effective_workers,
        )
        _harvest_files_dir_sizes(files_data, dir_sizes)
        _notify_progress(progress_callback, "files")

        software_data = _call_collector(
            get_installed_software,
            scan_dirs=scan_dirs,
            mode=mode,
            use_cache=use_cache,
            home_dir=home_dir,
            size_cache=dir_sizes,
            max_workers=max_workers,
        )
        _notify_progress(progress_callback, "software")

    if isinstance(files_data, dict):
        _harvest_files_dir_sizes(files_data, dir_sizes)
        if dir_sizes and (using_real_fs_collectors or "_dir_sizes" in files_data):
            files_data["_dir_sizes"] = dict(dir_sizes)

    grouped_apps = group_by_application(processes_data)
    match_startup_to_processes(startup_data, processes_data)
    app_inventory = build_application_inventory(software_data, grouped_apps, startup_data)

    snapshot = {
        "timestamp": timestamp,
        "system": system_data,
        "processes": processes_data,
        "grouped_apps": grouped_apps,
        "applications": software_data,
        "application_inventory": app_inventory,
        "startup_entries": startup_data,
        "files": files_data
    }

    return snapshot


def save_snapshot_json(snapshot, file_path):
    """Saves the snapshot dictionary to a JSON file."""
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, default=str)


def load_snapshot_json(file_path):
    """Loads a previously saved snapshot dictionary from JSON."""
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)
