"""
models/telemetry_store.py

Strictly local, privacy-preserving SQLite telemetry and maintenance history
store (`~/.file_cleanup/telemetry.db`).

Stores ONLY aggregate system metrics, application names/bundle IDs, and
maintenance action categories — never personal document paths or file contents.
Refuses symlinked directories/files, enforces restrictive POSIX permissions
(0o700 / 0o600), uses parameterized SQL exclusively, and never fabricates
missing metrics or trends.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import math
import os
import sqlite3
import sys
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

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

SCHEMA_VERSION = 1
DEFAULT_TELEMETRY_DB_PATH: str = _normalize_path(
    os.path.join(os.path.expanduser("~"), ".file_cleanup", "telemetry.db")
)

CACHE_GROWTH_THRESHOLD_BYTES = 10 * 1024 * 1024  # 10 MiB
MEMORY_GROWTH_THRESHOLD_PERCENT = 2.0
_MAX_TREND_APPS = 10

_SAFE_MACOS_TEMP_ROOTS: Tuple[str, ...] = (
    "/private/var/folders",
    "/var/folders",
    "/private/tmp",
    "/tmp",
)

_SQLITE_SIDECAR_SUFFIXES: Tuple[str, ...] = ("-wal", "-shm", "-journal")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _to_finite_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(round(value)) if math.isfinite(value) else None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_optional_str(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _safe_chmod(path: str, mode: int) -> None:
    """Apply POSIX file permissions where supported (no-op on Windows)."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _resolve_db_path(db_path: Optional[str] = None) -> Tuple[str, bool]:
    """Return `(normalized_path, was_explicit)` for the telemetry DB path."""
    if db_path is None:
        raw = DEFAULT_TELEMETRY_DB_PATH
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ValueError("DEFAULT_TELEMETRY_DB_PATH must be a non-empty string")
        home_logical, _ = _resolve_home_roots(None)
        expanded = _expand_user_path(raw, home_logical)
        if not os.path.isabs(expanded):
            expanded = os.path.abspath(expanded)
        return _normalize_path(expanded), False

    if not isinstance(db_path, str) or not db_path.strip() or "\x00" in db_path:
        raise ValueError("db_path must be a non-empty string without null bytes")
    if _has_raw_parent_traversal(db_path):
        raise ValueError("db_path must not contain parent directory traversal ('..')")

    home_logical, _ = _resolve_home_roots(None)
    expanded = _expand_user_path(db_path, home_logical)
    if not os.path.isabs(expanded):
        expanded = os.path.abspath(expanded)
    return _normalize_path(expanded), True


def _walk_existing_components_no_symlinks(root_resolved: str, rel_path: str) -> None:
    parts = [part for part in rel_path.replace("\\", "/").split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise ValueError(f"Invalid relative telemetry DB path: '{rel_path}'")

    current = root_resolved
    for part in parts[:-1]:
        current = os.path.join(current, part)
        if not os.path.lexists(current):
            return
        if os.path.islink(current):
            raise ValueError(f"Telemetry DB path component must not be a symbolic link: '{current}'")
        if not os.path.isdir(current):
            raise ValueError(f"Telemetry DB parent component is not a directory: '{current}'")

    leaf = os.path.join(current, parts[-1])
    if os.path.islink(leaf):
        raise ValueError(f"Telemetry DB file path must not be a symbolic link: '{leaf}'")
    if os.path.isdir(leaf):
        raise ValueError(f"Telemetry DB file path must not be a directory: '{leaf}'")


def _is_safe_explicit_macos_temp_path(path: str, home_resolved: str) -> bool:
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


def _validate_db_path_safety(path: str, path_was_explicit: bool) -> None:
    """
    Strictly read-only safety validation for the SQLite telemetry DB path.

    Refuses symlinks at the DB file, SQLite sidecar files (-wal/-shm/-journal),
    immediate parent directory, or any component under home/temp roots, as well
    as protected system locations.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ValueError("Invalid telemetry DB path")
    if _has_raw_parent_traversal(path):
        raise ValueError("Telemetry DB path must not contain parent directory traversal ('..')")

    if os.path.islink(path):
        raise ValueError(f"Telemetry DB file path must not be a symbolic link: '{path}'")
    if os.path.isdir(path):
        raise ValueError(f"Telemetry DB file path must not be a directory: '{path}'")

    for suffix in _SQLITE_SIDECAR_SUFFIXES:
        sidecar = path + suffix
        if os.path.islink(sidecar):
            raise ValueError(f"Telemetry DB sidecar must not be a symbolic link: '{sidecar}'")
        if os.path.isdir(sidecar):
            raise ValueError(f"Telemetry DB sidecar must not be a directory: '{sidecar}'")

    parent = os.path.dirname(path) or "/"
    if os.path.islink(parent):
        raise ValueError(f"Telemetry DB parent directory must not be a symbolic link: '{parent}'")
    if os.path.lexists(parent) and not os.path.isdir(parent):
        raise ValueError(f"Telemetry DB parent path exists and is not a directory: '{parent}'")

    home_logical, home_resolved = _resolve_home_roots(None)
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
            # Explicit DEFAULT_TELEMETRY_DB_PATH override (e.g. monkeypatched in tests)
            # may point outside home; validate as explicit path below.
            is_under_home = False

    if is_under_home:
        _walk_existing_components_no_symlinks(home_resolved, rel_path)
        try:
            canonical_logical = _canonicalize_parent(path)
            resolved_path = _safe_realpath(path)
        except OSError as exc:
            raise ValueError(f"Unable to resolve telemetry DB path safely: {exc}") from exc

        if not _is_strict_descendant(
            canonical_logical, home_resolved, case_insensitive=True
        ) or not _is_strict_descendant(resolved_path, home_resolved, case_insensitive=True):
            raise ValueError(f"Telemetry DB path resolves outside home directory: '{path}'")

        is_protected, prot_reason = check_path_protection(path)
        if is_protected:
            raise ValueError(prot_reason or f"Telemetry DB path is protected: '{path}'")
        return

    is_protected, prot_reason = check_path_protection(path)
    if is_protected and not _is_safe_explicit_macos_temp_path(path, home_resolved):
        raise ValueError(prot_reason or f"Telemetry DB path is protected: '{path}'")


def _ensure_parent_dir(path: str, path_was_explicit: bool) -> None:
    """Create parent directory with 0o700 (POSIX) while rejecting symlinks."""
    parent = os.path.dirname(path) or "."
    if os.path.lexists(parent):
        if os.path.islink(parent):
            raise ValueError(f"Telemetry DB parent directory must not be a symbolic link: '{parent}'")
        if not os.path.isdir(parent):
            raise ValueError(f"Telemetry DB parent path is not a directory: '{parent}'")
        if not path_was_explicit:
            _safe_chmod(parent, 0o700)
        return

    os.makedirs(parent, mode=0o700, exist_ok=True)
    _safe_chmod(parent, 0o700)


@contextlib.contextmanager
def _open_connection(path: str, *, read_only: bool = False) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with required PRAGMAs and guaranteed close."""
    conn = sqlite3.connect(path, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        if not read_only:
            conn.execute("PRAGMA journal_mode=WAL")
        yield conn
    finally:
        conn.close()


def _apply_db_permissions(path: str) -> None:
    if os.path.exists(path) and not os.path.islink(path):
        _safe_chmod(path, 0o600)
    for suffix in _SQLITE_SIDECAR_SUFFIXES:
        sidecar = path + suffix
        if os.path.exists(sidecar) and not os.path.islink(sidecar):
            _safe_chmod(sidecar, 0o600)


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT OR IGNORE INTO schema_meta (key, value) VALUES (?, ?)",
        ("schema_version", str(SCHEMA_VERSION)),
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT NOT NULL,
            platform TEXT NOT NULL,
            scan_mode TEXT NOT NULL,
            cpu_avg_percent REAL,
            mem_used_percent REAL,
            mem_pressure TEXT,
            swap_used_mb REAL,
            disk_used_percent REAL,
            disk_free_bytes INTEGER,
            disk_total_bytes INTEGER,
            uptime_seconds REAL,
            process_count INTEGER,
            startup_count INTEGER,
            installed_app_count INTEGER,
            actionable_bytes INTEGER,
            review_bytes INTEGER,
            confirmed_problems_count INTEGER
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
            app_name TEXT NOT NULL,
            bundle_id TEXT,
            total_footprint_bytes INTEGER,
            cache_bytes INTEGER,
            cpu_percent REAL,
            memory_percent REAL,
            running INTEGER NOT NULL DEFAULT 0,
            startup_enabled INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_app_metrics_snapshot_id
        ON app_metrics(snapshot_id)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS maintenance_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT NOT NULL,
            session_id TEXT,
            action_id TEXT,
            action_type TEXT NOT NULL,
            target_category TEXT,
            success INTEGER NOT NULL,
            reversible INTEGER NOT NULL,
            estimated_reclaim_bytes INTEGER,
            actual_recovered_bytes INTEGER,
            disk_free_before INTEGER,
            disk_free_after INTEGER
        )
        """
    )


def init_db(db_path: Optional[str] = None) -> str:
    """
    Initialize the local SQLite telemetry database and return its path.

    Rejects symlinked parent directories or DB files, sets restrictive POSIX
    permissions (0o700 dir / 0o600 DB), enables WAL/FK/busy_timeout PRAGMAs,
    and initializes schema v1.
    """
    resolved_path, explicit = _resolve_db_path(db_path)
    _validate_db_path_safety(resolved_path, path_was_explicit=explicit)
    _ensure_parent_dir(resolved_path, path_was_explicit=explicit)
    _validate_db_path_safety(resolved_path, path_was_explicit=explicit)

    try:
        with _open_connection(resolved_path, read_only=False) as conn:
            _create_schema(conn)
            conn.commit()
    except sqlite3.DatabaseError as exc:
        raise ValueError(
            f"Telemetry database is corrupt or unreadable at '{resolved_path}': {exc}"
        ) from exc

    _apply_db_permissions(resolved_path)
    return resolved_path


def _detect_snapshot_platform(snapshot: Dict[str, Any]) -> str:
    explicit = _to_optional_str(snapshot.get("platform"))
    if explicit:
        return explicit.lower()

    system = snapshot.get("system")
    if isinstance(system, dict):
        os_info = system.get("os_info")
        if isinstance(os_info, dict):
            os_name = _to_optional_str(os_info.get("os_name"))
            if os_name:
                low = os_name.lower()
                if "win" in low:
                    return "windows"
                if "mac" in low or "darwin" in low:
                    return "macos"
                return low

    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("win"):
        return "windows"
    return sys.platform


def _extract_uptime_seconds(uptime: Any) -> Optional[float]:
    if not isinstance(uptime, dict):
        return None
    for key in ("total_seconds", "uptime_seconds", "seconds"):
        val = _to_finite_float(uptime.get(key))
        if val is not None:
            return val

    days = _to_finite_float(uptime.get("days"))
    hours = _to_finite_float(uptime.get("hours"))
    minutes = _to_finite_float(uptime.get("minutes"))
    if days is None and hours is None and minutes is None:
        return None
    return float((days or 0.0) * 86400.0 + (hours or 0.0) * 3600.0 + (minutes or 0.0) * 60.0)


def _sum_candidate_bytes(items: Any) -> Optional[int]:
    if not isinstance(items, list):
        return None
    total = 0
    for item in items:
        if isinstance(item, dict):
            raw = item.get("estimated_reclaim_bytes")
        else:
            raw = getattr(item, "estimated_reclaim_bytes", None)
        val = _to_int(raw)
        if val is not None and val > 0:
            total += val
    return total


def _extract_cleanup_totals(
    cleanup_report: Optional[Dict[str, Any]],
) -> Tuple[Optional[int], Optional[int]]:
    if not isinstance(cleanup_report, dict):
        return None, None

    summary = cleanup_report.get("summary")
    summary_dict = summary if isinstance(summary, dict) else {}

    actionable_bytes = _to_int(summary_dict.get("actionable_reclaim_bytes"))
    if actionable_bytes is None:
        actionable_bytes = _to_int(cleanup_report.get("actionable_bytes"))
    if actionable_bytes is None:
        actionable_bytes = _to_int(cleanup_report.get("actionable_reclaim_bytes"))
    if actionable_bytes is None and isinstance(cleanup_report.get("actionable"), list):
        actionable_bytes = _sum_candidate_bytes(cleanup_report.get("actionable"))

    review_bytes = _to_int(summary_dict.get("review_reclaim_bytes"))
    if review_bytes is None:
        review_bytes = _to_int(cleanup_report.get("review_bytes"))
    if review_bytes is None:
        review_bytes = _to_int(cleanup_report.get("review_reclaim_bytes"))
    if review_bytes is None and isinstance(cleanup_report.get("review"), list):
        review_bytes = _sum_candidate_bytes(cleanup_report.get("review"))

    return actionable_bytes, review_bytes


def _count_confirmed_problems(perf_findings: Optional[Sequence[Any]]) -> Optional[int]:
    if perf_findings is None or not isinstance(perf_findings, (list, tuple)):
        return None
    count = 0
    for item in perf_findings:
        if isinstance(item, dict):
            ftype = item.get("finding_type")
        else:
            ftype = getattr(item, "finding_type", None)
        if ftype == "confirmed_problem":
            count += 1
    return count


def _as_mapping(item: Any) -> Optional[Dict[str, Any]]:
    if isinstance(item, dict):
        return item
    if hasattr(item, "to_dict") and callable(item.to_dict):
        res = item.to_dict()
        if isinstance(res, dict):
            return res
    if hasattr(item, "__dict__"):
        return dict(vars(item))
    return None


def _extract_app_metric_row(item: Any) -> Optional[Tuple[Any, ...]]:
    data = _as_mapping(item)
    if not data:
        return None

    app_name = (
        _to_optional_str(data.get("app_name"))
        or _to_optional_str(data.get("name"))
        or _to_optional_str(data.get("display_name"))
    )
    if not app_name:
        return None

    bundle_id = _to_optional_str(data.get("bundle_id"))

    total_footprint_bytes = _to_int(data.get("total_footprint_bytes"))
    if total_footprint_bytes is None:
        total_footprint_bytes = _to_int(data.get("total_bytes"))
    if total_footprint_bytes is None:
        app_sz = _to_int(data.get("app_size_bytes"))
        data_sz = _to_int(data.get("data_size_bytes"))
        if app_sz is not None or data_sz is not None:
            total_footprint_bytes = (app_sz or 0) + (data_sz or 0)
    if total_footprint_bytes is None:
        total_mb = _to_finite_float(data.get("total_size_mb"))
        if total_mb is not None:
            total_footprint_bytes = int(round(total_mb * (1024 ** 2)))

    cache_bytes = _to_int(data.get("cache_bytes"))
    if cache_bytes is None:
        cache_bytes = _to_int(data.get("cache_size_bytes"))
    if cache_bytes is None:
        cache_mb = _to_finite_float(data.get("cache_size_mb"))
        if cache_mb is not None:
            cache_bytes = int(round(cache_mb * (1024 ** 2)))
    if cache_bytes is None and isinstance(data.get("associated_paths"), list):
        cache_sum = 0
        found_cache = False
        for assoc in data["associated_paths"]:
            if not isinstance(assoc, dict):
                continue
            atype = str(
                assoc.get("role") or assoc.get("type") or assoc.get("category") or ""
            ).lower()
            if "cache" in atype:
                sz_b = _to_int(assoc.get("size_bytes"))
                if sz_b is None:
                    sz_mb = _to_finite_float(assoc.get("size_mb"))
                    if sz_mb is not None:
                        sz_b = int(round(sz_mb * (1024 ** 2)))
                if sz_b is not None:
                    cache_sum += max(0, sz_b)
                    found_cache = True
        if found_cache:
            cache_bytes = cache_sum

    cpu_percent = _to_finite_float(data.get("cpu_percent"))
    if cpu_percent is None:
        cpu_percent = _to_finite_float(data.get("cpu"))

    memory_percent = _to_finite_float(data.get("memory_percent"))
    if memory_percent is None:
        memory_percent = _to_finite_float(data.get("mem_percent"))
    if memory_percent is None:
        memory_percent = _to_finite_float(data.get("mem"))

    running = 1 if bool(data.get("running", False)) else 0
    if "startup_enabled" in data:
        startup_enabled = 1 if bool(data.get("startup_enabled")) else 0
    else:
        startup_enabled = 1 if bool(data.get("startup", False)) else 0

    return (
        app_name,
        bundle_id,
        total_footprint_bytes,
        cache_bytes,
        cpu_percent,
        memory_percent,
        running,
        startup_enabled,
    )


def record_snapshot(
    snapshot: Dict[str, Any],
    cleanup_report: Optional[Dict[str, Any]] = None,
    perf_findings: Optional[List[Dict[str, Any]]] = None,
    app_profiles: Optional[List[Any]] = None,
    scan_mode: str = "deep",
    db_path: Optional[str] = None,
) -> int:
    """
    Record aggregate system metrics and per-app telemetry from a scan snapshot.
    Missing metrics are stored as SQL NULL (never fabricated). Returns snapshot ID.
    """
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be a dict")

    resolved_path = init_db(db_path=db_path)

    recorded_at = _to_optional_str(snapshot.get("timestamp")) or _utc_now_iso()
    platform_name = _detect_snapshot_platform(snapshot)
    mode_str = _to_optional_str(scan_mode) or "deep"

    system = snapshot.get("system") if isinstance(snapshot.get("system"), dict) else {}
    cpu_sampling = system.get("cpu_sampling") if isinstance(system.get("cpu_sampling"), dict) else {}
    memory = system.get("memory") if isinstance(system.get("memory"), dict) else {}
    disk = system.get("disk") if isinstance(system.get("disk"), dict) else {}

    cpu_avg_percent = _to_finite_float(cpu_sampling.get("avg_percent"))
    if cpu_avg_percent is None:
        cpu_avg_percent = _to_finite_float(system.get("cpu_percent"))

    mem_used_percent = _to_finite_float(memory.get("used_percent"))
    mem_pressure = _to_optional_str(memory.get("pressure_level"))
    swap_used_mb = _to_finite_float(memory.get("swap_used_mb"))

    disk_used_percent = _to_finite_float(disk.get("used_percent"))
    disk_free_bytes = _to_int(disk.get("free_bytes"))
    disk_total_bytes = _to_int(disk.get("total_bytes"))

    uptime_seconds = _extract_uptime_seconds(system.get("uptime"))

    processes = snapshot.get("processes")
    process_count = len(processes) if isinstance(processes, list) else None

    startup_entries = snapshot.get("startup_entries")
    startup_count = len(startup_entries) if isinstance(startup_entries, list) else None

    applications = snapshot.get("applications")
    app_inventory = snapshot.get("application_inventory")
    if isinstance(applications, list):
        installed_app_count: Optional[int] = len(applications)
    elif isinstance(app_inventory, list):
        if any(isinstance(a, dict) and "installed" in a for a in app_inventory):
            installed_app_count = sum(
                1 for a in app_inventory if isinstance(a, dict) and a.get("installed") is True
            )
        else:
            installed_app_count = len(app_inventory)
    else:
        installed_app_count = None

    actionable_bytes, review_bytes = _extract_cleanup_totals(cleanup_report)
    confirmed_problems_count = _count_confirmed_problems(perf_findings)

    # Determine source for per-app rows
    if app_profiles is not None:
        raw_apps: Sequence[Any] = app_profiles if isinstance(app_profiles, (list, tuple)) else []
    elif isinstance(app_inventory, list) and app_inventory:
        raw_apps = app_inventory
    elif isinstance(applications, list):
        raw_apps = applications
    else:
        raw_apps = []

    app_rows = []
    for entry in raw_apps:
        row = _extract_app_metric_row(entry)
        if row is not None:
            app_rows.append(row)

    try:
        with _open_connection(resolved_path, read_only=False) as conn:
            cursor = conn.execute(
                """
                INSERT INTO snapshots (
                    recorded_at, platform, scan_mode,
                    cpu_avg_percent, mem_used_percent, mem_pressure, swap_used_mb,
                    disk_used_percent, disk_free_bytes, disk_total_bytes,
                    uptime_seconds, process_count, startup_count, installed_app_count,
                    actionable_bytes, review_bytes, confirmed_problems_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recorded_at,
                    platform_name,
                    mode_str,
                    cpu_avg_percent,
                    mem_used_percent,
                    mem_pressure,
                    swap_used_mb,
                    disk_used_percent,
                    disk_free_bytes,
                    disk_total_bytes,
                    uptime_seconds,
                    process_count,
                    startup_count,
                    installed_app_count,
                    actionable_bytes,
                    review_bytes,
                    confirmed_problems_count,
                ),
            )
            snapshot_id = int(cursor.lastrowid)

            if app_rows:
                conn.executemany(
                    """
                    INSERT INTO app_metrics (
                        snapshot_id, app_name, bundle_id,
                        total_footprint_bytes, cache_bytes,
                        cpu_percent, memory_percent, running, startup_enabled
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [(snapshot_id, *row) for row in app_rows],
                )
            conn.commit()
    except sqlite3.DatabaseError as exc:
        raise ValueError(
            f"Failed to record snapshot into '{resolved_path}': {exc}"
        ) from exc

    _apply_db_permissions(resolved_path)
    return snapshot_id


def record_maintenance_event(
    result: Any,
    session_id: Optional[str] = None,
    target_category: Optional[str] = None,
    estimated_reclaim_bytes: Optional[int] = None,
    disk_free_before: Optional[int] = None,
    disk_free_after: Optional[int] = None,
    db_path: Optional[str] = None,
) -> int:
    """
    Record an executed maintenance action outcome without storing personal file
    paths. Accepts an ActionResult object or dict. Returns maintenance event ID.
    """
    data = _as_mapping(result)
    if not data:
        raise ValueError("result must be an ActionResult or dict")

    action_type = _to_optional_str(data.get("action_type"))
    if not action_type:
        raise ValueError("result must contain a non-empty 'action_type'")

    resolved_path = init_db(db_path=db_path)

    recorded_at = (
        _to_optional_str(data.get("recorded_at"))
        or _to_optional_str(data.get("timestamp"))
        or _utc_now_iso()
    )

    resolved_session_id = _to_optional_str(session_id)
    if resolved_session_id is None:
        resolved_session_id = _to_optional_str(data.get("session_id"))
    if resolved_session_id is None and isinstance(data.get("metadata"), dict):
        resolved_session_id = _to_optional_str(data["metadata"].get("session_id"))

    action_id = _to_optional_str(data.get("action_id"))

    resolved_category = _to_optional_str(target_category)
    if resolved_category is None:
        resolved_category = _to_optional_str(data.get("target_category")) or _to_optional_str(
            data.get("category")
        )

    success = 1 if bool(data.get("success", False)) else 0
    reversible = 1 if bool(data.get("reversible", True)) else 0

    est_bytes = _to_int(estimated_reclaim_bytes)
    if est_bytes is None:
        est_bytes = _to_int(data.get("estimated_reclaim_bytes"))

    actual_bytes = _to_int(data.get("actual_recovered_bytes"))
    free_before = _to_int(disk_free_before)
    free_after = _to_int(disk_free_after)

    try:
        with _open_connection(resolved_path, read_only=False) as conn:
            cursor = conn.execute(
                """
                INSERT INTO maintenance_events (
                    recorded_at, session_id, action_id, action_type,
                    target_category, success, reversible,
                    estimated_reclaim_bytes, actual_recovered_bytes,
                    disk_free_before, disk_free_after
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recorded_at,
                    resolved_session_id,
                    action_id,
                    action_type,
                    resolved_category,
                    success,
                    reversible,
                    est_bytes,
                    actual_bytes,
                    free_before,
                    free_after,
                ),
            )
            event_id = int(cursor.lastrowid)
            conn.commit()
    except sqlite3.DatabaseError as exc:
        raise ValueError(
            f"Failed to record maintenance event into '{resolved_path}': {exc}"
        ) from exc

    _apply_db_permissions(resolved_path)
    return event_id


def list_snapshots(limit: int = 30, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return stored snapshots ordered newest first (empty list if DB missing/unreadable)."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    if limit == 0:
        return []

    resolved_path, explicit = _resolve_db_path(db_path)
    _validate_db_path_safety(resolved_path, path_was_explicit=explicit)
    if not os.path.lexists(resolved_path):
        return []

    try:
        with _open_connection(resolved_path, read_only=True) as conn:
            rows = conn.execute(
                """
                SELECT
                    id, recorded_at, platform, scan_mode,
                    cpu_avg_percent, mem_used_percent, mem_pressure, swap_used_mb,
                    disk_used_percent, disk_free_bytes, disk_total_bytes,
                    uptime_seconds, process_count, startup_count, installed_app_count,
                    actionable_bytes, review_bytes, confirmed_problems_count
                FROM snapshots
                ORDER BY recorded_at DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]
    except (sqlite3.DatabaseError, OSError):
        return []


def list_maintenance_events(limit: int = 50, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return stored maintenance events ordered newest first."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    if limit == 0:
        return []

    resolved_path, explicit = _resolve_db_path(db_path)
    _validate_db_path_safety(resolved_path, path_was_explicit=explicit)
    if not os.path.lexists(resolved_path):
        return []

    try:
        with _open_connection(resolved_path, read_only=True) as conn:
            rows = conn.execute(
                """
                SELECT
                    id, recorded_at, session_id, action_id, action_type,
                    target_category, success, reversible,
                    estimated_reclaim_bytes, actual_recovered_bytes,
                    disk_free_before, disk_free_after
                FROM maintenance_events
                ORDER BY recorded_at DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            events: List[Dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                item["success"] = bool(item["success"])
                item["reversible"] = bool(item["reversible"])
                events.append(item)
            return events
    except (sqlite3.DatabaseError, OSError):
        return []


def _fetch_maintenance_summary(conn: sqlite3.Connection) -> Dict[str, int]:
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS event_count,
            COALESCE(SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END), 0) AS successful_count,
            COALESCE(
                SUM(CASE WHEN success = 1 AND actual_recovered_bytes IS NOT NULL
                    THEN actual_recovered_bytes ELSE 0 END),
                0
            ) AS total_actual_recovered_bytes
        FROM maintenance_events
        """
    ).fetchone()
    if row is None:
        return {
            "event_count": 0,
            "successful_count": 0,
            "total_actual_recovered_bytes": 0,
        }
    return {
        "event_count": int(row["event_count"]),
        "successful_count": int(row["successful_count"]),
        "total_actual_recovered_bytes": int(row["total_actual_recovered_bytes"]),
    }


def _index_app_metrics(rows: Sequence[sqlite3.Row]) -> Dict[str, Dict[str, Any]]:
    indexed: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        app_name = row["app_name"]
        bundle_id = row["bundle_id"]
        key = (bundle_id or app_name).strip().lower()
        if not key:
            continue

        existing = indexed.get(key)
        if existing is None:
            indexed[key] = {
                "app_name": app_name,
                "bundle_id": bundle_id,
                "total_footprint_bytes": row["total_footprint_bytes"],
                "cache_bytes": row["cache_bytes"],
                "cpu_percent": row["cpu_percent"],
                "memory_percent": row["memory_percent"],
                "running": bool(row["running"]),
                "startup_enabled": bool(row["startup_enabled"]),
            }
        else:
            # Merge duplicate rows for the same app within one snapshot conservatively.
            if row["cache_bytes"] is not None:
                existing["cache_bytes"] = max(existing["cache_bytes"] or 0, row["cache_bytes"])
            if row["memory_percent"] is not None:
                existing["memory_percent"] = max(
                    existing["memory_percent"] or 0.0, row["memory_percent"]
                )
            existing["running"] = existing["running"] or bool(row["running"])
            existing["startup_enabled"] = existing["startup_enabled"] or bool(row["startup_enabled"])
    return indexed


def _insufficient_trends_payload(
    snapshot_count: int,
    *,
    oldest_recorded_at: Optional[str] = None,
    latest_recorded_at: Optional[str] = None,
    maintenance_summary: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    return {
        "insufficient_data": True,
        "snapshot_count": snapshot_count,
        "message": "At least 2 recorded scans are required to compute trends.",
        "oldest_recorded_at": oldest_recorded_at,
        "latest_recorded_at": latest_recorded_at,
        "disk_free_delta_bytes": None,
        "disk_used_percent_delta": None,
        "avg_cpu_percent": None,
        "avg_mem_used_percent": None,
        "recurring_memory_pressure_count": 0,
        "growing_caches": [],
        "growing_memory_apps": [],
        "newly_installed_apps": [],
        "removed_apps": [],
        "new_startup_apps": [],
        "maintenance_summary": maintenance_summary
        or {
            "event_count": 0,
            "successful_count": 0,
            "total_actual_recovered_bytes": 0,
        },
    }


def compute_trends(window: int = 10, db_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Compute longitudinal system and application trends across the last `window`
    recorded snapshots. Never fabricates trends when fewer than 2 scans exist.
    """
    if isinstance(window, bool) or not isinstance(window, int) or window < 1:
        raise ValueError("window must be a positive integer")

    resolved_path, explicit = _resolve_db_path(db_path)
    _validate_db_path_safety(resolved_path, path_was_explicit=explicit)
    if not os.path.lexists(resolved_path):
        return _insufficient_trends_payload(0)

    try:
        with _open_connection(resolved_path, read_only=True) as conn:
            maintenance_summary = _fetch_maintenance_summary(conn)
            rows = conn.execute(
                """
                SELECT
                    id, recorded_at, platform, scan_mode,
                    cpu_avg_percent, mem_used_percent, mem_pressure, swap_used_mb,
                    disk_used_percent, disk_free_bytes, disk_total_bytes,
                    uptime_seconds, process_count, startup_count, installed_app_count,
                    actionable_bytes, review_bytes, confirmed_problems_count
                FROM snapshots
                ORDER BY recorded_at DESC, id DESC
                LIMIT ?
                """,
                (window,),
            ).fetchall()

            if len(rows) < 2:
                only = dict(rows[0]) if rows else None
                return _insufficient_trends_payload(
                    len(rows),
                    oldest_recorded_at=only["recorded_at"] if only else None,
                    latest_recorded_at=only["recorded_at"] if only else None,
                    maintenance_summary=maintenance_summary,
                )

            # Chronological order: oldest -> latest
            snapshots = [dict(r) for r in reversed(rows)]
            oldest = snapshots[0]
            latest = snapshots[-1]

            oldest_apps_rows = conn.execute(
                """
                SELECT app_name, bundle_id, total_footprint_bytes, cache_bytes,
                       cpu_percent, memory_percent, running, startup_enabled
                FROM app_metrics
                WHERE snapshot_id = ?
                """,
                (oldest["id"],),
            ).fetchall()
            latest_apps_rows = conn.execute(
                """
                SELECT app_name, bundle_id, total_footprint_bytes, cache_bytes,
                       cpu_percent, memory_percent, running, startup_enabled
                FROM app_metrics
                WHERE snapshot_id = ?
                """,
                (latest["id"],),
            ).fetchall()
    except (sqlite3.DatabaseError, OSError):
        return _insufficient_trends_payload(0)

    disk_free_delta_bytes = (
        latest["disk_free_bytes"] - oldest["disk_free_bytes"]
        if latest["disk_free_bytes"] is not None and oldest["disk_free_bytes"] is not None
        else None
    )
    disk_used_percent_delta = (
        round(latest["disk_used_percent"] - oldest["disk_used_percent"], 2)
        if latest["disk_used_percent"] is not None and oldest["disk_used_percent"] is not None
        else None
    )

    cpu_vals = [s["cpu_avg_percent"] for s in snapshots if s["cpu_avg_percent"] is not None]
    avg_cpu_percent = round(sum(cpu_vals) / len(cpu_vals), 2) if cpu_vals else None

    mem_vals = [s["mem_used_percent"] for s in snapshots if s["mem_used_percent"] is not None]
    avg_mem_used_percent = round(sum(mem_vals) / len(mem_vals), 2) if mem_vals else None

    recurring_memory_pressure_count = sum(
        1
        for s in snapshots
        if isinstance(s["mem_pressure"], str) and s["mem_pressure"].lower() in ("warn", "critical")
    )

    oldest_apps = _index_app_metrics(oldest_apps_rows)
    latest_apps = _index_app_metrics(latest_apps_rows)

    growing_caches: List[Dict[str, Any]] = []
    growing_memory_apps: List[Dict[str, Any]] = []
    new_startup_apps: List[str] = []

    for key, latest_app in latest_apps.items():
        oldest_app = oldest_apps.get(key)

        if oldest_app is not None:
            if (
                latest_app["cache_bytes"] is not None
                and oldest_app["cache_bytes"] is not None
            ):
                cache_delta = latest_app["cache_bytes"] - oldest_app["cache_bytes"]
                if cache_delta >= CACHE_GROWTH_THRESHOLD_BYTES:
                    growing_caches.append(
                        {
                            "app_name": latest_app["app_name"],
                            "bundle_id": latest_app["bundle_id"],
                            "oldest_cache_bytes": oldest_app["cache_bytes"],
                            "latest_cache_bytes": latest_app["cache_bytes"],
                            "delta_bytes": cache_delta,
                        }
                    )

            if (
                latest_app["memory_percent"] is not None
                and oldest_app["memory_percent"] is not None
            ):
                mem_delta = round(latest_app["memory_percent"] - oldest_app["memory_percent"], 2)
                if mem_delta >= MEMORY_GROWTH_THRESHOLD_PERCENT:
                    growing_memory_apps.append(
                        {
                            "app_name": latest_app["app_name"],
                            "bundle_id": latest_app["bundle_id"],
                            "oldest_memory_percent": oldest_app["memory_percent"],
                            "latest_memory_percent": latest_app["memory_percent"],
                            "delta_percent": mem_delta,
                        }
                    )

        if latest_app["startup_enabled"] and (
            oldest_app is None or not oldest_app["startup_enabled"]
        ):
            new_startup_apps.append(latest_app["app_name"])

    growing_caches.sort(key=lambda item: (-item["delta_bytes"], item["app_name"].lower()))
    growing_memory_apps.sort(key=lambda item: (-item["delta_percent"], item["app_name"].lower()))

    newly_installed_apps = sorted(
        latest_apps[k]["app_name"] for k in latest_apps if k not in oldest_apps
    )
    removed_apps = sorted(
        oldest_apps[k]["app_name"] for k in oldest_apps if k not in latest_apps
    )
    new_startup_apps.sort()

    return {
        "insufficient_data": False,
        "snapshot_count": len(snapshots),
        "oldest_recorded_at": oldest["recorded_at"],
        "latest_recorded_at": latest["recorded_at"],
        "disk_free_delta_bytes": disk_free_delta_bytes,
        "disk_used_percent_delta": disk_used_percent_delta,
        "avg_cpu_percent": avg_cpu_percent,
        "avg_mem_used_percent": avg_mem_used_percent,
        "recurring_memory_pressure_count": recurring_memory_pressure_count,
        "growing_caches": growing_caches[:_MAX_TREND_APPS],
        "growing_memory_apps": growing_memory_apps[:_MAX_TREND_APPS],
        "newly_installed_apps": newly_installed_apps,
        "removed_apps": removed_apps,
        "new_startup_apps": new_startup_apps,
        "maintenance_summary": maintenance_summary,
    }


def _delta_int(after: Optional[int], before: Optional[int]) -> Optional[int]:
    if after is None or before is None:
        return None
    return after - before


def _delta_float(after: Optional[float], before: Optional[float]) -> Optional[float]:
    if after is None or before is None:
        return None
    return round(after - before, 2)


def compare_before_after(
    before_snapshot_id: int,
    after_snapshot_id: int,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Compute exact metric deltas between two stored snapshots, or return None if
    either snapshot ID does not exist.
    """
    if (
        isinstance(before_snapshot_id, bool)
        or not isinstance(before_snapshot_id, int)
        or isinstance(after_snapshot_id, bool)
        or not isinstance(after_snapshot_id, int)
    ):
        return None

    resolved_path, explicit = _resolve_db_path(db_path)
    _validate_db_path_safety(resolved_path, path_was_explicit=explicit)
    if not os.path.lexists(resolved_path):
        return None

    try:
        with _open_connection(resolved_path, read_only=True) as conn:
            before_row = conn.execute(
                "SELECT * FROM snapshots WHERE id = ?",
                (before_snapshot_id,),
            ).fetchone()
            after_row = conn.execute(
                "SELECT * FROM snapshots WHERE id = ?",
                (after_snapshot_id,),
            ).fetchone()
    except (sqlite3.DatabaseError, OSError):
        return None

    if before_row is None or after_row is None:
        return None

    before = dict(before_row)
    after = dict(after_row)

    return {
        "before_snapshot_id": before["id"],
        "after_snapshot_id": after["id"],
        "before_recorded_at": before["recorded_at"],
        "after_recorded_at": after["recorded_at"],
        "disk_free_delta_bytes": _delta_int(after["disk_free_bytes"], before["disk_free_bytes"]),
        "disk_used_percent_delta": _delta_float(
            after["disk_used_percent"], before["disk_used_percent"]
        ),
        "cpu_avg_delta": _delta_float(after["cpu_avg_percent"], before["cpu_avg_percent"]),
        "mem_used_percent_delta": _delta_float(
            after["mem_used_percent"], before["mem_used_percent"]
        ),
        "swap_used_mb_delta": _delta_float(after["swap_used_mb"], before["swap_used_mb"]),
        "process_count_delta": _delta_int(after["process_count"], before["process_count"]),
        "startup_count_delta": _delta_int(after["startup_count"], before["startup_count"]),
        "confirmed_problems_delta": _delta_int(
            after["confirmed_problems_count"], before["confirmed_problems_count"]
        ),
    }
