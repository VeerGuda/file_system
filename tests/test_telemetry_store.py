"""
tests/test_telemetry_store.py

Strictly isolated unit tests for models/telemetry_store.py.
Every test uses tmp_path — never touches ~/.file_cleanup or real user files.
"""

from __future__ import annotations

import os
import sqlite3
import stat
import pytest

from Actions.models import ActionResult
from Analysis.app_manager import build_app_profiles
from models.telemetry_store import (
    SCHEMA_VERSION,
    compare_before_after,
    compute_trends,
    init_db,
    list_maintenance_events,
    list_snapshots,
    record_maintenance_event,
    record_snapshot,
)

MB = 1024 ** 2
GB = 1024 ** 3


def _make_snapshot(
    *,
    timestamp: str,
    platform: str = "macos",
    cpu_avg: float = 20.0,
    mem_used: float = 55.0,
    mem_pressure: str = "normal",
    swap_mb: float = 128.0,
    disk_used: float = 60.0,
    disk_free_bytes: int = 200 * GB,
    disk_total_bytes: int = 500 * GB,
    uptime_seconds: float = 86400.0,
    processes: list | None = None,
    startup_entries: list | None = None,
    applications: list | None = None,
) -> dict:
    return {
        "timestamp": timestamp,
        "platform": platform,
        "system": {
            "cpu_sampling": {"avg_percent": cpu_avg},
            "memory": {
                "used_percent": mem_used,
                "pressure_level": mem_pressure,
                "swap_used_mb": swap_mb,
            },
            "disk": {
                "used_percent": disk_used,
                "free_bytes": disk_free_bytes,
                "total_bytes": disk_total_bytes,
            },
            "uptime": {"total_seconds": uptime_seconds},
        },
        "processes": processes if processes is not None else [{"pid": 1}],
        "startup_entries": startup_entries if startup_entries is not None else [],
        "applications": applications if applications is not None else [],
    }


# ===========================================================================
# init_db: permissions, WAL mode, schema_version
# ===========================================================================


def test_init_db_permissions_wal_and_schema_version(tmp_path):
    db_dir = tmp_path / "telemetry_home"
    db_path = db_dir / "telemetry.db"

    returned = init_db(str(db_path))
    assert os.path.normpath(returned) == os.path.normpath(str(db_path))
    assert db_dir.is_dir()
    assert db_path.is_file()

    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(db_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(db_path).st_mode) == 0o600

    conn = sqlite3.connect(str(db_path))
    try:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"

        row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
        assert row is not None
        assert row[0] == str(SCHEMA_VERSION)
        assert SCHEMA_VERSION == 1

        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"schema_meta", "snapshots", "app_metrics", "maintenance_events"} <= tables
    finally:
        conn.close()


# ===========================================================================
# Symlink & path traversal safety
# ===========================================================================


def test_symlink_safety_rejects_parent_dir_db_file_and_wal_sidecar(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX symlink semantics")

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()

    # 1. Symlinked parent directory
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic link"):
        init_db(str(link_dir / "telemetry.db"))

    # 2. Symlinked DB file
    target_file = real_dir / "target.db"
    target_file.write_bytes(b"")
    link_db = tmp_path / "link_telemetry.db"
    link_db.symlink_to(target_file)
    with pytest.raises(ValueError, match="symbolic link"):
        init_db(str(link_db))

    # 3. Symlinked -wal sidecar file
    safe_dir = tmp_path / "wal_case"
    safe_dir.mkdir()
    wal_target = real_dir / "fake.wal"
    wal_target.write_bytes(b"")
    db_with_link_wal = safe_dir / "telemetry.db"
    (safe_dir / "telemetry.db-wal").symlink_to(wal_target)
    with pytest.raises(ValueError, match="symbolic link"):
        init_db(str(db_with_link_wal))
    with pytest.raises(ValueError, match="symbolic link"):
        list_snapshots(db_path=str(db_with_link_wal))

    # 4. Parent traversal ('..') rejected
    with pytest.raises(ValueError, match="traversal"):
        init_db(str(tmp_path / "a" / ".." / "telemetry.db"))


# ===========================================================================
# record_snapshot + list_snapshots + NULL preservation + ApplicationProfile
# ===========================================================================


def test_record_snapshot_macos_windows_null_preservation_and_app_profiles(tmp_path):
    db_path = str(tmp_path / "store" / "telemetry.db")

    # 1. macOS snapshot with ApplicationProfile objects passed directly via build_app_profiles()
    macos_snap = _make_snapshot(
        timestamp="2026-12-28T10:00:00Z",
        platform="macos",
        cpu_avg=24.5,
        mem_used=68.0,
        mem_pressure="warn",
        swap_mb=512.0,
        disk_used=72.5,
        disk_free_bytes=140 * GB,
        disk_total_bytes=512 * GB,
        applications=[
            {
                "name": "Chromium",
                "bundle_id": "org.chromium.Chromium",
                "path": "/Applications/Chromium.app",
                "app_size_bytes": 400 * MB,
                "associated_paths": [
                    {
                        "path": "/Users/u/Library/Caches/org.chromium.Chromium",
                        "role": "cache",
                        "size_bytes": 180 * MB,
                    }
                ],
            }
        ],
    )
    profiles = build_app_profiles(macos_snap)
    assert len(profiles) == 1
    assert profiles[0].cache_size_bytes == 180 * MB

    sid1 = record_snapshot(
        macos_snap,
        cleanup_report={
            "summary": {
                "actionable_reclaim_bytes": 180 * MB,
                "review_reclaim_bytes": 500 * MB,
            }
        },
        perf_findings=[
            {"finding_type": "confirmed_problem"},
            {"finding_type": "observation"},
        ],
        app_profiles=profiles,  # Direct ApplicationProfile instances!
        scan_mode="deep",
        db_path=db_path,
    )

    # Verify cache_bytes was stored accurately from ApplicationProfile.cache_size_bytes
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT app_name, bundle_id, total_footprint_bytes, cache_bytes "
            "FROM app_metrics WHERE snapshot_id = ?",
            (sid1,),
        ).fetchone()
        assert row == ("Chromium", "org.chromium.Chromium", 580 * MB, 180 * MB)
    finally:
        conn.close()

    # 2. Windows minimal snapshot with missing fields -> MUST preserve NULL (no fabrication)
    win_minimal = {
        "timestamp": "2026-12-29T10:00:00Z",
        "platform": "windows",
        "system": {},
    }
    sid2 = record_snapshot(win_minimal, scan_mode="quick", db_path=db_path)
    assert sid2 > sid1

    snaps = list_snapshots(limit=10, db_path=db_path)
    assert len(snaps) == 2
    # Newest first
    assert snaps[0]["id"] == sid2
    assert snaps[0]["platform"] == "windows"
    assert snaps[0]["scan_mode"] == "quick"
    for nullable_col in (
        "cpu_avg_percent",
        "mem_used_percent",
        "mem_pressure",
        "swap_used_mb",
        "disk_used_percent",
        "disk_free_bytes",
        "disk_total_bytes",
        "uptime_seconds",
        "process_count",
        "startup_count",
        "installed_app_count",
        "actionable_bytes",
        "review_bytes",
        "confirmed_problems_count",
    ):
        assert snaps[0][nullable_col] is None

    assert snaps[1]["id"] == sid1
    assert snaps[1]["platform"] == "macos"
    assert snaps[1]["actionable_bytes"] == 180 * MB
    assert snaps[1]["review_bytes"] == 500 * MB
    assert snaps[1]["confirmed_problems_count"] == 1


# ===========================================================================
# record_maintenance_event + list_maintenance_events + privacy invariant
# ===========================================================================


def test_record_maintenance_event_object_and_dict_and_privacy_invariant(tmp_path):
    db_path = str(tmp_path / "privacy" / "telemetry.db")

    secret_target = "/Users/alice/Documents/SUPER_SECRET_TAX_RETURN_2026.pdf"
    secret_orig = "/Users/alice/Downloads/PRIVATE_MEDICAL_ARCHIVE.dmg"
    secret_new = "/Users/alice/.Trash/PRIVATE_MEDICAL_ARCHIVE.dmg"

    action_res = ActionResult(
        action_id="act-001",
        action_type="move_to_trash",
        target=secret_target,
        success=True,
        dry_run=False,
        reversible=True,
        original_path=secret_orig,
        new_path=secret_new,
        actual_recovered_bytes=250 * MB,
        message=f"Moved {secret_orig} to {secret_new}",
    )

    eid1 = record_maintenance_event(
        action_res,
        session_id="sess-123",
        target_category="installer",
        estimated_reclaim_bytes=250 * MB,
        disk_free_before=100 * GB,
        disk_free_after=100 * GB,
        db_path=db_path,
    )

    dict_res = {
        "action_id": "act-002",
        "action_type": "native_cleanup",
        "target": "/Users/alice/Library/Caches/SECRET_PATH_XYZ",
        "success": False,
        "reversible": False,
        "actual_recovered_bytes": 0,
        "recorded_at": "2026-12-29T13:00:00Z",
    }
    eid2 = record_maintenance_event(
        dict_res,
        session_id="sess-123",
        target_category="vendor_managed_cache",
        estimated_reclaim_bytes=500 * MB,
        db_path=db_path,
    )
    assert eid2 > eid1

    events = list_maintenance_events(limit=10, db_path=db_path)
    assert len(events) == 2
    by_aid = {e["action_id"]: e for e in events}
    assert by_aid["act-001"]["success"] is True
    assert by_aid["act-001"]["reversible"] is True
    assert by_aid["act-001"]["actual_recovered_bytes"] == 250 * MB
    assert by_aid["act-001"]["target_category"] == "installer"
    assert by_aid["act-002"]["success"] is False
    assert by_aid["act-002"]["reversible"] is False

    # Checkpoint WAL and inspect raw SQLite bytes on disk to guarantee zero personal path leakage
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()

    raw_bytes = open(db_path, "rb").read()
    for suffix in ("-wal", "-shm"):
        sidecar = db_path + suffix
        if os.path.exists(sidecar):
            raw_bytes += open(sidecar, "rb").read()

    for forbidden in (
        b"SUPER_SECRET_TAX_RETURN_2026",
        b"PRIVATE_MEDICAL_ARCHIVE",
        b"SECRET_PATH_XYZ",
        b"/Users/alice/",
    ):
        assert forbidden not in raw_bytes


# ===========================================================================
# compute_trends: 0 scans, 1 scan, 2+ scans
# ===========================================================================


def test_compute_trends_zero_and_one_snapshot_never_fabricates(tmp_path):
    db_path = str(tmp_path / "trends_few" / "telemetry.db")

    # 0 snapshots (DB doesn't exist yet)
    t0 = compute_trends(db_path=db_path)
    assert t0["insufficient_data"] is True
    assert t0["snapshot_count"] == 0
    assert t0["disk_free_delta_bytes"] is None
    assert t0["disk_used_percent_delta"] is None
    assert t0["growing_caches"] == []

    # 1 snapshot
    record_snapshot(
        _make_snapshot(timestamp="2026-12-28T10:00:00Z"),
        db_path=db_path,
    )
    t1 = compute_trends(db_path=db_path)
    assert t1["insufficient_data"] is True
    assert t1["snapshot_count"] == 1
    assert t1["disk_free_delta_bytes"] is None
    assert t1["disk_used_percent_delta"] is None
    assert t1["oldest_recorded_at"] == "2026-12-28T10:00:00Z"


def test_compute_trends_multi_snapshot_deltas_growth_and_maintenance(tmp_path):
    db_path = str(tmp_path / "trends_full" / "telemetry.db")

    snap1 = _make_snapshot(
        timestamp="2026-12-20T10:00:00Z",
        cpu_avg=20.0,
        mem_used=60.0,
        mem_pressure="warn",
        disk_used=65.0,
        disk_free_bytes=180 * GB,
    )
    apps1 = [
        {
            "app_name": "Chrome",
            "bundle_id": "com.google.Chrome",
            "total_footprint_bytes": 1 * GB,
            "cache_bytes": 100 * MB,
            "memory_percent": 10.0,
            "running": True,
            "startup_enabled": False,
        },
        {
            "app_name": "TinyCacheApp",
            "bundle_id": "com.tiny.app",
            "total_footprint_bytes": 50 * MB,
            "cache_bytes": 5 * MB,
            "memory_percent": 1.0,
            "running": False,
            "startup_enabled": False,
        },
        {
            "app_name": "OldApp",
            "bundle_id": "com.old.app",
            "total_footprint_bytes": 200 * MB,
            "cache_bytes": 10 * MB,
            "memory_percent": 0.0,
            "running": False,
            "startup_enabled": False,
        },
    ]
    record_snapshot(snap1, app_profiles=apps1, db_path=db_path)

    snap2 = _make_snapshot(
        timestamp="2026-12-25T10:00:00Z",
        cpu_avg=30.0,
        mem_used=70.0,
        mem_pressure="normal",
        disk_used=67.0,
        disk_free_bytes=170 * GB,
    )
    record_snapshot(snap2, app_profiles=apps1, db_path=db_path)

    snap3 = _make_snapshot(
        timestamp="2026-12-29T10:00:00Z",
        cpu_avg=40.0,
        mem_used=80.0,
        mem_pressure="critical",
        disk_used=69.5,
        disk_free_bytes=155 * GB,
    )
    apps3 = [
        {
            "app_name": "Chrome",
            "bundle_id": "com.google.Chrome",
            "total_footprint_bytes": 1 * GB + 250 * MB,
            "cache_bytes": 350 * MB,  # +250 MiB (>= 10 MiB threshold)
            "memory_percent": 15.5,   # +5.5% (>= 2.0% threshold)
            "running": True,
            "startup_enabled": True,  # Newly enabled at startup
        },
        {
            "app_name": "TinyCacheApp",
            "bundle_id": "com.tiny.app",
            "total_footprint_bytes": 55 * MB,
            "cache_bytes": 10 * MB,   # +5 MiB (< 10 MiB -> excluded)
            "memory_percent": 2.0,    # +1.0% (< 2.0% -> excluded)
            "running": False,
            "startup_enabled": False,
        },
        {
            "app_name": "BrandNewApp",
            "bundle_id": "com.brand.new",
            "total_footprint_bytes": 300 * MB,
            "cache_bytes": 20 * MB,
            "memory_percent": 3.0,
            "running": True,
            "startup_enabled": True,  # Newly installed AND startup enabled
        },
    ]
    record_snapshot(snap3, app_profiles=apps3, db_path=db_path)

    # Record maintenance events (1 success, 1 failure)
    record_maintenance_event(
        {
            "action_id": "m1",
            "action_type": "native_cleanup",
            "success": True,
            "reversible": False,
            "actual_recovered_bytes": 400 * MB,
        },
        db_path=db_path,
    )
    record_maintenance_event(
        {
            "action_id": "m2",
            "action_type": "clear_cache",
            "success": False,
            "reversible": True,
            "actual_recovered_bytes": 999 * MB,  # Failed -> must NOT be counted
        },
        db_path=db_path,
    )

    trends = compute_trends(window=10, db_path=db_path)
    assert trends["insufficient_data"] is False
    assert trends["snapshot_count"] == 3
    assert trends["disk_free_delta_bytes"] == -25 * GB
    assert trends["disk_used_percent_delta"] == pytest.approx(4.5)
    assert trends["avg_cpu_percent"] == pytest.approx(30.0)
    assert trends["avg_mem_used_percent"] == pytest.approx(70.0)
    assert trends["recurring_memory_pressure_count"] == 2  # warn + critical

    assert len(trends["growing_caches"]) == 1
    assert trends["growing_caches"][0]["app_name"] == "Chrome"
    assert trends["growing_caches"][0]["delta_bytes"] == 250 * MB

    assert len(trends["growing_memory_apps"]) == 1
    assert trends["growing_memory_apps"][0]["app_name"] == "Chrome"
    assert trends["growing_memory_apps"][0]["delta_percent"] == pytest.approx(5.5)

    assert trends["newly_installed_apps"] == ["BrandNewApp"]
    assert trends["removed_apps"] == ["OldApp"]
    assert trends["new_startup_apps"] == ["BrandNewApp", "Chrome"]

    assert trends["maintenance_summary"] == {
        "event_count": 2,
        "successful_count": 1,
        "total_actual_recovered_bytes": 400 * MB,
    }


# ===========================================================================
# compare_before_after
# ===========================================================================


def test_compare_before_after_exact_deltas_and_missing_ids(tmp_path):
    db_path = str(tmp_path / "compare" / "telemetry.db")

    s1 = record_snapshot(
        _make_snapshot(
            timestamp="2026-12-28T10:00:00Z",
            cpu_avg=45.0,
            mem_used=82.0,
            swap_mb=1024.0,
            disk_used=80.0,
            disk_free_bytes=100 * GB,
            processes=[{"pid": 1}, {"pid": 2}, {"pid": 3}],
            startup_entries=[{"label": "a"}, {"label": "b"}],
        ),
        perf_findings=[{"finding_type": "confirmed_problem"}, {"finding_type": "confirmed_problem"}],
        db_path=db_path,
    )
    s2 = record_snapshot(
        _make_snapshot(
            timestamp="2026-12-29T10:00:00Z",
            cpu_avg=20.0,
            mem_used=60.0,
            swap_mb=256.0,
            disk_used=75.5,
            disk_free_bytes=120 * GB,
            processes=[{"pid": 1}, {"pid": 2}],
            startup_entries=[{"label": "a"}],
        ),
        perf_findings=[{"finding_type": "confirmed_problem"}],
        db_path=db_path,
    )

    diff = compare_before_after(s1, s2, db_path=db_path)
    assert diff is not None
    assert diff["before_snapshot_id"] == s1
    assert diff["after_snapshot_id"] == s2
    assert diff["disk_free_delta_bytes"] == 20 * GB
    assert diff["disk_used_percent_delta"] == pytest.approx(-4.5)
    assert diff["cpu_avg_delta"] == pytest.approx(-25.0)
    assert diff["mem_used_percent_delta"] == pytest.approx(-22.0)
    assert diff["swap_used_mb_delta"] == pytest.approx(-768.0)
    assert diff["process_count_delta"] == -1
    assert diff["startup_count_delta"] == -1
    assert diff["confirmed_problems_delta"] == -1

    # Missing IDs or invalid types -> None
    assert compare_before_after(s1, 99999, db_path=db_path) is None
    assert compare_before_after(99999, s2, db_path=db_path) is None
    assert compare_before_after(True, s2, db_path=db_path) is None  # type: ignore[arg-type]


# ===========================================================================
# Corrupt DB graceful degradation vs write refusal
# ===========================================================================


def test_corrupt_db_readonly_degrades_and_write_raises_without_overwriting(tmp_path):
    db_path = tmp_path / "corrupt" / "telemetry.db"
    db_path.parent.mkdir(parents=True)
    corrupt_bytes = b"THIS IS NOT A VALID SQLITE DATABASE FILE 1234567890"
    db_path.write_bytes(corrupt_bytes)

    # Read-only functions degrade gracefully without crashing
    assert list_snapshots(db_path=str(db_path)) == []
    assert list_maintenance_events(db_path=str(db_path)) == []
    trends = compute_trends(db_path=str(db_path))
    assert trends["insufficient_data"] is True
    assert trends["snapshot_count"] == 0
    assert compare_before_after(1, 2, db_path=str(db_path)) is None

    # Write/init functions raise ValueError and MUST NOT overwrite corrupt file
    with pytest.raises(ValueError, match="corrupt"):
        init_db(str(db_path))
    with pytest.raises(ValueError):
        record_snapshot(_make_snapshot(timestamp="2026-12-29T00:00:00Z"), db_path=str(db_path))
    with pytest.raises(ValueError):
        record_maintenance_event(
            {"action_type": "move_to_trash", "success": True},
            db_path=str(db_path),
        )

    assert db_path.read_bytes() == corrupt_bytes
