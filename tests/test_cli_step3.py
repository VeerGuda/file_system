"""
tests/test_cli_step3.py

Strictly isolated CLI tests for Step 3 features in main.py:
- --apps (text, --json, --all, --session)
- --app <query> (found text & --json, not-found non-zero exit, persistent data labeling)
- --trends (0 scans -> insufficient_data, 2+ scans -> deltas & growing caches, --json)
- --no-telemetry (suppresses telemetry DB on --scan and --execute; normal --scan records)
- Conflicting flag combinations exit non-zero cleanly.

All tests monkeypatch HOME and build_snapshot and use tmp_path — never touching
the real home directory or ~/.file_cleanup.
"""

from __future__ import annotations

import json
import pytest

import main as cli
from models.scan_session import create_scan_session, save_scan_session
from models.telemetry_store import list_maintenance_events, list_snapshots, record_snapshot

MB = 1024 ** 2
GB = 1024 ** 3


def _make_sized_file(path, size_bytes: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fp:
        if size_bytes > 0:
            fp.seek(size_bytes - 1)
            fp.write(b"\x00")


def _make_step3_snapshot(home_path, *, app_count: int = 3):
    dmg = home_path / "Downloads" / "InstallerApp.dmg"
    cache_dir = home_path / "Library" / "Caches" / "org.chromium.Chromium"
    _make_sized_file(dmg, 150 * MB)
    _make_sized_file(cache_dir / "data.bin", 120 * MB)

    apps = [
        {
            "name": "Chromium",
            "bundle_id": "org.chromium.Chromium",
            "version": "131.0",
            "path": "/Applications/Chromium.app",
            "architecture": "Apple Silicon (arm64)",
            "developer": "The Chromium Authors",
            "app_size_bytes": 400 * MB,
            "last_used": "2026-12-28",
            "associated_paths": [
                {
                    "path": str(cache_dir),
                    "role": "cache",
                    "size_bytes": 120 * MB,
                    "disposable": True,
                },
                {
                    "path": str(home_path / "Library" / "Application Support" / "Chromium"),
                    "role": "app_support",
                    "size_bytes": 250 * MB,
                    "disposable": False,
                },
            ],
        },
        {
            "name": "Notes Plus",
            "bundle_id": "com.example.notesplus",
            "version": "2.1",
            "path": "/Applications/Notes Plus.app",
            "developer": "Example Corp",
            "app_size_bytes": 100 * MB,
            "last_used": "2026-12-27",
            "associated_paths": [],
        },
    ]

    for idx in range(len(apps), app_count):
        apps.append(
            {
                "name": f"Extra App {idx:02d}",
                "bundle_id": f"com.extra.app{idx:02d}",
                "version": "1.0",
                "path": f"/Applications/Extra App {idx:02d}.app",
                "developer": "Extra Corp",
                "app_size_bytes": (10 + idx) * MB,
                "last_used": "2026-12-01",
                "associated_paths": [],
            }
        )

    snap = {
        "timestamp": "2026-12-29T12:00:00Z",
        "platform": "macos",
        "system": {
            "cpu_percent": 15.0,
            "cpu_sampling": {"avg_percent": 15.0},
            "memory": {
                "used_percent": 58.0,
                "pressure_level": "normal",
                "swap_used_mb": 64.0,
                "compressed_gb": 1.0,
                "total_gb": 16.0,
                "used_gb": 9.3,
            },
            "disk": {
                "used_percent": 52.0,
                "free_bytes": 240 * GB,
                "total_bytes": 500 * GB,
                "used_gb": 260.0,
                "free_gb": 240.0,
            },
            "uptime": {"days": 2, "total_seconds": 172800, "formatted": "2d 0h"},
        },
        "processes": [
            {
                "pid": 501,
                "ppid": 1,
                "cpu": 11.2,
                "mem": 6.4,
                "command": "/Applications/Chromium.app/Contents/MacOS/Chromium",
            }
        ],
        "grouped_apps": [],
        "applications": apps,
        "application_inventory": [],
        "startup_entries": [
            {
                "label": "org.chromium.Chromium.agent",
                "plist_path": str(home_path / "Library" / "LaunchAgents" / "org.chromium.Chromium.agent.plist"),
                "type": "user_agent",
                "executable": "/Applications/Chromium.app/Contents/MacOS/agent",
                "enabled": True,
                "is_running": False,
            }
        ],
        "files": {
            "summary": {"dev_caches_mb": 0.0, "large_files_count": 0, "large_files_total_mb": 0.0},
            "caches": [
                {
                    "name": "org.chromium.Chromium",
                    "path": str(cache_dir),
                    "size_bytes": 120 * MB,
                    "size_mb": 120.0,
                }
            ],
            "downloads": {
                "total_bytes": 150 * MB,
                "total_size_mb": 150.0,
                "installers": [
                    {
                        "name": "InstallerApp.dmg",
                        "path": str(dmg),
                        "size_bytes": 150 * MB,
                        "size_mb": 150.0,
                        "days_old": 120,
                        "verified_bundle_id": "com.example.notesplus",
                    }
                ],
                "archives": [],
                "old_files": [],
            },
            "developer_caches": [],
            "logs": [],
            "trash": [],
            "large_files": [],
        },
    }
    return snap, dmg, cache_dir


def _setup_env(tmp_path, monkeypatch, *, app_count: int = 3):
    home = tmp_path / "fake_home"
    home.mkdir(parents=True, exist_ok=True)
    snap, dmg, cache_dir = _make_step3_snapshot(home, app_count=app_count)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cli, "build_snapshot", lambda **kwargs: snap)
    monkeypatch.setattr(
        "Analysis.cleanup.run_readonly_probe",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("probe must not run")),
    )
    return home, snap, dmg, cache_dir


# ===========================================================================
# --apps
# ===========================================================================


def test_cli_apps_text_all_json_and_session(tmp_path, monkeypatch, capsys):
    # Create 28 apps (> default limit 25) to verify truncation and --all
    home, snap, _, _ = _setup_env(tmp_path, monkeypatch, app_count=28)

    # 1. Default text mode truncates at 25
    rc = cli.main(["--apps"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "APPLICATION MANAGER (READ-ONLY)" in out
    assert "Chromium" in out
    assert "... and 3 more application(s) (use --all to view all)" in out
    assert "Persistent Data:" in out

    # 2. --all shows every application without truncation notice
    rc_all = cli.main(["--apps", "--all"])
    assert rc_all == 0
    out_all = capsys.readouterr().out
    assert "use --all to view all" not in out_all
    assert "Extra App 27" in out_all

    # 3. --json returns structured payload
    rc_json = cli.main(["--apps", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 28
    assert payload["summary"]["total_apps"] == 28
    assert len(payload["applications"]) == 28

    # 4. --session <id> loads from saved ScanSession without calling build_snapshot
    session = create_scan_session(snapshot=snap, recommendations=[], proposed_actions=[], scan_mode="deep")
    save_scan_session(session, home_dir=str(home))
    monkeypatch.setattr(
        cli,
        "build_snapshot",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("build_snapshot must not run with --session")),
    )

    rc_sess = cli.main(["--apps", "--session", session.session_id, "--json"])
    assert rc_sess == 0
    sess_payload = json.loads(capsys.readouterr().out)
    assert sess_payload["session_id"] == session.session_id
    assert sess_payload["count"] == 28


# ===========================================================================
# --app <query>
# ===========================================================================


def test_cli_app_detail_found_persistent_label_json_and_not_found(tmp_path, monkeypatch, capsys):
    home, snap, _, _ = _setup_env(tmp_path, monkeypatch, app_count=3)

    # 1. Found in text mode: persistent associated_data explicitly labeled
    rc = cli.main(["--app", "Chromium"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "APPLICATION PROFILE: Chromium (READ-ONLY)" in out
    assert "(persistent — non-disposable)" in out
    assert "[persistent] (app_support)" in out
    assert "[disposable] (cache)" in out
    assert "informational only — never auto-executed" in out

    # 2. Found in --json mode via bundle_id
    rc_json = cli.main(["--app", "org.chromium.Chromium", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["name"] == "Chromium"
    assert payload["cache_size_bytes"] == 120 * MB
    assert payload["associated_data_bytes"] == 250 * MB

    # 3. Not found exits non-zero cleanly (text and --json)
    rc_nf = cli.main(["--app", "NoSuchAppExists"])
    assert rc_nf == 1
    captured_nf = capsys.readouterr()
    assert "not found" in captured_nf.err.lower()

    rc_nf_json = cli.main(["--app", "NoSuchAppExists", "--json"])
    assert rc_nf_json == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["success"] is False
    assert err_payload["query"] == "NoSuchAppExists"


# ===========================================================================
# --trends
# ===========================================================================


def test_cli_trends_zero_scans_and_multi_scan_text_and_json(tmp_path, monkeypatch, capsys):
    home = tmp_path / "fake_home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(
        cli,
        "build_snapshot",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("--trends must never run build_snapshot")),
    )

    # 1. 0 scans -> insufficient_data, no DB created
    rc0 = cli.main(["--trends"])
    assert rc0 == 0
    out0 = capsys.readouterr().out
    assert "SYSTEM HEALTH & MAINTENANCE TRENDS (READ-ONLY)" in out0
    assert "At least 2 recorded scans" in out0
    assert not (home / ".file_cleanup" / "telemetry.db").exists()

    rc0_json = cli.main(["--trends", "--json"])
    assert rc0_json == 0
    payload0 = json.loads(capsys.readouterr().out)
    assert payload0["trends"]["insufficient_data"] is True
    assert payload0["trends"]["snapshot_count"] == 0

    # 2. Seed 2 snapshots into isolated HOME/.file_cleanup/telemetry.db
    db_path = str(home / ".file_cleanup" / "telemetry.db")
    record_snapshot(
        {
            "timestamp": "2026-12-20T10:00:00Z",
            "platform": "macos",
            "system": {
                "cpu_sampling": {"avg_percent": 15.0},
                "memory": {"used_percent": 50.0, "pressure_level": "normal"},
                "disk": {"used_percent": 60.0, "free_bytes": 200 * GB, "total_bytes": 500 * GB},
            },
        },
        app_profiles=[
            {
                "app_name": "Chromium",
                "bundle_id": "org.chromium.Chromium",
                "cache_bytes": 100 * MB,
                "memory_percent": 8.0,
                "running": True,
                "startup_enabled": False,
            }
        ],
        db_path=db_path,
    )
    record_snapshot(
        {
            "timestamp": "2026-12-29T10:00:00Z",
            "platform": "macos",
            "system": {
                "cpu_sampling": {"avg_percent": 25.0},
                "memory": {"used_percent": 64.0, "pressure_level": "warn"},
                "disk": {"used_percent": 64.0, "free_bytes": 180 * GB, "total_bytes": 500 * GB},
            },
        },
        app_profiles=[
            {
                "app_name": "Chromium",
                "bundle_id": "org.chromium.Chromium",
                "cache_bytes": 300 * MB,
                "memory_percent": 12.0,
                "running": True,
                "startup_enabled": True,
            }
        ],
        db_path=db_path,
    )

    rc2 = cli.main(["--trends"])
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "Disk Free Delta:" in out2
    assert "-20.00 GB" in out2
    assert "+4.00%" in out2
    assert "GROWING CACHES (1)" in out2
    assert "Chromium" in out2

    rc2_json = cli.main(["--trends", "--json"])
    assert rc2_json == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["trends"]["insufficient_data"] is False
    assert payload2["trends"]["disk_free_delta_bytes"] == -20 * GB
    assert len(payload2["trends"]["growing_caches"]) == 1
    assert len(payload2["recent_snapshots"]) == 2


# ===========================================================================
# --no-telemetry on --scan and --execute
# ===========================================================================


def test_no_telemetry_suppresses_db_on_scan_and_normal_scan_records(tmp_path, monkeypatch, capsys):
    home, _, _, _ = _setup_env(tmp_path, monkeypatch)
    telemetry_db = home / ".file_cleanup" / "telemetry.db"

    # 1. --scan with --no-telemetry must NOT create telemetry.db
    rc_no = cli.main(["--scan", "--no-vendor-probes", "--no-telemetry", "--json"])
    assert rc_no == 0
    capsys.readouterr()
    assert not telemetry_db.exists()

    # 2. Normal --scan records to isolated HOME/.file_cleanup/telemetry.db
    rc_yes = cli.main(["--scan", "--no-vendor-probes", "--json"])
    assert rc_yes == 0
    capsys.readouterr()
    assert telemetry_db.is_file()
    snaps = list_snapshots(db_path=str(telemetry_db))
    assert len(snaps) == 1
    assert snaps[0]["platform"] == "macos"


def test_no_telemetry_suppresses_db_on_execute_and_normal_execute_records(tmp_path, monkeypatch, capsys):
    # Case A: --execute with --no-telemetry creates no telemetry.db
    home_a, snap_a, dmg_a, _ = _setup_env(tmp_path / "case_a", monkeypatch)
    diag_a = cli.run_diagnostics(
        snapshot=snap_a,
        include_vendor_probes=False,
        include_local_inspections=False,
        dry_run=True,
        home_dir=str(home_a),
    )
    move_act_a = next(a for a in diag_a["planned_actions"] if a.action_type == "move_to_trash")

    rc_a = cli.main(["--execute", move_act_a.id, "--yes", "--no-vendor-probes", "--no-telemetry"])
    assert rc_a == 0
    capsys.readouterr()
    assert not dmg_a.exists()
    assert not (home_a / ".file_cleanup" / "telemetry.db").exists()

    # Case B: normal --execute records maintenance event in telemetry.db
    home_b, snap_b, dmg_b, _ = _setup_env(tmp_path / "case_b", monkeypatch)
    diag_b = cli.run_diagnostics(
        snapshot=snap_b,
        include_vendor_probes=False,
        include_local_inspections=False,
        dry_run=True,
        home_dir=str(home_b),
    )
    move_act_b = next(a for a in diag_b["planned_actions"] if a.action_type == "move_to_trash")

    rc_b = cli.main(["--execute", move_act_b.id, "--yes", "--no-vendor-probes"])
    assert rc_b == 0
    capsys.readouterr()
    assert not dmg_b.exists()
    db_b = home_b / ".file_cleanup" / "telemetry.db"
    assert db_b.is_file()
    events = list_maintenance_events(db_path=str(db_b))
    assert len(events) == 1
    assert events[0]["action_id"] == move_act_b.id
    assert events[0]["success"] is True


# ===========================================================================
# Conflicting flag combinations
# ===========================================================================


@pytest.mark.parametrize(
    "argv",
    [
        ["--apps", "--trends"],
        ["--apps", "--app", "Chromium"],
        ["--apps", "--execute", "act-1"],
        ["--apps", "--history"],
        ["--apps", "--duplicates"],
        ["--app", "Chromium", "--trends"],
        ["--app", "Chromium", "--execute", "act-1"],
        ["--app", "Chromium", "--undo-last"],
        ["--trends", "--execute", "act-1"],
        ["--trends", "--session", "sess-1"],
        ["--trends", "--history"],
    ],
)
def test_conflicting_step3_flags_exit_nonzero_cleanly(tmp_path, monkeypatch, capsys, argv):
    home = tmp_path / "fake_home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(
        cli,
        "build_snapshot",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("build_snapshot must not run on flag conflict")),
    )

    rc = cli.main(argv)
    assert rc == 1
    captured = capsys.readouterr()
    assert "cannot combine" in captured.err.lower()

    rc_json = cli.main(argv + ["--json"])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert "cannot combine" in payload["error"].lower()
