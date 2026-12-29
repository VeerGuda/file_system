"""
tests/test_app_manager.py

Strictly isolated, read-only unit tests for Analysis/app_manager.py.
Uses static synthetic macOS and Windows snapshots — never touches the host machine.
"""

from __future__ import annotations

import pytest

from Analysis.app_manager import (
    ApplicationProfile,
    build_app_profiles,
    get_app_profile,
    summarize_applications,
)
from models.cleanup_candidate import CleanupCandidate

MB = 1024 ** 2
GB = 1024 ** 3


def _macos_snapshot() -> dict:
    """Realistic macOS snapshot exercising storage, runtime, startup, signatures, and safety."""
    return {
        "timestamp": "2026-12-29T12:00:00Z",
        "platform": "macos",
        "applications": [
            {
                "name": "Chromium",
                "bundle_id": "org.chromium.Chromium",
                "version": "131.0.1",
                "path": "/Applications/Chromium.app",
                "architecture": "Apple Silicon (arm64)",
                "developer": "The Chromium Authors",
                "app_size_bytes": 450 * MB,
                "last_used": "2026-12-28",
                "associated_paths": [
                    # Duplicate with files.caches (should NOT be double-counted)
                    {
                        "path": "/Users/testuser/Library/Caches/org.chromium.Chromium",
                        "role": "cache",
                        "size_bytes": 200 * MB,
                        "disposable": True,
                    },
                    # Persistent Application Support trying to pass disposable=True (MUST be forced False)
                    {
                        "path": "/Users/testuser/Library/Application Support/Chromium",
                        "role": "app_support",
                        "size_bytes": 350 * MB,
                        "disposable": True,
                    },
                    # 'other' path trying to pass disposable=True (MUST be forced False)
                    {
                        "path": "/Users/testuser/.chromium-profiles",
                        "role": "other",
                        "size_bytes": 50 * MB,
                        "disposable": True,
                    },
                    # Logs path (disposable allowed)
                    {
                        "path": "/Users/testuser/Library/Logs/Chromium",
                        "role": "logs",
                        "size_bytes": 20 * MB,
                        "disposable": True,
                    },
                    # Path inside install_location (MUST be excluded to prevent double-counting)
                    {
                        "path": "/Applications/Chromium.app/Contents/Resources",
                        "role": "other",
                        "size_bytes": 100 * MB,
                    },
                ],
            },
            {
                "name": "GarageBand",
                "bundle_id": "com.apple.garageband10",
                "version": "10.4.11",
                "path": "/Applications/GarageBand.app",
                "architecture": "Universal",
                "developer": "Apple (Mac App Store)",
                "app_size_bytes": 1 * GB,
                "last_used": "2026-01-01",  # > 180 days ago (stale)
                "associated_paths": [],
            },
            {
                "name": "Homebrewed Tool",
                "bundle_id": "dev.local.tool",
                "version": "0.9.0",
                "path": "/Applications/Homebrewed Tool.app",
                "architecture": "Intel (x86_64)",
                "developer": "Unknown / Unsigned",
                "app_size_bytes": 80 * MB,
                "last_used": "2025-06-01",  # > 180 days ago, but running -> NOT stale
                "associated_paths": [],
            },
            {
                "name": "Mystery Utility",
                "bundle_id": "com.mystery.util",
                "version": "1.0",
                "path": "/opt/custom/MysteryUtility",
                "developer": "Unknown",
                "app_size_bytes": 40 * MB,
                "last_used": "2025-05-01",  # > 180 days ago (stale)
                "associated_paths": [],
            },
            {
                "name": "Chess",
                "bundle_id": "com.apple.Chess",
                "version": "3.18",
                "path": "/System/Applications/Chess.app",
                "type": "system",
                "developer": "Apple System",
                "app_size_bytes": 15 * MB,
                "last_used": "2024-01-01",  # > 180 days ago, but system -> NOT stale
                "associated_paths": [],
            },
        ],
        "processes": [
            {
                "pid": 102,
                "ppid": 1,
                "cpu": 12.5,
                "mem": 8.2,
                "command": "/Applications/Chromium.app/Contents/MacOS/Chromium",
            },
            {
                "pid": 101,
                "ppid": 102,
                "cpu": 3.5,
                "mem": 4.3,
                "command": "/Applications/Chromium.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
            },
            {
                "pid": 205,
                "ppid": 1,
                "cpu": 0.4,
                "mem": 1.1,
                "command": "/Applications/Homebrewed Tool.app/Contents/MacOS/Homebrewed Tool",
            },
        ],
        "startup_entries": [
            {
                "label": "org.chromium.Chromium.updater",
                "plist_path": "/Users/testuser/Library/LaunchAgents/org.chromium.Chromium.updater.plist",
                "type": "user_agent",
                "executable": "/Applications/Chromium.app/Contents/MacOS/updater",
                "enabled": True,
                "is_running": False,
            },
            {
                "label": "org.chromium.Chromium.daemon",
                "plist_path": "/Library/LaunchDaemons/org.chromium.Chromium.daemon.plist",
                "type": "launch_daemon",
                "executable": "/Applications/Chromium.app/Contents/MacOS/daemon",
                "enabled": True,
                "is_running": True,
                "pid": 109,
            },
        ],
        "files": {
            "caches": [
                # Duplicate of Chromium's associated_paths entry (same path)
                {
                    "name": "org.chromium.Chromium",
                    "path": "/Users/testuser/Library/Caches/org.chromium.Chromium",
                    "size_mb": 200.0,
                },
                # Additional cache matched by bundle_id prefix for Chromium
                {
                    "name": "org.chromium.Chromium.GPUCache",
                    "path": "/Users/testuser/Library/Caches/org.chromium.Chromium.GPUCache",
                    "size_bytes": 75 * MB,
                },
                # Cache for GarageBand matched by bundle_id
                {
                    "name": "com.apple.garageband10",
                    "path": "/Users/testuser/Library/Caches/com.apple.garageband10",
                    "size_bytes": 120 * MB,
                },
            ]
        },
    }


def _windows_snapshot() -> dict:
    """Realistic Windows snapshot with Registry uninstall entries, services, and backslash paths."""
    return {
        "timestamp": "2026-12-29T12:00:00Z",
        "platform": "windows",
        "applications": [
            {
                "name": "Acme Studio",
                "bundle_id": "Acme.Studio",
                "version": "4.2.0",
                "install_location": r"C:\Program Files\Acme\Acme Studio",
                "developer": "Acme Corporation",
                "uninstall_string": r'"C:\Program Files\Acme\Acme Studio\unins000.exe" /SILENT',
                "app_size_bytes": 600 * MB,
                "last_used": "2026-12-20",
                "associated_paths": [
                    {
                        "path": r"C:\Users\alice\AppData\Roaming\Acme Studio",
                        "size_bytes": 150 * MB,
                        "disposable": True,  # MUST be forced False (AppData/Roaming -> app_support)
                    },
                    {
                        "path": r"C:\Users\alice\AppData\Local\Acme Studio\Cache",
                        "size_bytes": 90 * MB,
                    },
                    {
                        "path": r"C:\Program Files\Acme\Acme Studio\bin",
                        "size_bytes": 300 * MB,  # Inside install_location -> ignored
                    },
                ],
            },
            {
                "name": "Portable Tool",
                "version": "1.1",
                "install_location": r"C:\Tools\PortableTool",
                "publisher": "Indie Dev",
                "app_size_bytes": 50 * MB,
                "associated_paths": [],
            },
            {
                "name": "Windows Notepad",
                "version": "11.0",
                "install_location": r"C:\Windows\System32\notepad.exe",
                "developer": "Microsoft Corporation",
                "app_size_bytes": 10 * MB,
                "associated_paths": [],
            },
        ],
        "processes": [
            {
                "pid": 4012,
                "name": "Acme Studio.exe",
                "exe": r"C:\Program Files\Acme\Acme Studio\Acme Studio.exe",
                "cpu_percent": 7.5,
                "memory_percent": 5.4,
            }
        ],
        "services": {
            "services": [
                {
                    "name": "AcmeUpdateSvc",
                    "display_name": "Acme Studio Update Service",
                    "path_name": r"C:\Program Files\Acme\Acme Studio\updater.exe",
                    "status": "running",
                },
                {
                    "name": "Spooler",
                    "display_name": "Print Spooler",
                    "path_name": r"C:\Windows\System32\spoolsv.exe",
                    "status": "running",
                },
            ]
        },
        "startup_entries": [
            {
                "name": "Acme Studio Launcher",
                "command": r"C:\Program Files\Acme\Acme Studio\launcher.exe --minimized",
                "type": "registry_run",
                "enabled": True,
            }
        ],
        "files": {"caches": []},
    }


# ===========================================================================
# macOS profile building, storage math, safety invariants, runtime & candidates
# ===========================================================================


def test_build_app_profiles_macos_storage_runtime_signatures_and_candidates():
    snap = _macos_snapshot()
    candidates = [
        # Dict candidate targeting Chromium's cache
        {
            "id": "cand-chrom-cache",
            "target": "/Users/testuser/Library/Caches/org.chromium.Chromium",
            "source": "Chromium Cache",
        },
        # CleanupCandidate object targeting Chromium's startup plist
        CleanupCandidate(
            id="cand-chrom-startup",
            target="/Users/testuser/Library/LaunchAgents/org.chromium.Chromium.updater.plist",
            target_type="startup_item",
            category="startup_item",
            safety_tier="B",
            source="org.chromium.Chromium.updater",
            size_bytes=4096,
            estimated_reclaim_bytes=0,
            reconstructible=False,
            protected=False,
            reversible=True,
            recommended_action="disable_startup",
            disposition="review",
        ),
        # Unrelated candidate
        {
            "id": "cand-unrelated",
            "target": "/Users/testuser/Downloads/Random.dmg",
            "source": "Random.dmg",
        },
    ]

    profiles = build_app_profiles(snap, candidates=candidates, sort_by="footprint")
    by_name = {p.name: p for p in profiles}

    assert len(profiles) == 5

    # Chromium: storage breakdown without double-counting install_location or duplicate cache
    chrom = by_name["Chromium"]
    assert chrom.bundle_id == "org.chromium.Chromium"
    assert chrom.app_size_bytes == 450 * MB
    # Cache: 200 MB (deduped) + 75 MB (GPUCache) = 275 MB
    assert chrom.cache_size_bytes == 275 * MB
    # Associated data (non-cache): 350 MB (app_support) + 50 MB (other) + 20 MB (logs) = 420 MB
    assert chrom.associated_data_bytes == 420 * MB
    assert chrom.total_footprint_bytes == (450 + 275 + 420) * MB

    # No install_location subpath in associated_paths, and no duplicate cache path
    assoc_paths = [p["path"] for p in chrom.associated_paths]
    assert "/Applications/Chromium.app/Contents/Resources" not in assoc_paths
    assert assoc_paths.count("/Users/testuser/Library/Caches/org.chromium.Chromium") == 1

    # Safety invariant: app_support and other ALWAYS have disposable=False
    by_path = {p["path"]: p for p in chrom.associated_paths}
    assert by_path["/Users/testuser/Library/Application Support/Chromium"]["role"] == "app_support"
    assert by_path["/Users/testuser/Library/Application Support/Chromium"]["disposable"] is False
    assert by_path["/Users/testuser/.chromium-profiles"]["role"] == "other"
    assert by_path["/Users/testuser/.chromium-profiles"]["disposable"] is False
    assert by_path["/Users/testuser/Library/Caches/org.chromium.Chromium"]["role"] == "cache"
    assert by_path["/Users/testuser/Library/Caches/org.chromium.Chromium"]["disposable"] is True
    assert by_path["/Users/testuser/Library/Logs/Chromium"]["role"] == "logs"
    assert by_path["/Users/testuser/Library/Logs/Chromium"]["disposable"] is True

    # Live runtime & startup & background services
    assert chrom.running is True
    assert chrom.process_count == 2
    assert chrom.pids == [101, 102, 109]  # includes launch_daemon pid 109, sorted
    assert chrom.cpu_percent == pytest.approx(16.0)
    assert chrom.memory_percent == pytest.approx(12.5)
    assert chrom.startup_enabled is True
    assert len(chrom.startup_entries) == 2
    assert len(chrom.background_services) == 1
    assert chrom.background_services[0]["label"] == "org.chromium.Chromium.daemon"

    # Signature, system flag, maintenance, candidates
    assert chrom.signature_status == "signed"
    assert chrom.is_system_app is False
    assert chrom.maintenance_mechanism == "macos_app_bundle"
    assert chrom.uninstall_hint == "Move .app to Trash via Finder / Applications"
    assert set(chrom.cleanup_candidate_ids) == {"cand-chrom-cache", "cand-chrom-startup"}

    # Apple-signed app
    gb = by_name["GarageBand"]
    assert gb.signature_status == "apple"
    assert gb.is_system_app is False
    assert gb.cache_size_bytes == 120 * MB
    assert gb.maintenance_mechanism == "macos_app_bundle"

    # Unsigned app
    tool = by_name["Homebrewed Tool"]
    assert tool.signature_status == "unsigned"
    assert tool.developer is None
    assert tool.running is True
    assert tool.pids == [205]

    # Unknown signature & manual review mechanism (non-.app outside /Applications)
    myst = by_name["Mystery Utility"]
    assert myst.signature_status == "unknown"
    assert myst.developer is None
    assert myst.maintenance_mechanism == "manual_review"
    assert myst.uninstall_hint is None

    # System app
    chess = by_name["Chess"]
    assert chess.is_system_app is True
    assert chess.signature_status == "apple"
    assert chess.maintenance_mechanism == "system_protected"
    assert chess.uninstall_hint == "Protected system application"

    # Serialization sanity
    as_dict = chrom.to_dict()
    assert as_dict["name"] == "Chromium"
    assert as_dict["total_footprint_bytes"] == chrom.total_footprint_bytes


def test_application_profile_post_init_enforces_non_disposable_invariant():
    """Direct instantiation of ApplicationProfile must still force disposable=False on persistent roles."""
    prof = ApplicationProfile(
        name="TestApp",
        maintenance_mechanism="invalid_mechanism",
        associated_paths=[
            {
                "path": "/Users/u/Library/Application Support/TestApp",
                "role": "cache",  # Misleading hint must be overridden by path classification
                "size_bytes": 100,
                "disposable": True,
            },
            {
                "path": "/Users/u/Library/Preferences/com.test.app.plist",
                "role": "cache",
                "size_bytes": 50,
                "disposable": True,
            },
            {
                "path": "/Users/u/custom_state",
                "role": "other",
                "size_bytes": 25,
                "disposable": True,
            },
        ],
    )
    assert prof.maintenance_mechanism == "manual_review"
    for entry in prof.associated_paths:
        assert entry["disposable"] is False
    assert prof.associated_paths[0]["role"] == "app_support"
    assert prof.associated_paths[1]["role"] == "app_support"
    assert prof.associated_paths[2]["role"] == "other"


# ===========================================================================
# Windows snapshot support
# ===========================================================================


def test_build_app_profiles_windows_registry_services_and_no_signature_fabrication():
    snap = _windows_snapshot()
    profiles = build_app_profiles(snap, sort_by="footprint")
    by_name = {p.name: p for p in profiles}

    acme = by_name["Acme Studio"]
    # Must NOT fabricate signature_status from Registry Publisher on Windows
    assert acme.signature_status == "unknown"
    assert acme.developer == "Acme Corporation"
    assert acme.is_system_app is False
    assert acme.maintenance_mechanism == "windows_uninstaller"
    assert acme.uninstall_hint == r'"C:\Program Files\Acme\Acme Studio\unins000.exe" /SILENT'

    # Storage: 600 MB app + 90 MB cache + 150 MB AppData/Roaming (300 MB bin under install_location ignored)
    assert acme.app_size_bytes == 600 * MB
    assert acme.cache_size_bytes == 90 * MB
    assert acme.associated_data_bytes == 150 * MB
    assert acme.total_footprint_bytes == (600 + 90 + 150) * MB

    by_path = {p["path"]: p for p in acme.associated_paths}
    assert by_path[r"C:\Users\alice\AppData\Roaming\Acme Studio"]["role"] == "app_support"
    assert by_path[r"C:\Users\alice\AppData\Roaming\Acme Studio"]["disposable"] is False
    assert by_path[r"C:\Users\alice\AppData\Local\Acme Studio\Cache"]["role"] == "cache"
    assert by_path[r"C:\Users\alice\AppData\Local\Acme Studio\Cache"]["disposable"] is True
    assert r"C:\Program Files\Acme\Acme Studio\bin" not in by_path

    # Live process, startup entry, and Windows service matched via backslash paths
    assert acme.running is True
    assert acme.process_count == 1
    assert acme.pids == [4012]
    assert acme.cpu_percent == pytest.approx(7.5)
    assert acme.memory_percent == pytest.approx(5.4)
    assert acme.startup_enabled is True
    assert len(acme.startup_entries) == 1
    assert len(acme.background_services) == 1
    assert acme.background_services[0]["name"] == "AcmeUpdateSvc"

    # Windows app without uninstall_string -> manual_review
    portable = by_name["Portable Tool"]
    assert portable.signature_status == "unknown"
    assert portable.maintenance_mechanism == "manual_review"
    assert portable.uninstall_hint == "Review in Windows Settings > Installed apps"

    # Windows system path -> system_protected
    notepad = by_name["Windows Notepad"]
    assert notepad.is_system_app is True
    assert notepad.signature_status == "unknown"
    assert notepad.maintenance_mechanism == "system_protected"


# ===========================================================================
# Sorting modes & invalid sort_by
# ===========================================================================


def test_build_app_profiles_all_sort_modes_and_invalid():
    snap = _macos_snapshot()
    # Add an app with unknown last_used to verify None sorts last under sort_by="last_used"
    snap["applications"].append(
        {
            "name": "Alpha Zero",
            "bundle_id": "com.alpha.zero",
            "path": "/Applications/Alpha Zero.app",
            "app_size_bytes": 10 * MB,
            "last_used": None,
            "associated_paths": [],
        }
    )

    by_footprint = build_app_profiles(snap, sort_by="footprint")
    assert [p.total_footprint_bytes for p in by_footprint] == sorted(
        [p.total_footprint_bytes for p in by_footprint], reverse=True
    )

    by_cache = build_app_profiles(snap, sort_by="cache")
    assert by_cache[0].name == "Chromium"
    assert by_cache[1].name == "GarageBand"

    by_memory = build_app_profiles(snap, sort_by="memory")
    assert by_memory[0].name == "Chromium"
    assert by_memory[1].name == "Homebrewed Tool"

    by_cpu = build_app_profiles(snap, sort_by="cpu")
    assert by_cpu[0].name == "Chromium"
    assert by_cpu[1].name == "Homebrewed Tool"

    by_name = build_app_profiles(snap, sort_by="name")
    assert [p.name for p in by_name] == sorted(p.name for p in by_name)

    by_last_used = build_app_profiles(snap, sort_by="last_used")
    # Oldest last_used_days first (Chess: 2024-01-01), None last (Alpha Zero)
    assert by_last_used[0].name == "Chess"
    assert by_last_used[-1].name == "Alpha Zero"
    assert by_last_used[-1].last_used_days is None

    with pytest.raises(ValueError, match="Invalid sort_by"):
        build_app_profiles(snap, sort_by="invalid_key")


# ===========================================================================
# get_app_profile lookup
# ===========================================================================


def test_get_app_profile_lookup_modes():
    snap = _macos_snapshot()

    # Exact bundle_id (case-insensitive)
    p1 = get_app_profile(snap, "ORG.CHROMIUM.CHROMIUM")
    assert p1 is not None and p1.name == "Chromium"

    # Exact name (case-insensitive)
    p2 = get_app_profile(snap, "garageband")
    assert p2 is not None and p2.bundle_id == "com.apple.garageband10"

    # Substring match on name
    p3 = get_app_profile(snap, "homebrewed")
    assert p3 is not None and p3.name == "Homebrewed Tool"

    # Substring match on bundle_id
    p4 = get_app_profile(snap, "mystery.util")
    assert p4 is not None and p4.name == "Mystery Utility"

    # No match / empty query
    assert get_app_profile(snap, "does-not-exist-xyz") is None
    assert get_app_profile(snap, "") is None
    assert get_app_profile(snap, "   ") is None


# ===========================================================================
# summarize_applications
# ===========================================================================


def test_summarize_applications_totals_and_stale_exclusions():
    snap = _macos_snapshot()
    profiles = build_app_profiles(snap)
    summary = summarize_applications(profiles)

    assert summary["total_apps"] == 5
    assert summary["running_apps"] == 2  # Chromium, Homebrewed Tool
    assert summary["startup_enabled_apps"] == 1  # Chromium
    assert summary["system_apps"] == 1  # Chess
    assert summary["total_footprint_bytes"] == sum(p.total_footprint_bytes for p in profiles)
    assert summary["total_cache_bytes"] == (275 + 120) * MB
    assert summary["total_associated_data_bytes"] == 420 * MB
    # Stale (>= 180d, not running, not system): GarageBand + Mystery Utility = 2
    # Homebrewed Tool is old but running (excluded); Chess is old but system (excluded)
    assert summary["stale_apps_count"] == 2


# ===========================================================================
# Empty / minimal snapshot handling
# ===========================================================================


@pytest.mark.parametrize("empty_snap", [{}, {"applications": []}, {"applications": None}])
def test_empty_and_minimal_snapshots_do_not_crash(empty_snap):
    profiles = build_app_profiles(empty_snap)
    assert profiles == []
    assert get_app_profile(empty_snap, "anything") is None
    summary = summarize_applications(profiles)
    assert summary == {
        "total_apps": 0,
        "running_apps": 0,
        "startup_enabled_apps": 0,
        "system_apps": 0,
        "total_footprint_bytes": 0,
        "total_cache_bytes": 0,
        "total_associated_data_bytes": 0,
        "stale_apps_count": 0,
    }


def test_non_dict_snapshot_returns_empty():
    assert build_app_profiles(None) == []  # type: ignore[arg-type]
