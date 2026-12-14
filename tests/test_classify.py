"""
tests/test_classify.py

Comprehensive read-only unit tests for Analysis/classify.py:
- Ownership & app-state index (build_ownership_index)
- Application caches & developer caches (classify_cache, classify_developer_cache)
- Application Support & device backups (classify_application_support)
- Installers (classify_installer)
- Trash items (classify_trash_item)
- Large files (classify_large_file)
- Unused installed applications (classify_unused_application)
- Startup items (classify_startup_item)
- Snapshot orchestrator & deduplication (classify_snapshot)

All tests use mocked/static fixtures and pytest tmp_path; never touch real user files.
"""

import datetime
import os
import pytest

from Analysis.classify import (
    build_ownership_index,
    classify_application_support,
    classify_cache,
    classify_developer_cache,
    classify_installer,
    classify_large_file,
    classify_log,
    classify_snapshot,
    classify_startup_item,
    classify_trash_item,
    classify_unused_application,
    is_apple_bundle_id,
    is_orphan_eligible_bundle_id,
    is_reverse_dns_bundle_id,
)
from models.cleanup_candidate import CleanupCandidate
from tests import fixtures

MB = fixtures.MB
GB = fixtures.GB
FIXED_NOW = datetime.datetime(2026, 12, 11, 12, 0, 0)


def _date_days_ago(days: int, now: datetime.datetime = FIXED_NOW) -> str:
    return (now.date() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")


def _make_home(tmp_path):
    """Create a minimal synthetic home tree strictly inside tmp_path."""
    home = tmp_path / "home"
    for rel in (
        "Library/Caches",
        "Library/Application Support",
        "Library/Application Support/MobileSync/Backup",
        "Library/LaunchAgents",
        "Library/Logs",
        "Library/CloudStorage",
        "Library/Mobile Documents",
        "Downloads",
        "Documents",
        "Desktop",
        "Movies",
        ".Trash",
    ):
        (home / rel).mkdir(parents=True, exist_ok=True)
    return home


# ---------------------------------------------------------------------------
# 0. Reverse-DNS / Apple bundle ID helpers
# ---------------------------------------------------------------------------


def test_bundle_id_helpers():
    assert is_apple_bundle_id("com.apple.Safari") is True
    assert is_apple_bundle_id("COM.APPLE.helpd") is True
    assert is_apple_bundle_id("com.apple") is True
    assert is_apple_bundle_id("com.applelike.app") is False

    assert is_reverse_dns_bundle_id("com.removed.app") is True
    assert is_reverse_dns_bundle_id("org.mozilla.firefox") is True
    assert is_reverse_dns_bundle_id("io.github.tool") is True
    assert is_reverse_dns_bundle_id("NotABundleId") is False
    assert is_reverse_dns_bundle_id("com.onlytwo") is False
    assert is_reverse_dns_bundle_id("com.bad space.app") is False

    assert is_orphan_eligible_bundle_id("com.removed.app") is True
    assert is_orphan_eligible_bundle_id("com.apple.Safari") is False
    assert is_orphan_eligible_bundle_id("SomeCacheFolder") is False


# ---------------------------------------------------------------------------
# 1. Ownership Index (build_ownership_index)
# ---------------------------------------------------------------------------


def test_build_ownership_index_keys_and_cross_references():
    snap = {
        "applications": [
            {
                "name": "Visual Studio Code",
                "bundle_id": "com.microsoft.VSCode",
                "path": "/Applications/VSCode.app",
                "type": "user_app",
                "last_used": _date_days_ago(10),
            },
            {
                "name": "Notes Plus",
                "bundle_id": "com.example.notesplus",
                "path": "/Applications/Notes Plus.app",
                "type": "user_app",
                "last_used": _date_days_ago(2),
            },
            {
                "name": "Dormant Tool",
                "bundle_id": "com.example.dormant",
                "path": "/Applications/DormantTool.app",
                "type": "user_app",
                "last_used": _date_days_ago(250),
            },
            {
                "name": "NoDate App",
                "bundle_id": "com.example.nodate",
                "path": "/Applications/NoDate.app",
                "type": "user_app",
                "last_used": "Never",
            },
        ],
        "application_inventory": [
            {
                "name": "Dormant Tool",
                "bundle_id": "com.example.dormant",
                "path": "/Applications/DormantTool.app",
                "installed": True,
                "running": False,
                "startup": True,
                "cpu_percent": 1.2,
                "mem_percent": 0.4,
            },
            {
                "display_name": "Inventory Only App",
                "bundle_id": "com.inv.only",
                "path": "/Applications/InventoryOnly.app",
                "installed": True,
                "running": True,
                "startup": False,
                "last_used": _date_days_ago(5),
                "cpu_percent": 3.5,
                "mem_percent": 2.1,
            },
        ],
        "grouped_apps": [
            {
                "name": "VSCode",
                "command": "/Applications/VSCode.app/Contents/MacOS/Electron",
                "cpu": 18.5,
                "mem": 6.0,
                "type": "user_app",
            },
        ],
        "processes": [
            {
                "pid": 101,
                "cpu": 4.0,
                "mem": 1.5,
                "command": "/Applications/Notes Plus.app/Contents/MacOS/Notes Plus",
            },
            {
                "pid": 102,
                "cpu": 2.5,
                "mem": 0.5,
                "command": "/Applications/Notes Plus.app/Contents/MacOS/Notes Plus",
            },
        ],
        "startup_entries": [
            {
                "label": "com.example.notesplus.agent",
                "executable": "/Applications/Notes Plus.app/Contents/Library/LoginItems/helper",
                "binary_exists": True,
                "disabled": False,
                "is_running": False,
            },
            {
                "label": "com.removed.ghost",
                "executable": "/Applications/Removed.app/Contents/MacOS/ghost",
                "binary_exists": False,
                "disabled": False,
                "is_running": False,
            },
        ],
    }

    idx = build_ownership_index(snap, now=FIXED_NOW)

    # Indexed by bundle_id, display name, and .app folder name -> same owner record
    vscode = idx["com.microsoft.vscode"]
    assert idx["visual studio code"] is vscode
    assert idx["vscode"] is vscode
    assert vscode["source"] == "Visual Studio Code"
    assert vscode["installed"] is True
    assert vscode["running"] is True  # cross-referenced from grouped_apps
    assert vscode["cpu_percent"] == pytest.approx(18.5)
    assert vscode["mem_percent"] == pytest.approx(6.0)
    assert vscode["last_used_days"] == 10

    # Cross-referenced from raw processes (aggregated) and startup_entries
    notes = idx["com.example.notesplus"]
    assert idx["notes plus"] is notes
    assert idx["com.example.notesplus.agent"] is notes
    assert notes["installed"] is True
    assert notes["running"] is True
    assert notes["startup_enabled"] is True
    assert notes["cpu_percent"] == pytest.approx(6.5)
    assert notes["mem_percent"] == pytest.approx(2.0)
    assert notes["last_used_days"] == 2

    # Cross-referenced from application_inventory
    dormant = idx["com.example.dormant"]
    assert idx["dormanttool"] is dormant
    assert dormant["installed"] is True
    assert dormant["running"] is False
    assert dormant["startup_enabled"] is True
    assert dormant["last_used_days"] == 250

    inv_only = idx["com.inv.only"]
    assert idx["inventory only app"] is inv_only
    assert idx["inventoryonly"] is inv_only
    assert inv_only["running"] is True
    assert inv_only["last_used_days"] == 5

    # "Never" date stays None (never guessed as 0)
    assert idx["com.example.nodate"]["last_used_days"] is None

    # Orphaned startup entry (binary_exists=False) is NOT indexed as active owner
    assert "com.removed.ghost" not in idx
    assert idx.get("com.does.not.exist") is None


def test_build_ownership_index_deterministic_with_now():
    snap = {
        "applications": [
            {
                "name": "FixedDateApp",
                "bundle_id": "com.fixed.date",
                "path": "/Applications/FixedDateApp.app",
                "last_used": "2026-10-01",
            }
        ]
    }
    idx_a = build_ownership_index(snap, now=datetime.datetime(2026, 12, 11))
    idx_b = build_ownership_index(snap, now=datetime.datetime(2026, 12, 21))

    assert idx_a["com.fixed.date"]["last_used_days"] == 71
    assert idx_b["com.fixed.date"]["last_used_days"] == 81


# ---------------------------------------------------------------------------
# 2. Caches (classify_cache, classify_developer_cache)
# ---------------------------------------------------------------------------


def test_classify_cache_running_app_adds_close_blocker(tmp_path):
    home = _make_home(tmp_path)
    cache_dir = home / "Library" / "Caches" / "org.chromium.Chromium"
    cache_dir.mkdir()

    snap = {
        "applications": [fixtures.resource_heavy_app()],
        "processes": fixtures.processes(),
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "org.chromium.Chromium", "path": str(cache_dir), "size_bytes": 2 * GB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert isinstance(cand, CleanupCandidate)
    assert cand.category == "cache"
    assert cand.safety_tier == "A"
    assert cand.source == "Chromium"
    assert cand.installed_app is True
    assert cand.app_running is True
    assert cand.reconstructible is True
    assert cand.recommended_action == "clear_cache"
    assert "Close Chromium before cleaning this cache." in cand.blockers


def test_classify_cache_closed_app_no_blockers(tmp_path):
    home = _make_home(tmp_path)
    cache_dir = home / "Library" / "Caches" / "com.old.editor"
    cache_dir.mkdir()

    snap = {"applications": [fixtures.stale_app()], "processes": []}
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "com.old.editor", "path": str(cache_dir), "size_bytes": 800 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.safety_tier == "A"
    assert cand.source == "Old Editor"
    assert cand.installed_app is True
    assert cand.app_running is False
    assert cand.reconstructible is True
    assert cand.recommended_action == "clear_cache"
    assert cand.blockers == []


def test_classify_cache_orphaned_reverse_dns(tmp_path):
    home = _make_home(tmp_path)
    cache_dir = home / "Library" / "Caches" / "com.removed.app"
    cache_dir.mkdir()

    idx = build_ownership_index({"applications": [fixtures.normal_app()]}, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "com.removed.app", "path": str(cache_dir), "size_bytes": 500 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "orphaned_cache"
    assert cand.safety_tier == "A"
    assert cand.installed_app is False
    assert cand.app_running is False
    assert cand.startup_enabled is False
    assert cand.reconstructible is True
    assert cand.recommended_action == "clear_cache"
    assert cand.blockers == []


def test_classify_cache_apple_bundle_id_never_orphaned(tmp_path):
    home = _make_home(tmp_path)
    cache_dir = home / "Library" / "Caches" / "com.apple.helpd"
    cache_dir.mkdir()

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "com.apple.helpd", "path": str(cache_dir), "size_bytes": 150 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.category != "orphaned_cache"
    assert cand.safety_tier == "A"
    assert cand.source is None
    assert cand.installed_app is None
    assert cand.app_running is None
    assert any("apple" in ev.lower() for ev in cand.evidence)


def test_classify_cache_unknown_ownership_stays_none(tmp_path):
    home = _make_home(tmp_path)
    cache_dir = home / "Library" / "Caches" / "MysteryCacheBlob"
    cache_dir.mkdir()

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "MysteryCacheBlob", "path": str(cache_dir), "size_bytes": 300 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.safety_tier == "A"
    assert cand.source is None
    assert cand.installed_app is None
    assert cand.app_running is None
    assert cand.startup_enabled is None


def test_classify_cache_shipit_auto_updater_noted_in_evidence(tmp_path):
    home = _make_home(tmp_path)
    shipit_dir = home / "Library" / "Caches" / "com.example.notesplus.ShipIt"
    shipit_dir.mkdir()

    snap = {"applications": [fixtures.normal_app()], "processes": []}
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "com.example.notesplus.ShipIt", "path": str(shipit_dir), "size_bytes": 200 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.safety_tier == "A"
    assert cand.source == "Notes Plus"
    assert cand.installed_app is True
    assert any(".shipit" in ev.lower() and "auto-updater" in ev.lower() for ev in cand.evidence)


def test_classify_cache_vendor_folder_running_chrome_adds_blocker(tmp_path):
    home = _make_home(tmp_path)
    google_cache = home / "Library" / "Caches" / "Google"
    (google_cache / "Chrome").mkdir(parents=True)

    snap = {
        "applications": [
            {
                "name": "Google Chrome",
                "bundle_id": "com.google.Chrome",
                "path": "/Applications/Google Chrome.app",
                "type": "user_app",
                "last_used": _date_days_ago(0),
            }
        ],
        "processes": [
            {
                "pid": 801,
                "cpu": 12.0,
                "mem": 7.5,
                "command": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            }
        ],
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "Google", "path": str(google_cache), "size_bytes": 1200 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.safety_tier == "A"
    assert cand.source == "Google Chrome"
    assert cand.installed_app is True
    assert cand.app_running is True
    assert "Close Google Chrome before cleaning this cache." in cand.blockers


def test_classify_cache_vendor_folder_closed_single_chrome_clear_cache(tmp_path):
    home = _make_home(tmp_path)
    google_cache = home / "Library" / "Caches" / "Google"
    (google_cache / "Chrome").mkdir(parents=True)

    snap = {
        "applications": [
            {
                "name": "Google Chrome",
                "bundle_id": "com.google.Chrome",
                "path": "/Applications/Google Chrome.app",
                "type": "user_app",
                "last_used": _date_days_ago(3),
            }
        ],
        "processes": [],
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "Google", "path": str(google_cache), "size_bytes": 900 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.safety_tier == "A"
    assert cand.source == "Google Chrome"
    assert cand.installed_app is True
    assert cand.app_running is False
    assert cand.recommended_action == "clear_cache"
    assert cand.blockers == []


def test_classify_cache_vendor_folder_multiple_closed_apps_conservative_review(tmp_path):
    home = _make_home(tmp_path)
    google_cache = home / "Library" / "Caches" / "Google"
    (google_cache / "Chrome").mkdir(parents=True)
    (google_cache / "Drive").mkdir(parents=True)

    snap = {
        "applications": [
            {
                "name": "Google Chrome",
                "bundle_id": "com.google.Chrome",
                "path": "/Applications/Google Chrome.app",
                "type": "user_app",
                "last_used": _date_days_ago(5),
            },
            {
                "name": "Google Drive",
                "bundle_id": "com.google.drivefs",
                "path": "/Applications/Google Drive.app",
                "type": "user_app",
                "last_used": _date_days_ago(2),
            },
        ],
        "processes": [],
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "Google", "path": str(google_cache), "size_bytes": 1500 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.safety_tier == "A"
    assert cand.installed_app is True
    assert cand.app_running is False
    assert cand.recommended_action == "review"
    assert "Google Chrome" in (cand.source or "")
    assert "Google Drive" in (cand.source or "")
    assert cand.blockers == []


def test_classify_cache_shared_image_cache_preview_does_not_false_match_apple_preview(tmp_path):
    home = _make_home(tmp_path)
    shared_cache = home / "Library" / "Caches" / "SharedImageCache"
    (shared_cache / "Preview").mkdir(parents=True)

    snap = {
        "applications": [
            {
                "name": "Preview",
                "bundle_id": "com.apple.Preview",
                "path": "/System/Applications/Preview.app",
                "type": "system",
                "last_used": _date_days_ago(1),
            },
            {
                "name": "SharedImageCache Preview",
                "bundle_id": "com.apple.Preview",
                "path": "/System/Applications/Preview.app",
                "type": "system",
                "last_used": _date_days_ago(1),
            },
        ],
        "processes": [],
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "SharedImageCache", "path": str(shared_cache), "size_bytes": 250 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "cache"
    assert cand.source is None
    assert cand.installed_app is None
    assert cand.app_running is None


def test_classify_cache_vendor_folder_never_follows_symlinked_child_dir(tmp_path):
    home = _make_home(tmp_path)
    vendor_cache = home / "Library" / "Caches" / "VendorBox"
    vendor_cache.mkdir(parents=True)
    outside_dir = tmp_path / "outside_target"
    outside_dir.mkdir()
    symlink_child = vendor_cache / "Helper"
    os.symlink(outside_dir, symlink_child)

    # Indexed under "vendorbox helper" (via item_name), while source/bundle_id/folder_name
    # do not start with "vendorbox " — so matching depends strictly on scanning real child dirs.
    snap = {
        "application_inventory": [
            {
                "display_name": "HelperTool",
                "name": "VendorBox Helper",
                "installed": True,
                "running": False,
                "type": "user_app",
            }
        ]
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand_symlink = classify_cache(
        {"name": "VendorBox", "path": str(vendor_cache), "size_bytes": 200 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_symlink is not None
    assert cand_symlink.source is None
    assert cand_symlink.installed_app is None

    # Control: replacing the symlink with a real child directory resolves ownership
    symlink_child.unlink()
    (vendor_cache / "Helper").mkdir()
    cand_real = classify_cache(
        {"name": "VendorBox", "path": str(vendor_cache), "size_bytes": 200 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_real is not None
    assert cand_real.source == "HelperTool"
    assert cand_real.installed_app is True


def test_classify_developer_cache_tradeoff_and_running_blocker(tmp_path):
    home = _make_home(tmp_path)
    npm_dir = home / ".npm"
    npm_dir.mkdir()
    xcode_dir = home / "Library" / "Developer" / "Xcode" / "DerivedData"
    xcode_dir.mkdir(parents=True)

    snap = {
        "applications": [
            {
                "name": "Xcode",
                "bundle_id": "com.apple.dt.Xcode",
                "path": "/Applications/Xcode.app",
                "last_used": _date_days_ago(0),
            }
        ],
        "processes": [
            {
                "pid": 500,
                "cpu": 10.0,
                "mem": 8.0,
                "command": "/Applications/Xcode.app/Contents/MacOS/Xcode",
            }
        ],
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    # Generic developer cache (npm)
    npm_cand = classify_developer_cache(
        {"name": "npm Cache", "path": str(npm_dir), "size_bytes": 1500 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert npm_cand is not None
    assert npm_cand.category == "developer_cache"
    assert npm_cand.safety_tier == "A"
    assert npm_cand.reconstructible is True
    assert npm_cand.recommended_action == "clear_cache"
    assert npm_cand.blockers == []
    assert any("rebuild-time tradeoff" in ev.lower() for ev in npm_cand.evidence)

    # Developer cache owned by a currently running app -> running-app blocker fires
    xcode_cand = classify_developer_cache(
        {
            "name": "Xcode DerivedData",
            "path": str(xcode_dir),
            "bundle_id": "com.apple.dt.Xcode",
            "size_bytes": 4 * GB,
        },
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert xcode_cand is not None
    assert xcode_cand.category == "developer_cache"
    assert xcode_cand.safety_tier == "A"
    assert xcode_cand.app_running is True
    assert "Close Xcode before cleaning this cache." in xcode_cand.blockers
    assert any("rebuild-time tradeoff" in ev.lower() for ev in xcode_cand.evidence)


@pytest.mark.parametrize("target_kind", ["documents", "system"])
def test_classify_cache_symlink_to_protected_dir_is_blocked_tier_d(tmp_path, target_kind):
    home = _make_home(tmp_path)
    link_path = home / "Library" / "Caches" / "com.evil.symlink"
    if target_kind == "documents":
        dest = home / "Documents"
    else:
        dest = "/System/Library"
    os.symlink(dest, link_path)

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_cache(
        {"name": "com.evil.symlink", "path": str(link_path), "size_bytes": 100 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.safety_tier == "D"
    assert cand.protected is True
    assert cand.recommended_action is None
    assert len(cand.blockers) >= 1


# ---------------------------------------------------------------------------
# 3. Application Support & Device Backups (classify_application_support)
# ---------------------------------------------------------------------------


def test_classify_application_support_standard_persistent_state(tmp_path):
    home = _make_home(tmp_path)
    app_sup = home / "Library" / "Application Support" / "Notes Plus"
    app_sup.mkdir()

    idx = build_ownership_index({"applications": [fixtures.normal_app()]}, now=FIXED_NOW)

    cand = classify_application_support(
        {"name": "Notes Plus", "path": str(app_sup), "size_bytes": 600 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "app_support"
    assert cand.safety_tier == "C"
    assert cand.source == "Notes Plus"
    assert cand.installed_app is True
    assert cand.persistent_state is True
    assert cand.reconstructible is False
    assert cand.reversible is False
    assert cand.protected is False
    assert cand.recommended_action == "review"


def test_classify_application_support_orphaned_requires_review(tmp_path):
    home = _make_home(tmp_path)
    app_sup = home / "Library" / "Application Support" / "com.removed.app"
    app_sup.mkdir()

    idx = build_ownership_index({"applications": [fixtures.normal_app()]}, now=FIXED_NOW)

    cand = classify_application_support(
        {"name": "com.removed.app", "path": str(app_sup), "size_bytes": 400 * MB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "app_support"
    assert cand.safety_tier == "C"
    assert cand.installed_app is False
    assert cand.app_running is False
    assert cand.persistent_state is True
    assert cand.reconstructible is False
    assert cand.recommended_action == "review"
    assert any("surviving user state" in ev.lower() for ev in cand.evidence)


@pytest.mark.parametrize(
    "rel_browser_dir",
    [
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Firefox/Profiles/abc.default",
        "Library/Application Support/Arc",
        "Library/Application Support/BraveSoftware",
    ],
)
def test_classify_application_support_browser_profile_protected_tier_d(tmp_path, rel_browser_dir):
    home = _make_home(tmp_path)
    browser_dir = home / rel_browser_dir
    browser_dir.mkdir(parents=True, exist_ok=True)

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_application_support(
        {"name": browser_dir.name, "path": str(browser_dir), "size_bytes": 2 * GB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.safety_tier == "D"
    assert cand.protected is True
    assert cand.recommended_action is None
    assert len(cand.blockers) >= 1


def test_classify_application_support_device_backup_protected_native_management(tmp_path):
    home = _make_home(tmp_path)
    backup_dir = home / "Library" / "Application Support" / "MobileSync" / "Backup" / "00008101-UDID"
    backup_dir.mkdir(parents=True)

    idx = build_ownership_index({}, now=FIXED_NOW)

    # Path-detected without explicit kind
    cand = classify_application_support(
        {"name": "iPhone Backup", "path": str(backup_dir), "size_bytes": 18 * GB},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "device_backup"
    assert cand.safety_tier == "D"
    assert cand.protected is True
    assert cand.persistent_state is True
    assert cand.reconstructible is False
    assert cand.recommended_action == "open_native_management"
    assert any("cannot be cleaned automatically" in b.lower() for b in cand.blockers)

    # Explicit kind="device_backup" on valid backup path
    cand2 = classify_application_support(
        {
            "name": "iPad Backup",
            "path": str(backup_dir),
            "kind": "device_backup",
            "size_bytes": 12 * GB,
        },
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand2 is not None
    assert cand2.category == "device_backup"
    assert cand2.safety_tier == "D"
    assert cand2.protected is True
    assert cand2.recommended_action == "open_native_management"


@pytest.mark.parametrize(
    "bad_path_builder",
    [
        lambda home: f"{home}/Library/Application Support/MobileSync/Backup/../../Documents/secret",
        lambda home: f"{home}/Library/Application Support/MobileSync/Backup/../other",
        lambda home: "/System/Library/CoreServices",
        lambda home: f"{home}/Documents/not_a_backup",
    ],
)
def test_classify_application_support_device_backup_no_preservation_bypass(tmp_path, bad_path_builder):
    home = _make_home(tmp_path)
    bad_path = bad_path_builder(home)
    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_application_support(
        {
            "name": "Spoofed Backup",
            "path": bad_path,
            "kind": "device_backup",
            "size_bytes": 5 * GB,
        },
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "device_backup"
    assert cand.safety_tier == "D"
    assert cand.protected is True
    assert cand.recommended_action is None
    assert len(cand.blockers) >= 1


# ---------------------------------------------------------------------------
# 4. Installers (classify_installer)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("filename", ["NotesPlus-2.1.dmg", "NotesPlus-2.1.pkg"])
def test_classify_installer_verified_bundle_id_match(tmp_path, filename):
    home = _make_home(tmp_path)
    inst_path = home / "Downloads" / filename
    inst_path.write_bytes(b"installer")

    idx = build_ownership_index({"applications": [fixtures.normal_app()]}, now=FIXED_NOW)

    cand = classify_installer(
        {
            "name": filename,
            "path": str(inst_path),
            "size_bytes": 350 * MB,
            "days_old": 90,
            "verified_bundle_id": "com.example.notesplus",
        },
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "installer"
    assert cand.safety_tier == "B"
    assert cand.source == "Notes Plus"
    assert cand.installed_app is True
    assert cand.recommended_action == "move_to_trash"
    assert cand.reversible is True
    assert any("verified bundle identity" in ev.lower() for ev in cand.evidence)


def test_classify_installer_filename_only_similarity_downgraded_to_review(tmp_path):
    home = _make_home(tmp_path)
    dmg_path = home / "Downloads" / "GoogleChrome-old.dmg"
    dmg_path.write_bytes(b"dmg")

    snap = {
        "applications": [
            {
                "name": "Google Chrome",
                "bundle_id": "com.google.Chrome",
                "path": "/Applications/Google Chrome.app",
                "last_used": _date_days_ago(1),
            }
        ]
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand = classify_installer(
        {
            "name": "GoogleChrome-old.dmg",
            "path": str(dmg_path),
            "size_bytes": 250 * MB,
            "days_old": 120,
        },
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "installer"
    assert cand.source is None
    assert cand.installed_app is None
    assert cand.recommended_action == "review"
    assert any("unverified" in ev.lower() and "filename" in ev.lower() for ev in cand.evidence)


def test_classify_installer_recent_vs_old_unmatched_dmg_in_downloads(tmp_path):
    home = _make_home(tmp_path)
    recent_dmg = home / "Downloads" / "FreshTool.dmg"
    old_dmg = home / "Downloads" / "OldTool.dmg"
    recent_dmg.write_bytes(b"a")
    old_dmg.write_bytes(b"b")

    idx = build_ownership_index({"applications": [fixtures.normal_app()]}, now=FIXED_NOW)

    cand_recent = classify_installer(
        {"name": "FreshTool.dmg", "path": str(recent_dmg), "size_bytes": 200 * MB, "days_old": 10},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_recent is not None
    assert cand_recent.category == "installer"
    assert cand_recent.source is None
    assert cand_recent.installed_app is None
    assert cand_recent.recommended_action == "review"

    cand_old = classify_installer(
        {"name": "OldTool.dmg", "path": str(old_dmg), "size_bytes": 200 * MB, "days_old": 30},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_old is not None
    assert cand_old.category == "installer"
    assert cand_old.source is None
    assert cand_old.installed_app is None
    assert cand_old.recommended_action == "move_to_trash"


def test_classify_installer_old_large_iso_in_downloads_is_review(tmp_path):
    home = _make_home(tmp_path)
    iso_path = home / "Downloads" / "ubuntu-24.04.iso"
    iso_path.write_bytes(b"iso")

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_installer(
        {"name": "ubuntu-24.04.iso", "path": str(iso_path), "size_bytes": 6 * GB, "days_old": 180},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "installer"
    assert cand.safety_tier == "B"
    assert cand.recommended_action == "review"


# ---------------------------------------------------------------------------
# 5. Trash (classify_trash_item)
# ---------------------------------------------------------------------------


def test_classify_trash_item_recent_is_informational(tmp_path):
    home = _make_home(tmp_path)
    item = home / ".Trash" / "recent.zip"
    item.write_bytes(b"x")

    cand = classify_trash_item(
        {"name": "recent.zip", "path": str(item), "size_bytes": 100 * MB, "age_days": 3},
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "trash"
    assert cand.safety_tier == "B"
    assert cand.recommended_action is None
    assert cand.reversible is False
    assert any(
        "configurable" in ev.lower() and "not an apple-defined rule" in ev.lower()
        for ev in cand.evidence
    )


@pytest.mark.parametrize("age_days", [7, 15, 29])
def test_classify_trash_item_medium_age_low_priority_review(tmp_path, age_days):
    home = _make_home(tmp_path)
    item = home / ".Trash" / f"mid-{age_days}.bin"
    item.write_bytes(b"x")

    cand = classify_trash_item(
        {"name": item.name, "path": str(item), "size_bytes": 500 * MB, "age_days": age_days},
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "trash"
    assert cand.recommended_action == "review"
    assert cand.reversible is False
    assert any("low-priority review" in ev.lower() for ev in cand.evidence)


@pytest.mark.parametrize("age_days", [30, 90])
def test_classify_trash_item_old_strong_candidate_requires_confirmation(tmp_path, age_days):
    home = _make_home(tmp_path)
    item = home / ".Trash" / f"old-{age_days}.mov"
    item.write_bytes(b"x")

    cand = classify_trash_item(
        {"name": item.name, "path": str(item), "size_bytes": 2 * GB, "age_days": age_days},
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "trash"
    assert cand.recommended_action == "review"
    assert cand.reversible is False
    assert any(
        "strong cleanup candidate" in ev.lower() and "explicit confirmation" in ev.lower()
        for ev in cand.evidence
    )


def test_classify_trash_item_unknown_age_review(tmp_path):
    home = _make_home(tmp_path)
    item = home / ".Trash" / "mystery_folder"
    item.mkdir()

    cand = classify_trash_item(
        {"name": "mystery_folder", "path": str(item), "size_bytes": 300 * MB},
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "trash"
    assert cand.target_type == "directory"
    assert cand.age_days is None
    assert cand.recommended_action == "review"
    assert cand.reversible is False
    assert any("unknown age" in ev.lower() for ev in cand.evidence)


def test_classify_log_standard_and_protected(tmp_path):
    home = _make_home(tmp_path)
    user_log = home / "Library" / "Logs" / "app.log"
    user_log.write_text("log")

    cand = classify_log(
        {"name": "app.log", "path": str(user_log), "size_bytes": 60 * MB, "age_days": 14},
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "log"
    assert cand.safety_tier == "A"
    assert cand.target_type == "file"
    assert cand.reconstructible is True
    assert cand.reversible is True
    assert cand.recommended_action == "move_to_trash"

    sys_log = classify_log(
        {"name": "system.log", "path": "/private/var/log/system.log", "size_bytes": 60 * MB},
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert sys_log is not None
    assert sys_log.safety_tier == "D"
    assert sys_log.protected is True
    assert sys_log.recommended_action is None
    assert len(sys_log.blockers) >= 1


# ---------------------------------------------------------------------------
# 6. Large Files (classify_large_file)
# ---------------------------------------------------------------------------


def test_classify_large_file_recent_personal_video_no_cleanup(tmp_path):
    home = _make_home(tmp_path)
    video = home / "Movies" / "edit_final_4k.mov"
    video.write_bytes(b"v")

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_large_file(
        {"name": "edit_final_4k.mov", "path": str(video), "size_bytes": 24 * GB, "age_days": 1},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "personal_file"
    assert cand.safety_tier == "D"
    assert cand.protected is False
    assert cand.size_bytes == 24 * GB
    assert cand.recommended_action is None


@pytest.mark.parametrize("folder", ["Documents", "Desktop"])
def test_classify_large_file_protected_documents_or_desktop(tmp_path, folder):
    home = _make_home(tmp_path)
    doc = home / folder / "archive_project.mov"
    doc.write_bytes(b"d")

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_large_file(
        {"name": doc.name, "path": str(doc), "size_bytes": 10 * GB, "age_days": 400},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand is not None
    assert cand.category == "personal_file"
    assert cand.safety_tier == "D"
    assert cand.protected is True
    assert cand.recommended_action is None
    assert len(cand.blockers) >= 1


def test_classify_large_file_cloud_backed_offload_and_safety_guards(tmp_path):
    home = _make_home(tmp_path)
    cloud_file = home / "Library" / "CloudStorage" / "GoogleDrive-user" / "footage.mov"
    cloud_file.parent.mkdir(parents=True, exist_ok=True)
    cloud_file.write_bytes(b"c")

    fake_cloud = home / "Downloads" / "foo" / "Library" / "CloudStorage" / "video.mov"
    fake_cloud.parent.mkdir(parents=True, exist_ok=True)
    fake_cloud.write_bytes(b"f")

    idx = build_ownership_index({}, now=FIXED_NOW)

    # Legitimate cloud-backed file -> Tier D cloud_backed, offload
    cand_cloud = classify_large_file(
        {"name": "footage.mov", "path": str(cloud_file), "size_bytes": 5 * GB, "age_days": 100},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_cloud is not None
    assert cand_cloud.category == "cloud_backed"
    assert cand_cloud.safety_tier == "D"
    assert cand_cloud.protected is True
    assert cand_cloud.recommended_action == "offload"
    assert len(cand_cloud.blockers) >= 1

    # Traversal inside CloudStorage/.. -> protected, recommended_action=None (no offload bypass)
    traversal_path = f"{home}/Library/CloudStorage/GoogleDrive-user/../../Documents/secret.mov"
    cand_trav = classify_large_file(
        {"name": "secret.mov", "path": traversal_path, "size_bytes": 5 * GB, "age_days": 100},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_trav is not None
    assert cand_trav.safety_tier == "D"
    assert cand_trav.protected is True
    assert cand_trav.recommended_action is None
    assert cand_trav.category != "cloud_backed"

    # Fake nested Library/CloudStorage inside ~/Downloads -> NOT misclassified as cloud_backed
    cand_fake = classify_large_file(
        {"name": "video.mov", "path": str(fake_cloud), "size_bytes": 5 * GB, "age_days": 100},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_fake is not None
    assert cand_fake.category != "cloud_backed"
    assert cand_fake.category == "personal_file"
    assert cand_fake.protected is False


def test_classify_large_file_delegates_old_iso_and_archive_in_downloads(tmp_path):
    home = _make_home(tmp_path)
    iso_file = home / "Downloads" / "debian-12.iso"
    zip_file = home / "Downloads" / "dataset-dump.zip"
    iso_file.write_bytes(b"i")
    zip_file.write_bytes(b"z")

    idx = build_ownership_index({}, now=FIXED_NOW)

    cand_iso = classify_large_file(
        {"name": "debian-12.iso", "path": str(iso_file), "size_bytes": 8 * GB, "age_days": 120},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_iso is not None
    assert cand_iso.category == "installer"
    assert cand_iso.safety_tier == "B"
    assert cand_iso.recommended_action == "review"

    cand_zip = classify_large_file(
        {"name": "dataset-dump.zip", "path": str(zip_file), "size_bytes": 4 * GB, "age_days": 120},
        idx,
        home_dir=str(home),
        now=FIXED_NOW,
    )
    assert cand_zip is not None
    assert cand_zip.category == "archive"
    assert cand_zip.safety_tier == "B"
    assert cand_zip.recommended_action == "review"


# ---------------------------------------------------------------------------
# 7. Unused Applications (classify_unused_application)
# ---------------------------------------------------------------------------


def test_classify_unused_application_skips_system_small_and_recent(tmp_path):
    home = _make_home(tmp_path)
    idx = build_ownership_index({}, now=FIXED_NOW)

    # System app (by type and by /System path)
    assert (
        classify_unused_application(fixtures.system_app(), idx, home_dir=str(home), now=FIXED_NOW)
        is None
    )
    assert (
        classify_unused_application(
            {
                "name": "SystemTool",
                "path": "/System/Applications/SystemTool.app",
                "total_size_mb": 3000.0,
                "last_used": _date_days_ago(500),
            },
            idx,
            home_dir=str(home),
            now=FIXED_NOW,
        )
        is None
    )

    # Below 500 MB threshold
    assert (
        classify_unused_application(
            {
                "name": "TinyApp",
                "path": "/Applications/TinyApp.app",
                "total_size_mb": 200.0,
                "last_used": _date_days_ago(400),
            },
            idx,
            home_dir=str(home),
            now=FIXED_NOW,
        )
        is None
    )

    # Used within 180 days
    assert (
        classify_unused_application(
            {
                "name": "RecentBigApp",
                "path": "/Applications/RecentBigApp.app",
                "total_size_mb": 2500.0,
                "last_used": _date_days_ago(90),
            },
            idx,
            home_dir=str(home),
            now=FIXED_NOW,
        )
        is None
    )


def test_classify_unused_application_large_stale_and_strong_signal(tmp_path):
    home = _make_home(tmp_path)

    stale = {
        "name": "Old Editor",
        "bundle_id": "com.old.editor",
        "path": "/Applications/Old Editor.app",
        "app_size_mb": 900.0,
        "total_size_mb": 900.0,
        "data_size_mb": 0.0,
        "associated_paths": [],
        "last_used": _date_days_ago(250),
    }
    huge_ancient = {
        "name": "Giant Studio",
        "bundle_id": "com.giant.studio",
        "path": "/Applications/Giant Studio.app",
        "total_size_mb": 3072.0,
        "data_size_mb": 0.0,
        "associated_paths": [],
        "last_used": _date_days_ago(500),
    }
    idx = build_ownership_index({"applications": [stale, huge_ancient]}, now=FIXED_NOW)

    cand = classify_unused_application(stale, idx, home_dir=str(home), now=FIXED_NOW)
    assert cand is not None
    assert cand.category == "installed_app"
    assert cand.safety_tier == "B"
    assert cand.recommended_action == "review"
    assert cand.size_bytes == round(900.0 * MB)
    assert cand.estimated_reclaim_bytes == round(900.0 * MB)
    assert cand.last_used_days == 250
    assert cand.app_running is False
    assert cand.startup_enabled is False
    assert cand.blockers == []

    cand_strong = classify_unused_application(huge_ancient, idx, home_dir=str(home), now=FIXED_NOW)
    assert cand_strong is not None
    assert cand_strong.size_bytes == round(3072.0 * MB)
    assert cand_strong.recommended_action == "review"
    assert any("strong unused-application signal" in ev.lower() for ev in cand_strong.evidence)


def test_classify_unused_application_running_or_startup_attaches_blocker(tmp_path):
    home = _make_home(tmp_path)
    running_app = {
        "name": "Background Suite",
        "bundle_id": "com.bg.suite",
        "path": "/Applications/Background Suite.app",
        "total_size_mb": 1200.0,
        "last_used": _date_days_ago(300),
    }
    startup_app = {
        "name": "Login Suite",
        "bundle_id": "com.login.suite",
        "path": "/Applications/Login Suite.app",
        "total_size_mb": 1200.0,
        "last_used": _date_days_ago(300),
    }
    snap = {
        "applications": [running_app, startup_app],
        "processes": [
            {
                "pid": 900,
                "cpu": 1.0,
                "mem": 2.0,
                "command": "/Applications/Background Suite.app/Contents/MacOS/Background Suite",
            }
        ],
        "startup_entries": [
            {
                "label": "com.login.suite.launcher",
                "executable": "/Applications/Login Suite.app/Contents/MacOS/launcher",
                "binary_exists": True,
                "disabled": False,
                "is_running": False,
            }
        ],
    }
    idx = build_ownership_index(snap, now=FIXED_NOW)

    cand_run = classify_unused_application(running_app, idx, home_dir=str(home), now=FIXED_NOW)
    assert cand_run is not None
    assert cand_run.app_running is True
    assert cand_run.recommended_action is None
    assert any("currently running" in b.lower() for b in cand_run.blockers)

    cand_start = classify_unused_application(startup_app, idx, home_dir=str(home), now=FIXED_NOW)
    assert cand_start is not None
    assert cand_start.startup_enabled is True
    assert cand_start.recommended_action is None
    assert any("startup item" in b.lower() for b in cand_start.blockers)


def test_classify_unused_application_spotlight_never_guarded(tmp_path):
    home = _make_home(tmp_path)

    never_with_data = {
        "name": "Big Suite",
        "bundle_id": "com.big.suite",
        "path": "/Applications/Big Suite.app",
        "total_size_mb": 2048.0,
        "data_size_mb": 250.0,
        "last_used": "Never",
    }
    never_clean = {
        "name": "Unused Clean",
        "bundle_id": "com.unused.clean",
        "path": "/Applications/Unused Clean.app",
        "total_size_mb": 1024.0,
        "data_size_mb": 5.0,
        "last_used": "Never",
    }
    idx = build_ownership_index({"applications": [never_with_data, never_clean]}, now=FIXED_NOW)

    cand_data = classify_unused_application(never_with_data, idx, home_dir=str(home), now=FIXED_NOW)
    assert cand_data is not None
    assert cand_data.last_used_days is None
    assert cand_data.recommended_action is None
    assert any("unreliable" in ev.lower() for ev in cand_data.evidence)
    assert any("associated data" in b.lower() for b in cand_data.blockers)

    cand_clean = classify_unused_application(never_clean, idx, home_dir=str(home), now=FIXED_NOW)
    assert cand_clean is not None
    assert cand_clean.recommended_action == "review"
    assert cand_clean.blockers == []
    assert any("spotlight" in ev.lower() for ev in cand_clean.evidence)


# ---------------------------------------------------------------------------
# 8. Startup Items (classify_startup_item)
# ---------------------------------------------------------------------------


def test_classify_startup_item_orphaned_user_launch_agent(tmp_path):
    home = _make_home(tmp_path)
    plist = home / "Library" / "LaunchAgents" / "com.removed.updater.plist"
    plist.write_text("<plist/>")

    entry = fixtures.orphaned_startup_entry()
    entry["plist_path"] = str(plist)
    idx = build_ownership_index({}, now=FIXED_NOW)

    cand = classify_startup_item(entry, idx, home_dir=str(home))
    assert cand is not None
    assert cand.category == "startup_item"
    assert cand.safety_tier == "B"
    assert cand.recommended_action == "disable_startup"
    assert cand.reversible is True
    assert cand.installed_app is False
    assert cand.app_running is False
    assert cand.blockers == []


def test_classify_startup_item_admin_daemon_and_symlink_add_admin_blocker(tmp_path):
    home = _make_home(tmp_path)
    idx = build_ownership_index({}, now=FIXED_NOW)

    # Direct /Library/LaunchDaemons plist
    daemon_entry = fixtures.orphaned_startup_entry()
    daemon_entry["plist_path"] = "/Library/LaunchDaemons/com.removed.daemon.plist"
    daemon_entry["type"] = "system_daemon"

    cand_daemon = classify_startup_item(daemon_entry, idx, home_dir=str(home))
    assert cand_daemon is not None
    assert cand_daemon.safety_tier == "B"
    assert cand_daemon.protected is False
    assert any("administrator privileges" in b.lower() for b in cand_daemon.blockers)

    # Symlink in ~/Library/LaunchAgents -> /Library/LaunchDaemons/y.plist
    symlink_plist = home / "Library" / "LaunchAgents" / "x.plist"
    os.symlink("/Library/LaunchDaemons/y.plist", symlink_plist)
    sym_entry = fixtures.orphaned_startup_entry()
    sym_entry["plist_path"] = str(symlink_plist)
    sym_entry["type"] = "user_agent"

    cand_sym = classify_startup_item(sym_entry, idx, home_dir=str(home))
    assert cand_sym is not None
    assert cand_sym.safety_tier == "B"
    assert any("administrator privileges" in b.lower() for b in cand_sym.blockers)


def test_classify_startup_item_system_launch_daemon_protected_tier_d(tmp_path):
    home = _make_home(tmp_path)
    idx = build_ownership_index({}, now=FIXED_NOW)

    sys_entry = fixtures.orphaned_startup_entry()
    sys_entry["plist_path"] = "/System/Library/LaunchDaemons/com.apple.removed.plist"
    sys_entry["type"] = "system_daemon"

    cand = classify_startup_item(sys_entry, idx, home_dir=str(home))
    assert cand is not None
    assert cand.safety_tier == "D"
    assert cand.protected is True
    assert cand.recommended_action is None
    assert len(cand.blockers) >= 1


def test_classify_startup_item_heavy_rarely_used_disclaims_boot_time(tmp_path):
    home = _make_home(tmp_path)
    plist = home / "Library" / "LaunchAgents" / "com.old.editor.helper.plist"
    plist.write_text("<plist/>")

    stale = fixtures.stale_app()
    stale["last_used"] = _date_days_ago(200)
    idx = build_ownership_index({"applications": [stale]}, now=FIXED_NOW)

    entry = fixtures.startup_entry(
        label="com.old.editor.helper",
        plist_path=str(plist),
        executable="/Applications/Old Editor.app/Contents/MacOS/helper",
        binary_exists=True,
        disabled=False,
        is_running=True,
        cpu=12.5,
        mem=3.4,
    )

    cand = classify_startup_item(entry, idx, home_dir=str(home))
    assert cand is not None
    assert cand.category == "startup_item"
    assert cand.safety_tier == "B"
    assert cand.source == "Old Editor"
    assert cand.recommended_action == "disable_startup"
    assert cand.reversible is True
    assert any("boot-time" in ev.lower() and "does not measure" in ev.lower() for ev in cand.evidence)


# ---------------------------------------------------------------------------
# 9. Snapshot Orchestrator (classify_snapshot)
# ---------------------------------------------------------------------------


def test_classify_snapshot_full_categories_dedup_and_determinism(tmp_path):
    real_home = _make_home(tmp_path)
    # Create an alias symlink pointing to real_home to verify home-root alias dedup
    # (mirrors macOS /var/... vs /private/var/... aliasing cleanly on any platform).
    alias_home = tmp_path / "alias_home"
    os.symlink(real_home, alias_home)

    # Create concrete files/dirs inside real_home
    backup_dir = real_home / "Library" / "Application Support" / "MobileSync" / "Backup" / "dev1"
    backup_dir.mkdir(parents=True)
    npm_dir = real_home / ".npm"
    npm_dir.mkdir()
    cache_running = real_home / "Library" / "Caches" / "org.chromium.Chromium"
    cache_running.mkdir()
    cache_orphan = real_home / "Library" / "Caches" / "com.removed.orphan"
    cache_orphan.mkdir()
    app_sup = real_home / "Library" / "Application Support" / "Notes Plus"
    app_sup.mkdir()
    inst_dmg = real_home / "Downloads" / "OldApp.dmg"
    inst_dmg.write_bytes(b"dmg")
    arch_zip = real_home / "Downloads" / "old_export.zip"
    arch_zip.write_bytes(b"zip")
    trash_item = real_home / ".Trash" / "old_trash.mov"
    trash_item.write_bytes(b"t")
    log_item = real_home / "Library" / "Logs" / "app.log"
    log_item.write_text("log")
    doc_large = real_home / "Documents" / "important.mov"
    doc_large.write_bytes(b"doc")
    cloud_file = real_home / "Library" / "CloudStorage" / "Drive" / "synced.mov"
    cloud_file.parent.mkdir(parents=True)
    cloud_file.write_bytes(b"cloud")
    orphan_plist = real_home / "Library" / "LaunchAgents" / "com.removed.updater.plist"
    orphan_plist.write_text("<plist/>")

    # Two distinct symlinks pointing to the SAME target file must NOT be collapsed.
    shared_target = real_home / "Downloads" / "shared_payload.dmg"
    shared_target.write_bytes(b"shared")
    link_one = real_home / "Downloads" / "alias_one.dmg"
    link_two = real_home / "Downloads" / "alias_two.dmg"
    os.symlink(shared_target, link_one)
    os.symlink(shared_target, link_two)

    # Overlapping installer expressed via alias_home in installers and real_home in large_files
    # (plus /var vs /private/var alias check when tmp_path is under /private/var).
    resolved_home = os.path.realpath(str(real_home))
    alias_inst_path = str(alias_home / "Downloads" / "OldApp.dmg")
    real_inst_path = os.path.join(resolved_home, "Downloads", "OldApp.dmg")

    stale_app = fixtures.stale_app()
    stale_app["last_used"] = _date_days_ago(400)

    orphan_startup = fixtures.orphaned_startup_entry()
    orphan_startup["plist_path"] = str(orphan_plist)

    snap = {
        "applications": [
            fixtures.normal_app(),
            fixtures.resource_heavy_app(),
            stale_app,
            fixtures.system_app(),
        ],
        "processes": fixtures.processes(),
        "startup_entries": [orphan_startup],
        "files": {
            "device_backups": [
                {"name": "iPhone Backup", "path": str(backup_dir), "size_bytes": 10 * GB}
            ],
            "developer_caches": [
                {"name": "npm Cache", "path": str(npm_dir), "size_bytes": 1500 * MB}
            ],
            "caches": [
                {"name": "org.chromium.Chromium", "path": str(cache_running), "size_bytes": 2 * GB},
                {"name": "com.removed.orphan", "path": str(cache_orphan), "size_bytes": 400 * MB},
            ],
            "application_support": [
                {"name": "Notes Plus", "path": str(app_sup), "size_bytes": 300 * MB},
                # Duplicate of device backup path: device_backup must win
                {"name": "dev1", "path": str(backup_dir), "size_bytes": 10 * GB},
            ],
            "downloads": {
                "installers": [
                    {
                        "name": "OldApp.dmg",
                        "path": alias_inst_path,
                        "size_bytes": 400 * MB,
                        "days_old": 120,
                    },
                    {
                        "name": "alias_one.dmg",
                        "path": str(link_one),
                        "size_bytes": 100 * MB,
                        "days_old": 90,
                    },
                    {
                        "name": "alias_two.dmg",
                        "path": str(link_two),
                        "size_bytes": 100 * MB,
                        "days_old": 90,
                    },
                ],
                "archives": [
                    {
                        "name": "old_export.zip",
                        "path": str(arch_zip),
                        "size_bytes": 1200 * MB,
                        "days_old": 90,
                    }
                ],
            },
            "trash": [
                {
                    "name": "old_trash.mov",
                    "path": str(trash_item),
                    "size_bytes": 2 * GB,
                    "age_days": 45,
                }
            ],
            "logs": [
                {"name": "app.log", "path": str(log_item), "size_bytes": 80 * MB, "age_days": 20}
            ],
            "large_files": [
                # Duplicate of OldApp.dmg via resolved home path -> must deduplicate
                {
                    "name": "OldApp.dmg",
                    "path": real_inst_path,
                    "size_bytes": 400 * MB,
                    "days_old": 120,
                },
                {
                    "name": "important.mov",
                    "path": str(doc_large),
                    "size_bytes": 12 * GB,
                    "days_old": 200,
                },
                {
                    "name": "synced.mov",
                    "path": str(cloud_file),
                    "size_bytes": 5 * GB,
                    "days_old": 100,
                },
            ],
        },
    }

    run1 = classify_snapshot(snap, home_dir=str(alias_home), now=FIXED_NOW)
    run2 = classify_snapshot(snap, home_dir=str(alias_home), now=FIXED_NOW)

    # Determinism with fixed now
    assert [c.to_dict() for c in run1] == [c.to_dict() for c in run2]

    categories = {c.category for c in run1}
    expected_categories = {
        "device_backup",
        "developer_cache",
        "cache",
        "orphaned_cache",
        "app_support",
        "installer",
        "archive",
        "trash",
        "log",
        "personal_file",
        "cloud_backed",
        "installed_app",
        "startup_item",
    }
    assert expected_categories.issubset(categories)

    # Overlapping OldApp.dmg (alias_home vs resolved_home across installers & large_files)
    # deduplicated once and kept as installer
    oldapp_cands = [c for c in run1 if os.path.basename(c.target) == "OldApp.dmg"]
    assert len(oldapp_cands) == 1
    assert oldapp_cands[0].category == "installer"

    # Overlapping device_backup vs application_support kept once as device_backup
    backup_cands = [c for c in run1 if c.target == str(backup_dir)]
    assert len(backup_cands) == 1
    assert backup_cands[0].category == "device_backup"

    # Distinct symlinks pointing to the same target are NOT collapsed
    link_targets = {c.target for c in run1 if os.path.basename(c.target) in ("alias_one.dmg", "alias_two.dmg")}
    assert link_targets == {str(link_one), str(link_two)}


def test_classify_snapshot_var_vs_private_var_home_dedup(tmp_path):
    """Verify /var vs /private/var home aliasing deduplicates when applicable on macOS."""
    home = _make_home(tmp_path)
    dmg = home / "Downloads" / "overlap.dmg"
    dmg.write_bytes(b"dmg")

    resolved = os.path.realpath(str(home))
    if resolved.startswith("/private/var/"):
        var_home = resolved[len("/private"):]
        var_dmg = os.path.join(var_home, "Downloads", "overlap.dmg")
        priv_dmg = os.path.join(resolved, "Downloads", "overlap.dmg")
        home_arg = var_home
    else:
        alias = tmp_path / "var_alias"
        os.symlink(home, alias)
        var_dmg = str(alias / "Downloads" / "overlap.dmg")
        priv_dmg = os.path.join(resolved, "Downloads", "overlap.dmg")
        home_arg = str(alias)

    snap = {
        "files": {
            "downloads": {
                "installers": [
                    {"name": "overlap.dmg", "path": var_dmg, "size_bytes": 500 * MB, "days_old": 60}
                ]
            },
            "large_files": [
                {"name": "overlap.dmg", "path": priv_dmg, "size_bytes": 500 * MB, "days_old": 60}
            ],
        }
    }

    cands = classify_snapshot(snap, home_dir=home_arg, now=FIXED_NOW)
    assert len(cands) == 1
    assert cands[0].category == "installer"
