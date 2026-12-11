import pytest

from Analysis import cleanup as CL
import fixtures as F

MB = 1024 ** 2


def installer(days, size_mb):
    i = F.old_installer()
    i.update(days_old=days, size_mb=size_mb, size_bytes=int(size_mb * MB))
    return i


@pytest.mark.parametrize("days,size,expected", [
    (200, 400, "high"), (45, 400, "medium"), (2, 400, "low"), (200, 1, None),
])
def test_installer_severity(days, size, expected):
    snap = F.snapshot()
    snap["files"]["downloads"]["installers"] = [installer(days, size)]
    recs = CL.analyze_installers_and_downloads(snap)
    if expected is None:
        assert recs == []
    else:
        [r] = recs
        assert r["severity"] == expected
        assert r["action"] == "move_to_trash"
        assert r["target"] == "/Users/u/Downloads/OldApp.dmg"
        assert r["reclaimable_bytes"] == int(size * MB)


def test_developer_cache_thresholds():
    snap = F.snapshot()
    snap["files"]["developer_caches"] = [
        {"name": "npm Cache", "path": "/a", "size_mb": 1500.0, "size_bytes": 1500 * MB},
        {"name": "pip Cache", "path": "/b", "size_mb": 300.0, "size_bytes": 300 * MB},
        {"name": "uv Cache", "path": "/c", "size_mb": 50.0, "size_bytes": 50 * MB},
    ]
    recs = {r["title"]: r for r in CL.analyze_developer_caches(snap)}
    assert recs["Rebuildable Developer Cache: npm Cache"]["severity"] == "high"
    assert recs["Rebuildable Developer Cache: pip Cache"]["severity"] == "medium"
    assert len(recs) == 2


def test_unused_applications():
    recs = {r["id"]: r for r in CL.analyze_unused_applications(F.snapshot())}
    assert recs["cleanup-unused-app-never-big-suite"]["severity"] == "high"
    assert recs["cleanup-unused-app-stale-old-editor"]["severity"] == "medium"
    # system apps and small/recent apps are ignored
    assert not any("chess" in k or "notes" in k for k in recs)


@pytest.mark.xfail(strict=True, reason="Known bug: analyzer reads app['size_bytes'] which the "
                                       "software collector never sets, so bundle size is omitted")
def test_unused_app_reclaimable_includes_bundle_size():
    recs = {r["id"]: r for r in CL.analyze_unused_applications(F.snapshot())}
    assert recs["cleanup-unused-app-stale-old-editor"]["reclaimable_bytes"] >= 900 * MB


def test_cache_bloat():
    snap = F.snapshot()
    snap["files"]["caches"] = [
        F.large_cache(),
        {"name": "com.app.ShipIt", "path": "/s", "size_mb": 500.0, "size_bytes": 500 * MB},
        {"name": "medium", "path": "/m", "size_mb": 800.0, "size_bytes": 800 * MB},
    ]
    recs = {r["id"]: r["action"] for r in CL.analyze_application_cache_bloat(snap)}
    assert recs == {"cleanup-large-app-cache-com.spotify.client": "review_app_cache",
                    "cleanup-shipit-cache-com.app.shipit": "clear_cache_directory"}


def test_large_files():
    [r] = CL.analyze_large_stale_files(F.snapshot())
    assert r["severity"] == "high" and r["action"] == "review_file"


def test_analyze_cleanup_sorted_and_categorized():
    recs = CL.analyze_cleanup(F.snapshot())
    assert recs and all(r["category"] == "cleanup" for r in recs)
    order = {"high": 4, "medium": 3, "low": 2, "info": 1}
    keys = [(order[r["severity"]], r["reclaimable_bytes"]) for r in recs]
    assert keys == sorted(keys, reverse=True)


def test_empty_snapshot():
    assert CL.analyze_cleanup({}) == []
