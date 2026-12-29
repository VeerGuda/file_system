import datetime
import json
import pytest

from Analysis import cleanup as CL
from cleaners.base import CommandOutput
import fixtures as F

MB = 1024 ** 2
GB = 1024 ** 3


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


# ---------------------------------------------------------------------------
# analyze_cleanup_intelligence (strictly read-only pipeline)
# ---------------------------------------------------------------------------


def _make_sized_file(path, size_bytes: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fp:
        if size_bytes > 0:
            fp.seek(size_bytes - 1)
            fp.write(b"\x00")


def _cmd_out(executable: str, args, stdout: str = "", returncode: int = 0, not_found: bool = False):
    return CommandOutput(
        executable=executable,
        resolved_path=None if not_found else f"/usr/local/bin/{executable}",
        args=tuple(args),
        returncode=None if not_found else returncode,
        stdout=stdout,
        stderr="",
        timed_out=False,
        not_found=not_found,
        error=f"Executable not found on PATH: {executable}" if not_found else None,
    )


def _mock_vendor_probe_runner(
    brew_cache_path: str,
    npm_cache_path: str,
    docker_ndjson: str,
    pip_cache_path: str = None,
):
    calls = []

    def runner(executable, args):
        args_tuple = tuple(args)
        calls.append((executable, args_tuple))
        if executable == "brew" and args_tuple == ("--cache",):
            return _cmd_out("brew", args_tuple, stdout=f"{brew_cache_path}\n")
        if executable == "brew" and args_tuple == ("cleanup", "--dry-run"):
            return _cmd_out(
                "brew",
                args_tuple,
                stdout=(
                    f"Would remove: {brew_cache_path}/downloads/foo--1.0.tar.gz (600MB)\n"
                    "==> This operation would free approximately 600MB of disk space.\n"
                ),
            )
        if executable == "npm" and args_tuple == ("config", "get", "cache"):
            return _cmd_out("npm", args_tuple, stdout=f"{npm_cache_path}\n")
        if pip_cache_path is not None and executable == "pip3" and args_tuple == ("cache", "dir"):
            return _cmd_out("pip3", args_tuple, stdout=f"{pip_cache_path}\n")
        if pip_cache_path is not None and executable == "pip3" and args_tuple == ("cache", "info"):
            return _cmd_out(
                "pip3",
                args_tuple,
                stdout=(
                    f"Package index page cache location (pip v23.3+): {pip_cache_path}/http-v2\n"
                    "Package index page cache size: 180.0 MB\n"
                    "Number of HTTP files: 320\n"
                    f"Locally built wheels location: {pip_cache_path}/wheels\n"
                    "Locally built wheels size: 70.0 MB\n"
                    "Number of locally built wheels: 14\n"
                ),
            )
        if executable == "docker" and args_tuple == ("system", "df", "--format", "{{json .}}"):
            return _cmd_out("docker", args_tuple, stdout=docker_ndjson)
        return _cmd_out(executable, args_tuple, not_found=True)

    return runner, calls


def _sample_docker_ndjson() -> str:
    rows = [
        {"Type": "Build Cache", "TotalCount": "14", "Active": "0", "Size": "1.5GB", "Reclaimable": "1.2GB (80%)"},
        {"Type": "Images", "TotalCount": "6", "Active": "1", "Size": "4.0GB", "Reclaimable": "2.0GB (50%)"},
        {"Type": "Containers", "TotalCount": "3", "Active": "1", "Size": "250MB", "Reclaimable": "150MB (60%)"},
        {"Type": "Local Volumes", "TotalCount": "2", "Active": "1", "Size": "3.0GB", "Reclaimable": "1.0GB (33%)"},
    ]
    return "\n".join(json.dumps(r) for r in rows) + "\n"


@pytest.mark.parametrize("empty_snap", [{}, None])
def test_cleanup_intelligence_empty_snapshot(tmp_path, empty_snap):
    result = CL.analyze_cleanup_intelligence(
        empty_snap,
        home_dir=str(tmp_path),
        include_vendor_probes=False,
        include_local_inspections=False,
    )
    assert result["actionable"] == []
    assert result["review"] == []
    assert result["informational"] == []
    assert result["blocked"] == []
    assert result["top_recommendations"] == []
    assert result["all_scored"] == []
    assert result["previews"] == []
    assert result["summary"] == {
        "actionable_count": 0,
        "review_count": 0,
        "informational_count": 0,
        "blocked_count": 0,
        "actionable_reclaim_bytes": 0,
        "immediate_reclaim_bytes": 0,
        "staged_for_undo_bytes": 0,
        "approximate_reclaim_count": 0,
        "review_reclaim_bytes": 0,
        "total_candidates": 0,
    }


def test_cleanup_intelligence_mocked_vendor_probes_and_previews(tmp_path):
    brew_cache = tmp_path / "Library" / "Caches" / "Homebrew"
    npm_cache = tmp_path / ".npm"
    pip_cache = tmp_path / "Library" / "Caches" / "pip"
    _make_sized_file(brew_cache / "downloads" / "pkg.tar.gz", 700 * MB)
    _make_sized_file(npm_cache / "_cacache" / "blob.bin", 300 * MB)
    _make_sized_file(pip_cache / "http-v2" / "pkg.whl", 250 * MB)

    runner, calls = _mock_vendor_probe_runner(
        str(brew_cache), str(npm_cache), _sample_docker_ndjson(), pip_cache_path=str(pip_cache)
    )

    result = CL.analyze_cleanup_intelligence(
        {"system": F.system_data()},
        home_dir=str(tmp_path),
        include_vendor_probes=True,
        include_local_inspections=False,
        probe_runner=runner,
        now=datetime.datetime(2026, 12, 14),
    )

    # Confirm mocked probe_runner was invoked for brew, npm, pip3, docker, and dev_tools probes
    probed_exes = {exe for exe, _ in calls}
    assert probed_exes == {"brew", "npm", "pip3", "docker", "uv", "pnpm", "yarn", "xcrun"}

    actionable_ids = {c.id for c in result["actionable"]}
    review_ids = {c.id for c in result["review"]}
    blocked_ids = {c.id for c in result["blocked"]}

    assert {
        "vendor-homebrew-cleanup",
        "vendor-npm-cache",
        "vendor-pip-cache",
        "vendor-docker-build-cache",
    }.issubset(actionable_ids)
    assert {"vendor-docker-images", "vendor-docker-containers"}.issubset(review_ids)
    assert "vendor-docker-volumes" in blocked_ids
    assert "vendor-docker-volumes" not in actionable_ids

    # Previews cover actionable + review only (never blocked/informational)
    expected_preview_targets = {c.target for c in result["actionable"] + result["review"]}
    actual_preview_targets = {p["exact_target"] for p in result["previews"]}
    assert actual_preview_targets == expected_preview_targets
    assert "docker://volumes" not in actual_preview_targets

    preview_by_target = {p["exact_target"]: p for p in result["previews"]}
    assert preview_by_target["docker://build_cache"]["uses_native_vendor_tooling"] is True
    assert preview_by_target["docker://build_cache"]["planned_command"] == ["docker", "builder", "prune"]
    assert preview_by_target[str(brew_cache)]["planned_command"] == ["brew", "cleanup"]
    assert preview_by_target[str(npm_cache)]["planned_command"] == ["npm", "cache", "verify"]
    assert preview_by_target[str(pip_cache)]["uses_native_vendor_tooling"] is True
    assert preview_by_target[str(pip_cache)]["planned_command"] == ["pip3", "cache", "purge"]


def test_cleanup_intelligence_vendor_dedup_supersedes_generic_caches(tmp_path):
    brew_cache = tmp_path / "Library" / "Caches" / "Homebrew"
    npm_cache = tmp_path / ".npm"
    pip_cache = tmp_path / "Library" / "Caches" / "pip"
    _make_sized_file(brew_cache / "downloads" / "pkg.tar.gz", 700 * MB)
    _make_sized_file(npm_cache / "_cacache" / "blob.bin", 450 * MB)
    _make_sized_file(pip_cache / "http-v2" / "pkg.whl", 250 * MB)

    runner, _ = _mock_vendor_probe_runner(
        str(brew_cache), str(npm_cache), "", pip_cache_path=str(pip_cache)
    )

    # Snapshot contains generic developer_cache (~/.npm, ~/Library/Caches/pip) AND generic cache
    # (~/Library/Caches/Homebrew, ~/Library/Caches/pip) on the same canonical paths.
    snap = {
        "system": F.system_data(),
        "files": {
            "developer_caches": [
                {"name": "npm Cache", "path": "~/.npm", "size_bytes": 450 * MB},
                {"name": "Homebrew Cache", "path": str(brew_cache), "size_bytes": 700 * MB},
                {"name": "pip Cache", "path": "~/Library/Caches/pip", "size_bytes": 250 * MB},
            ],
            "caches": [
                {"name": "Homebrew", "path": "~/Library/Caches/Homebrew", "size_bytes": 700 * MB},
                {"name": "pip", "path": str(pip_cache), "size_bytes": 250 * MB},
            ],
        },
    }

    result = CL.analyze_cleanup_intelligence(
        snap,
        home_dir=str(tmp_path),
        include_vendor_probes=True,
        include_local_inspections=False,
        probe_runner=runner,
        now=datetime.datetime(2026, 12, 14),
    )

    all_cands = result["all_scored"]
    by_canonical = {}
    for c in all_cands:
        key = CL._canonical_target_key(c.target, home_dir=str(tmp_path))
        by_canonical.setdefault(key, []).append(c)

    brew_key = CL._canonical_target_key(str(brew_cache), home_dir=str(tmp_path))
    npm_key = CL._canonical_target_key(str(npm_cache), home_dir=str(tmp_path))
    pip_key = CL._canonical_target_key(str(pip_cache), home_dir=str(tmp_path))

    assert len(by_canonical[brew_key]) == 1
    assert by_canonical[brew_key][0].id == "vendor-homebrew-cleanup"
    assert by_canonical[brew_key][0].category == "vendor_managed_cache"
    assert by_canonical[brew_key][0].recommended_action == "native_cleanup"

    assert len(by_canonical[npm_key]) == 1
    assert by_canonical[npm_key][0].id == "vendor-npm-cache"
    assert by_canonical[npm_key][0].category == "vendor_managed_cache"
    assert by_canonical[npm_key][0].recommended_action == "native_cleanup"

    assert len(by_canonical[pip_key]) == 1
    assert by_canonical[pip_key][0].id == "vendor-pip-cache"
    assert by_canonical[pip_key][0].category == "vendor_managed_cache"
    assert by_canonical[pip_key][0].recommended_action == "native_cleanup"
    assert by_canonical[pip_key][0].native_cleanup_id == "pip_cache_purge"


def test_cleanup_intelligence_dev_tools_dedup_supersedes_generic_developer_caches(tmp_path):
    derived_data = tmp_path / "Library" / "Developer" / "Xcode" / "DerivedData"
    cargo_cache = tmp_path / ".cargo" / "registry" / "cache"
    gradle_caches = tmp_path / ".gradle" / "caches"
    uv_cache = tmp_path / ".cache" / "uv"
    _make_sized_file(derived_data / "App-abc" / "build.o", 120 * MB)
    _make_sized_file(cargo_cache / "crate.crate", 80 * MB)
    _make_sized_file(gradle_caches / "modules-2.bin", 90 * MB)
    _make_sized_file(uv_cache / "wheels.bin", 40 * MB)

    def runner(executable, args):
        args_tuple = tuple(args)
        if executable == "uv" and args_tuple == ("cache", "dir"):
            return _cmd_out("uv", args_tuple, stdout=f"{uv_cache}\n")
        return _cmd_out(executable, args_tuple, not_found=True)

    snap = {
        "system": F.system_data(),
        "files": {
            "developer_caches": [
                {"name": "Xcode DerivedData", "path": "~/Library/Developer/Xcode/DerivedData", "size_bytes": 120 * MB},
                {"name": "Cargo Registry Cache", "path": str(cargo_cache), "size_bytes": 80 * MB},
                {"name": "Gradle Caches", "path": "~/.gradle/caches", "size_bytes": 90 * MB},
                {"name": "uv Cache", "path": str(uv_cache), "size_bytes": 40 * MB},
            ],
        },
    }

    result = CL.analyze_cleanup_intelligence(
        snap,
        home_dir=str(tmp_path),
        include_vendor_probes=True,
        include_local_inspections=False,
        probe_runner=runner,
        now=datetime.datetime(2026, 12, 14),
    )

    by_canonical = {}
    for c in result["all_scored"]:
        key = CL._canonical_target_key(c.target, home_dir=str(tmp_path))
        by_canonical.setdefault(key, []).append(c)

    dd_key = CL._canonical_target_key(str(derived_data), home_dir=str(tmp_path))
    cargo_key = CL._canonical_target_key(str(cargo_cache), home_dir=str(tmp_path))
    gradle_key = CL._canonical_target_key(str(gradle_caches), home_dir=str(tmp_path))
    uv_key = CL._canonical_target_key(str(uv_cache), home_dir=str(tmp_path))

    assert len(by_canonical[dd_key]) == 1
    assert by_canonical[dd_key][0].id == "dev-xcode-derived-data"
    assert by_canonical[dd_key][0].source == "Xcode"

    assert len(by_canonical[cargo_key]) == 1
    assert by_canonical[cargo_key][0].id == "dev-cargo-registry-cache"
    assert by_canonical[cargo_key][0].source == "Cargo"

    assert len(by_canonical[gradle_key]) == 1
    assert by_canonical[gradle_key][0].id == "dev-gradle-caches"
    assert by_canonical[gradle_key][0].source == "Gradle/Maven"

    assert len(by_canonical[uv_key]) == 1
    assert by_canonical[uv_key][0].id == "vendor-uv-cache"
    assert by_canonical[uv_key][0].recommended_action == "native_cleanup"
    assert by_canonical[uv_key][0].native_cleanup_id == "uv_cache"


def test_cleanup_intelligence_device_backup_supersedes_app_support(tmp_path):
    backup_entry = tmp_path / "Library" / "Application Support" / "MobileSync" / "Backup" / "00008110-BACKUP"
    _make_sized_file(backup_entry / "Manifest.db", 250 * MB)

    unrelated_support = tmp_path / "Library" / "Application Support" / "com.orphaned.app"
    _make_sized_file(unrelated_support / "state.db", 120 * MB)

    mobilesync_root = tmp_path / "Library" / "Application Support" / "MobileSync"

    snap = {
        "system": F.system_data(),
        "files": {
            "application_support": [
                # Ancestor MobileSync entry classified as app_support must be superseded
                # by the local_inspection device_backup candidate underneath it.
                {"name": "MobileSync", "path": str(mobilesync_root), "size_bytes": 250 * MB},
            ],
        },
    }

    result = CL.analyze_cleanup_intelligence(
        snap,
        home_dir=str(tmp_path),
        include_vendor_probes=False,
        include_local_inspections=True,
        now=datetime.datetime(2026, 12, 14),
    )

    all_cands = result["all_scored"]
    mobilesync_cands = [c for c in all_cands if "mobilesync" in c.target.lower()]
    assert len(mobilesync_cands) == 1
    assert mobilesync_cands[0].category == "device_backup"
    assert mobilesync_cands[0].safety_tier == "D"
    assert mobilesync_cands[0].protected is True
    assert mobilesync_cands[0].recommended_action == "open_native_management"
    assert mobilesync_cands[0].disposition == "review"
    assert mobilesync_cands[0] not in result["actionable"]

    # Unrelated orphaned Application Support folder is preserved as review-only app_support
    unrelated_cands = [c for c in all_cands if "com.orphaned.app" in c.target]
    assert len(unrelated_cands) == 1
    assert unrelated_cands[0].category == "app_support"
    assert unrelated_cands[0].disposition == "review"


def test_merge_and_deduplicate_device_backup_supersedes_exact_child_and_ancestor_app_support(tmp_path):
    from models.cleanup_candidate import CleanupCandidate

    mobilesync_root = tmp_path / "Library" / "Application Support" / "MobileSync"
    backup_entry = mobilesync_root / "Backup" / "00008110-BACKUP"
    child_path = backup_entry / "Snapshot"

    db_cand = CleanupCandidate(
        id="device-backup-1",
        target=str(backup_entry),
        target_type="directory",
        category="device_backup",
        safety_tier="D",
        size_bytes=500 * MB,
        estimated_reclaim_bytes=500 * MB,
        protected=True,
        recommended_action="open_native_management",
    )
    exact_app_support = CleanupCandidate(
        id="app-support-exact",
        target=str(backup_entry),
        target_type="directory",
        category="app_support",
        safety_tier="C",
        size_bytes=500 * MB,
        estimated_reclaim_bytes=500 * MB,
        recommended_action="review",
    )
    child_app_support = CleanupCandidate(
        id="app-support-child",
        target=str(child_path),
        target_type="directory",
        category="app_support",
        safety_tier="C",
        size_bytes=200 * MB,
        estimated_reclaim_bytes=200 * MB,
        recommended_action="review",
    )
    ancestor_app_support = CleanupCandidate(
        id="app-support-ancestor",
        target=str(mobilesync_root),
        target_type="directory",
        category="app_support",
        safety_tier="C",
        size_bytes=500 * MB,
        estimated_reclaim_bytes=500 * MB,
        recommended_action="review",
    )

    merged = CL._merge_and_deduplicate_candidates(
        [
            ("snapshot", exact_app_support),
            ("snapshot", child_app_support),
            ("snapshot", ancestor_app_support),
            ("local_inspection", db_cand),
        ],
        home_dir=str(tmp_path),
    )
    assert [c.id for c in merged] == ["device-backup-1"]


def test_cleanup_intelligence_separated_reclaim_totals(tmp_path):
    installer_path = tmp_path / "Downloads" / "OldInstaller.dmg"
    orphan_cache = tmp_path / "Library" / "Caches" / "com.removed.widget"
    docs_file = tmp_path / "Documents" / "important.zip"
    backup_dir = tmp_path / "Library" / "Application Support" / "MobileSync" / "Backup" / "device-1"
    _make_sized_file(installer_path, 400 * MB)
    _make_sized_file(orphan_cache / "cache.bin", 300 * MB)
    _make_sized_file(docs_file, 5 * GB)
    _make_sized_file(backup_dir / "Manifest.db", 2 * GB)

    snap = {
        "system": F.system_data(),
        "applications": [F.normal_app(), F.never_used_app()],  # never_used_app 2048 MB -> review
        "files": {
            "downloads": {
                "installers": [
                    {
                        "name": "OldInstaller.dmg",
                        "path": str(installer_path),
                        "size_bytes": 400 * MB,
                        "days_old": 120,
                        "verified_bundle_id": "com.example.notesplus",
                    }
                ],
                "archives": [],
            },
            "caches": [
                {
                    "name": "com.removed.widget",
                    "path": str(orphan_cache),
                    "size_bytes": 300 * MB,
                }
            ],
            "large_files": [
                {
                    "name": "important.zip",
                    "path": str(docs_file),
                    "size_bytes": 5 * GB,
                    "days_old": 365,
                }
            ],
        },
    }

    result = CL.analyze_cleanup_intelligence(
        snap,
        home_dir=str(tmp_path),
        include_vendor_probes=False,
        include_local_inspections=True,
        now=datetime.datetime(2026, 12, 14),
    )

    summary = result["summary"]
    expected_actionable = sum(c.estimated_reclaim_bytes for c in result["actionable"])
    expected_review = sum(c.estimated_reclaim_bytes for c in result["review"])

    assert summary["actionable_count"] == len(result["actionable"]) == 2
    assert summary["review_count"] == len(result["review"]) == 2
    assert summary["blocked_count"] == len(result["blocked"]) == 1
    assert summary["total_candidates"] == len(result["all_scored"])

    # Strictly separated totals: actionable != review, and blocked bytes (5 GB Documents file) excluded
    assert summary["actionable_reclaim_bytes"] == expected_actionable == (400 * MB + 300 * MB)
    assert summary["review_reclaim_bytes"] == expected_review
    assert summary["review_reclaim_bytes"] > 0
    assert summary["actionable_reclaim_bytes"] < 2 * GB
    assert summary["review_reclaim_bytes"] < 5 * GB


def test_cleanup_intelligence_respects_disable_flags(tmp_path):
    backup_entry = tmp_path / "Library" / "Application Support" / "MobileSync" / "Backup" / "device-1"
    _make_sized_file(backup_entry / "Manifest.db", 200 * MB)

    called = []

    def fail_if_called(exe, args):
        called.append((exe, tuple(args)))
        raise AssertionError("probe_runner should not be called when include_vendor_probes=False")

    result = CL.analyze_cleanup_intelligence(
        {"system": F.system_data()},
        home_dir=str(tmp_path),
        include_vendor_probes=False,
        include_local_inspections=False,
        probe_runner=fail_if_called,
    )
    assert called == []
    assert result["all_scored"] == []


def test_cleanup_intelligence_honest_storage_accounting_split(tmp_path, monkeypatch):
    """
    Verify honest storage accounting in analyze_cleanup_intelligence:
    - immediate_reclaim_bytes counts ONLY native_cleanup candidates.
    - staged_for_undo_bytes counts ONLY reversible moves (move_to_trash, clear_cache, quarantine_file).
    - disable_startup counts as 0 in both immediate_reclaim_bytes and staged_for_undo_bytes.
    - approximate_reclaim_count counts npm_cache_verify (and not exact native cleanups like brew/pip).
    """
    from models.cleanup_candidate import CleanupCandidate

    brew_cache = tmp_path / "Library" / "Caches" / "Homebrew"
    npm_cache = tmp_path / ".npm"
    installer_path = tmp_path / "Downloads" / "OldInstaller.dmg"
    orphan_cache = tmp_path / "Library" / "Caches" / "com.removed.widget"
    quarantine_target = tmp_path / "Downloads" / "stale_script.sh"
    plist_path = tmp_path / "Library" / "LaunchAgents" / "com.orphaned.agent.plist"

    brew_cand = CleanupCandidate(
        id="vendor-homebrew-cleanup",
        target=str(brew_cache),
        target_type="directory",
        category="vendor_managed_cache",
        safety_tier="A",
        size_bytes=700 * MB,
        estimated_reclaim_bytes=600 * MB,
        recommended_action="native_cleanup",
        native_cleanup_available=True,
        native_cleanup_id="homebrew_cleanup",
        source="Homebrew",
        disposition="actionable",
        reversible=False,
    )
    npm_cand = CleanupCandidate(
        id="vendor-npm-cache",
        target=str(npm_cache),
        target_type="directory",
        category="vendor_managed_cache",
        safety_tier="A",
        size_bytes=300 * MB,
        estimated_reclaim_bytes=300 * MB,
        recommended_action="native_cleanup",
        native_cleanup_available=True,
        native_cleanup_id="npm_cache_verify",
        source="npm",
        disposition="actionable",
        reversible=False,
    )
    trash_cand = CleanupCandidate(
        id="installer-old",
        target=str(installer_path),
        target_type="file",
        category="installer",
        safety_tier="A",
        size_bytes=400 * MB,
        estimated_reclaim_bytes=400 * MB,
        recommended_action="move_to_trash",
        disposition="actionable",
        reversible=True,
    )
    cache_cand = CleanupCandidate(
        id="cache-orphan",
        target=str(orphan_cache),
        target_type="directory",
        category="orphaned_cache",
        safety_tier="A",
        size_bytes=200 * MB,
        estimated_reclaim_bytes=200 * MB,
        recommended_action="clear_cache",
        disposition="actionable",
        reversible=True,
    )
    quarantine_cand = CleanupCandidate(
        id="quarantine-item",
        target=str(quarantine_target),
        target_type="file",
        category="temporary",
        safety_tier="B",
        size_bytes=50 * MB,
        estimated_reclaim_bytes=50 * MB,
        recommended_action="quarantine_file",
        disposition="actionable",
        reversible=True,
    )
    startup_cand = CleanupCandidate(
        id="startup-orphaned",
        target=str(plist_path),
        target_type="startup_item",
        category="startup_item",
        safety_tier="B",
        size_bytes=4096,
        # Deliberately non-zero to prove disable_startup is excluded from both storage buckets
        estimated_reclaim_bytes=10 * MB,
        recommended_action="disable_startup",
        disposition="actionable",
        reversible=True,
    )

    actionable_list = [
        brew_cand,
        npm_cand,
        trash_cand,
        cache_cand,
        quarantine_cand,
        startup_cand,
    ]

    monkeypatch.setattr(
        CL,
        "score_and_rank_candidates",
        lambda candidates, snapshot=None, policy=None: {
            "actionable": list(actionable_list),
            "review": [],
            "informational": [],
            "blocked": [],
            "top_recommendations": list(actionable_list),
            "all_scored": list(actionable_list),
            "disk_context": {},
        },
    )

    result = CL.analyze_cleanup_intelligence(
        {"system": F.system_data()},
        home_dir=str(tmp_path),
        include_vendor_probes=False,
        include_local_inspections=False,
    )
    summary = result["summary"]

    assert summary["immediate_reclaim_bytes"] == 600 * MB + 300 * MB
    assert summary["staged_for_undo_bytes"] == 400 * MB + 200 * MB + 50 * MB
    # disable_startup's 10 MB is NOT in immediate_reclaim_bytes or staged_for_undo_bytes
    assert summary["immediate_reclaim_bytes"] + summary["staged_for_undo_bytes"] == (
        summary["actionable_reclaim_bytes"] - 10 * MB
    )
    # Only npm_cache_verify is approximate
    assert summary["approximate_reclaim_count"] == 1
    assert CL.is_approximate_reclaim_candidate(npm_cand) is True
    assert CL.is_approximate_reclaim_candidate(brew_cand) is False
    assert CL.is_approximate_reclaim_candidate(trash_cand) is False
