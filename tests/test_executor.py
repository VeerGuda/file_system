"""
tests/test_executor.py

Strictly isolated unit tests for Actions.executor.

All filesystem operations occur exclusively inside pytest's `tmp_path` with a
monkeypatched temporary HOME directory. Never touches real ~/.Trash or
~/.file_cleanup and never executes real brew/npm/pip/docker binaries.
"""

import errno
import json
import os
import shutil
import stat
import subprocess

import pytest

import Actions.executor as executor_mod
from Actions.executor import (
    ALLOWED_NATIVE_CLEANUP_COMMANDS,
    _run_allowlisted_native_command,
    _safe_move_no_overwrite,
    _validate_native_command,
    execute_action,
)
from Actions.history import load_history
from Actions.models import ActionResult, ProposedAction
from Actions.validator import ALLOWED_DEV_CACHE_HOME_SUBDIRS
import fixtures as F


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Create a clean temporary home directory inside tmp_path and isolate HOME."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def _make_action(**overrides) -> ProposedAction:
    base = {
        "id": "act-001",
        "action_type": "move_to_trash",
        "target": "~/Downloads/sample.dmg",
        "source_recommendation_id": "rec-001",
        "risk": "low",
        "reversible": True,
        "requires_admin": False,
        "description": "Test cleanup action",
        "metadata": {},
    }
    base.update(overrides)
    return ProposedAction(**base)


# ---------------------------------------------------------------------------
# Default dry_run=True & input validation
# ---------------------------------------------------------------------------


def test_default_dry_run_performs_zero_mutations_no_history_no_native_runner(isolated_home):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    dmg = dl / "installer.dmg"
    dmg.write_bytes(b"dmg-bytes")

    cache_dir = isolated_home / "Library" / "Caches" / "com.old.editor"
    cache_dir.mkdir(parents=True)
    (cache_dir / "blob.bin").write_bytes(b"cache")

    launch_agents = isolated_home / "Library" / "LaunchAgents"
    launch_agents.mkdir(parents=True)
    plist = launch_agents / "com.example.helper.plist"
    plist.write_text("<plist/>", encoding="utf-8")

    runner_calls = []

    def spy_runner(cmd):
        runner_calls.append(cmd)
        raise AssertionError("native_runner must NEVER be called during dry_run=True")

    actions = [
        _make_action(id="act-trash", action_type="move_to_trash", target=str(dmg)),
        _make_action(id="act-quar", action_type="quarantine_file", target=str(dmg)),
        _make_action(id="act-cache", action_type="clear_cache", target=str(cache_dir)),
        _make_action(id="act-start", action_type="disable_startup", target=str(plist)),
        _make_action(
            id="act-native",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
    ]

    for action in actions:
        # Omit dry_run to assert default is True
        res = execute_action(action, home_dir=str(isolated_home), native_runner=spy_runner)
        assert isinstance(res, ActionResult)
        assert res.dry_run is True
        assert res.success is True

    # Zero mutations anywhere
    assert dmg.read_bytes() == b"dmg-bytes"
    assert (cache_dir / "blob.bin").read_bytes() == b"cache"
    assert plist.read_text(encoding="utf-8") == "<plist/>"
    assert runner_calls == []
    assert not (isolated_home / ".Trash").exists()
    assert not (isolated_home / ".file_cleanup").exists()


def test_dry_run_on_invalid_action_creates_no_history(isolated_home):
    docs = isolated_home / "Documents"
    docs.mkdir()
    secret = docs / "taxes.pdf"
    secret.write_bytes(b"secret")

    action = _make_action(action_type="move_to_trash", target=str(secret))
    res = execute_action(action, dry_run=True, home_dir=str(isolated_home))
    assert res.dry_run is True
    assert res.success is False
    assert secret.read_bytes() == b"secret"
    assert not (isolated_home / ".file_cleanup").exists()


@pytest.mark.parametrize("bad_dry_run", [1, 0, "false", "true", None, []])
def test_rejects_non_bool_dry_run(isolated_home, bad_dry_run):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "item.dmg"
    target.write_bytes(b"keep")

    action = _make_action(action_type="move_to_trash", target=str(target))
    with pytest.raises(ValueError, match="dry_run must be a bool"):
        execute_action(action, dry_run=bad_dry_run, home_dir=str(isolated_home))

    assert target.read_bytes() == b"keep"
    assert not (isolated_home / ".file_cleanup").exists()


def test_rejects_non_proposed_action_object(isolated_home):
    res = execute_action({"not": "a ProposedAction"}, dry_run=False, home_dir=str(isolated_home))  # type: ignore[arg-type]
    assert res.success is False
    assert res.dry_run is False
    assert res.reversible is False
    assert "ProposedAction" in (res.error or "")
    assert not (isolated_home / ".file_cleanup").exists()


# ---------------------------------------------------------------------------
# Validation failure with dry_run=False logs failed attempt
# ---------------------------------------------------------------------------


def test_validation_failure_dry_run_false_leaves_target_untouched_and_logs_history(isolated_home):
    docs = isolated_home / "Documents"
    docs.mkdir()
    secret = docs / "contract.pdf"
    secret.write_bytes(b"important-contract")

    action = _make_action(
        id="act-blocked-docs",
        action_type="move_to_trash",
        target=str(secret),
        source_recommendation_id="rec-blocked",
    )
    res = execute_action(action, dry_run=False, home_dir=str(isolated_home))

    assert res.success is False
    assert res.dry_run is False
    assert res.reversible is False
    assert res.new_path is None
    assert res.error is not None
    assert "BLOCKED:" in res.message
    assert secret.read_bytes() == b"important-contract"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["action_id"] == "act-blocked-docs"
    assert history[0]["success"] is False
    assert history[0]["reversible"] is False
    assert history[0]["error"] == res.error


def test_validation_failure_stale_metadata_logs_history_without_moving(isolated_home):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    dmg = dl / "stale.dmg"
    dmg.write_bytes(b"12345")

    action = _make_action(
        id="act-stale",
        action_type="move_to_trash",
        target=str(dmg),
        metadata={"expected_size_bytes": 999999},
    )
    res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
    assert res.success is False
    assert dmg.read_bytes() == b"12345"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["action_id"] == "act-stale"
    assert history[0]["success"] is False


# ---------------------------------------------------------------------------
# Pre-flight history integrity (aborts before moving target)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("corrupt_payload", [b"{corrupt json", b'[{"x": NaN}]'])
def test_preflight_corrupt_or_nan_history_aborts_before_move_and_never_clobbers(
    isolated_home, corrupt_payload
):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "app.dmg"
    target.write_bytes(b"precious-installer")

    fc_dir = isolated_home / ".file_cleanup"
    fc_dir.mkdir(mode=0o700)
    hist_file = fc_dir / "history.json"
    hist_file.write_bytes(corrupt_payload)

    action = _make_action(id="act-preflight-corrupt", target=str(target))
    res = execute_action(action, dry_run=False, home_dir=str(isolated_home))

    assert res.success is False
    assert res.dry_run is False
    assert res.reversible is False
    assert res.new_path is None
    assert "ABORTED" in res.message
    # Target was NEVER moved and corrupt history was NEVER clobbered
    assert target.read_bytes() == b"precious-installer"
    assert not (isolated_home / ".Trash").exists()
    assert hist_file.read_bytes() == corrupt_payload


def test_preflight_symlinked_file_cleanup_dir_aborts_before_move(isolated_home, tmp_path):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "app.dmg"
    target.write_bytes(b"untouched-data")

    decoy = tmp_path / "decoy_fc"
    decoy.mkdir()
    os.symlink(str(decoy), str(isolated_home / ".file_cleanup"))

    action = _make_action(id="act-preflight-symlink", target=str(target))
    res = execute_action(action, dry_run=False, home_dir=str(isolated_home))

    assert res.success is False
    assert "ABORTED" in res.message
    assert target.read_bytes() == b"untouched-data"
    assert not (isolated_home / ".Trash").exists()
    assert list(decoy.iterdir()) == []


# ---------------------------------------------------------------------------
# move_to_trash
# ---------------------------------------------------------------------------


def test_move_to_trash_file_and_directory_logged_reversibly(isolated_home):
    dl = isolated_home / "Downloads"
    dl.mkdir()

    # Regular file
    file_src = dl / "old_installer.dmg"
    file_src.write_bytes(b"dmg-payload")
    res_file = execute_action(
        _make_action(
            id="act-trash-file",
            action_type="move_to_trash",
            target=str(file_src),
            source_recommendation_id="rec-file",
            description="Old installer",
        ),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    expected_file_dst = str(isolated_home / ".Trash" / "old_installer.dmg")
    assert res_file.success is True
    assert res_file.dry_run is False
    assert res_file.reversible is True
    assert res_file.original_path == str(file_src)
    assert res_file.new_path == expected_file_dst
    assert res_file.error is None
    assert not file_src.exists()
    assert (isolated_home / ".Trash" / "old_installer.dmg").read_bytes() == b"dmg-payload"

    # Directory with nested files
    dir_src = dl / "extracted_archive"
    (dir_src / "sub").mkdir(parents=True)
    (dir_src / "sub" / "notes.txt").write_text("hello", encoding="utf-8")
    res_dir = execute_action(
        _make_action(
            id="act-trash-dir",
            action_type="move_to_trash",
            target=str(dir_src),
            source_recommendation_id="rec-dir",
        ),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    expected_dir_dst = str(isolated_home / ".Trash" / "extracted_archive")
    assert res_dir.success is True
    assert res_dir.reversible is True
    assert res_dir.new_path == expected_dir_dst
    assert not dir_src.exists()
    assert (isolated_home / ".Trash" / "extracted_archive" / "sub" / "notes.txt").read_text(
        encoding="utf-8"
    ) == "hello"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 2
    assert history[0]["action_id"] == "act-trash-file"
    assert history[0]["reversible"] is True
    assert history[0]["new_path"] == expected_file_dst
    assert history[1]["action_id"] == "act-trash-dir"
    assert history[1]["reversible"] is True
    assert history[1]["new_path"] == expected_dir_dst


def test_move_to_trash_collision_safe_renaming_around_files_and_broken_symlinks(
    isolated_home, tmp_path
):
    trash = isolated_home / ".Trash"
    trash.mkdir(mode=0o700)
    # Existing regular file at base name
    existing_0 = trash / "report.dmg"
    existing_0.write_bytes(b"original-in-trash")
    # Broken symlink occupying " (1)" slot — must NOT be overwritten!
    broken_link_1 = trash / "report (1).dmg"
    dangling_target = str(tmp_path / "nonexistent_target_xyz")
    os.symlink(dangling_target, str(broken_link_1))
    assert os.path.islink(broken_link_1) and not os.path.exists(broken_link_1)

    dl = isolated_home / "Downloads"
    dl.mkdir()
    src = dl / "report.dmg"
    src.write_bytes(b"newly-trashed")

    res = execute_action(
        _make_action(id="act-collision", action_type="move_to_trash", target=str(src)),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    expected_dst = str(trash / "report (2).dmg")
    assert res.success is True
    assert res.new_path == expected_dst
    assert not src.exists()
    assert (trash / "report (2).dmg").read_bytes() == b"newly-trashed"
    # Existing entries remain completely untouched
    assert existing_0.read_bytes() == b"original-in-trash"
    assert os.path.islink(broken_link_1)
    assert os.readlink(broken_link_1) == dangling_target


# ---------------------------------------------------------------------------
# quarantine_file & rollback / partial-move truthfulness
# ---------------------------------------------------------------------------


def test_quarantine_file_moves_target_and_writes_0600_metadata_sidecar(isolated_home):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    suspect = dl / "weird_file.bin"
    suspect.write_bytes(b"\x00\x01suspect-data")

    action = _make_action(
        id="act-quar-1",
        action_type="quarantine_file",
        target=str(suspect),
        source_recommendation_id="rec-quar-1",
        description="Quarantine unknown binary",
        metadata={"reason": "Suspicious unverified binary"},
    )
    res = execute_action(action, dry_run=False, home_dir=str(isolated_home))

    assert res.success is True
    assert res.dry_run is False
    assert res.reversible is True
    assert res.original_path == str(suspect)
    assert res.new_path is not None
    assert not suspect.exists()

    quar_root = str(isolated_home / ".file_cleanup" / "quarantine")
    assert res.new_path.startswith(quar_root + os.sep)
    assert res.new_path.endswith("_weird_file.bin")
    with open(res.new_path, "rb") as fh:
        assert fh.read() == b"\x00\x01suspect-data"

    meta_path = f"{res.new_path}.meta.json"
    assert os.path.isfile(meta_path)
    assert stat.S_IMODE(os.lstat(meta_path).st_mode) == 0o600
    with open(meta_path, "r", encoding="utf-8") as fh:
        sidecar = json.load(fh)
    assert sidecar["original_path"] == str(suspect)
    assert sidecar["quarantine_path"] == res.new_path
    assert isinstance(sidecar["timestamp"], str) and sidecar["timestamp"].endswith("Z")
    assert sidecar["reason"] == "Suspicious unverified binary"
    assert sidecar["action_id"] == "act-quar-1"
    assert sidecar["source_recommendation_id"] == "rec-quar-1"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["action_id"] == "act-quar-1"
    assert history[0]["reversible"] is True
    assert history[0]["new_path"] == res.new_path
    assert history[0]["metadata"]["quarantine_meta_path"] == meta_path
    assert history[0]["metadata"]["reason"] == "Suspicious unverified binary"


def test_quarantine_file_rolls_back_on_metadata_failure_same_fs(isolated_home, monkeypatch):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "rollback_me.bin"
    target.write_bytes(b"keep-intact")

    def fail_meta(path, payload):
        raise OSError("Simulated disk full writing sidecar")

    monkeypatch.setattr(executor_mod, "_write_json_atomic", fail_meta)

    res = execute_action(
        _make_action(id="act-quar-rb", action_type="quarantine_file", target=str(target)),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    assert res.success is False
    assert res.reversible is False
    assert res.new_path is None
    assert "disk full" in (res.error or "")
    # Rolled back cleanly to original location
    assert target.read_bytes() == b"keep-intact"
    quar_dir = isolated_home / ".file_cleanup" / "quarantine"
    assert list(quar_dir.iterdir()) == []

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["success"] is False
    assert history[0]["new_path"] is None


def test_quarantine_file_rolls_back_on_metadata_failure_simulated_exdev(isolated_home, monkeypatch):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "exdev_rollback.bin"
    target.write_bytes(b"cross-device-payload")

    def fail_meta(path, payload):
        raise OSError("Simulated metadata write error")

    real_rename = os.rename
    rename_calls = {"count": 0}

    def exdev_on_rollback(src, dst):
        rename_calls["count"] += 1
        # First rename moves target -> quarantine; second rename is rollback -> simulate EXDEV
        if rename_calls["count"] >= 2 and dst == str(target):
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real_rename(src, dst)

    monkeypatch.setattr(executor_mod, "_write_json_atomic", fail_meta)
    monkeypatch.setattr(executor_mod.os, "rename", exdev_on_rollback)

    res = execute_action(
        _make_action(id="act-quar-exdev", action_type="quarantine_file", target=str(target)),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    assert res.success is False
    assert res.new_path is None
    assert rename_calls["count"] >= 2
    assert target.read_bytes() == b"cross-device-payload"
    quar_dir = isolated_home / ".file_cleanup" / "quarantine"
    assert list(quar_dir.iterdir()) == []


def test_quarantine_file_preserves_dest_path_truthfully_when_target_reappeared(
    isolated_home, monkeypatch
):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "reappear.bin"
    target.write_bytes(b"original-file-bytes")

    def reappear_and_fail(path, payload):
        # Simulate another process creating a new file at target_path before rollback
        target.write_bytes(b"brand-new-replacement-file")
        raise OSError("Simulated metadata failure after target reappeared")

    monkeypatch.setattr(executor_mod, "_write_json_atomic", reappear_and_fail)

    res = execute_action(
        _make_action(id="act-quar-reappear", action_type="quarantine_file", target=str(target)),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    assert res.success is False
    assert res.reversible is False
    # Must NOT overwrite the newly appeared file at target_path
    assert target.read_bytes() == b"brand-new-replacement-file"
    # Must truthfully report where the moved original file actually resides
    assert res.new_path is not None
    assert os.path.isfile(res.new_path)
    with open(res.new_path, "rb") as fh:
        assert fh.read() == b"original-file-bytes"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["success"] is False
    assert history[0]["new_path"] == res.new_path
    assert history[0]["metadata"]["quarantine_path"] == res.new_path


def test_quarantine_file_preserves_dest_path_truthfully_when_rollback_raises_oserror(
    isolated_home, monkeypatch
):
    dl = isolated_home / "Downloads"
    dl.mkdir()
    target = dl / "rollback_fails.bin"
    target.write_bytes(b"stranded-original")

    def fail_meta(path, payload):
        raise OSError("Metadata write failed")

    real_move = executor_mod._safe_move_no_overwrite
    move_calls = {"count": 0}

    def fail_second_move(src, dst, **kwargs):
        move_calls["count"] += 1
        if move_calls["count"] == 2:
            raise OSError("Simulated rollback I/O failure")
        return real_move(src, dst, **kwargs)

    monkeypatch.setattr(executor_mod, "_write_json_atomic", fail_meta)
    monkeypatch.setattr(executor_mod, "_safe_move_no_overwrite", fail_second_move)

    res = execute_action(
        _make_action(id="act-quar-rb-fail", action_type="quarantine_file", target=str(target)),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    assert res.success is False
    assert res.reversible is False
    assert not target.exists()
    assert res.new_path is not None
    assert os.path.isfile(res.new_path)
    with open(res.new_path, "rb") as fh:
        assert fh.read() == b"stranded-original"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["success"] is False
    assert history[0]["new_path"] == res.new_path
    assert history[0]["metadata"]["quarantine_path"] == res.new_path


# ---------------------------------------------------------------------------
# clear_cache
# ---------------------------------------------------------------------------


def test_clear_cache_standard_and_dev_cache_dirs_move_reversibly_to_cache_backup(isolated_home):
    # 1. Standard ~/Library/Caches/...
    std_cache = isolated_home / "Library" / "Caches" / "com.old.editor"
    (std_cache / "nested").mkdir(parents=True)
    (std_cache / "nested" / "index.db").write_bytes(b"sqlite-cache")

    res_std = execute_action(
        _make_action(
            id="act-cache-std",
            action_type="clear_cache",
            target=str(std_cache),
            metadata={"source": "Old Editor"},
        ),
        dry_run=False,
        snapshot=F.snapshot(),
        home_dir=str(isolated_home),
    )

    backup_root = str(isolated_home / ".file_cleanup" / "cache_backup")
    assert res_std.success is True
    assert res_std.reversible is True
    assert res_std.new_path is not None
    assert res_std.new_path.startswith(backup_root + os.sep)
    assert not std_cache.exists()
    # Contents preserved reversibly (never rmtree!)
    assert (
        os.path.isfile(os.path.join(res_std.new_path, "nested", "index.db"))
    )
    with open(os.path.join(res_std.new_path, "nested", "index.db"), "rb") as fh:
        assert fh.read() == b"sqlite-cache"

    # 2. Allowlisted dev cache dir from ALLOWED_DEV_CACHE_HOME_SUBDIRS
    assert ".cache/uv" in ALLOWED_DEV_CACHE_HOME_SUBDIRS
    dev_cache = isolated_home / ".cache" / "uv" / "wheels"
    dev_cache.mkdir(parents=True)
    (dev_cache / "pkg.whl").write_bytes(b"wheel-data")

    res_dev = execute_action(
        _make_action(
            id="act-cache-dev",
            action_type="clear_cache",
            target=str(dev_cache),
        ),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_dev.success is True
    assert res_dev.reversible is True
    assert res_dev.new_path is not None
    assert res_dev.new_path.startswith(backup_root + os.sep)
    assert not dev_cache.exists()
    with open(os.path.join(res_dev.new_path, "pkg.whl"), "rb") as fh:
        assert fh.read() == b"wheel-data"

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 2
    assert all(rec["reversible"] is True and rec["success"] is True for rec in history)


def test_clear_cache_blocks_arbitrary_dirs_and_running_app_caches(isolated_home):
    # Arbitrary directory outside cache allowlists
    arbitrary_dir = isolated_home / "Downloads" / "my_project"
    arbitrary_dir.mkdir(parents=True)
    (arbitrary_dir / "main.py").write_text("print(1)", encoding="utf-8")

    res_arb = execute_action(
        _make_action(id="act-cache-arb", action_type="clear_cache", target=str(arbitrary_dir)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_arb.success is False
    assert (arbitrary_dir / "main.py").read_text(encoding="utf-8") == "print(1)"

    # Running app cache (Chromium is running in F.snapshot())
    running_cache = isolated_home / "Library" / "Caches" / "org.chromium.Chromium"
    running_cache.mkdir(parents=True)
    (running_cache / "data").write_bytes(b"active-session")

    res_run = execute_action(
        _make_action(
            id="act-cache-running",
            action_type="clear_cache",
            target=str(running_cache),
            metadata={"source": "Chromium"},
        ),
        dry_run=False,
        snapshot=F.snapshot(),
        home_dir=str(isolated_home),
    )
    assert res_run.success is False
    assert "running" in (res_run.error or "").lower()
    assert (running_cache / "data").read_bytes() == b"active-session"


# ---------------------------------------------------------------------------
# disable_startup
# ---------------------------------------------------------------------------


def test_disable_startup_creates_0600_backup_and_moves_plist(isolated_home):
    agents_dir = isolated_home / "Library" / "LaunchAgents"
    agents_dir.mkdir(parents=True)
    plist_bytes = b"<?xml version='1.0'?><plist version='1.0'><dict/></plist>"
    plist = agents_dir / "com.example.updater.plist"
    plist.write_bytes(plist_bytes)

    res = execute_action(
        _make_action(
            id="act-startup-1",
            action_type="disable_startup",
            target=str(plist),
            source_recommendation_id="rec-startup-1",
            description="Disable noisy updater",
        ),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    assert res.success is True
    assert res.dry_run is False
    assert res.reversible is True
    assert res.original_path == str(plist)
    assert res.new_path is not None
    assert not plist.exists()

    disabled_root = str(isolated_home / ".file_cleanup" / "disabled_startup")
    backups_root = str(isolated_home / ".file_cleanup" / "startup_backups")
    assert res.new_path.startswith(disabled_root + os.sep)
    with open(res.new_path, "rb") as fh:
        assert fh.read() == plist_bytes

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    meta = history[0]["metadata"]
    assert meta["new_path"] == res.new_path
    backup_path = meta["backup_path"]
    assert backup_path.startswith(backups_root + os.sep)
    assert os.path.isfile(backup_path)
    assert stat.S_IMODE(os.lstat(backup_path).st_mode) == 0o600
    with open(backup_path, "rb") as fh:
        assert fh.read() == plist_bytes


def test_disable_startup_refuses_symlinks_dirs_non_plist_system_and_admin_daemons(
    isolated_home, monkeypatch
):
    agents_dir = isolated_home / "Library" / "LaunchAgents"
    agents_dir.mkdir(parents=True)

    # 1. Symlinked .plist
    real_plist = isolated_home / "Downloads" / "real.plist"
    real_plist.parent.mkdir(parents=True)
    real_plist.write_bytes(b"<plist/>")
    sym_plist = agents_dir / "com.example.sym.plist"
    os.symlink(str(real_plist), str(sym_plist))
    res_sym = execute_action(
        _make_action(id="act-st-sym", action_type="disable_startup", target=str(sym_plist)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_sym.success is False
    assert os.path.islink(sym_plist)
    assert real_plist.read_bytes() == b"<plist/>"

    # 2. Directory named *.plist
    dir_plist = agents_dir / "com.example.dir.plist"
    dir_plist.mkdir()
    res_dir = execute_action(
        _make_action(id="act-st-dir", action_type="disable_startup", target=str(dir_plist)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_dir.success is False
    assert dir_plist.is_dir()

    # 3. Non-.plist file (and bare ".plist")
    txt_file = agents_dir / "notes.txt"
    txt_file.write_text("hi", encoding="utf-8")
    bare_plist = agents_dir / ".plist"
    bare_plist.write_text("bare", encoding="utf-8")
    for idx, bad_file in enumerate((txt_file, bare_plist)):
        res_non = execute_action(
            _make_action(
                id=f"act-st-non-{idx}",
                action_type="disable_startup",
                target=str(bad_file),
            ),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert res_non.success is False
        assert bad_file.is_file()

    # 4. /System/... refused even with allow_admin=True
    res_sys = execute_action(
        _make_action(
            id="act-st-sys",
            action_type="disable_startup",
            target="/System/Library/LaunchDaemons/com.apple.test.plist",
            requires_admin=True,
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        allow_admin=True,
    )
    assert res_sys.success is False

    # 5a. /Library/LaunchDaemons without allow_admin=True (requires_admin=True -> Gate 2)
    daemon_target = "/Library/LaunchDaemons/com.example.daemon.plist"
    res_admin_gate2 = execute_action(
        _make_action(
            id="act-st-daemon-g2",
            action_type="disable_startup",
            target=daemon_target,
            requires_admin=True,
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        allow_admin=False,
    )
    assert res_admin_gate2.success is False
    assert "administrator" in (res_admin_gate2.error or "").lower()

    # 5b. /Library/LaunchDaemons without allow_admin=True even if requires_admin=False (Gate 4d)
    orig_lexists = os.path.lexists
    monkeypatch.setattr(
        os.path,
        "lexists",
        lambda p: True if os.path.normpath(str(p)) == daemon_target else orig_lexists(p),
    )
    res_admin_gate4 = execute_action(
        _make_action(
            id="act-st-daemon-g4",
            action_type="disable_startup",
            target=daemon_target,
            requires_admin=False,
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        allow_admin=False,
    )
    assert res_admin_gate4.success is False
    assert "administrator" in (res_admin_gate4.error or "").lower()


# ---------------------------------------------------------------------------
# native_cleanup
# ---------------------------------------------------------------------------


def test_native_cleanup_executes_allowlisted_commands_via_mocked_runner(isolated_home):
    brew_cache = isolated_home / "Library" / "Caches" / "Homebrew"
    brew_cache.mkdir(parents=True)
    npm_cache = isolated_home / ".npm"
    npm_cache.mkdir()
    pip_cache = isolated_home / "Library" / "Caches" / "pip"
    pip_cache.mkdir(parents=True)

    observed_cmds = []

    def fake_runner(cmd):
        observed_cmds.append(tuple(cmd))
        return 0, "cleaned ok", ""

    cases = [
        ("homebrew_cleanup", str(brew_cache), ("brew", "cleanup"), str(brew_cache)),
        ("npm_cache_verify", str(npm_cache), ("npm", "cache", "verify"), str(npm_cache)),
        ("pip_cache_purge", str(pip_cache), ("pip3", "cache", "purge"), str(pip_cache)),
        ("docker_build_cache", "docker://build_cache", ("docker", "builder", "prune"), None),
    ]

    for recipe_id, target, expected_cmd, expected_orig in cases:
        assert expected_cmd in ALLOWED_NATIVE_CLEANUP_COMMANDS
        res = execute_action(
            _make_action(
                id=f"act-{recipe_id}",
                action_type="native_cleanup",
                target=target,
                reversible=False,
                metadata={
                    "native_cleanup_id": recipe_id,
                    "planned_command": list(expected_cmd),
                },
            ),
            dry_run=False,
            home_dir=str(isolated_home),
            native_runner=fake_runner,
        )
        assert res.success is True
        assert res.dry_run is False
        assert res.reversible is False
        assert res.new_path is None
        assert res.original_path == expected_orig
        assert res.error is None

    assert observed_cmds == [c[2] for c in cases]

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == len(cases)
    for rec, (recipe_id, _, _, _) in zip(history, cases):
        assert rec["success"] is True
        assert rec["reversible"] is False
        assert rec["metadata"]["native_cleanup_id"] == recipe_id
        assert rec["metadata"]["returncode"] == 0


def test_native_cleanup_rejects_tampered_planned_command_and_non_allowlisted(isolated_home):
    brew_cache = isolated_home / "Library" / "Caches" / "Homebrew"
    brew_cache.mkdir(parents=True)

    called = []

    def spy_runner(cmd):
        called.append(cmd)
        return 0, "", ""

    # Tampered planned_command
    res_tampered = execute_action(
        _make_action(
            id="act-tampered",
            action_type="native_cleanup",
            target=str(brew_cache),
            reversible=False,
            metadata={
                "native_cleanup_id": "homebrew_cleanup",
                "planned_command": ["brew", "cleanup", "--force"],
            },
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=spy_runner,
    )
    assert res_tampered.success is False
    assert called == []

    # Unknown recipe / non-allowlisted command
    res_unknown = execute_action(
        _make_action(
            id="act-unknown-recipe",
            action_type="native_cleanup",
            target=str(brew_cache),
            reversible=False,
            metadata={"native_cleanup_id": "arbitrary_rm_rf"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=spy_runner,
    )
    assert res_unknown.success is False
    assert called == []

    # Direct allowlist & forbidden-flag checks on _validate_native_command
    forbidden_cmds = [
        ("npm", "cache", "clean"),
        ("npm", "cache", "clean", "--force"),
        ("docker", "system", "prune"),
        ("docker", "builder", "prune", "--all"),
        ("docker", "builder", "prune", "-af"),
        ("brew", "cleanup", "--force"),
        ("rm", "-rf", "/"),
        "brew cleanup",
        (),
    ]
    for bad_cmd in forbidden_cmds:
        with pytest.raises(ValueError):
            _validate_native_command(bad_cmd)  # type: ignore[arg-type]


def test_native_cleanup_rejects_bool_returncode_and_handles_nonzero_and_timeout(isolated_home):
    # 1. rc=False (bool is subclass of int in Python — must be rejected!)
    res_bool = execute_action(
        _make_action(
            id="act-native-bool-rc",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=lambda cmd: (False, "looks ok", ""),  # type: ignore[return-value]
    )
    assert res_bool.success is False
    assert res_bool.reversible is False
    assert "Invalid return code" in (res_bool.error or "")

    # 2. Non-zero exit code
    res_nz = execute_action(
        _make_action(
            id="act-native-nz",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=lambda cmd: (1, "", "daemon not running"),
    )
    assert res_nz.success is False
    assert res_nz.reversible is False
    assert res_nz.error == "daemon not running"

    # 3. subprocess.TimeoutExpired
    def raise_timeout(cmd):
        raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=120.0)

    res_timeout = execute_action(
        _make_action(
            id="act-native-timeout",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=raise_timeout,
    )
    assert res_timeout.success is False
    assert res_timeout.reversible is False
    assert "timed out" in (res_timeout.error or "").lower()

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 3
    assert history[0]["metadata"]["returncode"] is None
    assert history[1]["metadata"]["returncode"] == 1
    assert history[2]["success"] is False


def test_native_cleanup_mocked_subprocess_run_enforces_shell_false_and_devnull(
    isolated_home, monkeypatch
):
    captured = {}

    def fake_which(exe):
        assert exe == "docker"
        return "/usr/local/bin/docker"

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Total reclaimed: 10MB", stderr="")

    monkeypatch.setattr(executor_mod.shutil, "which", fake_which)
    monkeypatch.setattr(executor_mod.subprocess, "run", fake_run)

    # Execute through execute_action with native_runner=None so default runner is exercised
    res = execute_action(
        _make_action(
            id="act-native-subproc",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=None,
    )
    assert res.success is True
    assert captured["cmd"] == ["/usr/local/bin/docker", "builder", "prune"]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["check"] is False

    # Direct check: invalid timeout rejected before calling subprocess
    with pytest.raises(ValueError, match="timeout"):
        _run_allowlisted_native_command(("brew", "cleanup"), timeout=True)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Self-targeting protection
# ---------------------------------------------------------------------------


def test_self_targeting_protection_blocks_managed_dirs_history_trash_and_descendant_move(
    isolated_home,
):
    fc_dir = isolated_home / ".file_cleanup"
    quar_dir = fc_dir / "quarantine"
    quar_dir.mkdir(parents=True, mode=0o700)
    quar_item = quar_dir / "item.bin"
    quar_item.write_bytes(b"q")

    hist_file = fc_dir / "history.json"
    hist_file.write_text("[]\n", encoding="utf-8")

    trash_dir = isolated_home / ".Trash"
    trash_dir.mkdir(mode=0o700)

    # Custom history inside home
    custom_hist_dir = isolated_home / "custom_hist"
    custom_hist_dir.mkdir(mode=0o700)
    custom_hist_file = custom_hist_dir / "audit.json"
    custom_hist_file.write_text("[]\n", encoding="utf-8")

    # 1. Target ~/.file_cleanup itself
    res_fc = execute_action(
        _make_action(id="act-self-fc", action_type="move_to_trash", target=str(fc_dir)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_fc.success is False
    assert fc_dir.is_dir()

    # 2. Target file inside ~/.file_cleanup
    res_quar = execute_action(
        _make_action(id="act-self-quar", action_type="move_to_trash", target=str(quar_item)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_quar.success is False
    assert quar_item.read_bytes() == b"q"

    # 3. Target history.json itself
    res_hist = execute_action(
        _make_action(id="act-self-hist", action_type="move_to_trash", target=str(hist_file)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_hist.success is False
    assert hist_file.is_file()

    # 4. Target custom history file's containing directory
    res_custom_dir = execute_action(
        _make_action(
            id="act-self-custom-dir",
            action_type="move_to_trash",
            target=str(custom_hist_dir),
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        history_path=str(custom_hist_file),
    )
    assert res_custom_dir.success is False
    assert custom_hist_file.is_file()

    # 5. Target ~/.Trash itself
    res_trash = execute_action(
        _make_action(id="act-self-trash", action_type="quarantine_file", target=str(trash_dir)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_trash.success is False
    assert trash_dir.is_dir()

    # 6. Moving src into a descendant of src
    src_dir = isolated_home / "Downloads" / "folder_a"
    src_dir.mkdir(parents=True)
    (src_dir / "keep.txt").write_text("stay", encoding="utf-8")
    with pytest.raises(ValueError, match="descendant"):
        _safe_move_no_overwrite(str(src_dir), str(src_dir / "nested_child"))
    assert (src_dir / "keep.txt").read_text(encoding="utf-8") == "stay"


# ---------------------------------------------------------------------------
# Parent-directory TOCTOU symlink swap
# ---------------------------------------------------------------------------


def test_parent_directory_toctou_symlink_swap_fails_closed_leaving_documents_untouched(
    isolated_home, monkeypatch
):
    docs_dir = isolated_home / "Documents"
    docs_dir.mkdir()
    real_tax = docs_dir / "tax.pdf"
    real_tax.write_bytes(b"CONFIDENTIAL-TAX-RETURN-2026")

    dl_sub = isolated_home / "Downloads" / "sub"
    dl_sub.mkdir(parents=True)
    decoy_tax = dl_sub / "tax.pdf"
    decoy_tax.write_bytes(b"safe-download-copy")

    real_validate = executor_mod.validate_action

    def validate_then_swap_parent(action, **kwargs):
        vr = real_validate(action, **kwargs)
        assert vr.valid is True
        # TOCTOU attack: immediately after validation passes, swap ~/Downloads/sub
        # with a symlink pointing to ~/Documents!
        shutil.rmtree(dl_sub)
        os.symlink(str(docs_dir), str(dl_sub))
        return vr

    monkeypatch.setattr(executor_mod, "validate_action", validate_then_swap_parent)

    res = execute_action(
        _make_action(
            id="act-toctou-swap",
            action_type="move_to_trash",
            target=str(dl_sub / "tax.pdf"),
        ),
        dry_run=False,
        home_dir=str(isolated_home),
    )

    assert res.success is False
    assert res.reversible is False
    assert res.new_path is None
    # ~/Documents/tax.pdf MUST remain completely untouched!
    assert real_tax.read_bytes() == b"CONFIDENTIAL-TAX-RETURN-2026"
    # Nothing was moved to Trash
    trash_dir = isolated_home / ".Trash"
    assert not trash_dir.exists() or list(trash_dir.iterdir()) == []

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 1
    assert history[0]["action_id"] == "act-toctou-swap"
    assert history[0]["success"] is False


# ---------------------------------------------------------------------------
# actual_recovered_bytes tracking
# ---------------------------------------------------------------------------


def test_reversible_same_volume_moves_report_zero_actual_recovered_bytes(isolated_home):
    # 1. move_to_trash
    dl_file = isolated_home / "Downloads" / "installer.dmg"
    dl_file.parent.mkdir(parents=True, exist_ok=True)
    dl_file.write_bytes(b"dmg-bytes")
    res_trash = execute_action(
        _make_action(id="act-rec-trash", action_type="move_to_trash", target=str(dl_file)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_trash.success is True
    assert res_trash.actual_recovered_bytes == 0

    # 2. quarantine_file
    q_file = isolated_home / "Downloads" / "suspect.pkg"
    q_file.write_bytes(b"pkg-bytes")
    res_quar = execute_action(
        _make_action(id="act-rec-quar", action_type="quarantine_file", target=str(q_file)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_quar.success is True
    assert res_quar.actual_recovered_bytes == 0

    # 3. clear_cache
    cache_dir = isolated_home / "Library" / "Caches" / "com.example.app"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "data.bin").write_bytes(b"cache-bytes")
    res_cache = execute_action(
        _make_action(id="act-rec-cache", action_type="clear_cache", target=str(cache_dir)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_cache.success is True
    assert res_cache.actual_recovered_bytes == 0

    # 4. disable_startup
    plist = isolated_home / "Library" / "LaunchAgents" / "com.example.agent.plist"
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_text("<plist></plist>", encoding="utf-8")
    res_startup = execute_action(
        _make_action(id="act-rec-startup", action_type="disable_startup", target=str(plist)),
        dry_run=False,
        home_dir=str(isolated_home),
    )
    assert res_startup.success is True
    assert res_startup.actual_recovered_bytes == 0

    history = load_history(home_dir=str(isolated_home))
    assert len(history) == 4
    for entry in history:
        assert entry["metadata"]["actual_recovered_bytes"] == 0


def test_native_cleanup_actual_recovered_bytes_delta_clamping_failure_and_statvfs_error(
    isolated_home, monkeypatch
):
    from types import SimpleNamespace

    # 1. Positive delta on rc == 0 -> exact delta + before/after recorded in history metadata
    vfs_seq = iter([
        SimpleNamespace(f_bavail=1000, f_frsize=4096),   # before = 4,096,000
        SimpleNamespace(f_bavail=1500, f_frsize=4096),   # after  = 6,144,000 (+2,048,000)
    ])
    monkeypatch.setattr(executor_mod.os, "statvfs", lambda path: next(vfs_seq))

    res_pos = execute_action(
        _make_action(
            id="act-native-pos",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=lambda cmd: (0, "reclaimed", ""),
    )
    assert res_pos.success is True
    assert res_pos.actual_recovered_bytes == 2_048_000

    # 2. Negative delta (concurrent write reduced free space) -> clamped to 0
    vfs_neg = iter([
        SimpleNamespace(f_bavail=2000, f_frsize=4096),   # before = 8,192,000
        SimpleNamespace(f_bavail=1800, f_frsize=4096),   # after  = 7,372,800
    ])
    monkeypatch.setattr(executor_mod.os, "statvfs", lambda path: next(vfs_neg))

    res_neg = execute_action(
        _make_action(
            id="act-native-neg",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=lambda cmd: (0, "ok", ""),
    )
    assert res_neg.success is True
    assert res_neg.actual_recovered_bytes == 0

    # 3. Non-zero exit code -> actual_recovered_bytes is None
    vfs_fail = iter([
        SimpleNamespace(f_bavail=1000, f_frsize=4096),
        SimpleNamespace(f_bavail=1200, f_frsize=4096),
    ])
    monkeypatch.setattr(executor_mod.os, "statvfs", lambda path: next(vfs_fail))

    res_fail = execute_action(
        _make_action(
            id="act-native-fail-rec",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=lambda cmd: (1, "", "boom"),
    )
    assert res_fail.success is False
    assert res_fail.actual_recovered_bytes is None

    # 4. statvfs raises OSError -> success True, actual_recovered_bytes None
    def fail_statvfs(path):
        raise OSError("statvfs unavailable")

    monkeypatch.setattr(executor_mod.os, "statvfs", fail_statvfs)

    res_stat_err = execute_action(
        _make_action(
            id="act-native-statvfs-err",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        ),
        dry_run=False,
        home_dir=str(isolated_home),
        native_runner=lambda cmd: (0, "ok", ""),
    )
    assert res_stat_err.success is True
    assert res_stat_err.actual_recovered_bytes is None

    history = {h["action_id"]: h for h in load_history(home_dir=str(isolated_home))}
    assert history["act-native-pos"]["metadata"]["actual_recovered_bytes"] == 2_048_000
    assert history["act-native-pos"]["metadata"]["disk_free_bytes_before"] == 4_096_000
    assert history["act-native-pos"]["metadata"]["disk_free_bytes_after"] == 6_144_000

    assert history["act-native-neg"]["metadata"]["actual_recovered_bytes"] == 0
    assert history["act-native-neg"]["metadata"]["disk_free_bytes_before"] == 8_192_000
    assert history["act-native-neg"]["metadata"]["disk_free_bytes_after"] == 7_372_800

    assert history["act-native-fail-rec"]["metadata"]["actual_recovered_bytes"] is None
    assert "disk_free_bytes_before" not in history["act-native-fail-rec"]["metadata"]
    assert "disk_free_bytes_after" not in history["act-native-fail-rec"]["metadata"]

    assert history["act-native-statvfs-err"]["metadata"]["actual_recovered_bytes"] is None
    assert "disk_free_bytes_before" not in history["act-native-statvfs-err"]["metadata"]
    assert "disk_free_bytes_after" not in history["act-native-statvfs-err"]["metadata"]
