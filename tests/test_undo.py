"""
tests/test_undo.py

Strictly isolated unit and integration tests for Actions.undo.

All filesystem operations occur exclusively inside pytest's `tmp_path` with a
monkeypatched temporary HOME directory. Never touches real ~/.Trash or
~/.file_cleanup and never executes real brew/npm/pip/docker binaries.
"""

import json
import os
import pytest

import Actions.undo as undo_mod
from Actions.executor import execute_action
from Actions.history import append_history_record, get_history_path, load_history
from Actions.models import ActionResult, ProposedAction, ValidationResult
from Actions.undo import (
    REVERSIBLE_UNDO_ACTION_TYPES,
    undo_action,
    undo_last_action,
    validate_undo,
)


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


def _make_record(home, **overrides):
    orig = str(home / "Downloads" / "sample.dmg")
    staged = str(home / ".Trash" / "sample.dmg")
    base = {
        "id": "hist-20260101T000000Z-aaaa1111",
        "action_id": "act-001",
        "timestamp": "2026-01-01T00:00:00Z",
        "action_type": "move_to_trash",
        "target": orig,
        "original_path": orig,
        "new_path": staged,
        "success": True,
        "reversible": True,
        "undone": False,
        "undone_at": None,
        "source_recommendation_id": "rec-001",
        "message": "Moved to Trash",
        "error": None,
        "metadata": {},
    }
    base.update(overrides)
    return base


# ===========================================================================
# Constants & argument validation
# ===========================================================================


def test_reversible_undo_action_types_exact():
    assert isinstance(REVERSIBLE_UNDO_ACTION_TYPES, frozenset)
    assert REVERSIBLE_UNDO_ACTION_TYPES == frozenset({
        "move_to_trash",
        "quarantine_file",
        "clear_cache",
        "disable_startup",
    })


@pytest.mark.parametrize("bad_dry_run", [1, 0, "true", None])
def test_undo_functions_reject_non_bool_dry_run(isolated_home, bad_dry_run):
    with pytest.raises(ValueError, match="dry_run must be a bool"):
        undo_action("hist-1", dry_run=bad_dry_run, home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="dry_run must be a bool"):
        undo_last_action(dry_run=bad_dry_run, home_dir=str(isolated_home))


@pytest.mark.parametrize("bad_id", ["", "   ", None, 123])
def test_undo_action_rejects_invalid_action_id(isolated_home, bad_id):
    with pytest.raises(ValueError, match="action_id must be a non-empty string"):
        undo_action(bad_id, home_dir=str(isolated_home))


# ===========================================================================
# Round-trip tests: execute_action(..., dry_run=False) -> undo_action / undo_last_action
# ===========================================================================


class TestRoundTripRestoreAllReversibleActions:
    def test_move_to_trash_round_trip_and_double_undo_blocked(self, isolated_home):
        src = isolated_home / "Downloads" / "old_installer.dmg"
        src.parent.mkdir(parents=True)
        payload = b"installer-dmg-payload-bytes"
        src.write_bytes(payload)

        action = _make_action(
            id="act-trash-1",
            action_type="move_to_trash",
            target=str(src),
        )
        exec_res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert exec_res.success is True
        assert exec_res.reversible is True
        assert not src.exists()
        assert exec_res.new_path is not None
        assert os.path.isfile(exec_res.new_path)

        records = load_history(home_dir=str(isolated_home))
        assert len(records) == 1
        rec_id = records[0]["id"]
        assert records[0]["undone"] is False

        # Restore by history record ID
        undo_res = undo_action(rec_id, dry_run=False, home_dir=str(isolated_home))
        assert isinstance(undo_res, ActionResult)
        assert undo_res.success is True
        assert undo_res.dry_run is False
        assert undo_res.action_id == rec_id
        assert undo_res.action_type == "move_to_trash"
        assert undo_res.target == str(src)
        assert undo_res.original_path == exec_res.new_path
        assert undo_res.new_path == str(src)
        assert undo_res.reversible is False
        assert undo_res.error is None
        assert f"Restored '{src}'" in undo_res.message

        # File restored identically and staged copy moved back
        assert src.is_file()
        assert src.read_bytes() == payload
        assert not os.path.lexists(exec_res.new_path)

        # History updated atomically
        after_records = load_history(home_dir=str(isolated_home))
        assert after_records[0]["undone"] is True
        assert isinstance(after_records[0]["undone_at"], str) and after_records[0]["undone_at"]

        # Double-undo must be blocked cleanly
        second = undo_action(rec_id, dry_run=False, home_dir=str(isolated_home))
        assert second.success is False
        assert second.message.startswith("BLOCKED:")
        assert "already been undone" in (second.error or "")

    def test_quarantine_file_round_trip_preserves_audit_meta_sidecar(self, isolated_home):
        suspect = isolated_home / "Downloads" / "suspect.bin"
        suspect.parent.mkdir(parents=True)
        payload = b"\x7fELF-suspicious-bytes"
        suspect.write_bytes(payload)

        action = _make_action(
            id="act-quar-1",
            action_type="quarantine_file",
            target=str(suspect),
            risk="high",
            description="Quarantine unsigned binary",
        )
        exec_res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert exec_res.success is True
        assert not suspect.exists()
        assert exec_res.new_path is not None

        records = load_history(home_dir=str(isolated_home))
        assert len(records) == 1
        meta_path = records[0]["metadata"]["quarantine_meta_path"]
        assert os.path.isfile(meta_path)
        meta_before = json.loads(open(meta_path, encoding="utf-8").read())

        # Undo via action_id lookup
        undo_res = undo_action("act-quar-1", dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is True
        assert undo_res.action_type == "quarantine_file"
        assert suspect.is_file()
        assert suspect.read_bytes() == payload
        assert not os.path.lexists(exec_res.new_path)

        # Audit .meta.json sidecar MUST remain intact on disk
        assert os.path.isfile(meta_path)
        meta_after = json.loads(open(meta_path, encoding="utf-8").read())
        assert meta_after == meta_before

        after_records = load_history(home_dir=str(isolated_home))
        assert after_records[0]["undone"] is True

    def test_clear_cache_standard_cache_round_trip(self, isolated_home):
        cache_dir = isolated_home / "Library" / "Caches" / "com.example.oldapp"
        nested_file = cache_dir / "shards" / "chunk.dat"
        nested_file.parent.mkdir(parents=True)
        nested_file.write_bytes(b"cache-shard-data")

        action = _make_action(
            id="act-cache-std",
            action_type="clear_cache",
            target=str(cache_dir),
        )
        exec_res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert exec_res.success is True
        assert not cache_dir.exists()
        assert exec_res.new_path is not None
        assert os.path.isdir(exec_res.new_path)

        undo_res = undo_action("act-cache-std", dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is True
        assert undo_res.action_type == "clear_cache"
        assert cache_dir.is_dir()
        assert nested_file.is_file()
        assert nested_file.read_bytes() == b"cache-shard-data"
        assert not os.path.lexists(exec_res.new_path)
        assert load_history(home_dir=str(isolated_home))[0]["undone"] is True

    def test_clear_cache_dev_cache_round_trip_via_undo_last(self, isolated_home):
        dev_cache = isolated_home / ".npm" / "_cacache"
        blob = dev_cache / "content-v2" / "pkg.tgz"
        blob.parent.mkdir(parents=True)
        blob.write_bytes(b"npm-tarball-bytes")

        action = _make_action(
            id="act-cache-dev",
            action_type="clear_cache",
            target=str(dev_cache),
        )
        exec_res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert exec_res.success is True
        assert not dev_cache.exists()

        undo_res = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is True
        assert undo_res.action_type == "clear_cache"
        assert dev_cache.is_dir()
        assert blob.is_file()
        assert blob.read_bytes() == b"npm-tarball-bytes"
        assert not os.path.lexists(exec_res.new_path)
        assert load_history(home_dir=str(isolated_home))[0]["undone"] is True

    def test_disable_startup_round_trip_preserves_startup_backups(self, isolated_home):
        plist = isolated_home / "Library" / "LaunchAgents" / "com.example.helper.plist"
        plist.parent.mkdir(parents=True)
        plist_content = b'<?xml version="1.0"?><plist><dict><key>Label</key><string>com.example.helper</string></dict></plist>'
        plist.write_bytes(plist_content)

        action = _make_action(
            id="act-startup-1",
            action_type="disable_startup",
            target=str(plist),
            risk="medium",
        )
        exec_res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert exec_res.success is True
        assert not plist.exists()
        assert exec_res.new_path is not None

        records = load_history(home_dir=str(isolated_home))
        backup_path = records[0]["metadata"]["backup_path"]
        assert os.path.isfile(backup_path)
        assert open(backup_path, "rb").read() == plist_content

        undo_res = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is True
        assert undo_res.action_type == "disable_startup"
        assert plist.is_file()
        assert plist.read_bytes() == plist_content
        assert not os.path.lexists(exec_res.new_path)

        # Backup inside startup_backups/ MUST stay completely intact
        assert os.path.isfile(backup_path)
        assert open(backup_path, "rb").read() == plist_content
        assert load_history(home_dir=str(isolated_home))[0]["undone"] is True


# ===========================================================================
# undo_last_action skipping rules & empty history
# ===========================================================================


class TestUndoLastActionSelection:
    def test_skips_native_cleanup_failed_and_already_undone_records(self, isolated_home):
        # 1. Reversible action A
        file_a = isolated_home / "Downloads" / "a.dmg"
        file_a.parent.mkdir(parents=True)
        file_a.write_bytes(b"file-a")
        res_a = execute_action(
            _make_action(id="act-a", action_type="move_to_trash", target=str(file_a)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert res_a.success is True

        # 2. Reversible action B
        cache_b = isolated_home / "Library" / "Caches" / "com.example.b"
        cache_b.mkdir(parents=True)
        (cache_b / "b.bin").write_bytes(b"file-b")
        res_b = execute_action(
            _make_action(id="act-b", action_type="clear_cache", target=str(cache_b)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert res_b.success is True

        # 3. Succeeded native_cleanup (mocked runner — never executes real docker binary)
        native_act = _make_action(
            id="act-native",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={
                "native_cleanup_id": "docker_build_cache",
                "planned_command": ["docker", "builder", "prune"],
            },
        )
        res_native = execute_action(
            native_act,
            dry_run=False,
            home_dir=str(isolated_home),
            native_runner=lambda cmd: (0, "Total reclaimed space: 10MB", ""),
        )
        assert res_native.success is True
        assert res_native.reversible is False

        # 4. Failed record appended after native_cleanup
        append_history_record(
            {
                "action_id": "act-failed",
                "action_type": "move_to_trash",
                "target": str(isolated_home / "Downloads" / "missing.dmg"),
                "original_path": str(isolated_home / "Downloads" / "missing.dmg"),
                "new_path": None,
                "success": False,
                "reversible": True,
                "source_recommendation_id": "rec-fail",
                "error": "simulated failure",
            },
            home_dir=str(isolated_home),
        )

        # First undo_last_action must skip failed + native_cleanup and restore B
        u1 = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert u1.success is True
        assert u1.action_type == "clear_cache"
        assert u1.new_path == str(cache_b)
        assert cache_b.is_dir() and (cache_b / "b.bin").read_bytes() == b"file-b"

        # Second undo_last_action must skip already-undone B + native_cleanup + failed and restore A
        u2 = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert u2.success is True
        assert u2.action_type == "move_to_trash"
        assert u2.new_path == str(file_a)
        assert file_a.is_file() and file_a.read_bytes() == b"file-a"

        # Third undo_last_action: none remain -> clean failure
        u3 = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert u3.success is False
        assert u3.dry_run is False
        assert u3.error == "No reversible actions available to undo."
        assert "UNDO FAILED:" in u3.message

    def test_undo_last_on_empty_history_returns_clean_failure_without_creating_files(
        self, isolated_home
    ):
        res = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert res.success is False
        assert res.error == "No reversible actions available to undo."
        assert not (isolated_home / ".file_cleanup").exists()


# ===========================================================================
# dry_run=True preview & missing parent directory handling
# ===========================================================================


class TestDryRunAndMissingParentDir:
    def test_dry_run_preview_performs_zero_mutations_even_when_parent_missing(self, isolated_home):
        nested = isolated_home / "Downloads" / "deep" / "folder" / "archive.dmg"
        nested.parent.mkdir(parents=True)
        nested.write_bytes(b"nested-payload")

        exec_res = execute_action(
            _make_action(id="act-nested", action_type="move_to_trash", target=str(nested)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert exec_res.success is True
        assert exec_res.new_path is not None

        # Remove intermediate parent directories after trashing
        nested.parent.rmdir()
        nested.parent.parent.rmdir()
        assert not nested.parent.parent.exists()

        history_before = load_history(home_dir=str(isolated_home))
        rec_id = history_before[0]["id"]

        preview = undo_action(rec_id, dry_run=True, home_dir=str(isolated_home))
        assert preview.success is True
        assert preview.dry_run is True
        assert preview.reversible is False
        assert preview.error is None
        assert preview.action_id == rec_id
        assert preview.original_path == exec_res.new_path
        assert preview.new_path == str(nested)
        assert preview.message == f"WOULD RESTORE {exec_res.new_path} TO {nested}"

        # Zero disk mutations (missing parent still NOT created, staged file intact)
        assert not nested.parent.parent.exists()
        assert not nested.exists()
        assert os.path.isfile(exec_res.new_path)

        # Zero history mutations
        history_after = load_history(home_dir=str(isolated_home))
        assert history_after == history_before
        assert history_after[0]["undone"] is False

        # undo_last_action(dry_run=True) also produces identical zero-mutation preview
        preview_last = undo_last_action(dry_run=True, home_dir=str(isolated_home))
        assert preview_last.success is True
        assert preview_last.dry_run is True
        assert preview_last.message == f"WOULD RESTORE {exec_res.new_path} TO {nested}"
        assert not nested.parent.parent.exists()
        assert load_history(home_dir=str(isolated_home))[0]["undone"] is False

    def test_real_restore_safely_recreates_missing_intermediate_parents_under_home(
        self, isolated_home
    ):
        nested = isolated_home / "Downloads" / "level1" / "level2" / "restorable.dmg"
        nested.parent.mkdir(parents=True)
        nested.write_bytes(b"restore-me-bytes")

        exec_res = execute_action(
            _make_action(id="act-recreate", action_type="move_to_trash", target=str(nested)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert exec_res.success is True

        # Delete intermediate dirs level2 and level1
        nested.parent.rmdir()
        nested.parent.parent.rmdir()
        assert not (isolated_home / "Downloads" / "level1").exists()

        undo_res = undo_action("act-recreate", dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is True
        assert (isolated_home / "Downloads" / "level1").is_dir()
        assert not (isolated_home / "Downloads" / "level1").is_symlink()
        assert (isolated_home / "Downloads" / "level1" / "level2").is_dir()
        assert not (isolated_home / "Downloads" / "level1" / "level2").is_symlink()
        assert nested.is_file()
        assert nested.read_bytes() == b"restore-me-bytes"
        assert not os.path.lexists(exec_res.new_path)


# ===========================================================================
# Conflict protection (never overwrite existing file, dir, symlink, dangling symlink)
# ===========================================================================


class TestDestinationConflictProtection:
    @pytest.mark.parametrize("conflict_kind", ["file", "directory", "symlink", "dangling_symlink"])
    def test_refuses_to_overwrite_existing_destination(self, isolated_home, conflict_kind):
        orig = isolated_home / "Downloads" / "collision.dmg"
        orig.parent.mkdir(parents=True)
        orig.write_bytes(b"original-trashed-bytes")

        exec_res = execute_action(
            _make_action(id="act-conflict", action_type="move_to_trash", target=str(orig)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert exec_res.success is True
        assert exec_res.new_path is not None

        # Place conflicting entry at original_path
        if conflict_kind == "file":
            orig.write_bytes(b"new-replacement-file")
        elif conflict_kind == "directory":
            orig.mkdir()
            (orig / "inner.txt").write_text("keep", encoding="utf-8")
        elif conflict_kind == "symlink":
            other = isolated_home / "Downloads" / "other.txt"
            other.write_text("other-target", encoding="utf-8")
            orig.symlink_to(other)
        elif conflict_kind == "dangling_symlink":
            orig.symlink_to(isolated_home / "Downloads" / "does_not_exist.txt")

        rec = load_history(home_dir=str(isolated_home))[0]
        val = validate_undo(rec, home_dir=str(isolated_home))
        assert val.valid is False
        assert val.checks["no_destination_conflict"] is False
        assert "refusing to overwrite" in (val.reason or "").lower()

        undo_res = undo_action(rec["id"], dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is False
        assert undo_res.message.startswith("BLOCKED:")

        # Conflicting entry untouched, staged file untouched, history still not undone
        assert os.path.lexists(orig)
        if conflict_kind == "file":
            assert orig.read_bytes() == b"new-replacement-file"
        elif conflict_kind == "directory":
            assert (orig / "inner.txt").read_text(encoding="utf-8") == "keep"
        elif conflict_kind in ("symlink", "dangling_symlink"):
            assert os.path.islink(orig)
        assert os.path.isfile(exec_res.new_path)
        assert open(exec_res.new_path, "rb").read() == b"original-trashed-bytes"
        assert load_history(home_dir=str(isolated_home))[0]["undone"] is False


# ===========================================================================
# All 9 validate_undo gates & tamper defenses
# ===========================================================================


class TestValidateUndoAllNineGatesAndTamperDefenses:
    # --- Gate 1: record_valid ---
    @pytest.mark.parametrize("bad_record", [None, [], "not-a-dict", 42])
    def test_gate1_rejects_non_dict_record(self, isolated_home, bad_record):
        res = validate_undo(bad_record, home_dir=str(isolated_home))  # type: ignore[arg-type]
        assert res.valid is False
        assert res.checks == {"record_valid": False}

    @pytest.mark.parametrize(
        "patch",
        [
            {"id": "", "action_id": ""},
            {"id": "   ", "action_id": None},
            {"action_type": ""},
            {"action_type": "   "},
            {"action_type": None},
        ],
    )
    def test_gate1_rejects_missing_identifier_or_action_type(self, isolated_home, patch):
        rec = _make_record(isolated_home, **patch)
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["record_valid"] is False

    # --- Gate 2: action_succeeded ---
    @pytest.mark.parametrize("bad_success", [False, "true", 1, None])
    def test_gate2_rejects_unsuccessful_record(self, isolated_home, bad_success):
        rec = _make_record(isolated_home, success=bad_success)
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["record_valid"] is True
        assert res.checks["action_succeeded"] is False

    # --- Gate 3: action_reversible ---
    def test_gate3_rejects_native_cleanup_even_if_tampered_reversible(self, isolated_home):
        rec = _make_record(
            isolated_home,
            action_type="native_cleanup",
            reversible=True,
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["action_reversible"] is False
        assert "native_cleanup" in (res.reason or "")

    @pytest.mark.parametrize("bad_rev", [False, "true", 1, None])
    def test_gate3_rejects_non_reversible_flag(self, isolated_home, bad_rev):
        rec = _make_record(isolated_home, reversible=bad_rev)
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["action_reversible"] is False

    @pytest.mark.parametrize("unsupported_type", ["review", "offload", "archive", "delete_file"])
    def test_gate3_rejects_unsupported_action_type(self, isolated_home, unsupported_type):
        rec = _make_record(isolated_home, action_type=unsupported_type, reversible=True)
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["action_reversible"] is False

    # --- Gate 4: not_already_undone ---
    def test_gate4_rejects_already_undone_true(self, isolated_home):
        rec = _make_record(isolated_home, undone=True)
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["not_already_undone"] is False
        assert "already been undone" in (res.reason or "")

    @pytest.mark.parametrize("tampered_undone", ["true", "false", 1, 0, None, []])
    def test_gate4_rejects_non_boolean_tampered_undone(self, isolated_home, tampered_undone):
        rec = _make_record(isolated_home, undone=tampered_undone)
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["not_already_undone"] is False
        assert "non-boolean" in (res.reason or "").lower()

    # --- Gate 5: paths_present ---
    @pytest.mark.parametrize("field", ["original_path", "new_path"])
    @pytest.mark.parametrize(
        "bad_path",
        [
            None,
            "",
            "   ",
            "relative/path.dmg",
            "../escape.dmg",
            "/tmp/has/../traversal.dmg",
            "/tmp/has\x00null.dmg",
            123,
        ],
    )
    def test_gate5_rejects_missing_relative_traversal_or_null_paths(
        self, isolated_home, field, bad_path
    ):
        rec = _make_record(isolated_home, **{field: bad_path})
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["paths_present"] is False

    # --- Gate 6: source_in_managed_location ---
    def test_gate6_rejects_tampered_source_outside_managed_dir(self, isolated_home):
        outside_src = isolated_home / "Downloads" / "not_in_trash.dmg"
        outside_src.parent.mkdir(parents=True)
        outside_src.write_bytes(b"data")

        rec = _make_record(
            isolated_home,
            action_type="move_to_trash",
            original_path=str(isolated_home / "Downloads" / "restored.dmg"),
            new_path=str(outside_src),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_in_managed_location"] is False

    @pytest.mark.parametrize(
        "action_type,wrong_subdir,orig_rel",
        [
            ("move_to_trash", ".file_cleanup/quarantine", "Downloads/a.dmg"),
            ("quarantine_file", ".Trash", "Downloads/a.bin"),
            ("clear_cache", ".file_cleanup/disabled_startup", "Library/Caches/com.example.app"),
            ("disable_startup", ".file_cleanup/cache_backup", "Library/LaunchAgents/com.x.plist"),
            ("disable_startup", ".file_cleanup/startup_backups", "Library/LaunchAgents/com.x.plist"),
        ],
    )
    def test_gate6_rejects_cross_type_managed_dir_and_startup_backups(
        self, isolated_home, action_type, wrong_subdir, orig_rel
    ):
        wrong_src = isolated_home / wrong_subdir / "staged.plist"
        wrong_src.parent.mkdir(parents=True, exist_ok=True)
        wrong_src.write_bytes(b"payload")

        rec = _make_record(
            isolated_home,
            action_type=action_type,
            original_path=str(isolated_home / orig_rel),
            new_path=str(wrong_src),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_in_managed_location"] is False

    @pytest.mark.parametrize(
        "action_type,managed_subdir,orig_rel",
        [
            ("move_to_trash", ".Trash", "Downloads/a.dmg"),
            ("quarantine_file", ".file_cleanup/quarantine", "Downloads/a.bin"),
            ("clear_cache", ".file_cleanup/cache_backup", "Library/Caches/com.example.app"),
            ("disable_startup", ".file_cleanup/disabled_startup", "Library/LaunchAgents/com.x.plist"),
        ],
    )
    def test_gate6_rejects_managed_dir_itself_as_source(
        self, isolated_home, action_type, managed_subdir, orig_rel
    ):
        managed_dir = isolated_home / managed_subdir
        managed_dir.mkdir(parents=True, exist_ok=True)

        rec = _make_record(
            isolated_home,
            action_type=action_type,
            original_path=str(isolated_home / orig_rel),
            new_path=str(managed_dir),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_in_managed_location"] is False

    def test_gate6_rejects_symlinked_managed_directory(self, isolated_home, tmp_path):
        real_elsewhere = tmp_path / "elsewhere"
        real_elsewhere.mkdir()
        staged_real = real_elsewhere / "sample.dmg"
        staged_real.write_bytes(b"data")

        trash_link = isolated_home / ".Trash"
        trash_link.symlink_to(real_elsewhere, target_is_directory=True)

        rec = _make_record(
            isolated_home,
            action_type="move_to_trash",
            original_path=str(isolated_home / "Downloads" / "sample.dmg"),
            new_path=str(trash_link / "sample.dmg"),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_in_managed_location"] is False
        assert "symbolic link" in (res.reason or "").lower()

    # --- Gate 7: source_exists_and_not_symlink ---
    def test_gate7_rejects_missing_source(self, isolated_home):
        (isolated_home / ".Trash").mkdir()
        rec = _make_record(
            isolated_home,
            original_path=str(isolated_home / "Downloads" / "gone.dmg"),
            new_path=str(isolated_home / ".Trash" / "gone.dmg"),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_in_managed_location"] is True
        assert res.checks["source_exists_and_not_symlink"] is False

    def test_gate7_rejects_symlinked_new_path(self, isolated_home):
        trash = isolated_home / ".Trash"
        trash.mkdir()
        real_file = trash / "real.dmg"
        real_file.write_bytes(b"real")
        link_file = trash / "link.dmg"
        link_file.symlink_to(real_file)

        rec = _make_record(
            isolated_home,
            original_path=str(isolated_home / "Downloads" / "link.dmg"),
            new_path=str(link_file),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_in_managed_location"] is True
        assert res.checks["source_exists_and_not_symlink"] is False
        assert "symbolic link" in (res.reason or "").lower()

    def test_gate7_rejects_directory_as_disable_startup_source(self, isolated_home):
        disabled_dir = isolated_home / ".file_cleanup" / "disabled_startup" / "fake.plist"
        disabled_dir.mkdir(parents=True)
        rec = _make_record(
            isolated_home,
            action_type="disable_startup",
            original_path=str(isolated_home / "Library" / "LaunchAgents" / "fake.plist"),
            new_path=str(disabled_dir),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["source_exists_and_not_symlink"] is False

    # --- Gate 8: dest_safe_and_allowed ---
    @pytest.mark.parametrize(
        "action_type,staged_subdir,staged_name,dest_fn,allow_admin",
        [
            (
                "disable_startup",
                ".file_cleanup/disabled_startup",
                "com.apple.fake.plist",
                lambda h: "/System/Library/LaunchDaemons/com.apple.fake.plist",
                True,
            ),
            (
                "move_to_trash",
                ".Trash",
                "core.bin",
                lambda h: "/System/Library/CoreServices/core.bin",
                True,
            ),
            (
                "move_to_trash",
                ".Trash",
                "secret.txt",
                lambda h: str(h / "Documents" / "secret.txt"),
                False,
            ),
            (
                "move_to_trash",
                ".Trash",
                "evil",
                lambda h: str(h / ".file_cleanup"),
                False,
            ),
            (
                "move_to_trash",
                ".Trash",
                "evil.json",
                lambda h: str(h / ".file_cleanup" / "history.json"),
                False,
            ),
            (
                "move_to_trash",
                ".Trash",
                "trash_self",
                lambda h: str(h / ".Trash"),
                False,
            ),
            (
                "move_to_trash",
                ".Trash",
                "other.txt",
                lambda h: str(h / ".Trash" / "other.txt"),
                False,
            ),
        ],
    )
    def test_gate8_rejects_protected_and_managed_destinations(
        self, isolated_home, action_type, staged_subdir, staged_name, dest_fn, allow_admin
    ):
        staged = isolated_home / staged_subdir / staged_name
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(b"staged")

        rec = _make_record(
            isolated_home,
            action_type=action_type,
            original_path=dest_fn(isolated_home),
            new_path=str(staged),
        )
        res = validate_undo(rec, home_dir=str(isolated_home), allow_admin=allow_admin)
        assert res.valid is False
        assert res.checks["source_exists_and_not_symlink"] is True
        assert res.checks["dest_safe_and_allowed"] is False

    @pytest.mark.parametrize("requires_admin_flag", [True, False])
    def test_gate8_rejects_global_launchdaemon_without_allow_admin(
        self, isolated_home, requires_admin_flag
    ):
        staged = isolated_home / ".file_cleanup" / "disabled_startup" / "com.example.daemon.plist"
        staged.parent.mkdir(parents=True)
        staged.write_bytes(b"<plist/>")

        rec = _make_record(
            isolated_home,
            action_type="disable_startup",
            original_path="/Library/LaunchDaemons/com.example.daemon.plist",
            new_path=str(staged),
            requires_admin=requires_admin_flag,
        )
        res = validate_undo(rec, home_dir=str(isolated_home), allow_admin=False)
        assert res.valid is False
        assert res.checks["dest_safe_and_allowed"] is False
        assert "administrator" in (res.reason or "").lower()

    def test_gate8_rejects_clear_cache_destination_outside_allowed_cache_dirs(self, isolated_home):
        staged = isolated_home / ".file_cleanup" / "cache_backup" / "2026_abc_cache"
        staged.mkdir(parents=True)
        rec = _make_record(
            isolated_home,
            action_type="clear_cache",
            original_path=str(isolated_home / "Downloads" / "not_a_cache"),
            new_path=str(staged),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["dest_safe_and_allowed"] is False

    def test_gate8_rejects_symlinked_destination_ancestor(self, isolated_home, tmp_path):
        staged = isolated_home / ".Trash" / "sample.dmg"
        staged.parent.mkdir(parents=True)
        staged.write_bytes(b"payload")

        real_dir = isolated_home / "real_dest"
        real_dir.mkdir()
        downloads = isolated_home / "Downloads"
        downloads.mkdir()
        sub_link = downloads / "sub_link"
        sub_link.symlink_to(real_dir, target_is_directory=True)

        rec = _make_record(
            isolated_home,
            action_type="move_to_trash",
            original_path=str(sub_link / "sample.dmg"),
            new_path=str(staged),
        )
        res = validate_undo(rec, home_dir=str(isolated_home))
        assert res.valid is False
        assert res.checks["dest_safe_and_allowed"] is False
        assert "symbolic link" in (res.reason or "").lower()


# ===========================================================================
# TOCTOU defense, corrupt/missing history, and partial mark_record_undone failure
# ===========================================================================


class TestToctouHistoryAndPartialFailure:
    @pytest.mark.parametrize("target_kind", ["outside_home", "in_home_decoy"])
    def test_toctou_parent_dir_swapped_to_symlink_before_move_aborts(
        self, isolated_home, tmp_path, monkeypatch, target_kind
    ):
        nested_dir = isolated_home / "Downloads" / "swap_parent"
        nested_dir.mkdir(parents=True)
        orig = nested_dir / "item.dmg"
        orig.write_bytes(b"sensitive-payload")

        exec_res = execute_action(
            _make_action(id="act-toctou", action_type="move_to_trash", target=str(orig)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert exec_res.success is True
        assert exec_res.new_path is not None

        if target_kind == "outside_home":
            redirect_target = tmp_path / "outside_escape"
        else:
            redirect_target = isolated_home / "Downloads" / "decoy"
        redirect_target.mkdir()

        real_ensure = undo_mod._ensure_restore_parent_dir

        def swap_parent_after_ensure(orig_norm, home_dir):
            real_ensure(orig_norm, home_dir)
            # Simulate attacker swapping real parent directory to symlink right before move
            nested_dir.rmdir()
            nested_dir.symlink_to(redirect_target, target_is_directory=True)

        monkeypatch.setattr(undo_mod, "_ensure_restore_parent_dir", swap_parent_after_ensure)

        undo_res = undo_action("act-toctou", dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is False
        assert undo_res.message.startswith("UNDO FAILED:")
        err_lower = (undo_res.error or "").lower()
        assert "symlink" in err_lower or "symbolic link" in err_lower
        if target_kind == "in_home_decoy":
            assert "symbolic link" in err_lower

        # Nothing written into redirect dir, staged file remains in .Trash, history not undone
        assert list(redirect_target.iterdir()) == []
        assert os.path.isfile(exec_res.new_path)
        assert open(exec_res.new_path, "rb").read() == b"sensitive-payload"
        assert load_history(home_dir=str(isolated_home))[0]["undone"] is False

    def test_missing_history_and_corrupt_history_fail_cleanly_without_mutation(self, isolated_home):
        # Missing history file -> record not found
        missing_res = undo_action("hist-nonexistent", dry_run=False, home_dir=str(isolated_home))
        assert missing_res.success is False
        assert "not found in history" in (missing_res.error or "")
        assert not (isolated_home / ".file_cleanup").exists()

        # Corrupt JSON history file -> ABORTED, corrupt file preserved untouched
        hist_file = get_history_path(home_dir=str(isolated_home))
        os.makedirs(os.path.dirname(hist_file), exist_ok=True)
        corrupt_text = "{not valid json"
        with open(hist_file, "w", encoding="utf-8") as fh:
            fh.write(corrupt_text)

        res_by_id = undo_action("hist-any", dry_run=False, home_dir=str(isolated_home))
        assert res_by_id.success is False
        assert res_by_id.message.startswith("ABORTED:")

        res_last = undo_last_action(dry_run=False, home_dir=str(isolated_home))
        assert res_last.success is False
        assert res_last.message.startswith("ABORTED:")

        # Corrupt file was not overwritten or deleted
        with open(hist_file, "r", encoding="utf-8") as fh:
            assert fh.read() == corrupt_text

    def test_mark_record_undone_failure_returns_partial_and_keeps_restored_file_intact(
        self, isolated_home, monkeypatch
    ):
        orig = isolated_home / "Downloads" / "partial.dmg"
        orig.parent.mkdir(parents=True)
        payload = b"must-stay-restored-bytes"
        orig.write_bytes(payload)

        exec_res = execute_action(
            _make_action(id="act-partial", action_type="move_to_trash", target=str(orig)),
            dry_run=False,
            home_dir=str(isolated_home),
        )
        assert exec_res.success is True
        assert exec_res.new_path is not None

        def fail_mark(*args, **kwargs):
            raise OSError("Simulated history write I/O error")

        monkeypatch.setattr(undo_mod, "mark_record_undone", fail_mark)

        undo_res = undo_action("act-partial", dry_run=False, home_dir=str(isolated_home))
        assert undo_res.success is False
        assert undo_res.dry_run is False
        assert undo_res.message.startswith("PARTIAL:")
        assert undo_res.new_path == str(orig)
        assert "failed to update history" in (undo_res.error or "").lower()

        # Restored file MUST remain intact on disk at original_path
        assert orig.is_file()
        assert orig.read_bytes() == payload
        assert not os.path.lexists(exec_res.new_path)
