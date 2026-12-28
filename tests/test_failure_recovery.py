"""
tests/test_failure_recovery.py

Strictly isolated tests for Milestone 1 failure recovery, action locking,
pre-mutation journaling, undo crash recovery, and honest storage accounting UI.

All filesystem operations occur exclusively inside pytest's `tmp_path` with a
monkeypatched temporary HOME directory and explicit `home_dir`/`lock_path`.
Never touches real ~/.Trash or ~/.file_cleanup and never executes real vendor
binaries.
"""

import errno
import json
import os
import stat
import subprocess

import pytest

import Actions.executor as executor_mod
import Actions.undo as undo_mod
from Actions.executor import execute_action
from Actions.history import (
    INCOMPLETE_ACTION_STATES,
    VALID_ACTION_STATES,
    acquire_action_lock,
    append_history_record,
    begin_journal_entry,
    finalize_journal_entry,
    find_incomplete_journal_entries,
    get_history_path,
    get_last_reversible_record,
    get_lock_path,
    get_record_by_id,
    load_history,
    update_journal_state,
)
from Actions.models import ProposedAction, ValidationResult
from Actions.planner import format_dry_run_preview, plan_action_from_candidate
from Actions.undo import undo_action, validate_undo
import main as main_cli
from models.cleanup_candidate import CleanupCandidate
import fixtures as F

MB = 1024 ** 2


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


def _sample_record(**overrides):
    rec = {
        "action_id": "act-001",
        "action_type": "move_to_trash",
        "target": "/tmp/fake/Downloads/old.dmg",
        "original_path": "/tmp/fake/Downloads/old.dmg",
        "new_path": None,
        "success": False,
        "reversible": False,
        "source_recommendation_id": "rec-001",
        "message": "Executing move_to_trash",
        "error": None,
        "metadata": {},
    }
    rec.update(overrides)
    return rec


# ===========================================================================
# 1. acquire_action_lock & dry-run zero-lock guarantees
# ===========================================================================


class TestActionLock:
    def test_lock_permissions_and_release(self, isolated_home):
        expected_lock = get_lock_path(home_dir=str(isolated_home))
        assert expected_lock == os.path.normpath(
            os.path.join(str(isolated_home), ".file_cleanup", "action.lock")
        )
        # get_lock_path must stay strictly read-only
        assert not (isolated_home / ".file_cleanup").exists()

        with acquire_action_lock(home_dir=str(isolated_home)) as lock_path:
            assert lock_path == expected_lock
            managed_dir = isolated_home / ".file_cleanup"
            lock_file = managed_dir / "action.lock"
            assert managed_dir.is_dir()
            assert lock_file.is_file()
            assert stat.S_IMODE(os.lstat(managed_dir).st_mode) == 0o700
            assert stat.S_IMODE(os.lstat(lock_file).st_mode) == 0o600

        # Lock can be re-acquired immediately after release
        with acquire_action_lock(home_dir=str(isolated_home), timeout=0.0) as lock_path2:
            assert lock_path2 == expected_lock

    def test_lock_contention_raises_timeout_error(self, isolated_home):
        with acquire_action_lock(home_dir=str(isolated_home)):
            with pytest.raises(TimeoutError, match="currently in progress"):
                with acquire_action_lock(home_dir=str(isolated_home), timeout=0.0):
                    pass

    def test_lock_rejects_symlinked_dir_symlinked_file_and_protected_path(
        self, isolated_home, tmp_path
    ):
        outside = tmp_path / "outside"
        outside.mkdir()

        # 1. Symlinked .file_cleanup directory
        sym_home = tmp_path / "home_sym_dir"
        sym_home.mkdir()
        os.symlink(str(outside), str(sym_home / ".file_cleanup"))
        with pytest.raises(ValueError, match="symbolic link"):
            with acquire_action_lock(home_dir=str(sym_home)):
                pass

        # 2. Symlinked action.lock file
        sym_file_home = tmp_path / "home_sym_file"
        (sym_file_home / ".file_cleanup").mkdir(parents=True)
        target_file = outside / "real.lock"
        target_file.write_text("", encoding="utf-8")
        os.symlink(str(target_file), str(sym_file_home / ".file_cleanup" / "action.lock"))
        with pytest.raises(ValueError, match="symbolic link"):
            with acquire_action_lock(home_dir=str(sym_file_home)):
                pass

        # 3. Protected path (inside ~/Documents and /System)
        protected_docs_lock = str(isolated_home / "Documents" / "action.lock")
        with pytest.raises(ValueError):
            with acquire_action_lock(home_dir=str(isolated_home), lock_path=protected_docs_lock):
                pass

        with pytest.raises(ValueError):
            with acquire_action_lock(
                home_dir=str(isolated_home), lock_path="/System/Library/action.lock"
            ):
                pass

    def test_dry_run_execute_and_undo_succeed_without_creating_or_waiting_on_lock(
        self, isolated_home, tmp_path
    ):
        # Part A: dry_run=True with zero pre-existing .file_cleanup creates no lock or dir
        dl = isolated_home / "Downloads"
        dl.mkdir()
        dmg = dl / "installer.dmg"
        dmg.write_bytes(b"dmg-payload")

        action = _make_action(id="act-dry", action_type="move_to_trash", target=str(dmg))
        res_dry = execute_action(action, dry_run=True, home_dir=str(isolated_home))
        assert res_dry.success is True
        assert res_dry.dry_run is True
        assert not (isolated_home / ".file_cleanup").exists()

        # Part B: execute_action(dry_run=True) succeeds EVEN WHILE lock is held!
        explicit_lock = str(tmp_path / "custom.lock")
        with acquire_action_lock(home_dir=str(isolated_home), lock_path=explicit_lock):
            res_dry_locked = execute_action(
                action,
                dry_run=True,
                home_dir=str(isolated_home),
                lock_path=explicit_lock,
                lock_timeout=0.0,
            )
            assert res_dry_locked.success is True
            assert res_dry_locked.dry_run is True

        # Part C: perform one real execution so we have a reversible history record,
        # then hold the lock and verify undo_action(dry_run=True) still succeeds!
        real_res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert real_res.success is True

        with acquire_action_lock(home_dir=str(isolated_home)):
            undo_dry = undo_action(
                action.id,
                dry_run=True,
                home_dir=str(isolated_home),
                lock_timeout=0.0,
            )
            assert undo_dry.success is True
            assert undo_dry.dry_run is True
            assert "WOULD RESTORE" in undo_dry.message


# ===========================================================================
# 2. Journal lifecycle & legacy state derivation
# ===========================================================================


class TestJournalLifecycle:
    def test_begin_finalize_update_and_find_incomplete(self, isolated_home):
        # Strictly read-only when history does not exist yet
        assert find_incomplete_journal_entries(home_dir=str(isolated_home)) == []
        assert not (isolated_home / ".file_cleanup").exists()

        # Begin journal entry -> state='executing', success=False
        entry = begin_journal_entry(
            _sample_record(action_id="act-j1"),
            state="executing",
            home_dir=str(isolated_home),
        )
        assert entry["state"] == "executing"
        assert entry["success"] is False
        assert entry["undone"] is False
        assert entry["id"].startswith("hist-")

        incomplete = find_incomplete_journal_entries(home_dir=str(isolated_home))
        assert [r["id"] for r in incomplete] == [entry["id"]]

        # Finalize -> state='completed', success=True
        finalized = finalize_journal_entry(
            entry["id"],
            state="completed",
            success=True,
            new_path=str(isolated_home / ".Trash" / "old.dmg"),
            message="Moved cleanly",
            error=None,
            reversible=True,
            metadata_updates={"staged_bytes": 1024},
            home_dir=str(isolated_home),
        )
        assert finalized["state"] == "completed"
        assert finalized["success"] is True
        assert finalized["reversible"] is True
        assert finalized["metadata"]["staged_bytes"] == 1024
        assert find_incomplete_journal_entries(home_dir=str(isolated_home)) == []

        # Transition completed -> undoing -> recovery_required -> undone
        undoing = update_journal_state(entry["id"], "undoing", home_dir=str(isolated_home))
        assert undoing["state"] == "undoing"
        assert [r["id"] for r in find_incomplete_journal_entries(home_dir=str(isolated_home))] == [
            entry["id"]
        ]

        recov = update_journal_state(
            entry["id"],
            "recovery_required",
            error="ambiguous disk state",
            home_dir=str(isolated_home),
        )
        assert recov["state"] == "recovery_required"
        assert recov["error"] == "ambiguous disk state"
        assert len(find_incomplete_journal_entries(home_dir=str(isolated_home))) == 1

        undone = update_journal_state(
            entry["id"],
            "undone",
            undone=True,
            undone_at="2026-12-28T12:00:00Z",
            home_dir=str(isolated_home),
        )
        assert undone["state"] == "undone"
        assert undone["undone"] is True
        assert undone["undone_at"] == "2026-12-28T12:00:00Z"
        assert find_incomplete_journal_entries(home_dir=str(isolated_home)) == []

    def test_legacy_record_state_derivation(self, isolated_home):
        hist_path = get_history_path(home_dir=str(isolated_home))
        os.makedirs(os.path.dirname(hist_path), mode=0o700, exist_ok=True)

        legacy_records = [
            {
                "id": "hist-legacy-undone",
                "action_id": "act-1",
                "timestamp": "2026-01-01T00:00:00Z",
                "action_type": "move_to_trash",
                "target": str(isolated_home / "Downloads" / "a.dmg"),
                "original_path": str(isolated_home / "Downloads" / "a.dmg"),
                "new_path": str(isolated_home / ".Trash" / "a.dmg"),
                "success": True,
                "reversible": True,
                "undone": True,
                "undone_at": "2026-01-01T01:00:00Z",
                "source_recommendation_id": "rec-1",
                "message": "ok",
                "error": None,
                "metadata": {},
            },
            {
                "id": "hist-legacy-completed",
                "action_id": "act-2",
                "timestamp": "2026-01-02T00:00:00Z",
                "action_type": "move_to_trash",
                "target": str(isolated_home / "Downloads" / "b.dmg"),
                "original_path": str(isolated_home / "Downloads" / "b.dmg"),
                "new_path": str(isolated_home / ".Trash" / "b.dmg"),
                "success": True,
                "reversible": True,
                "undone": False,
                "undone_at": None,
                "source_recommendation_id": "rec-2",
                "message": "ok",
                "error": None,
                "metadata": {},
            },
            {
                "id": "hist-legacy-failed",
                "action_id": "act-3",
                "timestamp": "2026-01-03T00:00:00Z",
                "action_type": "move_to_trash",
                "target": str(isolated_home / "Downloads" / "c.dmg"),
                "original_path": str(isolated_home / "Downloads" / "c.dmg"),
                "new_path": None,
                "success": False,
                "reversible": False,
                "undone": False,
                "undone_at": None,
                "source_recommendation_id": "rec-3",
                "message": "failed",
                "error": "disk error",
                "metadata": {},
            },
        ]
        with open(hist_path, "w", encoding="utf-8") as fh:
            json.dump(legacy_records, fh)

        loaded = load_history(home_dir=str(isolated_home))
        states = {r["id"]: r["state"] for r in loaded}
        assert states == {
            "hist-legacy-undone": "undone",
            "hist-legacy-completed": "completed",
            "hist-legacy-failed": "failed",
        }

    def test_get_last_reversible_record_skips_incomplete_states(self, isolated_home):
        good = append_history_record(
            _sample_record(
                id="hist-good",
                action_id="act-good",
                success=True,
                reversible=True,
                undone=False,
                state="completed",
                new_path=str(isolated_home / ".Trash" / "good.dmg"),
            ),
            home_dir=str(isolated_home),
        )

        # Append newer records in every incomplete state even with success=True, reversible=True
        for idx, bad_state in enumerate(sorted(INCOMPLETE_ACTION_STATES), 1):
            append_history_record(
                _sample_record(
                    id=f"hist-incomplete-{idx}",
                    action_id=f"act-inc-{idx}",
                    success=True,
                    reversible=True,
                    undone=False,
                    state=bad_state,
                    new_path=str(isolated_home / ".Trash" / f"inc-{idx}.dmg"),
                ),
                home_dir=str(isolated_home),
            )

        last = get_last_reversible_record(home_dir=str(isolated_home))
        assert last is not None
        assert last["id"] == good["id"]
        assert last["state"] == "completed"
        assert len(find_incomplete_journal_entries(home_dir=str(isolated_home))) == len(
            INCOMPLETE_ACTION_STATES
        )
        assert INCOMPLETE_ACTION_STATES.issubset(VALID_ACTION_STATES)


# ===========================================================================
# 3. execute_action(..., dry_run=False) failure recovery
# ===========================================================================


class TestExecuteFailureRecovery:
    def test_lock_contention_aborts_without_mutating_disk_or_history(self, isolated_home):
        dl = isolated_home / "Downloads"
        dl.mkdir()
        dmg = dl / "locked.dmg"
        dmg.write_bytes(b"untouched-bytes")
        action = _make_action(id="act-lock-contention", target=str(dmg))

        with acquire_action_lock(home_dir=str(isolated_home)):
            res = execute_action(
                action,
                dry_run=False,
                home_dir=str(isolated_home),
                lock_timeout=0.0,
            )

        assert res.success is False
        assert res.dry_run is False
        assert res.message.startswith("ABORTED:")
        assert "currently in progress" in (res.error or "")
        assert dmg.read_bytes() == b"untouched-bytes"
        assert not (isolated_home / ".Trash").exists()
        assert load_history(home_dir=str(isolated_home)) == []

    @pytest.mark.parametrize(
        "exc_factory",
        [
            lambda: OSError(errno.ENOSPC, "No space left on device"),
            lambda: PermissionError(errno.EACCES, "Permission denied"),
        ],
        ids=["ENOSPC", "PermissionError"],
    )
    def test_move_failure_finalizes_journal_failed_without_losing_target(
        self, isolated_home, monkeypatch, exc_factory
    ):
        dl = isolated_home / "Downloads"
        dl.mkdir()
        dmg = dl / "safe.dmg"
        dmg.write_bytes(b"precious-installer")
        action = _make_action(id="act-move-fail", target=str(dmg))

        def failing_move(*_args, **_kwargs):
            raise exc_factory()

        monkeypatch.setattr(executor_mod, "_safe_move_no_overwrite", failing_move)

        res = execute_action(action, dry_run=False, home_dir=str(isolated_home))

        assert res.success is False
        assert res.message.startswith("FAILED:")
        assert dmg.read_bytes() == b"precious-installer"

        records = load_history(home_dir=str(isolated_home))
        assert len(records) == 1
        assert records[0]["state"] == "failed"
        assert records[0]["success"] is False
        assert records[0]["reversible"] is False
        assert records[0]["error"]
        assert find_incomplete_journal_entries(home_dir=str(isolated_home)) == []

    def test_finalize_journal_failure_leaves_executing_and_blocks_undo(
        self, isolated_home, monkeypatch
    ):
        dl = isolated_home / "Downloads"
        dl.mkdir()
        dmg = dl / "partial.dmg"
        dmg.write_bytes(b"moved-bytes")
        action = _make_action(id="act-partial-fin", target=str(dmg))

        def failing_finalize(*_args, **_kwargs):
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(executor_mod, "finalize_journal_entry", failing_finalize)

        res = execute_action(action, dry_run=False, home_dir=str(isolated_home))

        assert res.success is False
        assert res.message.startswith("PARTIAL:")
        assert res.new_path is not None
        assert not dmg.exists()
        assert os.path.isfile(res.new_path)

        # Journal remains in 'executing' and is detectable as incomplete
        incomplete = find_incomplete_journal_entries(home_dir=str(isolated_home))
        assert len(incomplete) == 1
        rec = incomplete[0]
        assert rec["state"] == "executing"
        assert rec["action_id"] == action.id

        # validate_undo MUST reject an incomplete record (even if success/reversible/new_path were populated)
        sim_record = dict(rec)
        sim_record.update({"success": True, "reversible": True, "new_path": res.new_path})
        val = validate_undo(sim_record, home_dir=str(isolated_home))
        assert val.valid is False
        assert val.checks["not_already_undone"] is False
        assert "incomplete state 'executing'" in (val.reason or "")

    def test_post_move_unexpected_error_with_target_gone_marks_recovery_required(
        self, isolated_home, monkeypatch
    ):
        dl = isolated_home / "Downloads"
        dl.mkdir()
        dmg = dl / "vanished.dmg"
        dmg.write_bytes(b"content")
        action = _make_action(id="act-recov-req", target=str(dmg))

        real_move = executor_mod._safe_move_no_overwrite

        def move_then_raise(src, dst, **kwargs):
            real_move(src, dst, **kwargs)
            raise OSError(errno.EIO, "Simulated post-move I/O error")

        monkeypatch.setattr(executor_mod, "_safe_move_no_overwrite", move_then_raise)

        res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert res.success is False
        assert res.new_path is not None
        assert not dmg.exists()
        assert os.path.isfile(res.new_path)

        records = load_history(home_dir=str(isolated_home))
        assert len(records) == 1
        assert records[0]["state"] == "recovery_required"
        assert records[0]["new_path"] == res.new_path
        incomplete = find_incomplete_journal_entries(home_dir=str(isolated_home))
        assert [r["id"] for r in incomplete] == [records[0]["id"]]

    @pytest.mark.parametrize(
        "runner_behavior,expected_err_substr",
        [
            (lambda cmd: (1, "", "brew cleanup failed"), "brew cleanup failed"),
            (lambda cmd: (127, "", "command not found"), "command not found"),
            (
                lambda cmd: (_ for _ in ()).throw(
                    subprocess.TimeoutExpired(cmd=list(cmd), timeout=120.0)
                ),
                "timed out after 120.0s",
            ),
        ],
        ids=["rc=1", "rc=127", "TimeoutExpired"],
    )
    def test_native_cleanup_error_codes_and_timeout_logged_as_failed(
        self, isolated_home, runner_behavior, expected_err_substr
    ):
        action = _make_action(
            id="act-native-fail",
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={"native_cleanup_id": "docker_build_cache"},
        )

        res = execute_action(
            action,
            dry_run=False,
            home_dir=str(isolated_home),
            native_runner=runner_behavior,
        )

        assert res.success is False
        assert res.reversible is False
        assert expected_err_substr in (res.error or "")

        records = load_history(home_dir=str(isolated_home))
        assert len(records) == 1
        assert records[0]["state"] == "failed"
        assert records[0]["success"] is False
        assert expected_err_substr in (records[0]["error"] or "")
        assert find_incomplete_journal_entries(home_dir=str(isolated_home)) == []


# ===========================================================================
# 4. undo_action(..., dry_run=False) failure recovery
# ===========================================================================


class TestUndoFailureRecovery:
    def _stage_file_via_execute(self, isolated_home, filename="restore_me.dmg", payload=b"payload"):
        dl = isolated_home / "Downloads"
        dl.mkdir(exist_ok=True)
        src = dl / filename
        src.write_bytes(payload)
        action = _make_action(id=f"act-{filename}", action_type="move_to_trash", target=str(src))
        res = execute_action(action, dry_run=False, home_dir=str(isolated_home))
        assert res.success is True
        rec = get_record_by_id(action.id, home_dir=str(isolated_home))
        assert rec is not None
        return src, res, rec

    def test_undo_lock_contention_aborts_without_mutating_disk(self, isolated_home):
        src, exec_res, rec = self._stage_file_via_execute(isolated_home)

        with acquire_action_lock(home_dir=str(isolated_home)):
            undo_res = undo_action(
                rec["id"],
                dry_run=False,
                home_dir=str(isolated_home),
                lock_timeout=0.0,
            )

        assert undo_res.success is False
        assert undo_res.message.startswith("ABORTED:")
        assert not src.exists()
        assert os.path.isfile(exec_res.new_path)
        reloaded = get_record_by_id(rec["id"], home_dir=str(isolated_home))
        assert reloaded["state"] == "completed"
        assert reloaded["undone"] is False

    @pytest.mark.parametrize(
        "exc_factory",
        [
            lambda: OSError(errno.ENOSPC, "No space left on device"),
            lambda: PermissionError(errno.EACCES, "Permission denied"),
        ],
        ids=["ENOSPC", "PermissionError"],
    )
    def test_undo_failure_before_move_restores_completed_state_and_allows_retry(
        self, isolated_home, monkeypatch, exc_factory
    ):
        src, exec_res, rec = self._stage_file_via_execute(isolated_home, payload=b"retry-payload")

        real_move = undo_mod._safe_move_no_overwrite

        def fail_once(*_args, **_kwargs):
            raise exc_factory()

        monkeypatch.setattr(undo_mod, "_safe_move_no_overwrite", fail_once)

        fail_res = undo_action(rec["id"], dry_run=False, home_dir=str(isolated_home))
        assert fail_res.success is False
        assert fail_res.message.startswith("UNDO FAILED:")
        assert not src.exists()
        assert os.path.isfile(exec_res.new_path)

        # Journal must have reverted from 'undoing' back to 'completed' so retry succeeds
        after_fail = get_record_by_id(rec["id"], home_dir=str(isolated_home))
        assert after_fail["state"] == "completed"
        assert after_fail["undone"] is False
        assert find_incomplete_journal_entries(home_dir=str(isolated_home)) == []

        # Retry succeeds with real move restored
        monkeypatch.setattr(undo_mod, "_safe_move_no_overwrite", real_move)
        retry_res = undo_action(rec["id"], dry_run=False, home_dir=str(isolated_home))
        assert retry_res.success is True
        assert src.read_bytes() == b"retry-payload"
        assert not os.path.exists(exec_res.new_path)

        after_retry = get_record_by_id(rec["id"], home_dir=str(isolated_home))
        assert after_retry["state"] == "undone"
        assert after_retry["undone"] is True

    def test_undo_mark_record_undone_failure_leaves_undoing_and_keeps_restored_file(
        self, isolated_home, monkeypatch
    ):
        src, exec_res, rec = self._stage_file_via_execute(isolated_home, payload=b"intact-data")

        def fail_mark(*_args, **_kwargs):
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(undo_mod, "mark_record_undone", fail_mark)

        res = undo_action(rec["id"], dry_run=False, home_dir=str(isolated_home))

        assert res.success is False
        assert res.message.startswith("PARTIAL:")
        # Restored file MUST remain intact on disk
        assert src.read_bytes() == b"intact-data"
        assert not os.path.exists(exec_res.new_path)

        # Journal remains in 'undoing' and is detectable as incomplete
        incomplete = find_incomplete_journal_entries(home_dir=str(isolated_home))
        assert len(incomplete) == 1
        assert incomplete[0]["id"] == rec["id"]
        assert incomplete[0]["state"] == "undoing"
        assert incomplete[0]["undone"] is False


# ===========================================================================
# 5. Honest storage accounting UI checks (planner.py + main.py Section 4)
# ===========================================================================


class TestHonestStorageAccountingUI:
    def test_planner_storage_effect_and_preview_labels(self, isolated_home):
        brew_cand = CleanupCandidate(
            id="vendor-brew",
            target=str(isolated_home / "Library" / "Caches" / "Homebrew"),
            target_type="directory",
            category="vendor_managed_cache",
            safety_tier="A",
            size_bytes=600 * MB,
            estimated_reclaim_bytes=600 * MB,
            recommended_action="native_cleanup",
            native_cleanup_available=True,
            native_cleanup_id="homebrew_cleanup",
            source="Homebrew",
            disposition="actionable",
            reversible=False,
        )
        npm_cand = CleanupCandidate(
            id="vendor-npm",
            target=str(isolated_home / ".npm"),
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
            id="inst-old",
            target=str(isolated_home / "Downloads" / "Old.dmg"),
            target_type="file",
            category="installer",
            safety_tier="A",
            size_bytes=400 * MB,
            estimated_reclaim_bytes=400 * MB,
            recommended_action="move_to_trash",
            disposition="actionable",
            reversible=True,
        )
        startup_cand = CleanupCandidate(
            id="startup-old",
            target=str(isolated_home / "Library" / "LaunchAgents" / "com.old.agent.plist"),
            target_type="startup_item",
            category="startup_item",
            safety_tier="B",
            size_bytes=4096,
            estimated_reclaim_bytes=0,
            recommended_action="disable_startup",
            disposition="actionable",
            reversible=True,
        )

        brew_act = plan_action_from_candidate(brew_cand)
        npm_act = plan_action_from_candidate(npm_cand)
        trash_act = plan_action_from_candidate(trash_cand)
        startup_act = plan_action_from_candidate(startup_cand)

        assert brew_act.metadata["storage_effect"] == "immediate_vendor_reclaim"
        assert brew_act.metadata["reclaim_is_approximate"] is False
        assert npm_act.metadata["storage_effect"] == "immediate_vendor_reclaim"
        assert npm_act.metadata["reclaim_is_approximate"] is True
        assert trash_act.metadata["storage_effect"] == "staged_for_undo"
        assert startup_act.metadata["storage_effect"] == "no_storage_change"

        valid = ValidationResult(valid=True)
        brew_preview = format_dry_run_preview(brew_act, valid, home_dir=str(isolated_home))
        npm_preview = format_dry_run_preview(npm_act, valid, home_dir=str(isolated_home))
        trash_preview = format_dry_run_preview(trash_act, valid, home_dir=str(isolated_home))

        assert "Reclaim:" in brew_preview and "(vendor-native)" in brew_preview
        assert "Staged:" not in brew_preview

        assert "Reclaim:" in npm_preview and "(approximate vendor-native free)" in npm_preview
        assert "Staged:" not in npm_preview

        assert "Staged:" in trash_preview and "retained for undo" in trash_preview
        assert "Reclaim:" not in trash_preview

    def test_main_section4_renders_indented_immediate_and_staged_lines(self, capsys):
        snap = F.snapshot()
        intelligence = {
            "actionable": [],
            "review": [],
            "informational": [],
            "blocked": [],
            "summary": {
                "actionable_count": 3,
                "review_count": 1,
                "informational_count": 0,
                "blocked_count": 0,
                "actionable_reclaim_bytes": 900 * MB,
                "immediate_reclaim_bytes": 500 * MB,
                "staged_for_undo_bytes": 400 * MB,
                "approximate_reclaim_count": 1,
                "review_reclaim_bytes": 200 * MB,
                "total_candidates": 4,
            },
        }

        main_cli.render_report(
            snap,
            perf_findings=[],
            cleanup_findings=[],
            sec_findings=[],
            intelligence=intelligence,
        )
        out = capsys.readouterr().out

        assert "4. STORAGE HYGIENE SUMMARY" in out
        assert "High-Confidence Actionable Space: 900.0 MB (3 items)" in out
        assert "├─ Immediate Vendor Reclaim:     ~500.0 MB" in out
        assert "└─ Staged for Undo (Reversible): 400.0 MB" in out
