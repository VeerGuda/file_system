"""
tests/test_ui_controller.py

Strictly isolated tests for ui/controller.py:
- Zero UI-framework imports (AST verification).
- CandidateRow safety invariants across buckets, blockers, missing action_id,
  irreversible / native_cleanup actions.
- MaintenanceController:
  - run_scan with mocked collectors builds ScanState and persists session &
    telemetry exclusively inside isolated tmp_path home_dir.
  - load_session reconstructs ScanState without rescanning, and blocks execution
    when the session is expired or invalidated.
  - filter_candidates by bucket, category, and executable_only.
  - summarize_selection accounting (selected_candidate_bytes, staged_for_undo_bytes,
    immediate_vendor_reclaim_bytes, irreversible_count/irreversible_action_ids,
    rejected_ids).
  - preview_actions performs read-only dry-run without mutating disk.
  - execute_approved_actions:
    - Real reversible move_to_trash in isolated tmp_path, actual_recovered_bytes == 0,
      get_history_and_recovery + undo_last_action restores original file.
    - cancel_event halts execution between actions with partial completion.
    - Blocked/review/unknown IDs are strictly refused.
"""

from __future__ import annotations

import ast
import os
import threading
from pathlib import Path
from typing import Any, Dict, List

import pytest

import ui.controller as controller_mod
from Actions.models import ProposedAction
from models.scan_session import (
    create_scan_session,
    get_session_path,
    load_scan_session,
    save_scan_session,
)
from models.telemetry_store import list_snapshots
from ui.controller import (
    CandidateRow,
    MaintenanceController,
    ScanState,
    SelectionSummary,
)

MB = 1024 ** 2
GB = 1024 ** 3


def _make_sized_file(path: Path, size_bytes: int, content: bytes | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if content is not None:
        path.write_bytes(content)
        return
    with open(path, "wb") as fp:
        if size_bytes > 0:
            fp.seek(size_bytes - 1)
            fp.write(b"\x00")


def _build_isolated_snapshot(home_path: Path, dmg_files: List[Path]) -> Dict[str, Any]:
    cache_dir = home_path / "Library" / "Caches" / "com.example.testcache"
    _make_sized_file(cache_dir / "blob.bin", 120 * MB)

    installers = []
    for dmg in dmg_files:
        size_b = dmg.stat().st_size
        installers.append(
            {
                "name": dmg.name,
                "path": str(dmg),
                "size_bytes": size_b,
                "size_mb": round(size_b / MB, 2),
                "days_old": 120,
                "verified_bundle_id": "com.example.testapp",
            }
        )

    apps = [
        {
            "name": "Test App",
            "bundle_id": "com.example.testapp",
            "version": "1.2.3",
            "path": "/Applications/Test App.app",
            "architecture": "Apple Silicon (arm64)",
            "developer": "Example Corp",
            "app_size_bytes": 200 * MB,
            "last_used": "2026-12-29",
            "running": False,
            "associated_paths": [
                {
                    "path": str(cache_dir),
                    "role": "cache",
                    "size_bytes": 120 * MB,
                    "disposable": True,
                }
            ],
        }
    ]

    return {
        "timestamp": "2026-12-30T12:00:00Z",
        "platform": "macos",
        "system": {
            "cpu_percent": 14.5,
            "cpu_sampling": {"current_percent": 14.5, "avg_percent": 14.5},
            "memory": {
                "used_percent": 52.0,
                "used_bytes": 8 * GB,
                "total_bytes": 16 * GB,
                "pressure_level": "normal",
            },
            "disk": {
                "used_percent": 65.0,
                "used_bytes": 325 * GB,
                "free_bytes": 175 * GB,
                "total_bytes": 500 * GB,
            },
            "uptime": {"formatted": "1d 2h"},
            "os_info": {"os_name": "macOS", "os_version": "15.2"},
            "hardware": {"cpu_brand": "Apple M3", "architecture": "arm64"},
            "security_posture": {"sip": True, "filevault": True},
        },
        "processes": [],
        "grouped_apps": [],
        "applications": apps,
        "application_inventory": apps,
        "startup_entries": [],
        "files": {
            "summary": {"dev_caches_mb": 0.0, "large_files_count": 0, "large_files_total_mb": 0.0},
            "caches": [
                {
                    "name": "com.example.testcache",
                    "path": str(cache_dir),
                    "size_bytes": 120 * MB,
                    "size_mb": 120.0,
                }
            ],
            "downloads": {
                "total_bytes": sum(i["size_bytes"] for i in installers),
                "total_size_mb": round(sum(i["size_bytes"] for i in installers) / MB, 2),
                "installers": installers,
                "archives": [],
                "old_files": [],
            },
            "developer_caches": [],
            "logs": [],
            "trash": [],
            "large_files": [],
        },
    }


def _build_synthetic_state(home_path: Path) -> ScanState:
    """Build a deterministic ScanState containing every candidate bucket & action type."""
    dmg_a = home_path / "Downloads" / "OldInstallerA.dmg"
    dmg_b = home_path / "Downloads" / "OldInstallerB.dmg"
    _make_sized_file(dmg_a, 1024, content=b"DMG-PAYLOAD-A" * 64)
    _make_sized_file(dmg_b, 1024, content=b"DMG-PAYLOAD-B" * 64)

    act_trash_a = ProposedAction(
        id="act_trash_a",
        action_type="move_to_trash",
        target=str(dmg_a),
        description="Move OldInstallerA.dmg to Trash",
        reversible=True,
        source_recommendation_id="cand_trash_a",
        metadata={
            "category": "installer",
            "estimated_reclaim_bytes": 150 * MB,
            "size_bytes": 150 * MB,
        },
    )
    act_trash_b = ProposedAction(
        id="act_trash_b",
        action_type="move_to_trash",
        target=str(dmg_b),
        description="Move OldInstallerB.dmg to Trash",
        reversible=True,
        source_recommendation_id="cand_trash_b",
        metadata={
            "category": "installer",
            "estimated_reclaim_bytes": 80 * MB,
            "size_bytes": 80 * MB,
        },
    )
    act_vendor = ProposedAction(
        id="act_brew_cleanup",
        action_type="native_cleanup",
        target="vendor://homebrew/cache",
        description="Run brew cleanup",
        reversible=False,
        source_recommendation_id="cand_brew",
        metadata={
            "category": "vendor_managed_cache",
            "native_cleanup_id": "homebrew_cache",
            "estimated_reclaim_bytes": 400 * MB,
            "size_bytes": 400 * MB,
        },
    )

    rows = [
        CandidateRow(
            candidate_id="cand_trash_a",
            action_id="act_trash_a",
            bucket="high_priority_actionable",
            category="installer",
            source="OldInstallerA.dmg",
            target=str(dmg_a),
            size_bytes=150 * MB,
            estimated_reclaim_bytes=150 * MB,
            confidence=0.92,
            risk=0.10,
            reversible=True,
            action_type="move_to_trash",
            recommended_action="move_to_trash",
            native_cleanup_id=None,
            evidence=["Leftover installer older than 30 days"],
            blockers=[],
            executable=True,
            default_selectable=True,
        ),
        CandidateRow(
            candidate_id="cand_trash_b",
            action_id="act_trash_b",
            bucket="high_priority_actionable",
            category="installer",
            source="OldInstallerB.dmg",
            target=str(dmg_b),
            size_bytes=80 * MB,
            estimated_reclaim_bytes=80 * MB,
            confidence=0.90,
            risk=0.12,
            reversible=True,
            action_type="move_to_trash",
            recommended_action="move_to_trash",
            native_cleanup_id=None,
            evidence=["Leftover installer older than 30 days"],
            blockers=[],
            executable=True,
            default_selectable=True,
        ),
        CandidateRow(
            candidate_id="cand_brew",
            action_id="act_brew_cleanup",
            bucket="high_priority_actionable",
            category="vendor_managed_cache",
            source="Homebrew Cache",
            target="vendor://homebrew/cache",
            size_bytes=400 * MB,
            estimated_reclaim_bytes=400 * MB,
            confidence=0.88,
            risk=0.20,
            reversible=False,
            action_type="native_cleanup",
            recommended_action="native_cleanup",
            native_cleanup_id="homebrew_cache",
            evidence=["Vendor probe reported 400 MB"],
            blockers=[],
            executable=True,
            default_selectable=False,
        ),
        CandidateRow(
            candidate_id="cand_review",
            action_id=None,
            bucket="review",
            category="personal_file",
            source="LargeVideo.mov",
            target=str(home_path / "Movies" / "LargeVideo.mov"),
            size_bytes=1 * GB,
            estimated_reclaim_bytes=1 * GB,
            confidence=0.60,
            risk=0.70,
            reversible=True,
            action_type="review",
            recommended_action="review",
            native_cleanup_id=None,
            evidence=["Large user file"],
            blockers=[],
            executable=False,
            default_selectable=False,
        ),
        CandidateRow(
            candidate_id="cand_info",
            action_id=None,
            bucket="informational",
            category="installed_app",
            source="Big Suite",
            target="/Applications/Big Suite.app",
            size_bytes=2 * GB,
            estimated_reclaim_bytes=0,
            confidence=0.50,
            risk=0.40,
            reversible=False,
            action_type=None,
            recommended_action=None,
            native_cleanup_id=None,
            evidence=["Informational inventory item"],
            blockers=[],
            executable=False,
            default_selectable=False,
        ),
        CandidateRow(
            candidate_id="cand_blocked",
            action_id=None,
            bucket="blocked",
            category="cache",
            source="Protected System Cache",
            target="/System/Library/Caches/com.apple.system",
            size_bytes=500 * MB,
            estimated_reclaim_bytes=500 * MB,
            confidence=0.95,
            risk=0.95,
            reversible=False,
            action_type=None,
            recommended_action=None,
            native_cleanup_id=None,
            evidence=[],
            blockers=["Protected OS path"],
            executable=False,
            default_selectable=False,
        ),
    ]

    return ScanState(
        session_id="sess_test_001",
        scan_mode="quick",
        snapshot={"timestamp": "2026-12-30T12:00:00Z", "platform": "macos", "system": {}},
        performance_findings=[],
        security_findings=[],
        cleanup_report={"summary": {}},
        proposed_actions=[act_trash_a, act_trash_b, act_vendor],
        candidates=rows,
        app_profiles=[],
        app_summary={},
        trends={},
    )


# ---------------------------------------------------------------------------
# 1. Zero UI-framework imports AST check
# ---------------------------------------------------------------------------


def test_controller_has_zero_ui_framework_imports() -> None:
    controller_path = Path(controller_mod.__file__).resolve()
    tree = ast.parse(controller_path.read_text(encoding="utf-8"), filename=str(controller_path))

    forbidden = {"textual", "rich", "tkinter", "curses"}
    found_forbidden: List[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in forbidden:
                    found_forbidden.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                top = node.module.split(".")[0]
                if top in forbidden:
                    found_forbidden.append(node.module)

    assert found_forbidden == [], f"ui/controller.py must not import UI frameworks: {found_forbidden}"


# ---------------------------------------------------------------------------
# 2. CandidateRow safety invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bucket", ["review", "informational", "blocked"])
def test_candidate_row_non_actionable_buckets_never_executable_or_selectable(bucket: str) -> None:
    row = CandidateRow(
        candidate_id=f"cand_{bucket}",
        action_id="act_should_not_execute",
        bucket=bucket,
        category="cache",
        source="Some Item",
        target="/tmp/some_item",
        size_bytes=10 * MB,
        estimated_reclaim_bytes=10 * MB,
        confidence=0.95,
        risk=0.05,
        reversible=True,
        action_type="move_to_trash",
        recommended_action="move_to_trash",
        native_cleanup_id=None,
        evidence=[],
        blockers=[],
        executable=True,
        default_selectable=True,
    )
    assert row.executable is False
    assert row.default_selectable is False


@pytest.mark.parametrize(
    "action_id,blockers",
    [
        (None, []),
        ("", []),
        ("   ", []),
        ("act_1", ["App is currently running"]),
    ],
)
def test_candidate_row_actionable_with_blockers_or_missing_action_id_not_executable(
    action_id: str | None,
    blockers: List[str],
) -> None:
    row = CandidateRow(
        candidate_id="cand_blocked_actionable",
        action_id=action_id,
        bucket="high_priority_actionable",
        category="cache",
        source="Cache",
        target="/tmp/cache",
        size_bytes=50 * MB,
        estimated_reclaim_bytes=50 * MB,
        confidence=0.9,
        risk=0.1,
        reversible=True,
        action_type="move_to_trash",
        recommended_action="move_to_trash",
        native_cleanup_id=None,
        evidence=[],
        blockers=blockers,
        executable=True,
        default_selectable=True,
    )
    assert row.executable is False
    assert row.default_selectable is False


def test_candidate_row_irreversible_and_native_cleanup_not_default_selectable() -> None:
    irreversible_row = CandidateRow(
        candidate_id="cand_irrev",
        action_id="act_irrev",
        bucket="high_priority_actionable",
        category="cache",
        source="Irreversible Action",
        target="/tmp/irrev",
        size_bytes=100 * MB,
        estimated_reclaim_bytes=100 * MB,
        confidence=0.9,
        risk=0.2,
        reversible=False,
        action_type="clear_cache",
        recommended_action="clear_cache",
        native_cleanup_id=None,
        evidence=[],
        blockers=[],
        executable=True,
        default_selectable=True,
    )
    assert irreversible_row.executable is True
    assert irreversible_row.default_selectable is False

    native_row = CandidateRow(
        candidate_id="cand_native",
        action_id="act_native",
        bucket="high_priority_actionable",
        category="vendor_managed_cache",
        source="Homebrew",
        target="vendor://homebrew/cache",
        size_bytes=200 * MB,
        estimated_reclaim_bytes=200 * MB,
        confidence=0.9,
        risk=0.2,
        reversible=True,  # even if caller erroneously passes reversible=True
        action_type="native_cleanup",
        recommended_action="native_cleanup",
        native_cleanup_id="homebrew_cache",
        evidence=[],
        blockers=[],
        executable=True,
        default_selectable=True,
    )
    assert native_row.executable is True
    assert native_row.default_selectable is False


def test_candidate_row_reversible_actionable_allows_default_selectable_and_rejects_bad_bucket() -> None:
    row = CandidateRow(
        candidate_id="cand_ok",
        action_id="act_ok",
        bucket="high_priority_actionable",
        category="installer",
        source="App.dmg",
        target="/tmp/App.dmg",
        size_bytes=50 * MB,
        estimated_reclaim_bytes=50 * MB,
        confidence=0.95,
        risk=0.05,
        reversible=True,
        action_type="move_to_trash",
        recommended_action="move_to_trash",
        native_cleanup_id=None,
        evidence=["Old installer"],
        blockers=[],
        executable=True,
        default_selectable=True,
    )
    assert row.executable is True
    assert row.default_selectable is True

    with pytest.raises(ValueError, match="Invalid bucket"):
        CandidateRow(
            candidate_id="bad",
            action_id=None,
            bucket="unknown_bucket",
            category="cache",
            source=None,
            target="/tmp/x",
            size_bytes=0,
            estimated_reclaim_bytes=0,
            confidence=None,
            risk=None,
            reversible=False,
            action_type=None,
            recommended_action=None,
            native_cleanup_id=None,
        )


# ---------------------------------------------------------------------------
# 3. MaintenanceController: run_scan & load_session
# ---------------------------------------------------------------------------


def test_controller_run_scan_builds_state_and_persists_isolated_session_and_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    dmg = tmp_path / "Downloads" / "StaleInstaller.dmg"
    _make_sized_file(dmg, 150 * MB)
    fake_snapshot = _build_isolated_snapshot(tmp_path, [dmg])

    monkeypatch.setattr(controller_mod, "build_snapshot", lambda **kwargs: fake_snapshot)

    stages: List[str] = []
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = ctrl.run_scan(
        mode="quick",
        workers=2,
        include_vendor_probes=False,
        save_session=True,
        record_telemetry=True,
        progress_callback=lambda stage, msg: stages.append(stage),
    )

    assert isinstance(state, ScanState)
    assert state.scan_mode == "quick"
    assert state.session_id is not None
    assert len(state.candidates) >= 1
    assert len(state.app_profiles) == 1
    assert state.app_summary.get("total_apps") == 1
    assert isinstance(state.trends, dict)
    assert "snapshot" in stages and "done" in stages

    # Session persisted inside isolated tmp_path
    session_file = get_session_path(state.session_id, home_dir=str(tmp_path))
    assert os.path.isfile(session_file)
    assert str(tmp_path) in session_file

    # Telemetry persisted inside isolated tmp_path
    db_path = str(tmp_path / ".file_cleanup" / "telemetry.db")
    assert os.path.isfile(db_path)
    recorded_snaps = list_snapshots(db_path=db_path)
    assert len(recorded_snaps) == 1


def test_controller_load_session_without_rescan_and_blocks_expired_or_invalidated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    dmg = tmp_path / "Downloads" / "SavedInstaller.dmg"
    _make_sized_file(dmg, 150 * MB)
    fake_snapshot = _build_isolated_snapshot(tmp_path, [dmg])

    monkeypatch.setattr(controller_mod, "build_snapshot", lambda **kwargs: fake_snapshot)
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    initial_state = ctrl.run_scan(
        mode="quick",
        include_vendor_probes=False,
        save_session=True,
        record_telemetry=False,
    )
    assert initial_state.session_id is not None
    assert any(row.executable for row in initial_state.candidates)

    # Ensure load_session NEVER invokes build_snapshot
    def _fail_if_called(**kwargs: Any) -> None:
        raise AssertionError("load_session must not rescan via build_snapshot")

    monkeypatch.setattr(controller_mod, "build_snapshot", _fail_if_called)

    loaded_state = ctrl.load_session(initial_state.session_id)
    assert loaded_state.session_id == initial_state.session_id
    assert len(loaded_state.app_profiles) == 1
    assert any(row.executable for row in loaded_state.candidates)

    # 1) Expired session blocks execution
    expired_session = load_scan_session(initial_state.session_id, home_dir=str(tmp_path))
    expired_session.expires_at = "2020-01-01T00:00:00Z"
    save_scan_session(expired_session, home_dir=str(tmp_path))

    expired_state = ctrl.load_session(initial_state.session_id)
    assert all(row.executable is False for row in expired_state.candidates)
    assert all(row.default_selectable is False for row in expired_state.candidates)
    actionable_rows = [r for r in expired_state.candidates if r.bucket == "high_priority_actionable"]
    assert actionable_rows
    assert all(len(r.blockers) > 0 for r in actionable_rows)

    # 2) Invalidated session blocks execution
    invalid_session = create_scan_session(
        snapshot=fake_snapshot,
        recommendations=[],
        proposed_actions=initial_state.proposed_actions,
        scan_mode="quick",
    )
    invalid_session.status = "invalidated"
    save_scan_session(invalid_session, home_dir=str(tmp_path))

    invalid_state = ctrl.load_session(invalid_session.session_id)
    assert all(row.executable is False for row in invalid_state.candidates)
    summary = ctrl.summarize_selection(
        invalid_state,
        [a.id for a in invalid_state.proposed_actions],
    )
    assert summary.selected_count == 0
    assert len(summary.rejected_ids) == len(invalid_state.proposed_actions)


# ---------------------------------------------------------------------------
# 4. filter_candidates & summarize_selection
# ---------------------------------------------------------------------------


def test_controller_filter_candidates(tmp_path: Path) -> None:
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = _build_synthetic_state(tmp_path)
    original_len = len(state.candidates)

    all_rows = ctrl.filter_candidates(state)
    assert len(all_rows) == original_len

    actionable = ctrl.filter_candidates(state, bucket="high_priority_actionable")
    assert {r.candidate_id for r in actionable} == {"cand_trash_a", "cand_trash_b", "cand_brew"}

    review = ctrl.filter_candidates(state, bucket="review")
    assert [r.candidate_id for r in review] == ["cand_review"]

    blocked = ctrl.filter_candidates(state, bucket="blocked")
    assert [r.candidate_id for r in blocked] == ["cand_blocked"]

    installers = ctrl.filter_candidates(state, category="installer")
    assert {r.candidate_id for r in installers} == {"cand_trash_a", "cand_trash_b"}

    exec_only = ctrl.filter_candidates(state, executable_only=True)
    assert all(r.executable for r in exec_only)
    assert len(exec_only) == 3

    # Combined filter
    exec_vendor = ctrl.filter_candidates(
        state,
        bucket="high_priority_actionable",
        category="vendor_managed_cache",
        executable_only=True,
    )
    assert [r.action_id for r in exec_vendor] == ["act_brew_cleanup"]
    assert len(state.candidates) == original_len


def test_controller_summarize_selection_accounting_and_rejections(tmp_path: Path) -> None:
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = _build_synthetic_state(tmp_path)

    summary = ctrl.summarize_selection(
        state,
        [
            "act_trash_a",          # reversible staged: 150 MB
            "act_brew_cleanup",     # irreversible vendor native: 400 MB
            "act_trash_a",          # duplicate -> deduplicated
            "cand_review",          # review-only -> rejected
            "cand_blocked",         # blocked -> rejected
            "cand_info",            # informational -> rejected
            "nonexistent_id",       # unknown -> rejected
            "   ",                  # blank -> rejected
        ],
    )

    assert isinstance(summary, SelectionSummary)
    assert summary.selected_count == 2
    assert summary.selected_action_ids == ["act_trash_a", "act_brew_cleanup"]
    assert summary.selected_candidate_bytes == (150 + 400) * MB
    assert summary.staged_for_undo_bytes == 150 * MB
    assert summary.immediate_vendor_reclaim_bytes == 400 * MB
    assert summary.irreversible_count == 1
    assert summary.irreversible_action_ids == ["act_brew_cleanup"]
    assert set(summary.rejected_ids) == {
        "cand_review",
        "cand_blocked",
        "cand_info",
        "nonexistent_id",
        "   ",
    }


# ---------------------------------------------------------------------------
# 5. preview_actions (strictly read-only dry-run)
# ---------------------------------------------------------------------------


def test_controller_preview_actions_is_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = _build_synthetic_state(tmp_path)

    dmg_a = tmp_path / "Downloads" / "OldInstallerA.dmg"
    original_bytes = dmg_a.read_bytes()

    previews = ctrl.preview_actions(state, ["act_trash_a", "cand_blocked", "cand_review"])

    assert len(previews) == 1
    item = previews[0]
    assert item["action_id"] == "act_trash_a"
    assert item["action_type"] == "move_to_trash"
    assert item["target"] == str(dmg_a)
    assert item["valid"] is True
    assert item["reversible"] is True
    assert item["estimated_reclaim_bytes"] == 150 * MB

    # Zero disk mutation
    assert dmg_a.exists()
    assert dmg_a.read_bytes() == original_bytes
    assert not (tmp_path / ".Trash").exists()
    assert not (tmp_path / ".file_cleanup" / "action_history.json").exists()


# ---------------------------------------------------------------------------
# 6. execute_approved_actions: real move_to_trash + undo, cancel_event, refusal
# ---------------------------------------------------------------------------


def test_controller_execute_move_to_trash_and_undo_restores_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = _build_synthetic_state(tmp_path)

    dmg_a = tmp_path / "Downloads" / "OldInstallerA.dmg"
    original_bytes = dmg_a.read_bytes()
    assert dmg_a.exists()

    outcome = ctrl.execute_approved_actions(
        state,
        ["act_trash_a"],
        record_telemetry=True,
    )

    assert outcome["cancelled"] is False
    assert outcome["completed_count"] == 1
    assert outcome["failed_count"] == 0
    assert outcome["skipped_count"] == 0
    assert outcome["total_actual_recovered_bytes"] == 0
    assert len(outcome["results"]) == 1
    assert outcome["results"][0]["success"] is True
    assert outcome["results"][0]["actual_recovered_bytes"] == 0

    # File moved out of Downloads into isolated .Trash
    assert not dmg_a.exists()
    trash_entries = list((tmp_path / ".Trash").iterdir())
    assert len(trash_entries) == 1

    # History & recovery reflect the staged reversible action
    hr = ctrl.get_history_and_recovery(limit=10)
    assert len(hr["history"]) == 1
    assert hr["history"][0]["action_type"] == "move_to_trash"
    assert hr["history"][0]["reversible"] is True
    assert hr["recovery"]["totals"]["recoverable_count"] >= 1

    # Undo restores original file with identical content
    undo_res = ctrl.undo_last_action()
    assert undo_res["success"] is True
    assert dmg_a.exists()
    assert dmg_a.read_bytes() == original_bytes


def test_controller_execute_cancel_event_stops_between_actions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = _build_synthetic_state(tmp_path)

    dmg_a = tmp_path / "Downloads" / "OldInstallerA.dmg"
    dmg_b = tmp_path / "Downloads" / "OldInstallerB.dmg"
    cancel_event = threading.Event()

    # Cancel right after the first action begins so the second action is never executed.
    def _progress(current: int, total: int, msg: str) -> None:
        if current == 1:
            cancel_event.set()

    outcome = ctrl.execute_approved_actions(
        state,
        ["act_trash_a", "act_trash_b"],
        cancel_event=cancel_event,
        progress_callback=_progress,
        record_telemetry=False,
    )

    assert outcome["cancelled"] is True
    assert outcome["completed_count"] == 1
    assert outcome["failed_count"] == 0
    assert outcome["skipped_count"] == 1
    assert len(outcome["results"]) == 1
    assert not dmg_a.exists()
    assert dmg_b.exists()  # 2nd action was skipped due to cancellation


def test_controller_execute_refuses_blocked_review_and_unknown_ids(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    ctrl = MaintenanceController(home_dir=str(tmp_path), process_collector=lambda: [])
    state = _build_synthetic_state(tmp_path)

    dmg_a = tmp_path / "Downloads" / "OldInstallerA.dmg"
    outcome = ctrl.execute_approved_actions(
        state,
        ["cand_blocked", "cand_review", "cand_info", "does_not_exist"],
        record_telemetry=False,
    )

    assert outcome["cancelled"] is False
    assert outcome["completed_count"] == 0
    assert outcome["failed_count"] == 0
    assert outcome["skipped_count"] == 4
    assert outcome["results"] == []
    assert set(outcome["rejected_ids"]) == {
        "cand_blocked",
        "cand_review",
        "cand_info",
        "does_not_exist",
    }
    assert dmg_a.exists()
