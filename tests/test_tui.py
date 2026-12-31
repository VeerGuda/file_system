"""
tests/test_tui.py

Strictly isolated Textual TUI & CLI `--tui` tests:
- Uses asyncio.run(...) with Textual's `async with app.run_test() as pilot:`
  (no pytest-asyncio plugin required).
- Uses mocked MaintenanceController and realistic ScanState — never touches
  real ~/.file_cleanup or user files.
- Covers:
  - Mounting all 6 tabs and switching via keys 1–6.
  - Storage Cleanup tab:
    - Filtering by Actionable, Review, Blocked, All.
    - `#btn-select-safe` selects ONLY default_selectable=True reversible items.
    - Toggling a blocked or review-only row leaves selection unchanged and
      displays a blocker/reason message without crashing.
    - `#btn-preview` opens PreviewModal without calling execute_approved_actions.
    - `#btn-execute` opens ConfirmExecuteModal (with irreversible warning when
      an irreversible action is selected); `#btn-cancel-modal` cancels without
      executing.
  - Markup & None resilience: paths/names/blockers containing `bad[/]name.dmg`
    and explicit None for cpu_percent/used_percent render across all 6 tabs
    without MarkupError or TypeError.
  - `main.py --tui`:
    - Rejects incompatible flags (--execute, --json, --trends, --apps) with exit 1.
    - Prints helpful install hint and returns 1 when ui.tui raises ImportError.
    - Passes expected arguments to launch_tui for
      `--tui --quick --session s1 --no-vendor-probes --no-telemetry`.
"""

from __future__ import annotations

import asyncio
import sys
import types
from typing import Any, Dict, Iterable, List, Optional
from unittest.mock import MagicMock

import pytest
from textual.widgets import DataTable, Label, Static, TabbedContent

import main as cli
from Actions.models import ProposedAction
from Analysis.app_manager import ApplicationProfile
from ui.controller import (
    CandidateRow,
    MaintenanceController,
    ScanState,
    SelectionSummary,
)
from ui.tui import ConfirmExecuteModal, MaintenanceApp, PreviewModal

MB = 1024 ** 2
GB = 1024 ** 3


def _build_realistic_scan_state() -> ScanState:
    act_dmg = ProposedAction(
        id="act_dmg_1",
        action_type="move_to_trash",
        target="/tmp/fake_home/Downloads/OldApp.dmg",
        description="Move OldApp.dmg to Trash",
        reversible=True,
        source_recommendation_id="cand_dmg_1",
        metadata={"category": "installer", "estimated_reclaim_bytes": 150 * MB},
    )
    act_cache = ProposedAction(
        id="act_cache_1",
        action_type="clear_cache",
        target="/tmp/fake_home/Library/Caches/com.example.app",
        description="Clear com.example.app cache",
        reversible=True,
        source_recommendation_id="cand_cache_1",
        metadata={"category": "cache", "estimated_reclaim_bytes": 80 * MB},
    )
    act_brew = ProposedAction(
        id="act_brew_1",
        action_type="native_cleanup",
        target="vendor://homebrew/cache",
        description="Run brew cleanup",
        reversible=False,
        source_recommendation_id="cand_brew_1",
        metadata={
            "category": "vendor_managed_cache",
            "native_cleanup_id": "homebrew_cache",
            "estimated_reclaim_bytes": 400 * MB,
        },
    )

    candidates = [
        CandidateRow(
            candidate_id="cand_dmg_1",
            action_id="act_dmg_1",
            bucket="high_priority_actionable",
            category="installer",
            source="OldApp.dmg",
            target="/tmp/fake_home/Downloads/OldApp.dmg",
            size_bytes=150 * MB,
            estimated_reclaim_bytes=150 * MB,
            confidence=0.95,
            risk=0.05,
            reversible=True,
            action_type="move_to_trash",
            recommended_action="move_to_trash",
            native_cleanup_id=None,
            evidence=["Installer older than 30 days"],
            blockers=[],
            executable=True,
            default_selectable=True,
        ),
        CandidateRow(
            candidate_id="cand_cache_1",
            action_id="act_cache_1",
            bucket="high_priority_actionable",
            category="cache",
            source="Example Cache",
            target="/tmp/fake_home/Library/Caches/com.example.app",
            size_bytes=80 * MB,
            estimated_reclaim_bytes=80 * MB,
            confidence=0.90,
            risk=0.10,
            reversible=True,
            action_type="clear_cache",
            recommended_action="clear_cache",
            native_cleanup_id=None,
            evidence=["Disposable app cache"],
            blockers=[],
            executable=True,
            default_selectable=True,
        ),
        CandidateRow(
            candidate_id="cand_brew_1",
            action_id="act_brew_1",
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
            evidence=["Vendor probe detected 400 MB"],
            blockers=[],
            executable=True,
            default_selectable=False,
        ),
        CandidateRow(
            candidate_id="cand_review_1",
            action_id=None,
            bucket="review",
            category="personal_file",
            source="LargeMovie.mov",
            target="/tmp/fake_home/Movies/LargeMovie.mov",
            size_bytes=1 * GB,
            estimated_reclaim_bytes=1 * GB,
            confidence=0.60,
            risk=0.70,
            reversible=True,
            action_type="review",
            recommended_action="review",
            native_cleanup_id=None,
            evidence=["Large user file requires manual review"],
            blockers=[],
            executable=False,
            default_selectable=False,
        ),
        CandidateRow(
            candidate_id="cand_blocked_1",
            action_id=None,
            bucket="blocked",
            category="cache",
            source="Protected Cache",
            target="/System/Library/Caches/com.apple.core",
            size_bytes=200 * MB,
            estimated_reclaim_bytes=200 * MB,
            confidence=0.90,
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

    app_profiles = [
        ApplicationProfile(
            name="Notes Plus",
            bundle_id="com.example.notesplus",
            version="2.1.0",
            install_location="/Applications/Notes Plus.app",
            architecture="Apple Silicon (arm64)",
            developer="Example Corp",
            signature_status="signed",
            app_size_bytes=120 * MB,
            cache_size_bytes=80 * MB,
            associated_data_bytes=20 * MB,
            total_footprint_bytes=220 * MB,
            associated_paths=[
                {
                    "path": "/tmp/fake_home/Library/Caches/com.example.notesplus",
                    "role": "cache",
                    "size_bytes": 80 * MB,
                    "disposable": True,
                }
            ],
            running=True,
            process_count=2,
            pids=[1001, 1002],
            cpu_percent=4.5,
            memory_percent=2.1,
            startup_enabled=True,
            startup_entries=[{"label": "com.example.notesplus.agent"}],
            uninstall_hint="Move /Applications/Notes Plus.app to Trash",
        )
    ]

    snapshot = {
        "timestamp": "2026-12-30T12:00:00Z",
        "platform": "macos",
        "system": {
            "cpu_percent": 22.5,
            "cpu_sampling": {"current_percent": 22.5},
            "memory": {
                "used_percent": 61.0,
                "used_bytes": 10 * GB,
                "total_bytes": 16 * GB,
                "pressure_level": "normal",
            },
            "disk": {
                "used_percent": 55.0,
                "used_bytes": 275 * GB,
                "free_bytes": 225 * GB,
            },
            "uptime": {"formatted": "3d 4h"},
            "os_info": {"os_name": "macOS", "os_version": "15.2"},
            "hardware": {"cpu_brand": "Apple M3"},
            "security_posture": {"sip": True, "filevault": True, "gatekeeper": True},
        },
        "application_inventory": [
            {
                "name": "Notes Plus",
                "running": True,
                "cpu_percent": 4.5,
                "mem_percent": 2.1,
                "process_count": 2,
                "total_size_mb": 220.0,
            }
        ],
        "startup_entries": [
            {
                "label": "com.example.notesplus.agent",
                "type": "user_agent",
                "is_running": True,
                "developer": "Example Corp",
            }
        ],
    }

    return ScanState(
        session_id="sess_tui_001",
        scan_mode="quick",
        snapshot=snapshot,
        performance_findings=[
            {
                "severity": "medium",
                "finding_type": "suspected_cause",
                "title": "Elevated CPU usage",
                "reason": "Background sync process active",
            }
        ],
        security_findings=[
            {
                "severity": "low",
                "finding_type": "observation",
                "title": "Startup agent registered",
                "reason": "com.example.notesplus.agent runs at login",
            }
        ],
        cleanup_report={
            "summary": {
                "actionable_count": 3,
                "review_count": 1,
                "blocked_count": 1,
                "informational_count": 0,
                "actionable_reclaim_bytes": 630 * MB,
                "staged_for_undo_bytes": 230 * MB,
                "immediate_reclaim_bytes": 400 * MB,
                "review_reclaim_bytes": 1 * GB,
            }
        },
        proposed_actions=[act_dmg, act_cache, act_brew],
        candidates=candidates,
        app_profiles=app_profiles,
        app_summary={
            "total_apps": 1,
            "running_apps": 1,
            "startup_apps": 1,
            "total_footprint_bytes": 220 * MB,
            "total_cache_bytes": 80 * MB,
        },
        trends={"insufficient_data": True, "snapshot_count": 1},
    )


def _make_mock_controller(
    state: ScanState,
    history_records: Optional[List[Dict[str, Any]]] = None,
) -> MagicMock:
    """Create a mocked MaintenanceController delegating pure read-only helpers."""
    real_helper = MaintenanceController(home_dir="/tmp/never_used_tui_test")
    mock_ctrl = MagicMock(spec=MaintenanceController)
    mock_ctrl.filter_candidates.side_effect = real_helper.filter_candidates
    mock_ctrl.summarize_selection.side_effect = real_helper.summarize_selection
    mock_ctrl.get_history_and_recovery.return_value = {
        "history": list(history_records or []),
        "recovery": {
            "totals": {
                "recoverable_count": len(history_records or []),
                "undo_ready_count": len(history_records or []),
                "total_retained_bytes": 150 * MB if history_records else 0,
                "retained_tracked_bytes": 150 * MB if history_records else 0,
                "retained_untracked_bytes": 0,
            }
        },
        "trends": state.trends,
    }

    def _fake_preview(scan_state: ScanState, selected_ids: Iterable[str]) -> List[Dict[str, Any]]:
        summary = real_helper.summarize_selection(scan_state, selected_ids)
        rows_by_aid = {r.action_id: r for r in scan_state.candidates if r.action_id}
        out: List[Dict[str, Any]] = []
        for aid in summary.selected_action_ids:
            row = rows_by_aid[aid]
            out.append(
                {
                    "action_id": aid,
                    "action_type": row.action_type,
                    "target": row.target,
                    "valid": True,
                    "reason": None,
                    "dry_run_message": f"[DRY-RUN] Would run {row.action_type} on {row.target}",
                    "reversible": row.reversible,
                    "estimated_reclaim_bytes": row.estimated_reclaim_bytes,
                }
            )
        return out

    mock_ctrl.preview_actions.side_effect = _fake_preview
    mock_ctrl.run_scan.return_value = state
    mock_ctrl.load_session.return_value = state
    return mock_ctrl


# ---------------------------------------------------------------------------
# 1. Tabs mount & keys 1-6 switching
# ---------------------------------------------------------------------------


def test_tui_mounts_all_six_tabs_and_switches_with_number_keys() -> None:
    state = _build_realistic_scan_state()
    ctrl = _make_mock_controller(state)
    app = MaintenanceApp(controller=ctrl, auto_scan=False)

    async def _run() -> None:
        async with app.run_test(size=(120, 40)) as pilot:
            app.apply_scan_state(state)
            await pilot.pause()

            tabs = app.query_one("#main-tabs", TabbedContent)
            expected_tabs = [
                ("1", "tab-overview"),
                ("2", "tab-performance"),
                ("3", "tab-cleanup"),
                ("4", "tab-apps"),
                ("5", "tab-security"),
                ("6", "tab-history"),
            ]
            # Verify all 6 panes exist
            for _, pane_id in expected_tabs:
                assert app.query_one(f"#{pane_id}") is not None

            # Press 1-6 and verify active tab switches cleanly
            for key, pane_id in expected_tabs:
                await pilot.press(key)
                await pilot.pause()
                assert tabs.active == pane_id

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Storage Cleanup tab: filtering, safe select, blocked/review toggle,
#    PreviewModal, ConfirmExecuteModal & cancel
# ---------------------------------------------------------------------------


def test_tui_cleanup_filtering_and_safe_selection() -> None:
    state = _build_realistic_scan_state()
    ctrl = _make_mock_controller(state)
    app = MaintenanceApp(controller=ctrl, auto_scan=False)

    async def _run() -> None:
        async with app.run_test(size=(120, 40)) as pilot:
            app.apply_scan_state(state)
            await pilot.press("3")
            await pilot.pause()

            table = app.query_one("#cleanup-table", DataTable)
            assert table.row_count == 5

            # Filter by Actionable
            await pilot.click("#cleanup-filter-actionable")
            await pilot.pause()
            assert table.row_count == 3

            # Filter by Review
            await pilot.click("#cleanup-filter-review")
            await pilot.pause()
            assert table.row_count == 1

            # Filter by Blocked
            await pilot.click("#cleanup-filter-blocked")
            await pilot.pause()
            assert table.row_count == 1

            # Filter back to All
            await pilot.click("#cleanup-filter-all")
            await pilot.pause()
            assert table.row_count == 5

            # Click Select Safe Reversible: must select ONLY default_selectable=True
            # reversible items (act_dmg_1, act_cache_1), skipping act_brew_1, review, blocked
            await pilot.click("#btn-select-safe")
            await pilot.pause()
            assert app.selected_action_ids == {"act_dmg_1", "act_cache_1"}

    asyncio.run(_run())


def test_tui_toggle_blocked_and_review_rows_leaves_selection_unchanged() -> None:
    state = _build_realistic_scan_state()
    ctrl = _make_mock_controller(state)
    app = MaintenanceApp(controller=ctrl, auto_scan=False)

    async def _run() -> None:
        async with app.run_test(size=(120, 40)) as pilot:
            app.apply_scan_state(state)
            await pilot.press("3")
            await pilot.pause()

            # Switch to Blocked filter and try toggling row 0
            await pilot.click("#cleanup-filter-blocked")
            await pilot.pause()
            await pilot.click("#btn-toggle-select")
            await pilot.pause()

            assert app.selected_action_ids == set()
            status_text = str(app.query_one("#scan-status", Label).render())
            assert "Protected OS path" in status_text or "Cannot select" in status_text

            # Switch to Review filter and try toggling row 0
            await pilot.click("#cleanup-filter-review")
            await pilot.pause()
            await pilot.click("#btn-toggle-select")
            await pilot.pause()

            assert app.selected_action_ids == set()
            status_text_review = str(app.query_one("#scan-status", Label).render())
            assert "review" in status_text_review.lower() or "cannot select" in status_text_review.lower()

    asyncio.run(_run())


def test_tui_preview_modal_and_confirm_execute_modal_cancel_never_executes() -> None:
    state = _build_realistic_scan_state()
    ctrl = _make_mock_controller(state)
    app = MaintenanceApp(controller=ctrl, auto_scan=False)

    async def _run() -> None:
        async with app.run_test(size=(120, 40)) as pilot:
            app.apply_scan_state(state)
            await pilot.press("3")
            await pilot.pause()

            # Select safe reversible items + manually include irreversible native_cleanup
            await pilot.click("#btn-select-safe")
            await pilot.pause()
            app.selected_action_ids.add("act_brew_1")
            app._render_cleanup_table()
            await pilot.pause()

            # Open PreviewModal via #btn-preview
            await pilot.click("#btn-preview")
            await pilot.pause()
            assert isinstance(app.screen, PreviewModal)
            preview_body = str(app.screen.query_one("#preview-modal-body", Static).render())
            assert "act_dmg_1" in preview_body
            assert "act_brew_1" in preview_body
            assert ctrl.preview_actions.call_count == 1
            assert ctrl.execute_approved_actions.call_count == 0

            # Close PreviewModal
            await pilot.click("#btn-close-preview")
            await pilot.pause()
            assert not isinstance(app.screen, PreviewModal)

            # Open ConfirmExecuteModal via #btn-execute
            await pilot.click("#btn-execute")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmExecuteModal)
            confirm_body = str(app.screen.query_one("#confirm-execute-body", Static).render())
            assert "IRREVERSIBLE" in confirm_body
            assert "act_brew_1" in confirm_body

            # Cancel execution via #btn-cancel-modal
            await pilot.click("#btn-cancel-modal")
            await pilot.pause()
            assert not isinstance(app.screen, ConfirmExecuteModal)
            assert ctrl.execute_approved_actions.call_count == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Markup & None resilience across all 6 tabs
# ---------------------------------------------------------------------------


def test_tui_markup_and_none_resilience_across_all_tabs() -> None:
    tricky = "bad[/]name.dmg"
    act_tricky = ProposedAction(
        id="act_bad_1",
        action_type="move_to_trash",
        target=f"/tmp/fake_home/Downloads/{tricky}",
        description=f"Move {tricky} to Trash",
        reversible=True,
        source_recommendation_id="cand_bad_1",
        metadata={"category": "installer", "estimated_reclaim_bytes": 50 * MB},
    )

    state = ScanState(
        session_id="sess_[bad[/]id]",
        scan_mode="quick",
        snapshot={
            "timestamp": "2026-12-30T12:00:00Z",
            "platform": "macos",
            "system": {
                "cpu_percent": None,
                "cpu_sampling": {"current_percent": None},
                "memory": {
                    "used_percent": None,
                    "used_bytes": None,
                    "total_bytes": None,
                    "pressure_level": f"warn[{tricky}]",
                },
                "disk": {
                    "used_percent": None,
                    "used_bytes": None,
                    "free_bytes": None,
                },
                "uptime": {"formatted": f"up {tricky}"},
                "os_info": {"os_name": f"macOS {tricky}", "os_version": "15.2"},
                "hardware": {"cpu_brand": f"CPU {tricky}"},
                "security_posture": {"sip": f"state {tricky}"},
            },
            "application_inventory": [
                {
                    "name": tricky,
                    "running": True,
                    "cpu_percent": None,
                    "mem_percent": None,
                    "process_count": 1,
                    "total_size_mb": None,
                }
            ],
            "startup_entries": [
                {
                    "label": tricky,
                    "type": "user_agent",
                    "is_running": False,
                    "developer": f"Dev {tricky}",
                }
            ],
        },
        performance_findings=[
            {
                "severity": "high",
                "finding_type": "confirmed_problem",
                "title": f"Perf {tricky}",
                "reason": f"Reason {tricky}",
            }
        ],
        security_findings=[
            {
                "severity": "medium",
                "finding_type": "observation",
                "title": f"Sec {tricky}",
                "reason": f"Detail {tricky}",
            }
        ],
        cleanup_report={"summary": {}},
        proposed_actions=[act_tricky],
        candidates=[
            CandidateRow(
                candidate_id="cand_bad_1",
                action_id="act_bad_1",
                bucket="high_priority_actionable",
                category="installer",
                source=tricky,
                target=f"/tmp/fake_home/Downloads/{tricky}",
                size_bytes=50 * MB,
                estimated_reclaim_bytes=50 * MB,
                confidence=0.90,
                risk=0.10,
                reversible=True,
                action_type="move_to_trash",
                recommended_action="move_to_trash",
                native_cleanup_id=None,
                evidence=[f"Evidence {tricky}"],
                blockers=[],
                executable=True,
                default_selectable=True,
            ),
            CandidateRow(
                candidate_id="cand_bad_blocked",
                action_id=None,
                bucket="blocked",
                category="cache",
                source=tricky,
                target=f"/System/{tricky}",
                size_bytes=10 * MB,
                estimated_reclaim_bytes=10 * MB,
                confidence=None,
                risk=None,
                reversible=False,
                action_type=None,
                recommended_action=None,
                native_cleanup_id=None,
                evidence=[f"Blocked evidence {tricky}"],
                blockers=[f"Blocker {tricky}"],
                executable=False,
                default_selectable=False,
            ),
        ],
        app_profiles=[
            ApplicationProfile(
                name=tricky,
                bundle_id=f"com.example.{tricky}",
                version=tricky,
                install_location=f"/Applications/{tricky}.app",
                signature_status="unsigned",
                associated_paths=[
                    {
                        "path": f"/tmp/fake_home/Library/Caches/{tricky}",
                        "role": "cache",
                        "size_bytes": 10 * MB,
                        "disposable": True,
                    }
                ],
                startup_entries=[{"label": tricky}],
                uninstall_hint=f"Remove {tricky}",
            )
        ],
        app_summary={"total_apps": 1, "running_apps": 0, "startup_apps": 1},
        trends={
            "insufficient_data": False,
            "snapshot_count": 2,
            "oldest_recorded_at": tricky,
            "latest_recorded_at": tricky,
            "disk_free_delta_bytes": -10 * MB,
            "avg_cpu_percent": None,
            "avg_mem_used_percent": None,
            "growing_caches": [{"app_name": tricky, "delta_bytes": 5 * MB}],
        },
    )

    history = [
        {
            "timestamp": "2026-12-30T12:00:00Z",
            "action_id": "act_bad_1",
            "action_type": "move_to_trash",
            "status": "executed",
            "reversible": True,
            "actual_recovered_bytes": 0,
            "target": f"/tmp/fake_home/Downloads/{tricky}",
        }
    ]
    ctrl = _make_mock_controller(state, history_records=history)
    app = MaintenanceApp(controller=ctrl, auto_scan=False)

    async def _run() -> None:
        async with app.run_test(size=(120, 40)) as pilot:
            app.apply_scan_state(state)
            app.refresh_history_and_recovery()
            await pilot.pause()

            # Walk through all 6 tabs cleanly without MarkupError or TypeError
            for key in ("1", "2", "3", "4", "5", "6"):
                await pilot.press(key)
                await pilot.pause()

            # Also exercise preview and confirm modals with markup-containing target
            await pilot.press("3")
            await pilot.pause()
            await pilot.click("#btn-select-safe")
            await pilot.pause()
            await pilot.click("#btn-preview")
            await pilot.pause()
            assert isinstance(app.screen, PreviewModal)
            await pilot.click("#btn-close-preview")
            await pilot.pause()

            await pilot.click("#btn-execute")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmExecuteModal)
            await pilot.click("#btn-cancel-modal")
            await pilot.pause()

            # Toggle blocked row containing bad[/]name.dmg in blocker text
            await pilot.click("#cleanup-filter-blocked")
            await pilot.pause()
            await pilot.click("#btn-toggle-select")
            await pilot.pause()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. CLI `main.py --tui` flag validation, ImportError hint, launch_tui wiring
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["--tui", "--execute", "act_1"],
        ["--tui", "--json"],
        ["--tui", "--trends"],
        ["--tui", "--apps"],
    ],
)
def test_cli_tui_rejects_incompatible_flags(
    argv: List[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli.main(argv)
    assert rc == 1
    captured = capsys.readouterr()
    combined = (captured.out + captured.err).lower()
    assert "--tui" in combined


def test_cli_tui_missing_textual_prints_install_hint_and_returns_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Setting sys.modules["ui.tui"] = None forces `from ui.tui import launch_tui` to raise ImportError.
    monkeypatch.setitem(sys.modules, "ui.tui", None)
    rc = cli.main(["--tui"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "textual" in captured.err.lower()
    assert "pip install textual" in captured.err.lower()


def test_cli_tui_invokes_launch_tui_with_expected_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_kwargs: Dict[str, Any] = {}

    fake_tui_mod = types.ModuleType("ui.tui")

    def _fake_launch_tui(**kwargs: Any) -> None:
        captured_kwargs.update(kwargs)

    fake_tui_mod.launch_tui = _fake_launch_tui  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ui.tui", fake_tui_mod)

    rc = cli.main([
        "--tui",
        "--quick",
        "--session",
        "s1",
        "--no-vendor-probes",
        "--no-telemetry",
    ])
    assert rc == 0
    assert captured_kwargs == {
        "initial_session_id": "s1",
        "initial_mode": "quick",
        "include_vendor_probes": False,
        "record_telemetry": False,
        "auto_scan": False,
    }
