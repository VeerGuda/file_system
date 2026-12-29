"""
tests/test_recovery.py

Strictly isolated unit tests for Actions.recovery (collect_recovery_summary
and format_recovery_report). All paths live strictly inside tmp_path.
"""

import os
import pytest

from Actions.executor import execute_action
from Actions.history import append_history_record, begin_journal_entry, get_history_path
from Actions.models import ProposedAction
from Actions.recovery import collect_recovery_summary, format_recovery_report
from Actions.undo import undo_action


def _write_bytes(path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def test_collect_recovery_summary_empty_home_creates_zero_directories(tmp_path):
    home = tmp_path / "empty_home"
    home.mkdir()

    summary = collect_recovery_summary(home_dir=str(home))

    assert not (home / ".file_cleanup").exists()
    assert not (home / ".Trash").exists()
    assert summary["recoverable_items"] == []
    assert summary["incomplete_journal_entries"] == []
    assert summary["untracked_managed_items"] == []
    assert summary["errors"] == []
    assert summary["totals"] == {
        "recoverable_count": 0,
        "undo_ready_count": 0,
        "incomplete_count": 0,
        "untracked_count": 0,
        "retained_tracked_bytes": 0,
        "retained_untracked_bytes": 0,
        "total_retained_bytes": 0,
        "by_category_bytes": {
            "trash": 0,
            "quarantine": 0,
            "cache_backup": 0,
            "startup_backup": 0,
        },
    }


def test_collect_recovery_summary_all_four_reversible_types_undone_excluded_and_conflict(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    # 1. move_to_trash
    trash_src = home / "Downloads" / "installer.dmg"
    _write_bytes(trash_src, b"A" * 4096)
    r_trash = execute_action(
        ProposedAction(
            id="act-trash",
            action_type="move_to_trash",
            target=str(trash_src),
            source_recommendation_id="rec-1",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert r_trash.success

    # 2. quarantine_file
    quar_src = home / "Downloads" / "suspect.bin"
    _write_bytes(quar_src, b"B" * 8192)
    r_quar = execute_action(
        ProposedAction(
            id="act-quar",
            action_type="quarantine_file",
            target=str(quar_src),
            source_recommendation_id="rec-2",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert r_quar.success

    # 3. clear_cache
    cache_dir = home / "Library" / "Caches" / "com.example.oldapp"
    _write_bytes(cache_dir / "blob.dat", b"C" * 16384)
    r_cache = execute_action(
        ProposedAction(
            id="act-cache",
            action_type="clear_cache",
            target=str(cache_dir),
            source_recommendation_id="rec-3",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert r_cache.success

    # 4. disable_startup
    plist_src = home / "Library" / "LaunchAgents" / "com.example.helper.plist"
    _write_bytes(plist_src, b"<plist>helper</plist>" * 200)
    r_startup = execute_action(
        ProposedAction(
            id="act-startup",
            action_type="disable_startup",
            target=str(plist_src),
            source_recommendation_id="rec-4",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert r_startup.success

    # 5. Another move_to_trash that we undo -> must be excluded from recoverable_items
    undone_src = home / "Downloads" / "restored.dmg"
    _write_bytes(undone_src, b"D" * 4096)
    r_undone = execute_action(
        ProposedAction(
            id="act-undone",
            action_type="move_to_trash",
            target=str(undone_src),
            source_recommendation_id="rec-5",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert r_undone.success
    undo_res = undo_action("act-undone", dry_run=False, home_dir=str(home))
    assert undo_res.success

    # 6. Create a destination conflict for the move_to_trash item (recreate original path)
    _write_bytes(trash_src, b"new-file-blocking-restore")

    summary = collect_recovery_summary(home_dir=str(home))
    assert summary["errors"] == []
    items = summary["recoverable_items"]
    assert len(items) == 4  # undone item excluded

    by_action_id = {item["action_id"]: item for item in items}
    assert set(by_action_id.keys()) == {"act-trash", "act-quar", "act-cache", "act-startup"}

    # Conflict on act-trash -> undo_available=False with blocker
    trash_item = by_action_id["act-trash"]
    assert trash_item["exists_on_disk"] is True
    assert trash_item["allocated_bytes"] > 0
    assert trash_item["undo_available"] is False
    assert trash_item["undo_blocker"]

    # Other 3 items are ready to undo
    for aid in ("act-quar", "act-cache", "act-startup"):
        item = by_action_id[aid]
        assert item["exists_on_disk"] is True
        assert item["allocated_bytes"] > 0
        assert item["undo_available"] is True
        assert item["undo_blocker"] is None

    # Secondary backup paths tracked for quarantine (.meta.json) and disable_startup (startup_backups)
    assert by_action_id["act-quar"]["secondary_backup_path"] is not None
    assert by_action_id["act-quar"]["secondary_backup_path"].endswith(".meta.json")
    assert by_action_id["act-startup"]["secondary_backup_path"] is not None
    assert "startup_backups" in by_action_id["act-startup"]["secondary_backup_path"]

    # Secondary backups should NOT appear as untracked items
    assert summary["untracked_managed_items"] == []

    totals = summary["totals"]
    assert totals["recoverable_count"] == 4
    assert totals["undo_ready_count"] == 3
    assert totals["incomplete_count"] == 0
    assert totals["untracked_count"] == 0
    for cat in ("trash", "quarantine", "cache_backup", "startup_backup"):
        assert totals["by_category_bytes"][cat] > 0
    assert totals["retained_tracked_bytes"] == sum(i["allocated_bytes"] for i in items)
    assert totals["total_retained_bytes"] == totals["retained_tracked_bytes"]


def test_collect_recovery_summary_surfaces_incomplete_journal_entries(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    for idx, state in enumerate(("executing", "undoing", "recovery_required"), 1):
        begin_journal_entry(
            {
                "action_id": f"act-inc-{idx}",
                "timestamp": f"2026-06-01T12:0{idx}:00Z",
                "action_type": "move_to_trash",
                "target": str(home / "Downloads" / f"file{idx}.dmg"),
                "original_path": str(home / "Downloads" / f"file{idx}.dmg"),
                "new_path": None,
                "success": False,
                "reversible": False,
                "undone": False,
                "undone_at": None,
                "source_recommendation_id": f"rec-{idx}",
                "message": f"Stuck in {state}",
                "error": f"Simulated {state}",
            },
            state=state,
            home_dir=str(home),
        )

    summary = collect_recovery_summary(home_dir=str(home))
    assert summary["errors"] == []
    assert summary["totals"]["incomplete_count"] == 3
    states = {entry["state"] for entry in summary["incomplete_journal_entries"]}
    assert states == {"executing", "undoing", "recovery_required"}


def test_collect_recovery_summary_untracked_files_and_symlinks_never_followed(tmp_path):
    home = tmp_path / "home"
    managed = home / ".file_cleanup"
    outside_big = tmp_path / "outside_huge_dir"
    _write_bytes(outside_big / "big.bin", b"X" * (1024 * 1024))  # 1 MiB outside managed dir

    # Create untracked real files in each managed subdir
    _write_bytes(managed / "quarantine" / "orphan_q.bin", b"Q" * 4096)
    _write_bytes(managed / "cache_backup" / "orphan_c.bin", b"C" * 8192)
    _write_bytes(managed / "disabled_startup" / "orphan_d.plist", b"D" * 4096)
    _write_bytes(managed / "startup_backups" / "orphan_b.plist", b"B" * 4096)

    # Create symlinks pointing to the large external directory/file
    os.symlink(str(outside_big), str(managed / "quarantine" / "evil_link"))
    os.symlink(str(outside_big / "big.bin"), str(managed / "cache_backup" / "evil_file_link"))

    summary = collect_recovery_summary(home_dir=str(home))
    assert summary["errors"] == []

    untracked = summary["untracked_managed_items"]
    assert summary["totals"]["untracked_count"] == 6

    by_name = {os.path.basename(item["path"]): item for item in untracked}
    assert by_name["orphan_q.bin"]["category"] == "quarantine"
    assert by_name["orphan_q.bin"]["is_symlink"] is False
    assert by_name["orphan_q.bin"]["allocated_bytes"] > 0

    assert by_name["orphan_c.bin"]["category"] == "cache_backup"
    assert by_name["orphan_c.bin"]["is_symlink"] is False
    assert by_name["orphan_c.bin"]["allocated_bytes"] > 0

    assert by_name["orphan_d.plist"]["category"] == "startup_backup"
    assert by_name["orphan_b.plist"]["category"] == "startup_backup"

    # Symlinks are reported with is_symlink=True and allocated_bytes=0 (never followed!)
    assert by_name["evil_link"]["is_symlink"] is True
    assert by_name["evil_link"]["allocated_bytes"] == 0
    assert by_name["evil_file_link"]["is_symlink"] is True
    assert by_name["evil_file_link"]["allocated_bytes"] == 0

    # Total untracked bytes must NOT include the 1 MiB outside target
    assert summary["totals"]["retained_untracked_bytes"] < 1024 * 1024


def test_collect_recovery_summary_corrupt_and_symlinked_history_recorded_in_errors(tmp_path):
    # 1. Corrupt history.json
    home1 = tmp_path / "home_corrupt"
    home1.mkdir()
    hist1 = get_history_path(home_dir=str(home1))
    os.makedirs(os.path.dirname(hist1), exist_ok=True)
    with open(hist1, "w", encoding="utf-8") as fh:
        fh.write("{corrupt json")

    summary1 = collect_recovery_summary(home_dir=str(home1))
    assert len(summary1["errors"]) >= 1
    assert summary1["recoverable_items"] == []
    # File untouched
    assert open(hist1, encoding="utf-8").read() == "{corrupt json"

    # 2. Symlinked history.json
    home2 = tmp_path / "home_symlink"
    home2.mkdir()
    hist2 = get_history_path(home_dir=str(home2))
    os.makedirs(os.path.dirname(hist2), exist_ok=True)
    outside = tmp_path / "outside_history.json"
    outside.write_text("[]", encoding="utf-8")
    os.symlink(str(outside), hist2)

    summary2 = collect_recovery_summary(home_dir=str(home2))
    assert len(summary2["errors"]) >= 1
    assert "symbolic link" in summary2["errors"][0].lower()


def test_format_recovery_report_renders_totals_warnings_items_untracked_and_footer(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    # Create one recoverable item, one incomplete journal entry, and one untracked symlink
    src = home / "Downloads" / "sample.dmg"
    _write_bytes(src, b"Z" * 8192)
    res = execute_action(
        ProposedAction(
            id="act-fmt-1",
            action_type="quarantine_file",
            target=str(src),
            source_recommendation_id="rec-fmt-1",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert res.success

    begin_journal_entry(
        {
            "action_id": "act-fmt-inc",
            "timestamp": "2026-06-01T12:00:00Z",
            "action_type": "clear_cache",
            "target": str(home / "Library" / "Caches" / "com.example.stuck"),
            "original_path": str(home / "Library" / "Caches" / "com.example.stuck"),
            "new_path": None,
            "success": False,
            "reversible": False,
            "undone": False,
            "undone_at": None,
            "source_recommendation_id": "rec-fmt-inc",
            "message": "Interrupted mid-move",
            "error": "Crash before finalize",
        },
        state="recovery_required",
        home_dir=str(home),
    )

    outside = tmp_path / "outside.txt"
    outside.write_text("hello", encoding="utf-8")
    os.symlink(str(outside), str(home / ".file_cleanup" / "quarantine" / "dangling_link"))

    summary = collect_recovery_summary(home_dir=str(home))
    report = format_recovery_report(summary)

    assert "=== Recovery & Retained Storage Summary ===" in report
    assert "Total Storage Retained for Undo:" in report
    assert "Retained Storage by Location:" in report
    assert "Trash:" in report
    assert "Quarantine:" in report
    assert "Cache Backups:" in report
    assert "Startup Backups:" in report
    assert "WARNING: Recovery Issues Detected" in report
    assert "[INCOMPLETE]" in report
    assert "state=recovery_required" in report
    assert "Recoverable Items:" in report
    assert "READY" in report
    assert "secondary backup:" in report
    assert "Untracked Items Under .file_cleanup/:" in report
    assert "[symlink]" in report
    assert "Note: No automatic permanent deletion is performed." in report
    assert "--undo <id>" in report
