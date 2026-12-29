"""
tests/test_cli.py

Strictly read-only tests for main.py CLI flags, orchestration, Section 28
terminal rendering, dry-run preview rendering, and JSON report serialization.

All tests monkeypatch build_snapshot / HOME / vendor probes and use tmp_path;
they never read or mutate real user files.
"""

import io
import json
import os
import sys
import pytest

import main as cli
from Actions.executor import execute_action
from Actions.history import append_history_record, get_history_path, load_history
from Actions.models import ActionResult, ProposedAction, ValidationResult
from Actions.validator import validate_action as real_validate_action
from cleaners.base import CommandOutput
from models.cleanup_candidate import CleanupCandidate
import fixtures as F

MB = 1024 ** 2
GB = 1024 ** 3


def _make_sized_file(path, size_bytes: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fp:
        if size_bytes > 0:
            fp.seek(size_bytes - 1)
            fp.write(b"\x00")


def _make_local_snapshot(home_path):
    """Build a synthetic snapshot whose paths live strictly inside tmp_path."""
    dmg = home_path / "Downloads" / "OldApp.dmg"
    orphan_cache = home_path / "Library" / "Caches" / "com.removed.legacy"
    docs_file = home_path / "Documents" / "important.zip"
    _make_sized_file(dmg, 400 * MB)
    _make_sized_file(orphan_cache / "blob.bin", 300 * MB)
    _make_sized_file(docs_file, 2 * GB)

    snap = F.snapshot()
    snap["system"] = {
        "cpu_percent": 18.5,
        "memory": {"used_percent": 62.0, "compressed_gb": 1.5, "total_gb": 16.0, "used_gb": 9.9},
        "disk": {"used_percent": 55.0, "used_gb": 275.0, "free_gb": 225.0},
        "uptime": {"days": 3, "formatted": "3d 4h"},
    }
    snap["files"] = {
        "summary": {
            "dev_caches_mb": 1500.0,
            "large_files_count": 1,
            "large_files_total_mb": 2048.0,
        },
        "caches": [
            {
                "name": "com.removed.legacy",
                "path": str(orphan_cache),
                "size_mb": 300.0,
                "size_bytes": 300 * MB,
            }
        ],
        "downloads": {
            "total_bytes": 400 * MB,
            "total_size_mb": 400.0,
            "installers": [
                {
                    "name": "OldApp.dmg",
                    "path": str(dmg),
                    "size_mb": 400.0,
                    "size_bytes": 400 * MB,
                    "days_old": 180,
                    "verified_bundle_id": "com.example.notesplus",
                }
            ],
            "archives": [],
            "old_files": [],
        },
        "developer_caches": [],
        "logs": [],
        "trash": [],
        "large_files": [
            {
                "name": "important.zip",
                "path": str(docs_file),
                "location": "~/Documents/important.zip",
                "size_mb": 2048.0,
                "size_bytes": 2 * GB,
                "days_old": 400,
            }
        ],
    }
    snap["startup_entries"] = []
    return snap, dmg, orphan_cache, docs_file


def _make_candidate(idx: int, disposition: str, **overrides) -> CleanupCandidate:
    base = {
        "id": f"cand-{disposition}-{idx}",
        "target": f"/Users/u/Downloads/item_{disposition}_{idx}.dmg",
        "target_type": "file",
        "category": "installer",
        "safety_tier": "A" if disposition == "actionable" else ("B" if disposition == "review" else "D"),
        "source": f"Item {disposition.title()} {idx}",
        "size_bytes": 200 * MB,
        "estimated_reclaim_bytes": 200 * MB if disposition in ("actionable", "review") else 0,
        "reconstructible": disposition == "actionable",
        "protected": disposition == "blocked",
        "reversible": disposition == "actionable",
        "recommended_action": "move_to_trash" if disposition == "actionable" else ("review" if disposition == "review" else None),
        "disposition": disposition,
        "confidence": 0.92 if disposition == "actionable" else 0.65,
        "risk": 0.12 if disposition == "actionable" else 0.45,
        "benefit": 0.60,
        "actionability": 0.78 if disposition == "actionable" else 0.30,
        "evidence": [f"Evidence note {idx}"],
        "blockers": [f"Protected blocker {idx}"] if disposition == "blocked" else [],
    }
    base.update(overrides)
    return CleanupCandidate(**base)


# ===========================================================================
# Parser & formatting helpers
# ===========================================================================


def test_build_parser_defaults_and_all_flags():
    parser = cli.build_parser()

    defaults = parser.parse_args([])
    assert defaults.scan is False
    assert defaults.dry_run is False
    assert defaults.all is False
    assert defaults.json is False
    assert defaults.output is None
    assert defaults.no_vendor_probes is False

    parsed = parser.parse_args([
        "--scan",
        "--dry-run",
        "--all",
        "--json",
        "--output",
        "/tmp/report.json",
        "--no-vendor-probes",
    ])
    assert parsed.scan is True
    assert parsed.dry_run is True
    assert parsed.all is True
    assert parsed.json is True
    assert parsed.output == "/tmp/report.json"
    assert parsed.no_vendor_probes is True


@pytest.mark.parametrize(
    "raw,expected",
    [
        (0, "0 B"),
        (-100, "0 B"),
        (None, "0 B"),
        (True, "0 B"),
        (float("nan"), "0 B"),
        (float("inf"), "0 B"),
        (512, "512 B"),
        (2048, "2.0 KB"),
        (5 * MB, "5.0 MB"),
        (GB, "1.00 GB"),
        (int(2.5 * GB), "2.50 GB"),
    ],
)
def test_format_bytes(raw, expected):
    assert cli.format_bytes(raw) == expected


def test_filter_evidence_for_display_hides_internal_lines_and_falls_back():
    lines = [
        "pip cache directory at /Users/u/Library/Caches/pip currently uses 250.0 MiB.",
        "Score summary: confidence=0.92, risk=0.12, benefit=0.60, actionability=0.78",
        "Confidence factors: reconstructible=+0.20",
        "Risk factors: tier_a=+0.10",
        "Benefit factors: size=+0.50",
        "Actionability factors: native=+0.30",
        "Disposition actionable: passed all gates.",
        "Matched cleanup recipe pip_cache_purge (https://pip.pypa.io/en/stable/cli/pip_cache/)",
        "Tradeoff: clearing pip caches increases future download times.",
    ]

    default_out = cli._filter_evidence_for_display(lines, show_all=False)
    assert default_out == [
        "pip cache directory at /Users/u/Library/Caches/pip currently uses 250.0 MiB.",
        "Tradeoff: clearing pip caches increases future download times.",
    ]

    all_out = cli._filter_evidence_for_display(lines, show_all=True)
    assert all_out == lines

    # When all lines match internal prefixes, falls back to the first non-empty line
    only_internal = [
        "   ",
        "Score summary: confidence=0.80",
        "Confidence factors: x=+0.1",
        "Matched cleanup recipe macos_standard_caches",
    ]
    assert cli._filter_evidence_for_display(only_internal, show_all=False) == [
        "Score summary: confidence=0.80"
    ]
    assert cli._filter_evidence_for_display([], show_all=False) == []
    assert cli._filter_evidence_for_display(None, show_all=False) == []


def test_render_report_evidence_filtering_unicode_stripping_and_available_memory(tmp_path, capsys):
    snap, _, _, _ = _make_local_snapshot(tmp_path)

    raw_target = "/Users/u/Library/Caches/\u200eWhatsApp"
    cand = _make_candidate(
        1,
        "actionable",
        source="\u200eWhatsApp",
        category="cache",
        target=raw_target,
        evidence=[
            "Located in standard ~/Library/Caches for WhatsApp.",
            "Score summary: confidence=0.92, risk=0.12",
            "Confidence factors: verified=+0.30",
            "Matched cleanup recipe macos_standard_caches",
        ],
    )
    intelligence = {
        "actionable": [cand],
        "review": [],
        "informational": [],
        "blocked": [],
        "summary": {
            "actionable_count": 1,
            "review_count": 0,
            "informational_count": 0,
            "blocked_count": 0,
            "actionable_reclaim_bytes": cand.estimated_reclaim_bytes,
            "review_reclaim_bytes": 0,
            "total_candidates": 1,
        },
    }

    # 1. Section 1 WITHOUT available_gb preserves existing format, default hides internal evidence,
    #    heading strips \u200e while raw Target: path preserves \u200e intact.
    snap["system"]["memory"] = {
        "used_percent": 62.0,
        "compressed_gb": 1.5,
        "total_gb": 16.0,
        "used_gb": 9.9,
    }
    cli.render_report(
        snap,
        perf_findings=[],
        cleanup_findings=[],
        sec_findings=[],
        intelligence=intelligence,
        show_all=False,
        dry_run=False,
        home_dir=str(tmp_path),
    )
    out_default = capsys.readouterr().out

    # Section 1 without available_gb omits "available"
    mem_line_no_avail = next(
        line for line in out_default.splitlines() if "Memory Usage:" in line
    )
    assert "available" not in mem_line_no_avail
    assert "used / 16.00 GB total, 1.50 GB compressed" in mem_line_no_avail

    # Heading strips \u200e while Target preserves raw path intact
    assert "  1. WhatsApp (Application Cache)" in out_default
    assert "  1. \u200eWhatsApp" not in out_default
    assert f"     Target:          {raw_target}" in out_default

    # Internal evidence hidden in default mode
    assert "Located in standard ~/Library/Caches for WhatsApp." in out_default
    assert "Score summary:" not in out_default
    assert "Confidence factors:" not in out_default
    assert "Matched cleanup recipe" not in out_default

    # 2. Section 1 WITH available_gb renders available memory, and show_all=True shows internal lines
    snap["system"]["memory"]["available_gb"] = 6.1
    cli.render_report(
        snap,
        perf_findings=[],
        cleanup_findings=[],
        sec_findings=[],
        intelligence=intelligence,
        show_all=True,
        dry_run=False,
        home_dir=str(tmp_path),
    )
    out_with_avail = capsys.readouterr().out

    mem_line_avail = next(
        line for line in out_with_avail.splitlines() if "Memory Usage:" in line
    )
    assert "6.10 GB available" in mem_line_avail
    assert "used / 16.00 GB total, 6.10 GB available, 1.50 GB compressed" in mem_line_avail

    assert "Score summary: confidence=0.92, risk=0.12" in out_with_avail
    assert "Confidence factors: verified=+0.30" in out_with_avail
    assert "Matched cleanup recipe macos_standard_caches" in out_with_avail


# ===========================================================================
# run_diagnostics
# ===========================================================================


def test_run_diagnostics_single_validation_pass_and_zero_mutations(tmp_path, monkeypatch):
    snap, dmg, orphan_cache, docs_file = _make_local_snapshot(tmp_path)
    before_dmg_stat = os.lstat(dmg)
    before_cache_exists = orphan_cache.exists()

    monkeypatch.setattr(cli, "build_snapshot", lambda: snap)

    # Spy on validate_action to verify single validation pass per planned action
    validation_calls = []

    def spy_validate(action, snapshot=None, home_dir=None, allow_admin=False):
        validation_calls.append(action.id)
        return real_validate_action(
            action, snapshot=snapshot, home_dir=home_dir, allow_admin=allow_admin
        )

    monkeypatch.setattr(cli, "validate_action", spy_validate)

    # Mock vendor probes via Analysis.cleanup's default run_readonly_probe so no real subprocess runs
    probe_calls = []

    def fake_probe(executable, args):
        probe_calls.append((executable, tuple(args)))
        return CommandOutput(
            executable=executable,
            resolved_path=None,
            args=tuple(args),
            returncode=None,
            stdout="",
            stderr="",
            not_found=True,
            error="mock not found",
        )

    monkeypatch.setattr("Analysis.cleanup.run_readonly_probe", fake_probe)

    progress = io.StringIO()
    diag = cli.run_diagnostics(
        include_vendor_probes=True,
        include_local_inspections=False,
        dry_run=True,
        home_dir=str(tmp_path),
        progress_stream=progress,
    )

    assert len(probe_calls) > 0
    assert len(diag["planned_actions"]) >= 2
    assert len(diag["dry_run_entries"]) == len(diag["planned_actions"])
    assert len(diag["dry_run_results"]) == len(diag["planned_actions"])
    assert all(r.dry_run is True for r in diag["dry_run_results"])

    # Exactly one validation call per planned action in run_diagnostics
    assert validation_calls == [a.id for a in diag["planned_actions"]]

    # Rendering dry-run preview with dry_run_entries must NOT re-validate actions
    cli.render_dry_run_preview(
        diag["planned_actions"],
        dry_run_entries=diag["dry_run_entries"],
        home_dir=str(tmp_path),
    )
    assert validation_calls == [a.id for a in diag["planned_actions"]]

    # Zero filesystem mutations
    assert dmg.exists() and os.lstat(dmg).st_mtime == before_dmg_stat.st_mtime
    assert orphan_cache.exists() == before_cache_exists
    assert docs_file.exists()
    assert not (tmp_path / ".Trash").exists()
    assert "[4/4]" in progress.getvalue()


# ===========================================================================
# render_report (Section 28 formatting, truncation, dry-run preview)
# ===========================================================================


def test_render_report_section_28_headings_reclaim_separation_and_truncation(tmp_path, capsys):
    snap, dmg, _, _ = _make_local_snapshot(tmp_path)

    actionable = [_make_candidate(i, "actionable") for i in range(1, 11)]  # 10 > default limit 8
    review = [_make_candidate(i, "review", estimated_reclaim_bytes=500 * MB) for i in range(1, 9)]  # 8 > 6
    informational = [_make_candidate(i, "informational", size_bytes=15 * MB) for i in range(1, 8)]  # 7 > 5
    blocked = [_make_candidate(i, "blocked", size_bytes=1 * GB) for i in range(1, 8)]  # 7 > 5

    intelligence = {
        "actionable": actionable,
        "review": review,
        "informational": informational,
        "blocked": blocked,
        "summary": {
            "actionable_count": len(actionable),
            "review_count": len(review),
            "informational_count": len(informational),
            "blocked_count": len(blocked),
            "actionable_reclaim_bytes": 10 * 200 * MB,  # ~1.95 GB
            "review_reclaim_bytes": 8 * 500 * MB,       # ~3.91 GB
            "total_candidates": 32,
        },
    }

    planned = [
        ProposedAction(
            id="act-1",
            action_type="move_to_trash",
            target=str(dmg),
            source_recommendation_id="cand-actionable-1",
            risk="low",
            reversible=True,
            requires_admin=False,
            metadata={"estimated_reclaim_bytes": 400 * MB, "impact_type": "storage"},
        )
    ]
    dry_entries = [(planned[0], ValidationResult(valid=True), None)]

    # 1. Default truncated output + dry-run preview block
    cli.render_report(
        snap,
        perf_findings=[],
        cleanup_findings=[],
        sec_findings=[],
        intelligence=intelligence,
        show_all=False,
        dry_run=True,
        planned_actions=planned,
        dry_run_entries=dry_entries,
        home_dir=str(tmp_path),
    )
    out_trunc = capsys.readouterr().out

    # Section 28 headings
    assert "TOP CLEANUP OPPORTUNITIES (10)" in out_trunc
    assert "REVIEW (8)" in out_trunc
    assert "INFORMATIONAL (7)" in out_trunc
    assert "BLOCKED (7)" in out_trunc

    # Separated storage hygiene totals with GB formatting
    assert f"High-Confidence Actionable Space: {cli.format_bytes(10 * 200 * MB)} (10 items)" in out_trunc
    assert f"Manual Review Space:              {cli.format_bytes(8 * 500 * MB)} (8 items)" in out_trunc
    assert "GB" in out_trunc

    # Truncation markers present for default mode
    assert "... and 2 more (use --all to view all)" in out_trunc
    assert "Item Actionable 9" not in out_trunc
    assert "Item Review 7" not in out_trunc

    # Dry-run preview block rendered
    assert "DRY-RUN ACTION PREVIEW (READ-ONLY — NO FILES MODIFIED)" in out_trunc
    assert "WOULD MOVE" in out_trunc
    assert "(0 files modified, 0 commands executed)" in out_trunc

    # 2. --all shows every item without truncation notices
    cli.render_report(
        snap,
        perf_findings=[],
        cleanup_findings=[],
        sec_findings=[],
        intelligence=intelligence,
        show_all=True,
        dry_run=False,
        home_dir=str(tmp_path),
    )
    out_all = capsys.readouterr().out
    assert "use --all to view all" not in out_all
    assert "Item Actionable 10" in out_all
    assert "Item Review 8" in out_all
    assert "Item Informational 7" in out_all
    assert "Item Blocked 7" in out_all
    assert "Tip: run with --dry-run to preview validated actions (read-only)." in out_all


# ===========================================================================
# build_json_report & main() end-to-end (fully mocked)
# ===========================================================================


def test_build_json_report_contains_legacy_and_intelligence_keys(tmp_path):
    snap, dmg, _, _ = _make_local_snapshot(tmp_path)
    diag = cli.run_diagnostics(
        snapshot=snap,
        include_vendor_probes=False,
        include_local_inspections=False,
        dry_run=True,
        home_dir=str(tmp_path),
    )
    payload = cli.build_json_report(diag)

    # Legacy keys preserved
    for key in ("timestamp", "system_vitals", "recommendations", "snapshot"):
        assert key in payload
    assert set(payload["recommendations"].keys()) == {
        "total_count",
        "performance",
        "cleanup",
        "security",
    }

    # New intelligence / action keys present and JSON-serializable
    for key in ("cleanup_intelligence", "planned_actions", "dry_run_results"):
        assert key in payload
    intel = payload["cleanup_intelligence"]
    assert set(intel.keys()) == {
        "summary",
        "disk_context",
        "actionable",
        "review",
        "informational",
        "blocked",
        "top_recommendations",
        "previews",
    }
    assert len(payload["planned_actions"]) >= 2
    assert len(payload["dry_run_results"]) == len(payload["planned_actions"])
    assert all(r["dry_run"] is True for r in payload["dry_run_results"])

    # Round-trips cleanly through json.dumps / json.loads
    decoded = json.loads(json.dumps(payload, default=str))
    assert decoded["timestamp"] == snap["timestamp"]


def test_main_scan_dry_run_json_output_no_vendor_probes(tmp_path, monkeypatch, capsys):
    home = tmp_path / "fake_home"
    home.mkdir()
    snap, dmg, orphan_cache, docs_file = _make_local_snapshot(home)
    out_file = tmp_path / "diagnostic_report.json"

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cli, "build_snapshot", lambda: snap)

    # Ensure vendor probes are genuinely skipped when --no-vendor-probes is passed
    def fail_probe(*args, **kwargs):
        raise AssertionError("Vendor probe must not run with --no-vendor-probes")

    monkeypatch.setattr("Analysis.cleanup.run_readonly_probe", fail_probe)

    rc = cli.main([
        "--scan",
        "--dry-run",
        "--json",
        "--output",
        str(out_file),
        "--no-vendor-probes",
    ])
    assert rc == 0

    captured = capsys.readouterr()
    stdout_data = json.loads(captured.out)
    assert out_file.exists()
    file_data = json.loads(out_file.read_text(encoding="utf-8"))
    assert stdout_data == file_data

    # Verify both legacy keys and new keys
    for key in (
        "timestamp",
        "system_vitals",
        "recommendations",
        "snapshot",
        "cleanup_intelligence",
        "planned_actions",
        "dry_run_results",
    ):
        assert key in file_data

    assert file_data["cleanup_intelligence"]["summary"]["actionable_count"] >= 2
    assert len(file_data["planned_actions"]) >= 2
    assert len(file_data["dry_run_results"]) == len(file_data["planned_actions"])
    assert all(r["dry_run"] is True for r in file_data["dry_run_results"])

    # Progress emitted to stderr so stdout remained valid JSON
    assert "Complete diagnostic report saved to:" in captured.err

    # Zero mutations to fake home files
    assert dmg.exists()
    assert orphan_cache.exists()
    assert docs_file.exists()
    assert not (home / ".Trash").exists()


# ===========================================================================
# Option 2 Part 2 CLI: --actions, --history, --undo, --undo-last, --execute
# ===========================================================================


def _setup_isolated_cli_env(tmp_path, monkeypatch):
    """Create an isolated fake HOME + snapshot and block real vendor probes."""
    home = tmp_path / "fake_home"
    home.mkdir()
    snap, dmg, orphan_cache, docs_file = _make_local_snapshot(home)

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cli, "build_snapshot", lambda: snap)

    def fail_probe(*args, **kwargs):
        raise AssertionError("Vendor probe must not run during isolated CLI tests")

    monkeypatch.setattr("Analysis.cleanup.run_readonly_probe", fail_probe)
    return home, snap, dmg, orphan_cache, docs_file


def _get_planned_move_action_id(home, snap):
    """Discover the exact planned move_to_trash Action ID via read-only diagnostics."""
    diag = cli.run_diagnostics(
        snapshot=snap,
        include_vendor_probes=False,
        include_local_inspections=False,
        dry_run=True,
        home_dir=str(home),
    )
    for act in diag["planned_actions"]:
        if act.action_type == "move_to_trash":
            return act.id
    raise AssertionError("Expected a planned move_to_trash action in synthetic snapshot")


def test_build_parser_option2_flags():
    parser = cli.build_parser()

    defaults = parser.parse_args([])
    assert defaults.actions is False
    assert defaults.history is False
    assert defaults.undo_last is False
    assert defaults.undo is None
    assert defaults.execute is None
    assert defaults.yes is False

    parsed = parser.parse_args([
        "--actions",
        "--history",
        "--undo-last",
        "--undo",
        "hist-123",
        "--execute",
        "act-456",
        "--yes",
    ])
    assert parsed.actions is True
    assert parsed.history is True
    assert parsed.undo_last is True
    assert parsed.undo == "hist-123"
    assert parsed.execute == ["act-456"]
    assert parsed.yes is True


# ---------------------------------------------------------------------------
# --actions
# ---------------------------------------------------------------------------


def test_cli_actions_readonly_text_and_json(tmp_path, monkeypatch, capsys):
    home, snap, dmg, orphan_cache, docs_file = _setup_isolated_cli_env(tmp_path, monkeypatch)
    before_dmg_stat = os.lstat(dmg)
    expected_move_id = _get_planned_move_action_id(home, snap)

    # 1. Text mode
    rc = cli.main(["--actions", "--no-vendor-probes", "--no-session"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "PLANNED SAFE ACTIONS (READ-ONLY — NO FILES MODIFIED)" in captured.out
    assert f"Action ID:  {expected_move_id}" in captured.out
    assert "[READY]" in captured.out
    assert "(0 files modified, 0 commands executed)." in captured.out

    # 2. JSON mode
    rc_json = cli.main(["--actions", "--json", "--no-vendor-probes", "--no-session"])
    assert rc_json == 0
    captured_json = capsys.readouterr()
    payload = json.loads(captured_json.out)
    assert payload["timestamp"] == snap["timestamp"]
    assert len(payload["planned_actions"]) >= 2
    assert any(a["id"] == expected_move_id for a in payload["planned_actions"])
    assert len(payload["dry_run_results"]) == len(payload["planned_actions"])
    assert all(r["dry_run"] is True for r in payload["dry_run_results"])

    # Zero disk mutations
    assert dmg.exists() and os.lstat(dmg).st_mtime == before_dmg_stat.st_mtime
    assert orphan_cache.exists()
    assert docs_file.exists()
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


# ---------------------------------------------------------------------------
# --history
# ---------------------------------------------------------------------------


def test_cli_history_empty_skips_scan_and_creates_nothing(tmp_path, monkeypatch, capsys):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called by --history")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    rc = cli.main(["--history"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ACTION EXECUTION HISTORY (READ-ONLY)" in out
    assert "No recorded actions found in history." in out
    assert not (home / ".file_cleanup").exists()

    rc_json = cli.main(["--history", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 0
    assert payload["records"] == []
    assert payload["history_path"] == get_history_path(home_dir=str(home))
    assert not (home / ".file_cleanup").exists()


def test_cli_history_populated_truncation_all_and_json_skips_scan(tmp_path, monkeypatch, capsys):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called by --history")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    # Create 23 records (> default _HISTORY_DEFAULT_LIMIT of 20)
    for idx in range(1, 24):
        append_history_record(
            {
                "id": f"hist-rec-{idx:02d}",
                "action_id": f"act-rec-{idx:02d}",
                "timestamp": f"2026-01-{idx:02d}T12:00:00Z",
                "action_type": "move_to_trash",
                "target": str(home / "Downloads" / f"item_{idx:02d}.dmg"),
                "original_path": str(home / "Downloads" / f"item_{idx:02d}.dmg"),
                "new_path": str(home / ".Trash" / f"item_{idx:02d}.dmg"),
                "success": idx != 22,
                "reversible": True,
                "undone": idx == 23,
                "undone_at": "2026-01-24T00:00:00Z" if idx == 23 else None,
                "source_recommendation_id": f"rec-{idx:02d}",
                "message": f"Record message {idx:02d}",
                "error": "simulated error" if idx == 22 else None,
            },
            home_dir=str(home),
        )

    # Default truncated output (20 newest records)
    rc = cli.main(["--history"])
    assert rc == 0
    out_trunc = capsys.readouterr().out
    assert "hist-rec-23" in out_trunc
    assert "[UNDONE]" in out_trunc
    assert "[FAILED]" in out_trunc
    assert "[SUCCESS]" in out_trunc
    assert "hist-rec-04" in out_trunc
    assert "hist-rec-03" not in out_trunc
    assert "... and 3 older record(s) (use --all to view all)" in out_trunc
    assert "Summary: 23 recorded action(s), 21 reversible and undoable." in out_trunc

    # --all displays all 23 records without truncation notice
    rc_all = cli.main(["--history", "--all"])
    assert rc_all == 0
    out_all = capsys.readouterr().out
    assert "hist-rec-01" in out_all
    assert "hist-rec-23" in out_all
    assert "use --all to view all" not in out_all

    # --json returns complete records payload
    rc_json = cli.main(["--history", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 23
    assert len(payload["records"]) == 23
    assert payload["records"][0]["id"] == "hist-rec-01"
    assert payload["records"][-1]["id"] == "hist-rec-23"


def test_cli_history_corrupt_file_returns_1_and_skips_scan(tmp_path, monkeypatch, capsys):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called by --history")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    hist_file = get_history_path(home_dir=str(home))
    os.makedirs(os.path.dirname(hist_file), exist_ok=True)
    with open(hist_file, "w", encoding="utf-8") as fh:
        fh.write("{broken json")

    rc = cli.main(["--history"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "Error:" in captured.err

    rc_json = cli.main(["--history", "--json"])
    assert rc_json == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["success"] is False
    assert err_payload["error"]

    # Corrupt file untouched
    assert open(hist_file, encoding="utf-8").read() == "{broken json"


# ---------------------------------------------------------------------------
# --undo-last and --undo <id>
# ---------------------------------------------------------------------------


def test_cli_undo_last_and_undo_by_id_dry_run_real_json_and_double_undo(
    tmp_path, monkeypatch, capsys
):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called by --undo or --undo-last")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    # Seed two real reversible executions strictly inside tmp_path
    file1 = home / "Downloads" / "first.dmg"
    file2 = home / "Downloads" / "second.dmg"
    file1.parent.mkdir(parents=True)
    file1.write_bytes(b"first-payload")
    file2.write_bytes(b"second-payload")

    r1 = execute_action(
        ProposedAction(
            id="act-u1",
            action_type="move_to_trash",
            target=str(file1),
            source_recommendation_id="rec-u1",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    r2 = execute_action(
        ProposedAction(
            id="act-u2",
            action_type="move_to_trash",
            target=str(file2),
            source_recommendation_id="rec-u2",
        ),
        dry_run=False,
        home_dir=str(home),
    )
    assert r1.success and r2.success
    hist = load_history(home_dir=str(home))
    rec1_id = hist[0]["id"]
    rec2_id = hist[1]["id"]

    # 1. --undo-last --dry-run -> preview only, zero mutations
    rc_dry = cli.main(["--undo-last", "--dry-run"])
    assert rc_dry == 0
    out_dry = capsys.readouterr().out
    assert "UNDO ACTION PREVIEW (DRY-RUN — NO FILES MODIFIED)" in out_dry
    assert "DRY-RUN OK" in out_dry
    assert "WOULD RESTORE" in out_dry
    assert not file2.exists()
    assert os.path.isfile(r2.new_path)
    assert load_history(home_dir=str(home))[1]["undone"] is False

    # 2. --undo <id> --dry-run --json -> clean JSON preview, zero mutations
    rc_dry_json = cli.main(["--undo", rec1_id, "--dry-run", "--json"])
    assert rc_dry_json == 0
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["success"] is True
    assert dry_payload["dry_run"] is True
    assert dry_payload["action_id"] == rec1_id
    assert dry_payload["new_path"] == str(file1)
    assert not file1.exists()

    # 3. Real --undo-last restores file2
    rc_last = cli.main(["--undo-last"])
    assert rc_last == 0
    out_last = capsys.readouterr().out
    assert "UNDO ACTION RESULT" in out_last
    assert "RESTORED" in out_last
    assert file2.is_file() and file2.read_bytes() == b"second-payload"
    assert not os.path.lexists(r2.new_path)
    assert load_history(home_dir=str(home))[1]["undone"] is True

    # 4. Real --undo <id> --json restores file1
    rc_id_json = cli.main(["--undo", rec1_id, "--json"])
    assert rc_id_json == 0
    id_payload = json.loads(capsys.readouterr().out)
    assert id_payload["success"] is True
    assert id_payload["dry_run"] is False
    assert id_payload["action_id"] == rec1_id
    assert id_payload["new_path"] == str(file1)
    assert file1.is_file() and file1.read_bytes() == b"first-payload"
    assert not os.path.lexists(r1.new_path)
    assert load_history(home_dir=str(home))[0]["undone"] is True

    # 5. Double-undo returns exit code 1 (both --undo <id> and --undo-last)
    rc_dup = cli.main(["--undo", rec1_id])
    assert rc_dup == 1
    out_dup = capsys.readouterr().out
    assert "FAILED" in out_dup
    assert "already been undone" in out_dup

    rc_dup_last = cli.main(["--undo-last", "--json"])
    assert rc_dup_last == 1
    dup_last_payload = json.loads(capsys.readouterr().out)
    assert dup_last_payload["success"] is False
    assert "No reversible actions available" in (dup_last_payload["error"] or "")


# ---------------------------------------------------------------------------
# --execute <id>
# ---------------------------------------------------------------------------


def test_cli_execute_unknown_id_returns_1_with_no_mutations(tmp_path, monkeypatch, capsys):
    home, _, dmg, orphan_cache, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)

    rc = cli.main(["--execute", "act-does-not-exist", "--yes", "--no-vendor-probes"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "was not found" in captured.err

    rc_json = cli.main([
        "--execute",
        "act-does-not-exist",
        "--yes",
        "--json",
        "--no-vendor-probes",
    ])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["action_id"] == "act-does-not-exist"

    assert dmg.exists()
    assert orphan_cache.exists()
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


def test_cli_execute_blocked_action_returns_1_with_no_mutations(tmp_path, monkeypatch, capsys):
    home, snap, dmg, orphan_cache, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)
    action_id = _get_planned_move_action_id(home, snap)

    # Replace dmg with a symlink to a real file so validation blocks it at Gate 4 (not_symlink)
    real_target = home / "Downloads" / "real_keep.dmg"
    real_target.write_bytes(b"do-not-touch")
    dmg.unlink()
    dmg.symlink_to(real_target)

    rc = cli.main(["--execute", action_id, "--yes", "--no-vendor-probes"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "ACTION EXECUTION BLOCKED (NO FILES MODIFIED)" in captured.out
    assert "BLOCKED:" in captured.out

    rc_json = cli.main(["--execute", action_id, "--yes", "--json", "--no-vendor-probes"])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["dry_run"] is True
    assert payload["error"]

    # Zero mutations to symlink, real target, Trash, or history
    assert dmg.is_symlink()
    assert real_target.is_file() and real_target.read_bytes() == b"do-not-touch"
    assert orphan_cache.exists()
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


def test_cli_execute_dry_run_with_yes_returns_0_and_zero_mutations(tmp_path, monkeypatch, capsys):
    home, snap, dmg, orphan_cache, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)
    action_id = _get_planned_move_action_id(home, snap)
    before_stat = os.lstat(dmg)

    rc = cli.main(["--execute", action_id, "--dry-run", "--yes", "--no-vendor-probes"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "PLANNED ACTION PREVIEW" in captured.out
    assert "WOULD MOVE" in captured.out
    assert "Dry-run only — action was NOT executed" in captured.out

    rc_json = cli.main([
        "--execute",
        action_id,
        "--dry-run",
        "--yes",
        "--json",
        "--no-vendor-probes",
    ])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is True
    assert payload["dry_run"] is True
    assert payload["action_id"] == action_id

    # Zero mutations despite --yes
    assert dmg.exists() and os.lstat(dmg).st_mtime == before_stat.st_mtime
    assert orphan_cache.exists()
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


@pytest.mark.parametrize(
    "stdin_text",
    [
        "no\n",
        "y\n",
        "\n",
        "",  # triggers EOFError on built-in input()
    ],
)
def test_cli_execute_interactive_cancel_returns_1_with_no_mutations(
    tmp_path, monkeypatch, capsys, stdin_text
):
    home, snap, dmg, _, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)
    action_id = _get_planned_move_action_id(home, snap)
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text))

    rc = cli.main(["--execute", action_id, "--no-vendor-probes"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "Execution cancelled by user" in captured.out
    assert dmg.exists()
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


def test_cli_execute_interactive_yes_whitespace_executes_and_prints_undo_tip(
    tmp_path, monkeypatch, capsys
):
    home, snap, dmg, _, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)
    action_id = _get_planned_move_action_id(home, snap)
    monkeypatch.setattr(sys, "stdin", io.StringIO("  YES  \n"))

    rc = cli.main(["--execute", action_id, "--no-vendor-probes"])
    assert rc == 0
    captured = capsys.readouterr()

    hist = load_history(home_dir=str(home))
    assert len(hist) == 1
    hist_id = hist[0]["id"]
    assert hist[0]["action_id"] == action_id
    assert hist[0]["success"] is True
    assert hist[0]["undone"] is False

    assert "ACTION EXECUTION RESULT" in captured.out
    assert "Status:     SUCCESS" in captured.out
    assert f"History ID: {hist_id}" in captured.out
    assert f"Tip: undo with: python main.py --undo {hist_id}" in captured.out

    assert not dmg.exists()
    assert (home / ".Trash" / "OldApp.dmg").is_file()


def test_cli_execute_json_without_yes_prompts_to_stderr_and_stdout_is_clean_json(
    tmp_path, monkeypatch, capsys
):
    home, snap, dmg, _, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)
    action_id = _get_planned_move_action_id(home, snap)

    # 1. Cancel interactively under --json using real built-in input + mocked sys.stdin
    monkeypatch.setattr(sys, "stdin", io.StringIO("no\n"))
    rc_cancel = cli.main(["--execute", action_id, "--json", "--no-vendor-probes"])
    assert rc_cancel == 1
    cap_cancel = capsys.readouterr()
    assert "Type 'yes' to execute this action:" in cap_cancel.err
    assert "WOULD MOVE" in cap_cancel.err
    cancel_payload = json.loads(cap_cancel.out)
    assert cancel_payload["success"] is False
    assert cancel_payload["cancelled"] is True
    assert dmg.exists()
    assert not (home / ".Trash").exists()

    # 2. Confirm interactively under --json using real built-in input + mocked sys.stdin
    monkeypatch.setattr(sys, "stdin", io.StringIO("yes\n"))
    rc_ok = cli.main(["--execute", action_id, "--json", "--no-vendor-probes"])
    assert rc_ok == 0
    cap_ok = capsys.readouterr()
    assert "Type 'yes' to execute this action:" in cap_ok.err
    assert "WOULD MOVE" in cap_ok.err
    ok_payload = json.loads(cap_ok.out)
    assert ok_payload["success"] is True
    assert ok_payload["dry_run"] is False
    assert ok_payload["action_id"] == action_id
    assert ok_payload["history_id"].startswith("hist-")
    assert not dmg.exists()
    assert (home / ".Trash" / "OldApp.dmg").is_file()


def test_cli_execute_yes_json_non_interactive(tmp_path, monkeypatch, capsys):
    home, snap, dmg, _, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)
    action_id = _get_planned_move_action_id(home, snap)
    # Empty stdin ensures --yes truly skips interactive prompt
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))

    rc = cli.main(["--execute", action_id, "--yes", "--json", "--no-vendor-probes"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "Type 'yes' to execute this action:" not in captured.err
    payload = json.loads(captured.out)
    assert payload["success"] is True
    assert payload["dry_run"] is False
    assert payload["action_id"] == action_id
    assert payload["history_id"].startswith("hist-")
    assert payload["new_path"] == str(home / ".Trash" / "OldApp.dmg")
    assert not dmg.exists()
    assert (home / ".Trash" / "OldApp.dmg").is_file()


@pytest.mark.parametrize(
    "argv",
    [
        ["--execute", "act-1", "--undo", "hist-1"],
        ["--execute", "act-1", "--undo-last"],
        ["--undo", "hist-1", "--undo-last"],
        ["--history", "--execute", "act-1"],
        ["--history", "--undo", "hist-1"],
        ["--history", "--undo-last"],
    ],
)
def test_cli_conflicting_primary_flags_return_1_without_scanning(
    tmp_path, monkeypatch, capsys, argv
):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called on conflicting CLI flags")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    rc = cli.main(argv)
    assert rc == 1
    assert "Error:" in capsys.readouterr().err

    rc_json = cli.main([*argv, "--json"])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["error"]


# ===========================================================================
# Milestone 3 CLI: ScanSession, Multi-Action Execute, TOCTOU, Irreversible
# Warning, --recovery, Incomplete Journal Warning, New Flag Conflicts
# ===========================================================================


def test_cli_scan_and_actions_save_session_vs_no_session(tmp_path, monkeypatch, capsys):
    from models.scan_session import load_scan_session

    home, snap, _, _, _ = _setup_isolated_cli_env(tmp_path, monkeypatch)

    # 1. --scan (text) prints Session ID and persists session
    rc = cli.main(["--scan", "--no-vendor-probes"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Session ID: sess-" in out
    sid_line = next(line for line in out.splitlines() if line.startswith("Session ID: "))
    sid = sid_line.split()[2]
    loaded = load_scan_session(sid, home_dir=str(home))
    assert loaded.session_id == sid
    assert len(loaded.proposed_actions) >= 2

    # 2. --actions --json includes session_id
    rc_act = cli.main(["--actions", "--json", "--no-vendor-probes"])
    assert rc_act == 0
    act_payload = json.loads(capsys.readouterr().out)
    assert act_payload["session_id"].startswith("sess-")
    assert load_scan_session(act_payload["session_id"], home_dir=str(home)).session_id == act_payload["session_id"]

    # 3. --scan --json --no-session omits session_id and creates no new session in a fresh home
    home2 = tmp_path / "fake_home_nosess"
    home2.mkdir()
    snap2, _, _, _ = _make_local_snapshot(home2)
    monkeypatch.setenv("HOME", str(home2))
    monkeypatch.setattr(cli, "build_snapshot", lambda: snap2)

    rc_ns = cli.main(["--scan", "--json", "--no-vendor-probes", "--no-session"])
    assert rc_ns == 0
    ns_payload = json.loads(capsys.readouterr().out)
    assert "session_id" not in ns_payload
    assert not (home2 / ".file_cleanup").exists()


def test_cli_multi_action_execute_from_saved_session_skips_scan_and_blocks_on_failure(
    tmp_path, monkeypatch, capsys
):
    from models.scan_session import create_scan_session, load_scan_session, save_scan_session

    home = tmp_path / "fake_home"
    home.mkdir()
    snap, dmg, orphan_cache, _ = _make_local_snapshot(home)
    monkeypatch.setenv("HOME", str(home))

    # Ensure build_snapshot is NEVER called when executing from a saved session
    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called when --session is used")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)
    monkeypatch.setattr("System_Inspector.processes.get_processes", lambda: [])

    act1 = ProposedAction(
        id="act-batch-1",
        action_type="move_to_trash",
        target=str(dmg),
        source_recommendation_id="rec-1",
    )
    act2 = ProposedAction(
        id="act-batch-2",
        action_type="clear_cache",
        target=str(orphan_cache),
        source_recommendation_id="rec-2",
    )
    session = create_scan_session(snap, [], [act1, act2])
    save_scan_session(session, home_dir=str(home))

    # 1. If one action fails validation, entire batch is blocked with ZERO mutations
    missing_target = home / "Downloads" / "vanished.dmg"
    act_bad = ProposedAction(
        id="act-batch-bad",
        action_type="move_to_trash",
        target=str(missing_target),
        source_recommendation_id="rec-bad",
    )
    bad_session = create_scan_session(snap, [], [act1, act_bad])
    save_scan_session(bad_session, home_dir=str(home))

    rc_blocked = cli.main([
        "--execute",
        "act-batch-1",
        "act-batch-bad",
        "--session",
        bad_session.session_id,
        "--yes",
        "--json",
    ])
    assert rc_blocked == 1
    blocked_payload = json.loads(capsys.readouterr().out)
    assert blocked_payload["success"] is False
    assert blocked_payload["executed"] is False
    assert blocked_payload["blocked_count"] == 1
    assert dmg.exists()
    assert not (home / ".Trash").exists()

    # 2. Valid multi-action batch executes both and records results in session
    rc_ok = cli.main([
        "--execute",
        "act-batch-1",
        "act-batch-2",
        "--session",
        session.session_id,
        "--yes",
        "--json",
    ])
    assert rc_ok == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["success"] is True
    assert ok_payload["total_count"] == 2
    assert ok_payload["succeeded_count"] == 2
    assert ok_payload["failed_count"] == 0
    assert ok_payload["session_id"] == session.session_id
    assert not dmg.exists()
    assert not orphan_cache.exists()

    reloaded = load_scan_session(session.session_id, home_dir=str(home))
    assert len(reloaded.execution_results) == 2
    assert [r["action_id"] for r in reloaded.execution_results] == ["act-batch-1", "act-batch-2"]


def test_cli_execute_toctou_app_reopened_at_confirmation_prompt_caught_under_lock(
    tmp_path, monkeypatch, capsys
):
    from models.scan_session import create_scan_session, save_scan_session

    home = tmp_path / "fake_home"
    cache_dir = home / "Library" / "Caches" / "com.tinyspeck.slackmacgap"
    cache_dir.mkdir(parents=True)
    cache_file = cache_dir / "data.bin"
    cache_file.write_bytes(b"slack-cache-bytes")
    monkeypatch.setenv("HOME", str(home))

    snap = {
        "timestamp": "2026-06-01T12:00:00Z",
        "processes": [],
        "grouped_apps": [],
        "applications": [
            {
                "name": "Slack",
                "bundle_id": "com.tinyspeck.slackmacgap",
                "path": "/Applications/Slack.app",
            }
        ],
        "application_inventory": [
            {
                "name": "Slack",
                "bundle_id": "com.tinyspeck.slackmacgap",
                "path": "/Applications/Slack.app",
                "running": False,
                "installed": True,
            }
        ],
        "startup_entries": [],
    }
    act = ProposedAction(
        id="act-slack-toctou",
        action_type="clear_cache",
        target=str(cache_dir),
        source_recommendation_id="rec-slack",
        metadata={"source": "Slack", "bundle_id": "com.tinyspeck.slackmacgap"},
    )
    session = create_scan_session(snap, [], [act])
    save_scan_session(session, home_dir=str(home))

    live_state = {"processes": []}
    monkeypatch.setattr(
        "System_Inspector.processes.get_processes",
        lambda: list(live_state["processes"]),
    )

    # App is closed during preview; user reopens Slack while sitting at confirmation prompt
    def prompt_and_reopen_app(prompt_text: str) -> str:
        assert "Type 'yes'" in prompt_text
        live_state["processes"] = [
            {
                "pid": 9999,
                "ppid": 1,
                "cpu": 1.0,
                "mem": 2.0,
                "command": "/Applications/Slack.app/Contents/MacOS/Slack",
            }
        ]
        return "yes"

    rc = cli.handle_execute_command(
        action_ids=["act-slack-toctou"],
        dry_run=False,
        assume_yes=False,
        as_json=False,
        home_dir=str(home),
        input_fn=prompt_and_reopen_app,
        session_id=session.session_id,
        live_process_check=True,
    )
    assert rc == 1
    out = capsys.readouterr().out
    assert "Status:     FAILED" in out
    assert "Slack" in out
    assert cache_dir.is_dir()
    assert cache_file.read_bytes() == b"slack-cache-bytes"
    assert not (home / ".file_cleanup" / "cache_backup").exists()


def test_cli_execute_irreversible_native_cleanup_warning_text_and_json(
    tmp_path, monkeypatch, capsys
):
    from models.scan_session import create_scan_session, save_scan_session

    home = tmp_path / "fake_home"
    pip_cache = home / "Library" / "Caches" / "pip"
    pip_cache.mkdir(parents=True)
    (pip_cache / "wheel.whl").write_bytes(b"wheel")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr("System_Inspector.processes.get_processes", lambda: [])

    act = ProposedAction(
        id="act-pip-native",
        action_type="native_cleanup",
        target=str(pip_cache),
        source_recommendation_id="rec-pip",
        risk="low",
        reversible=False,
        metadata={
            "native_cleanup_id": "pip_cache_purge",
            "planned_command": ["pip3", "cache", "purge"],
        },
    )
    session = create_scan_session({"timestamp": "2026-06-01T12:00:00Z"}, [], [act])
    save_scan_session(session, home_dir=str(home))

    # 1. Text mode: warning banner and irreversible prompt shown, cancel with 'no'
    seen_prompts = []

    def cancel_prompt(p: str) -> str:
        seen_prompts.append(p)
        return "no"

    rc_text = cli.handle_execute_command(
        action_ids=["act-pip-native"],
        dry_run=False,
        assume_yes=False,
        as_json=False,
        home_dir=str(home),
        input_fn=cancel_prompt,
        session_id=session.session_id,
    )
    assert rc_text == 1
    out_text = capsys.readouterr().out
    assert "[WARNING: IRREVERSIBLE VENDOR-NATIVE CLEANUP — CANNOT BE UNDONE]" in out_text
    assert seen_prompts[-1] == "Type 'yes' to execute (includes irreversible vendor cleanup): "

    # 2. JSON mode: warning banner and prompt go to stderr, stdout remains valid JSON
    monkeypatch.setattr(sys, "stdin", io.StringIO("no\n"))
    rc_json = cli.handle_execute_command(
        action_ids=["act-pip-native"],
        dry_run=False,
        assume_yes=False,
        as_json=True,
        home_dir=str(home),
        session_id=session.session_id,
    )
    assert rc_json == 1
    cap = capsys.readouterr()
    assert "[WARNING: IRREVERSIBLE VENDOR-NATIVE CLEANUP — CANNOT BE UNDONE]" in cap.err
    assert "Type 'yes' to execute (includes irreversible vendor cleanup):" in cap.err
    payload = json.loads(cap.out)
    assert payload["cancelled"] is True
    assert payload["success"] is False


def test_cli_recovery_readonly_skips_scan_and_returns_1_on_corrupt_history(
    tmp_path, monkeypatch, capsys
):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called by --recovery")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    # 1. Empty home -> text and JSON succeed with exit 0 and create nothing
    rc = cli.main(["--recovery"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "=== Recovery & Retained Storage Summary ===" in out
    assert not (home / ".file_cleanup").exists()

    rc_json = cli.main(["--recovery", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["errors"] == []
    assert payload["totals"]["total_retained_bytes"] == 0
    assert not (home / ".file_cleanup").exists()

    # 2. Corrupt history -> returns exit 1 and surfaces error
    hist_file = get_history_path(home_dir=str(home))
    os.makedirs(os.path.dirname(hist_file), exist_ok=True)
    with open(hist_file, "w", encoding="utf-8") as fh:
        fh.write("{corrupt")

    rc_err = cli.main(["--recovery"])
    assert rc_err == 1
    out_err = capsys.readouterr().out
    assert "WARNING: Recovery Issues Detected" in out_err
    assert "[ERROR]" in out_err

    rc_err_json = cli.main(["--recovery", "--json"])
    assert rc_err_json == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert len(err_payload["errors"]) >= 1


def test_cli_history_displays_incomplete_journal_warning_banner(tmp_path, monkeypatch, capsys):
    from Actions.history import begin_journal_entry

    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cli, "build_snapshot", lambda: (_ for _ in ()).throw(AssertionError("no scan")))

    begin_journal_entry(
        {
            "action_id": "act-stuck-1",
            "timestamp": "2026-06-01T12:00:00Z",
            "action_type": "move_to_trash",
            "target": str(home / "Downloads" / "stuck.dmg"),
            "original_path": str(home / "Downloads" / "stuck.dmg"),
            "new_path": None,
            "success": False,
            "reversible": False,
            "undone": False,
            "undone_at": None,
            "source_recommendation_id": "rec-1",
            "message": "Executing",
            "error": None,
        },
        state="executing",
        home_dir=str(home),
    )

    rc = cli.main(["--history"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "[WARNING] 1 incomplete/recovery-required journal entry(ies) detected" in out
    assert "--recovery" in out

    rc_json = cli.main(["--history", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["incomplete_count"] == 1


@pytest.mark.parametrize(
    "argv",
    [
        ["--recovery", "--execute", "act-1"],
        ["--recovery", "--history"],
        ["--recovery", "--undo", "hist-1"],
        ["--recovery", "--undo-last"],
        ["--session", "sess-1", "--history"],
        ["--session", "sess-1", "--recovery"],
        ["--session", "sess-1", "--undo", "hist-1"],
        ["--session", "sess-1", "--undo-last"],
    ],
)
def test_cli_milestone3_conflicting_flags_return_1_without_scanning(
    tmp_path, monkeypatch, capsys, argv
):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan():
        raise AssertionError("build_snapshot must NOT be called on conflicting CLI flags")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    rc = cli.main(argv)
    assert rc == 1
    assert "Error:" in capsys.readouterr().err

    rc_json = cli.main([*argv, "--json"])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["error"]


# ===========================================================================
# Milestone 4 CLI: --duplicates, --dev-envs, --min-mb, --scan-dir & conflicts
# ===========================================================================


def test_cli_duplicates_text_and_json_skips_snapshot_and_zero_mutations(tmp_path, monkeypatch, capsys):
    home = tmp_path / "fake_home"
    scan_dir = home / "Downloads"
    scan_dir.mkdir(parents=True, exist_ok=True)
    f1 = scan_dir / "copy1.bin"
    f2 = scan_dir / "copy2.bin"
    f1.write_bytes(b"D" * 2048)
    f2.write_bytes(b"D" * 2048)
    before_f1 = os.lstat(f1)
    before_f2 = os.lstat(f2)

    monkeypatch.setenv("HOME", str(home))

    def fail_scan(*args, **kwargs):
        raise AssertionError("build_snapshot must NOT be called by --duplicates")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    # Text mode
    rc = cli.main(["--duplicates", "--min-mb", "0.001", "--scan-dir", str(scan_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "=== Duplicate Files Report (Read-Only / Review Only) ===" in out
    assert "Groups: 1 | Duplicate files: 2" in out
    assert str(f1) in out
    assert str(f2) in out

    # JSON mode
    rc_json = cli.main(["--duplicates", "--min-mb", "0.001", "--scan-dir", str(scan_dir), "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total_groups"] == 1
    assert payload["total_duplicate_files"] == 2
    assert payload["total_wasted_bytes"] == 2048

    # Zero disk mutations
    assert f1.exists() and os.lstat(f1).st_mtime == before_f1.st_mtime
    assert f2.exists() and os.lstat(f2).st_mtime == before_f2.st_mtime
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


def test_cli_dev_envs_text_and_json_skips_snapshot_and_zero_mutations(tmp_path, monkeypatch, capsys):
    import time

    home = tmp_path / "fake_home"
    proj = home / "Projects" / "stale-node"
    (proj / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
    manifest = proj / "package.json"
    artifact_file = proj / "node_modules" / "pkg" / "bundle.js"
    manifest.write_bytes(b'{"name": "stale"}')
    artifact_file.write_bytes(b"X" * 4096)

    old_ts = time.time() - (120 * 86400)
    os.utime(manifest, (old_ts, old_ts))
    before_stat = os.lstat(artifact_file)

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cli, "get_processes", lambda: [])

    def fail_scan(*args, **kwargs):
        raise AssertionError("build_snapshot must NOT be called by --dev-envs")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    # Text mode
    rc = cli.main(["--dev-envs", "--min-mb", "0.001", "--scan-dir", str(home / "Projects")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ABANDONED DEVELOPMENT ENVIRONMENTS (READ-ONLY — REVIEW ONLY)" in out
    assert str(proj / "node_modules") in out
    assert "Tier: B (Review only)" in out

    # JSON mode
    rc_json = cli.main([
        "--dev-envs",
        "--min-mb",
        "0.001",
        "--scan-dir",
        str(home / "Projects"),
        "--json",
    ])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["total_reclaimable_bytes"] == 4096
    assert payload["candidates"][0]["target"] == str(proj / "node_modules")
    assert payload["candidates"][0]["safety_tier"] == "B"
    assert payload["candidates"][0]["recommended_action"] == "review"

    # Zero disk mutations
    assert artifact_file.exists() and os.lstat(artifact_file).st_mtime == before_stat.st_mtime
    assert not (home / ".Trash").exists()
    assert not (home / ".file_cleanup").exists()


@pytest.mark.parametrize("flag", ["--duplicates", "--dev-envs"])
@pytest.mark.parametrize("bad_min_mb", ["-1", "nan"])
def test_cli_invalid_min_mb_returns_1_without_scanning(
    tmp_path, monkeypatch, capsys, flag, bad_min_mb
):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cli, "get_processes", lambda: [])
    monkeypatch.setattr(
        cli,
        "build_snapshot",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("no scan")),
    )

    rc = cli.main([flag, "--min-mb", bad_min_mb])
    assert rc == 1
    assert "Error:" in capsys.readouterr().err

    rc_json = cli.main([flag, "--min-mb", bad_min_mb, "--json"])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert "--min-mb" in payload["error"]


@pytest.mark.parametrize(
    "argv",
    [
        ["--duplicates", "--dev-envs"],
        ["--duplicates", "--execute", "act-1"],
        ["--duplicates", "--undo", "hist-1"],
        ["--duplicates", "--undo-last"],
        ["--duplicates", "--history"],
        ["--duplicates", "--recovery"],
        ["--duplicates", "--session", "sess-1"],
        ["--dev-envs", "--execute", "act-1"],
        ["--dev-envs", "--undo", "hist-1"],
        ["--dev-envs", "--undo-last"],
        ["--dev-envs", "--history"],
        ["--dev-envs", "--recovery"],
        ["--dev-envs", "--session", "sess-1"],
    ],
)
def test_cli_milestone4_conflicting_flags_return_1_without_scanning(
    tmp_path, monkeypatch, capsys, argv
):
    home = tmp_path / "fake_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def fail_scan(*args, **kwargs):
        raise AssertionError("build_snapshot must NOT be called on conflicting CLI flags")

    monkeypatch.setattr(cli, "build_snapshot", fail_scan)

    rc = cli.main(argv)
    assert rc == 1
    assert "Error:" in capsys.readouterr().err

    rc_json = cli.main([*argv, "--json"])
    assert rc_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["error"]


# ===========================================================================
# Step 1 Report Rendering: Section 1 Telemetry, None Omission & Finding Tags
# ===========================================================================


def test_render_report_section1_telemetry_and_epistemic_tags(capsys):
    from models.recommendation import create_recommendation

    snap = F.snapshot(
        system=F.system_data(
            cpu_percent=82.0,
            cpu_sampling={
                "current_percent": 82.0,
                "samples": [78.0, 85.0, 82.0],
                "avg_percent": 81.7,
                "min_percent": 78.0,
                "max_percent": 85.0,
                "sample_count": 3,
                "sustained_high": True,
                "transient_spike": False,
            },
            memory={
                "used_percent": 78.0,
                "used_gb": 12.5,
                "total_gb": 16.0,
                "available_gb": 3.5,
                "compressed_gb": 1.2,
                "pressure_level": "warn",
                "swap_used_mb": 512.0,
                "swap_total_mb": 2048.0,
            },
            disk_io={"available": True, "mb_per_sec": 42.5, "tps": 310.0},
            hardware={
                "cpu_brand": "Apple M3 Pro",
                "logical_cores": 12,
                "physical_cores": 12,
                "architecture": "arm64",
            },
            os_info={"os_name": "macOS", "os_version": "15.3.1", "os_build": "24D70"},
            battery={
                "battery_present": True,
                "battery_percent": 84,
                "power_source": "AC Power",
                "charging_state": "charging",
            },
            thermal={"cpu_speed_limit": 60, "thermal_throttling": True},
            security_posture={
                "sip": "enabled",
                "filevault": "on",
                "gatekeeper": "enabled",
                "firewall": "disabled",
            },
        )
    )
    perf_findings = [
        create_recommendation(
            "p1", "performance", "high", "Sustained CPU", "Sustained high CPU",
            finding_type="confirmed_problem",
        ),
        create_recommendation(
            "p2", "performance", "medium", "Moderate Memory", "Memory warn",
            finding_type="suspected_cause",
        ),
        create_recommendation(
            "p3", "performance", "low", "Extended Uptime", "Up 40 days",
            finding_type="observation",
        ),
    ]
    sec_findings = [
        create_recommendation(
            "s1", "security", "high", "SIP Disabled", "SIP is off",
            finding_type="confirmed_problem",
        ),
        create_recommendation(
            "s2", "security", "medium", "FileVault Off", "FV is off",
            finding_type="suspected_cause",
        ),
        create_recommendation(
            "s3", "security", "low", "Firewall Off", "FW is off",
            finding_type="observation",
        ),
    ]

    cli.render_report(snap, perf_findings, [], sec_findings)
    out = capsys.readouterr().out

    # Section 1 telemetry lines
    assert "Hardware & OS:" in out
    assert "macOS 15.3.1 (24D70) on Apple M3 Pro (12 cores)" in out
    assert "82.0% (avg 81.7%, range 78.0–85.0% across 3 samples) [sustained]" in out
    assert "Memory Status:" in out
    assert "Pressure: warn | Swap: 512.0 / 2048.0 MB" in out
    assert "Disk I/O:" in out
    assert "42.5 MB/s (310 tps)" in out
    assert "Battery:" in out
    assert "84% (charging, AC Power)" in out
    assert "Thermal:" in out
    assert "CPU speed limit 60% [THROTTLED]" in out
    assert "Security:" in out
    assert "SIP=enabled" in out
    assert "Firewall=disabled" in out

    # Sections 5 & 7 epistemic finding tags
    assert "[HIGH] [CONFIRMED] Sustained CPU" in out
    assert "[MEDIUM] [SUSPECTED] Moderate Memory" in out
    assert "[LOW] [OBSERVATION] Extended Uptime" in out
    assert "[HIGH] [CONFIRMED] SIP Disabled" in out
    assert "[MEDIUM] [SUSPECTED] FileVault Off" in out
    assert "[LOW] [OBSERVATION] Firewall Off" in out


def test_render_report_omits_none_telemetry_fields(capsys):
    snap = F.snapshot(
        system=F.system_data(
            cpu_percent=15.0,
            cpu_sampling={
                "current_percent": None,
                "samples": [],
                "avg_percent": None,
                "min_percent": None,
                "max_percent": None,
                "sample_count": 0,
                "sustained_high": False,
                "transient_spike": False,
            },
            memory={
                "used_percent": 40.0,
                "used_gb": 6.4,
                "total_gb": 16.0,
                "available_gb": 9.6,
                "compressed_gb": 0.5,
                "pressure_level": None,
                "swap_used_mb": None,
                "swap_total_mb": None,
            },
            disk_io={"available": False, "mb_per_sec": None, "tps": None},
            hardware={
                "cpu_brand": None,
                "logical_cores": None,
                "physical_cores": None,
                "architecture": None,
            },
            os_info={"os_name": None, "os_version": None, "os_build": None},
            battery={
                "battery_present": False,
                "battery_percent": None,
                "power_source": "AC Power",
                "charging_state": None,
            },
            thermal={"cpu_speed_limit": None, "thermal_throttling": None},
            security_posture={
                "sip": None,
                "filevault": None,
                "gatekeeper": None,
                "firewall": None,
            },
        )
    )

    cli.render_report(snap, [], [], [])
    out = capsys.readouterr().out
    sec1 = out.split("2. ACTIVE RESOURCE-CONSUMING APPLICATIONS")[0]

    assert "Hardware & OS:" not in sec1
    assert "Memory Status:" not in sec1
    assert "Disk I/O:" not in sec1
    assert "Battery:" not in sec1
    assert "Thermal:" not in sec1
    assert "Security:" not in sec1
    assert "None" not in sec1
    assert "15.0%" in sec1



