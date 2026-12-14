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
import pytest

import main as cli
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
