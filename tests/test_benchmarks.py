"""
tests/test_benchmarks.py

Strictly isolated unit tests for benchmarks/:
- benchmarks/scan_performance.py
- benchmarks/cleanup_effectiveness.py
- benchmarks/comparison.py
- benchmarks/fixtures/labeled_review_template.json

Uses mocked collectors, mocked vendor probe runners, and tmp_path exclusively.
Never inspects real user files, never mutates disk outside tmp_path, and never
executes real brew/npm/pip/docker or third-party cleaner binaries.
"""

import json
import os
import tracemalloc

import pytest

from benchmarks import cleanup_effectiveness as CE
from benchmarks import comparison as CMP
from benchmarks import scan_performance as SP
from cleaners.base import CommandOutput
from models.cleanup_candidate import CleanupCandidate
import fixtures as F

MB = 1024 ** 2
GB = 1024 ** 3


def _cmd_out(executable: str, args, stdout: str = "", not_found: bool = False) -> CommandOutput:
    return CommandOutput(
        executable=executable,
        resolved_path=None if not_found else f"/usr/local/bin/{executable}",
        args=tuple(args),
        returncode=None if not_found else 0,
        stdout=stdout,
        stderr="",
        timed_out=False,
        not_found=not_found,
        error=f"Not found: {executable}" if not_found else None,
    )


def _patch_scan_collectors(monkeypatch, tmp_path):
    """Monkeypatch all System_Inspector collectors in scan_performance to static fixtures."""
    installer_path = tmp_path / "Downloads" / "OldApp.dmg"
    installer_path.parent.mkdir(parents=True, exist_ok=True)
    installer_path.write_bytes(b"x" * 1024)

    cache_path = tmp_path / "Library" / "Caches" / "com.removed.cache"
    cache_path.mkdir(parents=True, exist_ok=True)
    (cache_path / "blob.bin").write_bytes(b"y" * 2048)

    procs = F.processes()
    startup = [F.startup_entry(label="com.example.agent", is_running=False)]
    apps = [F.normal_app()]

    monkeypatch.setattr(SP, "get_system_stats", lambda: F.system_data())
    monkeypatch.setattr(SP, "get_processes", lambda: list(procs))
    monkeypatch.setattr(SP, "get_startup_items", lambda: list(startup))
    monkeypatch.setattr(SP, "get_installed_software", lambda: list(apps))
    monkeypatch.setattr(
        SP,
        "scan_user_caches",
        lambda: (
            200 * MB,
            [{"name": "com.removed.cache", "path": str(cache_path), "size_bytes": 200 * MB, "size_mb": 200.0}],
        ),
    )
    monkeypatch.setattr(
        SP,
        "scan_downloads_junk",
        lambda: {
            "total_size_mb": 120.0,
            "installers": [
                {
                    "name": "OldApp.dmg",
                    "path": str(installer_path),
                    "size_bytes": 120 * MB,
                    "size_mb": 120.0,
                    "days_old": 120,
                }
            ],
            "archives": [],
        },
    )
    monkeypatch.setattr(SP, "scan_developer_caches", lambda: (0, []))
    monkeypatch.setattr(SP, "scan_system_logs", lambda: (0, []))
    monkeypatch.setattr(SP, "scan_trash", lambda: (0, []))
    monkeypatch.setattr(SP, "scan_large_files", lambda: [])


# ===========================================================================
# benchmarks/scan_performance.py
# ===========================================================================


class TestScanPerformance:
    def test_benchmark_scan_all_stages_and_tracemalloc_cleanup(self, tmp_path, monkeypatch):
        _patch_scan_collectors(monkeypatch, tmp_path)

        brew_cache = tmp_path / "Library" / "Caches" / "Homebrew"
        brew_cache.mkdir(parents=True, exist_ok=True)
        (brew_cache / "pkg.tar.gz").write_bytes(b"z" * 4096)

        probe_calls = []

        def mock_runner(exe, args):
            t_args = tuple(args)
            probe_calls.append((exe, t_args))
            if exe == "brew" and t_args == ("--cache",):
                return _cmd_out("brew", t_args, stdout=f"{brew_cache}\n")
            if exe == "brew" and t_args == ("cleanup", "--dry-run"):
                return _cmd_out(
                    "brew",
                    t_args,
                    stdout="==> This operation would free approximately 300MB of disk space.\n",
                )
            return _cmd_out(exe, t_args, not_found=True)

        assert tracemalloc.is_tracing() is False

        result = SP.benchmark_scan(
            include_vendor_probes=True,
            include_local_inspections=True,
            enable_cprofile=False,
            home_dir=str(tmp_path),
            probe_runner=mock_runner,
        )

        # tracemalloc must NOT be left running after completion
        assert tracemalloc.is_tracing() is False
        assert result["read_only"] is True
        assert result["cprofile_top"] is None
        assert result["options"]["include_vendor_probes"] is True
        assert result["options"]["include_local_inspections"] is True
        assert result["options"]["enable_cprofile"] is False
        assert result["total_wall_seconds"] >= 0.0
        assert result["total_cpu_seconds"] >= 0.0
        assert result["peak_rss_bytes"] >= 0

        # Confirm mocked probe_runner ran for all vendor probes (pip falls back from pip3 to pip)
        assert {"brew", "npm", "pip3", "docker"}.issubset({exe for exe, _ in probe_calls})

        # All top-level stages present and not skipped
        expected_stages = {
            "system_stats",
            "processes",
            "startup",
            "software",
            "files",
            "application_inventory",
            "homebrew",
            "npm",
            "pip",
            "docker",
            "device_backups",
            "orphaned_app_support",
            "performance",
            "security",
            "classify",
            "recipe_enrichment",
            "scoring",
            "planning",
        }
        assert set(result["stages"].keys()) == expected_stages
        for name, metrics in result["stages"].items():
            assert metrics["skipped"] is False, f"Stage {name} unexpectedly skipped"
            assert metrics["wall_seconds"] >= 0.0
            assert metrics["cpu_seconds"] >= 0.0
            assert metrics["peak_traced_bytes"] >= 0

        # Files collector sub-stages present
        expected_file_subs = {
            "user_caches",
            "downloads",
            "developer_caches",
            "system_logs",
            "trash",
            "large_files",
        }
        assert set(result["stages"]["files"]["sub_stages"].keys()) == expected_file_subs

        # Bottlenecks are sorted descending by wall_seconds and contain leaf stages only
        bottlenecks = result["bottlenecks"]
        assert len(bottlenecks) == len(expected_stages) - 1 + len(expected_file_subs)
        wall_times = [b["wall_seconds"] for b in bottlenecks]
        assert wall_times == sorted(wall_times, reverse=True)
        stage_names = {b["stage"] for b in bottlenecks}
        assert "files" not in stage_names
        assert "files.user_caches" in stage_names
        assert "homebrew" in stage_names

    def test_benchmark_scan_cprofile_and_skip_flags(self, tmp_path, monkeypatch):
        _patch_scan_collectors(monkeypatch, tmp_path)

        def fail_probe(_exe, _args):
            raise AssertionError("Vendor probe must not run when include_vendor_probes=False")

        assert tracemalloc.is_tracing() is False

        result = SP.benchmark_scan(
            include_vendor_probes=False,
            include_local_inspections=False,
            enable_cprofile=True,
            home_dir=str(tmp_path),
            probe_runner=fail_probe,
        )

        assert tracemalloc.is_tracing() is False

        for skipped_stage in ("homebrew", "npm", "pip", "docker", "device_backups", "orphaned_app_support"):
            assert result["stages"][skipped_stage]["skipped"] is True
            assert result["stages"][skipped_stage]["wall_seconds"] == 0.0

        bottleneck_names = {b["stage"] for b in result["bottlenecks"]}
        assert "homebrew" not in bottleneck_names
        assert "device_backups" not in bottleneck_names

        cprofile_top = result["cprofile_top"]
        assert isinstance(cprofile_top, list)
        assert 1 <= len(cprofile_top) <= 15
        cumtimes = [entry["cumtime_seconds"] for entry in cprofile_top]
        assert cumtimes == sorted(cumtimes, reverse=True)
        for entry in cprofile_top:
            assert {"function", "ncalls", "primitive_calls", "tottime_seconds", "cumtime_seconds"} <= set(entry)

    def test_benchmark_scan_stops_tracemalloc_on_stage_error(self, tmp_path, monkeypatch):
        def boom():
            raise RuntimeError("simulated collector failure")

        monkeypatch.setattr(SP, "get_system_stats", boom)
        assert tracemalloc.is_tracing() is False

        with pytest.raises(RuntimeError, match="simulated collector failure"):
            SP.benchmark_scan(
                include_vendor_probes=False,
                include_local_inspections=False,
                enable_cprofile=True,
                home_dir=str(tmp_path),
            )

        assert tracemalloc.is_tracing() is False

    def test_format_performance_report_includes_stages_bottlenecks_and_cprofile(self, tmp_path, monkeypatch):
        _patch_scan_collectors(monkeypatch, tmp_path)
        result = SP.benchmark_scan(
            include_vendor_probes=False,
            include_local_inspections=False,
            enable_cprofile=True,
            home_dir=str(tmp_path),
        )

        report = SP.format_performance_report(result)
        assert "SCAN PERFORMANCE BENCHMARK REPORT (READ-ONLY)" in report
        assert "Total Wall Time:" in report
        assert "Total CPU Time:" in report
        assert "Peak Traced Heap:" in report
        assert "Peak Process RSS:" in report
        assert "system_stats" in report
        assert "├─ user_caches" in report
        assert "└─ large_files" in report
        assert "skipped" in report
        assert "TOP BOTTLENECKS:" in report
        assert "CPROFILE TOP 15 CUMULATIVE HOTSPOTS:" in report

    def test_cli_json_and_output_file_with_mocked_benchmark_scan(self, tmp_path, monkeypatch, capsys):
        out_path = tmp_path / "bench_out.json"
        captured_kwargs = {}

        fake_result = {
            "timestamp": "2026-12-28T00:00:00Z",
            "platform": "darwin",
            "read_only": True,
            "options": {
                "include_vendor_probes": False,
                "include_local_inspections": True,
                "enable_cprofile": False,
                "home_dir": None,
            },
            "total_wall_seconds": 0.123,
            "total_cpu_seconds": 0.05,
            "total_user_cpu_seconds": 0.04,
            "total_sys_cpu_seconds": 0.01,
            "peak_traced_bytes": 1024,
            "peak_rss_bytes": 4096,
            "stages": {},
            "bottlenecks": [],
            "counts": {},
            "cprofile_top": None,
        }

        def fake_benchmark_scan(**kwargs):
            captured_kwargs.update(kwargs)
            return fake_result

        monkeypatch.setattr(SP, "benchmark_scan", fake_benchmark_scan)

        rc = SP.main(["--json", "--output", str(out_path), "--no-vendor-probes"])
        assert rc == 0
        assert captured_kwargs == {
            "include_vendor_probes": False,
            "enable_cprofile": False,
        }

        captured = capsys.readouterr()
        assert json.loads(captured.out) == fake_result
        assert str(out_path) in captured.err
        assert json.loads(out_path.read_text(encoding="utf-8")) == fake_result


# ===========================================================================
# benchmarks/cleanup_effectiveness.py
# ===========================================================================


class TestCleanupEffectiveness:
    def _sample_candidates(self):
        return [
            CleanupCandidate(
                id="vendor-brew",
                target="/Users/u/Library/Caches/Homebrew",
                target_type="directory",
                category="vendor_managed_cache",
                safety_tier="A",
                size_bytes=700 * MB,
                estimated_reclaim_bytes=600 * MB,
                recommended_action="native_cleanup",
                native_cleanup_id="homebrew_cleanup",
                source="Homebrew",
                disposition="actionable",
                reversible=False,
            ),
            CleanupCandidate(
                id="vendor-npm",
                target="/Users/u/.npm",
                target_type="directory",
                category="vendor_managed_cache",
                safety_tier="A",
                size_bytes=300 * MB,
                estimated_reclaim_bytes=300 * MB,
                recommended_action="native_cleanup",
                native_cleanup_id="npm_cache_verify",
                source="npm",
                disposition="actionable",
                reversible=False,
            ),
            CleanupCandidate(
                id="inst-dmg",
                target="/Users/u/Downloads/Old.dmg",
                target_type="file",
                category="installer",
                safety_tier="A",
                size_bytes=400 * MB,
                estimated_reclaim_bytes=400 * MB,
                recommended_action="move_to_trash",
                disposition="actionable",
                reversible=True,
            ),
            CleanupCandidate(
                id="cache-old",
                target="/Users/u/Library/Caches/com.old.app",
                target_type="directory",
                category="orphaned_cache",
                safety_tier="A",
                size_bytes=200 * MB,
                estimated_reclaim_bytes=200 * MB,
                recommended_action="clear_cache",
                disposition="actionable",
                reversible=True,
            ),
            CleanupCandidate(
                id="rev-app",
                target="/Applications/Unused.app",
                target_type="app",
                category="installed_app",
                safety_tier="C",
                size_bytes=1 * GB,
                estimated_reclaim_bytes=1 * GB,
                recommended_action="review",
                disposition="review",
                reversible=True,
            ),
            CleanupCandidate(
                id="blk-docs",
                target="/Users/u/Documents/taxes.pdf",
                target_type="file",
                category="personal_file",
                safety_tier="D",
                size_bytes=5 * GB,
                estimated_reclaim_bytes=5 * GB,
                protected=True,
                disposition="blocked",
            ),
        ]

    def test_compute_storage_accounting_separates_all_six_byte_fields(self):
        cands = self._sample_candidates()
        history = [
            # Active staged move -> counted in retained_for_undo_bytes via metadata
            {
                "id": "hist-1",
                "action_id": "act-inst-dmg",
                "action_type": "move_to_trash",
                "success": True,
                "reversible": True,
                "undone": False,
                "metadata": {"staged_bytes": 400 * MB},
            },
            # Active staged move -> counted via source_recommendation_id fallback
            {
                "id": "hist-2",
                "action_id": "act-cache-old",
                "source_recommendation_id": "cache-old",
                "action_type": "clear_cache",
                "success": True,
                "reversible": True,
                "undone": False,
                "metadata": {},
            },
            # Already undone -> MUST be excluded from retained_for_undo_bytes
            {
                "id": "hist-3",
                "action_id": "act-undone",
                "action_type": "move_to_trash",
                "success": True,
                "reversible": True,
                "undone": True,
                "metadata": {"staged_bytes": 999 * MB},
            },
            # Non-reversible native cleanup -> excluded from retained_for_undo_bytes
            {
                "id": "hist-4",
                "action_id": "act-vendor-brew",
                "action_type": "native_cleanup",
                "success": True,
                "reversible": False,
                "undone": False,
                "metadata": {"size_bytes": 600 * MB},
            },
            # Failed move -> excluded
            {
                "id": "hist-5",
                "action_id": "act-failed",
                "action_type": "move_to_trash",
                "success": False,
                "reversible": True,
                "undone": False,
                "metadata": {"staged_bytes": 100 * MB},
            },
            # Explicit undo record -> excluded
            {
                "id": "hist-6",
                "action_id": "act-undo",
                "action_type": "undo",
                "success": True,
                "reversible": True,
                "undone": False,
                "metadata": {"staged_bytes": 50 * MB},
            },
        ]

        # Default selection (all non-blocked actionable candidates), unmeasured actual recovery
        acct = CE.compute_storage_accounting(cands, history_records=history)
        # Identified includes actionable + review, excludes blocked (5 GB)
        assert acct["identified_reclaimable_bytes"] == (600 + 300 + 400 + 200) * MB + 1 * GB
        assert acct["identified_count"] == 5
        # Selected defaults to actionable only (excludes review 1 GB & blocked 5 GB)
        assert acct["selected_candidate_bytes"] == (600 + 300 + 400 + 200) * MB
        assert acct["selected_count"] == 4
        assert acct["immediate_reclaim_bytes"] == (600 + 300) * MB
        assert acct["staged_for_undo_bytes"] == (400 + 200) * MB
        assert acct["retained_for_undo_bytes"] == (400 + 200) * MB
        assert acct["retained_for_undo_count"] == 2
        assert acct["approximate_reclaim_count"] == 1
        assert acct["actual_recovered_bytes"] is None
        assert acct["has_measured_recovery"] is False

        # Explicit selected_ids subset (using act- prefix and raw id) + measured recovery
        acct_subset = CE.compute_storage_accounting(
            cands,
            selected_ids=["act-vendor-brew", "inst-dmg", "blk-docs"],
            history_records=history,
            actual_recovered_bytes=550 * MB,
        )
        assert acct_subset["selected_count"] == 2  # blk-docs stays excluded
        assert acct_subset["selected_candidate_bytes"] == (600 + 400) * MB
        assert acct_subset["immediate_reclaim_bytes"] == 600 * MB
        assert acct_subset["staged_for_undo_bytes"] == 400 * MB
        assert acct_subset["approximate_reclaim_count"] == 0
        assert acct_subset["actual_recovered_bytes"] == 550 * MB
        assert acct_subset["has_measured_recovery"] is True

    @pytest.mark.parametrize("bad_val", [-1, True, False, 1.5, "100"])
    def test_compute_storage_accounting_rejects_invalid_actual_recovered_bytes(self, bad_val):
        with pytest.raises(ValueError, match="actual_recovered_bytes"):
            CE.compute_storage_accounting([], actual_recovered_bytes=bad_val)

    def test_evaluate_labeled_candidates_metrics_and_category_breakdown(self):
        labeled = [
            {"candidate_id": "c1", "category": "installer", "label": "valid"},
            {"candidate_id": "c2", "category": "installer", "label": "valid"},
            {"candidate_id": "c3", "category": "cache", "label": "false_positive"},
            {"candidate_id": "c4", "category": "cache", "label": "valid"},
            # Missed item inside labeled_items must count toward missed_count only
            {"candidate_id": "m1", "category": "developer_cache", "label": "missed"},
        ]
        missed = [
            {"category": "developer_cache", "target": "~/Library/Developer/CoreSimulator"},
            "unlabeled-missed-str",
        ]
        history = [
            {"action_type": "move_to_trash", "success": True, "undone": True},
            {"action_type": "clear_cache", "success": True, "undo_attempted": True, "undo_success": False},
            {"action_type": "native_cleanup", "success": False},
            {"action_type": "undo", "success": True},
            {"action_type": "undo", "success": False},
        ]

        res = CE.evaluate_labeled_candidates(
            labeled,
            missed_opportunities=missed,
            history_records=history,
        )

        assert res["total_reviewed"] == 4
        assert res["valid_count"] == 3
        assert res["false_positive_count"] == 1
        assert res["missed_count"] == 3
        assert res["precision"] == pytest.approx(3 / 4)
        assert res["false_positive_rate"] == pytest.approx(1 / 4)
        assert res["recall"] == pytest.approx(3 / 6)

        # History rates: 3 actions (2 succeeded), 4 undo attempts (2 succeeded)
        assert res["action_attempts"] == 3
        assert res["action_success_rate"] == pytest.approx(2 / 3)
        assert res["undo_attempts"] == 4
        assert res["undo_success_rate"] == pytest.approx(2 / 4)

        by_cat = res["by_category"]
        assert by_cat["installer"] == {
            "total_reviewed": 2,
            "valid_count": 2,
            "false_positive_count": 0,
            "missed_count": 0,
            "precision": 1.0,
            "false_positive_rate": 0.0,
        }
        assert by_cat["cache"] == {
            "total_reviewed": 2,
            "valid_count": 1,
            "false_positive_count": 1,
            "missed_count": 0,
            "precision": 0.5,
            "false_positive_rate": 0.5,
        }
        assert by_cat["developer_cache"] == {
            "total_reviewed": 0,
            "valid_count": 0,
            "false_positive_count": 0,
            "missed_count": 2,
            "precision": None,
            "false_positive_rate": None,
        }
        assert by_cat["unknown"]["missed_count"] == 1

    def test_evaluate_labeled_candidates_zero_reviewed_returns_none(self):
        res = CE.evaluate_labeled_candidates([])
        assert res["total_reviewed"] == 0
        assert res["precision"] is None
        assert res["false_positive_rate"] is None
        assert res["recall"] is None
        assert res["missed_count"] == 0
        assert res["action_success_rate"] is None
        assert res["undo_success_rate"] is None
        assert res["by_category"] == {}

    @pytest.mark.parametrize(
        "bad_items",
        [
            ["not-a-dict"],
            [{"category": "cache"}],
            [{"category": "cache", "label": "maybe"}],
        ],
    )
    def test_evaluate_labeled_candidates_rejects_invalid_labels(self, bad_items):
        with pytest.raises(ValueError):
            CE.evaluate_labeled_candidates(bad_items)

    def test_load_labeled_review_template_fixture(self):
        template_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "benchmarks",
            "fixtures",
            "labeled_review_template.json",
        )
        loaded = CE.load_labeled_review(template_path)
        assert loaded["metadata"]["schema_version"] == "1.0"
        assert len(loaded["labeled_items"]) == 3
        assert len(loaded["missed_opportunities"]) == 1

        evaluation = CE.evaluate_labeled_candidates(
            loaded["labeled_items"],
            missed_opportunities=loaded["missed_opportunities"],
        )
        assert evaluation["total_reviewed"] == 3
        assert evaluation["valid_count"] == 2
        assert evaluation["false_positive_count"] == 1
        assert evaluation["missed_count"] == 1
        assert evaluation["precision"] == pytest.approx(2 / 3)
        assert evaluation["false_positive_rate"] == pytest.approx(1 / 3)
        assert evaluation["recall"] == pytest.approx(2 / 3)

    def test_load_labeled_review_array_and_invalid_root(self, tmp_path):
        arr_file = tmp_path / "arr.json"
        arr_file.write_text(json.dumps([{"label": "valid", "category": "cache"}]), encoding="utf-8")
        loaded = CE.load_labeled_review(str(arr_file))
        assert len(loaded["labeled_items"]) == 1
        assert loaded["missed_opportunities"] == []

        bad_file = tmp_path / "bad.json"
        bad_file.write_text(json.dumps("not-object-or-list"), encoding="utf-8")
        with pytest.raises(ValueError, match="object or array"):
            CE.load_labeled_review(str(bad_file))


# ===========================================================================
# benchmarks/comparison.py
# ===========================================================================


class TestComparison:
    def _sample_entries(self):
        return [
            CMP.ToolComparisonEntry(
                tool_name="file_cleanup",
                platform="macOS",
                starting_state_id="state-001",
                categories_supported=("vendor_managed_cache", "installer", "orphaned_cache"),
                unique_opportunities=("npm cache verify", "orphaned LaunchAgent detection"),
                estimated_reclaim_bytes=1200 * MB,
                actual_reclaimed_bytes=1000 * MB,
                scan_duration_seconds=1.8,
                false_positives=0,
                risk_level="low",
                reversibility="reversible_staged",
                observation_source="local_readonly_benchmark",
                notes="Read-only scan + staged undo",
            ),
            CMP.ToolComparisonEntry(
                tool_name="macOS Storage Management",
                platform="macOS",
                starting_state_id="state-001",
                categories_supported=("installer", "device_backup"),
                unique_opportunities=("iCloud optimize storage",),
                estimated_reclaim_bytes=800 * MB,
                actual_reclaimed_bytes=None,
                scan_duration_seconds=3.2,
                false_positives=1,
                risk_level="low",
                reversibility="manual_ui",
                observation_source="manual_observation",
            ),
        ]

    def test_tool_comparison_entry_round_trip_and_normalization(self):
        entry = CMP.ToolComparisonEntry(
            tool_name="  BleachBit  ",
            platform=" macOS ",
            starting_state_id=" state-01 ",
            categories_supported=["cache", "cache", " log "],
            unique_opportunities=["browser_vacuum"],
            estimated_reclaim_bytes=500 * MB,
            actual_reclaimed_bytes=450 * MB,
            scan_duration_seconds=2,
            false_positives=2,
            risk_level=" MEDIUM ",
            reversibility=" permanent_delete ",
            observation_source="manual_observation",
        )
        assert entry.tool_name == "BleachBit"
        assert entry.categories_supported == ("cache", "log")
        assert entry.risk_level == "medium"
        assert entry.scan_duration_seconds == 2.0

        as_dict = entry.to_dict()
        restored = CMP.ToolComparisonEntry.from_dict(as_dict)
        assert restored == entry

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"tool_name": "", "platform": "macOS", "starting_state_id": "s1"},
            {"tool_name": "t", "platform": " ", "starting_state_id": "s1"},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "risk_level": "extreme"},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "estimated_reclaim_bytes": -1},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "estimated_reclaim_bytes": True},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "actual_reclaimed_bytes": -5},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "scan_duration_seconds": -0.1},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "scan_duration_seconds": float("nan")},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "false_positives": -1},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "categories_supported": "cache"},
            {"tool_name": "t", "platform": "macOS", "starting_state_id": "s1", "notes": 123},
        ],
    )
    def test_tool_comparison_entry_validation_errors(self, kwargs):
        with pytest.raises(ValueError):
            CMP.ToolComparisonEntry(**kwargs)

    def test_compare_tools_and_format_table(self):
        entries = self._sample_entries()
        # Mix ToolComparisonEntry and dict input
        report = CMP.compare_tools([entries[0], entries[1].to_dict()])

        assert report["read_only_only"] is True
        assert report["tool_count"] == 2
        assert report["equivalent_starting_states"] is True
        assert report["starting_state_ids"] == ["state-001"]
        assert report["fastest_scan_tool"] == "file_cleanup"
        assert report["lowest_false_positives_tool"] == "file_cleanup"
        assert report["unique_categories_by_tool"]["file_cleanup"] == [
            "orphaned_cache",
            "vendor_managed_cache",
        ]
        assert report["unique_categories_by_tool"]["macOS Storage Management"] == [
            "device_backup",
        ]
        assert report["tools"][0]["estimation_accuracy_ratio"] == pytest.approx(1000 / 1200, rel=1e-3)
        assert report["tools"][1]["estimation_accuracy_ratio"] is None

        table = CMP.format_comparison_table(report)
        assert "CLEANUP TOOL COMPARISON (READ-ONLY MANUAL OBSERVATIONS)" in table
        assert "Starting Machine State: state-001 (equivalent across entries)" in table
        assert "file_cleanup" in table
        assert "macOS Storage Managemen" in table  # truncated to 23 chars
        assert "UNIQUE OPPORTUNITIES:" in table
        assert "npm cache verify" in table

    def test_compare_tools_warns_on_different_starting_states_and_handles_empty(self):
        e1 = CMP.ToolComparisonEntry(tool_name="A", platform="macOS", starting_state_id="state-A")
        e2 = CMP.ToolComparisonEntry(tool_name="B", platform="macOS", starting_state_id="state-B")
        report = CMP.compare_tools([e1, e2])
        assert report["equivalent_starting_states"] is False
        table = CMP.format_comparison_table(report)
        assert "WARNING: Entries come from DIFFERENT starting machine states: state-A, state-B" in table

        empty_report = CMP.compare_tools([])
        assert empty_report["tool_count"] == 0
        assert "No tool comparison entries provided." in CMP.format_comparison_table(empty_report)

    def test_refusal_guards_raise_automated_tool_execution_error(self):
        entries = self._sample_entries()

        with pytest.raises(CMP.AutomatedToolExecutionError):
            CMP.compare_tools(entries, execute_external_tools=True)

        with pytest.raises(CMP.AutomatedToolExecutionError):
            CMP.refuse_automated_cleaner_execution("BleachBit")

        with pytest.raises(CMP.AutomatedToolExecutionError):
            CMP.ToolComparisonEntry.from_dict({
                "tool_name": "BleachBit",
                "platform": "macOS",
                "starting_state_id": "s1",
                "auto_execute": True,
            })

        with pytest.raises(CMP.AutomatedToolExecutionError):
            CMP.ToolComparisonEntry.from_dict({
                "tool_name": "BleachBit",
                "platform": "macOS",
                "starting_state_id": "s1",
                "execute_command": ["bleachbit", "--clean"],
            })

        for bad_source in ("automated_execution", "subprocess_capture", "live_run", ""):
            with pytest.raises(CMP.AutomatedToolExecutionError):
                CMP.ToolComparisonEntry(
                    tool_name="BleachBit",
                    platform="macOS",
                    starting_state_id="s1",
                    observation_source=bad_source,
                )
