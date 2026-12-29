"""Cross-platform integration tests for Step 2 modules."""

from __future__ import annotations

import os
import pytest

import Actions.executor as executor_mod
from Actions.executor import execute_action
from Actions.lock import file_lock
from Actions.models import ProposedAction
from Analysis.security import analyze_os_security_posture
import main as main_mod
import models.snapshot as snapshot_mod
from models.snapshot import build_snapshot


# ---------------------------------------------------------------------------
# 1. Actions/lock.py
# ---------------------------------------------------------------------------


class TestCrossPlatformFileLock:
    def test_file_lock_contention_and_reacquisition(self, tmp_path):
        lock_file = str(tmp_path / "action.lock")

        with file_lock(lock_file, timeout=0.0):
            # Contended acquisition with timeout=0.0 must raise BlockingIOError
            with pytest.raises(BlockingIOError):
                with file_lock(lock_file, timeout=0.0):
                    pass

        # After release, re-acquisition must succeed cleanly
        with file_lock(lock_file, timeout=0.0) as acquired_path:
            assert acquired_path == lock_file

    def test_file_lock_rejects_symlink(self, tmp_path):
        real_target = tmp_path / "real.lock"
        real_target.write_text("", encoding="utf-8")
        symlink_lock = tmp_path / "link.lock"
        os.symlink(str(real_target), str(symlink_lock))

        with pytest.raises(ValueError, match="symbolic link"):
            with file_lock(str(symlink_lock), timeout=0.0):
                pass


# ---------------------------------------------------------------------------
# 2. Actions/executor.py Windows read-only guard
# ---------------------------------------------------------------------------


class TestExecutorWindowsReadOnlyGuard:
    def test_windows_execute_refuses_mutation_but_allows_dry_run(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        downloads = home / "Downloads"
        downloads.mkdir(parents=True)
        target_file = downloads / "old_installer.dmg"
        target_file.write_bytes(b"installer-bytes")

        action = ProposedAction(
            id="act-win-test-1",
            action_type="move_to_trash",
            target=str(target_file),
            description="Test cleanup action",
            risk="low",
            reversible=True,
            requires_admin=False,
            source_recommendation_id="rec-win-test-1",
        )

        monkeypatch.setattr(executor_mod.sys, "platform", "win32")

        # Real execution (dry_run=False) must refuse without mutating the file
        real_result = execute_action(
            action,
            dry_run=False,
            home_dir=str(home),
            live_process_check=False,
        )
        assert real_result.success is False
        assert real_result.dry_run is False
        assert "Windows cleanup execution is not enabled yet" in (real_result.error or "")
        assert target_file.exists()

        # Dry-run preview (dry_run=True) must still succeed
        dry_result = execute_action(
            action,
            dry_run=True,
            home_dir=str(home),
            live_process_check=False,
        )
        assert dry_result.success is True
        assert dry_result.dry_run is True
        assert target_file.exists()


# ---------------------------------------------------------------------------
# 3. models/snapshot.py Windows unified snapshot & unsupported platforms
# ---------------------------------------------------------------------------


class _FakeWindowsCollector:
    platform_name = "windows"

    def get_system_stats(self, **kwargs):
        return {
            "cpu_percent": 18.5,
            "cpu_sampling": {"current_percent": 18.5, "sample_count": 2},
            "memory": {"total_gb": 16.0, "used_gb": 8.0, "used_percent": 50.0, "pressure_level": "normal"},
            "disk": {"total_gb": 500.0, "used_gb": 200.0, "free_gb": 300.0, "used_percent": 40.0},
            "disk_io": {"available": False, "kb_per_transfer": None, "tps": None, "mb_per_sec": None},
            "uptime": {"uptime_seconds": 3600, "uptime_human": "0 days, 1 hours, 0 minutes"},
            "hardware": {"model": "Surface", "cpu_brand": "Intel i7", "logical_cores": 8, "architecture": "AMD64"},
            "os_info": {"os_name": "Microsoft Windows 11 Pro", "os_version": "10.0.22631", "os_build": "22631"},
            "battery": {"battery_present": True, "battery_percent": 90, "power_source": "AC Power", "charging_state": "charging"},
            "thermal": {"cpu_speed_limit": None, "thermal_throttling": None},
            "security_posture": {
                "defender_enabled": True,
                "defender_realtime": True,
                "windows_firewall": "enabled",
                "bitlocker": "on",
                "uac_enabled": True,
            },
        }

    def get_processes(self, **kwargs):
        return [
            {
                "pid": 1234,
                "ppid": 4,
                "name": "Code.exe",
                "cpu": 10.0,
                "mem": 5.0,
                "command": r"C:\Program Files\Microsoft VS Code\Code.exe",
            }
        ]

    def get_startup_items(self, **kwargs):
        return [
            {
                "label": "VSCodeHelper",
                "source": "registry_run",
                "type": "user_run",
                "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "command": r"C:\Program Files\Microsoft VS Code\Code.exe",
                "executable": r"C:\Program Files\Microsoft VS Code\Code.exe",
                "binary_exists": True,
                "run_at_load": True,
                "disabled": False,
            }
        ]

    def get_installed_software(self, **kwargs):
        return [
            {
                "name": "Microsoft VS Code",
                "version": "1.95.0",
                "path": r"C:\Program Files\Microsoft VS Code",
                "app_size_bytes": 400 * 1024 * 1024,
                "total_size_mb": 400.0,
                "architecture": "x64",
                "developer": "Microsoft Corporation",
                "type": "user_app",
                "associated_paths": [],
            }
        ]

    def get_file_cleanup_snapshot(self, **kwargs):
        return {
            "summary": {"safe_cleanable_mb": 10.0, "total_caches_mb": 20.0},
            "caches": [],
            "downloads": {"total_bytes": 0, "total_size_mb": 0.0, "installers": [], "archives": [], "old_files": []},
            "developer_caches": [],
            "logs": [],
            "trash": {"available": True, "item_count": 0, "size_bytes": 0, "size_mb": 0.0},
            "large_files": [],
        }

    def get_services(self, **kwargs):
        return {
            "available": True,
            "total_services": 1,
            "running_services": 1,
            "auto_start_services": 1,
            "non_windows_auto_start_count": 0,
            "non_windows_auto_start_services": [],
            "orphaned_auto_start_services": [],
            "services": [],
        }

    def get_defender_detections(self, **kwargs):
        return [{"threat_name": "PUA:Win32/Sample", "action_status": "quarantine_succeeded"}]

    def get_event_log_summary(self, **kwargs):
        return {
            "hours": 24,
            "available": True,
            "total_events": 1,
            "critical_count": 0,
            "error_count": 1,
            "by_log": {"System": 1, "Application": 0},
            "events": [],
        }


class TestWindowsSnapshotIntegration:
    def test_build_snapshot_windows_with_mocked_collector(self, monkeypatch):
        monkeypatch.setattr(
            snapshot_mod,
            "get_platform_collector",
            lambda name: _FakeWindowsCollector(),
        )

        snap = build_snapshot(platform_name="windows", max_workers=1)
        assert snap["platform"] == "windows"
        assert snap["services"]["available"] is True
        assert len(snap["defender_detections"]) == 1
        assert snap["event_logs"]["error_count"] == 1
        assert isinstance(snap["application_inventory"], list)
        assert len(snap["application_inventory"]) >= 1
        # Startup entry should match the running Code.exe PID 1234
        assert snap["startup_entries"][0]["matching_pids"] == [1234]

    @pytest.mark.parametrize("bad_platform", ["", "linux"])
    def test_build_snapshot_unsupported_platform_raises(self, bad_platform):
        with pytest.raises(NotImplementedError):
            build_snapshot(platform_name=bad_platform)


# ---------------------------------------------------------------------------
# 4. Analysis/security.py Windows posture & detections
# ---------------------------------------------------------------------------


class TestWindowsSecurityAnalysis:
    def test_windows_posture_findings_and_defender_detections(self):
        unhealthy_snapshot = {
            "system": {
                "security_posture": {
                    "defender_enabled": True,
                    "defender_realtime": False,
                    "defender_signature_age_days": 14,
                    "windows_firewall": "disabled",
                    "bitlocker": "off",
                    "uac_enabled": False,
                }
            },
            "defender_detections": [
                {"threat_name": "Trojan:Win32/TestA", "action_status": "quarantine_failed"},
                {"threat_name": "Adware:Win32/TestB", "action_status": "remove_succeeded"},
            ],
        }

        findings = analyze_os_security_posture(unhealthy_snapshot)
        ids = {f["id"] for f in findings}
        assert ids == {
            "sec-defender-disabled",
            "sec-defender-signatures-stale",
            "sec-windows-firewall-disabled",
            "sec-bitlocker-off",
            "sec-uac-disabled",
            "sec-defender-detections",
        }

        det_finding = next(f for f in findings if f["id"] == "sec-defender-detections")
        assert det_finding["action"] == "review_defender_detections"
        assert "Trojan:Win32/TestA" in det_finding["reason"]

    def test_windows_firewall_partial_finding(self):
        partial_snapshot = {
            "system": {
                "security_posture": {
                    "defender_enabled": True,
                    "defender_realtime": True,
                    "defender_signature_age_days": 1,
                    "windows_firewall": "partial",
                    "bitlocker": "on",
                    "uac_enabled": True,
                }
            },
            "defender_detections": [],
        }
        findings = analyze_os_security_posture(partial_snapshot)
        assert [f["id"] for f in findings] == ["sec-windows-firewall-partial"]
        assert findings[0]["severity"] == "medium"

    def test_healthy_windows_posture_returns_empty(self):
        healthy_snapshot = {
            "system": {
                "security_posture": {
                    "defender_enabled": True,
                    "defender_realtime": True,
                    "defender_signature_age_days": 0,
                    "windows_firewall": "enabled",
                    "bitlocker": "on",
                    "uac_enabled": True,
                }
            },
            "defender_detections": [],
        }
        assert analyze_os_security_posture(healthy_snapshot) == []


# ---------------------------------------------------------------------------
# 5. main.py render_report Section 1 Windows Security posture rendering
# ---------------------------------------------------------------------------


class TestRenderReportWindowsSecurityPosture:
    def test_render_report_displays_windows_security_and_omits_nones(self, capsys):
        snapshot = {
            "platform": "windows",
            "system": {
                "cpu_percent": 15.0,
                "memory": {"used_gb": 8.0, "total_gb": 16.0, "used_percent": 50.0},
                "disk": {"used_gb": 100.0, "free_gb": 400.0, "used_percent": 20.0},
                "uptime": {"uptime_human": "1 days, 2 hours, 0 minutes"},
                "os_info": {"os_name": "Microsoft Windows 11 Pro", "os_version": "10.0.22631", "os_build": "22631"},
                "hardware": {"cpu_brand": "AMD Ryzen 7", "logical_cores": 16, "architecture": "AMD64"},
                "security_posture": {
                    "defender_realtime": True,
                    "windows_firewall": "enabled",
                    "bitlocker": None,  # Must be omitted
                    "uac_enabled": False,
                },
            },
            "application_inventory": [],
            "startup_entries": [],
            "files": {"summary": {}},
        }

        main_mod.render_report(
            snapshot=snapshot,
            perf_findings=[],
            cleanup_findings=[],
            sec_findings=[],
            intelligence={"actionable": [], "review": [], "informational": [], "blocked": []},
        )
        out = capsys.readouterr().out

        assert "Security:" in out
        assert "Defender=enabled" in out
        assert "Firewall=enabled" in out
        assert "UAC=disabled" in out
        assert "BitLocker=" not in out
