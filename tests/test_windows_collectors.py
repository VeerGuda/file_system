"""Isolated unit tests for collectors factory and all Windows sub-collectors."""

from __future__ import annotations

import datetime
import os
from collections import namedtuple
import pytest

from collectors import MacOSCollector, PlatformCollector, get_platform_collector
from collectors.windows import WindowsCollector
from collectors.windows._powershell import (
    ensure_list,
    parse_powershell_json,
    parse_wmi_datetime,
)
from collectors.windows.files import (
    get_file_cleanup_snapshot,
    scan_large_files,
)
from collectors.windows.processes import _build_process_snapshot_from_records
from collectors.windows.security import (
    get_defender_detections,
    get_windows_event_log_summary,
    get_windows_security_posture,
    parse_bitlocker_volumes,
    parse_defender_detections,
    parse_defender_status,
    parse_event_log_entries,
    parse_firewall_profiles,
    parse_uac_value,
)
from collectors.windows.services import _parse_windows_services
from collectors.windows.software import (
    get_installed_software,
    parse_uninstall_entries,
)
from collectors.windows.startup import (
    _extract_command_executable,
    _parse_scheduled_tasks,
    get_startup_items,
    get_startup_snapshot,
)
from collectors.windows.system_stats import (
    _parse_battery_cim,
    _parse_cpu_samples,
    _parse_disk_io_counters,
    _parse_hardware_and_os_cim,
    _parse_memory_cim,
    _parse_uptime_from_boot_time,
    get_system_stats,
)


# ---------------------------------------------------------------------------
# 1. Collector factory & Protocol conformance
# ---------------------------------------------------------------------------


class TestPlatformCollectorFactory:
    @pytest.mark.parametrize("name", ["macos", "darwin", "MacOS", "DARWIN"])
    def test_macos_collector_factory(self, name):
        collector = get_platform_collector(name)
        assert isinstance(collector, MacOSCollector)
        assert isinstance(collector, PlatformCollector)
        assert collector.platform_name == "macos"

    @pytest.mark.parametrize("name", ["windows", "win32", "Windows", "WIN32"])
    def test_windows_collector_factory(self, name):
        collector = get_platform_collector(name)
        assert isinstance(collector, WindowsCollector)
        assert isinstance(collector, PlatformCollector)
        assert collector.platform_name == "windows"

    @pytest.mark.parametrize("bad_name", ["linux", "freebsd", "", "   "])
    def test_unsupported_platform_raises_not_implemented(self, bad_name):
        with pytest.raises(NotImplementedError):
            get_platform_collector(bad_name)


# ---------------------------------------------------------------------------
# 2. PowerShell helpers
# ---------------------------------------------------------------------------


class TestPowerShellHelpers:
    def test_parse_powershell_json_bom_dict_list_empty_malformed(self):
        assert parse_powershell_json('\ufeff{"a": 1}') == {"a": 1}
        assert parse_powershell_json('[{"x": 1}, {"x": 2}]') == [{"x": 1}, {"x": 2}]
        assert parse_powershell_json("") is None
        assert parse_powershell_json("   \ufeff  ") is None
        assert parse_powershell_json(None) is None
        assert parse_powershell_json("{not valid json") is None

    def test_ensure_list(self):
        assert ensure_list(None) == []
        assert ensure_list({"a": 1}) == [{"a": 1}]
        assert ensure_list([1, 2]) == [1, 2]

    def test_parse_wmi_datetime_formats(self):
        # /Date(ms)/
        dt_dotnet = parse_wmi_datetime("/Date(1700000000000)/")
        assert dt_dotnet == datetime.datetime(2023, 11, 14, 22, 13, 20, tzinfo=datetime.timezone.utc)

        # DMTF with timezone offset (-300 mins = UTC-5)
        dt_dmtf = parse_wmi_datetime("20260115103000.000000-300")
        assert dt_dmtf == datetime.datetime(2026, 1, 15, 15, 30, 0, tzinfo=datetime.timezone.utc)

        # ISO-8601 Z
        dt_iso = parse_wmi_datetime("2026-02-20T08:15:30Z")
        assert dt_iso == datetime.datetime(2026, 2, 20, 8, 15, 30, tzinfo=datetime.timezone.utc)

        # Invalid inputs
        assert parse_wmi_datetime(None) is None
        assert parse_wmi_datetime("") is None
        assert parse_wmi_datetime("not-a-date") is None


# ---------------------------------------------------------------------------
# 3. Windows system_stats parsers
# ---------------------------------------------------------------------------


class TestWindowsSystemStatsParsers:
    def test_cpu_sustained_vs_transient_spike(self):
        sustained = _parse_cpu_samples([
            {"CookedValue": 72.5},
            {"CookedValue": 81.0},
            {"CookedValue": 65.5},
        ])
        assert sustained["sample_count"] == 3
        assert sustained["sustained_high"] is True
        assert sustained["transient_spike"] is False
        assert sustained["current_percent"] == 65.5

        spike = _parse_cpu_samples([
            {"CookedValue": 12.0},
            {"CookedValue": 88.0},
            {"CookedValue": 15.0},
        ])
        assert spike["sustained_high"] is False
        assert spike["transient_spike"] is True
        assert spike["max_percent"] == 88.0
        assert spike["min_percent"] == 12.0

        empty = _parse_cpu_samples(None)
        assert empty["current_percent"] is None
        assert empty["sample_count"] == 0
        assert empty["sustained_high"] is False
        assert empty["transient_spike"] is False

    def test_memory_pressure_and_pagefile(self):
        total_kb = 16 * 1024 * 1024  # 16 GB in KB

        # Normal pressure
        normal = _parse_memory_cim(
            {"TotalVisibleMemorySize": total_kb, "FreePhysicalMemory": 8 * 1024 * 1024},
            [{"AllocatedBaseSize": 4096, "CurrentUsage": 512}],
        )
        assert normal["total_gb"] == 16.0
        assert normal["used_percent"] == 50.0
        assert normal["pressure_level"] == "normal"
        assert normal["swap_total_mb"] == 4096.0
        assert normal["swap_used_mb"] == 512.0
        assert normal["swap_free_mb"] == 3584.0

        # Warn pressure (>= 85% used and swap_used_mb > 2048)
        warn = _parse_memory_cim(
            {"TotalVisibleMemorySize": total_kb, "FreePhysicalMemory": int(total_kb * 0.10)},
            [{"AllocatedBaseSize": 8192, "CurrentUsage": 3072}],
        )
        assert warn["pressure_level"] == "warn"

        # Critical pressure (< 5% available)
        crit = _parse_memory_cim(
            {"TotalVisibleMemorySize": total_kb, "FreePhysicalMemory": int(total_kb * 0.03)},
            None,
        )
        assert crit["pressure_level"] == "critical"

        # Missing CIM data
        missing = _parse_memory_cim(None, None)
        assert missing["pressure_level"] is None
        assert missing["total_gb"] == 0.0

    def test_disk_io_counters(self):
        valid = _parse_disk_io_counters([
            {"Path": r"\\HOST\PhysicalDisk(_Total)\Disk Transfers/sec", "CookedValue": 100.0},
            {"Path": r"\\HOST\PhysicalDisk(_Total)\Disk Bytes/sec", "CookedValue": 10.0 * 1024 * 1024},
        ])
        assert valid["available"] is True
        assert valid["tps"] == 100.0
        assert valid["mb_per_sec"] == 10.0
        assert valid["kb_per_transfer"] == 102.4

        unavail = _parse_disk_io_counters(None)
        assert unavail["available"] is False
        assert unavail["mb_per_sec"] is None

    def test_uptime_from_boot_time(self):
        now = datetime.datetime(2026, 3, 10, 12, 30, 0, tzinfo=datetime.timezone.utc)
        boot = "2026-03-08T10:00:00Z"  # 2 days, 2 hours, 30 minutes
        up = _parse_uptime_from_boot_time(boot, now=now)
        assert up["days"] == 2
        assert up["hours"] == 2
        assert up["minutes"] == 30
        assert up["uptime_seconds"] == 2 * 86400 + 2 * 3600 + 30 * 60
        assert "2 days" in up["uptime_human"]

        missing = _parse_uptime_from_boot_time(None, now=now)
        assert missing["uptime_seconds"] is None
        assert missing["uptime_human"] is None

    def test_hardware_and_os_cim(self):
        hw, os_info = _parse_hardware_and_os_cim(
            {"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.22631", "BuildNumber": "22631"},
            {"Model": "ThinkPad X1 Carbon", "NumberOfLogicalProcessors": 16},
            [{"Name": "Intel Core Ultra 7", "NumberOfCores": 12, "NumberOfLogicalProcessors": 16}],
            architecture="AMD64",
        )
        assert hw["model"] == "ThinkPad X1 Carbon"
        assert hw["cpu_brand"] == "Intel Core Ultra 7"
        assert hw["physical_cores"] == 12
        assert hw["logical_cores"] == 16
        assert hw["architecture"] == "AMD64"
        assert os_info["os_name"] == "Microsoft Windows 11 Pro"
        assert os_info["os_version"] == "10.0.22631"
        assert os_info["os_build"] == "22631"

    def test_battery_laptop_vs_desktop(self):
        laptop = _parse_battery_cim(
            [{"BatteryStatus": 1, "EstimatedChargeRemaining": 74}],
            query_succeeded=True,
        )
        assert laptop["battery_present"] is True
        assert laptop["battery_percent"] == 74
        assert laptop["power_source"] == "Battery Power"
        assert laptop["charging_state"] == "discharging"

        desktop = _parse_battery_cim([], query_succeeded=True)
        assert desktop["battery_present"] is False
        assert desktop["battery_percent"] is None
        assert desktop["power_source"] == "AC Power"

        failed = _parse_battery_cim(None, query_succeeded=False)
        assert failed["battery_present"] is None
        assert failed["power_source"] is None

    def test_thermal_always_none_never_fabricated(self, monkeypatch):
        import collectors.windows.system_stats as win_stats

        DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])
        monkeypatch.setattr(win_stats, "run_powershell_json", lambda *a, **kw: None)
        monkeypatch.setattr(win_stats, "_collect_security_posture", lambda: {})
        monkeypatch.setattr(win_stats.shutil, "disk_usage", lambda _d: DiskUsage(1000, 400, 600))

        snap = get_system_stats(cpu_samples=1, include_io=False)
        assert snap["thermal"] == {
            "cpu_speed_limit": None,
            "thermal_throttling": None,
        }


# ---------------------------------------------------------------------------
# 4. Windows processes parser
# ---------------------------------------------------------------------------


class TestWindowsProcessesParser:
    def test_build_process_snapshot_cycle_guard_grouping_and_top(self):
        total_mem = 16 * (1024 ** 3)  # 16 GiB
        records = [
            # PID 0 self-parent (System Idle Process)
            {
                "ProcessId": 0,
                "ParentProcessId": 0,
                "Name": "System Idle Process",
                "ExecutablePath": None,
                "WorkingSet64": 8192,
                "CPU": 0.0,
            },
            {
                "ProcessId": 4,
                "ParentProcessId": 0,
                "Name": "System",
                "ExecutablePath": None,
                "WorkingSet64": 100 * 1024 * 1024,
                "CPU": 12.5,
            },
            # Two Chrome processes to test grouping
            {
                "ProcessId": 100,
                "ParentProcessId": 4,
                "Name": "chrome.exe",
                "ExecutablePath": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "WorkingSet64": 1 * (1024 ** 3),
                "CPU": 45.2,
            },
            {
                "ProcessId": 101,
                "ParentProcessId": 100,
                "Name": "chrome.exe",
                "ExecutablePath": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "WorkingSet64": 2 * (1024 ** 3),
                "CPU": 30.8,
            },
            # Mutual parent cycle (should never infinite-loop)
            {
                "ProcessId": 500,
                "ParentProcessId": 501,
                "Name": "cycleA.exe",
                "ExecutablePath": r"C:\Tools\cycleA.exe",
                "WorkingSet64": 10 * 1024 * 1024,
                "CPU": 1.0,
            },
            {
                "ProcessId": 501,
                "ParentProcessId": 500,
                "Name": "cycleB.exe",
                "ExecutablePath": r"C:\Tools\cycleB.exe",
                "WorkingSet64": 10 * 1024 * 1024,
                "CPU": 2.0,
            },
        ]

        snap = _build_process_snapshot_from_records(records, total_mem_bytes=total_mem, top_n=2)
        assert snap["total_processes"] == 6

        # Top CPU & top memory
        assert snap["top_cpu"][0]["pid"] == 100
        assert snap["top_cpu"][1]["pid"] == 101
        assert snap["top_memory"][0]["pid"] == 101
        assert snap["top_memory"][0]["mem"] == 12.5  # 2 GiB / 16 GiB

        # App grouping
        apps_by_name = {a["name"].lower(): a for a in snap["applications"]}
        assert "chrome" in apps_by_name
        assert apps_by_name["chrome"]["count"] == 2
        assert apps_by_name["chrome"]["cpu"] == 76.0
        assert apps_by_name["chrome"]["type"] == "user_app"
        assert apps_by_name["system"]["type"] == "system"

        # Tree contains PID 0 root with child PID 4 -> PID 100 -> PID 101
        root_pids = {n["pid"] for n in snap["process_tree"]}
        assert 0 in root_pids
        node_0 = next(n for n in snap["process_tree"] if n["pid"] == 0)
        child_pids_of_0 = {c["pid"] for c in node_0["children"]}
        assert 4 in child_pids_of_0
        assert 0 not in child_pids_of_0  # self-parent cycle guarded


# ---------------------------------------------------------------------------
# 5. Windows startup collector
# ---------------------------------------------------------------------------


class TestWindowsStartupCollector:
    def test_extract_command_executable(self):
        env = {"ProgramFiles": r"C:\Program Files", "LOCALAPPDATA": r"C:\Users\Alice\AppData\Local"}

        # Quoted path with spaces and args
        assert (
            _extract_command_executable(r'"C:\Program Files\My App\app.exe" --minimized', env=env)
            == r"C:\Program Files\My App\app.exe"
        )
        # Unquoted path with spaces and args
        assert (
            _extract_command_executable(r"C:\Program Files\Vendor Tool\helper.exe /tray", env=env)
            == r"C:\Program Files\Vendor Tool\helper.exe"
        )
        # %VAR% expansion
        assert (
            _extract_command_executable(r'"%LOCALAPPDATA%\Discord\Update.exe" --processStart', env=env)
            == r"C:\Users\Alice\AppData\Local\Discord\Update.exe"
        )
        # Null-byte rejection & empty
        assert _extract_command_executable("C:\\app.exe\x00--evil", env=env) is None
        assert _extract_command_executable("   ", env=env) is None
        assert _extract_command_executable(None, env=env) is None

    def test_registry_folder_and_scheduled_tasks(self, tmp_path):
        # Set up fake Startup folder with a real file and desktop.ini (which must be skipped)
        startup_folder = tmp_path / "Startup"
        startup_folder.mkdir()
        (startup_folder / "desktop.ini").write_text("[.ShellClassInfo]\n", encoding="utf-8")
        shortcut = startup_folder / "Slack.lnk"
        shortcut.write_text("shortcut", encoding="utf-8")

        def fake_reg_reader(hive, subkey):
            if hive == "HKCU" and subkey == r"Software\Microsoft\Windows\CurrentVersion\Run":
                return [
                    ("OneDrive", r'"C:\Users\Alice\AppData\Local\OneDrive.exe" /background'),
                    ("GhostApp", r"C:\Missing\ghost.exe --silent"),
                ]
            if hive == "HKLM" and subkey == r"Software\Microsoft\Windows\CurrentVersion\RunOnce":
                return [("SetupCleanup", r"C:\Tools\cleanup.cmd")]
            return []

        existing_paths = {
            r"C:\Users\Alice\AppData\Local\OneDrive.exe",
            str(shortcut),
            r"C:\Tools\backup.exe",
        }

        raw_tasks = [
            {
                "TaskName": "DailyBackup",
                "TaskPath": "\\Custom\\",
                "State": "Ready",
                "Execute": r"C:\Tools\backup.exe",
                "Arguments": "--quiet",
            },
            # Should be skipped: \Microsoft\ path
            {
                "TaskName": "WinTask",
                "TaskPath": "\\Microsoft\\Windows\\",
                "State": "Ready",
                "Execute": r"C:\Windows\System32\schtasks.exe",
                "Arguments": "",
            },
            # Should be skipped: Disabled
            {
                "TaskName": "DisabledTask",
                "TaskPath": "\\",
                "State": "Disabled",
                "Execute": r"C:\Tools\disabled.exe",
                "Arguments": "",
            },
        ]

        snap = get_startup_snapshot(
            registry_reader=fake_reg_reader,
            startup_dirs=[("user_startup_folder", str(startup_folder))],
            scheduled_tasks=raw_tasks,
            fetch_scheduled_tasks=False,
            path_exists=lambda p: p in existing_paths,
        )

        items = snap["items"]
        labels = {i["label"] for i in items}
        assert labels == {"OneDrive", "GhostApp", "SetupCleanup", "Slack.lnk", "DailyBackup"}
        assert "desktop.ini" not in labels
        assert "WinTask" not in labels
        assert "DisabledTask" not in labels

        by_label = {i["label"]: i for i in items}
        assert by_label["OneDrive"]["binary_exists"] is True
        assert by_label["GhostApp"]["binary_exists"] is False
        assert by_label["SetupCleanup"]["source"] == "registry_run_once"
        assert by_label["Slack.lnk"]["source"] == "startup_folder"
        assert by_label["DailyBackup"]["source"] == "scheduled_task"
        assert snap["summary"]["orphaned"] == 2  # GhostApp + SetupCleanup


# ---------------------------------------------------------------------------
# 6. Windows services parser
# ---------------------------------------------------------------------------


class TestWindowsServicesParser:
    def test_parse_windows_services(self):
        raw = [
            {
                "Name": "wuauserv",
                "DisplayName": "Windows Update",
                "State": "Running",
                "StartMode": "Auto",
                "PathName": r"C:\Windows\System32\svchost.exe -k netsvcs",
                "StartName": "LocalSystem",
            },
            {
                "Name": "VendorAgent",
                "DisplayName": "Vendor Monitoring Agent",
                "State": "Running",
                "StartMode": "Auto",
                "PathName": r'"C:\Program Files\Vendor\agent.exe" --service',
                "StartName": "LocalSystem",
            },
            {
                "Name": "OrphanSvc",
                "DisplayName": "Deleted Tool Service",
                "State": "Stopped",
                "StartMode": "Automatic",
                "PathName": r"C:\OldTool\svc.exe",
                "StartName": "LocalSystem",
            },
            {
                "Name": "ManualSvc",
                "DisplayName": "Manual Service",
                "State": "Stopped",
                "StartMode": "Manual",
                "PathName": r"C:\Tools\manual.exe",
                "StartName": "LocalSystem",
            },
        ]

        existing = {r"C:\Program Files\Vendor\agent.exe"}
        res = _parse_windows_services(raw, available=True, path_exists=lambda p: p in existing)

        assert res["available"] is True
        assert res["total_services"] == 4
        assert res["running_services"] == 2
        assert res["auto_start_services"] == 3
        assert res["non_windows_auto_start_count"] == 2
        assert [s["name"] for s in res["orphaned_auto_start_services"]] == ["OrphanSvc"]

        unavail = _parse_windows_services([], available=False)
        assert unavail["available"] is False
        assert unavail["total_services"] == 0


# ---------------------------------------------------------------------------
# 7. Windows installed software parser
# ---------------------------------------------------------------------------


class TestWindowsSoftwareCollector:
    def test_parse_uninstall_entries_filtering_dedup_size_and_date(self):
        raw_entries = [
            # Filtered: SystemComponent=1
            {
                "hive": "HKLM",
                "subkey": "{SYS-1}",
                "values": {
                    "DisplayName": "Windows Runtime Component",
                    "SystemComponent": 1,
                },
            },
            # Filtered: empty DisplayName
            {
                "hive": "HKLM",
                "subkey": "{EMPTY}",
                "values": {"DisplayName": "   ", "DisplayVersion": "1.0"},
            },
            # Duplicate 1 (less rich)
            {
                "hive": "HKCU",
                "subkey": "VSCodeUser",
                "values": {
                    "DisplayName": "Visual Studio Code",
                    "DisplayVersion": "1.95.0",
                },
            },
            # Duplicate 2 (richer: has EstimatedSize, InstallLocation, Publisher, InstallDate)
            {
                "hive": "HKLM",
                "subkey": "VSCodeMachine",
                "is_wow64": False,
                "values": {
                    "DisplayName": "Visual Studio Code",
                    "DisplayVersion": "1.95.0",
                    "Publisher": "Microsoft Corporation",
                    "InstallLocation": r"C:\Program Files\Microsoft VS Code",
                    "EstimatedSize": 409600,  # 400 MB in KB
                    "InstallDate": "20260214",
                    "UninstallString": r'"C:\Program Files\Microsoft VS Code\unins000.exe"',
                },
            },
            # 32-bit WOW64 entry
            {
                "hive": "HKLM",
                "subkey": "LegacyTool",
                "is_wow64": True,
                "values": {
                    "DisplayName": "Alpha Tool",
                    "DisplayVersion": "2.1",
                    "EstimatedSize": 2048,  # 2 MB
                    "InstallDate": "20251201",
                },
            },
        ]

        apps = get_installed_software(raw_entries=raw_entries)
        assert len(apps) == 2
        assert [a["name"] for a in apps] == ["Alpha Tool", "Visual Studio Code"]

        alpha, vscode = apps[0], apps[1]
        assert alpha["architecture"] == "x86"
        assert alpha["size_mb"] == 2.0
        assert alpha["install_date"] == "2025-12-01"

        assert vscode["size_mb"] == 400.0
        assert vscode["app_size_mb"] == 400.0
        assert vscode["install_date"] == "2026-02-14"
        assert vscode["publisher"] == "Microsoft Corporation"
        assert vscode["architecture"] == "x64"


# ---------------------------------------------------------------------------
# 8. Windows files collector (tmp_path + symlink skipping)
# ---------------------------------------------------------------------------


class TestWindowsFilesCollector:
    def test_get_file_cleanup_snapshot_against_tmp_path_and_symlink_skipping(self, tmp_path):
        home = tmp_path / "Alice"
        local_appdata = home / "AppData" / "Local"
        appdata = home / "AppData" / "Roaming"
        temp_dir = local_appdata / "Temp"
        downloads = home / "Downloads"
        pip_cache = local_appdata / "pip" / "Cache"
        crash_dumps = local_appdata / "CrashDumps"
        app_cache = local_appdata / "AcmeApp" / "Cache"
        outside_secret = tmp_path / "outside_secret"

        for d in (temp_dir, downloads, pip_cache, crash_dumps, app_cache, outside_secret):
            d.mkdir(parents=True, exist_ok=True)

        # Populate files
        (temp_dir / "scratch.tmp").write_bytes(b"x" * (2 * 1024 * 1024))  # 2 MB
        (temp_dir / "installer.log").write_bytes(b"L" * (1 * 1024 * 1024))  # 1 MB log
        (app_cache / "blob.bin").write_bytes(b"c" * (1 * 1024 * 1024))  # 1 MB cache
        (pip_cache / "wheel.whl").write_bytes(b"p" * (3 * 1024 * 1024))  # 3 MB dev cache
        (crash_dumps / "app.dmp").write_bytes(b"d" * (2 * 1024 * 1024))  # 2 MB crash dump
        (downloads / "setup.exe").write_bytes(b"e" * (4 * 1024 * 1024))  # 4 MB installer
        (downloads / "driver.msi").write_bytes(b"m" * (2 * 1024 * 1024))  # 2 MB installer

        # Symlink pointing outside to a huge file -> MUST be strictly skipped
        secret_file = outside_secret / "huge_secret.bin"
        secret_file.write_bytes(b"S" * (10 * 1024 * 1024))  # 10 MB
        os.symlink(str(secret_file), str(temp_dir / "evil_link.tmp"))
        os.symlink(str(secret_file), str(downloads / "evil_installer.exe"))
        os.symlink(str(outside_secret), str(local_appdata / "LinkedApp" if False else app_cache / "linked_dir"))

        env = {
            "USERPROFILE": str(home),
            "LOCALAPPDATA": str(local_appdata),
            "APPDATA": str(appdata),
            "TEMP": str(temp_dir),
        }

        def fake_ps_runner(_script, _timeout):
            return {"available": True, "item_count": 3, "size_bytes": 5 * 1024 * 1024}

        snap = get_file_cleanup_snapshot(env=env, home_dir=str(home), ps_runner=fake_ps_runner)

        # Caches: Temp (2+1=3 MB) + AcmeApp/Cache (1 MB) + pip/Cache (3 MB) = 7 MB
        # (strictly excluding the 10 MB symlinks)
        assert snap["summary"]["total_caches_mb"] == 7.0

        # Downloads installers: setup.exe + driver.msi (evil_installer.exe symlink skipped)
        installer_names = {i["name"] for i in snap["downloads"]["installers"]}
        assert installer_names == {"setup.exe", "driver.msi"}

        # Developer caches: pip Cache (3 MB)
        assert snap["summary"]["dev_caches_mb"] == 3.0
        assert snap["developer_caches"][0]["name"] == "pip Cache"

        # Logs: CrashDumps/app.dmp (2 MB) + Temp/installer.log (1 MB) = 3 MB
        assert snap["summary"]["logs_mb"] == 3.0

        # Trash from mocked ps_runner
        assert snap["trash"]["available"] is True
        assert snap["trash"]["item_count"] == 3
        assert snap["summary"]["trash_mb"] == 5.0

        # Large files with low threshold (3 MB) should find setup.exe (4 MB) and skip 10 MB symlinks
        large = scan_large_files(min_mb=3.0, env=env, home_dir=str(home))
        assert [f["name"] for f in large] == ["setup.exe"]


# ---------------------------------------------------------------------------
# 9. Windows security parsers
# ---------------------------------------------------------------------------


class TestWindowsSecurityParsers:
    def test_parse_defender_status(self):
        parsed = parse_defender_status({
            "AntivirusEnabled": True,
            "RealTimeProtectionEnabled": True,
            "BehaviorMonitorEnabled": False,
            "AntivirusSignatureAge": 2,
        })
        assert parsed == {
            "defender_enabled": True,
            "defender_realtime": True,
            "defender_behavior_monitor": False,
            "defender_signature_age_days": 2,
        }

        empty = parse_defender_status(None)
        assert all(v is None for v in empty.values())

    def test_parse_firewall_profiles(self):
        assert parse_firewall_profiles([
            {"Name": "Domain", "Enabled": True},
            {"Name": "Private", "Enabled": True},
            {"Name": "Public", "Enabled": True},
        ]) == "enabled"

        assert parse_firewall_profiles([
            {"Name": "Domain", "Enabled": False},
            {"Name": "Private", "Enabled": False},
        ]) == "disabled"

        assert parse_firewall_profiles([
            {"Name": "Domain", "Enabled": True},
            {"Name": "Public", "Enabled": False},
        ]) == "partial"

        assert parse_firewall_profiles(None) is None

    def test_parse_bitlocker_volumes(self):
        assert parse_bitlocker_volumes([
            {"MountPoint": "D:", "ProtectionStatus": 0},
            {"MountPoint": "C:", "ProtectionStatus": 1},
        ]) == "on"

        assert parse_bitlocker_volumes(
            {"MountPoint": "C:", "ProtectionStatus": "Off"}
        ) == "off"

        assert parse_bitlocker_volumes(None) is None

    def test_parse_uac_value(self):
        assert parse_uac_value(1) is True
        assert parse_uac_value(0) is False
        assert parse_uac_value({"EnableLUA": 1}) is True
        assert parse_uac_value(None) is None

    def test_parse_defender_detections(self):
        detections = parse_defender_detections([
            {
                "ThreatID": 2147735503,
                "ThreatName": "Trojan:Win32/Example",
                "ProcessName": r"C:\Users\Alice\Downloads\bad.exe",
                "Resources": [r"file:_C:\Users\Alice\Downloads\bad.exe"],
                "InitialDetectionTime": "/Date(1700000000000)/",
                "CleaningActionID": 2,
                "ActionSuccess": True,
            }
        ])
        assert len(detections) == 1
        d = detections[0]
        assert d["threat_name"] == "Trojan:Win32/Example"
        assert d["action_status"] == "quarantine_succeeded"
        assert d["detection_time"] == "2023-11-14T22:13:20+00:00"
        assert len(d["resources"]) == 1

        assert parse_defender_detections(None) == []

    def test_parse_event_log_entries(self):
        summary = parse_event_log_entries(
            [
                {
                    "LogName": "System",
                    "Level": 1,
                    "LevelDisplayName": "Critical",
                    "Id": 41,
                    "ProviderName": "Microsoft-Windows-Kernel-Power",
                    "TimeCreated": "2026-03-01T10:00:00Z",
                    "Message": "The system has rebooted without cleanly shutting down.",
                },
                {
                    "LogName": "Application",
                    "Level": 2,
                    "LevelDisplayName": "Error",
                    "Id": 1000,
                    "ProviderName": "Application Error",
                    "TimeCreated": "2026-03-01T11:00:00Z",
                    "Message": "Faulting application name: app.exe",
                },
            ],
            hours=24,
            max_events=20,
        )
        assert summary["available"] is True
        assert summary["total_events"] == 2
        assert summary["critical_count"] == 1
        assert summary["error_count"] == 1
        assert summary["by_log"]["System"] == 1
        assert summary["by_log"]["Application"] == 1

        failed = parse_event_log_entries(None, hours=24, max_events=20)
        assert failed["available"] is False
        assert failed["total_events"] == 0

    def test_security_collectors_graceful_none_on_failure(self):
        posture = get_windows_security_posture(
            ps_runner=lambda _s, _t: None,
            uac_reader=lambda: None,
        )
        assert posture["defender_enabled"] is None
        assert posture["defender_realtime"] is None
        assert posture["windows_firewall"] is None
        assert posture["bitlocker"] is None
        assert posture["uac_enabled"] is None

        assert get_defender_detections(ps_runner=lambda _s, _t: None) == []
        ev = get_windows_event_log_summary(ps_runner=lambda _s, _t: None)
        assert ev["available"] is False
        assert ev["events"] == []
