"""
Unit tests for extended macOS telemetry collectors in System_Inspector/system_stats.py.
All subprocess/OS calls are mocked; no real system commands are executed.
"""

import subprocess
from types import SimpleNamespace

import pytest

from System_Inspector import system_stats as SS


def _cp(stdout="", stderr="", returncode=0, args=None):
    return subprocess.CompletedProcess(
        args=args or ["cmd"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


# ---------------------------------------------------------------------------
# cpu_usage_samples
# ---------------------------------------------------------------------------


def test_cpu_usage_samples_sustained_high_load(monkeypatch):
    top_out = "\n".join([
        "Processes: 400 total, 3 running, 397 sleeping",
        "CPU usage: 65.0% user, 15.0% sys, 20.0% idle",
        "CPU usage: 70.0% user, 15.0% sys, 15.0% idle",
        "CPU usage: 60.0% user, 20.0% sys, 20.0% idle",
    ])
    monkeypatch.setattr(SS.subprocess, "run", lambda *a, **k: _cp(stdout=top_out))

    res = SS.cpu_usage_samples(samples=3, interval=0.5)
    assert res["samples"] == [80.0, 85.0, 80.0]
    assert res["sample_count"] == 3
    assert res["current_percent"] == 80.0
    assert res["min_percent"] == 80.0
    assert res["max_percent"] == 85.0
    assert res["avg_percent"] == 81.67
    assert res["sustained_high"] is True
    assert res["transient_spike"] is False


def test_cpu_usage_samples_transient_spike(monkeypatch):
    top_out = "\n".join([
        "CPU usage: 80.0% user, 10.0% sys, 10.0% idle",
        "CPU usage: 10.0% user, 5.0% sys, 85.0% idle",
        "CPU usage: 8.0% user, 2.0% sys, 90.0% idle",
    ])
    monkeypatch.setattr(SS.subprocess, "run", lambda *a, **k: _cp(stdout=top_out))

    res = SS.cpu_usage_samples(samples=3)
    assert res["samples"] == [90.0, 15.0, 10.0]
    assert res["sample_count"] == 3
    assert res["current_percent"] == 10.0
    assert res["min_percent"] == 10.0
    assert res["max_percent"] == 90.0
    assert res["sustained_high"] is False
    assert res["transient_spike"] is True


def test_cpu_usage_samples_normal_load(monkeypatch):
    top_out = "\n".join([
        "CPU usage: 12.0% user, 8.0% sys, 80.0% idle",
        "CPU usage: 15.0% user, 5.0% sys, 80.0% idle",
        "CPU usage: 10.0% user, 10.0% sys, 80.0% idle",
    ])
    monkeypatch.setattr(SS.subprocess, "run", lambda *a, **k: _cp(stdout=top_out))

    res = SS.cpu_usage_samples(samples=3)
    assert res["samples"] == [20.0, 20.0, 20.0]
    assert res["sample_count"] == 3
    assert res["avg_percent"] == 20.0
    assert res["sustained_high"] is False
    assert res["transient_spike"] is False


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["top"], timeout=5.0),
        OSError("top missing"),
    ],
)
def test_cpu_usage_samples_failure_returns_none_never_fabricated(monkeypatch, exc):
    def boom(*a, **k):
        raise exc

    monkeypatch.setattr(SS.subprocess, "run", boom)

    res = SS.cpu_usage_samples(samples=3)
    assert res == {
        "current_percent": None,
        "samples": [],
        "avg_percent": None,
        "min_percent": None,
        "max_percent": None,
        "sample_count": 0,
        "sustained_high": False,
        "transient_spike": False,
    }


# ---------------------------------------------------------------------------
# get_memory_pressure_and_swap
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code_str", "expected_level"),
    [
        ("1\n", "normal"),
        ("2\n", "warn"),
        ("4\n", "critical"),
        ("99\n", None),
        ("not-an-int\n", None),
    ],
)
def test_memory_pressure_levels(monkeypatch, code_str, expected_level):
    def fake_run(cmd, **kwargs):
        if cmd == ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"]:
            return _cp(stdout=code_str)
        if cmd == ["sysctl", "-n", "vm.swapusage"]:
            return _cp(stdout="total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)\n")
        if cmd == ["vm_stat"]:
            return _cp(
                stdout=(
                    "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
                    "Pageouts:                                 1234.\n"
                    "Swapins:                                   567.\n"
                    "Swapouts:                                  890.\n"
                )
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_memory_pressure_and_swap()
    assert res["pressure_level"] == expected_level
    assert res["swap_total_mb"] == 2048.0
    assert res["swap_used_mb"] == 512.0
    assert res["swap_free_mb"] == 1536.0
    assert res["pageouts"] == 1234
    assert res["swapins"] == 567
    assert res["swapouts"] == 890


@pytest.mark.parametrize(
    ("swap_out", "expected_total", "expected_used", "expected_free"),
    [
        ("total = 2048.00M  used = 256.50M  free = 1791.50M\n", 2048.0, 256.5, 1791.5),
        ("total = 4.00G  used = 1.50G  free = 2.50G\n", 4096.0, 1536.0, 2560.0),
        ("total = 2048.00K  used = 512.00K  free = 1536.00K\n", 2.0, 0.5, 1.5),
    ],
)
def test_memory_swap_unit_parsing(monkeypatch, swap_out, expected_total, expected_used, expected_free):
    def fake_run(cmd, **kwargs):
        if cmd == ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"]:
            return _cp(stdout="1\n")
        if cmd == ["sysctl", "-n", "vm.swapusage"]:
            return _cp(stdout=swap_out)
        if cmd == ["vm_stat"]:
            return _cp(stdout="Mach Virtual Memory Statistics:\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_memory_pressure_and_swap()
    assert res["swap_total_mb"] == expected_total
    assert res["swap_used_mb"] == expected_used
    assert res["swap_free_mb"] == expected_free


def test_memory_pressure_and_swap_failure_returns_none(monkeypatch):
    monkeypatch.setattr(
        SS.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(OSError("sysctl unavailable")),
    )

    res = SS.get_memory_pressure_and_swap()
    assert res == {
        "pressure_level": None,
        "swap_total_mb": None,
        "swap_used_mb": None,
        "swap_free_mb": None,
        "pageouts": None,
        "swapins": None,
        "swapouts": None,
    }


# ---------------------------------------------------------------------------
# get_disk_io_stats
# ---------------------------------------------------------------------------


def test_get_disk_io_stats_uses_second_sample_not_boot_average(monkeypatch):
    iostat_out = "\n".join([
        "              disk0",
        "    KB/t  tps  MB/s",
        "   24.50   99  2.37",   # 1st numeric row = boot average (must be ignored)
        "   64.25  412 25.85",   # 2nd numeric row = live interval sample (must be used)
    ])
    monkeypatch.setattr(SS.subprocess, "run", lambda *a, **k: _cp(stdout=iostat_out))

    res = SS.get_disk_io_stats()
    assert res == {
        "available": True,
        "kb_per_transfer": 64.25,
        "tps": 412.0,
        "mb_per_sec": 25.85,
    }


@pytest.mark.parametrize(
    "behavior",
    [
        lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd=["iostat"], timeout=4.0)),
        lambda *a, **k: _cp(stdout="", returncode=1),
        lambda *a, **k: _cp(stdout="disk0\nKB/t tps MB/s\n24.50 99 2.37\n", returncode=0),  # only 1 row
        lambda *a, **k: _cp(stdout="garbage not numbers\nstill garbage\n", returncode=0),
    ],
)
def test_get_disk_io_stats_failure_or_malformed_returns_unavailable(monkeypatch, behavior):
    monkeypatch.setattr(SS.subprocess, "run", behavior)

    res = SS.get_disk_io_stats()
    assert res == {
        "available": False,
        "kb_per_transfer": None,
        "tps": None,
        "mb_per_sec": None,
    }


# ---------------------------------------------------------------------------
# get_hardware_and_os_info
# ---------------------------------------------------------------------------


def test_get_hardware_and_os_info_parses_sw_vers_and_batched_sysctl(monkeypatch):
    monkeypatch.setattr(SS.platform, "machine", lambda: "arm64")

    def fake_run(cmd, **kwargs):
        if cmd == ["sw_vers"]:
            return _cp(
                stdout=(
                    "ProductName:\t\tmacOS\n"
                    "ProductVersion:\t\t15.3.1\n"
                    "BuildVersion:\t\t24D70\n"
                )
            )
        if cmd[0] == "sysctl":
            return _cp(
                stdout=(
                    "machdep.cpu.brand_string: Apple M3 Pro\n"
                    "hw.ncpu: 12\n"
                    "hw.physicalcpu: 12\n"
                    "hw.model: Mac15,6\n"
                )
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_hardware_and_os_info()
    assert res == {
        "os_name": "macOS",
        "os_version": "15.3.1",
        "os_build": "24D70",
        "cpu_brand": "Apple M3 Pro",
        "logical_cores": 12,
        "physical_cores": 12,
        "model_identifier": "Mac15,6",
        "architecture": "arm64",
    }


def test_get_hardware_and_os_info_partial_failure_returns_none(monkeypatch):
    monkeypatch.setattr(SS.platform, "machine", lambda: "arm64")

    def fake_run(cmd, **kwargs):
        if cmd == ["sw_vers"]:
            raise OSError("sw_vers failed")
        if cmd[0] == "sysctl":
            return _cp(stdout="hw.ncpu: 8\nhw.physicalcpu: bad\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_hardware_and_os_info()
    assert res["os_name"] is None
    assert res["os_version"] is None
    assert res["os_build"] is None
    assert res["cpu_brand"] is None
    assert res["logical_cores"] == 8
    assert res["physical_cores"] is None
    assert res["model_identifier"] is None
    assert res["architecture"] == "arm64"


# ---------------------------------------------------------------------------
# get_battery_and_thermal_info
# ---------------------------------------------------------------------------


def test_battery_present_charging_and_thermal_throttling(monkeypatch):
    def fake_run(cmd, **kwargs):
        if cmd == ["pmset", "-g", "batt"]:
            return _cp(
                stdout=(
                    "Now drawing from 'AC Power'\n"
                    " -InternalBattery-0 (id=12345)\t78%; charging; 0:42 remaining present: true\n"
                )
            )
        if cmd == ["pmset", "-g", "therm"]:
            return _cp(
                stdout=(
                    "Note: No thermal warning level has been recorded\n"
                    "CPU_Scheduler_Limit \t= 100\n"
                    "CPU_Available_CPUs \t= 10\n"
                    "CPU_Speed_Limit \t= 60\n"
                )
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_battery_and_thermal_info()
    assert res == {
        "battery_present": True,
        "battery_percent": 78,
        "power_source": "AC Power",
        "charging_state": "charging",
        "cpu_speed_limit": 60,
        "thermal_throttling": True,
    }


def test_desktop_no_battery_and_normal_thermal(monkeypatch):
    def fake_run(cmd, **kwargs):
        if cmd == ["pmset", "-g", "batt"]:
            return _cp(stdout="Now drawing from 'AC Power'\n")
        if cmd == ["pmset", "-g", "therm"]:
            return _cp(stdout="CPU_Speed_Limit = 100\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_battery_and_thermal_info()
    assert res == {
        "battery_present": False,
        "battery_percent": None,
        "power_source": "AC Power",
        "charging_state": None,
        "cpu_speed_limit": 100,
        "thermal_throttling": False,
    }


def test_battery_and_thermal_failure_returns_none(monkeypatch):
    monkeypatch.setattr(
        SS.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(OSError("pmset missing")),
    )

    res = SS.get_battery_and_thermal_info()
    assert res == {
        "battery_present": None,
        "battery_percent": None,
        "power_source": None,
        "charging_state": None,
        "cpu_speed_limit": None,
        "thermal_throttling": None,
    }


# ---------------------------------------------------------------------------
# get_macos_security_posture
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sip_out", "expected_sip"),
    [
        ("System Integrity Protection status: enabled.\n", "enabled"),
        ("System Integrity Protection status: disabled.\n", "disabled"),
        ("System Integrity Protection status: unknown (Custom Configuration).\n", "custom"),
    ],
)
def test_macos_security_posture_sip_variants(monkeypatch, sip_out, expected_sip):
    def fake_run(cmd, **kwargs):
        if cmd == ["csrutil", "status"]:
            return _cp(stdout=sip_out)
        if cmd == ["fdesetup", "status"]:
            return _cp(stdout="FileVault is On.\n")
        if cmd == ["spctl", "--status"]:
            return _cp(stdout="assessments enabled\n")
        if cmd[0].endswith("socketfilterfw"):
            return _cp(stdout="Firewall is enabled. (State = 1)\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_macos_security_posture()
    assert res == {
        "sip": expected_sip,
        "filevault": "on",
        "gatekeeper": "enabled",
        "firewall": "enabled",
    }


def test_macos_security_posture_disabled_states(monkeypatch):
    def fake_run(cmd, **kwargs):
        if cmd == ["csrutil", "status"]:
            return _cp(stdout="System Integrity Protection status: disabled.\n")
        if cmd == ["fdesetup", "status"]:
            return _cp(stdout="FileVault is Off.\n")
        if cmd == ["spctl", "--status"]:
            return _cp(stdout="assessments disabled\n", returncode=3)
        if cmd[0].endswith("socketfilterfw"):
            return _cp(stdout="Firewall is disabled. (State = 0)\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(SS.subprocess, "run", fake_run)

    res = SS.get_macos_security_posture()
    assert res == {
        "sip": "disabled",
        "filevault": "off",
        "gatekeeper": "disabled",
        "firewall": "disabled",
    }


def test_macos_security_posture_unavailable_returns_none(monkeypatch):
    monkeypatch.setattr(
        SS.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(OSError("not available")),
    )

    res = SS.get_macos_security_posture()
    assert res == {
        "sip": None,
        "filevault": None,
        "gatekeeper": None,
        "firewall": None,
    }


# ---------------------------------------------------------------------------
# get_system_stats integration
# ---------------------------------------------------------------------------


def test_get_system_stats_preserves_legacy_keys_and_adds_new_telemetry(monkeypatch):
    fake_vfs = SimpleNamespace(f_blocks=500, f_frsize=1024 ** 3, f_bavail=200)
    monkeypatch.setattr(SS.os, "statvfs", lambda path: fake_vfs)
    monkeypatch.setattr(SS, "memory_usage", lambda: (16.0, 2.0, 5.0, 4.0, 3.0, 2.0))
    monkeypatch.setattr(SS, "disk_usage", lambda: 60.0)
    monkeypatch.setattr(SS, "uptime", lambda: (3, 4, 5))
    monkeypatch.setattr(
        SS,
        "cpu_usage_samples",
        lambda samples=3, interval=0.5: {
            "current_percent": 32.5,
            "samples": [30.0, 35.0, 32.5],
            "avg_percent": 32.5,
            "min_percent": 30.0,
            "max_percent": 35.0,
            "sample_count": 3,
            "sustained_high": False,
            "transient_spike": False,
        },
    )
    monkeypatch.setattr(
        SS,
        "get_memory_pressure_and_swap",
        lambda: {
            "pressure_level": "normal",
            "swap_total_mb": 2048.0,
            "swap_used_mb": 128.0,
            "swap_free_mb": 1920.0,
            "pageouts": 42,
            "swapins": 10,
            "swapouts": 5,
        },
    )
    monkeypatch.setattr(
        SS,
        "get_disk_io_stats",
        lambda: {
            "available": True,
            "kb_per_transfer": 32.0,
            "tps": 120.0,
            "mb_per_sec": 3.75,
        },
    )
    monkeypatch.setattr(
        SS,
        "get_hardware_and_os_info",
        lambda: {
            "os_name": "macOS",
            "os_version": "15.3",
            "os_build": "24D60",
            "cpu_brand": "Apple M3",
            "logical_cores": 8,
            "physical_cores": 8,
            "model_identifier": "Mac15,3",
            "architecture": "arm64",
        },
    )
    monkeypatch.setattr(
        SS,
        "get_battery_and_thermal_info",
        lambda: {
            "battery_present": True,
            "battery_percent": 85,
            "power_source": "Battery Power",
            "charging_state": "discharging",
            "cpu_speed_limit": 100,
            "thermal_throttling": False,
        },
    )
    monkeypatch.setattr(
        SS,
        "get_macos_security_posture",
        lambda: {
            "sip": "enabled",
            "filevault": "on",
            "gatekeeper": "enabled",
            "firewall": "enabled",
        },
    )

    stats = SS.get_system_stats(cpu_samples=3, include_io=True)

    # Legacy keys preserved
    assert stats["cpu_percent"] == 32.5
    assert stats["memory"]["total_gb"] == 16.0
    assert stats["memory"]["used_gb"] == 10.0
    assert stats["memory"]["available_gb"] == 6.0
    assert stats["memory"]["used_percent"] == 62.5
    assert stats["disk"]["used_percent"] == 60.0
    assert stats["disk"]["free_gb"] == 200.0
    assert stats["uptime"]["formatted"] == "3 days, 4 hours, 5 minutes"

    # New telemetry keys added
    assert stats["cpu_sampling"]["sample_count"] == 3
    assert stats["memory"]["pressure_level"] == "normal"
    assert stats["memory"]["swap_used_mb"] == 128.0
    assert stats["memory"]["pageouts"] == 42
    assert stats["disk_io"]["available"] is True
    assert stats["disk_io"]["mb_per_sec"] == 3.75
    assert stats["hardware"]["cpu_brand"] == "Apple M3"
    assert stats["os_info"]["os_version"] == "15.3"
    assert stats["battery"]["battery_percent"] == 85
    assert stats["thermal"]["thermal_throttling"] is False
    assert stats["security_posture"]["sip"] == "enabled"

    # include_io=False skips iostat and returns unavailable disk_io
    monkeypatch.setattr(
        SS,
        "get_disk_io_stats",
        lambda: (_ for _ in ()).throw(AssertionError("should not run iostat")),
    )
    stats_no_io = SS.get_system_stats(include_io=False)
    assert stats_no_io["disk_io"] == {
        "available": False,
        "kb_per_transfer": None,
        "tps": None,
        "mb_per_sec": None,
    }
