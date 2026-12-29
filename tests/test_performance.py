from types import SimpleNamespace

from Analysis import performance as PF
from System_Inspector import system_stats as SS
import fixtures as F


def ids(recs):
    return {r["id"] for r in recs}


def test_healthy_system_has_no_vital_findings():
    assert PF.analyze_system_vitals(F.snapshot()) == []


def test_vital_thresholds():
    snap = F.snapshot(system=F.system_data(
        cpu_percent=85.0,
        memory={"used_percent": 95.0, "compressed_gb": 5.0, "total_gb": 16.0},
        disk={"used_percent": 70.0, "free_gb": 10.0},
        uptime={"days": 45},
    ))
    found = ids(PF.analyze_system_vitals(snap))
    assert found == {"perf-global-cpu-critical", "perf-memory-pressure-high",
                     "perf-disk-space-critical", "perf-extended-uptime"}


def test_moderate_thresholds():
    snap = F.snapshot(system=F.system_data(
        cpu_percent=55.0, memory={"used_percent": 88.0, "total_gb": 16.0},
        disk={"used_percent": 82.0, "free_gb": 100.0}))
    assert ids(PF.analyze_system_vitals(snap)) == {
        "perf-global-cpu-moderate", "perf-memory-pressure-moderate", "perf-disk-space-warning"}


def inv_item(**kw):
    base = {"name": "Chromium", "running": True, "cpu_percent": 0.0, "mem_percent": 0.0,
            "process_count": 1, "startup": False}
    base.update(kw)
    return base


def test_resource_heavy_app():
    snap = F.snapshot(application_inventory=[
        inv_item(cpu_percent=40.0, mem_percent=30.0, process_count=35, startup=True),
        inv_item(name="Idle", running=False, cpu_percent=99.0),
    ])
    recs = PF.analyze_application_resources(snap)
    assert ids(recs) == {"perf-app-high-cpu-chromium", "perf-app-high-mem-chromium",
                         "perf-process-sprawl-chromium", "perf-startup-resource-chromium"}


def test_analyze_performance_sorted():
    snap = F.snapshot(system=F.system_data(uptime={"days": 60}),
                      application_inventory=[inv_item(cpu_percent=40.0)])
    recs = PF.analyze_performance(snap)
    assert [r["severity"] for r in recs] == ["high", "low"]


def test_get_system_stats_excludes_inactive_cache_and_computes_available_gb(monkeypatch):
    fake_vfs = SimpleNamespace(f_blocks=1000, f_frsize=1024 ** 3, f_bavail=400)
    monkeypatch.setattr(SS, "cpu_usage", lambda: 22.5)
    monkeypatch.setattr(SS, "disk_usage", lambda: 60.0)
    monkeypatch.setattr(SS, "uptime", lambda: (4, 5, 6))
    monkeypatch.setattr(SS.os, "statvfs", lambda path: fake_vfs)

    # total=16, free=1, active=5, inactive=6, wired=2, compressed=1
    # used = min(16, 5 + 2 + 1) = 8.0 (excludes 6.0 GB inactive file cache)
    # available = 16.0 - 8.0 = 8.0, used_percent = 50.0%
    monkeypatch.setattr(SS, "memory_usage", lambda: (16.0, 1.0, 5.0, 6.0, 2.0, 1.0))
    stats = SS.get_system_stats()
    mem = stats["memory"]
    assert mem["total_gb"] == 16.0
    assert mem["inactive_gb"] == 6.0
    assert mem["used_gb"] == 8.0
    assert mem["available_gb"] == 8.0
    assert mem["used_percent"] == 50.0

    # Clamping when active + wired + compressed > total_gb
    monkeypatch.setattr(SS, "memory_usage", lambda: (16.0, 0.0, 10.0, 2.0, 5.0, 3.0))
    stats_clamped = SS.get_system_stats()
    mem_clamped = stats_clamped["memory"]
    assert mem_clamped["used_gb"] == 16.0
    assert mem_clamped["available_gb"] == 0.0
    assert mem_clamped["used_percent"] == 100.0


def test_core_macos_ui_processes_downgraded_and_suppressed_from_startup_warning():
    assert "WindowServer" in PF.CORE_MACOS_UI_PROCESSES
    assert "Dock" in PF.CORE_MACOS_UI_PROCESSES

    snap = F.snapshot(application_inventory=[
        inv_item(name="WindowServer", cpu_percent=45.0, mem_percent=6.0, startup=True),
        inv_item(name="Dock", cpu_percent=8.0, mem_percent=4.0, startup=True),
        inv_item(name="Chromium", cpu_percent=40.0, mem_percent=5.0, startup=True),
    ])
    recs = PF.analyze_application_resources(snap)
    by_id = {r["id"]: r for r in recs}

    # WindowServer high CPU -> severity="info", NOT high, and NO startup warning
    assert "perf-app-high-cpu-windowserver" in by_id
    assert by_id["perf-app-high-cpu-windowserver"]["severity"] == "info"
    assert "core macos" in by_id["perf-app-high-cpu-windowserver"]["title"].lower()
    assert "perf-startup-resource-windowserver" not in by_id

    # Dock startup -> suppressed from auto-starting resource warning
    assert "perf-startup-resource-dock" not in by_id

    # User app Chromium still triggers high CPU and startup resource warnings
    assert by_id["perf-app-high-cpu-chromium"]["severity"] == "high"
    assert by_id["perf-startup-resource-chromium"]["severity"] == "medium"


def test_cpu_sampling_sustained_vs_transient_vs_none_fields():
    # Sustained high CPU -> confirmed_problem (high)
    snap_sustained = F.snapshot(system=F.system_data(
        cpu_percent=82.0,
        cpu_sampling={
            "current_percent": 82.0,
            "samples": [78.0, 85.0, 82.0],
            "avg_percent": 81.67,
            "min_percent": 78.0,
            "max_percent": 85.0,
            "sample_count": 3,
            "sustained_high": True,
            "transient_spike": False,
        },
    ))
    [r_sust] = PF.analyze_system_vitals(snap_sustained)
    assert r_sust["id"] == "perf-global-cpu-critical"
    assert r_sust["severity"] == "high"
    assert r_sust["finding_type"] == "confirmed_problem"

    # Transient spike -> observation (info)
    snap_spike = F.snapshot(system=F.system_data(
        cpu_percent=12.0,
        cpu_sampling={
            "current_percent": 12.0,
            "samples": [88.0, 15.0, 12.0],
            "avg_percent": 38.33,
            "min_percent": 12.0,
            "max_percent": 88.0,
            "sample_count": 3,
            "sustained_high": False,
            "transient_spike": True,
        },
    ))
    [r_spike] = PF.analyze_system_vitals(snap_spike)
    assert r_spike["id"] == "perf-global-cpu-spike"
    assert r_spike["severity"] == "info"
    assert r_spike["finding_type"] == "observation"

    # Explicit None fields in cpu_sampling must not raise TypeError
    snap_none_fields = F.snapshot(system=F.system_data(
        cpu_percent=None,
        cpu_sampling={
            "current_percent": None,
            "samples": [],
            "avg_percent": None,
            "min_percent": None,
            "max_percent": None,
            "sample_count": 3,
            "sustained_high": False,
            "transient_spike": False,
        },
    ))
    assert PF.analyze_system_vitals(snap_none_fields) == []

    snap_none_count = F.snapshot(system=F.system_data(
        cpu_percent=None,
        cpu_sampling={"sample_count": None, "avg_percent": None},
    ))
    assert PF.analyze_system_vitals(snap_none_count) == []


def test_os_memory_pressure_levels_and_finding_types():
    # critical -> confirmed_problem (high)
    snap_crit = F.snapshot(system=F.system_data(
        memory={"used_percent": 82.0, "total_gb": 16.0, "pressure_level": "critical", "swap_used_mb": 512.0},
    ))
    [r_crit] = PF.analyze_system_vitals(snap_crit)
    assert r_crit["id"] == "perf-memory-pressure-high"
    assert r_crit["severity"] == "high"
    assert r_crit["finding_type"] == "confirmed_problem"

    # warn + swap >= 2048 MB -> confirmed_problem (high)
    snap_warn_swap = F.snapshot(system=F.system_data(
        memory={"used_percent": 80.0, "total_gb": 16.0, "pressure_level": "warn", "swap_used_mb": 3072.0},
    ))
    [r_ws] = PF.analyze_system_vitals(snap_warn_swap)
    assert r_ws["id"] == "perf-memory-pressure-high"
    assert r_ws["severity"] == "high"
    assert r_ws["finding_type"] == "confirmed_problem"

    # warn with low swap -> suspected_cause (medium)
    snap_warn = F.snapshot(system=F.system_data(
        memory={"used_percent": 80.0, "total_gb": 16.0, "pressure_level": "warn", "swap_used_mb": 256.0},
    ))
    [r_warn] = PF.analyze_system_vitals(snap_warn)
    assert r_warn["id"] == "perf-memory-pressure-moderate"
    assert r_warn["severity"] == "medium"
    assert r_warn["finding_type"] == "suspected_cause"

    # normal pressure with 90% occupancy -> observation (info), not a problem
    snap_norm_high = F.snapshot(system=F.system_data(
        memory={"used_percent": 90.0, "used_gb": 14.4, "total_gb": 16.0, "pressure_level": "normal"},
    ))
    [r_norm] = PF.analyze_system_vitals(snap_norm_high)
    assert r_norm["id"] == "perf-memory-occupancy-normal"
    assert r_norm["severity"] == "info"
    assert r_norm["finding_type"] == "observation"


def test_disk_io_thermal_uptime_and_sprawl_finding_types():
    snap = F.snapshot(
        system=F.system_data(
            disk_io={"available": True, "mb_per_sec": 250.0, "tps": 600.0},
            thermal={"cpu_speed_limit": 65, "thermal_throttling": True},
            uptime={"days": 40},
        ),
        application_inventory=[inv_item(name="Chrome", process_count=35)],
    )
    by_id = {r["id"]: r for r in PF.analyze_performance(snap)}

    assert by_id["perf-disk-io-high"]["severity"] == "medium"
    assert by_id["perf-disk-io-high"]["finding_type"] == "suspected_cause"

    assert by_id["perf-thermal-throttling"]["severity"] == "high"
    assert by_id["perf-thermal-throttling"]["finding_type"] == "confirmed_problem"
    assert "65%" in by_id["perf-thermal-throttling"]["reason"]

    assert by_id["perf-extended-uptime"]["severity"] == "low"
    assert by_id["perf-extended-uptime"]["finding_type"] == "observation"

    assert by_id["perf-process-sprawl-chrome"]["severity"] == "low"
    assert by_id["perf-process-sprawl-chrome"]["finding_type"] == "observation"
