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
