from Analysis import performance as PF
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
