from models import snapshot as SN
from System_Inspector.processes import group_by_application
import fixtures as F


def test_match_startup_to_processes():
    entries = [F.startup_entry(), F.orphaned_startup_entry(),
               F.startup_entry(label="com.lc", executable=None, pid=999),
               F.startup_entry(label="com.base", executable="/opt/alt/syncagent", pid=400)]
    SN.match_startup_to_processes(entries, F.processes())
    assert entries[0]["matching_pids"] == [400] and entries[0]["running"] is True
    assert entries[1]["matching_pids"] == [] and entries[1]["running"] is False
    assert entries[2]["matching_pids"] == [999] and entries[2]["running"] is True
    # Basename match + launchctl pid deduplicates to a single PID
    assert entries[3]["matching_pids"] == [400] and entries[3]["running"] is True


def test_application_inventory_merging():
    installed = [F.normal_app(), F.resource_heavy_app()]
    grouped = group_by_application(F.processes())
    startup = [F.startup_entry(label="com.example.chromium.updater", matching_pids=[5]),
               F.orphaned_startup_entry()]
    entries = SN.build_application_inventory(installed, grouped, startup)
    inv = {i["name"]: i for i in entries}

    chromium = inv["Chromium"]
    assert chromium["installed"] and chromium["running"]
    assert chromium["cpu_percent"] == 50.0 and chromium["process_count"] == 3
    assert chromium["startup"] and chromium["startup_labels"] == ["com.example.chromium.updater"]

    assert inv["Notes Plus"]["running"] and not inv["Notes Plus"]["startup"]
    assert inv["Notes Plus"]["data_size_bytes"] == 10 * 1024 ** 2

    assert inv["syslogd"]["installed"] is False and inv["syslogd"]["running"] is True

    orphan = inv["com.removed.updater"]
    assert orphan["startup"] and orphan["type"] == "user_agent"

    # No duplicate entries despite multi-key indexing
    assert len(entries) == len(inv)


def test_build_snapshot_integration(monkeypatch):
    monkeypatch.setattr(SN, "get_system_stats", F.system_data)
    monkeypatch.setattr(SN, "get_processes", F.processes)
    monkeypatch.setattr(SN, "get_startup_items", lambda: [F.startup_entry(), F.orphaned_startup_entry()])
    monkeypatch.setattr(SN, "get_installed_software",
                        lambda scan_dirs=None: [F.normal_app(), F.resource_heavy_app(), F.rosetta_app()])
    monkeypatch.setattr(SN, "get_file_cleanup_snapshot", F.files_data)

    snap = SN.build_snapshot()
    assert set(snap) == {"timestamp", "system", "processes", "grouped_apps", "applications",
                         "application_inventory", "startup_entries", "files"}
    assert snap["startup_entries"][0]["running"] is True
    assert any(a["name"] == "Chromium" and a["running"] for a in snap["application_inventory"])

    # Snapshot feeds every analyzer without errors
    from Analysis.performance import analyze_performance
    from Analysis.cleanup import analyze_cleanup
    from Analysis.security import analyze_security
    for analyzer in (analyze_performance, analyze_cleanup, analyze_security):
        assert isinstance(analyzer(snap), list)


def test_snapshot_json_roundtrip(tmp_path):
    snap = F.snapshot()
    p = tmp_path / "s.json"
    SN.save_snapshot_json(snap, str(p))
    assert SN.load_snapshot_json(str(p)) == snap
