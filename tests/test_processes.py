from System_Inspector import processes as P
import fixtures as F


def test_get_processes_parses_ps_output(monkeypatch):
    class R:
        stdout = ("  PID  PPID  %CPU %MEM COMM\n"
                  "    1     0   0.1  0.2 /sbin/launchd\n"
                  "  100     1  12.5  3.0 /Applications/My App.app/Contents/MacOS/My App\n")
    monkeypatch.setattr(P.subprocess, "run", lambda *a, **k: R())
    procs = P.get_processes()
    assert procs[1] == {"pid": 100, "ppid": 1, "cpu": 12.5, "mem": 3.0,
                        "command": "/Applications/My App.app/Contents/MacOS/My App"}


def test_get_app_name():
    assert P.get_app_name("/Applications/Chromium.app/Contents/MacOS/Chromium") == "Chromium"
    assert P.get_app_name("/usr/libexec/syslogd") == "syslogd"


def test_get_app_type():
    assert P.get_app_type("/System/Library/x") == "system"
    assert P.get_app_type("/usr/libexec/syslogd") == "system"
    assert P.get_app_type("/Applications/A.app/Contents/MacOS/A") == "user_app"
    assert P.get_app_type("/opt/bin/tool") == "other"


def test_group_by_application_aggregates_resources():
    apps = {a["name"]: a for a in P.group_by_application(F.processes())}
    chromium = apps["Chromium"]
    assert chromium["count"] == 3
    assert chromium["cpu"] == 50.0
    assert chromium["mem"] == 30.0
    assert chromium["type"] == "user_app"
    # Nested helper .app is grouped by outermost-before-first-".app/" name
    assert "Chromium" in apps and "Helper" not in apps


def test_top_cpu_and_mem():
    procs = F.processes()
    assert [p["pid"] for p in P.top_cpu(procs, 2)] == [100, 101]
    assert P.top_mem(procs, 1)[0]["pid"] == 100


def test_process_tree_structure():
    roots = P.create_process_tree(F.processes())
    assert len(roots) == 1 and roots[0]["pid"] == 1
    chromium = P.find_subtree(roots, 100)
    assert sorted(c["pid"] for c in chromium["children"]) == [101, 102]
    assert P.find_subtree(roots, 9999) is None


def test_process_tree_orphan_becomes_root():
    procs = [{"pid": 5, "ppid": 42, "cpu": 0, "mem": 0, "command": "/bin/x"}]
    roots = P.create_process_tree(procs)
    assert roots[0]["pid"] == 5 and roots[0]["children"] == []
