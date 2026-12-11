import plistlib

import pytest

from System_Inspector import startup as S


@pytest.fixture
def no_system_calls(monkeypatch):
    monkeypatch.setattr(S, "get_launchctl_jobs", lambda: {"com.example.running": {"pid": 777, "status": 0}})
    monkeypatch.setattr(S, "get_running_process_metrics", lambda pids: {777: {"cpu": 4.0, "mem": 1.5}})
    monkeypatch.setattr(S, "get_app_developer", lambda p: "Example Corp")


def write_plist(path, data):
    with open(path, "wb") as f:
        plistlib.dump(data, f)


def test_parses_program_and_program_arguments(tmp_path, no_system_calls):
    exe = tmp_path / "agent"
    exe.write_text("#!/bin/sh\n")
    write_plist(tmp_path / "a.plist", {"Label": "com.example.running",
                                       "ProgramArguments": [str(exe), "--flag"], "RunAtLoad": True})
    write_plist(tmp_path / "b.plist", {"Label": "com.example.prog", "Program": "/nope/missing",
                                       "KeepAlive": True, "Disabled": True})
    items = {i["label"]: i for i in S.get_startup_items(scan_dirs=[("user_agent", str(tmp_path))])}

    a = items["com.example.running"]
    assert a["executable"] == str(exe)
    assert a["command"] == f"{exe} --flag"
    assert a["binary_exists"] is True
    assert a["run_at_load"] is True
    assert a["is_running"] is True and a["pid"] == 777
    assert a["cpu"] == 4.0 and a["mem"] == 1.5

    b = items["com.example.prog"]
    assert b["executable"] == "/nope/missing"
    assert b["binary_exists"] is False
    assert b["keep_alive"] is True and b["disabled"] is True
    assert b["is_running"] is False


def test_label_defaults_to_filename_and_no_executable(tmp_path, no_system_calls):
    write_plist(tmp_path / "com.nolabel.plist", {"RunAtLoad": False})
    [item] = S.get_startup_items(scan_dirs=[("user_agent", str(tmp_path))])
    assert item["label"] == "com.nolabel"
    assert item["executable"] is None
    assert item["command"] == "None"


def test_malformed_and_non_plist_files_skipped(tmp_path, no_system_calls):
    (tmp_path / "broken.plist").write_bytes(b"\x00not a plist<<")
    (tmp_path / "readme.txt").write_text("ignore me")
    write_plist(tmp_path / "ok.plist", {"Label": "ok", "Program": "/x"})
    items = S.get_startup_items(scan_dirs=[("user_agent", str(tmp_path))])
    assert [i["label"] for i in items] == ["ok"]


def test_missing_scan_dir_ignored(tmp_path, no_system_calls):
    assert S.get_startup_items(scan_dirs=[("user_agent", str(tmp_path / "nope"))]) == []


def test_launchctl_parsing(monkeypatch):
    class R:
        stdout = "PID\tStatus\tLabel\n123\t0\tcom.a\n-\t78\tcom.b\n-\tbad\tcom.c\n"
    monkeypatch.setattr(S.subprocess, "run", lambda *a, **k: R())
    jobs = S.get_launchctl_jobs()
    assert jobs["com.a"] == {"pid": 123, "status": 0}
    assert jobs["com.b"] == {"pid": None, "status": 78}
    assert jobs["com.c"]["status"] == 0


def test_developer_missing_binary():
    assert S.get_app_developer("/definitely/not/here") == "Missing Binary"


def test_startup_analytics_helpers():
    items = [
        {"label": "a", "run_at_load": True, "keep_alive": False, "disabled": False, "is_running": True,
         "cpu": 1, "mem": 1, "executable": "/x", "binary_exists": True, "developer": "X", "type": "user_agent"},
        {"label": "b", "run_at_load": True, "keep_alive": False, "disabled": True, "is_running": False,
         "cpu": 0, "mem": 0, "executable": "/y", "binary_exists": False, "developer": "Unknown / Unsigned",
         "type": "system_daemon"},
    ]
    assert [i["label"] for i in S.find_auto_start_items(items)] == ["a"]
    assert [i["label"] for i in S.find_running_startup_items(items)] == ["a"]
    assert [i["label"] for i in S.find_orphaned_startup_items(items)] == ["b"]
    assert [i["label"] for i in S.find_unsigned_startup_items(items)] == ["b"]
    assert {g["type"] for g in S.group_by_type(items)} == {"user_agent", "system_daemon"}
