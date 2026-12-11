import os
import time

import pytest

from System_Inspector import files as FL

MB = 1024 ** 2


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def make_file(path, size, age_days=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(os.urandom(size))  # random data avoids sparse/compressed allocation
    t = time.time() - age_days * 86400
    os.utime(path, (t, t))
    return path


def test_physical_size_file_dir_and_symlink(tmp_path):
    f = make_file(tmp_path / "d" / "a.bin", 100_000)
    make_file(tmp_path / "d" / "sub" / "b.bin", 50_000)
    os.symlink(f, tmp_path / "d" / "link")
    assert FL.get_physical_size(str(f)) >= 100_000
    assert FL.get_physical_size(str(tmp_path / "d")) >= 150_000
    assert FL.get_physical_size(str(tmp_path / "d" / "link")) == 0
    assert FL.get_physical_size(str(tmp_path / "missing")) == 0


def test_downloads_classification_and_age(fake_home):
    dl = fake_home / "Downloads"
    make_file(dl / "Old.DMG", 2 * MB, age_days=100)
    make_file(dl / "new.pkg", 2 * MB, age_days=1)
    make_file(dl / "stuff.zip", 2 * MB, age_days=40)
    make_file(dl / "tiny_old.txt", 1000, age_days=400)
    make_file(dl / ".hidden.dmg", 2 * MB, age_days=400)

    data = FL.scan_downloads_junk(days_old_threshold=30)
    assert {i["name"] for i in data["installers"]} == {"Old.DMG", "new.pkg"}
    assert [a["name"] for a in data["archives"]] == ["stuff.zip"]
    # >= 30 days AND >= 1 MB
    assert {o["name"] for o in data["old_files"]} == {"Old.DMG", "stuff.zip"}
    old = next(i for i in data["installers"] if i["name"] == "Old.DMG")
    assert 99 <= old["days_old"] <= 100


def test_downloads_missing_dir(fake_home):
    data = FL.scan_downloads_junk()
    assert data["installers"] == [] and data["total_bytes"] == 0
    assert data["total_size_mb"] == 0.0


def test_large_files_skips_hidden_and_excluded_dirs(tmp_path):
    make_file(tmp_path / "big.bin", 2 * MB, age_days=10)
    make_file(tmp_path / "node_modules" / "big.bin", 2 * MB)
    make_file(tmp_path / ".git" / "big.bin", 2 * MB)
    make_file(tmp_path / "small.bin", 1000)
    res = FL.scan_large_files(min_mb=1, scan_dirs=[str(tmp_path)])
    assert [r["path"] for r in res] == [str(tmp_path / "big.bin")]
    assert 9 <= res[0]["days_old"] <= 10


def test_trash_and_logs(fake_home):
    make_file(fake_home / ".Trash" / "x.bin", 2 * MB)
    make_file(fake_home / "Library" / "Logs" / "big.log", 2 * MB)
    make_file(fake_home / "Library" / "Logs" / "small.log", 100)
    t_bytes, t_items = FL.scan_trash()
    l_bytes, l_items = FL.scan_system_logs()
    assert t_bytes >= 2 * MB and [i["name"] for i in t_items] == ["x.bin"]
    assert [i["name"] for i in l_items] == ["big.log"] and l_bytes >= 2 * MB


def test_cleanup_snapshot_empty_home(fake_home, monkeypatch):
    monkeypatch.setattr(FL, "scan_user_caches", lambda: (0, []))
    snap = FL.get_file_cleanup_snapshot()
    assert snap["summary"]["safe_cleanable_mb"] == 0
    assert snap["large_files"] == []


def test_dir_size_fast_du_and_fallback(tmp_path, monkeypatch):
    f = make_file(tmp_path / "a.bin", 20_000)

    class Ok:
        returncode = 0
        stdout = f"64\t{tmp_path}\n"

    monkeypatch.setattr(FL.subprocess, "run", lambda *a, **k: Ok())
    assert FL.get_dir_size_fast_du(str(tmp_path)) == 64 * 1024

    def boom(*a, **k):
        raise TimeoutError("du timed out")

    monkeypatch.setattr(FL.subprocess, "run", boom)
    assert FL.get_dir_size_fast_du(str(tmp_path)) >= 20_000
    assert f.exists()


def test_scan_user_caches_parses_du_and_filters_min_mb(fake_home, monkeypatch):
    caches = fake_home / "Library" / "Caches"
    caches.mkdir(parents=True)

    class Ok:
        stdout = (
            f"10240\t{caches / 'com.big.app'}\n"
            f"1024\t{caches / 'com.tiny.app'}\n"
            f"20480\t{caches}\n"
        )

    monkeypatch.setattr(FL.subprocess, "run", lambda *a, **k: Ok())
    total_bytes, entries = FL.scan_user_caches(min_mb=5)
    assert total_bytes == 20480 * 1024
    assert [e["name"] for e in entries] == ["com.big.app"]
    assert entries[0]["size_mb"] == 10.0


def test_scan_developer_caches_detects_only_above_threshold(fake_home, monkeypatch):
    npm_dir = fake_home / ".npm"
    pip_dir = fake_home / "Library" / "Caches" / "pip"
    npm_dir.mkdir(parents=True)
    pip_dir.mkdir(parents=True)

    sizes = {str(npm_dir): 5 * MB, str(pip_dir): 512 * 1024}
    monkeypatch.setattr(FL, "get_dir_size_fast_du", lambda p: sizes.get(p, 0))

    total_bytes, entries = FL.scan_developer_caches()
    assert total_bytes == 5 * MB
    assert [e["name"] for e in entries] == ["npm Cache"]
    assert entries[0]["size_mb"] == 5.0
