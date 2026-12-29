import os
import subprocess
import time

import pytest

from System_Inspector import cache as CH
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


def test_batch_dir_sizes_du_parallel_parity_and_symlink_skipping(tmp_path):
    parent = tmp_path / "caches"
    dir_a = parent / "app_a"
    dir_b = parent / "app_b"
    make_file(dir_a / "f1.bin", 64 * 1024)
    make_file(dir_b / "f2.bin", 128 * 1024)
    make_file(parent / "direct.bin", 32 * 1024)

    # Create symlinks including a directory loop back to parent and a symlink to dir_a
    os.symlink(str(parent), str(parent / "loop_link"))
    os.symlink(str(dir_a), str(parent / "alias_link"))

    single = CH.batch_dir_sizes_du(str(parent), max_workers=1)
    parallel = CH.batch_dir_sizes_du(str(parent), max_workers=4)

    norm_parent = os.path.normpath(str(parent))
    norm_a = os.path.normpath(str(dir_a))
    norm_b = os.path.normpath(str(dir_b))

    # Child directory sizes must match single-threaded du exactly
    assert parallel[norm_a] == single[norm_a]
    assert parallel[norm_b] == single[norm_b]
    assert parallel[norm_a] >= 64 * 1024
    assert parallel[norm_b] >= 128 * 1024
    assert parallel[norm_parent] >= parallel[norm_a] + parallel[norm_b]

    # Symlinks (including loop) must be skipped and never appear in results
    assert os.path.normpath(str(parent / "loop_link")) not in parallel
    assert os.path.normpath(str(parent / "alias_link")) not in parallel


def test_batch_dir_sizes_du_parallel_handles_child_timeout_and_oserror(tmp_path, monkeypatch):
    parent = tmp_path / "caches"
    d_ok = parent / "ok_app"
    d_timeout = parent / "slow_app"
    d_oserr = parent / "err_app"
    for d in (d_ok, d_timeout, d_oserr):
        d.mkdir(parents=True)

    def fake_run(cmd, **kwargs):
        target = cmd[-1]
        if target.endswith("slow_app"):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)
        if target.endswith("err_app"):
            raise OSError("permission denied")
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout=f"2048\t{target}\n", stderr=""
        )

    monkeypatch.setattr(CH.subprocess, "run", fake_run)

    sizes = CH.batch_dir_sizes_du(str(parent), max_workers=4)
    norm_parent = os.path.normpath(str(parent))
    norm_ok = os.path.normpath(str(d_ok))
    assert sizes[norm_ok] == 2048 * 1024
    assert sizes[norm_parent] == 2048 * 1024
    assert os.path.normpath(str(d_timeout)) not in sizes
    assert os.path.normpath(str(d_oserr)) not in sizes


def test_scan_user_caches_forwards_max_workers_to_batch_dir_sizes_du(fake_home, monkeypatch):
    caches = fake_home / "Library" / "Caches"
    caches.mkdir(parents=True)
    captured = {}

    def fake_batch(parent_dir, timeout=20.0, max_workers=1):
        captured["parent_dir"] = parent_dir
        captured["max_workers"] = max_workers
        return {
            os.path.normpath(str(caches)): 30 * MB,
            os.path.normpath(str(caches / "com.big.app")): 20 * MB,
            os.path.normpath(str(caches / "com.med.app")): 8 * MB,
            os.path.normpath(str(caches / "com.tiny.app")): 1 * MB,
        }

    monkeypatch.setattr(FL, "batch_dir_sizes_du", fake_batch)

    size_cache = {}
    total_bytes, entries = FL.scan_user_caches(min_mb=5, size_cache=size_cache, max_workers=4)
    assert captured["max_workers"] == 4
    assert captured["parent_dir"] == str(caches)
    assert total_bytes == 30 * MB
    assert [e["name"] for e in entries] == ["com.big.app", "com.med.app"]
    assert size_cache[os.path.normpath(str(caches))] == 30 * MB
