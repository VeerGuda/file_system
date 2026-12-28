"""
tests/test_performance_optimization.py

Strictly isolated Milestone 2 performance optimization tests.
All filesystem operations are confined to pytest's `tmp_path`, and all external
commands (du, codesign, mdls, brew, npm, pip, docker, launchctl, ps) are mocked.
Never touches the real `~/.file_cleanup` directory or executes live vendor binaries.
"""

import json
import os
import plistlib
import stat
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from Analysis import cleanup as CLEANUP
from Analysis.policy import PolicyConfig
from System_Inspector import cache as CACHE
from System_Inspector import files as FILES
from System_Inspector import software as SOFTWARE
from System_Inspector import startup as STARTUP
from benchmarks import scan_performance as SP
from cleaners import base as CLEANER_BASE
from cleaners import generic_macos as GENERIC_MACOS
from cleaners import homebrew as HOMEBREW
from cleaners import npm as NPM
from cleaners import pip as PIP
from cleaners.base import CommandOutput
import fixtures as F
import main as CLI
from models import snapshot as SNAPSHOT

MB = 1024 ** 2


def _cmd_out(
    executable: str,
    args,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    not_found: bool = False,
) -> CommandOutput:
    return CommandOutput(
        executable=executable,
        resolved_path=None if not_found else f"/usr/local/bin/{executable}",
        args=tuple(args),
        returncode=None if not_found else returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        not_found=not_found,
        error=f"Not found: {executable}" if not_found else None,
    )


def _create_mock_app(
    apps_dir,
    folder_name: str,
    display_name: str,
    bundle_id: str,
    version: str = "1.0.0",
    executable_name: str = "AppBin",
):
    """Create a minimal .app bundle with Info.plist and arm64 Mach-O header inside tmp_path."""
    app_dir = apps_dir / f"{folder_name}.app"
    contents = app_dir / "Contents"
    macos = contents / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)

    plist_data = {
        "CFBundleDisplayName": display_name,
        "CFBundleName": display_name,
        "CFBundleShortVersionString": version,
        "CFBundleIdentifier": bundle_id,
        "LSMinimumSystemVersion": "13.0",
        "CFBundleExecutable": executable_name,
    }
    plist_path = contents / "Info.plist"
    with open(plist_path, "wb") as fp:
        plistlib.dump(plist_data, fp)

    # Little-endian 64-bit Mach-O header with CPU_TYPE_ARM64 (0x0100000C)
    exec_path = macos / executable_name
    exec_path.write_bytes(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + b"\x00" * 64)
    return app_dir, plist_path


def _sample_app_metadata(**overrides):
    data = {
        "name": "SampleApp",
        "version": "1.2.3",
        "bundle_id": "com.example.sampleapp",
        "min_os": "13.0",
        "architecture": "Apple Silicon (arm64)",
        "developer": "Example Corp",
        "app_size_bytes": 12 * MB,
    }
    data.update(overrides)
    return data


# ===========================================================================
# 1. System_Inspector/cache.py
# ===========================================================================


class TestMetadataCache:
    def test_save_and_load_roundtrip_and_permissions(self, tmp_path):
        cache_data = CACHE.empty_metadata_cache()
        CACHE.set_cached_app_metadata(
            cache_data,
            "/Applications/Sample.app",
            mtime_ns=111_000,
            plist_mtime_ns=222_000,
            metadata=_sample_app_metadata(),
        )
        CACHE.set_cached_signature(
            cache_data,
            "/usr/local/bin/sample-daemon",
            mtime_ns=333_000,
            size=4096,
            developer="Example Corp",
        )

        saved = CACHE.save_metadata_cache(cache_data, home_dir=str(tmp_path))
        assert saved is True

        cache_dir = tmp_path / ".file_cleanup"
        cache_file = cache_dir / "metadata_cache.json"
        assert cache_dir.is_dir()
        assert cache_file.is_file()

        dir_mode = stat.S_IMODE(os.lstat(cache_dir).st_mode)
        file_mode = stat.S_IMODE(os.lstat(cache_file).st_mode)
        assert dir_mode == 0o700
        assert file_mode == 0o600

        loaded = CACHE.load_metadata_cache(home_dir=str(tmp_path))
        assert loaded["version"] == CACHE.CACHE_VERSION
        hit_app = CACHE.get_cached_app_metadata(
            loaded, "/Applications/Sample.app", mtime_ns=111_000, plist_mtime_ns=222_000
        )
        assert hit_app == _sample_app_metadata()
        hit_sig = CACHE.get_cached_signature(
            loaded, "/usr/local/bin/sample-daemon", mtime_ns=333_000, size=4096
        )
        assert hit_sig == "Example Corp"

    def test_load_missing_corrupt_and_wrong_version_returns_empty(self, tmp_path):
        # Missing file
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

        cache_dir = tmp_path / ".file_cleanup"
        cache_dir.mkdir(mode=0o700)
        cache_file = cache_dir / "metadata_cache.json"

        # Corrupt JSON
        cache_file.write_text("{not valid json", encoding="utf-8")
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

        # Non-dict JSON
        cache_file.write_text("[]", encoding="utf-8")
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

        # Wrong cache version
        cache_file.write_text(
            json.dumps({"version": CACHE.CACHE_VERSION + 99, "apps": {"a": {}}, "signatures": {}}),
            encoding="utf-8",
        )
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

        # Invalid section types
        cache_file.write_text(
            json.dumps({"version": CACHE.CACHE_VERSION, "apps": [], "signatures": {}}),
            encoding="utf-8",
        )
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

    def test_symlinked_cache_dir_refused(self, tmp_path):
        real_target_dir = tmp_path / "real_dir"
        real_target_dir.mkdir()
        (real_target_dir / "metadata_cache.json").write_text(
            json.dumps({"version": CACHE.CACHE_VERSION, "apps": {"x": {}}, "signatures": {}}),
            encoding="utf-8",
        )
        symlink_dir = tmp_path / ".file_cleanup"
        symlink_dir.symlink_to(real_target_dir)

        assert CACHE.save_metadata_cache(CACHE.empty_metadata_cache(), home_dir=str(tmp_path)) is False
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

    def test_symlinked_cache_file_refused(self, tmp_path):
        outside_file = tmp_path / "outside.json"
        outside_file.write_text(
            json.dumps(
                {
                    "version": CACHE.CACHE_VERSION,
                    "apps": {"/Applications/X.app": _sample_app_metadata()},
                    "signatures": {},
                }
            ),
            encoding="utf-8",
        )
        cache_dir = tmp_path / ".file_cleanup"
        cache_dir.mkdir(mode=0o700)
        symlink_file = cache_dir / "metadata_cache.json"
        symlink_file.symlink_to(outside_file)

        assert CACHE.save_metadata_cache(CACHE.empty_metadata_cache(), home_dir=str(tmp_path)) is False
        assert CACHE.load_metadata_cache(home_dir=str(tmp_path)) == CACHE.empty_metadata_cache()

    def test_app_metadata_invalidation_and_corrupt_field_rejection(self):
        cache_data = CACHE.empty_metadata_cache()
        app_path = "/Applications/Sample.app"
        CACHE.set_cached_app_metadata(
            cache_data,
            app_path,
            mtime_ns=1000,
            plist_mtime_ns=2000,
            metadata=_sample_app_metadata(),
        )

        # Exact match hits
        assert CACHE.get_cached_app_metadata(cache_data, app_path, 1000, 2000) == _sample_app_metadata()
        # Changing either mtime misses
        assert CACHE.get_cached_app_metadata(cache_data, app_path, 1001, 2000) is None
        assert CACHE.get_cached_app_metadata(cache_data, app_path, 1000, 2001) is None

        # Reject corrupt app_size_bytes types (bool, negative, string)
        for bad_size in (True, False, -1, "1024", 12.5, None):
            corrupt = CACHE.empty_metadata_cache()
            corrupt["apps"][app_path] = {
                "mtime_ns": 1000,
                "plist_mtime_ns": 2000,
                **_sample_app_metadata(app_size_bytes=bad_size),
            }
            assert CACHE.get_cached_app_metadata(corrupt, app_path, 1000, 2000) is None

        # Reject non-str architecture and developer
        for field_name, bad_val in (
            ("architecture", 64),
            ("architecture", None),
            ("developer", ["Apple"]),
            ("developer", 42),
            ("name", None),
        ):
            corrupt = CACHE.empty_metadata_cache()
            corrupt["apps"][app_path] = {
                "mtime_ns": 1000,
                "plist_mtime_ns": 2000,
                **_sample_app_metadata(**{field_name: bad_val}),
            }
            assert CACHE.get_cached_app_metadata(corrupt, app_path, 1000, 2000) is None

    def test_signature_invalidation(self):
        cache_data = CACHE.empty_metadata_cache()
        exec_path = "/usr/local/bin/helper"
        CACHE.set_cached_signature(cache_data, exec_path, mtime_ns=5000, size=2048, developer="Acme Inc")

        assert CACHE.get_cached_signature(cache_data, exec_path, 5000, 2048) == "Acme Inc"
        assert CACHE.get_cached_signature(cache_data, exec_path, 5001, 2048) is None
        assert CACHE.get_cached_signature(cache_data, exec_path, 5000, 2049) is None

        # Corrupt developer type rejected
        cache_data["signatures"][exec_path]["developer"] = 12345
        assert CACHE.get_cached_signature(cache_data, exec_path, 5000, 2048) is None

    def test_concurrent_saves_preserve_all_apps_and_signatures(self, tmp_path):
        num_app_threads = 6
        num_sig_threads = 6
        total_threads = num_app_threads + num_sig_threads
        barrier = threading.Barrier(total_threads)
        results = []
        errors = []
        lock = threading.Lock()

        def write_app(idx: int):
            try:
                barrier.wait(timeout=5)
                payload = {"apps": {}}
                CACHE.set_cached_app_metadata(
                    payload,
                    f"/Applications/App{idx}.app",
                    mtime_ns=1000 + idx,
                    plist_mtime_ns=2000 + idx,
                    metadata=_sample_app_metadata(name=f"App{idx}", app_size_bytes=(idx + 1) * MB),
                )
                ok = CACHE.save_metadata_cache(payload, home_dir=str(tmp_path))
                with lock:
                    results.append(ok)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        def write_sig(idx: int):
            try:
                barrier.wait(timeout=5)
                payload = {"signatures": {}}
                CACHE.set_cached_signature(
                    payload,
                    f"/usr/local/bin/daemon{idx}",
                    mtime_ns=3000 + idx,
                    size=512 + idx,
                    developer=f"Vendor {idx}",
                )
                ok = CACHE.save_metadata_cache(payload, home_dir=str(tmp_path))
                with lock:
                    results.append(ok)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [
            *[threading.Thread(target=write_app, args=(i,)) for i in range(num_app_threads)],
            *[threading.Thread(target=write_sig, args=(i,)) for i in range(num_sig_threads)],
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert not errors
        assert len(results) == total_threads
        assert all(results)

        loaded = CACHE.load_metadata_cache(home_dir=str(tmp_path))
        assert len(loaded["apps"]) == num_app_threads
        assert len(loaded["signatures"]) == num_sig_threads
        for i in range(num_app_threads):
            hit = CACHE.get_cached_app_metadata(
                loaded, f"/Applications/App{i}.app", 1000 + i, 2000 + i
            )
            assert hit is not None
            assert hit["name"] == f"App{i}"
            assert hit["app_size_bytes"] == (i + 1) * MB
        for i in range(num_sig_threads):
            sig = CACHE.get_cached_signature(
                loaded, f"/usr/local/bin/daemon{i}", 3000 + i, 512 + i
            )
            assert sig == f"Vendor {i}"

    def test_batch_dir_sizes_du_parsing_and_error_handling(self, tmp_path, monkeypatch):
        parent = tmp_path / "Caches"
        parent.mkdir()
        child_a = parent / "AppA"
        child_b = parent / "AppB"

        du_stdout = (
            f"1024\t{child_a}/\n"
            f"2048\t{child_b}\n"
            "notanumber\t/ignored\n"
            "-10\t/negative\n"
            "no_tab_line\n"
            f"3072\t{parent}/\n"
        )
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return SimpleNamespace(returncode=0, stdout=du_stdout, stderr="")

        monkeypatch.setattr(CACHE.subprocess, "run", fake_run)
        parsed = CACHE.batch_dir_sizes_du(str(parent))

        assert len(calls) == 1
        assert calls[0][0] == ["du", "-k", "-d", "1", str(parent)]
        assert calls[0][1]["shell"] is False
        assert parsed == {
            os.path.normpath(str(child_a)): 1024 * 1024,
            os.path.normpath(str(child_b)): 2048 * 1024,
            os.path.normpath(str(parent)): 3072 * 1024,
        }

        # Timeout returns {}
        def raise_timeout(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)

        monkeypatch.setattr(CACHE.subprocess, "run", raise_timeout)
        assert CACHE.batch_dir_sizes_du(str(parent)) == {}

        # OSError returns {}
        def raise_oserror(cmd, **kwargs):
            raise OSError("du unavailable")

        monkeypatch.setattr(CACHE.subprocess, "run", raise_oserror)
        assert CACHE.batch_dir_sizes_du(str(parent)) == {}

        # Missing directory returns {} without invoking subprocess.run
        def fail_if_called(cmd, **kwargs):
            pytest.fail("subprocess.run should not be called for a missing directory")

        monkeypatch.setattr(CACHE.subprocess, "run", fail_if_called)
        assert CACHE.batch_dir_sizes_du(str(tmp_path / "does_not_exist")) == {}


# ===========================================================================
# 2. Zero duplicate `du` & precomputed size reuse
# ===========================================================================


class TestZeroDuplicateDuAndPrecomputedReuse:
    def test_scan_user_caches_reuses_size_cache_without_subprocess(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        caches_dir = tmp_path / "Library" / "Caches"
        caches_dir.mkdir(parents=True)

        norm_root = os.path.normpath(str(caches_dir))
        big_child = os.path.normpath(str(caches_dir / "com.big.app"))
        small_child = os.path.normpath(str(caches_dir / "com.small.app"))
        nested_grandchild = os.path.normpath(str(caches_dir / "com.big.app" / "sub"))

        size_cache = {
            norm_root: 150 * MB,
            big_child: 120 * MB,
            small_child: 2 * MB,  # below default min_mb=5
            nested_grandchild: 50 * MB,  # not a direct child
        }

        def fail_subprocess(*args, **kwargs):
            pytest.fail("subprocess.run should not be called when size_cache is pre-populated")

        monkeypatch.setattr(FILES.subprocess, "run", fail_subprocess)

        total_bytes, entries = FILES.scan_user_caches(min_mb=5, size_cache=size_cache)
        assert total_bytes == 150 * MB
        assert len(entries) == 1
        assert entries[0]["name"] == "com.big.app"
        assert entries[0]["path"] == big_child
        assert entries[0]["size_bytes"] == 120 * MB
        assert entries[0]["size_mb"] == 120.0

    def test_scan_developer_caches_reuses_size_cache_without_du(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        brew_dir = tmp_path / "Library" / "Caches" / "Homebrew"
        npm_dir = tmp_path / ".npm"
        pip_dir = tmp_path / "Library" / "Caches" / "pip"
        for d in (brew_dir, npm_dir, pip_dir):
            d.mkdir(parents=True)

        size_cache = {
            os.path.normpath(str(brew_dir)): 400 * MB,
            os.path.normpath(str(npm_dir)): 50 * MB,
            os.path.normpath(str(pip_dir)): 512 * 1024,  # <= 1 MB, excluded
        }

        def fail_du(*args, **kwargs):
            pytest.fail("get_dir_size_fast_du should not be called when size_cache is pre-populated")

        monkeypatch.setattr(FILES, "get_dir_size_fast_du", fail_du)

        total_bytes, dev_entries = FILES.scan_developer_caches(size_cache=size_cache)
        assert total_bytes == 450 * MB
        assert [e["name"] for e in dev_entries] == ["Homebrew Cache", "npm Cache"]
        assert dev_entries[0]["size_bytes"] == 400 * MB
        assert dev_entries[1]["size_bytes"] == 50 * MB

    def test_get_installed_software_caches_codesign_and_sizes_and_invalidates_on_plist_change(
        self, tmp_path, monkeypatch
    ):
        apps_dir = tmp_path / "Applications"
        apps_dir.mkdir()
        app_dir, plist_path = _create_mock_app(
            apps_dir,
            folder_name="IsoApp",
            display_name="IsoApp",
            bundle_id="com.test.isolated.isoapp",
            version="1.0.0",
        )

        codesign_calls = []
        du_calls = []

        def fake_subprocess_run(cmd, **kwargs):
            if cmd and cmd[0] == "codesign":
                codesign_calls.append(cmd[-1])
                return SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="Authority=Developer ID Application: Iso Vendor (TEAM123)\n",
                )
            if cmd and cmd[0] == "mdls":
                return SimpleNamespace(
                    returncode=0,
                    stdout="\n".join("kMDItemLastUsedDate = 2026-10-01 00:00:00 +0000" for _ in cmd[3:]),
                    stderr="",
                )
            pytest.fail(f"Unexpected subprocess call: {cmd}")

        def fake_batch_du(parent_dir, timeout=20.0):
            du_calls.append(os.path.normpath(parent_dir))
            if os.path.normpath(parent_dir) == os.path.normpath(str(apps_dir)):
                return {
                    os.path.normpath(str(apps_dir)): 40 * MB,
                    os.path.normpath(str(app_dir)): 35 * MB,
                }
            return {}

        monkeypatch.setattr(SOFTWARE.subprocess, "run", fake_subprocess_run)
        monkeypatch.setattr(SOFTWARE, "batch_dir_sizes_du", fake_batch_du)
        monkeypatch.setattr(SOFTWARE, "index_library_directories", lambda home_dir=None: [])

        # First call: cold cache -> codesign and du called once
        first = SOFTWARE.get_installed_software(
            scan_dirs=[str(apps_dir)],
            use_cache=True,
            home_dir=str(tmp_path),
            mode="deep",
        )
        assert len(first) == 1
        assert first[0]["name"] == "IsoApp"
        assert first[0]["version"] == "1.0.0"
        assert first[0]["developer"] == "Iso Vendor"
        assert first[0]["app_size_bytes"] == 35 * MB
        assert len(codesign_calls) == 1
        assert len(du_calls) == 1

        # Second call: warm cache -> neither codesign nor du called
        second = SOFTWARE.get_installed_software(
            scan_dirs=[str(apps_dir)],
            use_cache=True,
            home_dir=str(tmp_path),
            mode="deep",
        )
        assert len(second) == 1
        assert second[0]["developer"] == "Iso Vendor"
        assert second[0]["app_size_bytes"] == 35 * MB
        assert len(codesign_calls) == 1
        assert len(du_calls) == 1

        # Mutate Info.plist content and bump mtime_ns -> invalidates cache
        old_st = os.stat(plist_path)
        with open(plist_path, "rb") as fp:
            pl = plistlib.load(fp)
        pl["CFBundleShortVersionString"] = "2.0.0"
        with open(plist_path, "wb") as fp:
            plistlib.dump(pl, fp)
        new_ns = old_st.st_mtime_ns + 5_000_000_000
        os.utime(plist_path, ns=(new_ns, new_ns))

        third = SOFTWARE.get_installed_software(
            scan_dirs=[str(apps_dir)],
            use_cache=True,
            home_dir=str(tmp_path),
            mode="deep",
        )
        assert len(third) == 1
        assert third[0]["version"] == "2.0.0"
        assert len(codesign_calls) == 2
        assert len(du_calls) == 2

    def test_get_installed_software_quick_mode_skips_uncached_library_walks(
        self, tmp_path, monkeypatch
    ):
        apps_dir = tmp_path / "Applications"
        apps_dir.mkdir()
        app_dir, _ = _create_mock_app(
            apps_dir,
            folder_name="QuickIsoApp",
            display_name="QuickIsoApp",
            bundle_id="com.test.isolated.quickisoapp",
        )
        lib_app_support = tmp_path / "Library" / "Application Support" / "QuickIsoApp"
        lib_app_support.mkdir(parents=True)
        (lib_app_support / "blob.dat").write_bytes(b"a" * 4096)

        du_parents = []
        phys_paths = []

        def fake_batch_du(parent_dir, timeout=20.0):
            norm_p = os.path.normpath(parent_dir)
            du_parents.append(norm_p)
            if norm_p == os.path.normpath(str(apps_dir)):
                return {os.path.normpath(str(app_dir)): 20 * MB}
            if norm_p == os.path.normpath(str(tmp_path / "Library" / "Application Support")):
                return {os.path.normpath(str(lib_app_support)): 15 * MB}
            return {}

        def spy_physical_size(path):
            phys_paths.append(os.path.normpath(path))
            return 4096

        monkeypatch.setattr(SOFTWARE, "batch_dir_sizes_du", fake_batch_du)
        monkeypatch.setattr(SOFTWARE, "get_physical_size", spy_physical_size)
        monkeypatch.setattr(SOFTWARE, "get_app_developer", lambda p: "Quick Vendor")
        monkeypatch.setattr(SOFTWARE, "get_last_used_dates", lambda paths: {p: "Never" for p in paths})

        # Quick mode with empty size_cache must NOT du or walk Library roots
        quick_res = SOFTWARE.get_installed_software(
            scan_dirs=[str(apps_dir)],
            use_cache=False,
            mode="quick",
            home_dir=str(tmp_path),
        )
        assert len(quick_res) == 1
        assert os.path.normpath(str(tmp_path / "Library" / "Application Support")) not in du_parents
        assert os.path.normpath(str(lib_app_support)) not in phys_paths
        assert quick_res[0]["data_size_mb"] == 0.0

        # Quick mode WITH pre-populated size_cache still reuses cached Library size without walking
        pre_sizes = {
            os.path.normpath(str(app_dir)): 20 * MB,
            os.path.normpath(str(lib_app_support)): 15 * MB,
        }
        quick_cached = SOFTWARE.get_installed_software(
            scan_dirs=[str(apps_dir)],
            size_cache=pre_sizes,
            use_cache=False,
            mode="quick",
            home_dir=str(tmp_path),
        )
        assert quick_cached[0]["data_size_mb"] == 15.0
        assert os.path.normpath(str(lib_app_support)) not in phys_paths

    def test_get_startup_items_caches_signatures_and_invalidates_on_binary_change(
        self, tmp_path, monkeypatch
    ):
        launch_agents = tmp_path / "Library" / "LaunchAgents"
        launch_agents.mkdir(parents=True)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        exec_file = bin_dir / "agent_bin"
        exec_file.write_bytes(b"initial-binary-content")

        plist_path = launch_agents / "com.test.agent.plist"
        with open(plist_path, "wb") as fp:
            plistlib.dump(
                {
                    "Label": "com.test.agent",
                    "ProgramArguments": [str(exec_file), "--daemon"],
                    "RunAtLoad": True,
                },
                fp,
            )

        codesign_calls = []

        def fake_run(cmd, **kwargs):
            if cmd and cmd[0] == "codesign":
                codesign_calls.append(cmd[-1])
                return SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="Authority=Developer ID Application: Startup Vendor (XYZ)\n",
                )
            pytest.fail(f"Unexpected subprocess call: {cmd}")

        monkeypatch.setattr(STARTUP, "get_launchctl_jobs", lambda: {})
        monkeypatch.setattr(STARTUP, "get_running_process_metrics", lambda pids: {})
        monkeypatch.setattr(STARTUP.subprocess, "run", fake_run)

        scan_dirs = [("user_agent", str(launch_agents))]

        # First run: cold cache -> codesign runs once
        first = STARTUP.get_startup_items(
            scan_dirs=scan_dirs, use_cache=True, home_dir=str(tmp_path)
        )
        assert len(first) == 1
        assert first[0]["developer"] == "Startup Vendor"
        assert len(codesign_calls) == 1

        # Second run: warm cache -> codesign skipped
        second = STARTUP.get_startup_items(
            scan_dirs=scan_dirs, use_cache=True, home_dir=str(tmp_path)
        )
        assert len(second) == 1
        assert second[0]["developer"] == "Startup Vendor"
        assert len(codesign_calls) == 1

        # Mutate binary (new size + bumped mtime) -> invalidates signature cache
        old_st = os.stat(exec_file)
        exec_file.write_bytes(b"updated-binary-content-longer")
        new_ns = old_st.st_mtime_ns + 5_000_000_000
        os.utime(exec_file, ns=(new_ns, new_ns))

        third = STARTUP.get_startup_items(
            scan_dirs=scan_dirs, use_cache=True, home_dir=str(tmp_path)
        )
        assert len(third) == 1
        assert third[0]["developer"] == "Startup Vendor"
        assert len(codesign_calls) == 2

    def test_lookup_precomputed_size_variants_and_validation(self, tmp_path):
        target_dir = tmp_path / "cache_dir"
        target_dir.mkdir()
        raw = str(target_dir) + "/"
        norm = os.path.normpath(raw)
        resolved = os.path.normpath(os.path.realpath(norm))

        assert CLEANER_BASE.lookup_precomputed_size(raw, {norm: 1024}) == 1024
        assert CLEANER_BASE.lookup_precomputed_size(raw, {resolved: 2048}) == 2048
        assert CLEANER_BASE.lookup_precomputed_size(raw, {raw: 4096}) == 4096
        assert CLEANER_BASE.lookup_precomputed_size(raw, {}) is None
        assert CLEANER_BASE.lookup_precomputed_size(raw, None) is None
        assert CLEANER_BASE.lookup_precomputed_size("", {norm: 10}) is None
        assert CLEANER_BASE.lookup_precomputed_size("/bad\x00path", {"/bad\x00path": 10}) is None
        assert CLEANER_BASE.lookup_precomputed_size(raw, {norm: True}) is None
        assert CLEANER_BASE.lookup_precomputed_size(raw, {norm: -5}) is None
        assert CLEANER_BASE.lookup_precomputed_size(raw, {norm: "100"}) is None

    def test_inspect_homebrew_reuses_precomputed_and_blocks_protected_and_symlinks(
        self, tmp_path, monkeypatch
    ):
        def fail_measure(path):
            pytest.fail(f"measure_directory_bytes should not be called: {path}")

        monkeypatch.setattr(HOMEBREW, "measure_directory_bytes", fail_measure)

        # 1. Normal cache dir reuses precomputed_sizes
        brew_cache = tmp_path / "Library" / "Caches" / "Homebrew"
        brew_cache.mkdir(parents=True)
        precomputed = {os.path.normpath(str(brew_cache)): 250 * MB}

        def runner_ok(exe, args):
            if args == ("--cache",):
                return _cmd_out("brew", args, stdout=f"{brew_cache}\n")
            if args == ("cleanup", "--dry-run"):
                return _cmd_out(
                    "brew",
                    args,
                    stdout=(
                        f"Would remove: {brew_cache}/foo.bottle.tar.gz (10MB)\n"
                        "==> This operation would free approximately 100MB of disk space.\n"
                    ),
                )
            pytest.fail(f"Unexpected brew args: {args}")

        cands = HOMEBREW.inspect_homebrew(
            home_dir=str(tmp_path), probe_runner=runner_ok, precomputed_sizes=precomputed
        )
        assert len(cands) == 1
        assert cands[0].size_bytes == 250 * MB
        assert cands[0].estimated_reclaim_bytes == 100 * 1000 * 1000

        # 2. Protected path still blocked even if present in precomputed_sizes
        protected_dir = tmp_path / "Documents"
        protected_dir.mkdir(exist_ok=True)
        protected_pre = {os.path.normpath(str(protected_dir)): 999 * MB}

        def runner_protected(exe, args):
            if args == ("--cache",):
                return _cmd_out("brew", args, stdout=f"{protected_dir}\n")
            pytest.fail("cleanup --dry-run should not run on protected cache path")

        blocked = HOMEBREW.inspect_homebrew(
            home_dir=str(tmp_path), probe_runner=runner_protected, precomputed_sizes=protected_pre
        )
        assert len(blocked) == 1
        assert blocked[0].protected is True
        assert blocked[0].disposition == "blocked"
        assert blocked[0].safety_tier == "D"
        assert blocked[0].size_bytes == 0

        # 3. Symlinked cache dir does NOT trust precomputed_sizes
        real_dir = tmp_path / "real_brew_target"
        real_dir.mkdir()
        link_cache = tmp_path / "Library" / "Caches" / "HomebrewLink"
        link_cache.symlink_to(real_dir)
        link_pre = {
            os.path.normpath(str(link_cache)): 500 * MB,
            os.path.normpath(str(real_dir)): 500 * MB,
        }

        def runner_symlink(exe, args):
            if args == ("--cache",):
                return _cmd_out("brew", args, stdout=f"{link_cache}\n")
            if args == ("cleanup", "--dry-run"):
                return _cmd_out(
                    "brew",
                    args,
                    stdout="==> This operation would free approximately 50MB of disk space.\n",
                )
            pytest.fail(f"Unexpected args: {args}")

        symlink_cands = HOMEBREW.inspect_homebrew(
            home_dir=str(tmp_path), probe_runner=runner_symlink, precomputed_sizes=link_pre
        )
        assert len(symlink_cands) == 1
        assert symlink_cands[0].size_bytes == 0

    def test_inspect_npm_reuses_precomputed_and_blocks_protected_and_symlinks(
        self, tmp_path, monkeypatch
    ):
        def fail_measure(path):
            pytest.fail(f"measure_directory_bytes should not be called: {path}")

        monkeypatch.setattr(NPM, "measure_directory_bytes", fail_measure)

        # 1. Normal npm cache dir reuses precomputed_sizes
        npm_cache = tmp_path / ".npm"
        npm_cache.mkdir()
        precomputed = {os.path.normpath(str(npm_cache)): 80 * MB}

        cands = NPM.inspect_npm(
            home_dir=str(tmp_path),
            probe_runner=lambda exe, args: _cmd_out("npm", args, stdout=f"{npm_cache}\n"),
            precomputed_sizes=precomputed,
        )
        assert len(cands) == 1
        assert cands[0].size_bytes == 80 * MB
        assert cands[0].recommended_action == "native_cleanup"

        # 2. Protected path still blocked even if in precomputed_sizes
        protected_dir = tmp_path / "Documents"
        protected_dir.mkdir(exist_ok=True)
        blocked = NPM.inspect_npm(
            home_dir=str(tmp_path),
            probe_runner=lambda exe, args: _cmd_out("npm", args, stdout=f"{protected_dir}\n"),
            precomputed_sizes={os.path.normpath(str(protected_dir)): 300 * MB},
        )
        assert len(blocked) == 1
        assert blocked[0].protected is True
        assert blocked[0].disposition == "blocked"
        assert blocked[0].size_bytes == 0

        # 3. Symlinked npm cache dir refused even when precomputed_sizes contains link & target
        real_npm = tmp_path / "real_npm"
        real_npm.mkdir()
        link_npm = tmp_path / "npm_link"
        link_npm.symlink_to(real_npm)
        symlink_res = NPM.inspect_npm(
            home_dir=str(tmp_path),
            probe_runner=lambda exe, args: _cmd_out("npm", args, stdout=f"{link_npm}\n"),
            precomputed_sizes={
                os.path.normpath(str(link_npm)): 200 * MB,
                os.path.normpath(str(real_npm)): 200 * MB,
            },
        )
        assert symlink_res == []

    def test_inspect_pip_reuses_precomputed_and_blocks_protected_and_symlinks(
        self, tmp_path, monkeypatch
    ):
        def fail_measure(path):
            pytest.fail(f"measure_directory_bytes should not be called: {path}")

        monkeypatch.setattr(PIP, "measure_directory_bytes", fail_measure)

        # 1. Installed pip3 reuses precomputed_sizes
        pip_cache = tmp_path / "Library" / "Caches" / "pip"
        pip_cache.mkdir(parents=True)
        precomputed = {os.path.normpath(str(pip_cache)): 90 * MB}

        def runner_pip(exe, args):
            if args == ("cache", "dir"):
                return _cmd_out(exe, args, stdout=f"{pip_cache}\n")
            if args == ("cache", "info"):
                return _cmd_out(exe, args, stdout="Package index page cache location: /x\nSize: 90 MB\n")
            pytest.fail(f"Unexpected pip args: {args}")

        cands = PIP.inspect_pip(
            home_dir=str(tmp_path), probe_runner=runner_pip, precomputed_sizes=precomputed
        )
        assert len(cands) == 1
        assert cands[0].size_bytes == 90 * MB
        assert cands[0].recommended_action == "native_cleanup"

        # 2. Protected path still blocked even if in precomputed_sizes
        protected_dir = tmp_path / "Desktop"
        protected_dir.mkdir(exist_ok=True)
        blocked = PIP.inspect_pip(
            home_dir=str(tmp_path),
            probe_runner=lambda exe, args: _cmd_out(exe, args, stdout=f"{protected_dir}\n"),
            precomputed_sizes={os.path.normpath(str(protected_dir)): 400 * MB},
        )
        assert len(blocked) == 1
        assert blocked[0].protected is True
        assert blocked[0].disposition == "blocked"
        assert blocked[0].size_bytes == 0

        # 3. Symlinked pip cache dir refused even if in precomputed_sizes
        real_pip = tmp_path / "real_pip"
        real_pip.mkdir()
        link_pip = tmp_path / "Library" / "Caches" / "pip_link"
        link_pip.symlink_to(real_pip)
        symlink_res = PIP.inspect_pip(
            home_dir=str(tmp_path),
            probe_runner=lambda exe, args: _cmd_out(
                exe, args, stdout=f"{link_pip}\n" if args == ("cache", "dir") else ""
            ),
            precomputed_sizes={
                os.path.normpath(str(link_pip)): 150 * MB,
                os.path.normpath(str(real_pip)): 150 * MB,
            },
        )
        assert symlink_res == []

    def test_inspect_orphaned_app_support_reuses_precomputed_and_guards_protected_and_symlinks(
        self, tmp_path, monkeypatch
    ):
        app_support = tmp_path / "Library" / "Application Support"
        app_support.mkdir(parents=True)

        orphan_dir = app_support / "OrphanedTool"
        orphan_dir.mkdir()

        # Protected directory under Application Support (Arc is in PROTECTED_HOME_SUBDIRS)
        protected_arc = app_support / "Arc"
        protected_arc.mkdir()
        (protected_arc / "profile.db").write_bytes(b"p" * 2048)

        # Symlinked directory under Application Support
        real_elsewhere = tmp_path / "external_dir"
        real_elsewhere.mkdir()
        symlink_dir = app_support / "SymlinkedTool"
        symlink_dir.symlink_to(real_elsewhere)

        measured_paths = []
        orig_measure = GENERIC_MACOS.measure_directory_bytes

        def spy_measure(path):
            measured_paths.append(os.path.normpath(path))
            return orig_measure(path)

        monkeypatch.setattr(GENERIC_MACOS, "measure_directory_bytes", spy_measure)
        monkeypatch.setattr(
            GENERIC_MACOS,
            "_load_app_support_batch_sizes",
            lambda root: pytest.fail("du batch fallback should not run when precomputed_sizes covers root"),
        )

        precomputed = {
            os.path.normpath(str(orphan_dir)): 75 * MB,
            os.path.normpath(str(protected_arc)): 500 * MB,
            os.path.normpath(str(symlink_dir)): 200 * MB,
            os.path.normpath(str(real_elsewhere)): 200 * MB,
        }

        policy = PolicyConfig(cache_min_meaningful_bytes=1024)
        cands = GENERIC_MACOS.inspect_orphaned_app_support(
            snapshot={"applications": [], "application_inventory": [], "startup_entries": []},
            home_dir=str(tmp_path),
            policy=policy,
            precomputed_sizes=precomputed,
        )

        by_name = {os.path.basename(c.target): c for c in cands}
        # OrphanedTool reused precomputed size without calling measure_directory_bytes
        assert "OrphanedTool" in by_name
        assert by_name["OrphanedTool"].size_bytes == 75 * MB
        assert os.path.normpath(str(orphan_dir)) not in measured_paths

        # SymlinkedTool completely skipped despite precomputed_sizes entry
        assert "SymlinkedTool" not in by_name

        # Protected Arc did NOT trust precomputed 500 MB and remains Tier D protected
        assert "Arc" in by_name
        assert by_name["Arc"].protected is True
        assert by_name["Arc"].safety_tier == "D"
        assert by_name["Arc"].recommended_action is None
        assert by_name["Arc"].size_bytes == 2048


# ===========================================================================
# 3. models/snapshot.py & Analysis/cleanup.py
# ===========================================================================


class TestSnapshotAndCleanupOptimization:
    def test_build_application_inventory_no_duplicate_labels_or_pids_when_display_differs_from_folder(
        self,
    ):
        installed_apps = [
            {
                "name": "Visual Studio Code",
                "version": "1.95.0",
                "bundle_id": "com.microsoft.VSCode",
                "path": "/Applications/Code.app",
                "app_size_bytes": 400 * MB,
                "total_size_mb": 450.0,
                "architecture": "Apple Silicon (arm64)",
                "developer": "Microsoft Corporation",
                "last_used": "2026-10-01",
                "type": "user_app",
                "associated_paths": [{"path": "/Users/u/Library/Caches/Code", "size_mb": 50.0}],
            }
        ]
        startup_entries = [
            {
                "label": "com.microsoft.code.helper",
                "executable": "/Applications/Code.app/Contents/MacOS/Electron",
                "matching_pids": [501, 502],
                "is_running": True,
                "cpu": 1.2,
                "mem": 0.8,
                "developer": "Microsoft Corporation",
                "type": "user_agent",
            }
        ]

        inventory = SNAPSHOT.build_application_inventory(
            installed_apps=installed_apps,
            grouped_running_apps=[],
            startup_entries=startup_entries,
        )

        assert len(inventory) == 1
        item = inventory[0]
        assert item["name"] == "Code"
        assert item["display_name"] == "Visual Studio Code"
        assert item["startup"] is True
        assert item["startup_labels"] == ["com.microsoft.code.helper"]
        assert item["matching_pids"] == [501, 502]

    def test_build_snapshot_modes_validation_worker_parity_keys_and_callbacks(
        self, tmp_path, monkeypatch
    ):
        recorded_calls = {"startup": [], "files": [], "software": []}

        def fake_system_stats():
            return F.system_data()

        def fake_processes():
            return F.processes()

        def fake_startup(use_cache=False, max_workers=1, home_dir=None):
            recorded_calls["startup"].append(
                {"use_cache": use_cache, "max_workers": max_workers, "home_dir": home_dir}
            )
            return [F.startup_entry(label="com.example.syncagent")]

        def fake_files(mode="deep", size_cache=None, max_workers=1):
            recorded_calls["files"].append(
                {"mode": mode, "max_workers": max_workers, "has_size_cache": isinstance(size_cache, dict)}
            )
            return F.files_data()

        def fake_software(scan_dirs=None, size_cache=None, use_cache=False, max_workers=1, mode="deep", home_dir=None):
            recorded_calls["software"].append(
                {
                    "scan_dirs": scan_dirs,
                    "mode": mode,
                    "use_cache": use_cache,
                    "max_workers": max_workers,
                    "home_dir": home_dir,
                }
            )
            return [F.normal_app(), F.resource_heavy_app()]

        monkeypatch.setattr(SNAPSHOT, "get_system_stats", fake_system_stats)
        monkeypatch.setattr(SNAPSHOT, "get_processes", fake_processes)
        monkeypatch.setattr(SNAPSHOT, "get_startup_items", fake_startup)
        monkeypatch.setattr(SNAPSHOT, "get_file_cleanup_snapshot", fake_files)
        monkeypatch.setattr(SNAPSHOT, "get_installed_software", fake_software)

        # Invalid mode and invalid max_workers raise ValueError
        with pytest.raises(ValueError, match="Invalid snapshot mode"):
            SNAPSHOT.build_snapshot(mode="turbo")
        with pytest.raises(ValueError, match="max_workers"):
            SNAPSHOT.build_snapshot(max_workers=True)

        # Compare max_workers=1 vs max_workers=4 parity + callbacks + exact 8 keys
        stages_1 = []
        snap_1 = SNAPSHOT.build_snapshot(
            mode="deep",
            use_cache=False,
            max_workers=1,
            home_dir=str(tmp_path),
            progress_callback=stages_1.append,
        )

        stages_4 = []
        snap_4 = SNAPSHOT.build_snapshot(
            mode="deep",
            use_cache=False,
            max_workers=4,
            home_dir=str(tmp_path),
            progress_callback=stages_4.append,
        )

        expected_keys = {
            "timestamp",
            "system",
            "processes",
            "grouped_apps",
            "applications",
            "application_inventory",
            "startup_entries",
            "files",
        }
        assert set(snap_1.keys()) == expected_keys
        assert set(snap_4.keys()) == expected_keys

        expected_stages = {"system_stats", "processes", "startup", "files", "software"}
        assert set(stages_1) == expected_stages
        assert set(stages_4) == expected_stages

        # Parity across all fields other than timestamp
        snap_1_cmp = {k: v for k, v in snap_1.items() if k != "timestamp"}
        snap_4_cmp = {k: v for k, v in snap_4.items() if k != "timestamp"}
        assert snap_1_cmp == snap_4_cmp

        # Verify get_startup_items received use_cache, max_workers, home_dir
        assert recorded_calls["startup"][0] == {
            "use_cache": False,
            "max_workers": 1,
            "home_dir": str(tmp_path),
        }
        assert recorded_calls["startup"][1] == {
            "use_cache": False,
            "max_workers": 4,
            "home_dir": str(tmp_path),
        }

        # Verify mode="quick" forwarded cleanly
        snap_quick = SNAPSHOT.build_snapshot(
            mode="quick",
            use_cache=True,
            max_workers=2,
            home_dir=str(tmp_path),
        )
        assert set(snap_quick.keys()) == expected_keys
        assert recorded_calls["files"][-1]["mode"] == "quick"
        assert recorded_calls["software"][-1]["mode"] == "quick"
        assert recorded_calls["startup"][-1]["use_cache"] is True
        assert recorded_calls["startup"][-1]["max_workers"] == 2

    def test_analyze_cleanup_intelligence_worker_parity_and_quick_mode_orphan_skip(
        self, tmp_path, monkeypatch
    ):
        # Create isolated vendor caches in tmp_path
        brew_cache = tmp_path / "Library" / "Caches" / "Homebrew"
        npm_cache = tmp_path / ".npm"
        pip_cache = tmp_path / "Library" / "Caches" / "pip"
        for d in (brew_cache, npm_cache, pip_cache):
            d.mkdir(parents=True)

        snapshot = {
            "system": F.system_data(),
            "applications": [F.normal_app()],
            "application_inventory": [],
            "startup_entries": [],
            "files": {
                "summary": {},
                "caches": [],
                "downloads": {"installers": [], "archives": [], "old_files": []},
                "developer_caches": [
                    {"name": "Homebrew Cache", "path": str(brew_cache), "size_bytes": 120 * MB, "size_mb": 120.0},
                    {"name": "npm Cache", "path": str(npm_cache), "size_bytes": 90 * MB, "size_mb": 90.0},
                    {"name": "pip Cache", "path": str(pip_cache), "size_bytes": 110 * MB, "size_mb": 110.0},
                ],
                "logs": [],
                "trash": [],
                "large_files": [],
            },
        }

        # Stagger vendor delays so docker finishes fastest and homebrew finishes slowest;
        # deterministic ordering (homebrew, npm, pip, docker) must still match max_workers=1.
        def staggered_probe_runner(exe, args):
            t_args = tuple(args)
            if exe == "brew":
                time.sleep(0.03)
                if t_args == ("--cache",):
                    return _cmd_out("brew", t_args, stdout=f"{brew_cache}\n")
                if t_args == ("cleanup", "--dry-run"):
                    return _cmd_out(
                        "brew",
                        t_args,
                        stdout="==> This operation would free approximately 120MB of disk space.\n",
                    )
            if exe == "npm":
                time.sleep(0.02)
                return _cmd_out("npm", t_args, stdout=f"{npm_cache}\n")
            if exe in ("pip3", "pip"):
                time.sleep(0.01)
                if t_args == ("cache", "dir"):
                    return _cmd_out(exe, t_args, stdout=f"{pip_cache}\n")
                if t_args == ("cache", "info"):
                    return _cmd_out(exe, t_args, stdout="Size: 110 MB\n")
            if exe == "docker":
                if t_args == ("system", "df", "--format", "{{json .}}"):
                    line = json.dumps(
                        {
                            "Type": "Build Cache",
                            "TotalCount": "5",
                            "Active": "0",
                            "Size": "100MB",
                            "Reclaimable": "100MB (100%)",
                        }
                    )
                    return _cmd_out("docker", t_args, stdout=line + "\n")
                return _cmd_out("docker", t_args, stdout="24.0.0\n")
            return _cmd_out(exe, t_args, not_found=True)

        orphan_calls = []
        observed_vendor_orders = []
        orig_merge = CLEANUP._merge_and_deduplicate_candidates

        def spy_merge(tagged_candidates, home_dir=None):
            vendor_sources = [
                (cand.source or "").lower()
                for origin, cand in tagged_candidates
                if origin == "vendor"
            ]
            observed_vendor_orders.append(vendor_sources)
            return orig_merge(tagged_candidates, home_dir=home_dir)

        def spy_orphans(snap, home_dir=None, policy=None, now=None, precomputed_sizes=None):
            orphan_calls.append(precomputed_sizes)
            return []

        monkeypatch.setattr(CLEANUP, "_merge_and_deduplicate_candidates", spy_merge)
        monkeypatch.setattr(CLEANUP, "inspect_orphaned_app_support", spy_orphans)
        monkeypatch.setattr(CLEANUP, "inspect_device_backups", lambda home_dir=None, now=None: [])

        # Invalid mode / max_workers rejected
        with pytest.raises(ValueError):
            CLEANUP.analyze_cleanup_intelligence(snapshot, mode="invalid")
        with pytest.raises(ValueError):
            CLEANUP.analyze_cleanup_intelligence(snapshot, max_workers=False)

        # Deterministic parity between max_workers=1 and max_workers=4
        res_1 = CLEANUP.analyze_cleanup_intelligence(
            snapshot,
            home_dir=str(tmp_path),
            probe_runner=staggered_probe_runner,
            max_workers=1,
            mode="deep",
        )
        res_4 = CLEANUP.analyze_cleanup_intelligence(
            snapshot,
            home_dir=str(tmp_path),
            probe_runner=staggered_probe_runner,
            max_workers=4,
            mode="deep",
        )

        # Exact deterministic vendor order (homebrew, npm, pip, docker) regardless of worker completion timing
        assert observed_vendor_orders[0] == ["homebrew", "npm", "pip", "docker"]
        assert observed_vendor_orders[1] == ["homebrew", "npm", "pip", "docker"]
        assert res_1["summary"] == res_4["summary"]
        assert [c.to_dict() for c in res_1["actionable"]] == [
            c.to_dict() for c in res_4["actionable"]
        ]
        assert [c.to_dict() for c in res_1["all_scored"]] == [
            c.to_dict() for c in res_4["all_scored"]
        ]
        # Both deep runs invoked inspect_orphaned_app_support
        assert len(orphan_calls) == 2

        # Quick mode skips inspect_orphaned_app_support when App Support sizes are absent
        orphan_calls.clear()
        CLEANUP.analyze_cleanup_intelligence(
            snapshot,
            home_dir=str(tmp_path),
            include_vendor_probes=False,
            include_local_inspections=True,
            max_workers=1,
            mode="quick",
        )
        assert orphan_calls == []

        # Quick mode DOES run inspect_orphaned_app_support when App Support sizes are precomputed
        app_support_entry = tmp_path / "Library" / "Application Support" / "OldTool"
        snap_with_app_support = {
            **snapshot,
            "files": {
                **snapshot["files"],
                "_dir_sizes": {os.path.normpath(str(app_support_entry)): 80 * MB},
            },
        }
        CLEANUP.analyze_cleanup_intelligence(
            snap_with_app_support,
            home_dir=str(tmp_path),
            include_vendor_probes=False,
            include_local_inspections=True,
            max_workers=1,
            mode="quick",
        )
        assert len(orphan_calls) == 1


# ===========================================================================
# 4. main.py & benchmarks/scan_performance.py
# ===========================================================================


class TestCLIFlagsAndBenchmarkComparison:
    def test_cli_quick_deep_conflict_and_invalid_workers(self, capsys):
        # --quick + --deep conflict (text)
        rc = CLI.main(["--quick", "--deep"])
        assert rc == 1
        captured = capsys.readouterr()
        assert "Cannot combine --quick and --deep" in captured.err

        # --quick + --deep conflict (JSON)
        rc_json = CLI.main(["--quick", "--deep", "--json"])
        assert rc_json == 1
        captured_json = capsys.readouterr()
        payload = json.loads(captured_json.out)
        assert payload["success"] is False
        assert "Cannot combine --quick and --deep" in payload["error"]

        # --workers 0 (text)
        rc_w0 = CLI.main(["--workers", "0"])
        assert rc_w0 == 1
        captured_w0 = capsys.readouterr()
        assert "--workers must be an integer >= 1" in captured_w0.err

        # --workers 0 (JSON)
        rc_w0_json = CLI.main(["--workers", "0", "--json"])
        assert rc_w0_json == 1
        payload_w0 = json.loads(capsys.readouterr().out)
        assert payload_w0["success"] is False
        assert "--workers must be an integer >= 1" in payload_w0["error"]

    def test_cli_forwards_quick_no_cache_workers_and_emits_substage_progress(
        self, monkeypatch, capsys
    ):
        forwarded = {}

        def fake_build_snapshot(
            mode="deep", use_cache=True, max_workers=4, home_dir=None, progress_callback=None
        ):
            forwarded["mode"] = mode
            forwarded["use_cache"] = use_cache
            forwarded["max_workers"] = max_workers
            for stage in ("system_stats", "processes", "startup", "files", "software"):
                if progress_callback:
                    progress_callback(stage)
            return {
                "timestamp": "2026-12-28T00:00:00",
                "system": F.system_data(),
                "processes": [],
                "grouped_apps": [],
                "applications": [],
                "application_inventory": [],
                "startup_entries": [],
                "files": {
                    "summary": {},
                    "caches": [],
                    "downloads": {"installers": [], "archives": [], "old_files": []},
                    "developer_caches": [],
                    "logs": [],
                    "trash": [],
                    "large_files": [],
                },
            }

        monkeypatch.setattr(CLI, "build_snapshot", fake_build_snapshot)
        monkeypatch.setattr(CLI, "analyze_performance", lambda snap: [])
        monkeypatch.setattr(CLI, "analyze_cleanup", lambda snap: [])
        monkeypatch.setattr(CLI, "analyze_security", lambda snap: [])
        monkeypatch.setattr(
            CLI,
            "analyze_cleanup_intelligence",
            lambda snap, **kwargs: (
                forwarded.setdefault("intel_kwargs", kwargs),
                {
                    "actionable": [],
                    "review": [],
                    "informational": [],
                    "blocked": [],
                    "top_recommendations": [],
                    "all_scored": [],
                    "previews": [],
                    "disk_context": {},
                    "summary": {
                        "actionable_count": 0,
                        "review_count": 0,
                        "informational_count": 0,
                        "blocked_count": 0,
                        "actionable_reclaim_bytes": 0,
                        "immediate_reclaim_bytes": 0,
                        "staged_for_undo_bytes": 0,
                        "approximate_reclaim_count": 0,
                        "review_reclaim_bytes": 0,
                        "total_candidates": 0,
                    },
                },
            )[1],
        )

        rc = CLI.main(["--quick", "--no-cache", "--workers", "2", "--no-vendor-probes", "--json"])
        assert rc == 0
        captured = capsys.readouterr()

        # Forwarded into build_snapshot and analyze_cleanup_intelligence
        assert forwarded["mode"] == "quick"
        assert forwarded["use_cache"] is False
        assert forwarded["max_workers"] == 2
        assert forwarded["intel_kwargs"]["mode"] == "quick"
        assert forwarded["intel_kwargs"]["max_workers"] == 2

        # JSON stdout is clean and contains scan_mode
        report = json.loads(captured.out)
        assert report["scan_mode"] == "quick"

        # Sub-stage checkmarks emitted to stderr
        for stage in ("system_stats", "processes", "startup", "files", "software"):
            assert f"✓ {stage}" in captured.err

    def test_compare_performance_runs_and_format_comparison_report(self):
        baseline = {
            "timestamp": "2026-12-28T01:00:00Z",
            "mode": "deep",
            "max_workers": 1,
            "use_cache": False,
            "total_wall_seconds": 10.0,
            "total_cpu_seconds": 4.0,
            "peak_traced_bytes": 20 * MB,
            "peak_rss_bytes": 100 * MB,
            "stages": {
                "software": {
                    "wall_seconds": 6.0,
                    "cpu_seconds": 2.0,
                    "peak_traced_bytes": 10 * MB,
                    "skipped": False,
                },
                "files": {
                    "wall_seconds": 4.0,
                    "cpu_seconds": 2.0,
                    "peak_traced_bytes": 8 * MB,
                    "skipped": False,
                    "sub_stages": {
                        "user_caches": {
                            "wall_seconds": 2.0,
                            "cpu_seconds": 0.5,
                            "peak_traced_bytes": 2 * MB,
                            "skipped": False,
                        },
                        "large_files": {
                            "wall_seconds": 2.0,
                            "cpu_seconds": 1.5,
                            "peak_traced_bytes": 4 * MB,
                            "skipped": False,
                        },
                    },
                },
                "zero_stage": {
                    "wall_seconds": 0.0,
                    "cpu_seconds": 0.0,
                    "peak_traced_bytes": 0,
                    "skipped": False,
                },
                "only_in_baseline": {
                    "wall_seconds": 1.0,
                    "cpu_seconds": 0.2,
                    "peak_traced_bytes": MB,
                    "skipped": False,
                },
            },
        }
        current = {
            "timestamp": "2026-12-28T01:05:00Z",
            "mode": "deep",
            "max_workers": 4,
            "use_cache": True,
            "total_wall_seconds": 2.5,
            "total_cpu_seconds": 3.0,
            "peak_traced_bytes": 15 * MB,
            "peak_rss_bytes": 110 * MB,
            "stages": {
                "software": {
                    "wall_seconds": 1.5,
                    "cpu_seconds": 1.0,
                    "peak_traced_bytes": 8 * MB,
                    "skipped": False,
                },
                "files": {
                    "wall_seconds": 1.0,
                    "cpu_seconds": 2.0,
                    "peak_traced_bytes": 6 * MB,
                    "skipped": False,
                    "sub_stages": {
                        "user_caches": {
                            "wall_seconds": 0.5,
                            "cpu_seconds": 0.2,
                            "peak_traced_bytes": MB,
                            "skipped": False,
                        },
                        "large_files": {
                            "wall_seconds": 0.5,
                            "cpu_seconds": 0.5,
                            "peak_traced_bytes": 2 * MB,
                            "skipped": False,
                        },
                    },
                },
                "zero_stage": {
                    "wall_seconds": 0.0,
                    "cpu_seconds": 0.0,
                    "peak_traced_bytes": 0,
                    "skipped": False,
                },
                "only_in_current": {
                    "wall_seconds": 0.5,
                    "cpu_seconds": 0.1,
                    "peak_traced_bytes": MB,
                    "skipped": False,
                },
            },
        }

        comp = SP.compare_performance_runs(baseline, current)

        assert comp["wall_time"]["baseline_seconds"] == 10.0
        assert comp["wall_time"]["current_seconds"] == 2.5
        assert comp["wall_time"]["seconds"] == -7.5
        assert comp["wall_time"]["delta_seconds"] == -7.5
        assert comp["wall_time"]["percent_change"] == -75.0
        assert comp["wall_time"]["speedup_factor"] == 4.0

        assert comp["cpu_time"]["seconds"] == -1.0
        assert comp["cpu_time"]["percent_change"] == -25.0

        assert comp["peak_memory"]["traced_bytes"]["delta_bytes"] == -5 * MB
        assert comp["peak_memory"]["rss_bytes"]["delta_bytes"] == 10 * MB

        # Per-stage and sub-stage deltas
        assert comp["stages"]["software"]["speedup_factor"] == 4.0
        assert comp["stages"]["files"]["sub_stages"]["user_caches"]["speedup_factor"] == 4.0

        # Zero-baseline handling (0 -> 0 => 0% change, 1.0x speedup)
        assert comp["stages"]["zero_stage"]["wall_percent_change"] == 0.0
        assert comp["stages"]["zero_stage"]["speedup_factor"] == 1.0

        # Asymmetric stages handled cleanly
        assert comp["stages"]["only_in_baseline"]["current_skipped"] is True
        assert comp["stages"]["only_in_baseline"]["current_wall_seconds"] == 0.0
        assert comp["stages"]["only_in_baseline"]["speedup_factor"] is None
        assert comp["stages"]["only_in_baseline"]["wall_percent_change"] == -100.0

        assert comp["stages"]["only_in_current"]["baseline_skipped"] is True
        assert comp["stages"]["only_in_current"]["baseline_wall_seconds"] == 0.0
        assert comp["stages"]["only_in_current"]["wall_percent_change"] is None
        assert comp["stages"]["only_in_current"]["speedup_factor"] is None

        # Invalid inputs raise ValueError
        with pytest.raises(ValueError):
            SP.compare_performance_runs("not-a-dict", current)

        # Formatted report includes key metrics, speedup, sub-stages, and n/a for zero-baseline
        report_text = SP.format_comparison_report(comp)
        assert "SCAN PERFORMANCE COMPARISON REPORT" in report_text
        assert "4.00x" in report_text
        assert "-75.0%" in report_text
        assert "software" in report_text
        assert "├─ user_caches" in report_text
        assert "└─ large_files" in report_text
        assert "only_in_current" in report_text
        assert "n/a" in report_text

    def test_benchmark_cli_compare_flag_text_and_json(self, tmp_path, monkeypatch, capsys):
        baseline_payload = {
            "timestamp": "2026-12-28T00:00:00Z",
            "mode": "deep",
            "max_workers": 1,
            "use_cache": False,
            "total_wall_seconds": 8.0,
            "total_cpu_seconds": 3.0,
            "peak_traced_bytes": 10 * MB,
            "peak_rss_bytes": 80 * MB,
            "stages": {
                "software": {
                    "group": "collectors",
                    "wall_seconds": 6.0,
                    "pct_of_total": 75.0,
                    "cpu_seconds": 2.0,
                    "peak_traced_bytes": 5 * MB,
                    "skipped": False,
                },
            },
            "bottlenecks": [],
        }
        baseline_file = tmp_path / "baseline.json"
        baseline_file.write_text(json.dumps(baseline_payload), encoding="utf-8")

        captured_kwargs = []

        def fake_benchmark_scan(**kwargs):
            captured_kwargs.append(kwargs)
            return {
                "timestamp": "2026-12-28T00:05:00Z",
                "platform": "darwin",
                "read_only": True,
                "mode": kwargs.get("mode", "deep"),
                "max_workers": kwargs.get("max_workers", 4),
                "use_cache": kwargs.get("use_cache", True),
                "options": kwargs,
                "total_wall_seconds": 2.0,
                "total_cpu_seconds": 1.5,
                "total_user_cpu_seconds": 1.0,
                "total_sys_cpu_seconds": 0.5,
                "peak_traced_bytes": 6 * MB,
                "peak_rss_bytes": 70 * MB,
                "stages": {
                    "software": {
                        "group": "collectors",
                        "wall_seconds": 1.0,
                        "pct_of_total": 50.0,
                        "cpu_seconds": 0.5,
                        "peak_traced_bytes": 3 * MB,
                        "skipped": False,
                    },
                },
                "bottlenecks": [
                    {"stage": "software", "wall_seconds": 1.0, "pct_of_total": 50.0}
                ],
                "counts": {},
                "cprofile_top": None,
            }

        monkeypatch.setattr(SP, "benchmark_scan", fake_benchmark_scan)

        # Text output with --compare
        rc_text = SP.main(
            [
                "--mode",
                "quick",
                "--workers",
                "2",
                "--no-cache",
                "--no-vendor-probes",
                "--compare",
                str(baseline_file),
            ]
        )
        assert rc_text == 0
        out_text = capsys.readouterr().out
        assert "SCAN PERFORMANCE BENCHMARK REPORT" in out_text
        assert "SCAN PERFORMANCE COMPARISON REPORT" in out_text
        assert "4.00x" in out_text
        assert captured_kwargs[-1]["mode"] == "quick"
        assert captured_kwargs[-1]["max_workers"] == 2
        assert captured_kwargs[-1]["use_cache"] is False

        # JSON output with --compare
        rc_json = SP.main(["--no-vendor-probes", "--compare", str(baseline_file), "--json"])
        assert rc_json == 0
        out_json = json.loads(capsys.readouterr().out)
        assert "comparison" in out_json
        assert out_json["comparison"]["wall_time"]["speedup_factor"] == 4.0
        assert out_json["comparison"]["stages"]["software"]["speedup_factor"] == 6.0

        # Invalid --compare path returns exit code 1
        rc_missing = SP.main(["--compare", str(tmp_path / "missing.json"), "--json"])
        assert rc_missing == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["success"] is False

        # --workers 0 returns exit code 1
        rc_bad_workers = SP.main(["--workers", "0"])
        assert rc_bad_workers == 1
        assert "--workers must be an integer >= 1" in capsys.readouterr().err
