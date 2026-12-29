"""
tests/test_cleaners.py

Strictly read-only unit tests for the Stage C cleaner package:
- cleaners.base (run_readonly_probe, parse_human_size, measure_directory_bytes)
- cleaners.homebrew (parse_brew_dry_run_output, inspect_homebrew)
- cleaners.npm (parse_npm_cache_path, inspect_npm)
- cleaners.pip (parse_pip_cache_dir, parse_pip_cache_info, inspect_pip)
- cleaners.docker (parse_docker_system_df, inspect_docker)
- cleaners.generic_macos (inspect_device_backups, inspect_orphaned_app_support,
  enrich_candidates_with_recipes, build_preview_summary)
- cleaners lazy package exports (__all__, __getattr__, __dir__)

All tests use mocked probe_runner / subprocess.run / shutil.which, static fixtures,
and pytest tmp_path. Real binaries are NEVER invoked and real user files are NEVER touched.
"""

import datetime
import os
import subprocess
import time
import pytest

import cleaners
from Analysis.policy import PolicyConfig
from cleaners import base as cleaners_base
from cleaners import dev_tools as cleaners_dev_tools
from cleaners import docker as cleaners_docker
from cleaners import generic_macos as cleaners_macos
from cleaners import homebrew as cleaners_homebrew
from cleaners import npm as cleaners_npm
from cleaners import pip as cleaners_pip
from cleaners.base import (
    ALLOWED_READONLY_COMMANDS,
    CommandOutput,
    measure_directory_bytes,
    parse_human_size,
    run_readonly_probe,
)
from cleaners.docker import inspect_docker, parse_docker_system_df
from cleaners.generic_macos import (
    build_preview_summary,
    enrich_candidates_with_recipes,
    inspect_device_backups,
    inspect_orphaned_app_support,
)
from cleaners.homebrew import inspect_homebrew, parse_brew_dry_run_output
from cleaners.npm import inspect_npm, parse_npm_cache_path
from cleaners.pip import inspect_pip, parse_pip_cache_dir, parse_pip_cache_info
from models.cleanup_candidate import CleanupCandidate

FIXED_NOW = datetime.datetime(2026, 12, 11, 12, 0, 0)

EXPECTED_PREVIEW_KEYS = frozenset({
    "exact_target",
    "category",
    "source",
    "safety_tier",
    "evidence",
    "blockers",
    "estimated_reclaim_bytes",
    "confidence",
    "risk",
    "reversibility",
    "planned_action",
    "uses_native_vendor_tooling",
    "native_cleanup_id",
    "planned_command",
})


def _make_home(tmp_path):
    home = tmp_path / "home"
    for rel in (
        "Library/Caches",
        "Library/Application Support",
        "Library/Application Support/MobileSync/Backup",
        "Documents",
        "Downloads",
    ):
        (home / rel).mkdir(parents=True, exist_ok=True)
    return home


def _write_bytes(path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)


def _ok_output(exe, args, stdout="", stderr="", returncode=0):
    return CommandOutput(
        executable=exe,
        resolved_path=f"/mock/bin/{exe}",
        args=tuple(args),
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        not_found=False,
        error=None,
    )


def _not_found_output(exe, args):
    return CommandOutput(
        executable=exe,
        resolved_path=None,
        args=tuple(args),
        returncode=None,
        stdout="",
        stderr="",
        timed_out=False,
        not_found=True,
        error=f"Executable not found on PATH: {exe}",
    )


def _timeout_output(exe, args, timeout=10.0):
    return CommandOutput(
        executable=exe,
        resolved_path=f"/mock/bin/{exe}",
        args=tuple(args),
        returncode=None,
        stdout="",
        stderr="",
        timed_out=True,
        not_found=False,
        error=f"Read-only probe timed out after {timeout}s",
    )


# ===========================================================================
# 1. cleaners.base
# ===========================================================================


@pytest.mark.parametrize(
    "executable,args",
    [
        ("brew", ("cleanup",)),
        ("brew", ("cleanup", "--force")),
        ("brew", ("cleanup", "--dry-run", "-f")),
        ("npm", ("cache", "clean", "--force")),
        ("npm", ("cache", "verify")),
        ("docker", ("system", "prune")),
        ("docker", ("system", "prune", "-a", "--volumes")),
        ("docker", ("builder", "prune")),
        ("pip", ("cache", "purge")),
        ("pip3", ("cache", "purge")),
        ("pip", ("cache", "remove", "*")),
        ("pip3", ("cache", "remove", "requests")),
        ("pip", ("cache", "info", "--force")),
        ("pip3", ("cache", "dir", "--force")),
        ("rm", ("-rf", "/")),
        ("sh", ("-c", "echo hi")),
        ("brew", "--cache"),
        ("brew", b"--cache"),
        ("brew", ("--cache", 123)),
        (123, ("--cache",)),
    ],
)
def test_run_readonly_probe_rejects_non_allowlisted_commands(monkeypatch, executable, args):
    def _must_not_run(*a, **kw):
        raise AssertionError("subprocess.run / shutil.which must never be called for rejected commands")

    monkeypatch.setattr(cleaners_base.shutil, "which", _must_not_run)
    monkeypatch.setattr(cleaners_base.subprocess, "run", _must_not_run)

    with pytest.raises(ValueError):
        run_readonly_probe(executable, args)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": 0},
        {"timeout": -1.0},
        {"timeout": float("nan")},
        {"timeout": float("inf")},
        {"timeout": True},
        {"max_output_chars": -1},
        {"max_output_chars": True},
        {"max_output_chars": 1.5},
    ],
)
def test_run_readonly_probe_rejects_invalid_timeout_or_limit(monkeypatch, kwargs):
    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: f"/mock/{exe}")
    with pytest.raises(ValueError):
        run_readonly_probe("brew", ("--cache",), **kwargs)


def test_run_readonly_probe_happy_path_verifies_shell_false_and_utf8(monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="/Users/test/Library/Caches/Homebrew\n", stderr=""
        )

    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: f"/opt/homebrew/bin/{exe}")
    monkeypatch.setattr(cleaners_base.subprocess, "run", fake_run)

    out = run_readonly_probe("brew", ("--cache",), timeout=5.0, max_output_chars=1000)
    assert captured["cmd"] == ["/opt/homebrew/bin/brew", "--cache"]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["text"] is True
    assert captured["kwargs"]["encoding"] == "utf-8"
    assert captured["kwargs"]["errors"] == "replace"
    assert captured["kwargs"]["timeout"] == 5.0
    assert captured["kwargs"]["check"] is False

    assert out.executable == "brew"
    assert out.resolved_path == "/opt/homebrew/bin/brew"
    assert out.args == ("--cache",)
    assert out.returncode == 0
    assert out.stdout == "/Users/test/Library/Caches/Homebrew\n"
    assert out.stderr == ""
    assert out.timed_out is False
    assert out.not_found is False
    assert out.error is None
    assert out.to_dict()["args"] == ["--cache"]


def test_run_readonly_probe_not_found(monkeypatch):
    called = []
    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: None)
    monkeypatch.setattr(cleaners_base.subprocess, "run", lambda *a, **kw: called.append(a))

    out = run_readonly_probe("docker", ("system", "df"))
    assert called == []
    assert out.not_found is True
    assert out.timed_out is False
    assert out.resolved_path is None
    assert out.returncode is None
    assert "not found" in (out.error or "").lower()


def test_run_readonly_probe_timeout_and_truncation(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=2.0,
            output=b"partial-\xff-stdout-1234567890",
            stderr="partial-stderr-1234567890",
        )

    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: f"/usr/local/bin/{exe}")
    monkeypatch.setattr(cleaners_base.subprocess, "run", fake_run)

    out = run_readonly_probe("brew", ("cleanup", "--dry-run"), timeout=2.0, max_output_chars=12)
    assert out.timed_out is True
    assert out.not_found is False
    assert out.returncode is None
    assert len(out.stdout) == 12
    assert "\ufffd" in out.stdout
    assert out.stderr == "partial-stde"
    assert "timed out" in (out.error or "").lower()


def test_run_readonly_probe_oserror(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise PermissionError("Permission denied")

    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: f"/usr/local/bin/{exe}")
    monkeypatch.setattr(cleaners_base.subprocess, "run", fake_run)

    out = run_readonly_probe("npm", ("config", "get", "cache"))
    assert out.timed_out is False
    assert out.not_found is False
    assert out.returncode is None
    assert "Permission denied" in (out.error or "")


def test_run_readonly_probe_truncates_large_stdout_and_stderr(monkeypatch):
    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: f"/usr/local/bin/{exe}")
    monkeypatch.setattr(
        cleaners_base.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="A" * 500, stderr="E" * 500
        ),
    )

    out = run_readonly_probe("npm", ("--version",), max_output_chars=25)
    assert out.stdout == "A" * 25
    assert out.stderr == "E" * 25


def test_all_allowlisted_commands_accepted(monkeypatch):
    monkeypatch.setattr(cleaners_base.shutil, "which", lambda exe: f"/mock/{exe}")
    monkeypatch.setattr(
        cleaners_base.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr=""),
    )
    for exe, arg_sets in ALLOWED_READONLY_COMMANDS.items():
        for args in arg_sets:
            res = run_readonly_probe(exe, args)
            assert res.returncode == 0
            assert res.stdout == "ok"


@pytest.mark.parametrize("exe", ["pip", "pip3"])
@pytest.mark.parametrize("args", [("cache", "dir"), ("cache", "info"), ("--version",)])
def test_pip_allowlisted_readonly_commands_explicitly_accepted(monkeypatch, exe, args):
    monkeypatch.setattr(cleaners_base.shutil, "which", lambda e: f"/mock/bin/{e}")
    monkeypatch.setattr(
        cleaners_base.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(args=cmd, returncode=0, stdout="pip-ok", stderr=""),
    )
    res = run_readonly_probe(exe, args)
    assert res.executable == exe
    assert res.args == args
    assert res.returncode == 0
    assert res.stdout == "pip-ok"


@pytest.mark.parametrize(
    "text,expected",
    [
        ("0B", 0),
        ("0.0 GiB", 0),
        ("1B", 1),
        ("42 byte", 42),
        ("100 bytes", 100),
        ("1KB", 1_000),
        ("1MB", 1_000_000),
        ("1.5GB", 1_500_000_000),
        ("2.5 TB", 2_500_000_000_000),
        ("1PB", 10 ** 15),
        ("1KiB", 1024),
        ("1MiB", 1024 ** 2),
        ("1.5GiB", int(round(1.5 * (1024 ** 3)))),
        ("2 TiB", 2 * (1024 ** 4)),
        (".5MB", 500_000),
        ("  12.3 mb  ", 12_300_000),
    ],
)
def test_parse_human_size_valid(text, expected):
    assert parse_human_size(text) == expected


@pytest.mark.parametrize(
    "bad_text",
    [
        "",
        "   ",
        "-5MB",
        "-0.1GB",
        "NaN",
        "NaN MB",
        "inf",
        "Inf GB",
        "100",
        "100XB",
        "1.2.3MB",
        "1e5MB",
        "1" * 65 + "B",
        None,
        1234,
    ],
)
def test_parse_human_size_invalid(bad_text):
    assert parse_human_size(bad_text) is None  # type: ignore[arg-type]


def test_measure_directory_bytes_counts_real_files_and_skips_symlinks(tmp_path):
    target_dir = tmp_path / "measured"
    _write_bytes(target_dir / "a.bin", 100)
    _write_bytes(target_dir / "sub" / "b.bin", 250)

    # External files that must NEVER be counted through symlinks
    outside = tmp_path / "outside"
    _write_bytes(outside / "secret.bin", 50_000)
    _write_bytes(outside / "dir" / "deep.bin", 75_000)

    os.symlink(outside / "secret.bin", target_dir / "link_to_file.bin")
    os.symlink(outside / "dir", target_dir / "link_to_dir")
    os.symlink(target_dir, target_dir / "self_loop")

    assert measure_directory_bytes(str(target_dir)) == 350
    assert measure_directory_bytes(str(target_dir / "a.bin")) == 100

    # Root symlink returns 0
    root_link = tmp_path / "root_link"
    os.symlink(target_dir, root_link)
    assert measure_directory_bytes(str(root_link)) == 0

    # Missing / invalid inputs return 0
    assert measure_directory_bytes(str(tmp_path / "does_not_exist")) == 0
    assert measure_directory_bytes("") == 0
    assert measure_directory_bytes("/tmp/bad\x00path") == 0
    assert measure_directory_bytes(None) == 0  # type: ignore[arg-type]


# ===========================================================================
# 2. cleaners.homebrew
# ===========================================================================


def test_parse_brew_dry_run_output_summary_items_parens_ansi_and_dedup():
    stdout = "\n".join([
        "\x1b[32mWould remove:\x1b[0m /Users/u/Library/Caches/Homebrew/downloads/foo--1.0.tar.gz (12.3MB)",
        "Would remove: /Users/u/Library/Caches/Homebrew/downloads/foo--1.0.tar.gz (12.3MB)",  # duplicate
        "Would remove: /Users/u/Library/Caches/Homebrew/Cask/App (2025) (3,124 files, 56.2MB)",
        "Would remove: /Users/u/Library/Caches/Homebrew/downloads/Tool (beta).dmg",
        "Would remove: /Users/u/Library/Caches/Homebrew/downloads/one.pkg (1 file, 500KB)",
        "\x1b[34m==>\x1b[0m This operation would free approximately 1.2GB of disk space.",
    ])

    parsed = parse_brew_dry_run_output(stdout)
    assert parsed["eligible_count"] == 4
    assert parsed["eligible_paths"] == [
        "/Users/u/Library/Caches/Homebrew/downloads/foo--1.0.tar.gz",
        "/Users/u/Library/Caches/Homebrew/Cask/App (2025)",
        "/Users/u/Library/Caches/Homebrew/downloads/Tool (beta).dmg",
        "/Users/u/Library/Caches/Homebrew/downloads/one.pkg",
    ]
    assert parsed["reported_reclaim_bytes"] == 1_200_000_000
    assert parsed["item_bytes_sum"] == 12_300_000 + 56_200_000 + 500_000


def test_parse_brew_dry_run_output_30k_char_redos_guard():
    evil_line = "Would remove: /tmp/" + " (" * 15_000 + "10MB)"
    assert len(evil_line) > 30_000
    stdout = evil_line + "\nWould remove: /Users/u/Library/Caches/Homebrew/ok.tar.gz (2MB)\n"

    start = time.perf_counter()
    parsed = parse_brew_dry_run_output(stdout)
    elapsed = time.perf_counter() - start

    assert elapsed < 0.5
    assert parsed["eligible_count"] == 1
    assert parsed["eligible_paths"] == ["/Users/u/Library/Caches/Homebrew/ok.tar.gz"]
    assert parsed["item_bytes_sum"] == 2_000_000


def test_inspect_homebrew_reclaimable_happy_path(tmp_path):
    home = _make_home(tmp_path)
    brew_cache = home / "Library/Caches/Homebrew"
    _write_bytes(brew_cache / "downloads" / "pkg.tar.gz", 5_000)

    calls = []

    def probe_runner(exe, args):
        calls.append((exe, tuple(args)))
        if args == ("--cache",):
            return _ok_output("brew", args, stdout=f"{brew_cache}\n")
        if args == ("cleanup", "--dry-run"):
            return _ok_output(
                "brew",
                args,
                stdout=(
                    f"Would remove: {brew_cache}/downloads/pkg.tar.gz (1.5MB)\n"
                    "==> This operation would free approximately 150MB of disk space.\n"
                ),
            )
        raise AssertionError(f"Unexpected command: {exe} {args}")

    results = inspect_homebrew(home_dir=str(home), probe_runner=probe_runner)
    assert calls == [("brew", ("--cache",)), ("brew", ("cleanup", "--dry-run"))]
    assert len(results) == 1

    cand = results[0]
    assert cand.id == "vendor-homebrew-cleanup"
    assert cand.target == str(brew_cache)
    assert cand.target_type == "vendor_resource"
    assert cand.category == "vendor_managed_cache"
    assert cand.safety_tier == "A"
    assert cand.source == "Homebrew"
    assert cand.size_bytes == 5_000
    assert cand.estimated_reclaim_bytes == 150_000_000
    assert cand.reconstructible is True
    assert cand.protected is False
    assert cand.native_cleanup_available is True
    assert cand.native_cleanup_id == "homebrew_cleanup"
    assert cand.recommended_action == "native_cleanup"

    evidence_blob = " ".join(cand.evidence).lower()
    assert "120" in evidence_blob
    assert "specifically to homebrew" in evidence_blob
    assert "docs.brew.sh" in evidence_blob


def test_inspect_homebrew_zero_eligible_and_not_installed(tmp_path):
    home = _make_home(tmp_path)
    brew_cache = home / "Library/Caches/Homebrew"
    brew_cache.mkdir(parents=True, exist_ok=True)

    # 0 eligible items -> []
    def zero_probe(exe, args):
        if args == ("--cache",):
            return _ok_output("brew", args, stdout=f"{brew_cache}\n")
        return _ok_output("brew", args, stdout="")

    assert inspect_homebrew(home_dir=str(home), probe_runner=zero_probe) == []

    # brew not installed -> []
    assert inspect_homebrew(home_dir=str(home), probe_runner=_not_found_output) == []


@pytest.mark.parametrize("failure_mode", ["nonzero", "timeout"])
def test_inspect_homebrew_dry_run_error_or_timeout_returns_review(tmp_path, failure_mode):
    home = _make_home(tmp_path)
    brew_cache = home / "Library/Caches/Homebrew"
    _write_bytes(brew_cache / "item.bin", 4_096)

    def probe_runner(exe, args):
        if args == ("--cache",):
            return _ok_output("brew", args, stdout=f"{brew_cache}\n")
        if failure_mode == "nonzero":
            return _ok_output("brew", args, returncode=1, stderr="Error: lock busy")
        return _timeout_output("brew", args)

    results = inspect_homebrew(home_dir=str(home), probe_runner=probe_runner)
    assert len(results) == 1
    cand = results[0]
    assert cand.safety_tier == "B"
    assert cand.disposition == "review"
    assert cand.recommended_action == "review"
    assert cand.size_bytes == 4_096
    assert cand.estimated_reclaim_bytes == 0
    assert cand.protected is False
    assert cand.blockers


def test_inspect_homebrew_protected_cache_path_and_symlink_escape_blocked(tmp_path):
    home = _make_home(tmp_path)
    protected_docs = home / "Documents" / "Homebrew"
    protected_docs.mkdir(parents=True, exist_ok=True)

    # Case 1: direct protected path
    calls_direct = []

    def direct_probe(exe, args):
        calls_direct.append((exe, tuple(args)))
        return _ok_output("brew", args, stdout=f"{protected_docs}\n")

    res1 = inspect_homebrew(home_dir=str(home), probe_runner=direct_probe)
    assert calls_direct == [("brew", ("--cache",))]
    assert len(res1) == 1
    c1 = res1[0]
    assert c1.safety_tier == "D"
    assert c1.protected is True
    assert c1.disposition == "blocked"
    assert c1.recommended_action is None
    assert c1.reconstructible is False
    assert c1.native_cleanup_available is False
    assert c1.native_cleanup_id is None
    assert c1.size_bytes == 0
    assert c1.estimated_reclaim_bytes == 0
    assert c1.blockers

    # Case 2: symlink escape from ~/Library/Caches/Homebrew -> ~/Documents
    escape_link = home / "Library/Caches/Homebrew"
    os.symlink(home / "Documents", escape_link)

    def link_probe(exe, args):
        return _ok_output("brew", args, stdout=f"{escape_link}\n")

    res2 = inspect_homebrew(home_dir=str(home), probe_runner=link_probe)
    assert len(res2) == 1
    c2 = res2[0]
    assert c2.safety_tier == "D"
    assert c2.protected is True
    assert c2.disposition == "blocked"
    assert c2.recommended_action is None
    assert c2.reconstructible is False
    assert c2.native_cleanup_id is None
    assert c2.blockers


def test_inspect_homebrew_untrusted_stdout_never_walks_root_or_documents(tmp_path, monkeypatch):
    home = _make_home(tmp_path)
    brew_cache = home / "Library/Caches/Homebrew"
    safe_file = brew_cache / "safe.tar.gz"
    _write_bytes(safe_file, 2_048)
    _write_bytes(home / "Documents" / "important.pdf", 99_999)

    measured_paths = []
    real_measure = cleaners_homebrew.measure_directory_bytes

    def spy_measure(path):
        measured_paths.append(path)
        return real_measure(path)

    monkeypatch.setattr(cleaners_homebrew, "measure_directory_bytes", spy_measure)

    docs_path = str(home / "Documents")

    def probe_runner(exe, args):
        if args == ("--cache",):
            return _ok_output("brew", args, stdout=f"{brew_cache}\n")
        return _ok_output(
            "brew",
            args,
            stdout="\n".join([
                "Would remove: /",
                f"Would remove: {docs_path}",
                f"Would remove: {brew_cache}/../Documents/important.pdf",
                f"Would remove: {safe_file}",
            ]),
        )

    results = inspect_homebrew(home_dir=str(home), probe_runner=probe_runner)
    assert len(results) == 1
    assert results[0].estimated_reclaim_bytes == 2_048
    assert "/" not in measured_paths
    assert docs_path not in measured_paths
    assert all("Documents" not in p for p in measured_paths)


# ===========================================================================
# 3. cleaners.npm
# ===========================================================================


def test_parse_npm_cache_path_valid_and_rejected():
    assert parse_npm_cache_path("/Users/u/.npm\n") == "/Users/u/.npm"
    assert parse_npm_cache_path("\n  /Users/u/.npm/_cache  \nignored second line\n") == "/Users/u/.npm/_cache"
    assert parse_npm_cache_path("//Users/u/.npm") == "/Users/u/.npm"

    for bad in (
        "",
        "   \n  ",
        "undefined",
        "UNDEFINED",
        "null",
        "NULL",
        "relative/.npm",
        "./.npm",
        "/Users/u/.npm/../Documents",
        "/Users/u/.npm\x00evil",
        "/" + "a" * 4097,
        None,
        123,
    ):
        assert parse_npm_cache_path(bad) is None  # type: ignore[arg-type]


def test_inspect_npm_large_cache_recommends_verify_not_clean_force(tmp_path):
    home = _make_home(tmp_path)
    npm_cache = home / ".npm"
    _write_bytes(npm_cache / "_cacache" / "content.bin", 4_096)

    def probe_runner(exe, args):
        assert (exe, tuple(args)) == ("npm", ("config", "get", "cache"))
        return _ok_output("npm", args, stdout=f"{npm_cache}\n")

    results = inspect_npm(home_dir=str(home), probe_runner=probe_runner, min_report_bytes=1_024)
    assert len(results) == 1
    cand = results[0]
    assert cand.id == "vendor-npm-cache"
    assert cand.target == str(npm_cache)
    assert cand.safety_tier == "A"
    assert cand.category == "vendor_managed_cache"
    assert cand.recommended_action == "native_cleanup"
    assert cand.native_cleanup_available is True
    assert cand.native_cleanup_id == "npm_cache_verify"
    assert cand.reconstructible is True
    assert cand.protected is False
    assert cand.size_bytes == 4_096
    assert cand.estimated_reclaim_bytes == 4_096

    evidence_blob = " ".join(cand.evidence)
    assert "npm cache verify" in evidence_blob
    assert "NOT 'npm cache clean --force'" in evidence_blob
    assert "docs.npmjs.com" in evidence_blob


def test_inspect_npm_tiny_cache_returns_empty(tmp_path):
    home = _make_home(tmp_path)
    npm_cache = home / ".npm"
    _write_bytes(npm_cache / "tiny.bin", 128)

    results = inspect_npm(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{npm_cache}\n"),
        min_report_bytes=1_024,
    )
    assert results == []


def test_inspect_npm_missing_binary_with_and_without_fallback_dir(tmp_path):
    home = _make_home(tmp_path)

    # Without ~/.npm -> []
    assert inspect_npm(home_dir=str(home), probe_runner=_not_found_output, min_report_bytes=512) == []

    # With ~/.npm >= threshold -> Tier B review
    fallback = home / ".npm"
    _write_bytes(fallback / "blob.bin", 2_048)

    results = inspect_npm(home_dir=str(home), probe_runner=_not_found_output, min_report_bytes=512)
    assert len(results) == 1
    cand = results[0]
    assert cand.safety_tier == "B"
    assert cand.disposition == "review"
    assert cand.recommended_action == "review"
    assert cand.native_cleanup_available is False
    assert cand.native_cleanup_id is None
    assert cand.size_bytes == 2_048


def test_inspect_npm_protected_path_symlink_and_none_probe(tmp_path):
    home = _make_home(tmp_path)

    # Probe returns None -> []
    assert inspect_npm(home_dir=str(home), probe_runner=lambda exe, args: None) == []  # type: ignore[arg-type,return-value]

    # Direct protected path -> Tier D blocked
    protected_dir = home / "Documents" / "npm_cache"
    _write_bytes(protected_dir / "data.bin", 2_048)
    res_prot = inspect_npm(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{protected_dir}\n"),
        min_report_bytes=512,
    )
    assert len(res_prot) == 1
    c = res_prot[0]
    assert c.safety_tier == "D"
    assert c.protected is True
    assert c.disposition == "blocked"
    assert c.recommended_action is None
    assert c.reconstructible is False
    assert c.native_cleanup_available is False
    assert c.native_cleanup_id is None
    assert c.blockers

    # Symlink to protected path -> Tier D blocked
    sym_protected = home / ".npm_link_prot"
    os.symlink(home / "Documents", sym_protected)
    res_sym_prot = inspect_npm(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{sym_protected}\n"),
        min_report_bytes=512,
    )
    assert len(res_sym_prot) == 1
    assert res_sym_prot[0].safety_tier == "D"
    assert res_sym_prot[0].protected is True
    assert res_sym_prot[0].disposition == "blocked"
    assert res_sym_prot[0].recommended_action is None

    # Symlink to unprotected dir -> skipped ([])
    unprotected_real = home / "custom_npm_real"
    _write_bytes(unprotected_real / "blob.bin", 2_048)
    sym_unprot = home / ".npm_link_unprot"
    os.symlink(unprotected_real, sym_unprot)
    assert (
        inspect_npm(
            home_dir=str(home),
            probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{sym_unprot}\n"),
            min_report_bytes=512,
        )
        == []
    )


# ===========================================================================
# 3b. cleaners.pip
# ===========================================================================


def test_parse_pip_cache_dir_valid_and_rejected():
    assert parse_pip_cache_dir("/Users/u/Library/Caches/pip\n") == "/Users/u/Library/Caches/pip"
    assert (
        parse_pip_cache_dir("\n  \x1b[32m/Users/u/.cache/pip\x1b[0m  \nignored line\n")
        == "/Users/u/.cache/pip"
    )
    assert parse_pip_cache_dir("//Users/u/Library/Caches/pip") == "/Users/u/Library/Caches/pip"

    for bad in (
        "",
        "   \n  ",
        "none",
        "NONE",
        "null",
        "NULL",
        "disabled",
        "DISABLED",
        "relative/pip",
        "./pip",
        "/Users/u/Library/Caches/pip/../Documents",
        "/Users/u/../etc/passwd",
        "/Users/u/Library/Caches/pip\x00evil",
        "/" + "a" * 4096,
        "/" + "a" * 20_000,
        None,
        123,
    ):
        assert parse_pip_cache_dir(bad) is None  # type: ignore[arg-type]


def test_parse_pip_cache_info_pip23_and_section_size_formats():
    pip23_stdout = "\n".join([
        "Package index page cache location (pip v23.3+): /Users/u/Library/Caches/pip/http-v2",
        "Package index page cache location (older pips): /Users/u/Library/Caches/pip/http",
        "Package index page cache size: 120.5 MB",
        "Number of HTTP files: 1,234",
        "Locally built wheels location: /Users/u/Library/Caches/pip/wheels",
        "Locally built wheels size: 45.2 MB",
        "Number of locally built wheels: 18",
    ])
    parsed = parse_pip_cache_info(pip23_stdout)
    assert parsed == {
        "http_size_bytes": 120_500_000,
        "wheels_size_bytes": 45_200_000,
        "total_reported_bytes": 165_700_000,
        "files_count": 1_252,
    }

    section_size_stdout = "\n".join([
        "\x1b[1mPackage index page cache location:\x1b[0m /Users/u/Library/Caches/pip/http",
        "Size: 15.0 MiB",
        "Number of HTTP files: 42",
        "Locally built wheels location: /Users/u/Library/Caches/pip/wheels",
        "Size: 5.0 MiB",
        "Number of wheels: 8",
    ])
    parsed_sec = parse_pip_cache_info(section_size_stdout)
    assert parsed_sec == {
        "http_size_bytes": 15 * (1024 ** 2),
        "wheels_size_bytes": 5 * (1024 ** 2),
        "total_reported_bytes": 20 * (1024 ** 2),
        "files_count": 50,
    }

    assert parse_pip_cache_info("") == {
        "http_size_bytes": None,
        "wheels_size_bytes": None,
        "total_reported_bytes": None,
        "files_count": None,
    }
    assert parse_pip_cache_info(None) == {  # type: ignore[arg-type]
        "http_size_bytes": None,
        "wheels_size_bytes": None,
        "total_reported_bytes": None,
        "files_count": None,
    }


def test_parse_pip_cache_info_30k_char_redos_guard():
    evil_line = "Package index page cache size: " + ("9" * 30_050) + " MB"
    assert len(evil_line) > 30_000
    stdout = evil_line + "\nLocally built wheels size: 2.5 MB\nNumber of locally built wheels: 4\n"

    start = time.perf_counter()
    parsed = parse_pip_cache_info(stdout)
    elapsed = time.perf_counter() - start

    assert elapsed < 0.5
    assert parsed["http_size_bytes"] is None
    assert parsed["wheels_size_bytes"] == 2_500_000
    assert parsed["total_reported_bytes"] == 2_500_000
    assert parsed["files_count"] == 4


def test_inspect_pip_pip3_hit_and_pip_fallback(tmp_path):
    home = _make_home(tmp_path)
    pip_cache = home / "Library/Caches/pip"
    _write_bytes(pip_cache / "http-v2" / "pkg.whl", 4_096)

    info_stdout = "\n".join([
        "Package index page cache size: 3.0 KB",
        "Number of HTTP files: 12",
        "Locally built wheels size: 1.0 KB",
        "Number of locally built wheels: 3",
    ])

    # 1. pip3 hit
    calls_pip3 = []

    def pip3_runner(exe, args):
        calls_pip3.append((exe, tuple(args)))
        if (exe, tuple(args)) == ("pip3", ("cache", "dir")):
            return _ok_output("pip3", args, stdout=f"{pip_cache}\n")
        if (exe, tuple(args)) == ("pip3", ("cache", "info")):
            return _ok_output("pip3", args, stdout=info_stdout)
        raise AssertionError(f"Unexpected probe call: {exe} {args}")

    res = inspect_pip(home_dir=str(home), probe_runner=pip3_runner, min_report_bytes=1_024)
    assert calls_pip3 == [("pip3", ("cache", "dir")), ("pip3", ("cache", "info"))]
    assert len(res) == 1
    cand = res[0]
    assert cand.id == "vendor-pip-cache"
    assert cand.target == str(pip_cache)
    assert cand.target_type == "vendor_resource"
    assert cand.category == "vendor_managed_cache"
    assert cand.safety_tier == "A"
    assert cand.source == "pip"
    assert cand.size_bytes == 4_096
    assert cand.estimated_reclaim_bytes == 4_096
    assert cand.reconstructible is True
    assert cand.protected is False
    assert cand.native_cleanup_available is True
    assert cand.native_cleanup_id == "pip_cache_purge"
    assert cand.recommended_action == "native_cleanup"
    ev_blob = " ".join(cand.evidence)
    assert "'pip3 cache info' details:" in ev_blob
    assert "pip3 cache purge" in ev_blob
    assert "15 cached file(s)" in ev_blob
    assert "pip.pypa.io" in ev_blob

    # 2. pip3 missing -> falls back to pip
    calls_fallback = []

    def pip_fallback_runner(exe, args):
        calls_fallback.append((exe, tuple(args)))
        if exe == "pip3":
            return _not_found_output(exe, args)
        if (exe, tuple(args)) == ("pip", ("cache", "dir")):
            return _ok_output("pip", args, stdout=f"{pip_cache}\n")
        if (exe, tuple(args)) == ("pip", ("cache", "info")):
            return _ok_output("pip", args, stdout=info_stdout)
        raise AssertionError(f"Unexpected probe call: {exe} {args}")

    res_fb = inspect_pip(home_dir=str(home), probe_runner=pip_fallback_runner, min_report_bytes=1_024)
    assert calls_fallback == [
        ("pip3", ("cache", "dir")),
        ("pip", ("cache", "dir")),
        ("pip", ("cache", "info")),
    ]
    assert len(res_fb) == 1
    assert res_fb[0].safety_tier == "A"
    assert res_fb[0].native_cleanup_id == "pip_cache_purge"
    assert "pip cache purge" in " ".join(res_fb[0].evidence)


def test_inspect_pip_nonfatal_cache_info_failure_reported_fallback_and_tiny_cache(tmp_path):
    home = _make_home(tmp_path)
    pip_cache = home / "Library/Caches/pip"
    _write_bytes(pip_cache / "wheel.whl", 2_048)

    # 1. Non-fatal `cache info` failure still returns Tier A candidate measured from disk
    def failing_info_runner(exe, args):
        if tuple(args) == ("cache", "dir"):
            return _ok_output("pip3", args, stdout=f"{pip_cache}\n")
        if tuple(args) == ("cache", "info"):
            return _ok_output("pip3", args, returncode=1, stderr="ERROR: no such command")
        raise AssertionError(f"Unexpected: {exe} {args}")

    res_nonfatal = inspect_pip(home_dir=str(home), probe_runner=failing_info_runner, min_report_bytes=1_024)
    assert len(res_nonfatal) == 1
    assert res_nonfatal[0].safety_tier == "A"
    assert res_nonfatal[0].size_bytes == 2_048
    assert res_nonfatal[0].recommended_action == "native_cleanup"

    # 2. total_reported_bytes fallback when directory is missing/empty on disk (measured_bytes == 0)
    empty_cache = home / "Library/Caches/pip_virtual"

    def reported_fallback_runner(exe, args):
        if tuple(args) == ("cache", "dir"):
            return _ok_output("pip3", args, stdout=f"{empty_cache}\n")
        if tuple(args) == ("cache", "info"):
            return _ok_output(
                "pip3",
                args,
                stdout="Package index page cache size: 25.0 MB\nLocally built wheels size: 5.0 MB\n",
            )
        raise AssertionError(f"Unexpected: {exe} {args}")

    res_reported = inspect_pip(
        home_dir=str(home), probe_runner=reported_fallback_runner, min_report_bytes=1_024
    )
    assert len(res_reported) == 1
    assert res_reported[0].size_bytes == 30_000_000
    assert res_reported[0].estimated_reclaim_bytes == 30_000_000
    assert "reports" in res_reported[0].evidence[0]
    assert "'pip3 cache info'" in res_reported[0].evidence[0]

    # 3. Tiny cache below min_report_bytes -> []
    tiny_cache = home / "Library/Caches/pip_tiny"
    _write_bytes(tiny_cache / "small.bin", 128)
    assert (
        inspect_pip(
            home_dir=str(home),
            probe_runner=lambda exe, args: (
                _ok_output("pip3", args, stdout=f"{tiny_cache}\n")
                if tuple(args) == ("cache", "dir")
                else _ok_output("pip3", args, stdout="")
            ),
            min_report_bytes=1_024,
        )
        == []
    )

    # 4. Invalid min_report_bytes raises ValueError
    with pytest.raises(ValueError):
        inspect_pip(home_dir=str(home), probe_runner=_not_found_output, min_report_bytes=-1)
    with pytest.raises(ValueError):
        inspect_pip(home_dir=str(home), probe_runner=_not_found_output, min_report_bytes=True)  # type: ignore[arg-type]


def test_inspect_pip_protected_path_and_symlink_blocked_before_measuring(tmp_path, monkeypatch):
    home = _make_home(tmp_path)
    protected_dir = home / "Documents" / "pip_cache"
    _write_bytes(protected_dir / "secret.whl", 8_192)

    measured_calls = []

    def spy_measure(path):
        measured_calls.append(path)
        return cleaners_base.measure_directory_bytes(path)

    monkeypatch.setattr(cleaners_pip, "measure_directory_bytes", spy_measure)

    # 1. Direct protected path -> Tier D blocked BEFORE measuring or calling `cache info`
    probe_calls_direct = []

    def direct_prot_probe(exe, args):
        probe_calls_direct.append((exe, tuple(args)))
        return _ok_output("pip3", args, stdout=f"{protected_dir}\n")

    res_prot = inspect_pip(home_dir=str(home), probe_runner=direct_prot_probe, min_report_bytes=512)
    assert probe_calls_direct == [("pip3", ("cache", "dir"))]
    assert measured_calls == []
    assert len(res_prot) == 1
    c1 = res_prot[0]
    assert c1.safety_tier == "D"
    assert c1.protected is True
    assert c1.disposition == "blocked"
    assert c1.recommended_action is None
    assert c1.reconstructible is False
    assert c1.native_cleanup_available is False
    assert c1.native_cleanup_id is None
    assert c1.size_bytes == 0
    assert c1.estimated_reclaim_bytes == 0
    assert c1.blockers

    # 2. Symlink to protected path -> Tier D blocked BEFORE measuring
    sym_prot = home / "Library/Caches/pip_escape"
    os.symlink(home / "Documents", sym_prot)
    probe_calls_sym = []

    def sym_prot_probe(exe, args):
        probe_calls_sym.append((exe, tuple(args)))
        return _ok_output("pip3", args, stdout=f"{sym_prot}\n")

    res_sym = inspect_pip(home_dir=str(home), probe_runner=sym_prot_probe, min_report_bytes=512)
    assert probe_calls_sym == [("pip3", ("cache", "dir"))]
    assert measured_calls == []
    assert len(res_sym) == 1
    c2 = res_sym[0]
    assert c2.safety_tier == "D"
    assert c2.protected is True
    assert c2.disposition == "blocked"
    assert c2.recommended_action is None
    assert c2.reconstructible is False
    assert c2.native_cleanup_available is False
    assert c2.native_cleanup_id is None
    assert c2.blockers

    # 3. Symlink to unprotected dir -> skipped ([]) without measuring
    unprot_real = home / "real_pip_cache"
    _write_bytes(unprot_real / "a.whl", 4_096)
    sym_unprot = home / "Library/Caches/pip_symlink"
    os.symlink(unprot_real, sym_unprot)
    res_unprot_sym = inspect_pip(
        home_dir=str(home),
        probe_runner=lambda exe, args: (
            _ok_output("pip3", args, stdout=f"{sym_unprot}\n")
            if tuple(args) == ("cache", "dir")
            else _ok_output("pip3", args, stdout="")
        ),
        min_report_bytes=512,
    )
    assert res_unprot_sym == []
    assert measured_calls == []


def test_inspect_pip_both_binaries_missing_with_and_without_fallback_dir(tmp_path):
    home = _make_home(tmp_path)

    # Without ~/Library/Caches/pip -> []
    assert inspect_pip(home_dir=str(home), probe_runner=_not_found_output, min_report_bytes=512) == []

    # With ~/Library/Caches/pip >= min_report_bytes -> Tier B review
    fallback = home / "Library/Caches/pip"
    _write_bytes(fallback / "http-v2" / "pkg.bin", 2_048)

    calls = []

    def both_missing(exe, args):
        calls.append((exe, tuple(args)))
        return _not_found_output(exe, args)

    res = inspect_pip(home_dir=str(home), probe_runner=both_missing, min_report_bytes=512)
    assert calls == [("pip3", ("cache", "dir")), ("pip", ("cache", "dir"))]
    assert len(res) == 1
    cand = res[0]
    assert cand.id == "vendor-pip-cache"
    assert cand.target == str(fallback)
    assert cand.safety_tier == "B"
    assert cand.disposition == "review"
    assert cand.recommended_action == "review"
    assert cand.native_cleanup_available is False
    assert cand.native_cleanup_id is None
    assert cand.reconstructible is True
    assert cand.protected is False
    assert cand.size_bytes == 2_048
    assert cand.estimated_reclaim_bytes == 2_048

    # Below threshold -> []
    assert inspect_pip(home_dir=str(home), probe_runner=_not_found_output, min_report_bytes=10_000) == []


# ===========================================================================
# 4. cleaners.docker
# ===========================================================================


def test_parse_docker_system_df_ndjson_and_tabular_and_ignores_malformed_and_docker_raw():
    ndjson = "\n".join([
        '{"Type":"Images","TotalCount":"10","Active":"2","Size":"4.5GB","Reclaimable":"3.2GB (71%)"}',
        '{"Type":"Containers","TotalCount":"5","Active":"1","Size":"250MB","Reclaimable":"100MB (40%)"}',
        '{"Type":"Local Volumes","TotalCount":"3","Active":"1","Size":"1.2GB","Reclaimable":"500MB (41%)"}',
        '{"Type":"Build Cache","TotalCount":"20","Active":"0","Size":"2.0GB","Reclaimable":"2.0GB"}',
        '{"Type":"Docker.raw","TotalCount":"1","Active":"1","Size":"64GB","Reclaimable":"64GB"}',
        '{"Type":"Images","Size":"-5GB","Reclaimable":"1GB"}',
        "{not valid json",
        "Docker.raw  1  1  64GB  64GB (100%)",
    ])
    parsed = parse_docker_system_df(ndjson)
    assert set(parsed.keys()) == {"images", "containers", "volumes", "build_cache"}
    assert parsed["images"] == {
        "total_count": 10,
        "active_count": 2,
        "size_bytes": 4_500_000_000,
        "reclaimable_bytes": 3_200_000_000,
    }
    assert parsed["containers"]["reclaimable_bytes"] == 100_000_000
    assert parsed["volumes"]["size_bytes"] == 1_200_000_000
    assert parsed["build_cache"]["reclaimable_bytes"] == 2_000_000_000

    tabular = "\n".join([
        "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE",
        "Images          8         3         2.5GB     1.5GB (60%)",
        "Containers      4         4         120MB     0B",
        "Local Volumes   2         1         800MB     300MB (37%)",
        "Build Cache     15        0         1.1GB     1.1GB",
        "Docker.raw      1         1         64GB      64GB (100%)",
    ])
    parsed_tab = parse_docker_system_df(tabular)
    assert set(parsed_tab.keys()) == {"images", "containers", "volumes", "build_cache"}
    assert parsed_tab["images"]["reclaimable_bytes"] == 1_500_000_000
    assert parsed_tab["containers"]["reclaimable_bytes"] == 0
    assert parsed_tab["volumes"]["reclaimable_bytes"] == 300_000_000
    assert parsed_tab["build_cache"]["size_bytes"] == 1_100_000_000


def test_parse_docker_system_df_15k_char_redos_guard():
    # Line within _MAX_LINE_CHARS (16,384) to verify linear-time regex behavior, plus over-limit line
    line_15k = "Local" + " " * 14_980 + "Volumes 1 0 1GB 1GB!!!"
    assert 14_990 <= len(line_15k) <= 16_000
    line_20k = "Images " + "1 " * 10_000 + "1GB 1GB"
    valid_row = '{"Type":"Build Cache","TotalCount":"2","Active":"0","Size":"10MB","Reclaimable":"10MB"}'

    start = time.perf_counter()
    parsed = parse_docker_system_df("\n".join([line_15k, line_20k, valid_row]))
    elapsed = time.perf_counter() - start

    assert elapsed < 0.5
    assert list(parsed.keys()) == ["build_cache"]
    assert parsed["build_cache"]["reclaimable_bytes"] == 10_000_000


def test_inspect_docker_semantic_separation_of_all_four_resources():
    ndjson = "\n".join([
        '{"Type":"Build Cache","TotalCount":"12","Active":"0","Size":"2GB","Reclaimable":"1.5GB"}',
        '{"Type":"Images","TotalCount":"6","Active":"2","Size":"4GB","Reclaimable":"2.5GB (62%)"}',
        '{"Type":"Containers","TotalCount":"3","Active":"1","Size":"50MB","Reclaimable":"0B"}',
        '{"Type":"Local Volumes","TotalCount":"2","Active":"1","Size":"900MB","Reclaimable":"400MB (44%)"}',
    ])

    results = inspect_docker(probe_runner=lambda exe, args: _ok_output(exe, args, stdout=ndjson))
    by_id = {c.id: c for c in results}
    assert set(by_id.keys()) == {
        "vendor-docker-build-cache",
        "vendor-docker-images",
        "vendor-docker-containers",
        "vendor-docker-volumes",
    }

    bc = by_id["vendor-docker-build-cache"]
    assert bc.safety_tier == "A"
    assert bc.recommended_action == "native_cleanup"
    assert bc.native_cleanup_available is True
    assert bc.native_cleanup_id == "docker_build_cache"
    assert bc.reconstructible is True
    assert bc.protected is False
    bc_ev = " ".join(bc.evidence).lower()
    assert "docker builder prune" in bc_ev
    assert "slower" in bc_ev or "non-zero" in bc_ev

    img = by_id["vendor-docker-images"]
    assert img.safety_tier == "B"
    assert img.recommended_action == "review"
    assert img.native_cleanup_available is False
    assert img.native_cleanup_id == "docker_unused_images_containers"
    assert img.reconstructible is True
    assert img.protected is False

    cnt = by_id["vendor-docker-containers"]
    assert cnt.safety_tier == "B"
    assert cnt.recommended_action == "review"
    assert cnt.reconstructible is False
    assert cnt.persistent_state is False
    assert cnt.native_cleanup_available is False
    assert cnt.native_cleanup_id == "docker_unused_images_containers"
    assert "2 stopped" in " ".join(cnt.evidence)

    vol = by_id["vendor-docker-volumes"]
    assert vol.safety_tier == "C"
    assert vol.category == "app_support"
    assert vol.protected is True
    assert vol.persistent_state is True
    assert vol.reconstructible is False
    assert vol.recommended_action == "review"
    assert vol.native_cleanup_available is False
    assert vol.native_cleanup_id == "docker_volumes"
    assert any("--volumes" in b for b in vol.blockers)


def test_inspect_docker_missing_daemon_down_and_format_fallback():
    # Missing binary -> []
    assert inspect_docker(probe_runner=_not_found_output) == []

    # Timed out -> []
    assert inspect_docker(probe_runner=_timeout_output) == []

    # Daemon down -> [] and does NOT retry tabular fallback
    daemon_calls = []

    def daemon_down_probe(exe, args):
        daemon_calls.append((exe, tuple(args)))
        return _ok_output(
            exe,
            args,
            returncode=1,
            stderr="Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        )

    assert inspect_docker(probe_runner=daemon_down_probe) == []
    assert daemon_calls == [("docker", ("system", "df", "--format", "{{json .}}"))]

    # --format error -> falls back to tabular `docker system df`
    fallback_calls = []

    def format_fallback_probe(exe, args):
        fallback_calls.append((exe, tuple(args)))
        if "--format" in args:
            return _ok_output(exe, args, returncode=125, stderr="unknown flag: --format")
        return _ok_output(
            exe,
            args,
            stdout=(
                "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE\n"
                "Build Cache     4         0         500MB     500MB\n"
            ),
        )

    res = inspect_docker(probe_runner=format_fallback_probe)
    assert fallback_calls == [
        ("docker", ("system", "df", "--format", "{{json .}}")),
        ("docker", ("system", "df")),
    ]
    assert len(res) == 1
    assert res[0].id == "vendor-docker-build-cache"
    assert res[0].estimated_reclaim_bytes == 500_000_000


# ===========================================================================
# 5. cleaners.generic_macos
# ===========================================================================


def test_inspect_device_backups_happy_path_and_empty_or_missing(tmp_path):
    home = _make_home(tmp_path)
    backup_root = home / "Library/Application Support/MobileSync/Backup"

    # Empty backup directory -> []
    assert inspect_device_backups(home_dir=str(home), now=FIXED_NOW) == []

    # Add two device backup subdirectories
    _write_bytes(backup_root / "00008110-AAAA" / "Manifest.db", 2_000)
    _write_bytes(backup_root / "00008110-BBBB" / "Manifest.db", 3_000)

    results = inspect_device_backups(home_dir=str(home), now=FIXED_NOW)
    assert len(results) == 2
    for cand, expected_size in zip(results, (2_000, 3_000)):
        assert cand.safety_tier == "D"
        assert cand.category == "device_backup"
        assert cand.protected is True
        assert cand.recommended_action == "open_native_management"
        assert cand.native_cleanup_available is False
        assert cand.native_cleanup_id == "macos_device_backups"
        assert cand.size_bytes == expected_size
        assert cand.blockers
        assert any("finder" in b.lower() or "storage management" in b.lower() for b in cand.blockers)

    # Missing backup directory -> []
    other_home = tmp_path / "empty_home"
    other_home.mkdir()
    assert inspect_device_backups(home_dir=str(other_home), now=FIXED_NOW) == []


def test_inspect_orphaned_app_support_tiers_skips_and_browser_protection(tmp_path):
    home = _make_home(tmp_path)
    app_support = home / "Library/Application Support"
    policy = PolicyConfig(cache_min_meaningful_bytes=1_024)

    # 1. Orphaned third-party dir >= threshold -> Tier C review
    _write_bytes(app_support / "com.removed.LegacyTool" / "data.db", 4_096)

    # 2. Orphaned third-party dir < threshold -> skipped
    _write_bytes(app_support / "com.removed.TinyTool" / "tiny.db", 128)

    # 3. Apple & system exclusions -> skipped
    _write_bytes(app_support / "com.apple.Safari" / "data.bin", 4_096)
    _write_bytes(app_support / "Apple" / "data.bin", 4_096)
    _write_bytes(app_support / "CrashReporter" / "data.bin", 4_096)
    _write_bytes(app_support / "MobileSync" / "data.bin", 4_096)

    # 4. Active installed app -> skipped
    _write_bytes(app_support / "Notes Plus" / "notes.db", 4_096)

    # 5. Browser profiles -> Tier D blocked (direct + descendant child guard)
    _write_bytes(app_support / "Google" / "Chrome" / "Default" / "History", 4_096)
    _write_bytes(app_support / "Arc" / "User Data" / "Bookmarks", 4_096)

    snapshot = {
        "applications": [
            {
                "name": "Notes Plus",
                "bundle_id": "com.example.notesplus",
                "path": "/Applications/Notes Plus.app",
                "type": "user_app",
            }
        ],
        "processes": [],
        "startup_entries": [],
    }

    results = inspect_orphaned_app_support(
        snapshot=snapshot, home_dir=str(home), policy=policy, now=FIXED_NOW
    )
    by_name = {os.path.basename(c.target): c for c in results}

    assert set(by_name.keys()) == {"com.removed.LegacyTool", "Google", "Arc"}

    orphan = by_name["com.removed.LegacyTool"]
    assert orphan.safety_tier == "C"
    assert orphan.category == "app_support"
    assert orphan.recommended_action == "review"
    assert orphan.protected is False
    assert orphan.persistent_state is True
    assert orphan.reconstructible is False
    assert orphan.size_bytes == 4_096

    for browser_dir in ("Google", "Arc"):
        b = by_name[browser_dir]
        assert b.safety_tier == "D"
        assert b.protected is True
        assert b.recommended_action is None
        assert b.blockers


def test_enrich_candidates_with_recipes_non_mutating_and_preserves_protection():
    cache_cand = CleanupCandidate(
        id="cache-1",
        target="/Users/u/Library/Caches/com.example.app",
        target_type="directory",
        category="cache",
        safety_tier="A",
        reconstructible=True,
        recommended_action="clear_cache",
        evidence=["Existing evidence"],
    )
    blocked_cand = CleanupCandidate(
        id="vendor-homebrew-cleanup",
        target="/Users/u/Documents/Homebrew",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="D",
        source="Homebrew",
        reconstructible=False,
        protected=True,
        native_cleanup_available=False,
        native_cleanup_id=None,
        recommended_action=None,
        disposition="blocked",
        blockers=["Protected home directory: Documents"],
    )

    orig_cache_dict = cache_cand.to_dict()
    orig_blocked_dict = blocked_cand.to_dict()

    enriched = enrich_candidates_with_recipes([cache_cand, blocked_cand])

    # Originals must never be mutated
    assert cache_cand.to_dict() == orig_cache_dict
    assert blocked_cand.to_dict() == orig_blocked_dict

    e_cache, e_blocked = enriched
    assert e_cache.native_cleanup_id == "macos_standard_caches"
    assert any("macos_standard_caches" in ev for ev in e_cache.evidence)

    # Tier D / protection / blockers / disposition / recommended_action=None never overridden
    assert e_blocked.safety_tier == "D"
    assert e_blocked.protected is True
    assert e_blocked.disposition == "blocked"
    assert e_blocked.recommended_action is None
    assert e_blocked.blockers == ["Protected home directory: Documents"]

    with pytest.raises(TypeError):
        enrich_candidates_with_recipes(["not a candidate"])  # type: ignore[list-item]


def test_build_preview_summary_all_14_keys_planned_command_and_defensive_reversibility():
    # 1. Native Tier A candidate -> planned_command populated (display-only)
    hb = CleanupCandidate(
        id="vendor-homebrew-cleanup",
        target="/Users/u/Library/Caches/Homebrew",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="A",
        source="Homebrew",
        estimated_reclaim_bytes=100_000_000,
        reconstructible=True,
        protected=False,
        native_cleanup_available=True,
        native_cleanup_id="homebrew_cleanup",
        reversible=False,
        confidence=0.95,
        risk=0.15,
        recommended_action="native_cleanup",
        evidence=["Dry-run found 100 MB"],
    )
    summary = build_preview_summary(hb)
    assert set(summary.keys()) == EXPECTED_PREVIEW_KEYS
    assert len(summary) == 14
    assert summary["exact_target"] == hb.target
    assert summary["planned_action"] == "native_cleanup"
    assert summary["planned_command"] == ["brew", "cleanup"]
    assert summary["uses_native_vendor_tooling"] is True
    assert summary["reversibility"] == "reconstructible"

    # Defensive copy check on evidence/blockers
    summary["evidence"].append("MUTATED")
    assert "MUTATED" not in hb.evidence

    # 2. Protected / Tier D candidate -> planned_command=None and defensive "irreversible"
    prot_tier_d = CleanupCandidate(
        id="blocked-native",
        target="/Users/u/Documents/Homebrew",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="D",
        source="Homebrew",
        reconstructible=True,  # even if reconstructible=True, protected forces "irreversible"
        protected=True,
        native_cleanup_available=True,
        native_cleanup_id="homebrew_cleanup",
        reversible=False,
        recommended_action=None,
        blockers=["Protected path"],
    )
    summary_prot = build_preview_summary(prot_tier_d)
    assert set(summary_prot.keys()) == EXPECTED_PREVIEW_KEYS
    assert summary_prot["planned_command"] is None
    assert summary_prot["uses_native_vendor_tooling"] is False
    assert summary_prot["reversibility"] == "irreversible"

    # 3. Reversible candidate -> "reversible"
    installer = CleanupCandidate(
        id="inst-1",
        target="/Users/u/Downloads/Old.dmg",
        target_type="file",
        category="installer",
        safety_tier="A",
        reversible=True,
        recommended_action="move_to_trash",
    )
    summary_rev = build_preview_summary(installer)
    assert summary_rev["reversibility"] == "reversible"
    assert summary_rev["planned_command"] is None
    assert summary_rev["uses_native_vendor_tooling"] is False

    with pytest.raises(TypeError):
        build_preview_summary({"not": "a candidate"})  # type: ignore[arg-type]


# ===========================================================================
# 6. Lazy package exports from cleaners.__all__
# ===========================================================================


def test_cleaners_lazy_package_exports():
    expected_exports = {
        "ALLOWED_READONLY_COMMANDS",
        "FORBIDDEN_FLAGS",
        "CommandOutput",
        "run_readonly_probe",
        "parse_human_size",
        "measure_directory_bytes",
        "inspect_homebrew",
        "parse_brew_dry_run_output",
        "inspect_npm",
        "parse_npm_cache_path",
        "inspect_pip",
        "parse_pip_cache_dir",
        "parse_pip_cache_info",
        "inspect_docker",
        "parse_docker_system_df",
        "inspect_device_backups",
        "inspect_orphaned_app_support",
        "enrich_candidates_with_recipes",
        "build_preview_summary",
        "inspect_xcode",
        "inspect_uv",
        "inspect_pnpm",
        "inspect_yarn",
        "inspect_gradle_maven",
        "inspect_cargo",
        "inspect_cocoapods",
        "inspect_all_dev_tools",
    }
    assert set(cleaners.__all__) == expected_exports

    exported_dir = set(dir(cleaners))
    for name in expected_exports:
        assert name in exported_dir
        assert getattr(cleaners, name) is not None

    assert cleaners.inspect_homebrew is cleaners_homebrew.inspect_homebrew
    assert cleaners.parse_brew_dry_run_output is cleaners_homebrew.parse_brew_dry_run_output
    assert cleaners.inspect_npm is cleaners_npm.inspect_npm
    assert cleaners.parse_npm_cache_path is cleaners_npm.parse_npm_cache_path
    assert cleaners.inspect_pip is cleaners_pip.inspect_pip
    assert cleaners.parse_pip_cache_dir is cleaners_pip.parse_pip_cache_dir
    assert cleaners.parse_pip_cache_info is cleaners_pip.parse_pip_cache_info
    assert cleaners.inspect_docker is cleaners_docker.inspect_docker
    assert cleaners.parse_docker_system_df is cleaners_docker.parse_docker_system_df
    assert cleaners.inspect_device_backups is cleaners_macos.inspect_device_backups
    assert cleaners.inspect_orphaned_app_support is cleaners_macos.inspect_orphaned_app_support
    assert cleaners.enrich_candidates_with_recipes is cleaners_macos.enrich_candidates_with_recipes
    assert cleaners.build_preview_summary is cleaners_macos.build_preview_summary
    assert cleaners.inspect_xcode is cleaners_dev_tools.inspect_xcode
    assert cleaners.inspect_uv is cleaners_dev_tools.inspect_uv
    assert cleaners.inspect_pnpm is cleaners_dev_tools.inspect_pnpm
    assert cleaners.inspect_yarn is cleaners_dev_tools.inspect_yarn
    assert cleaners.inspect_gradle_maven is cleaners_dev_tools.inspect_gradle_maven
    assert cleaners.inspect_cargo is cleaners_dev_tools.inspect_cargo
    assert cleaners.inspect_cocoapods is cleaners_dev_tools.inspect_cocoapods
    assert cleaners.inspect_all_dev_tools is cleaners_dev_tools.inspect_all_dev_tools

    with pytest.raises(AttributeError):
        getattr(cleaners, "definitely_does_not_exist")
