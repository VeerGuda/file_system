"""
tests/test_dev_tools_and_envs.py

Strictly isolated, read-only unit tests for Milestone 4 developer ecosystems
and abandoned local development environments:
- 8 new recipes in Analysis/recipes.py + match_recipe_for_candidate positive & negative checks
- cleaners/dev_tools.py (Xcode, uv, pnpm, Yarn, Gradle/Maven, Cargo, CocoaPods, inspect_all_dev_tools)
- Symlink & protected-path refusal BEFORE lookup_precomputed_size / measure_directory_bytes
- Actions/validator.py allowlist & refusal checks + Actions/executor.py ALLOWED_NATIVE_CLEANUP_COMMANDS
- Analysis/dev_environments.py (Node, Python, Rust, missing/symlinked manifest, recent edits,
  .git/index activity, active process matching without sibling false-matches, symlink & protected refusals)

All paths live inside pytest tmp_path; zero real binaries are executed and zero
real user files are read or mutated.
"""

import datetime
import json
import os
import pytest

from Actions.executor import ALLOWED_NATIVE_CLEANUP_COMMANDS
from Actions.models import ProposedAction
from Actions.validator import validate_action
from Analysis.dev_environments import scan_abandoned_dev_environments
from Analysis.recipes import (
    RECIPES,
    get_recipe,
    match_recipe_for_candidate,
)
from cleaners import dev_tools as dt
from cleaners.base import ALLOWED_READONLY_COMMANDS, CommandOutput, FORBIDDEN_FLAGS
from cleaners.dev_tools import (
    inspect_all_dev_tools,
    inspect_cargo,
    inspect_cocoapods,
    inspect_gradle_maven,
    inspect_pnpm,
    inspect_uv,
    inspect_xcode,
    inspect_yarn,
)
from models.cleanup_candidate import CleanupCandidate

MB = 1024 ** 2
FIXED_NOW = datetime.datetime(2026, 12, 20, 12, 0, 0)

NEW_DEV_RECIPE_IDS = (
    "xcode_derived_data",
    "xcode_archives",
    "uv_cache",
    "pnpm_store",
    "yarn_cache",
    "gradle_maven_cache",
    "cargo_cache",
    "cocoapods_cache",
)


def _make_home(tmp_path):
    home = tmp_path / "home"
    for rel in (
        "Library/Caches",
        "Library/Developer/Xcode",
        "Documents",
        "Downloads",
        "Projects",
    ):
        (home / rel).mkdir(parents=True, exist_ok=True)
    return home


def _write_bytes(path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)


def _set_age_days(path, days_ago, now=FIXED_NOW):
    ts = (now - datetime.timedelta(days=days_ago)).timestamp()
    os.utime(path, (ts, ts))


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


# ===========================================================================
# 1. Analysis/recipes.py: 8 new dev tool recipes + matching
# ===========================================================================


@pytest.mark.parametrize("recipe_id", NEW_DEV_RECIPE_IDS)
def test_new_dev_tool_recipes_docs_exclusions_and_zero_forbidden_flags(recipe_id):
    recipe = get_recipe(recipe_id)
    assert recipe is not None
    assert recipe is RECIPES[recipe_id]
    assert recipe.documentation.startswith("https://")
    assert len(recipe.exclusions) >= 2
    assert all(isinstance(ex, str) and ex.strip() for ex in recipe.exclusions)

    if recipe.preview_command is not None:
        exe, args = recipe.preview_command[0], recipe.preview_command[1:]
        assert exe in ALLOWED_READONLY_COMMANDS
        assert args in ALLOWED_READONLY_COMMANDS[exe]
        assert not any(part in FORBIDDEN_FLAGS for part in recipe.preview_command)

    if recipe.native_cleanup_command is not None:
        assert not any(part in FORBIDDEN_FLAGS for part in recipe.native_cleanup_command)


def test_new_dev_tool_recipes_specific_semantics():
    dd = RECIPES["xcode_derived_data"]
    assert dd.safety_tier == "A"
    assert dd.reconstructible is True
    assert dd.requires_app_stopped is True
    assert dd.preferred_action == "clear_cache"

    arch = RECIPES["xcode_archives"]
    assert arch.safety_tier == "B"
    assert arch.reconstructible is False
    assert arch.preferred_action == "review"
    assert arch.native_cleanup_command is None

    uv = RECIPES["uv_cache"]
    assert uv.safety_tier == "A"
    assert uv.preferred_action == "native_cleanup"
    assert uv.preview_command == ("uv", "cache", "dir")
    assert uv.native_cleanup_command == ("uv", "cache", "prune")

    pnpm = RECIPES["pnpm_store"]
    assert pnpm.safety_tier == "A"
    assert pnpm.preferred_action == "native_cleanup"
    assert pnpm.preview_command == ("pnpm", "store", "path")
    assert pnpm.native_cleanup_command == ("pnpm", "store", "prune")

    yarn = RECIPES["yarn_cache"]
    assert yarn.safety_tier == "A"
    assert yarn.preferred_action == "clear_cache"
    assert yarn.preview_command == ("yarn", "cache", "dir")
    assert yarn.native_cleanup_command is None

    gm = RECIPES["gradle_maven_cache"]
    assert gm.safety_tier == "A"
    assert gm.preferred_action == "clear_cache"
    assert any("gradle.properties" in ex for ex in gm.exclusions)
    assert any("settings.xml" in ex for ex in gm.exclusions)

    cargo = RECIPES["cargo_cache"]
    assert cargo.safety_tier == "A"
    assert cargo.preferred_action == "clear_cache"
    ex_text = " ".join(cargo.exclusions)
    assert ".cargo/bin" in ex_text
    assert "credentials" in ex_text
    assert "config.toml" in ex_text

    pods = RECIPES["cocoapods_cache"]
    assert pods.safety_tier == "A"
    assert pods.preferred_action == "clear_cache"


def test_match_recipe_for_candidate_new_dev_tools_positive_and_negative():
    positive_cases = [
        (
            CleanupCandidate(
                id="dev-xcode-derived-data",
                target="/Users/u/Library/Developer/Xcode/DerivedData",
                target_type="directory",
                category="developer_cache",
                source="Xcode",
            ),
            "xcode_derived_data",
        ),
        (
            CleanupCandidate(
                id="dev-xcode-archives",
                target="/Users/u/Library/Developer/Xcode/Archives",
                target_type="directory",
                category="developer_cache",
                source="Xcode",
            ),
            "xcode_archives",
        ),
        (
            CleanupCandidate(
                id="vendor-uv-cache",
                target="/Users/u/.cache/uv",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                source="uv",
            ),
            "uv_cache",
        ),
        (
            CleanupCandidate(
                id="vendor-pnpm-store",
                target="/Users/u/.local/share/pnpm",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                source="pnpm",
            ),
            "pnpm_store",
        ),
        (
            CleanupCandidate(
                id="dev-yarn-cache",
                target="/Users/u/Library/Caches/Yarn",
                target_type="directory",
                category="developer_cache",
                source="Yarn",
            ),
            "yarn_cache",
        ),
        (
            CleanupCandidate(
                id="dev-gradle-caches",
                target="/Users/u/.gradle/caches",
                target_type="directory",
                category="developer_cache",
                source="Gradle/Maven",
            ),
            "gradle_maven_cache",
        ),
        (
            CleanupCandidate(
                id="dev-maven-repository",
                target="/Users/u/.m2/repository",
                target_type="directory",
                category="developer_cache",
                source=None,
            ),
            "gradle_maven_cache",
        ),
        (
            CleanupCandidate(
                id="dev-cargo-registry-cache",
                target="/Users/u/.cargo/registry/cache",
                target_type="directory",
                category="developer_cache",
                source="Cargo",
            ),
            "cargo_cache",
        ),
        (
            CleanupCandidate(
                id="dev-cocoapods-cache",
                target="/Users/u/Library/Caches/CocoaPods",
                target_type="directory",
                category="developer_cache",
                source="CocoaPods",
            ),
            "cocoapods_cache",
        ),
    ]
    for cand, expected_id in positive_cases:
        assert match_recipe_for_candidate(cand) is RECIPES[expected_id]

    negative_cases = [
        CleanupCandidate(
            id="neg-xcode-app",
            target="/Applications/Xcode.app",
            target_type="app",
            category="installed_app",
            source="Xcode",
        ),
        CleanupCandidate(
            id="neg-uv-personal",
            target="/Users/u/Documents/uv-notes.txt",
            target_type="file",
            category="personal_file",
            source="uv",
        ),
        CleanupCandidate(
            id="neg-cargo-bin",
            target="/Users/u/.cargo/bin",
            target_type="directory",
            category="app_support",
            source="Cargo",
        ),
        CleanupCandidate(
            id="neg-gradle-props",
            target="/Users/u/.gradle/gradle.properties",
            target_type="file",
            category="personal_file",
            source="Gradle",
        ),
        CleanupCandidate(
            id="neg-uvx-dev",
            target="/Users/u/.cache/uvx",
            target_type="directory",
            category="developer_cache",
            source="uvx",
        ),
    ]
    for cand in negative_cases:
        assert match_recipe_for_candidate(cand) is None


# ===========================================================================
# 2. cleaners/dev_tools.py
# ===========================================================================


def test_inspect_xcode_closed_archives_and_unavailable_simulators(tmp_path):
    home = _make_home(tmp_path)
    derived = home / "Library/Developer/Xcode/DerivedData"
    archives = home / "Library/Developer/Xcode/Archives"
    _write_bytes(derived / "MyApp-xyz/Build/out.o", 4_096)
    _write_bytes(archives / "2026-12-01/MyApp.xcarchive/App", 8_192)

    sim_payload = json.dumps({
        "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-16-0": [
                {"udid": "u1", "isAvailable": False, "dataPathSize": 250_000_000},
                {"udid": "u2", "isAvailable": False, "dataPathSize": 150_000_000},
                {"udid": "u3", "isAvailable": True, "dataPathSize": 999_999_999},
            ],
            "com.apple.CoreSimulator.SimRuntime.iOS-15-0": [
                {"udid": "u4", "isAvailable": False, "dataPathSize": 100_000_000},
            ],
        }
    })

    def probe_runner(exe, args):
        assert (exe, tuple(args)) == ("xcrun", ("simctl", "list", "devices", "unavailable", "--json"))
        return _ok_output(exe, args, stdout=sim_payload)

    closed_snapshot = {
        "application_inventory": [
            {"name": "Xcode", "bundle_id": "com.apple.dt.Xcode", "running": False},
        ]
    }
    results = inspect_xcode(
        snapshot=closed_snapshot,
        home_dir=str(home),
        probe_runner=probe_runner,
        min_report_bytes=1_024,
    )
    by_id = {c.id: c for c in results}
    assert set(by_id.keys()) == {
        "dev-xcode-derived-data",
        "dev-xcode-archives",
        "dev-xcode-unavailable-simulators",
    }

    dd = by_id["dev-xcode-derived-data"]
    assert dd.safety_tier == "A"
    assert dd.recommended_action == "clear_cache"
    assert dd.reconstructible is True
    assert dd.app_running is False
    assert dd.blockers == []
    assert dd.size_bytes == 4_096

    arch = by_id["dev-xcode-archives"]
    assert arch.safety_tier == "B"
    assert arch.recommended_action == "review"
    assert arch.disposition == "review"
    assert arch.reconstructible is False
    assert arch.size_bytes == 8_192

    sim = by_id["dev-xcode-unavailable-simulators"]
    assert sim.safety_tier == "B"
    assert sim.recommended_action == "review"
    assert sim.disposition == "review"
    assert sim.reconstructible is False
    assert sim.size_bytes == 500_000_000
    assert sim.estimated_reclaim_bytes == 500_000_000
    assert "3 unavailable" in " ".join(sim.evidence)


@pytest.mark.parametrize(
    "running_snapshot",
    [
        # Matches via bundle_id key 'com.apple.dt.xcode'
        {
            "application_inventory": [
                {"name": "IDE", "bundle_id": "com.apple.dt.Xcode", "running": True},
            ]
        },
        # Matches via app name key 'xcode'
        {
            "application_inventory": [
                {"name": "Xcode", "bundle_id": None, "running": True},
            ]
        },
    ],
)
def test_inspect_xcode_running_adds_blocker_for_both_ownership_keys(tmp_path, running_snapshot):
    home = _make_home(tmp_path)
    derived = home / "Library/Developer/Xcode/DerivedData"
    _write_bytes(derived / "App/index.db", 4_096)

    results = inspect_xcode(
        snapshot=running_snapshot,
        home_dir=str(home),
        probe_runner=_not_found_output,
        min_report_bytes=1_024,
    )
    assert len(results) == 1
    dd = results[0]
    assert dd.id == "dev-xcode-derived-data"
    assert dd.app_running is True
    assert any("Close Xcode" in b for b in dd.blockers)


def test_inspect_uv_probed_and_missing_binary_fallback(tmp_path):
    home = _make_home(tmp_path)
    probed_cache = home / "custom_uv_cache"
    _write_bytes(probed_cache / "archive.tar.gz", 4_096)

    # 1. Probed path -> Tier A native_cleanup (uv cache prune)
    res_probed = inspect_uv(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{probed_cache}\n"),
        min_report_bytes=1_024,
    )
    assert len(res_probed) == 1
    c = res_probed[0]
    assert c.id == "vendor-uv-cache"
    assert c.target == str(probed_cache)
    assert c.safety_tier == "A"
    assert c.recommended_action == "native_cleanup"
    assert c.native_cleanup_available is True
    assert c.native_cleanup_id == "uv_cache"
    assert "uv cache prune" in " ".join(c.evidence)

    # 2. Missing binary -> Tier B review fallback on ~/.cache/uv
    fallback_cache = home / ".cache/uv"
    _write_bytes(fallback_cache / "wheel.whl", 4_096)
    res_fallback = inspect_uv(
        home_dir=str(home),
        probe_runner=_not_found_output,
        min_report_bytes=1_024,
    )
    assert len(res_fallback) == 1
    fb = res_fallback[0]
    assert fb.target == str(fallback_cache)
    assert fb.safety_tier == "B"
    assert fb.recommended_action == "review"
    assert fb.disposition == "review"
    assert fb.native_cleanup_available is False
    assert fb.native_cleanup_id is None


def test_inspect_pnpm_probed_and_missing_binary_fallback(tmp_path):
    home = _make_home(tmp_path)
    probed_store = home / "custom_pnpm_store"
    _write_bytes(probed_store / "v3/files/00/blob", 4_096)

    # 1. Probed path -> Tier A native_cleanup (pnpm store prune)
    res_probed = inspect_pnpm(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{probed_store}\n"),
        min_report_bytes=1_024,
    )
    assert len(res_probed) == 1
    c = res_probed[0]
    assert c.id == "vendor-pnpm-store"
    assert c.target == str(probed_store)
    assert c.safety_tier == "A"
    assert c.recommended_action == "native_cleanup"
    assert c.native_cleanup_available is True
    assert c.native_cleanup_id == "pnpm_store"
    assert "pnpm store prune" in " ".join(c.evidence)

    # 2. Missing binary -> Tier B review fallback on ~/.local/share/pnpm
    fallback_store = home / ".local/share/pnpm"
    _write_bytes(fallback_store / "store/v3/blob", 4_096)
    res_fallback = inspect_pnpm(
        home_dir=str(home),
        probe_runner=_not_found_output,
        min_report_bytes=1_024,
    )
    assert len(res_fallback) == 1
    fb = res_fallback[0]
    assert fb.target == str(fallback_store)
    assert fb.safety_tier == "B"
    assert fb.recommended_action == "review"
    assert fb.disposition == "review"
    assert fb.native_cleanup_available is False
    assert fb.native_cleanup_id is None


def test_inspect_yarn_probed_and_fallback(tmp_path):
    home = _make_home(tmp_path)
    yarn_dir = home / "Library/Caches/Yarn"
    _write_bytes(yarn_dir / "v6/pkg.tgz", 4_096)

    res_probed = inspect_yarn(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{yarn_dir}\n"),
        min_report_bytes=1_024,
    )
    assert len(res_probed) == 1
    assert res_probed[0].id == "dev-yarn-cache"
    assert res_probed[0].safety_tier == "A"
    assert res_probed[0].recommended_action == "clear_cache"

    # Missing binary checks ~/.yarn/berry/cache and ~/Library/Caches/Yarn
    berry_dir = home / ".yarn/berry/cache"
    _write_bytes(berry_dir / "berry.zip", 4_096)
    res_fallback = inspect_yarn(
        home_dir=str(home),
        probe_runner=_not_found_output,
        min_report_bytes=1_024,
    )
    assert {c.id for c in res_fallback} == {"dev-yarn-berry-cache", "dev-yarn-cache"}
    assert all(c.safety_tier == "A" and c.recommended_action == "clear_cache" for c in res_fallback)


def test_inspect_gradle_maven_never_touches_config_files(tmp_path):
    home = _make_home(tmp_path)
    gradle_caches = home / ".gradle/caches"
    gradle_props = home / ".gradle/gradle.properties"
    gradle_init = home / ".gradle/init.d/custom.gradle"
    maven_repo = home / ".m2/repository"
    maven_settings = home / ".m2/settings.xml"

    _write_bytes(gradle_caches / "modules-2/a.jar", 4_096)
    _write_bytes(gradle_props, 512)
    _write_bytes(gradle_init, 512)
    _write_bytes(maven_repo / "org/example/lib.jar", 6_144)
    _write_bytes(maven_settings, 512)

    results = inspect_gradle_maven(home_dir=str(home), min_report_bytes=1_024)
    by_id = {c.id: c for c in results}
    assert set(by_id.keys()) == {"dev-gradle-caches", "dev-maven-repository"}
    assert by_id["dev-gradle-caches"].target == str(gradle_caches)
    assert by_id["dev-gradle-caches"].size_bytes == 4_096
    assert by_id["dev-maven-repository"].target == str(maven_repo)
    assert by_id["dev-maven-repository"].size_bytes == 6_144
    assert all(c.safety_tier == "A" and c.recommended_action == "clear_cache" for c in results)

    # Config files untouched and never included in targets
    for target in (c.target for c in results):
        assert "gradle.properties" not in target
        assert "init.d" not in target
        assert "settings.xml" not in target
    assert gradle_props.exists() and maven_settings.exists()


def test_inspect_cargo_never_touches_bin_credentials_or_config(tmp_path):
    home = _make_home(tmp_path)
    reg_cache = home / ".cargo/registry/cache"
    git_checkouts = home / ".cargo/git/checkouts"
    cargo_bin = home / ".cargo/bin/ripgrep"
    cargo_creds = home / ".cargo/credentials"
    cargo_creds_toml = home / ".cargo/credentials.toml"
    cargo_config = home / ".cargo/config.toml"

    _write_bytes(reg_cache / "index/serde.crate", 4_096)
    _write_bytes(git_checkouts / "repo-abc/src.rs", 2_048)
    _write_bytes(cargo_bin, 50_000)
    _write_bytes(cargo_creds, 256)
    _write_bytes(cargo_creds_toml, 256)
    _write_bytes(cargo_config, 256)

    results = inspect_cargo(home_dir=str(home), min_report_bytes=1_024)
    by_id = {c.id: c for c in results}
    assert set(by_id.keys()) == {"dev-cargo-registry-cache", "dev-cargo-git-checkouts"}
    assert by_id["dev-cargo-registry-cache"].target == str(reg_cache)
    assert by_id["dev-cargo-registry-cache"].size_bytes == 4_096
    assert by_id["dev-cargo-git-checkouts"].target == str(git_checkouts)
    assert by_id["dev-cargo-git-checkouts"].size_bytes == 2_048

    for target in (c.target for c in results):
        assert "/bin" not in target
        assert "credentials" not in target
        assert "config.toml" not in target
    assert cargo_bin.exists() and cargo_creds.exists() and cargo_creds_toml.exists() and cargo_config.exists()


def test_inspect_cocoapods_and_inspect_all_dev_tools(tmp_path):
    home = _make_home(tmp_path)
    pods_cache = home / "Library/Caches/CocoaPods"
    _write_bytes(pods_cache / "Pods/Release/AFNetworking.tar.gz", 4_096)

    pods_res = inspect_cocoapods(home_dir=str(home), min_report_bytes=1_024)
    assert len(pods_res) == 1
    assert pods_res[0].id == "dev-cocoapods-cache"
    assert pods_res[0].safety_tier == "A"
    assert pods_res[0].recommended_action == "clear_cache"

    # inspect_all_dev_tools combines all 7 inspectors cleanly using precomputed_sizes
    derived = home / "Library/Developer/Xcode/DerivedData"
    uv_cache = home / ".cache/uv"
    pnpm_store = home / ".local/share/pnpm"
    yarn_cache = home / "Library/Caches/Yarn"
    gradle_cache = home / ".gradle/caches"
    cargo_cache = home / ".cargo/registry/cache"
    for d in (derived, uv_cache, pnpm_store, yarn_cache, gradle_cache, cargo_cache):
        d.mkdir(parents=True, exist_ok=True)

    precomputed = {
        str(derived): 80 * MB,
        str(uv_cache): 25 * MB,
        str(pnpm_store): 30 * MB,
        str(yarn_cache): 20 * MB,
        str(gradle_cache): 70 * MB,
        str(cargo_cache): 60 * MB,
        str(pods_cache): 15 * MB,
    }

    def probe_runner(exe, args):
        if exe == "uv":
            return _ok_output(exe, args, stdout=f"{uv_cache}\n")
        if exe == "pnpm":
            return _ok_output(exe, args, stdout=f"{pnpm_store}\n")
        if exe == "yarn":
            return _ok_output(exe, args, stdout=f"{yarn_cache}\n")
        return _not_found_output(exe, args)

    all_cands = inspect_all_dev_tools(
        snapshot={},
        home_dir=str(home),
        probe_runner=probe_runner,
        precomputed_sizes=precomputed,
    )
    ids = {c.id for c in all_cands}
    assert ids == {
        "dev-xcode-derived-data",
        "vendor-uv-cache",
        "vendor-pnpm-store",
        "dev-yarn-cache",
        "dev-gradle-caches",
        "dev-cargo-registry-cache",
        "dev-cocoapods-cache",
    }


def test_dev_tools_refuses_symlinks_and_protected_paths_before_size_measurement(tmp_path, monkeypatch):
    home = _make_home(tmp_path)

    # 1. Symlink at ~/Library/Caches/CocoaPods -> real unprotected dir
    real_dir = home / "real_pods_target"
    _write_bytes(real_dir / "data.bin", 20 * MB)
    pods_link = home / "Library/Caches/CocoaPods"
    os.symlink(real_dir, pods_link)

    # 2. Protected path returned by uv probe (~/Documents/uv_cache)
    prot_uv = home / "Documents/uv_cache"
    _write_bytes(prot_uv / "secret.bin", 20 * MB)

    # 3. Symlink escape to protected path (~/Library/Caches/Yarn -> ~/Documents)
    yarn_escape = home / "Library/Caches/Yarn"
    os.symlink(home / "Documents", yarn_escape)

    def fail_lookup(*args, **kwargs):
        raise AssertionError("lookup_precomputed_size must NOT be called for symlinks or protected paths")

    def fail_measure(*args, **kwargs):
        raise AssertionError("measure_directory_bytes must NOT be called for symlinks or protected paths")

    monkeypatch.setattr(dt, "lookup_precomputed_size", fail_lookup)
    monkeypatch.setattr(dt, "measure_directory_bytes", fail_measure)

    # Unprotected symlink -> skipped ([]) without ever calling lookup or measure
    assert inspect_cocoapods(
        home_dir=str(home),
        precomputed_sizes={str(pods_link): 50 * MB},
        min_report_bytes=1_024,
    ) == []

    # Direct protected path -> Tier D blocked without ever calling lookup or measure
    uv_res = inspect_uv(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{prot_uv}\n"),
        precomputed_sizes={str(prot_uv): 50 * MB},
        min_report_bytes=1_024,
    )
    assert len(uv_res) == 1
    assert uv_res[0].safety_tier == "D"
    assert uv_res[0].protected is True
    assert uv_res[0].disposition == "blocked"
    assert uv_res[0].recommended_action is None

    # Symlink escape to ~/Documents -> Tier D blocked without ever calling lookup or measure
    yarn_res = inspect_yarn(
        home_dir=str(home),
        probe_runner=lambda exe, args: _ok_output(exe, args, stdout=f"{yarn_escape}\n"),
        precomputed_sizes={str(yarn_escape): 50 * MB},
        min_report_bytes=1_024,
    )
    assert len(yarn_res) == 1
    assert yarn_res[0].safety_tier == "D"
    assert yarn_res[0].protected is True
    assert yarn_res[0].disposition == "blocked"
    assert yarn_res[0].recommended_action is None


# ===========================================================================
# 3. Actions/validator.py & Actions/executor.py integration
# ===========================================================================


def test_validator_allows_new_dev_caches_and_rejects_xcode_archives(tmp_path):
    home = _make_home(tmp_path)
    archives = home / "Library/Developer/Xcode/Archives"
    derived = home / "Library/Developer/Xcode/DerivedData"
    cargo_cache = home / ".cargo/registry/cache"
    maven_repo = home / ".m2/repository"
    for d in (archives, derived, cargo_cache, maven_repo):
        d.mkdir(parents=True, exist_ok=True)

    # Archives must be REJECTED for clear_cache
    act_archives = ProposedAction(
        id="act-archives",
        action_type="clear_cache",
        target=str(archives),
        source_recommendation_id="dev-xcode-archives",
        risk="medium",
        reversible=True,
        requires_admin=False,
    )
    res_archives = validate_action(act_archives, snapshot={}, home_dir=str(home))
    assert res_archives.valid is False
    assert res_archives.checks.get("in_allowed_location") is False

    # DerivedData, .cargo/registry/cache, .m2/repository must be ALLOWED for clear_cache
    for idx, allowed_dir in enumerate((derived, cargo_cache, maven_repo), start=1):
        action = ProposedAction(
            id=f"act-dev-{idx}",
            action_type="clear_cache",
            target=str(allowed_dir),
            source_recommendation_id=f"dev-{idx}",
            risk="low",
            reversible=True,
            requires_admin=False,
        )
        res = validate_action(action, snapshot={}, home_dir=str(home))
        assert res.valid is True, f"Expected valid for {allowed_dir}, got: {res.reason}"


def test_executor_allowlist_includes_uv_and_pnpm_prune():
    assert ("uv", "cache", "prune") in ALLOWED_NATIVE_CLEANUP_COMMANDS
    assert ("pnpm", "store", "prune") in ALLOWED_NATIVE_CLEANUP_COMMANDS


# ===========================================================================
# 4. Analysis/dev_environments.py
# ===========================================================================


def test_scan_abandoned_dev_environments_node_python_rust_strictly_tier_b_review(tmp_path):
    home = _make_home(tmp_path)
    projects = home / "Projects"

    # Node project
    node_proj = projects / "old-node-app"
    _write_bytes(node_proj / "package.json", 64)
    _write_bytes(node_proj / "node_modules/pkg/index.js", 4_096)
    _set_age_days(node_proj / "package.json", 120)

    # Python project
    py_proj = projects / "old-py-app"
    _write_bytes(py_proj / "pyproject.toml", 64)
    _write_bytes(py_proj / ".venv/lib/site.py", 6_144)
    _set_age_days(py_proj / "pyproject.toml", 150)

    # Rust project
    rs_proj = projects / "old-rs-app"
    _write_bytes(rs_proj / "Cargo.toml", 64)
    _write_bytes(rs_proj / "target/debug/bin", 8_192)
    _set_age_days(rs_proj / "Cargo.toml", 200)

    candidates = scan_abandoned_dev_environments(
        scan_dirs=[str(projects)],
        snapshot={},
        home_dir=str(home),
        min_size_bytes=1_024,
        min_stale_days=90,
        now=FIXED_NOW,
    )
    assert len(candidates) == 3

    targets = {c.target for c in candidates}
    assert targets == {
        str(node_proj / "node_modules"),
        str(py_proj / ".venv"),
        str(rs_proj / "target"),
    }

    for cand in candidates:
        assert cand.safety_tier == "B"
        assert cand.recommended_action == "review"
        assert cand.category == "developer_cache"
        assert cand.reconstructible is True
        assert cand.app_running is False
        assert cand.blockers == []


def test_scan_abandoned_dev_environments_skips_missing_or_symlinked_manifest(tmp_path):
    home = _make_home(tmp_path)
    projects = home / "Projects"

    # 1. Missing manifest
    no_manifest = projects / "no-manifest"
    _write_bytes(no_manifest / "node_modules/lib.js", 4_096)

    # 2. Symlinked manifest
    external_pkg = tmp_path / "external_package.json"
    _write_bytes(external_pkg, 64)
    _set_age_days(external_pkg, 180)
    sym_manifest = projects / "sym-manifest"
    _write_bytes(sym_manifest / "node_modules/lib.js", 4_096)
    os.symlink(external_pkg, sym_manifest / "package.json")

    candidates = scan_abandoned_dev_environments(
        scan_dirs=[str(projects)],
        snapshot={},
        home_dir=str(home),
        min_size_bytes=1_024,
        min_stale_days=90,
        now=FIXED_NOW,
    )
    assert candidates == []


def test_scan_abandoned_dev_environments_suppresses_recent_edit_or_git_index(tmp_path):
    home = _make_home(tmp_path)
    projects = home / "Projects"

    # 1. Old manifest, but recent top-level file edit -> suppressed
    proj_recent_file = projects / "active-edit"
    _write_bytes(proj_recent_file / "package.json", 64)
    _write_bytes(proj_recent_file / "node_modules/lib.js", 4_096)
    _write_bytes(proj_recent_file / "README.md", 128)
    _set_age_days(proj_recent_file / "package.json", 180)
    _set_age_days(proj_recent_file / "README.md", 5)

    # 2. Old manifest, but recent .git/index edit -> suppressed
    proj_recent_git = projects / "active-git"
    _write_bytes(proj_recent_git / "pyproject.toml", 64)
    _write_bytes(proj_recent_git / ".venv/lib/mod.py", 4_096)
    _write_bytes(proj_recent_git / ".git/index", 128)
    _set_age_days(proj_recent_git / "pyproject.toml", 180)
    _set_age_days(proj_recent_git / ".git/index", 10)

    candidates = scan_abandoned_dev_environments(
        scan_dirs=[str(projects)],
        snapshot={},
        home_dir=str(home),
        min_size_bytes=1_024,
        min_stale_days=90,
        now=FIXED_NOW,
    )
    assert candidates == []


def test_scan_abandoned_dev_environments_active_process_and_no_sibling_false_match(tmp_path):
    home = _make_home(tmp_path)
    projects = home / "Projects"

    app_proj = projects / "app"
    _write_bytes(app_proj / "package.json", 64)
    _write_bytes(app_proj / "node_modules/a.js", 4_096)
    _set_age_days(app_proj / "package.json", 120)

    app2_proj = projects / "app2"
    _write_bytes(app2_proj / "package.json", 64)
    _write_bytes(app2_proj / "node_modules/b.js", 4_096)
    _set_age_days(app2_proj / "package.json", 120)

    # Process runs inside app2, NOT inside app
    snapshot = {
        "processes": [
            {"pid": 1001, "command": f"node {app2_proj}/server.js"},
        ]
    }
    candidates = scan_abandoned_dev_environments(
        scan_dirs=[str(projects)],
        snapshot=snapshot,
        home_dir=str(home),
        min_size_bytes=1_024,
        min_stale_days=90,
        now=FIXED_NOW,
    )
    by_target = {c.target: c for c in candidates}
    assert len(by_target) == 2

    c_app = by_target[str(app_proj / "node_modules")]
    assert c_app.app_running is False
    assert c_app.blockers == []

    c_app2 = by_target[str(app2_proj / "node_modules")]
    assert c_app2.app_running is True
    assert any("Active process detected" in b for b in c_app2.blockers)


def test_scan_abandoned_dev_environments_refuses_symlinked_artifact_and_protected_documents(tmp_path):
    home = _make_home(tmp_path)
    projects = home / "Projects"

    # 1. Symlinked artifact directory
    external_nm = tmp_path / "external_node_modules"
    _write_bytes(external_nm / "big.js", 4_096)
    sym_proj = projects / "sym-artifact"
    _write_bytes(sym_proj / "package.json", 64)
    _set_age_days(sym_proj / "package.json", 120)
    os.symlink(external_nm, sym_proj / "node_modules")

    # 2. Project inside protected ~/Documents
    docs_proj = home / "Documents/secret-proj"
    _write_bytes(docs_proj / "package.json", 64)
    _write_bytes(docs_proj / "node_modules/lib.js", 4_096)
    _set_age_days(docs_proj / "package.json", 120)

    candidates = scan_abandoned_dev_environments(
        scan_dirs=[str(projects), str(home / "Documents")],
        snapshot={},
        home_dir=str(home),
        min_size_bytes=1_024,
        min_stale_days=90,
        now=FIXED_NOW,
    )
    assert candidates == []
