"""
tests/test_recipes.py

Strictly read-only unit tests for Analysis/recipes.py:
- All 10 built-in RECIPES metadata, tiers, docs, rationales, exclusions, and defensive to_dict()
- CleanupRecipe validation rejecting forbidden flags, unsafe commands, raw strings,
  non-allowlisted preview commands, empty docs/exclusions, and invalid risk/tier/category/action
- match_recipe_for_candidate across explicit native_cleanup_id, Homebrew, npm, pip, Docker
  (build cache, images, stopped containers with reconstructible=False & persistent_state=False,
  volumes), macOS categories, and negative non-matching cases (e.g., Docker.app, pipette, pipx, pipewire)
"""

import json
import math
import pytest

from Analysis.recipes import (
    RECIPES,
    CleanupRecipe,
    get_recipe,
    list_recipes,
    match_recipe_for_candidate,
)
from cleaners.base import ALLOWED_READONLY_COMMANDS, FORBIDDEN_FLAGS
from models.cleanup_candidate import (
    VALID_CATEGORIES,
    VALID_SAFETY_TIERS,
    CleanupCandidate,
)

EXPECTED_RECIPE_IDS = frozenset({
    "homebrew_cleanup",
    "npm_cache_verify",
    "pip_cache_purge",
    "docker_build_cache",
    "docker_unused_images_containers",
    "docker_volumes",
    "macos_standard_caches",
    "macos_downloads_installers",
    "macos_trash",
    "macos_device_backups",
    "xcode_derived_data",
    "xcode_archives",
    "uv_cache",
    "pnpm_store",
    "yarn_cache",
    "gradle_maven_cache",
    "cargo_cache",
    "cocoapods_cache",
})


def _valid_recipe_kwargs(**overrides):
    kwargs = {
        "id": "custom_test_recipe",
        "source": "TestVendor",
        "category": "vendor_managed_cache",
        "safety_tier": "A",
        "reconstructible": True,
        "risk": 0.15,
        "requires_app_stopped": False,
        "preferred_action": "native_cleanup",
        "documentation": "https://example.com/docs/cleanup",
        "disposable_rationale": "Regenerable cache artifacts backed by vendor documentation.",
        "exclusions": ("Active user configuration files",),
        "detection": {"executable": "brew", "nested": {"k": [1, 2]}},
        "preview_command": ("brew", "cleanup", "--dry-run"),
        "native_cleanup_command": ("brew", "cleanup"),
    }
    kwargs.update(overrides)
    return kwargs


# ---------------------------------------------------------------------------
# 1. Built-in RECIPES registry checks
# ---------------------------------------------------------------------------


def test_builtin_recipes_exact_eighteen_ids_and_lookup_helpers():
    assert set(RECIPES.keys()) == EXPECTED_RECIPE_IDS
    assert len(RECIPES) == 18

    listed = list_recipes()
    assert len(listed) == 18
    assert {r.id for r in listed} == EXPECTED_RECIPE_IDS

    for recipe_id in EXPECTED_RECIPE_IDS:
        recipe = get_recipe(recipe_id)
        assert recipe is RECIPES[recipe_id]
        assert recipe.id == recipe_id

    assert get_recipe("nonexistent_recipe") is None
    assert get_recipe("") is None
    assert get_recipe(None) is None  # type: ignore[arg-type]
    assert get_recipe(123) is None  # type: ignore[arg-type]


@pytest.mark.parametrize("recipe_id", sorted(EXPECTED_RECIPE_IDS))
def test_builtin_recipe_invariants_and_defensive_to_dict(recipe_id):
    recipe = RECIPES[recipe_id]
    assert isinstance(recipe, CleanupRecipe)
    assert recipe.id == recipe_id
    assert isinstance(recipe.source, str) and recipe.source.strip()
    assert recipe.category in VALID_CATEGORIES
    assert recipe.safety_tier in VALID_SAFETY_TIERS
    assert isinstance(recipe.reconstructible, bool)
    assert isinstance(recipe.requires_app_stopped, bool)
    assert isinstance(recipe.risk, float) and 0.0 <= recipe.risk <= 1.0
    assert recipe.documentation.startswith("https://")
    assert isinstance(recipe.disposable_rationale, str) and len(recipe.disposable_rationale.strip()) >= 20
    assert isinstance(recipe.exclusions, tuple) and len(recipe.exclusions) >= 1
    assert all(isinstance(ex, str) and ex.strip() for ex in recipe.exclusions)
    assert isinstance(recipe.detection, dict) and len(recipe.detection) >= 1

    # Preview command, if set, must be explicitly allowlisted and read-only
    if recipe.preview_command is not None:
        exe, args = recipe.preview_command[0], recipe.preview_command[1:]
        assert exe in ALLOWED_READONLY_COMMANDS
        assert args in ALLOWED_READONLY_COMMANDS[exe]

    # Native cleanup command, if set, must never contain forbidden flags or unsafe subcommands
    if recipe.native_cleanup_command is not None:
        assert not any(part in FORBIDDEN_FLAGS for part in recipe.native_cleanup_command)
        assert recipe.native_cleanup_command[:3] != ("npm", "cache", "clean")
        assert recipe.native_cleanup_command[:3] != ("docker", "system", "prune")

    # to_dict() must be JSON-serializable and return defensive copies
    as_dict = recipe.to_dict()
    serialized = json.dumps(as_dict)
    reloaded = json.loads(serialized)
    assert reloaded == as_dict

    original_snapshot = recipe.to_dict()
    as_dict["exclusions"].append("MUTATED")
    as_dict["detection"]["injected"] = True
    for val in as_dict["detection"].values():
        if isinstance(val, list):
            val.append("MUTATED")
    if as_dict["preview_command"] is not None:
        as_dict["preview_command"].append("--mutated")
    if as_dict["native_cleanup_command"] is not None:
        as_dict["native_cleanup_command"].append("--mutated")

    assert recipe.to_dict() == original_snapshot


def test_builtin_recipe_specific_semantics():
    hb = RECIPES["homebrew_cleanup"]
    assert hb.safety_tier == "A"
    assert hb.reconstructible is True
    assert hb.preferred_action == "native_cleanup"
    assert hb.preview_command == ("brew", "cleanup", "--dry-run")
    assert hb.native_cleanup_command == ("brew", "cleanup")
    assert "120" in hb.disposable_rationale
    assert "homebrew" in hb.disposable_rationale.lower()

    npm = RECIPES["npm_cache_verify"]
    assert npm.safety_tier == "A"
    assert npm.reconstructible is True
    assert npm.preferred_action == "native_cleanup"
    assert npm.preview_command == ("npm", "config", "get", "cache")
    assert npm.native_cleanup_command == ("npm", "cache", "verify")

    pip_recipe = RECIPES["pip_cache_purge"]
    assert pip_recipe.source == "pip"
    assert pip_recipe.category == "vendor_managed_cache"
    assert pip_recipe.safety_tier == "A"
    assert pip_recipe.reconstructible is True
    assert pip_recipe.requires_app_stopped is False
    assert pip_recipe.preferred_action == "native_cleanup"
    assert pip_recipe.preview_command == ("pip3", "cache", "info")
    assert pip_recipe.native_cleanup_command == ("pip3", "cache", "purge")
    assert "pip.pypa.io" in pip_recipe.documentation
    exclusions_text = " ".join(pip_recipe.exclusions).lower()
    assert "site-packages" in exclusions_text
    assert "virtual environment" in exclusions_text or ".venv" in exclusions_text
    assert "requirements.txt" in exclusions_text
    assert "configuration" in exclusions_text
    assert pip_recipe.detection.get("executable") == "pip3"
    assert pip_recipe.detection.get("fallback_executable") == "pip"

    dbc = RECIPES["docker_build_cache"]
    assert dbc.safety_tier == "A"
    assert dbc.reconstructible is True
    assert dbc.risk > 0.0
    assert dbc.preferred_action == "native_cleanup"
    assert dbc.preview_command == ("docker", "system", "df", "-v")
    assert dbc.native_cleanup_command == ("docker", "builder", "prune")

    dic = RECIPES["docker_unused_images_containers"]
    assert dic.safety_tier == "B"
    assert dic.preferred_action == "review"
    assert dic.native_cleanup_command is None

    dv = RECIPES["docker_volumes"]
    assert dv.safety_tier == "C"
    assert dv.category == "app_support"
    assert dv.reconstructible is False
    assert dv.preferred_action == "review"
    assert dv.native_cleanup_command is None

    caches = RECIPES["macos_standard_caches"]
    assert caches.safety_tier == "A"
    assert caches.category == "cache"
    assert caches.requires_app_stopped is True
    assert caches.preferred_action == "clear_cache"
    assert caches.preview_command is None
    assert caches.native_cleanup_command is None

    installers = RECIPES["macos_downloads_installers"]
    assert installers.safety_tier == "A"
    assert installers.category == "installer"
    assert installers.preferred_action == "move_to_trash"

    trash = RECIPES["macos_trash"]
    assert trash.safety_tier == "B"
    assert trash.category == "trash"
    assert trash.reconstructible is False
    assert trash.preferred_action == "review"

    backups = RECIPES["macos_device_backups"]
    assert backups.safety_tier == "D"
    assert backups.category == "device_backup"
    assert backups.reconstructible is False
    assert backups.preferred_action == "open_native_management"
    assert backups.native_cleanup_command is None


def test_cleanup_recipe_is_frozen_and_deep_copies_detection():
    detection = {"nested": ["a", "b"]}
    recipe = CleanupRecipe(**_valid_recipe_kwargs(detection=detection))
    detection["nested"].append("mutated")
    detection["extra"] = 1
    assert recipe.detection == {"nested": ["a", "b"]}

    with pytest.raises(AttributeError):
        recipe.risk = 0.9  # type: ignore[misc]


# ---------------------------------------------------------------------------
# 2. CleanupRecipe validation & safety refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_cmd",
    [
        ("brew", "cleanup", "--force"),
        ("brew", "cleanup", "-f"),
        ("docker", "builder", "prune", "--all"),
        ("docker", "builder", "prune", "-a"),
        ("docker", "builder", "prune", "--volumes"),
        ("brew", "cleanup", "--force=true"),
        ("docker", "builder", "prune", "--all=true"),
        ("docker", "builder", "prune", "--volumes=1"),
        ("docker", "builder", "prune", "-af"),
        ("docker", "builder", "prune", "-vf"),
        ("docker", "builder", "prune", "-fa"),
        ("docker", "builder", "prune", "-f=1"),
        ("npm", "cache", "clean"),
        ("npm", "cache", "clean", "--quiet"),
        ("docker", "system", "prune"),
        ("docker", "system", "prune", "--filter", "until=24h"),
    ],
)
def test_recipe_rejects_forbidden_flags_and_unsafe_native_commands(bad_cmd):
    with pytest.raises(ValueError):
        CleanupRecipe(**_valid_recipe_kwargs(native_cleanup_command=bad_cmd))


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "brew cleanup",
        ["brew", "cleanup"],
        (),
        ("",),
        ("brew", "   "),
        ("brew", 123),
    ],
)
def test_recipe_rejects_raw_string_or_malformed_native_commands(bad_cmd):
    with pytest.raises(ValueError):
        CleanupRecipe(**_valid_recipe_kwargs(native_cleanup_command=bad_cmd))


@pytest.mark.parametrize(
    "bad_preview",
    [
        "brew cleanup --dry-run",
        ["brew", "cleanup", "--dry-run"],
        (),
        ("brew",),
        ("brew", "cleanup"),
        ("brew", "cleanup", "--dry-run", "--force"),
        ("npm", "cache", "verify"),
        ("npm", "cache", "clean", "--force"),
        ("docker", "system", "prune"),
        ("docker", "builder", "prune"),
        ("rm", "-rf", "/tmp/x"),
        ("brew", ""),
    ],
)
def test_recipe_rejects_non_allowlisted_or_raw_preview_commands(bad_preview):
    with pytest.raises(ValueError):
        CleanupRecipe(**_valid_recipe_kwargs(preview_command=bad_preview))


@pytest.mark.parametrize(
    "field_name,bad_value",
    [
        ("id", ""),
        ("id", "   "),
        ("id", None),
        ("source", ""),
        ("source", "  "),
        ("documentation", ""),
        ("documentation", "   "),
        ("documentation", None),
        ("disposable_rationale", ""),
        ("disposable_rationale", "   "),
        ("exclusions", ()),
        ("exclusions", ["not a tuple"]),
        ("exclusions", ("valid", "   ")),
        ("exclusions", (123,)),
        ("risk", -0.01),
        ("risk", 1.01),
        ("risk", math.nan),
        ("risk", math.inf),
        ("risk", -math.inf),
        ("risk", True),
        ("risk", "0.2"),
        ("safety_tier", "E"),
        ("safety_tier", ""),
        ("safety_tier", None),
        ("category", "not_a_real_category"),
        ("category", ""),
        ("category", None),
        ("preferred_action", "delete_permanently"),
        ("preferred_action", "rm_rf"),
        ("preferred_action", ""),
        ("reconstructible", "yes"),
        ("requires_app_stopped", 0),
        ("detection", ["not", "a", "dict"]),
    ],
)
def test_recipe_rejects_invalid_fields(field_name, bad_value):
    with pytest.raises(ValueError):
        CleanupRecipe(**_valid_recipe_kwargs(**{field_name: bad_value}))


# ---------------------------------------------------------------------------
# 3. match_recipe_for_candidate
# ---------------------------------------------------------------------------


def test_match_recipe_non_candidate_returns_none():
    assert match_recipe_for_candidate(None) is None  # type: ignore[arg-type]
    assert match_recipe_for_candidate({"id": "x"}) is None  # type: ignore[arg-type]


def test_match_recipe_explicit_native_cleanup_id_takes_priority():
    cand = CleanupCandidate(
        id="cand-explicit",
        target="/tmp/something",
        target_type="directory",
        category="unknown",
        native_cleanup_id="npm_cache_verify",
    )
    assert match_recipe_for_candidate(cand) is RECIPES["npm_cache_verify"]


def test_match_recipe_homebrew_variants():
    for kwargs in (
        {
            "id": "hb-1",
            "target": "/Users/u/Library/Caches/Homebrew",
            "target_type": "vendor_resource",
            "category": "vendor_managed_cache",
            "source": "Homebrew",
        },
        {
            "id": "hb-2",
            "target": "homebrew:cache",
            "target_type": "vendor_resource",
            "category": "developer_cache",
            "source": "brew",
        },
        {
            "id": "hb-3",
            "target": "/opt/homebrew/Caches/Homebrew",
            "target_type": "directory",
            "category": "cache",
            "source": None,
        },
    ):
        cand = CleanupCandidate(**kwargs)
        assert match_recipe_for_candidate(cand) is RECIPES["homebrew_cleanup"]


def test_match_recipe_npm_variants():
    for kwargs in (
        {
            "id": "npm-1",
            "target": "/Users/u/.npm",
            "target_type": "vendor_resource",
            "category": "vendor_managed_cache",
            "source": "npm",
        },
        {
            "id": "npm-2",
            "target": "/Users/u/.npm/_cacache",
            "target_type": "directory",
            "category": "developer_cache",
            "source": "npm CLI",
        },
        {
            "id": "npm-3",
            "target": "npm:cache",
            "target_type": "vendor_resource",
            "category": "cache",
        },
    ):
        cand = CleanupCandidate(**kwargs)
        assert match_recipe_for_candidate(cand) is RECIPES["npm_cache_verify"]


def test_match_recipe_pip_positive_and_negative_variants():
    # Positive matches for pip caches
    for kwargs in (
        {
            "id": "pip-1",
            "target": "/Users/u/Library/Caches/pip",
            "target_type": "vendor_resource",
            "category": "vendor_managed_cache",
            "source": "pip",
        },
        {
            "id": "pip-2",
            "target": "/Users/u/.cache/pip",
            "target_type": "directory",
            "category": "developer_cache",
            "source": "pip3",
        },
        {
            "id": "pip-3",
            "target": "/custom/pip/cache",
            "target_type": "directory",
            "category": "developer_cache",
            "source": "pip Cache",
        },
        {
            "id": "pip-4",
            "target": "/custom/pip3/cache",
            "target_type": "directory",
            "category": "cache",
            "source": "pip3 cache",
        },
        {
            "id": "pip-5",
            "target": "pip:cache",
            "target_type": "vendor_resource",
            "category": "vendor_managed_cache",
        },
        {
            "id": "pip-6",
            "target": "/Users/u/Library/Caches/pip/",
            "target_type": "directory",
            "category": "cache",
            "source": None,
        },
        {
            "id": "pip-7",
            "target": "/Users/u/Library/Caches/pip/http-v2",
            "target_type": "directory",
            "category": "developer_cache",
            "source": None,
        },
        {
            "id": "pip-8",
            "target": "/Users/u/.cache/pip/wheels",
            "target_type": "directory",
            "category": "developer_cache",
            "source": None,
        },
    ):
        cand = CleanupCandidate(**kwargs)
        assert match_recipe_for_candidate(cand) is RECIPES["pip_cache_purge"]

    # Negative matches: similarly named tools must NEVER match pip_cache_purge
    for kwargs in (
        {
            "id": "neg-pipette-dev",
            "target": "/Users/u/Library/Caches/pipette",
            "target_type": "directory",
            "category": "developer_cache",
            "source": "pipette",
        },
        {
            "id": "neg-pipx-dev",
            "target": "/Users/u/Library/Caches/pipx",
            "target_type": "directory",
            "category": "developer_cache",
            "source": "pipx",
        },
        {
            "id": "neg-pipewire-dev",
            "target": "/Users/u/.cache/pipewire",
            "target_type": "directory",
            "category": "developer_cache",
            "source": "pipewire",
        },
        {
            "id": "neg-pip-personal",
            "target": "/Users/u/Documents/pip-requirements.txt",
            "target_type": "file",
            "category": "personal_file",
            "source": "pip",
        },
        {
            "id": "neg-pip-app-support",
            "target": "/Users/u/Library/Application Support/pip",
            "target_type": "directory",
            "category": "app_support",
            "source": "pip",
        },
        {
            "id": "neg-pip-installed-app",
            "target": "/Applications/Pip.app",
            "target_type": "app",
            "category": "installed_app",
            "source": "pip",
        },
    ):
        cand = CleanupCandidate(**kwargs)
        assert match_recipe_for_candidate(cand) is None

    # Standard caches for pipette/pipx/pipewire must match macos_standard_caches, NOT pip_cache_purge
    for name in ("pipette", "pipx", "pipewire"):
        cand = CleanupCandidate(
            id=f"neg-std-{name}",
            target=f"/Users/u/Library/Caches/{name}",
            target_type="directory",
            category="cache",
            source=name,
        )
        assert match_recipe_for_candidate(cand) is RECIPES["macos_standard_caches"]


def test_match_recipe_docker_build_cache_images_containers_and_volumes():
    # Build cache
    build_cache = CleanupCandidate(
        id="vendor-docker-build-cache",
        target="docker://build_cache",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        source="Docker",
        reconstructible=True,
        persistent_state=False,
    )
    assert match_recipe_for_candidate(build_cache) is RECIPES["docker_build_cache"]

    # Images
    images = CleanupCandidate(
        id="vendor-docker-images",
        target="docker://images",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        source="Docker",
        reconstructible=True,
        persistent_state=False,
    )
    assert match_recipe_for_candidate(images) is RECIPES["docker_unused_images_containers"]

    # Stopped containers: reconstructible=False, persistent_state=False, NO explicit native_cleanup_id
    # Must still match docker_unused_images_containers (not docker_volumes!).
    stopped_containers = CleanupCandidate(
        id="vendor-docker-containers",
        target="docker://containers",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        source="Docker",
        reconstructible=False,
        persistent_state=False,
        native_cleanup_id=None,
    )
    assert match_recipe_for_candidate(stopped_containers) is RECIPES["docker_unused_images_containers"]

    # Volumes by target cue
    volumes = CleanupCandidate(
        id="vendor-docker-volumes",
        target="docker://volumes",
        target_type="vendor_resource",
        category="app_support",
        source="Docker",
        reconstructible=False,
        persistent_state=True,
    )
    assert match_recipe_for_candidate(volumes) is RECIPES["docker_volumes"]

    # Volumes by persistent_state=True even without "volume" in target/id
    persistent_docker = CleanupCandidate(
        id="vendor-docker-state",
        target="docker://state",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        source="Docker",
        reconstructible=False,
        persistent_state=True,
    )
    assert match_recipe_for_candidate(persistent_docker) is RECIPES["docker_volumes"]


def test_match_recipe_macos_categories():
    cache = CleanupCandidate(
        id="mac-cache",
        target="/Users/u/Library/Caches/com.example.app",
        target_type="directory",
        category="cache",
    )
    assert match_recipe_for_candidate(cache) is RECIPES["macos_standard_caches"]

    orphaned_cache = CleanupCandidate(
        id="mac-orphaned-cache",
        target="/Users/u/Library/Caches/com.removed.app",
        target_type="directory",
        category="orphaned_cache",
    )
    assert match_recipe_for_candidate(orphaned_cache) is RECIPES["macos_standard_caches"]

    orphaned_outside = CleanupCandidate(
        id="mac-orphaned-other",
        target="/Users/u/Other/com.removed.app",
        target_type="directory",
        category="orphaned_cache",
    )
    assert match_recipe_for_candidate(orphaned_outside) is None

    installer = CleanupCandidate(
        id="mac-installer",
        target="/Users/u/Downloads/App.dmg",
        target_type="file",
        category="installer",
    )
    assert match_recipe_for_candidate(installer) is RECIPES["macos_downloads_installers"]

    trash = CleanupCandidate(
        id="mac-trash",
        target="/Users/u/.Trash/old.zip",
        target_type="file",
        category="trash",
    )
    assert match_recipe_for_candidate(trash) is RECIPES["macos_trash"]

    backup = CleanupCandidate(
        id="mac-backup",
        target="/Users/u/Library/Application Support/MobileSync/Backup/udid-1",
        target_type="directory",
        category="device_backup",
    )
    assert match_recipe_for_candidate(backup) is RECIPES["macos_device_backups"]


def test_docker_app_and_unrelated_candidates_do_not_false_match():
    docker_app = CleanupCandidate(
        id="app-docker",
        target="/Applications/Docker.app",
        target_type="app",
        category="installed_app",
        source="Docker",
    )
    assert match_recipe_for_candidate(docker_app) is None

    docker_desktop_app = CleanupCandidate(
        id="app-docker-desktop",
        target="/Applications/Docker.app",
        target_type="app",
        category="installed_app",
        source="Docker Desktop",
    )
    assert match_recipe_for_candidate(docker_desktop_app) is None

    personal_file = CleanupCandidate(
        id="doc-1",
        target="/Users/u/Documents/homebrew-notes.txt",
        target_type="file",
        category="personal_file",
        source="Homebrew",
    )
    assert match_recipe_for_candidate(personal_file) is None

    app_support = CleanupCandidate(
        id="as-1",
        target="/Users/u/Library/Application Support/OldApp",
        target_type="directory",
        category="app_support",
        source="OldApp",
    )
    assert match_recipe_for_candidate(app_support) is None
