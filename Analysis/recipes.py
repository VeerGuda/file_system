"""
Analysis/recipes.py

Validated, documentation-backed cleanup recipe registry.

Recipes describe safe inspection commands, reconstructibility rationales,
explicit exclusions, and planned future native cleanup commands. Nothing in
this module executes cleanup commands or mutates the filesystem.
"""

import copy
from dataclasses import dataclass
import math
from typing import Any, Dict, List, Optional, Tuple

from Actions.models import ALLOWED_ACTION_TYPES
from cleaners.base import ALLOWED_READONLY_COMMANDS, FORBIDDEN_FLAGS
from models.cleanup_candidate import (
    VALID_CATEGORIES,
    VALID_SAFETY_TIERS,
    CleanupCandidate,
)


def _validate_non_empty_str(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


def _validate_preview_command(cmd: Optional[Tuple[str, ...]]) -> None:
    if cmd is None:
        return
    if not isinstance(cmd, tuple) or len(cmd) < 2 or not all(isinstance(part, str) and part for part in cmd):
        raise ValueError("preview_command must be a tuple of non-empty strings (executable, *args) or None")
    executable, args = cmd[0], cmd[1:]
    if executable not in ALLOWED_READONLY_COMMANDS:
        raise ValueError(f"preview_command executable {executable!r} is not in ALLOWED_READONLY_COMMANDS")
    for arg in args:
        if arg in FORBIDDEN_FLAGS:
            raise ValueError(f"preview_command contains forbidden flag {arg!r}")
    if args not in ALLOWED_READONLY_COMMANDS[executable]:
        raise ValueError(f"preview_command {cmd!r} is not allowlisted in ALLOWED_READONLY_COMMANDS")


_FORBIDDEN_SHORT_FLAGS = frozenset(
    flag[1] for flag in FORBIDDEN_FLAGS if len(flag) == 2 and flag.startswith("-")
)


def _validate_native_cleanup_command(cmd: Optional[Tuple[str, ...]]) -> None:
    if cmd is None:
        return
    if not isinstance(cmd, tuple) or len(cmd) == 0 or not all(isinstance(part, str) and part.strip() for part in cmd):
        raise ValueError("native_cleanup_command must be a non-empty tuple of non-empty strings or None")
    for part in cmd:
        if part in FORBIDDEN_FLAGS:
            raise ValueError(f"native_cleanup_command must not contain forbidden flag {part!r}")
        if part.startswith("--") and "=" in part:
            flag_name = part.split("=", 1)[0]
            if flag_name in FORBIDDEN_FLAGS:
                raise ValueError(f"native_cleanup_command must not contain forbidden flag {part!r}")
        if part.startswith("-") and not part.startswith("--") and len(part) > 1:
            short_cluster = part[1:].split("=", 1)[0]
            if short_cluster.isalpha() and any(ch in _FORBIDDEN_SHORT_FLAGS for ch in short_cluster):
                raise ValueError(f"native_cleanup_command must not contain forbidden short flag {part!r}")
    if len(cmd) >= 3 and cmd[:3] == ("npm", "cache", "clean"):
        raise ValueError("native_cleanup_command must never use ('npm', 'cache', 'clean')")
    if len(cmd) >= 3 and cmd[:3] == ("docker", "system", "prune"):
        raise ValueError("native_cleanup_command must never use ('docker', 'system', 'prune')")


@dataclass(frozen=True)
class CleanupRecipe:
    """Validated metadata describing a documented cleanup recipe."""

    id: str
    source: str
    category: str
    safety_tier: str
    reconstructible: bool
    risk: float
    requires_app_stopped: bool
    preferred_action: str
    documentation: str
    disposable_rationale: str
    exclusions: Tuple[str, ...]
    detection: Dict[str, Any]
    preview_command: Optional[Tuple[str, ...]] = None
    native_cleanup_command: Optional[Tuple[str, ...]] = None

    def __post_init__(self) -> None:
        _validate_non_empty_str(self.id, "id")
        _validate_non_empty_str(self.source, "source")
        _validate_non_empty_str(self.documentation, "documentation")
        _validate_non_empty_str(self.disposable_rationale, "disposable_rationale")

        if not isinstance(self.category, str) or self.category not in VALID_CATEGORIES:
            raise ValueError(
                f"Invalid category {self.category!r}; valid categories are: {sorted(VALID_CATEGORIES)}"
            )

        if not isinstance(self.safety_tier, str) or self.safety_tier not in VALID_SAFETY_TIERS:
            raise ValueError(
                f"Invalid safety_tier {self.safety_tier!r}; valid tiers are: {sorted(VALID_SAFETY_TIERS)}"
            )

        if not isinstance(self.reconstructible, bool):
            raise ValueError("reconstructible must be a bool")

        if not isinstance(self.requires_app_stopped, bool):
            raise ValueError("requires_app_stopped must be a bool")

        if isinstance(self.risk, bool) or not isinstance(self.risk, (int, float)):
            raise ValueError("risk must be a finite float in [0.0, 1.0]")
        fval = float(self.risk)
        if not math.isfinite(fval) or not (0.0 <= fval <= 1.0):
            raise ValueError("risk must be a finite float in [0.0, 1.0]")
        object.__setattr__(self, "risk", fval)

        if not isinstance(self.preferred_action, str) or self.preferred_action not in ALLOWED_ACTION_TYPES:
            raise ValueError(
                f"Invalid preferred_action {self.preferred_action!r}; "
                f"allowed actions are: {sorted(ALLOWED_ACTION_TYPES)}"
            )

        if (
            not isinstance(self.exclusions, tuple)
            or len(self.exclusions) == 0
            or not all(isinstance(item, str) and item.strip() for item in self.exclusions)
        ):
            raise ValueError("exclusions must be a non-empty tuple of non-empty strings")

        if not isinstance(self.detection, dict):
            raise ValueError("detection must be a dict")
        object.__setattr__(self, "detection", copy.deepcopy(self.detection))

        _validate_preview_command(self.preview_command)
        _validate_native_cleanup_command(self.native_cleanup_command)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "category": self.category,
            "safety_tier": self.safety_tier,
            "reconstructible": self.reconstructible,
            "risk": self.risk,
            "requires_app_stopped": self.requires_app_stopped,
            "preferred_action": self.preferred_action,
            "documentation": self.documentation,
            "disposable_rationale": self.disposable_rationale,
            "exclusions": list(self.exclusions),
            "detection": copy.deepcopy(self.detection),
            "preview_command": list(self.preview_command) if self.preview_command is not None else None,
            "native_cleanup_command": (
                list(self.native_cleanup_command) if self.native_cleanup_command is not None else None
            ),
        }


RECIPES: Dict[str, CleanupRecipe] = {
    "homebrew_cleanup": CleanupRecipe(
        id="homebrew_cleanup",
        source="Homebrew",
        category="vendor_managed_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.15,
        requires_app_stopped=False,
        preferred_action="native_cleanup",
        documentation="https://docs.brew.sh/Manpage#cleanup-options-formulacask-",
        disposable_rationale=(
            "Homebrew cached downloads, stale lock files, and outdated formula/cask versions "
            "are reconstructible from configured taps. Homebrew documents that 'brew cleanup' "
            "removes outdated downloads and downloads older than 120 days (this 120-day rule "
            "applies specifically to Homebrew)."
        ),
        exclusions=(
            "Active installed formula and cask versions in the Cellar and Caskroom",
            "Pinned formulae, custom taps, and user configuration files",
        ),
        detection={
            "executable": "brew",
            "cache_path_command": ["brew", "--cache"],
            "preview_command": ["brew", "cleanup", "--dry-run"],
        },
        preview_command=("brew", "cleanup", "--dry-run"),
        native_cleanup_command=("brew", "cleanup"),
    ),
    "npm_cache_verify": CleanupRecipe(
        id="npm_cache_verify",
        source="npm",
        category="vendor_managed_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.10,
        requires_app_stopped=False,
        preferred_action="native_cleanup",
        documentation="https://docs.npmjs.com/cli/commands/npm-cache",
        disposable_rationale=(
            "npm's content-addressable package cache is self-healing and reconstructible from "
            "the npm registry. Official npm documentation recommends 'npm cache verify' to "
            "garbage-collect unreferenced data and verify cache integrity instead of forcing "
            "a full cache wipe."
        ),
        exclusions=(
            "Project node_modules directories and lockfiles",
            "Forced cache clearing; only native 'npm cache verify' is permitted",
        ),
        detection={
            "executable": "npm",
            "cache_path_command": ["npm", "config", "get", "cache"],
            "default_path": "~/.npm",
        },
        preview_command=("npm", "config", "get", "cache"),
        native_cleanup_command=("npm", "cache", "verify"),
    ),
    "pip_cache_purge": CleanupRecipe(
        id="pip_cache_purge",
        source="pip",
        category="vendor_managed_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.12,
        requires_app_stopped=False,
        preferred_action="native_cleanup",
        documentation="https://pip.pypa.io/en/stable/cli/pip_cache/",
        disposable_rationale=(
            "pip wheel and HTTP download caches are safely rebuildable from package indexes; "
            "clearing them only increases download/build time on future installs."
        ),
        exclusions=(
            "Installed packages in site-packages",
            "Virtual environments (.venv/venv)",
            "requirements.txt, pyproject.toml, and lockfiles",
            "pip configuration files",
        ),
        detection={
            "executable": "pip3",
            "fallback_executable": "pip",
            "cache_path_hint": "~/Library/Caches/pip",
        },
        preview_command=("pip3", "cache", "info"),
        native_cleanup_command=("pip3", "cache", "purge"),
    ),
    "docker_build_cache": CleanupRecipe(
        id="docker_build_cache",
        source="Docker",
        category="vendor_managed_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.20,
        requires_app_stopped=False,
        preferred_action="native_cleanup",
        documentation="https://docs.docker.com/reference/cli/docker/builder/prune/",
        disposable_rationale=(
            "Docker BuildKit build cache layers are reconstructible from Dockerfiles and build "
            "contexts. Pruning unused build cache frees disk space safely, with the tradeoff "
            "of slower future image builds until layers are rebuilt."
        ),
        exclusions=(
            "Running containers, tagged images, and persistent Docker volumes",
            "Broad all-resource or volume pruning flags",
        ),
        detection={
            "executable": "docker",
            "probe_command": ["docker", "system", "df", "-v"],
            "resource_type": "build_cache",
        },
        preview_command=("docker", "system", "df", "-v"),
        native_cleanup_command=("docker", "builder", "prune"),
    ),
    "docker_unused_images_containers": CleanupRecipe(
        id="docker_unused_images_containers",
        source="Docker",
        category="vendor_managed_cache",
        safety_tier="B",
        reconstructible=True,
        risk=0.50,
        requires_app_stopped=False,
        preferred_action="review",
        documentation="https://docs.docker.com/reference/cli/docker/system/df/",
        disposable_rationale=(
            "Unused Docker images and stopped containers can often be re-pulled or rebuilt, "
            "but locally built images without a remote registry or stopped containers with "
            "unexported filesystem changes may still be needed. Explicit user confirmation "
            "is required and no automatic cleanup command is planned."
        ),
        exclusions=(
            "Running containers, active images in use, and all persistent Docker volumes",
            "Automated pruning without explicit user confirmation",
        ),
        detection={
            "executable": "docker",
            "probe_command": ["docker", "system", "df", "-v"],
            "resource_type": "images_and_containers",
        },
        preview_command=("docker", "system", "df", "-v"),
        native_cleanup_command=None,
    ),
    "docker_volumes": CleanupRecipe(
        id="docker_volumes",
        source="Docker",
        category="app_support",
        safety_tier="C",
        reconstructible=False,
        risk=0.80,
        requires_app_stopped=False,
        preferred_action="review",
        documentation="https://docs.docker.com/engine/storage/volumes/",
        disposable_rationale=(
            "Docker volumes store persistent application and database state that is NOT "
            "reconstructible once deleted. Volumes are strictly review-only and are never "
            "auto-cleaned."
        ),
        exclusions=(
            "All named and anonymous Docker volumes are excluded from automated cleanup",
            "Any automated volume pruning or destructive volume flags",
        ),
        detection={
            "executable": "docker",
            "probe_command": ["docker", "system", "df", "-v"],
            "resource_type": "volumes",
        },
        preview_command=("docker", "system", "df", "-v"),
        native_cleanup_command=None,
    ),
    "macos_standard_caches": CleanupRecipe(
        id="macos_standard_caches",
        source="macOS",
        category="cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.10,
        requires_app_stopped=True,
        preferred_action="clear_cache",
        documentation=(
            "https://developer.apple.com/library/archive/documentation/FileManagement/"
            "Conceptual/FileSystemProgrammingGuide/FileSystemOverview/FileSystemOverview.html"
        ),
        disposable_rationale=(
            "Apple's File System Programming Guide specifies that ~/Library/Caches stores "
            "discardable, regenerable cache data that applications must be able to recreate "
            "if removed while the owning application is not running."
        ),
        exclusions=(
            "Caches owned by currently running applications",
            "Protected system caches under /System or /private",
            "Persistent data in ~/Library/Application Support",
        ),
        detection={
            "base_paths": ["~/Library/Caches"],
            "requires_standard_cache_dir": True,
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "macos_downloads_installers": CleanupRecipe(
        id="macos_downloads_installers",
        source="macOS",
        category="installer",
        safety_tier="A",
        reconstructible=True,
        risk=0.15,
        requires_app_stopped=False,
        preferred_action="move_to_trash",
        documentation=(
            "https://developer.apple.com/library/archive/documentation/FileManagement/"
            "Conceptual/FileSystemProgrammingGuide/FileSystemOverview/FileSystemOverview.html"
        ),
        disposable_rationale=(
            "Downloaded installer artifacts (.dmg, .pkg, .iso) in ~/Downloads are typically "
            "redundant once software is installed and can be re-downloaded if needed; moving "
            "them to Trash preserves reversibility."
        ),
        exclusions=(
            "Recent downloads below the recency threshold",
            "Personal documents, archives, and non-installer files in ~/Downloads",
            "Files outside ~/Downloads or protected directories",
        ),
        detection={
            "base_paths": ["~/Downloads"],
            "extensions": [".dmg", ".pkg", ".iso"],
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "macos_trash": CleanupRecipe(
        id="macos_trash",
        source="macOS",
        category="trash",
        safety_tier="B",
        reconstructible=False,
        risk=0.10,
        requires_app_stopped=False,
        preferred_action="review",
        documentation="https://support.apple.com/guide/mac-help/delete-files-and-folders-on-mac-mchlp1093/mac",
        disposable_rationale=(
            "Items in ~/.Trash were staged for removal by the user, but per Apple Trash "
            "semantics emptying Trash is permanent and items are not reconstructible once "
            "emptied; therefore Trash items remain review-only and require explicit user action."
        ),
        exclusions=(
            "Automated permanent emptying of ~/.Trash",
            "Recently trashed items below the configurable age threshold",
        ),
        detection={
            "base_paths": ["~/.Trash"],
            "requires_trash_dir": True,
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "macos_device_backups": CleanupRecipe(
        id="macos_device_backups",
        source="macOS",
        category="device_backup",
        safety_tier="D",
        reconstructible=False,
        risk=0.90,
        requires_app_stopped=False,
        preferred_action="open_native_management",
        documentation="https://support.apple.com/en-us/108809",
        disposable_rationale=(
            "Local iPhone and iPad backups under ~/Library/Application Support/MobileSync/Backup "
            "contain irreplaceable user device data that is not reconstructible once removed. "
            "They are Tier D protected and must only be managed via Finder or System Settings."
        ),
        exclusions=(
            "All automated deletion, trashing, or quarantine of MobileSync/Backup directories",
            "Direct filesystem removal outside Finder or macOS Storage Management",
        ),
        detection={
            "base_paths": ["~/Library/Application Support/MobileSync/Backup"],
            "protected": True,
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "xcode_derived_data": CleanupRecipe(
        id="xcode_derived_data",
        source="Xcode",
        category="developer_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.12,
        requires_app_stopped=True,
        preferred_action="clear_cache",
        documentation="https://developer.apple.com/documentation/xcode",
        disposable_rationale=(
            "Xcode DerivedData stores intermediate build products, Swift/Clang indexes, "
            "and build logs that Xcode regenerates automatically on the next build. "
            "Clearing it while Xcode is closed is safe and only increases the next build time."
        ),
        exclusions=(
            "Project source code and Git repositories",
            "Xcode Signing and Provisioning Profiles",
            "Xcode Archives (.xcarchive) and dSYM symbols",
            "CoreSimulator user data and installed simulator runtimes",
        ),
        detection={
            "base_paths": ["~/Library/Developer/Xcode/DerivedData"],
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "xcode_archives": CleanupRecipe(
        id="xcode_archives",
        source="Xcode",
        category="developer_cache",
        safety_tier="B",
        reconstructible=False,
        risk=0.45,
        requires_app_stopped=True,
        preferred_action="review",
        documentation="https://developer.apple.com/documentation/xcode/distributing-your-app-for-beta-testing-and-releases",
        disposable_rationale=(
            "Xcode Archives store packaged .xcarchive app builds and dSYM debug symbols "
            "generated for TestFlight or App Store distribution. Because exact build "
            "artifacts and dSYMs may be required for crash symbolication and cannot be "
            "automatically reconstructed, archives require explicit user review."
        ),
        exclusions=(
            "Active or submitted app builds in Xcode Archives",
            "dSYM symbol bundles needed for production crash symbolication",
        ),
        detection={
            "base_paths": ["~/Library/Developer/Xcode/Archives"],
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "uv_cache": CleanupRecipe(
        id="uv_cache",
        source="uv",
        category="vendor_managed_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.12,
        requires_app_stopped=False,
        preferred_action="native_cleanup",
        documentation="https://docs.astral.sh/uv/concepts/cache/",
        disposable_rationale=(
            "uv's global package and wheel cache is reconstructible from configured "
            "Python package indexes. Official uv documentation provides 'uv cache prune' "
            "to remove unreachable cache entries safely without disturbing active environments."
        ),
        exclusions=(
            "Active .venv virtual environments",
            "pyproject.toml and uv.lock project files",
        ),
        detection={
            "executable": "uv",
            "cache_path_command": ["uv", "cache", "dir"],
            "default_path": "~/.cache/uv",
        },
        preview_command=("uv", "cache", "dir"),
        native_cleanup_command=("uv", "cache", "prune"),
    ),
    "pnpm_store": CleanupRecipe(
        id="pnpm_store",
        source="pnpm",
        category="vendor_managed_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.12,
        requires_app_stopped=False,
        preferred_action="native_cleanup",
        documentation="https://pnpm.io/cli/store#prune",
        disposable_rationale=(
            "pnpm's content-addressable store caches downloaded package files shared across "
            "projects and is reconstructible from the npm registry. Running 'pnpm store prune' "
            "removes only unreferenced packages while leaving linked project dependencies intact."
        ),
        exclusions=(
            "Packages currently referenced by any project node_modules",
            "Project pnpm-lock.yaml lockfiles",
        ),
        detection={
            "executable": "pnpm",
            "cache_path_command": ["pnpm", "store", "path"],
            "default_path": "~/.local/share/pnpm",
        },
        preview_command=("pnpm", "store", "path"),
        native_cleanup_command=("pnpm", "store", "prune"),
    ),
    "yarn_cache": CleanupRecipe(
        id="yarn_cache",
        source="Yarn",
        category="developer_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.12,
        requires_app_stopped=False,
        preferred_action="clear_cache",
        documentation="https://yarnpkg.com/cli/cache/clean",
        disposable_rationale=(
            "Yarn's local package cache stores downloaded tarballs and archives that "
            "can be re-fetched from package registries on subsequent installs."
        ),
        exclusions=(
            "Project yarn.lock files",
            "Project .yarnrc.yml configuration files",
            "Project node_modules directories",
        ),
        detection={
            "executable": "yarn",
            "cache_path_command": ["yarn", "cache", "dir"],
            "fallback_paths": ["~/.yarn/berry/cache", "~/Library/Caches/Yarn"],
        },
        preview_command=("yarn", "cache", "dir"),
        native_cleanup_command=None,
    ),
    "gradle_maven_cache": CleanupRecipe(
        id="gradle_maven_cache",
        source="Gradle/Maven",
        category="developer_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.15,
        requires_app_stopped=False,
        preferred_action="clear_cache",
        documentation="https://docs.gradle.org/current/userguide/directory_layout.html",
        disposable_rationale=(
            "Gradle caches (~/.gradle/caches) and Maven local repository artifacts "
            "(~/.m2/repository) store downloaded dependencies and build caches that "
            "Gradle and Maven automatically re-download on future builds."
        ),
        exclusions=(
            "~/.gradle/gradle.properties and ~/.gradle/init.d",
            "~/.m2/settings.xml",
            "Project source code and build scripts",
        ),
        detection={
            "base_paths": ["~/.gradle/caches", "~/.m2/repository"],
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "cargo_cache": CleanupRecipe(
        id="cargo_cache",
        source="Cargo",
        category="developer_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.15,
        requires_app_stopped=False,
        preferred_action="clear_cache",
        documentation="https://doc.rust-lang.org/cargo/guide/cargo-home.html",
        disposable_rationale=(
            "Cargo's crate archive cache (~/.cargo/registry/cache) and git checkouts "
            "(~/.cargo/git/checkouts) are reconstructible from crates.io and configured "
            "git repositories during subsequent Cargo builds."
        ),
        exclusions=(
            "~/.cargo/bin installed executables",
            "~/.cargo/credentials and ~/.cargo/credentials.toml",
            "~/.cargo/config.toml",
            "Project Cargo.toml and Cargo.lock files",
        ),
        detection={
            "base_paths": ["~/.cargo/registry/cache", "~/.cargo/git/checkouts"],
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
    "cocoapods_cache": CleanupRecipe(
        id="cocoapods_cache",
        source="CocoaPods",
        category="developer_cache",
        safety_tier="A",
        reconstructible=True,
        risk=0.12,
        requires_app_stopped=False,
        preferred_action="clear_cache",
        documentation="https://guides.cocoapods.org/terminal/commands.html#pod_cache_clean",
        disposable_rationale=(
            "CocoaPods caches downloaded pod specs and archives under ~/Library/Caches/CocoaPods, "
            "which are automatically re-downloaded on future 'pod install' runs."
        ),
        exclusions=(
            "Project Pods/ directories",
            "Project Podfile and Podfile.lock files",
        ),
        detection={
            "base_paths": ["~/Library/Caches/CocoaPods"],
        },
        preview_command=None,
        native_cleanup_command=None,
    ),
}


def get_recipe(recipe_id: str) -> Optional[CleanupRecipe]:
    """Return the validated CleanupRecipe for recipe_id, or None if unknown."""
    if not isinstance(recipe_id, str):
        return None
    return RECIPES.get(recipe_id)


def list_recipes() -> List[CleanupRecipe]:
    """Return a list of all registered CleanupRecipe definitions."""
    return list(RECIPES.values())


def match_recipe_for_candidate(candidate: CleanupCandidate) -> Optional[CleanupRecipe]:
    """
    Match a CleanupCandidate to its governing CleanupRecipe, if any.

    Prioritizes explicit native_cleanup_id matches, then vendor-specific cues
    (Homebrew, npm, pip, Docker), then macOS standard categories.
    """
    if not isinstance(candidate, CleanupCandidate):
        return None

    # 1. Explicit recipe ID match
    if candidate.native_cleanup_id and candidate.native_cleanup_id in RECIPES:
        return RECIPES[candidate.native_cleanup_id]

    source_l = (candidate.source or "").strip().lower()
    target_l = candidate.target.strip().lower()
    id_l = candidate.id.strip().lower()
    native_id_l = (candidate.native_cleanup_id or "").strip().lower()

    # 2. Vendor-managed resources (Homebrew, npm, pip, Docker)
    is_cache_or_vendor = (
        candidate.target_type == "vendor_resource"
        or candidate.category in ("vendor_managed_cache", "cache", "developer_cache")
    )

    if is_cache_or_vendor and (
        source_l == "brew"
        or "homebrew" in source_l
        or target_l.startswith("homebrew:")
        or "/homebrew" in target_l
    ):
        return RECIPES["homebrew_cleanup"]

    if is_cache_or_vendor and (
        source_l == "npm"
        or source_l.startswith("npm ")
        or target_l.startswith("npm:")
        or target_l.rstrip("/").endswith("/.npm")
        or "/.npm/" in target_l
    ):
        return RECIPES["npm_cache_verify"]

    target_trimmed = target_l.rstrip("/")
    if is_cache_or_vendor and (
        source_l in ("pip", "pip3")
        or source_l.startswith("pip ")
        or source_l.startswith("pip3 ")
        or target_l.startswith("pip:")
        or target_trimmed.endswith("/library/caches/pip")
        or "/library/caches/pip/" in target_l
        or target_trimmed.endswith("/.cache/pip")
        or "/.cache/pip/" in target_l
    ):
        return RECIPES["pip_cache_purge"]

    is_docker_candidate = (
        source_l == "docker"
        or source_l.startswith("docker ")
        or target_l.startswith("docker:")
    ) and (
        candidate.target_type == "vendor_resource"
        or candidate.category in ("vendor_managed_cache", "developer_cache", "app_support")
    )
    if is_docker_candidate:
        cues = (target_l, id_l, native_id_l)
        if (
            any("volume" in c for c in cues)
            or candidate.category == "app_support"
            or candidate.persistent_state is True
        ):
            return RECIPES["docker_volumes"]
        if any("build" in c or "builder" in c for c in cues):
            return RECIPES["docker_build_cache"]
        if any("image" in c or "container" in c for c in cues):
            return RECIPES["docker_unused_images_containers"]
        if candidate.reconstructible is False:
            return RECIPES["docker_volumes"]
        if candidate.recommended_action == "native_cleanup":
            return RECIPES["docker_build_cache"]

    if is_cache_or_vendor and (
        "/library/developer/xcode/deriveddata" in target_l
        or target_trimmed.endswith("/xcode/deriveddata")
        or (source_l == "xcode" and ("deriveddata" in target_l or "derived-data" in id_l or "derived_data" in id_l))
    ):
        return RECIPES["xcode_derived_data"]

    if is_cache_or_vendor and (
        "/library/developer/xcode/archives" in target_l
        or target_trimmed.endswith("/xcode/archives")
        or (source_l == "xcode" and ("archives" in target_l or "archive" in id_l))
    ):
        return RECIPES["xcode_archives"]

    if is_cache_or_vendor and (
        source_l == "uv"
        or source_l.startswith("uv ")
        or target_l.startswith("uv:")
        or target_trimmed.endswith("/.cache/uv")
        or "/.cache/uv/" in target_l
        or target_trimmed.endswith("/library/caches/uv")
        or "/library/caches/uv/" in target_l
    ):
        return RECIPES["uv_cache"]

    if is_cache_or_vendor and (
        source_l == "pnpm"
        or source_l.startswith("pnpm ")
        or target_l.startswith("pnpm:")
        or target_trimmed.endswith("/.local/share/pnpm")
        or "/.local/share/pnpm/" in target_l
        or target_trimmed.endswith("/pnpm/store")
        or "/pnpm/store/" in target_l
        or target_trimmed.endswith("/library/pnpm/store")
        or "/library/pnpm/store/" in target_l
    ):
        return RECIPES["pnpm_store"]

    if is_cache_or_vendor and (
        source_l == "yarn"
        or source_l.startswith("yarn ")
        or target_l.startswith("yarn:")
        or target_trimmed.endswith("/.yarn/berry/cache")
        or "/.yarn/berry/cache/" in target_l
        or target_trimmed.endswith("/library/caches/yarn")
        or "/library/caches/yarn/" in target_l
        or target_trimmed.endswith("/.cache/yarn")
        or "/.cache/yarn/" in target_l
    ):
        return RECIPES["yarn_cache"]

    if is_cache_or_vendor and (
        source_l in ("gradle", "maven", "gradle/maven")
        or target_trimmed.endswith("/.gradle/caches")
        or "/.gradle/caches/" in target_l
        or target_trimmed.endswith("/.m2/repository")
        or "/.m2/repository/" in target_l
    ):
        return RECIPES["gradle_maven_cache"]

    if is_cache_or_vendor and (
        source_l == "cargo"
        or source_l.startswith("cargo ")
        or target_trimmed.endswith("/.cargo/registry/cache")
        or "/.cargo/registry/cache/" in target_l
        or target_trimmed.endswith("/.cargo/git/checkouts")
        or "/.cargo/git/checkouts/" in target_l
    ):
        return RECIPES["cargo_cache"]

    if is_cache_or_vendor and (
        source_l == "cocoapods"
        or source_l.startswith("cocoapods ")
        or target_trimmed.endswith("/library/caches/cocoapods")
        or "/library/caches/cocoapods/" in target_l
    ):
        return RECIPES["cocoapods_cache"]

    # 3. macOS categories
    if candidate.category == "device_backup":
        return RECIPES["macos_device_backups"]

    if candidate.category == "trash":
        return RECIPES["macos_trash"]

    if candidate.category == "installer":
        return RECIPES["macos_downloads_installers"]

    if candidate.category == "cache" or (
        candidate.category == "orphaned_cache" and "/library/caches/" in target_l
    ):
        return RECIPES["macos_standard_caches"]

    return None
