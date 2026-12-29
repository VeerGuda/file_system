"""
cleaners

Strictly read-only probe helpers and vendor/macOS cleanup inspectors.
"""

import importlib
from typing import Any, Dict, List, Tuple

from cleaners.base import (
    ALLOWED_READONLY_COMMANDS,
    FORBIDDEN_FLAGS,
    CommandOutput,
    measure_directory_bytes,
    parse_human_size,
    run_readonly_probe,
)

# Lazily resolve vendor/macOS cleaners so importing cleaners.base from Analysis.recipes
# never triggers a circular import back into Analysis.recipes.
_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    "inspect_homebrew": ("cleaners.homebrew", "inspect_homebrew"),
    "parse_brew_dry_run_output": ("cleaners.homebrew", "parse_brew_dry_run_output"),
    "inspect_npm": ("cleaners.npm", "inspect_npm"),
    "parse_npm_cache_path": ("cleaners.npm", "parse_npm_cache_path"),
    "inspect_pip": ("cleaners.pip", "inspect_pip"),
    "parse_pip_cache_dir": ("cleaners.pip", "parse_pip_cache_dir"),
    "parse_pip_cache_info": ("cleaners.pip", "parse_pip_cache_info"),
    "inspect_docker": ("cleaners.docker", "inspect_docker"),
    "parse_docker_system_df": ("cleaners.docker", "parse_docker_system_df"),
    "inspect_device_backups": ("cleaners.generic_macos", "inspect_device_backups"),
    "inspect_orphaned_app_support": ("cleaners.generic_macos", "inspect_orphaned_app_support"),
    "enrich_candidates_with_recipes": ("cleaners.generic_macos", "enrich_candidates_with_recipes"),
    "build_preview_summary": ("cleaners.generic_macos", "build_preview_summary"),
    "inspect_xcode": ("cleaners.dev_tools", "inspect_xcode"),
    "inspect_uv": ("cleaners.dev_tools", "inspect_uv"),
    "inspect_pnpm": ("cleaners.dev_tools", "inspect_pnpm"),
    "inspect_yarn": ("cleaners.dev_tools", "inspect_yarn"),
    "inspect_gradle_maven": ("cleaners.dev_tools", "inspect_gradle_maven"),
    "inspect_cargo": ("cleaners.dev_tools", "inspect_cargo"),
    "inspect_cocoapods": ("cleaners.dev_tools", "inspect_cocoapods"),
    "inspect_all_dev_tools": ("cleaners.dev_tools", "inspect_all_dev_tools"),
}

__all__ = [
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
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> List[str]:
    return sorted(set(globals()) | set(__all__))
