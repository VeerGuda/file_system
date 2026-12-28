"""
cleaners/npm.py

Strictly read-only inspector for npm's package cache.

NEVER executes `npm cache clean --force`, NEVER executes `npm cache verify`,
and NEVER mutates the filesystem.
"""

import os
import stat
from typing import Callable, Dict, List, Optional, Sequence

from Analysis.policy import check_path_protection
from Analysis.recipes import get_recipe
from cleaners.base import (
    CommandOutput,
    lookup_precomputed_size,
    measure_directory_bytes,
    run_readonly_probe,
)
from models.cleanup_candidate import CleanupCandidate

DEFAULT_MIN_REPORT_BYTES: int = 10 * 1024 * 1024
_NPM_RECIPE_ID = "npm_cache_verify"
_NPM_CANDIDATE_ID = "vendor-npm-cache"
_NPM_FALLBACK_DOC_URL = "https://docs.npmjs.com/cli/commands/npm-cache"
_NPM_PROBE_ARGS = ("config", "get", "cache")


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    mib = num_bytes / (1024 * 1024)
    if mib >= 1024:
        return f"{mib / 1024:.2f} GiB"
    if mib >= 1:
        return f"{mib:.1f} MiB"
    return f"{num_bytes / 1024:.1f} KiB"


def _npm_doc_url() -> str:
    recipe = get_recipe(_NPM_RECIPE_ID)
    if recipe is not None and recipe.documentation:
        return recipe.documentation
    return _NPM_FALLBACK_DOC_URL


def parse_npm_cache_path(stdout: str) -> Optional[str]:
    """
    Safely extract the configured cache directory path from `npm config get cache`.

    Reads the first non-empty line and rejects empty values, `undefined`, `null`,
    null bytes, parent-directory traversal (`..`), and relative paths.
    """
    if not isinstance(stdout, str):
        return None

    first_line: Optional[str] = None
    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if stripped:
            first_line = stripped
            break

    if not first_line or len(first_line) > 4096 or "\x00" in first_line:
        return None

    if first_line.lower() in {"undefined", "null"}:
        return None

    if ".." in first_line.replace("\\", "/").split("/"):
        return None

    if not os.path.isabs(first_line):
        return None

    normalized = os.path.normpath(first_line)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def _build_protected_candidate(cache_path: str, reason: Optional[str]) -> CleanupCandidate:
    msg = reason or "Path is protected by centralized safety policy."
    candidate = CleanupCandidate(
        id=_NPM_CANDIDATE_ID,
        target=cache_path,
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="D",
        source="npm",
        size_bytes=0,
        estimated_reclaim_bytes=0,
        reconstructible=False,
        user_generated=False,
        persistent_state=False,
        protected=True,
        native_cleanup_available=False,
        native_cleanup_id=None,
        reversible=False,
        recommended_action=None,
        disposition="blocked",
    )
    candidate.add_blocker(msg)
    candidate.add_evidence(
        f"Configured npm cache path {cache_path} is protected and blocked from cleanup: {msg}"
    )
    candidate.add_evidence(f"Official npm cache documentation: {_npm_doc_url()}")
    return candidate


def _build_cache_evidence(
    cache_path: str,
    size_bytes: int,
    npm_installed: bool,
) -> List[str]:
    doc_url = _npm_doc_url()
    size_str = _format_size(size_bytes)
    evidence: List[str] = []

    if npm_installed:
        evidence.append(
            f"npm cache directory at {cache_path} currently uses {size_str}."
        )
        evidence.append(
            "npm uses a self-healing, content-addressable cache design; recommended "
            "maintenance is native 'npm cache verify' (explicitly NOT 'npm cache clean --force')."
        )
        evidence.append(
            "Conservative reclaim note: 'npm cache verify' garbage-collects only "
            "unnecessary or unreferenced entries and verifies integrity while preserving "
            "valid cached packages, so actual reclaimed space may be less than total cache size."
        )
    else:
        evidence.append(
            f"Fallback npm cache directory at {cache_path} uses {size_str}, "
            "but the 'npm' binary was not found on PATH; native cleanup is unavailable."
        )
        evidence.append(
            "npm uses a self-healing, content-addressable cache design; when npm is "
            "installed, native 'npm cache verify' is recommended (explicitly NOT "
            "'npm cache clean --force')."
        )

    evidence.append(
        "Tradeoff: removing cached packages can increase future download and build "
        "times when projects reinstall dependencies from the npm registry."
    )
    evidence.append(f"Official npm cache documentation: {doc_url}")
    return evidence


def inspect_npm(
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    min_report_bytes: int = DEFAULT_MIN_REPORT_BYTES,
    precomputed_sizes: Optional[Dict[str, int]] = None,
) -> List[CleanupCandidate]:
    """
    Inspect npm's package cache in a strictly read-only manner.

    Probes `npm config get cache` via `probe_runner`. If `npm` is not installed,
    checks the default `~/.npm` fallback directory and returns a review-only
    candidate when present and at least `min_report_bytes`.
    """
    if isinstance(min_report_bytes, bool) or not isinstance(min_report_bytes, int) or min_report_bytes < 0:
        raise ValueError("min_report_bytes must be a non-negative int")

    effective_home = (
        os.path.expanduser(home_dir)
        if home_dir is not None
        else os.path.expanduser("~")
    )

    probe = probe_runner("npm", _NPM_PROBE_ARGS)
    if probe is None:
        return []
    npm_installed = not probe.not_found

    if probe.not_found:
        cache_path = os.path.normpath(os.path.join(effective_home, ".npm"))
        if not os.path.lexists(cache_path):
            return []
    else:
        if probe.timed_out or probe.error is not None or probe.returncode != 0:
            return []
        parsed_path = parse_npm_cache_path(probe.stdout)
        if parsed_path is None:
            return []
        cache_path = parsed_path

    is_protected, reason = check_path_protection(cache_path, home_dir=home_dir)
    if is_protected:
        return [_build_protected_candidate(cache_path, reason)]

    try:
        target_stat = os.lstat(cache_path)
    except OSError:
        return []

    if stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISDIR(target_stat.st_mode):
        return []

    precomputed = lookup_precomputed_size(cache_path, precomputed_sizes)
    if precomputed is not None:
        size_bytes = precomputed
    else:
        size_bytes = measure_directory_bytes(cache_path)
    if size_bytes < min_report_bytes:
        return []

    evidence = _build_cache_evidence(cache_path, size_bytes, npm_installed=npm_installed)

    if not npm_installed:
        return [
            CleanupCandidate(
                id=_NPM_CANDIDATE_ID,
                target=cache_path,
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="npm",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=size_bytes,
                reconstructible=True,
                user_generated=False,
                persistent_state=False,
                protected=False,
                native_cleanup_available=False,
                native_cleanup_id=None,
                reversible=False,
                recommended_action="review",
                disposition="review",
                evidence=evidence,
            )
        ]

    return [
        CleanupCandidate(
            id=_NPM_CANDIDATE_ID,
            target=cache_path,
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="A",
            source="npm",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=True,
            native_cleanup_id=_NPM_RECIPE_ID,
            reversible=False,
            recommended_action="native_cleanup",
            evidence=evidence,
        )
    ]
