"""
cleaners/pip.py

Strictly read-only inspector for Python pip's HTTP and wheel cache.

NEVER executes `pip cache purge`, NEVER executes `pip cache remove`, and NEVER
mutates the filesystem.
"""

import os
import re
import stat
from typing import Callable, Dict, List, Optional, Sequence

from Analysis.policy import check_path_protection
from Analysis.recipes import get_recipe
from cleaners.base import (
    CommandOutput,
    lookup_precomputed_size,
    measure_directory_bytes,
    parse_human_size,
    run_readonly_probe,
)
from models.cleanup_candidate import CleanupCandidate

DEFAULT_MIN_REPORT_BYTES: int = 10 * 1024 * 1024
_PIP_RECIPE_ID = "pip_cache_purge"
_PIP_CANDIDATE_ID = "vendor-pip-cache"
_PIP_FALLBACK_DOC_URL = "https://pip.pypa.io/en/stable/cli/pip_cache/"
_PIP_DIR_ARGS = ("cache", "dir")
_PIP_INFO_ARGS = ("cache", "info")
_MAX_LINE_CHARS = 16_384

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]{0,32}[A-Za-z]")


def _strip_ansi(text: str) -> str:
    if "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    mib = num_bytes / (1024 * 1024)
    if mib >= 1024:
        return f"{mib / 1024:.2f} GiB"
    if mib >= 1:
        return f"{mib:.1f} MiB"
    return f"{num_bytes / 1024:.1f} KiB"


def _pip_doc_url() -> str:
    recipe = get_recipe(_PIP_RECIPE_ID)
    if recipe is not None and recipe.documentation:
        return recipe.documentation
    return _PIP_FALLBACK_DOC_URL


def _parse_non_negative_int(text: str) -> Optional[int]:
    cleaned = text.strip()
    if not cleaned or len(cleaned) > 32:
        return None
    if not cleaned[0].isdigit() or not cleaned[-1].isdigit():
        return None
    digits = cleaned.replace(",", "")
    if not digits.isascii() or not digits.isdigit():
        return None
    return int(digits)


def parse_pip_cache_dir(stdout: str) -> Optional[str]:
    """
    Safely extract the configured cache directory path from `pip cache dir`.

    Reads the first non-empty line and rejects empty values, lines exceeding
    4096 characters, null bytes, parent-directory traversal (`..`), relative
    paths, and disabled sentinels (`none`, `null`, `disabled`).
    """
    if not isinstance(stdout, str):
        return None

    first_line: Optional[str] = None
    for raw_line in stdout.splitlines():
        if len(raw_line) > _MAX_LINE_CHARS:
            return None
        stripped = _strip_ansi(raw_line).strip()
        if stripped:
            first_line = stripped
            break

    if not first_line or len(first_line) > 4096 or "\x00" in first_line:
        return None

    if first_line.lower() in {"none", "null", "disabled"}:
        return None

    if ".." in first_line.replace("\\", "/").split("/"):
        return None

    if not os.path.isabs(first_line):
        return None

    normalized = os.path.normpath(first_line)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def parse_pip_cache_info(stdout: str) -> Dict[str, Optional[int]]:
    """
    Strictly linear parser for `pip cache info` stdout.

    Extracts HTTP cache size, locally built wheels size, combined reported
    bytes, and total cached file count. Lines exceeding 16,384 characters and
    unparseable values are safely skipped.
    """
    http_size_bytes: Optional[int] = None
    wheels_size_bytes: Optional[int] = None
    http_files_count: Optional[int] = None
    wheels_count: Optional[int] = None

    if isinstance(stdout, str) and stdout:
        section: Optional[str] = None

        for raw_line in stdout.splitlines():
            if len(raw_line) > _MAX_LINE_CHARS:
                continue

            line = _strip_ansi(raw_line).strip()
            if not line:
                continue

            key, sep, val = line.partition(":")
            if not sep:
                lower = line.lower()
                if "package index" in lower or "http" in lower:
                    section = "http"
                elif "wheel" in lower:
                    section = "wheels"
                continue

            key_lower = key.strip().lower()
            val_str = val.strip()

            if "package index" in key_lower or "http" in key_lower:
                section = "http"
            elif "wheel" in key_lower:
                section = "wheels"

            if key_lower == "size":
                parsed_size = parse_human_size(val_str)
                if parsed_size is not None:
                    if section == "http":
                        http_size_bytes = parsed_size
                    elif section == "wheels":
                        wheels_size_bytes = parsed_size
                    elif http_size_bytes is None:
                        http_size_bytes = parsed_size
                    else:
                        wheels_size_bytes = parsed_size
                continue

            if key_lower.endswith("size"):
                parsed_size = parse_human_size(val_str)
                if parsed_size is not None:
                    if "package index" in key_lower or "http" in key_lower:
                        http_size_bytes = parsed_size
                    elif "wheel" in key_lower:
                        wheels_size_bytes = parsed_size
                continue

            if key_lower == "number of http files":
                parsed_count = _parse_non_negative_int(val_str)
                if parsed_count is not None:
                    http_files_count = parsed_count
                continue

            if key_lower in ("number of locally built wheels", "number of wheels"):
                parsed_count = _parse_non_negative_int(val_str)
                if parsed_count is not None:
                    wheels_count = parsed_count
                continue

    total_reported_bytes: Optional[int] = None
    if http_size_bytes is not None or wheels_size_bytes is not None:
        total_reported_bytes = (http_size_bytes or 0) + (wheels_size_bytes or 0)

    files_count: Optional[int] = None
    if http_files_count is not None or wheels_count is not None:
        files_count = (http_files_count or 0) + (wheels_count or 0)

    return {
        "http_size_bytes": http_size_bytes,
        "wheels_size_bytes": wheels_size_bytes,
        "total_reported_bytes": total_reported_bytes,
        "files_count": files_count,
    }


def _build_protected_candidate(cache_path: str, reason: Optional[str]) -> CleanupCandidate:
    msg = reason or "Path is protected by centralized safety policy."
    candidate = CleanupCandidate(
        id=_PIP_CANDIDATE_ID,
        target=cache_path,
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="D",
        source="pip",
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
        f"Configured pip cache path {cache_path} is protected and blocked from cleanup: {msg}"
    )
    candidate.add_evidence(f"Official PyPA pip cache documentation: {_pip_doc_url()}")
    return candidate


def _build_cache_evidence(
    cache_path: str,
    size_bytes: int,
    pip_installed: bool,
    active_exe: Optional[str] = None,
    info_data: Optional[Dict[str, Optional[int]]] = None,
    used_reported_fallback: bool = False,
) -> List[str]:
    doc_url = _pip_doc_url()
    size_str = _format_size(size_bytes)
    evidence: List[str] = []

    if pip_installed:
        exe_label = active_exe or "pip3"
        if used_reported_fallback:
            evidence.append(
                f"pip cache directory at {cache_path} reports {size_str} via '{exe_label} cache info'."
            )
        else:
            evidence.append(
                f"pip cache directory at {cache_path} currently uses {size_str}."
            )

        if info_data:
            detail_parts: List[str] = []
            http_bytes = info_data.get("http_size_bytes")
            wheels_bytes = info_data.get("wheels_size_bytes")
            files_count = info_data.get("files_count")
            if http_bytes is not None:
                detail_parts.append(f"HTTP cache {_format_size(http_bytes)}")
            if wheels_bytes is not None:
                detail_parts.append(f"locally built wheels {_format_size(wheels_bytes)}")
            if files_count is not None:
                detail_parts.append(f"{files_count:,} cached file(s)")
            if detail_parts:
                evidence.append(
                    f"'{exe_label} cache info' details: {', '.join(detail_parts)}."
                )

        evidence.append(
            f"pip wheel and HTTP caches are safely rebuildable; recommended maintenance "
            f"is native 'pip cache purge' (via '{exe_label} cache purge'), which preserves "
            f"installed site-packages and virtual environments."
        )
    else:
        evidence.append(
            f"Fallback pip cache directory at {cache_path} uses {size_str}, "
            "but the 'pip3'/'pip' binary was not found on PATH; native cleanup is unavailable."
        )
        evidence.append(
            "pip wheel and HTTP caches are safely rebuildable; when pip is installed, "
            "native 'pip cache purge' is recommended."
        )

    evidence.append(
        "Tradeoff: clearing pip caches increases future download and wheel rebuild "
        "times when reinstalling packages from indexes."
    )
    evidence.append(f"Official PyPA pip cache documentation: {doc_url}")
    return evidence


def inspect_pip(
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    min_report_bytes: int = DEFAULT_MIN_REPORT_BYTES,
    precomputed_sizes: Optional[Dict[str, int]] = None,
) -> List[CleanupCandidate]:
    """
    Inspect Python pip's cache directory strictly read-only.

    Probes `pip3 cache dir` (falling back to `pip cache dir` if `pip3` is not
    found). When neither binary is on PATH, inspects the standard macOS fallback
    path `~/Library/Caches/pip` and returns a Tier B review-only candidate if
    present and at least `min_report_bytes`.
    """
    if isinstance(min_report_bytes, bool) or not isinstance(min_report_bytes, int) or min_report_bytes < 0:
        raise ValueError("min_report_bytes must be a non-negative int")

    effective_home = (
        os.path.expanduser(home_dir)
        if home_dir is not None
        else os.path.expanduser("~")
    )

    active_exe: Optional[str] = "pip3"
    probe = probe_runner("pip3", _PIP_DIR_ARGS)
    if probe is None:
        return []

    if probe.not_found:
        active_exe = "pip"
        probe = probe_runner("pip", _PIP_DIR_ARGS)
        if probe is None:
            return []

    pip_installed = not probe.not_found

    if not pip_installed:
        active_exe = None
        cache_path = os.path.normpath(
            os.path.join(effective_home, "Library", "Caches", "pip")
        )
        if not os.path.lexists(cache_path):
            return []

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

        evidence = _build_cache_evidence(
            cache_path,
            size_bytes,
            pip_installed=False,
        )
        return [
            CleanupCandidate(
                id=_PIP_CANDIDATE_ID,
                target=cache_path,
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="pip",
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

    if probe.timed_out or probe.error is not None or probe.returncode != 0:
        return []

    parsed_path = parse_pip_cache_dir(probe.stdout)
    if parsed_path is None:
        return []
    cache_path = parsed_path

    is_protected, reason = check_path_protection(cache_path, home_dir=home_dir)
    if is_protected:
        return [_build_protected_candidate(cache_path, reason)]

    info_data: Dict[str, Optional[int]] = {}
    info_probe = probe_runner(active_exe, _PIP_INFO_ARGS)
    if (
        info_probe is not None
        and not info_probe.not_found
        and not info_probe.timed_out
        and info_probe.error is None
        and info_probe.returncode == 0
    ):
        info_data = parse_pip_cache_info(info_probe.stdout)

    try:
        target_stat = os.lstat(cache_path)
    except OSError:
        target_stat = None

    if target_stat is not None and (
        stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISDIR(target_stat.st_mode)
    ):
        return []

    if target_stat is not None:
        precomputed = lookup_precomputed_size(cache_path, precomputed_sizes)
        if precomputed is not None:
            measured_bytes = precomputed
        else:
            measured_bytes = measure_directory_bytes(cache_path)
    else:
        measured_bytes = 0
    reported_bytes = info_data.get("total_reported_bytes")
    used_reported_fallback = False
    if measured_bytes == 0 and reported_bytes is not None and reported_bytes > 0:
        size_bytes = reported_bytes
        used_reported_fallback = True
    else:
        size_bytes = measured_bytes

    if size_bytes < min_report_bytes or (target_stat is None and size_bytes == 0):
        return []

    evidence = _build_cache_evidence(
        cache_path,
        size_bytes,
        pip_installed=True,
        active_exe=active_exe,
        info_data=info_data,
        used_reported_fallback=used_reported_fallback,
    )

    return [
        CleanupCandidate(
            id=_PIP_CANDIDATE_ID,
            target=cache_path,
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="A",
            source="pip",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=True,
            native_cleanup_id=_PIP_RECIPE_ID,
            reversible=False,
            recommended_action="native_cleanup",
            evidence=evidence,
        )
    ]
