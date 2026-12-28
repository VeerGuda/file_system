"""
cleaners/homebrew.py

Strictly read-only Homebrew cache inspector.

NEVER executes destructive Homebrew commands (such as `brew cleanup` without
`--dry-run`) and NEVER modifies or deletes files.
"""

import os
import re
import stat
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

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

_HOMEBREW_CANDIDATE_ID = "vendor-homebrew-cleanup"
_HOMEBREW_RECIPE_ID = "homebrew_cleanup"
_MAX_LINE_CHARS = 16_384

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]{0,32}[A-Za-z]")
_WOULD_REMOVE_PREFIX = "Would remove:"
_SUMMARY_PREFIX = "this operation would free approximately"
_SUMMARY_SUFFIX = "of disk space"

ProbeRunner = Callable[[str, Sequence[str]], CommandOutput]


def _strip_ansi(text: str) -> str:
    if "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1000:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1000.0
        if value < 1000.0:
            return f"{value:.1f} {unit}"
    return f"{value / 1000.0:.1f} PB"


def _parse_trailing_item_size(paren_text: str) -> Optional[int]:
    """Parse either '(12.3MB)' or Homebrew's '(3,124 files, 56.2MB)' suffix."""
    cleaned = paren_text.strip()
    if not cleaned or len(cleaned) > 64:
        return None

    direct = parse_human_size(cleaned)
    if direct is not None:
        return direct

    count_part, comma, size_part = cleaned.rpartition(",")
    if not comma:
        return None

    tokens = count_part.strip().split()
    if len(tokens) == 2 and tokens[1].lower() in ("file", "files"):
        num_token = tokens[0]
        digits = num_token.replace(",", "")
        if digits and digits.isdigit() and num_token[0].isdigit() and num_token[-1].isdigit():
            return parse_human_size(size_part)

    return None


def _parse_summary_line(line: str) -> Optional[int]:
    """Strictly linear parser for Homebrew's dry-run reclaim summary line."""
    text = line
    if text.startswith("==>"):
        text = text[3:].lstrip()

    lower = text.lower()
    if not lower.startswith(_SUMMARY_PREFIX):
        return None

    after_prefix = text[len(_SUMMARY_PREFIX):]
    if not after_prefix or not after_prefix[0].isspace():
        return None

    body = after_prefix.strip()
    if body.endswith("."):
        body = body[:-1].rstrip()

    if not body.lower().endswith(_SUMMARY_SUFFIX):
        return None

    before_suffix = body[:-len(_SUMMARY_SUFFIX)]
    if not before_suffix or not before_suffix[-1].isspace():
        return None

    return parse_human_size(before_suffix.strip())


def parse_brew_dry_run_output(stdout: str) -> Dict[str, Any]:
    """
    Safely parse untrusted `brew cleanup --dry-run` stdout.

    Extracts eligible paths, count, Homebrew's reported total reclaimable bytes
    (if a summary line is present), and the sum of any parsed per-item sizes.
    """
    eligible_paths: List[str] = []
    seen_paths = set()
    reported_reclaim_bytes: Optional[int] = None
    item_bytes_sum = 0

    if not isinstance(stdout, str) or not stdout:
        return {
            "eligible_paths": eligible_paths,
            "eligible_count": 0,
            "reported_reclaim_bytes": reported_reclaim_bytes,
            "item_bytes_sum": item_bytes_sum,
        }

    for raw_line in stdout.splitlines():
        if len(raw_line) > _MAX_LINE_CHARS:
            continue

        line = _strip_ansi(raw_line).strip()
        if not line:
            continue

        parsed_summary = _parse_summary_line(line)
        if parsed_summary is not None:
            reported_reclaim_bytes = parsed_summary
            continue

        if not line.startswith(_WOULD_REMOVE_PREFIX):
            continue

        after_prefix = line[len(_WOULD_REMOVE_PREFIX):]
        if not after_prefix or not after_prefix[0].isspace():
            continue

        remainder = after_prefix.strip()
        if not remainder:
            continue

        path_part = remainder
        item_size: Optional[int] = None

        if remainder.endswith(")"):
            head, sep, tail = remainder[:-1].rpartition(" (")
            if sep and head and "(" not in tail and ")" not in tail:
                candidate_size = _parse_trailing_item_size(tail)
                if candidate_size is not None:
                    path_part = head.rstrip()
                    item_size = candidate_size

        if not path_part or "\x00" in path_part:
            continue

        if path_part not in seen_paths:
            seen_paths.add(path_part)
            eligible_paths.append(path_part)
            if item_size is not None:
                item_bytes_sum += item_size

    return {
        "eligible_paths": eligible_paths,
        "eligible_count": len(eligible_paths),
        "reported_reclaim_bytes": reported_reclaim_bytes,
        "item_bytes_sum": item_bytes_sum,
    }


def _extract_cache_path(stdout: str) -> Optional[str]:
    if not isinstance(stdout, str):
        return None
    for raw_line in stdout.splitlines():
        if len(raw_line) > _MAX_LINE_CHARS:
            continue
        line = _strip_ansi(raw_line).strip()
        if line:
            return line
    return None


def _expand_user_for_measure(path: str, home_dir: Optional[str]) -> str:
    if path == "~" and home_dir:
        return home_dir
    if path.startswith("~/") and home_dir:
        return os.path.join(home_dir, path[2:])
    return os.path.expanduser(path)


def _probe_failed(result: Optional[CommandOutput]) -> bool:
    return (
        result is None
        or result.not_found
        or result.timed_out
        or result.error is not None
        or result.returncode != 0
    )


def _describe_probe_failure(result: Optional[CommandOutput]) -> str:
    if result is None:
        return "probe returned no result"
    if result.timed_out:
        return result.error or "command timed out"
    if result.not_found:
        return result.error or "brew executable not found"
    if result.error:
        return result.error
    stderr_snippet = _strip_ansi(result.stderr or "").strip().splitlines()
    detail = f": {stderr_snippet[0][:200]}" if stderr_snippet else ""
    return f"exited with status {result.returncode}{detail}"


def _estimate_reclaim_bytes(
    parsed: Dict[str, Any],
    home_dir: Optional[str] = None,
) -> Tuple[int, str]:
    """
    Conservatively estimate reclaimable bytes from parsed dry-run output.

    Order of preference:
    1. Homebrew's own dry-run summary line (`reported_reclaim_bytes`)
    2. Sum of per-item sizes from dry-run lines (`item_bytes_sum` > 0)
    3. Direct read-only measurement of existing, non-protected eligible paths
    """
    reported = parsed.get("reported_reclaim_bytes")
    if reported is not None:
        return reported, "dry_run_summary"

    item_sum = parsed.get("item_bytes_sum", 0)
    if item_sum > 0:
        return item_sum, "dry_run_item_sizes"

    eligible_paths = parsed.get("eligible_paths", [])
    if eligible_paths:
        measured = 0
        for path in eligible_paths:
            if not isinstance(path, str) or "\x00" in path or not os.path.isabs(path):
                continue
            if ".." in path.replace("\\", "/").split("/"):
                continue
            is_protected, _ = check_path_protection(path, home_dir=home_dir)
            if is_protected:
                continue
            measured += measure_directory_bytes(path)
        return measured, "measured_eligible_paths"

    return 0, "none"


def inspect_homebrew(
    home_dir: Optional[str] = None,
    probe_runner: ProbeRunner = run_readonly_probe,
    precomputed_sizes: Optional[Dict[str, int]] = None,
) -> List[CleanupCandidate]:
    """
    Inspect Homebrew cache reclaimability strictly read-only.

    Uses `brew --cache` to locate the cache directory and `brew cleanup --dry-run`
    to estimate reclaimable items/bytes without modifying any files.
    """
    cache_probe = probe_runner("brew", ("--cache",))
    if _probe_failed(cache_probe):
        return []

    cache_path = _extract_cache_path(cache_probe.stdout)
    if not cache_path:
        return []

    recipe = get_recipe(_HOMEBREW_RECIPE_ID)

    is_protected, protection_reason = check_path_protection(cache_path, home_dir=home_dir)
    if is_protected:
        blocked = CleanupCandidate(
            id=_HOMEBREW_CANDIDATE_ID,
            target=cache_path,
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="D",
            source="Homebrew",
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
        blocked.add_blocker(
            f"Reported Homebrew cache path is protected: {protection_reason or 'protected path'}"
        )
        blocked.add_evidence(
            f"Homebrew reported cache path '{cache_path}', which failed path protection checks."
        )
        if recipe is not None:
            blocked.add_evidence(f"Official Homebrew documentation: {recipe.documentation}")
        return [blocked]

    measure_path = _expand_user_for_measure(cache_path, home_dir)
    total_cache_bytes = 0
    try:
        target_stat = os.lstat(measure_path)
    except OSError:
        target_stat = None

    if target_stat is not None and not stat.S_ISLNK(target_stat.st_mode):
        if stat.S_ISDIR(target_stat.st_mode):
            precomputed = lookup_precomputed_size(measure_path, precomputed_sizes)
            if precomputed is None and cache_path != measure_path:
                precomputed = lookup_precomputed_size(cache_path, precomputed_sizes)
            if precomputed is not None:
                total_cache_bytes = precomputed
            else:
                total_cache_bytes = measure_directory_bytes(measure_path)
        else:
            total_cache_bytes = measure_directory_bytes(measure_path)

    dry_run_probe = probe_runner("brew", ("cleanup", "--dry-run"))
    if _probe_failed(dry_run_probe):
        failure_detail = _describe_probe_failure(dry_run_probe)
        review_candidate = CleanupCandidate(
            id=_HOMEBREW_CANDIDATE_ID,
            target=cache_path,
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="B",
            source="Homebrew",
            size_bytes=total_cache_bytes,
            estimated_reclaim_bytes=0,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=True,
            native_cleanup_id=_HOMEBREW_RECIPE_ID,
            reversible=False,
            recommended_action="review",
            disposition="review",
        )
        review_candidate.add_blocker(
            f"brew cleanup --dry-run could not complete ({failure_detail}); reclaimable bytes not estimated."
        )
        review_candidate.add_evidence(
            f"Measured Homebrew cache directory '{cache_path}': "
            f"{_format_bytes(total_cache_bytes)} ({total_cache_bytes:,} bytes) total."
        )
        review_candidate.add_evidence(
            f"Homebrew dry-run preview failed ({failure_detail}); estimated reclaimable space left at 0 bytes."
        )
        review_candidate.add_evidence(
            "Homebrew's documented cleanup policy removes outdated downloads and cached downloads "
            "older than 120 days (this 120-day policy applies specifically to Homebrew)."
        )
        if recipe is not None:
            review_candidate.add_evidence(f"Official Homebrew documentation: {recipe.documentation}")
        return [review_candidate]

    parsed = parse_brew_dry_run_output(dry_run_probe.stdout)
    eligible_count = parsed["eligible_count"]
    reclaim_bytes, reclaim_source = _estimate_reclaim_bytes(parsed, home_dir=home_dir)

    if reclaim_bytes == 0 and eligible_count == 0:
        return []

    candidate = CleanupCandidate(
        id=_HOMEBREW_CANDIDATE_ID,
        target=cache_path,
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="A",
        source="Homebrew",
        size_bytes=total_cache_bytes,
        estimated_reclaim_bytes=reclaim_bytes,
        reconstructible=True,
        user_generated=False,
        persistent_state=False,
        protected=False,
        native_cleanup_available=True,
        native_cleanup_id=_HOMEBREW_RECIPE_ID,
        reversible=False,
        recommended_action="native_cleanup",
    )

    if reclaim_source == "dry_run_summary":
        candidate.add_evidence(
            f"brew cleanup --dry-run identified {eligible_count} eligible item(s) and reported "
            f"approximately {_format_bytes(reclaim_bytes)} ({reclaim_bytes:,} bytes) reclaimable."
        )
    elif reclaim_source == "dry_run_item_sizes":
        candidate.add_evidence(
            f"brew cleanup --dry-run identified {eligible_count} eligible item(s) totaling "
            f"{_format_bytes(reclaim_bytes)} ({reclaim_bytes:,} bytes) from per-item dry-run sizes."
        )
    elif reclaim_source == "measured_eligible_paths":
        candidate.add_evidence(
            f"brew cleanup --dry-run identified {eligible_count} eligible item(s) totaling "
            f"{_format_bytes(reclaim_bytes)} ({reclaim_bytes:,} bytes) measured from existing eligible paths."
        )
    else:
        candidate.add_evidence(
            f"brew cleanup --dry-run identified {eligible_count} eligible item(s) with 0 bytes estimated reclaimable."
        )

    candidate.add_evidence(
        f"Measured Homebrew cache directory '{cache_path}': "
        f"{_format_bytes(total_cache_bytes)} ({total_cache_bytes:,} bytes) total."
    )
    candidate.add_evidence(
        "Homebrew's documented cleanup policy removes outdated downloads and cached downloads "
        "older than 120 days (this 120-day policy applies specifically to Homebrew)."
    )
    if recipe is not None:
        candidate.add_evidence(f"Official Homebrew documentation: {recipe.documentation}")

    return [candidate]
