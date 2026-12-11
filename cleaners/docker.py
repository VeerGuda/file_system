"""
cleaners/docker.py

Strictly read-only Docker resource inspector and parser.

Probes Docker via allowlisted read-only `docker system df` commands only.
NEVER executes `docker system prune`, `docker builder prune`, or any
`--force`, `--all`, or `--volumes` command, and NEVER inspects or infers
reclaimable space from Docker's virtual disk image (`Docker.raw`).
"""

import json
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from Analysis.recipes import get_recipe
from cleaners.base import CommandOutput, parse_human_size, run_readonly_probe
from models.cleanup_candidate import CleanupCandidate

_MAX_LINE_CHARS = 16_384

_RESOURCE_TYPE_MAP: Dict[str, str] = {
    "images": "images",
    "image": "images",
    "containers": "containers",
    "container": "containers",
    "local volumes": "volumes",
    "volumes": "volumes",
    "volume": "volumes",
    "build cache": "build_cache",
    "buildcache": "build_cache",
}

_PERCENT_VALUE_RE = re.compile(r"^\d+(?:\.\d+)?%$")
_NON_NEG_INT_RE = re.compile(r"^\d+$")
_TABULAR_ROW_RE = re.compile(
    r"^(?P<type>Images|Image|Containers|Container|Local[\s_-]+Volumes|Volumes|Volume|Build[\s_-]+Cache|BuildCache)"
    r"\s+(?P<total>\S+)"
    r"\s+(?P<active>\S+)"
    r"\s+(?P<size>(?:\d+(?:\.\d+)?|\.\d+)\s*[A-Za-z]+)"
    r"\s+(?P<reclaimable>(?:\d+(?:\.\d+)?|\.\d+)\s*[A-Za-z]+(?:\s*\(\s*\d+(?:\.\d+)?\s*%\s*\))?)$",
    re.IGNORECASE,
)

_DAEMON_ERROR_MARKERS: Tuple[str, ...] = (
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "error during connect",
    "daemon socket",
    "connection refused",
)

_FORMAT_ERROR_MARKERS: Tuple[str, ...] = (
    "unknown flag: --format",
    "flag provided but not defined: --format",
    "template parsing error",
    "invalid format",
)

_VOLUME_BLOCKER = (
    "Docker volumes store persistent application/database state; "
    "never auto-clean or pass --volumes."
)

ProbeRunner = Callable[[str, Sequence[str]], CommandOutput]


def _normalize_resource_type(raw_type: Any) -> Optional[str]:
    if not isinstance(raw_type, str):
        return None
    cleaned = raw_type.strip().lower()
    if not cleaned or len(cleaned) > 64:
        return None
    normalized = re.sub(r"[\s_-]+", " ", cleaned)
    return _RESOURCE_TYPE_MAP.get(normalized)


def _parse_optional_non_neg_int(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned and len(cleaned) <= 32 and _NON_NEG_INT_RE.match(cleaned):
            return int(cleaned)
    return None


def _parse_docker_size(raw: Any) -> Optional[int]:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 128:
        return None

    size_part = cleaned
    if cleaned.endswith(")"):
        head, sep, tail = cleaned[:-1].rpartition("(")
        if not sep:
            return None
        percent_text = tail.strip()
        if not percent_text.endswith("%"):
            return None
        if not _PERCENT_VALUE_RE.match(percent_text[:-1].strip() + "%"):
            return None
        size_part = head.strip()

    return parse_human_size(size_part)


def _build_entry(
    raw_type: Any,
    raw_total: Any,
    raw_active: Any,
    raw_size: Any,
    raw_reclaimable: Any,
) -> Optional[Tuple[str, Dict[str, Any]]]:
    resource_key = _normalize_resource_type(raw_type)
    if resource_key is None:
        return None

    size_bytes = _parse_docker_size(raw_size)
    reclaimable_bytes = _parse_docker_size(raw_reclaimable)
    if size_bytes is None or reclaimable_bytes is None:
        return None

    return resource_key, {
        "total_count": _parse_optional_non_neg_int(raw_total),
        "active_count": _parse_optional_non_neg_int(raw_active),
        "size_bytes": size_bytes,
        "reclaimable_bytes": reclaimable_bytes,
    }


def _parse_json_df_line(line: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    return _build_entry(
        raw_type=obj.get("Type"),
        raw_total=obj.get("TotalCount"),
        raw_active=obj.get("Active"),
        raw_size=obj.get("Size"),
        raw_reclaimable=obj.get("Reclaimable"),
    )


def _parse_tabular_df_line(line: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    match = _TABULAR_ROW_RE.match(line)
    if match is None:
        return None
    return _build_entry(
        raw_type=match.group("type"),
        raw_total=match.group("total"),
        raw_active=match.group("active"),
        raw_size=match.group("size"),
        raw_reclaimable=match.group("reclaimable"),
    )


def parse_docker_system_df(stdout: str) -> Dict[str, Dict[str, Any]]:
    """
    Parse untrusted stdout from either `docker system df --format "{{json .}}"`
    (NDJSON) or tabular `docker system df` into normalized resource metrics.

    Returns a dict keyed by normalized resource names (`images`, `containers`,
    `volumes`, `build_cache`). Unknown or malformed rows are ignored gracefully.
    Never infers space from Docker's virtual disk image (`Docker.raw`).
    """
    if not isinstance(stdout, str) or not stdout.strip():
        return {}

    parsed: Dict[str, Dict[str, Any]] = {}
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or len(line) > _MAX_LINE_CHARS:
            continue

        row = _parse_json_df_line(line) if line.startswith("{") else _parse_tabular_df_line(line)
        if row is not None:
            resource_key, entry = row
            parsed[resource_key] = entry

    return parsed


def _is_format_error(stderr: str) -> bool:
    if not isinstance(stderr, str) or not stderr.strip():
        return False
    lowered = stderr.lower()
    if any(marker in lowered for marker in _DAEMON_ERROR_MARKERS):
        return False
    return any(marker in lowered for marker in _FORMAT_ERROR_MARKERS)


def _format_count_summary(total: Optional[int], active: Optional[int]) -> str:
    parts: List[str] = []
    if total is not None:
        parts.append(f"total={total}")
    if active is not None:
        parts.append(f"active={active}")
    return f" ({', '.join(parts)})" if parts else ""


def _add_recipe_doc_evidence(candidate: CleanupCandidate, recipe_id: str) -> None:
    recipe = get_recipe(recipe_id)
    if recipe is not None:
        candidate.add_evidence(f"Official Docker documentation: {recipe.documentation}")


def inspect_docker(probe_runner: ProbeRunner = run_readonly_probe) -> List[CleanupCandidate]:
    """
    Inspect Docker disk usage strictly read-only via `docker system df` and
    return semantically distinct CleanupCandidate records per resource type.
    """
    result = probe_runner("docker", ("system", "df", "--format", "{{json .}}"))
    if result is None or result.not_found or result.timed_out:
        return []

    if result.returncode != 0:
        if not _is_format_error(result.stderr):
            return []
        result = probe_runner("docker", ("system", "df"))
        if result is None or result.not_found or result.timed_out or result.returncode != 0:
            return []

    usage = parse_docker_system_df(result.stdout)
    if not usage:
        return []

    candidates: List[CleanupCandidate] = []

    build_cache = usage.get("build_cache")
    if build_cache is not None and build_cache["reclaimable_bytes"] > 0:
        size_bytes = build_cache["size_bytes"]
        reclaimable_bytes = build_cache["reclaimable_bytes"]
        counts = _format_count_summary(build_cache["total_count"], build_cache["active_count"])
        candidate = CleanupCandidate(
            id="vendor-docker-build-cache",
            target="docker://build_cache",
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="A",
            source="Docker",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=reclaimable_bytes,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            native_cleanup_available=True,
            native_cleanup_id="docker_build_cache",
            recommended_action="native_cleanup",
        )
        candidate.add_evidence(
            f"docker system df reports build cache size={size_bytes} bytes, "
            f"reclaimable={reclaimable_bytes} bytes{counts}."
        )
        candidate.add_evidence(
            "Native cleanup uses 'docker builder prune' (never with --force, --all, or --volumes); "
            "risk is non-zero because future builds may become slower while layers rebuild."
        )
        _add_recipe_doc_evidence(candidate, "docker_build_cache")
        candidates.append(candidate)

    images = usage.get("images")
    if images is not None and images["reclaimable_bytes"] > 0:
        size_bytes = images["size_bytes"]
        reclaimable_bytes = images["reclaimable_bytes"]
        counts = _format_count_summary(images["total_count"], images["active_count"])
        candidate = CleanupCandidate(
            id="vendor-docker-images",
            target="docker://images",
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="B",
            source="Docker",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=reclaimable_bytes,
            reconstructible=True,
            persistent_state=False,
            native_cleanup_available=False,
            native_cleanup_id="docker_unused_images_containers",
            recommended_action="review",
        )
        candidate.add_evidence(
            f"docker system df reports images size={size_bytes} bytes, "
            f"reclaimable={reclaimable_bytes} bytes{counts}."
        )
        candidate.add_evidence(
            "Unused Docker images may still have workflow value (such as locally built or "
            "frequently reused base images); explicit confirmation is required and "
            "'docker system prune' must never be run silently."
        )
        _add_recipe_doc_evidence(candidate, "docker_unused_images_containers")
        candidates.append(candidate)

    containers = usage.get("containers")
    if containers is not None:
        total_c = containers["total_count"]
        active_c = containers["active_count"]
        has_stopped = total_c is not None and active_c is not None and total_c > active_c
        if containers["reclaimable_bytes"] > 0 or has_stopped:
            size_bytes = containers["size_bytes"]
            reclaimable_bytes = containers["reclaimable_bytes"]
            counts = _format_count_summary(total_c, active_c)
            stopped_note = (
                f" ({total_c - active_c} stopped)" if has_stopped else ""
            )
            candidate = CleanupCandidate(
                id="vendor-docker-containers",
                target="docker://containers",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="Docker",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=reclaimable_bytes,
                reconstructible=False,
                persistent_state=False,
                native_cleanup_available=False,
                native_cleanup_id="docker_unused_images_containers",
                recommended_action="review",
            )
            candidate.add_evidence(
                f"docker system df reports containers size={size_bytes} bytes, "
                f"reclaimable={reclaimable_bytes} bytes{counts}{stopped_note}."
            )
            candidate.add_evidence(
                "Stopped containers may retain logs or workflow state (including unexported "
                "filesystem changes); explicit confirmation is required."
            )
            _add_recipe_doc_evidence(candidate, "docker_unused_images_containers")
            candidates.append(candidate)

    volumes = usage.get("volumes")
    if volumes is not None:
        total_v = volumes["total_count"]
        has_volumes = (
            volumes["size_bytes"] > 0
            or volumes["reclaimable_bytes"] > 0
            or (total_v is not None and total_v > 0)
        )
        if has_volumes:
            size_bytes = volumes["size_bytes"]
            reclaimable_bytes = volumes["reclaimable_bytes"]
            counts = _format_count_summary(total_v, volumes["active_count"])
            candidate = CleanupCandidate(
                id="vendor-docker-volumes",
                target="docker://volumes",
                target_type="vendor_resource",
                category="app_support",
                safety_tier="C",
                source="Docker",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=reclaimable_bytes,
                reconstructible=False,
                user_generated=None,
                persistent_state=True,
                protected=True,
                native_cleanup_available=False,
                native_cleanup_id="docker_volumes",
                recommended_action="review",
            )
            candidate.add_evidence(
                f"docker system df reports local volumes size={size_bytes} bytes, "
                f"reclaimable={reclaimable_bytes} bytes{counts}."
            )
            candidate.add_evidence(
                "Docker volumes hold persistent application/database state and are strictly review-only."
            )
            _add_recipe_doc_evidence(candidate, "docker_volumes")
            candidate.add_blocker(_VOLUME_BLOCKER)
            candidates.append(candidate)

    return candidates
