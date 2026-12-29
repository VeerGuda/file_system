"""
cleaners/dev_tools.py

Strictly read-only inspectors for developer ecosystem caches and artifacts
(Xcode, uv, pnpm, Yarn, Gradle/Maven, Cargo, CocoaPods).

NEVER mutates the filesystem, NEVER deletes files, NEVER runs shell=True, and
NEVER touches source code, credentials, signing profiles, or user config files.
"""

import json
import os
import re
import stat
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from Analysis.classify import build_ownership_index
from Analysis.policy import check_path_protection
from Analysis.recipes import get_recipe
from cleaners.base import (
    CommandOutput,
    lookup_precomputed_size,
    measure_directory_bytes,
    run_readonly_probe,
)
from models.cleanup_candidate import CleanupCandidate

DEFAULT_XCODE_MIN_REPORT_BYTES: int = 50 * 1024 * 1024
DEFAULT_UV_MIN_REPORT_BYTES: int = 10 * 1024 * 1024
DEFAULT_PNPM_MIN_REPORT_BYTES: int = 10 * 1024 * 1024
DEFAULT_YARN_MIN_REPORT_BYTES: int = 10 * 1024 * 1024
DEFAULT_GRADLE_MAVEN_MIN_REPORT_BYTES: int = 50 * 1024 * 1024
DEFAULT_CARGO_MIN_REPORT_BYTES: int = 50 * 1024 * 1024
DEFAULT_COCOAPODS_MIN_REPORT_BYTES: int = 10 * 1024 * 1024

_XCRUN_UNAVAILABLE_ARGS: Tuple[str, ...] = (
    "simctl",
    "list",
    "devices",
    "unavailable",
    "--json",
)
_UV_CACHE_DIR_ARGS: Tuple[str, ...] = ("cache", "dir")
_PNPM_STORE_PATH_ARGS: Tuple[str, ...] = ("store", "path")
_YARN_CACHE_DIR_ARGS: Tuple[str, ...] = ("cache", "dir")

_MAX_LINE_CHARS = 16_384
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]{0,32}[A-Za-z]")


def _validate_min_report_bytes(min_report_bytes: int) -> None:
    if (
        isinstance(min_report_bytes, bool)
        or not isinstance(min_report_bytes, int)
        or min_report_bytes < 0
    ):
        raise ValueError("min_report_bytes must be a non-negative int")


def _effective_home(home_dir: Optional[str]) -> str:
    return (
        os.path.expanduser(home_dir)
        if home_dir is not None
        else os.path.expanduser("~")
    )


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    mib = num_bytes / (1024 * 1024)
    if mib >= 1024:
        return f"{mib / 1024:.2f} GiB"
    if mib >= 1:
        return f"{mib:.1f} MiB"
    return f"{num_bytes / 1024:.1f} KiB"


def _recipe_doc_url(recipe_id: str, fallback: str) -> str:
    recipe = get_recipe(recipe_id)
    if recipe is not None and recipe.documentation:
        return recipe.documentation
    return fallback


def _strip_ansi(text: str) -> str:
    if "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


def _parse_probe_path(stdout: str) -> Optional[str]:
    """
    Safely extract an absolute directory path from the first non-empty line
    of a read-only CLI probe. Rejects empty, oversized, relative, traversal,
    null-byte, or sentinel outputs.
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

    if first_line.lower() in {"undefined", "null", "none", "disabled"}:
        return None

    if ".." in first_line.replace("\\", "/").split("/"):
        return None

    if not os.path.isabs(first_line):
        return None

    normalized = os.path.normpath(first_line)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def _measure_safe_dir(
    path: str,
    home_dir: Optional[str] = None,
    precomputed_sizes: Optional[Dict[str, int]] = None,
) -> Tuple[str, int, Optional[str]]:
    """
    Validate and measure a directory strictly read-only.

    Enforces check_path_protection AND os.lstat non-symlink real-directory
    verification BEFORE consulting precomputed_sizes or measure_directory_bytes.

    Returns (status, size_bytes, reason) where status is one of:
    - "protected": path is protected by centralized safety policy
    - "missing": path does not exist or cannot be stat'd
    - "not_dir": path is a symlink or non-directory
    - "ok": real, unprotected directory measured safely
    """
    is_protected, reason = check_path_protection(path, home_dir=home_dir)
    if is_protected:
        return "protected", 0, reason

    try:
        target_stat = os.lstat(path)
    except OSError:
        return "missing", 0, None

    if stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISDIR(target_stat.st_mode):
        return "not_dir", 0, None

    precomputed = lookup_precomputed_size(path, precomputed_sizes)
    if precomputed is not None:
        return "ok", precomputed, None

    return "ok", measure_directory_bytes(path), None


def _build_protected_candidate(
    candidate_id: str,
    path: str,
    source: str,
    category: str,
    target_type: str,
    reason: Optional[str],
    doc_url: str,
) -> CleanupCandidate:
    msg = reason or "Path is protected by centralized safety policy."
    candidate = CleanupCandidate(
        id=candidate_id,
        target=path,
        target_type=target_type,
        category=category,
        safety_tier="D",
        source=source,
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
        f"Configured {source} path {path} is protected and blocked from cleanup: {msg}"
    )
    candidate.add_evidence(f"Official documentation: {doc_url}")
    return candidate


def _is_xcode_running(snapshot: Optional[Dict[str, Any]]) -> Optional[bool]:
    if not isinstance(snapshot, dict):
        return None
    ownership_index = build_ownership_index(snapshot)
    for key in ("com.apple.dt.xcode", "xcode"):
        rec = ownership_index.get(key)
        if rec is not None and bool(rec.get("running", False)):
            return True
    return False


def _parse_unavailable_simulators(stdout: str) -> Tuple[int, int, int]:
    """
    Parse `xcrun simctl list devices unavailable --json` output.

    Returns (device_count, runtime_count, total_reported_bytes).
    """
    if not isinstance(stdout, str) or not stdout.strip():
        return 0, 0, 0
    try:
        payload = json.loads(stdout)
    except (ValueError, TypeError):
        return 0, 0, 0

    if not isinstance(payload, dict):
        return 0, 0, 0
    devices_by_runtime = payload.get("devices")
    if not isinstance(devices_by_runtime, dict):
        return 0, 0, 0

    device_count = 0
    runtime_count = 0
    total_bytes = 0

    for _, devices in devices_by_runtime.items():
        if not isinstance(devices, list):
            continue
        unavailable_in_runtime = 0
        for dev in devices:
            if not isinstance(dev, dict):
                continue
            if dev.get("isAvailable") is True:
                continue
            unavailable_in_runtime += 1
            raw_size = dev.get("dataPathSize")
            if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0:
                total_bytes += raw_size
        if unavailable_in_runtime > 0:
            runtime_count += 1
            device_count += unavailable_in_runtime

    return device_count, runtime_count, total_bytes


def inspect_xcode(
    snapshot: Optional[Dict[str, Any]] = None,
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_XCODE_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect Xcode DerivedData, Archives, and unavailable CoreSimulator devices
    strictly read-only.

    Never touches source code, Signing/Provisioning Profiles, or active
    CoreSimulator user data.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    xcode_running = _is_xcode_running(snapshot)
    candidates: List[CleanupCandidate] = []

    # 1. Xcode DerivedData (Tier A clear_cache)
    derived_doc = _recipe_doc_url(
        "xcode_derived_data",
        "https://developer.apple.com/documentation/xcode",
    )
    derived_path = os.path.normpath(
        os.path.join(home, "Library", "Developer", "Xcode", "DerivedData")
    )
    status, size_bytes, reason = _measure_safe_dir(
        derived_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
    )
    if status == "protected" and os.path.lexists(derived_path):
        candidates.append(
            _build_protected_candidate(
                candidate_id="dev-xcode-derived-data",
                path=derived_path,
                source="Xcode",
                category="developer_cache",
                target_type="directory",
                reason=reason,
                doc_url=derived_doc,
            )
        )
    elif status == "ok" and size_bytes >= min_report_bytes:
        derived_candidate = CleanupCandidate(
            id="dev-xcode-derived-data",
            target=derived_path,
            target_type="directory",
            category="developer_cache",
            safety_tier="A",
            source="Xcode",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            app_running=xcode_running,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=False,
            native_cleanup_id=None,
            reversible=True,
            recommended_action="clear_cache",
            evidence=[
                f"Xcode DerivedData at {derived_path} uses {_format_size(size_bytes)}.",
                "DerivedData stores intermediate build products and indexes that Xcode regenerates automatically on the next build.",
                "Excludes project source code, Signing/Provisioning Profiles, Archives, and CoreSimulator user data.",
                f"Official Xcode documentation: {derived_doc}",
            ],
        )
        if xcode_running is True:
            derived_candidate.add_blocker("Close Xcode before cleaning DerivedData.")
        candidates.append(derived_candidate)

    # 2. Xcode Archives (Tier B review, not reconstructible)
    archives_doc = _recipe_doc_url(
        "xcode_archives",
        "https://developer.apple.com/documentation/xcode/distributing-your-app-for-beta-testing-and-releases",
    )
    archives_path = os.path.normpath(
        os.path.join(home, "Library", "Developer", "Xcode", "Archives")
    )
    status, size_bytes, reason = _measure_safe_dir(
        archives_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
    )
    if status == "protected" and os.path.lexists(archives_path):
        candidates.append(
            _build_protected_candidate(
                candidate_id="dev-xcode-archives",
                path=archives_path,
                source="Xcode",
                category="developer_cache",
                target_type="directory",
                reason=reason,
                doc_url=archives_doc,
            )
        )
    elif status == "ok" and size_bytes >= min_report_bytes:
        candidates.append(
            CleanupCandidate(
                id="dev-xcode-archives",
                target=archives_path,
                target_type="directory",
                category="developer_cache",
                safety_tier="B",
                source="Xcode",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=size_bytes,
                app_running=xcode_running,
                reconstructible=False,
                user_generated=True,
                persistent_state=True,
                protected=False,
                native_cleanup_available=False,
                native_cleanup_id=None,
                reversible=False,
                recommended_action="review",
                disposition="review",
                evidence=[
                    f"Xcode Archives at {archives_path} use {_format_size(size_bytes)}.",
                    "Archived .xcarchive builds and dSYM symbols may be needed for App Store crash symbolication and are not automatically reconstructible.",
                    "Review archives inside Xcode Organizer before removing older builds.",
                    f"Official Xcode distribution documentation: {archives_doc}",
                ],
            )
        )

    # 3. Unavailable CoreSimulator devices (read-only xcrun probe)
    probe = probe_runner("xcrun", _XCRUN_UNAVAILABLE_ARGS)
    if (
        probe is not None
        and not probe.not_found
        and not probe.timed_out
        and probe.error is None
        and probe.returncode == 0
    ):
        device_count, runtime_count, sim_bytes = _parse_unavailable_simulators(probe.stdout)
        if device_count > 0:
            size_note = (
                f" (estimated {_format_size(sim_bytes)})" if sim_bytes > 0 else ""
            )
            candidates.append(
                CleanupCandidate(
                    id="dev-xcode-unavailable-simulators",
                    target="xcode:unavailable-simulators",
                    target_type="vendor_resource",
                    category="developer_cache",
                    safety_tier="B",
                    source="Xcode",
                    size_bytes=sim_bytes,
                    estimated_reclaim_bytes=sim_bytes,
                    app_running=xcode_running,
                    reconstructible=False,
                    user_generated=False,
                    persistent_state=False,
                    protected=False,
                    native_cleanup_available=False,
                    native_cleanup_id=None,
                    reversible=False,
                    recommended_action="review",
                    disposition="review",
                    evidence=[
                        f"Found {device_count} unavailable Xcode Simulator device(s) across {runtime_count} runtime(s){size_note}.",
                        "Unavailable simulators correspond to older or removed simulator runtimes and can be reviewed and cleaned manually with 'xcrun simctl delete unavailable'.",
                        "Excludes active CoreSimulator devices and user data.",
                    ],
                )
            )

    return candidates


def inspect_uv(
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_UV_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect uv's package cache strictly read-only.

    Probes `uv cache dir`. If `uv` is not installed, falls back to `~/.cache/uv`
    and returns a Tier B review-only candidate when present and >= min_report_bytes.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    doc_url = _recipe_doc_url("uv_cache", "https://docs.astral.sh/uv/concepts/cache/")

    probe = probe_runner("uv", _UV_CACHE_DIR_ARGS)
    if probe is None:
        return []

    uv_installed = not probe.not_found
    if probe.not_found:
        cache_path = os.path.normpath(os.path.join(home, ".cache", "uv"))
        if not os.path.lexists(cache_path):
            return []
    else:
        if probe.timed_out or probe.error is not None or probe.returncode != 0:
            return []
        parsed = _parse_probe_path(probe.stdout)
        if parsed is None:
            return []
        cache_path = parsed

    status, size_bytes, reason = _measure_safe_dir(
        cache_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
    )
    if status == "protected":
        return [
            _build_protected_candidate(
                candidate_id="vendor-uv-cache",
                path=cache_path,
                source="uv",
                category="vendor_managed_cache",
                target_type="vendor_resource",
                reason=reason,
                doc_url=doc_url,
            )
        ]
    if status != "ok" or size_bytes < min_report_bytes:
        return []

    if not uv_installed:
        return [
            CleanupCandidate(
                id="vendor-uv-cache",
                target=cache_path,
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="uv",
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
                evidence=[
                    f"Fallback uv cache directory at {cache_path} uses {_format_size(size_bytes)}, but the 'uv' binary was not found on PATH; native cleanup is unavailable.",
                    "When uv is installed, recommended maintenance is native 'uv cache prune', which preserves active .venv environments, pyproject.toml, and uv.lock.",
                    f"Official uv cache documentation: {doc_url}",
                ],
            )
        ]

    return [
        CleanupCandidate(
            id="vendor-uv-cache",
            target=cache_path,
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="A",
            source="uv",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=True,
            native_cleanup_id="uv_cache",
            reversible=False,
            recommended_action="native_cleanup",
            evidence=[
                f"uv cache directory at {cache_path} currently uses {_format_size(size_bytes)}.",
                "Recommended maintenance is native 'uv cache prune', which removes unreachable entries while preserving active .venv environments, pyproject.toml, and uv.lock.",
                f"Official uv cache documentation: {doc_url}",
            ],
        )
    ]


def inspect_pnpm(
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_PNPM_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect pnpm's content-addressable store strictly read-only.

    Probes `pnpm store path`. If `pnpm` is not installed, falls back to
    `~/.local/share/pnpm` and returns a Tier B review-only candidate when
    present and >= min_report_bytes.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    doc_url = _recipe_doc_url("pnpm_store", "https://pnpm.io/cli/store#prune")

    probe = probe_runner("pnpm", _PNPM_STORE_PATH_ARGS)
    if probe is None:
        return []

    pnpm_installed = not probe.not_found
    if probe.not_found:
        store_path = os.path.normpath(os.path.join(home, ".local", "share", "pnpm"))
        if not os.path.lexists(store_path):
            return []
    else:
        if probe.timed_out or probe.error is not None or probe.returncode != 0:
            return []
        parsed = _parse_probe_path(probe.stdout)
        if parsed is None:
            return []
        store_path = parsed

    status, size_bytes, reason = _measure_safe_dir(
        store_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
    )
    if status == "protected":
        return [
            _build_protected_candidate(
                candidate_id="vendor-pnpm-store",
                path=store_path,
                source="pnpm",
                category="vendor_managed_cache",
                target_type="vendor_resource",
                reason=reason,
                doc_url=doc_url,
            )
        ]
    if status != "ok" or size_bytes < min_report_bytes:
        return []

    if not pnpm_installed:
        return [
            CleanupCandidate(
                id="vendor-pnpm-store",
                target=store_path,
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="pnpm",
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
                evidence=[
                    f"Fallback pnpm store directory at {store_path} uses {_format_size(size_bytes)}, but the 'pnpm' binary was not found on PATH; native cleanup is unavailable.",
                    "When pnpm is installed, recommended maintenance is native 'pnpm store prune', which preserves packages referenced by any project node_modules and pnpm-lock.yaml.",
                    f"Official pnpm store documentation: {doc_url}",
                ],
            )
        ]

    return [
        CleanupCandidate(
            id="vendor-pnpm-store",
            target=store_path,
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="A",
            source="pnpm",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=True,
            native_cleanup_id="pnpm_store",
            reversible=False,
            recommended_action="native_cleanup",
            evidence=[
                f"pnpm store directory at {store_path} currently uses {_format_size(size_bytes)}.",
                "Recommended maintenance is native 'pnpm store prune', which removes unreferenced packages while preserving packages referenced by project node_modules and pnpm-lock.yaml.",
                f"Official pnpm store documentation: {doc_url}",
            ],
        )
    ]


def inspect_yarn(
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_YARN_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect Yarn's local package cache strictly read-only.

    Probes `yarn cache dir`. If `yarn` is not installed, falls back to
    `~/.yarn/berry/cache` and `~/Library/Caches/Yarn`.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    doc_url = _recipe_doc_url("yarn_cache", "https://yarnpkg.com/cli/cache/clean")

    probe = probe_runner("yarn", _YARN_CACHE_DIR_ARGS)
    if probe is None:
        return []

    paths_to_check: List[Tuple[str, str, bool]] = []
    if probe.not_found:
        berry_path = os.path.normpath(os.path.join(home, ".yarn", "berry", "cache"))
        macos_path = os.path.normpath(os.path.join(home, "Library", "Caches", "Yarn"))
        if os.path.lexists(berry_path):
            paths_to_check.append(("dev-yarn-berry-cache", berry_path, False))
        if os.path.lexists(macos_path):
            paths_to_check.append(("dev-yarn-cache", macos_path, False))
    else:
        if probe.timed_out or probe.error is not None or probe.returncode != 0:
            return []
        parsed = _parse_probe_path(probe.stdout)
        if parsed is None:
            return []
        paths_to_check.append(("dev-yarn-cache", parsed, True))

    candidates: List[CleanupCandidate] = []
    seen_realpaths = set()

    for candidate_id, cache_path, from_probe in paths_to_check:
        status, size_bytes, reason = _measure_safe_dir(
            cache_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
        )
        if status == "protected":
            candidates.append(
                _build_protected_candidate(
                    candidate_id=candidate_id,
                    path=cache_path,
                    source="Yarn",
                    category="developer_cache",
                    target_type="directory",
                    reason=reason,
                    doc_url=doc_url,
                )
            )
            continue
        if status != "ok" or size_bytes < min_report_bytes:
            continue

        try:
            dedup = os.path.normpath(os.path.realpath(cache_path)).lower()
        except OSError:
            dedup = cache_path.lower()
        if dedup in seen_realpaths:
            continue
        seen_realpaths.add(dedup)

        origin_note = (
            f"Yarn cache directory at {cache_path} currently uses {_format_size(size_bytes)}."
            if from_probe
            else f"Fallback Yarn cache directory at {cache_path} uses {_format_size(size_bytes)} (yarn binary not found on PATH)."
        )
        candidates.append(
            CleanupCandidate(
                id=candidate_id,
                target=cache_path,
                target_type="directory",
                category="developer_cache",
                safety_tier="A",
                source="Yarn",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=size_bytes,
                reconstructible=True,
                user_generated=False,
                persistent_state=False,
                protected=False,
                native_cleanup_available=False,
                native_cleanup_id=None,
                reversible=True,
                recommended_action="clear_cache",
                evidence=[
                    origin_note,
                    "Yarn package cache archives are reconstructible from registries; excludes yarn.lock, .yarnrc.yml, and project node_modules.",
                    f"Official Yarn cache documentation: {doc_url}",
                ],
            )
        )

    return candidates


def inspect_gradle_maven(
    home_dir: Optional[str] = None,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_GRADLE_MAVEN_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect Gradle caches (`~/.gradle/caches`) and Maven local repository
    (`~/.m2/repository`) strictly read-only.

    NEVER inspects or touches `~/.gradle/gradle.properties`, `~/.gradle/init.d`,
    or `~/.m2/settings.xml`.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    doc_url = _recipe_doc_url(
        "gradle_maven_cache",
        "https://docs.gradle.org/current/userguide/directory_layout.html",
    )

    targets = (
        (
            "dev-gradle-caches",
            os.path.normpath(os.path.join(home, ".gradle", "caches")),
            "Gradle caches",
        ),
        (
            "dev-maven-repository",
            os.path.normpath(os.path.join(home, ".m2", "repository")),
            "Maven local repository cache",
        ),
    )

    candidates: List[CleanupCandidate] = []
    for candidate_id, target_path, label in targets:
        status, size_bytes, reason = _measure_safe_dir(
            target_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
        )
        if status == "protected" and os.path.lexists(target_path):
            candidates.append(
                _build_protected_candidate(
                    candidate_id=candidate_id,
                    path=target_path,
                    source="Gradle/Maven",
                    category="developer_cache",
                    target_type="directory",
                    reason=reason,
                    doc_url=doc_url,
                )
            )
            continue
        if status != "ok" or size_bytes < min_report_bytes:
            continue

        candidates.append(
            CleanupCandidate(
                id=candidate_id,
                target=target_path,
                target_type="directory",
                category="developer_cache",
                safety_tier="A",
                source="Gradle/Maven",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=size_bytes,
                reconstructible=True,
                user_generated=False,
                persistent_state=False,
                protected=False,
                native_cleanup_available=False,
                native_cleanup_id=None,
                reversible=True,
                recommended_action="clear_cache",
                evidence=[
                    f"{label} at {target_path} uses {_format_size(size_bytes)}.",
                    "Downloaded Gradle/Maven dependency caches are automatically re-downloaded on subsequent builds.",
                    "Excludes ~/.gradle/gradle.properties, ~/.gradle/init.d, ~/.m2/settings.xml, and project source/build scripts.",
                    f"Official Gradle directory layout documentation: {doc_url}",
                ],
            )
        )

    return candidates


def inspect_cargo(
    home_dir: Optional[str] = None,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_CARGO_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect Cargo registry cache (`~/.cargo/registry/cache`) and git checkouts
    (`~/.cargo/git/checkouts`) strictly read-only.

    NEVER inspects or touches `~/.cargo/bin`, `~/.cargo/credentials*`, or
    `~/.cargo/config.toml`.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    doc_url = _recipe_doc_url(
        "cargo_cache",
        "https://doc.rust-lang.org/cargo/guide/cargo-home.html",
    )

    targets = (
        (
            "dev-cargo-registry-cache",
            os.path.normpath(os.path.join(home, ".cargo", "registry", "cache")),
            "Cargo crate registry cache",
        ),
        (
            "dev-cargo-git-checkouts",
            os.path.normpath(os.path.join(home, ".cargo", "git", "checkouts")),
            "Cargo git checkouts cache",
        ),
    )

    candidates: List[CleanupCandidate] = []
    for candidate_id, target_path, label in targets:
        status, size_bytes, reason = _measure_safe_dir(
            target_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
        )
        if status == "protected" and os.path.lexists(target_path):
            candidates.append(
                _build_protected_candidate(
                    candidate_id=candidate_id,
                    path=target_path,
                    source="Cargo",
                    category="developer_cache",
                    target_type="directory",
                    reason=reason,
                    doc_url=doc_url,
                )
            )
            continue
        if status != "ok" or size_bytes < min_report_bytes:
            continue

        candidates.append(
            CleanupCandidate(
                id=candidate_id,
                target=target_path,
                target_type="directory",
                category="developer_cache",
                safety_tier="A",
                source="Cargo",
                size_bytes=size_bytes,
                estimated_reclaim_bytes=size_bytes,
                reconstructible=True,
                user_generated=False,
                persistent_state=False,
                protected=False,
                native_cleanup_available=False,
                native_cleanup_id=None,
                reversible=True,
                recommended_action="clear_cache",
                evidence=[
                    f"{label} at {target_path} uses {_format_size(size_bytes)}.",
                    "Cargo crate archives and git checkouts are reconstructible from crates.io and git remotes on future builds.",
                    "Excludes ~/.cargo/bin, ~/.cargo/credentials, ~/.cargo/credentials.toml, ~/.cargo/config.toml, and project Cargo.toml/Cargo.lock.",
                    f"Official Cargo home documentation: {doc_url}",
                ],
            )
        )

    return candidates


def inspect_cocoapods(
    home_dir: Optional[str] = None,
    precomputed_sizes: Optional[Dict[str, int]] = None,
    min_report_bytes: int = DEFAULT_COCOAPODS_MIN_REPORT_BYTES,
) -> List[CleanupCandidate]:
    """
    Inspect CocoaPods cache (`~/Library/Caches/CocoaPods`) strictly read-only.

    NEVER touches project `Pods/`, `Podfile`, or `Podfile.lock`.
    """
    _validate_min_report_bytes(min_report_bytes)
    home = _effective_home(home_dir)
    doc_url = _recipe_doc_url(
        "cocoapods_cache",
        "https://guides.cocoapods.org/terminal/commands.html#pod_cache_clean",
    )

    cache_path = os.path.normpath(
        os.path.join(home, "Library", "Caches", "CocoaPods")
    )
    status, size_bytes, reason = _measure_safe_dir(
        cache_path, home_dir=home_dir, precomputed_sizes=precomputed_sizes
    )
    if status == "protected" and os.path.lexists(cache_path):
        return [
            _build_protected_candidate(
                candidate_id="dev-cocoapods-cache",
                path=cache_path,
                source="CocoaPods",
                category="developer_cache",
                target_type="directory",
                reason=reason,
                doc_url=doc_url,
            )
        ]
    if status != "ok" or size_bytes < min_report_bytes:
        return []

    return [
        CleanupCandidate(
            id="dev-cocoapods-cache",
            target=cache_path,
            target_type="directory",
            category="developer_cache",
            safety_tier="A",
            source="CocoaPods",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
            protected=False,
            native_cleanup_available=False,
            native_cleanup_id=None,
            reversible=True,
            recommended_action="clear_cache",
            evidence=[
                f"CocoaPods cache at {cache_path} uses {_format_size(size_bytes)}.",
                "Downloaded CocoaPods archives are reconstructible during future 'pod install' runs.",
                "Excludes project Pods/, Podfile, and Podfile.lock.",
                f"Official CocoaPods cache documentation: {doc_url}",
            ],
        )
    ]


def inspect_all_dev_tools(
    snapshot: Optional[Dict[str, Any]] = None,
    home_dir: Optional[str] = None,
    probe_runner: Callable[[str, Sequence[str]], CommandOutput] = run_readonly_probe,
    precomputed_sizes: Optional[Dict[str, int]] = None,
) -> List[CleanupCandidate]:
    """
    Run all 7 strictly read-only developer ecosystem inspectors and return
    a combined deterministic list of CleanupCandidate objects.
    """
    candidates: List[CleanupCandidate] = []
    candidates.extend(
        inspect_xcode(
            snapshot=snapshot,
            home_dir=home_dir,
            probe_runner=probe_runner,
            precomputed_sizes=precomputed_sizes,
        )
    )
    candidates.extend(
        inspect_uv(
            home_dir=home_dir,
            probe_runner=probe_runner,
            precomputed_sizes=precomputed_sizes,
        )
    )
    candidates.extend(
        inspect_pnpm(
            home_dir=home_dir,
            probe_runner=probe_runner,
            precomputed_sizes=precomputed_sizes,
        )
    )
    candidates.extend(
        inspect_yarn(
            home_dir=home_dir,
            probe_runner=probe_runner,
            precomputed_sizes=precomputed_sizes,
        )
    )
    candidates.extend(
        inspect_gradle_maven(
            home_dir=home_dir,
            precomputed_sizes=precomputed_sizes,
        )
    )
    candidates.extend(
        inspect_cargo(
            home_dir=home_dir,
            precomputed_sizes=precomputed_sizes,
        )
    )
    candidates.extend(
        inspect_cocoapods(
            home_dir=home_dir,
            precomputed_sizes=precomputed_sizes,
        )
    )
    return candidates
