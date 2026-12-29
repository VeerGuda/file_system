"""
Analysis/dev_environments.py

Strictly read-only, review-only detector for abandoned local development
environment artifacts (e.g. node_modules, .venv, target, build, dist).

Safety guarantees:
- 100% read-only: zero deletions, zero filesystem mutations, zero subprocess calls.
- Strictly review-only: every emitted candidate has safety_tier="B" and
  recommended_action="review" (never auto-cleaned).
- Directory name alone is never sufficient: a matching regular non-symlink
  project manifest must exist in the immediate parent directory.
- Never targets source code, project configs, .env files, local databases, or
  uncommitted work; never follows symlinks; refuses protected paths.
"""

import datetime
import hashlib
import os
import re
import stat
from typing import Any, Dict, List, Optional, Sequence, Tuple

from Analysis.policy import check_path_protection
from cleaners.base import measure_directory_bytes
from models.cleanup_candidate import CleanupCandidate

ARTIFACT_MANIFEST_MAP: Dict[str, Tuple[str, ...]] = {
    "node_modules": ("package.json",),
    ".venv": ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"),
    "venv": ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"),
    "target": ("Cargo.toml", "pom.xml"),
    "build": (
        "pyproject.toml",
        "package.json",
        "Cargo.toml",
        "build.gradle",
        "build.gradle.kts",
        "CMakeLists.txt",
        "Makefile",
    ),
    "dist": (
        "pyproject.toml",
        "package.json",
        "Cargo.toml",
        "build.gradle",
        "build.gradle.kts",
        "CMakeLists.txt",
        "Makefile",
    ),
}

_ARTIFACT_ECOSYSTEM_META: Dict[str, Tuple[str, str]] = {
    "node_modules": ("Node.js / JavaScript", "npm install / pnpm install / yarn"),
    ".venv": ("Python", "python -m venv / uv sync / pip install"),
    "venv": ("Python", "python -m venv / uv sync / pip install"),
    "target": ("Rust / Maven", "cargo build / mvn package"),
    "build": ("Build Output", "project build command (e.g. cargo build / npm run build / gradle build / make)"),
    "dist": ("Build Output", "project build command (e.g. npm run build / python -m build / cargo build)"),
}

# Safe user workspace roots; never blindly scans protected ~/Documents or ~/Desktop.
DEFAULT_PROJECT_SCAN_SUBDIRS: Tuple[str, ...] = (
    "Projects",
    "Developer",
    "Code",
    "workspace",
    "repos",
    "src",
)


def _coerce_now(now: Optional[datetime.datetime]) -> datetime.datetime:
    if now is None:
        return datetime.datetime.now()
    if isinstance(now, datetime.datetime):
        return now
    if isinstance(now, datetime.date):
        return datetime.datetime(now.year, now.month, now.day)
    return datetime.datetime.now()


def _normalize_path(path: str, home_logical: str) -> str:
    if path == "~":
        expanded = home_logical
    elif path.startswith("~/"):
        expanded = os.path.join(home_logical, path[2:])
    else:
        expanded = os.path.expanduser(path)
    norm = os.path.normpath(expanded)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _make_candidate_id(target: str) -> str:
    base = os.path.basename(target.rstrip("/")) or target
    slug = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")[:32] or "artifact"
    digest = hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"dev-env-{slug}-{digest}"


def _elapsed_days(mtime: float, ref_now: datetime.datetime) -> int:
    if ref_now.tzinfo is not None:
        mtime_dt = datetime.datetime.fromtimestamp(mtime, tz=ref_now.tzinfo)
    else:
        mtime_dt = datetime.datetime.fromtimestamp(mtime)
    delta_seconds = (ref_now - mtime_dt).total_seconds()
    return max(0, int(delta_seconds // 86400))


def _detect_project_evidence(
    project_dir: str,
    artifact_name: str,
    now: datetime.datetime,
) -> Optional[Dict[str, Any]]:
    """
    Verify that `project_dir` contains at least one regular non-symlink manifest
    matching `artifact_name`, compute project inactivity from the most recent
    non-artifact mtime (including `.git/index` if present), and inspect `.git`
    presence read-only. Returns None when no matching manifest exists.
    """
    if not isinstance(project_dir, str) or not project_dir.strip() or "\x00" in project_dir:
        return None
    required_manifests = ARTIFACT_MANIFEST_MAP.get(artifact_name)
    if not required_manifests:
        return None

    try:
        proj_stat = os.lstat(project_dir)
    except OSError:
        return None
    if stat.S_ISLNK(proj_stat.st_mode) or not stat.S_ISDIR(proj_stat.st_mode):
        return None

    manifests_found: List[str] = []
    most_recent_mtime: Optional[float] = None

    for manifest_name in required_manifests:
        manifest_path = os.path.join(project_dir, manifest_name)
        try:
            mst = os.lstat(manifest_path)
        except OSError:
            continue
        if stat.S_ISLNK(mst.st_mode) or not stat.S_ISREG(mst.st_mode):
            continue
        manifests_found.append(manifest_name)
        if most_recent_mtime is None or mst.st_mtime > most_recent_mtime:
            most_recent_mtime = mst.st_mtime

    if not manifests_found or most_recent_mtime is None:
        return None

    # Check immediate top-level non-artifact entries so actively edited projects
    # with an older dependency/build folder are not falsely flagged as abandoned.
    try:
        with os.scandir(project_dir) as entries:
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    if entry.name == ".git":
                        continue
                    if entry.name in ARTIFACT_MANIFEST_MAP and entry.is_dir(follow_symlinks=False):
                        continue
                    est = entry.stat(follow_symlinks=False)
                    if est.st_mtime > most_recent_mtime:
                        most_recent_mtime = est.st_mtime
                except OSError:
                    continue
    except OSError:
        pass

    has_git = False
    git_index_mtime: Optional[float] = None
    git_path = os.path.join(project_dir, ".git")
    try:
        git_stat = os.lstat(git_path)
        if not stat.S_ISLNK(git_stat.st_mode) and (
            stat.S_ISDIR(git_stat.st_mode) or stat.S_ISREG(git_stat.st_mode)
        ):
            has_git = True
            if stat.S_ISDIR(git_stat.st_mode):
                index_path = os.path.join(git_path, "index")
                try:
                    idx_stat = os.lstat(index_path)
                    if not stat.S_ISLNK(idx_stat.st_mode) and stat.S_ISREG(idx_stat.st_mode):
                        git_index_mtime = idx_stat.st_mtime
                        if idx_stat.st_mtime > most_recent_mtime:
                            most_recent_mtime = idx_stat.st_mtime
                except OSError:
                    pass
    except OSError:
        pass

    ref_now = _coerce_now(now)
    project_age_days = _elapsed_days(most_recent_mtime, ref_now)
    ecosystem, rebuild_hint = _ARTIFACT_ECOSYSTEM_META.get(
        artifact_name,
        ("Build Output", "project rebuild command"),
    )

    return {
        "manifests": manifests_found,
        "project_age_days": project_age_days,
        "most_recent_mtime": most_recent_mtime,
        "has_git": has_git,
        "git_index_mtime": git_index_mtime,
        "ecosystem": ecosystem,
        "rebuild_hint": rebuild_hint,
    }


def _find_active_project_processes(
    project_dir: str,
    snapshot: Optional[Dict[str, Any]],
) -> List[str]:
    """
    Return deduplicated process command strings from `snapshot["processes"]`
    that reference a path inside `project_dir`.
    """
    if not isinstance(project_dir, str) or not project_dir.strip() or not isinstance(snapshot, dict):
        return []

    raw_processes = snapshot.get("processes")
    if not isinstance(raw_processes, list) or not raw_processes:
        return []

    roots: List[str] = []
    norm_logical = os.path.normpath(project_dir).rstrip("/")
    if norm_logical and norm_logical != "/":
        roots.append(norm_logical)
    try:
        norm_real = os.path.normpath(os.path.realpath(project_dir)).rstrip("/")
        if norm_real and norm_real != "/" and norm_real.lower() not in {r.lower() for r in roots}:
            roots.append(norm_real)
    except OSError:
        pass

    if not roots:
        return []

    patterns = [
        re.compile(r'(?:^|[\s"\'=:])' + re.escape(root) + r'(?:$|[/\s"\':])', re.IGNORECASE)
        for root in roots
    ]

    matches: List[str] = []
    for proc in raw_processes:
        if isinstance(proc, dict):
            cmd = proc.get("command")
        elif isinstance(proc, str):
            cmd = proc
        else:
            continue
        if not isinstance(cmd, str):
            continue
        cleaned = cmd.strip()
        if not cleaned:
            continue
        if any(pat.search(cleaned) for pat in patterns):
            if cleaned not in matches:
                matches.append(cleaned)

    return matches


def scan_abandoned_dev_environments(
    scan_dirs: Optional[Sequence[str]] = None,
    snapshot: Optional[Dict[str, Any]] = None,
    home_dir: Optional[str] = None,
    min_size_bytes: int = 100 * 1024 * 1024,
    min_stale_days: int = 90,
    max_depth: int = 4,
    now: Optional[datetime.datetime] = None,
) -> List[CleanupCandidate]:
    """
    Scan workspace roots (strictly read-only, never following symlinks) for
    large, stale, reconstructible development environment artifacts whose parent
    directory contains a matching project manifest.

    Every emitted candidate is strictly review-only (safety_tier="B",
    recommended_action="review") and protected directories are refused.
    """
    ref_now = _coerce_now(now)
    min_size = max(0, int(min_size_bytes))
    min_stale = max(0, int(min_stale_days))
    depth_limit = max(0, int(max_depth))

    effective_home = home_dir if home_dir is not None else os.path.expanduser("~")
    home_logical = os.path.normpath(os.path.expanduser(effective_home))

    if scan_dirs is None:
        raw_roots = [os.path.join(home_logical, subdir) for subdir in DEFAULT_PROJECT_SCAN_SUBDIRS]
    else:
        raw_roots = list(scan_dirs)

    candidates: List[CleanupCandidate] = []
    seen_artifacts = set()
    visited_dirs = set()

    for raw_root in raw_roots:
        if not isinstance(raw_root, str) or not raw_root.strip() or "\x00" in raw_root:
            continue
        if ".." in raw_root.replace("\\", "/").split("/"):
            continue

        root_path = _normalize_path(raw_root, home_logical)
        if not os.path.isabs(root_path):
            continue

        try:
            root_stat = os.lstat(root_path)
        except OSError:
            continue
        if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
            continue

        is_root_protected, _ = check_path_protection(root_path, home_dir=home_dir)
        if is_root_protected:
            continue

        stack: List[Tuple[str, int]] = [(root_path, 0)]

        while stack:
            current_dir, depth = stack.pop()
            if depth >= depth_limit:
                continue

            try:
                cur_stat = os.lstat(current_dir)
            except OSError:
                continue
            if stat.S_ISLNK(cur_stat.st_mode) or not stat.S_ISDIR(cur_stat.st_mode):
                continue

            dir_key = (cur_stat.st_dev, cur_stat.st_ino)
            if dir_key in visited_dirs:
                continue
            visited_dirs.add(dir_key)

            try:
                with os.scandir(current_dir) as entries:
                    child_entries = list(entries)
            except OSError:
                continue

            for entry in child_entries:
                try:
                    if entry.is_symlink():
                        continue
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue

                name = entry.name
                if name == ".git":
                    continue

                if name in ARTIFACT_MANIFEST_MAP:
                    artifact_path = os.path.normpath(entry.path)
                    artifact_key = artifact_path.lower()
                    if artifact_key in seen_artifacts:
                        continue
                    seen_artifacts.add(artifact_key)

                    try:
                        art_stat = os.lstat(artifact_path)
                    except OSError:
                        continue
                    if stat.S_ISLNK(art_stat.st_mode) or not stat.S_ISDIR(art_stat.st_mode):
                        continue

                    is_protected, _ = check_path_protection(artifact_path, home_dir=home_dir)
                    if is_protected:
                        continue

                    evidence_info = _detect_project_evidence(current_dir, name, ref_now)
                    if evidence_info is None:
                        continue

                    project_age_days = evidence_info["project_age_days"]
                    if project_age_days < min_stale:
                        continue

                    size_bytes = measure_directory_bytes(artifact_path)
                    if size_bytes < min_size:
                        continue

                    project_name = os.path.basename(current_dir.rstrip("/")) or current_dir
                    ecosystem = evidence_info["ecosystem"]
                    rebuild_hint = evidence_info["rebuild_hint"]
                    manifests = evidence_info["manifests"]
                    has_git = evidence_info["has_git"]

                    active_procs = _find_active_project_processes(current_dir, snapshot)
                    app_running = bool(active_procs)

                    candidate = CleanupCandidate(
                        id=_make_candidate_id(artifact_path),
                        target=artifact_path,
                        target_type="directory",
                        category="developer_cache",
                        safety_tier="B",
                        source=f"{ecosystem} ({project_name})",
                        size_bytes=size_bytes,
                        estimated_reclaim_bytes=size_bytes,
                        age_days=project_age_days,
                        app_running=app_running,
                        reconstructible=True,
                        user_generated=False,
                        persistent_state=False,
                        protected=False,
                        reversible=True,
                        recommended_action="review",
                    )

                    candidate.add_evidence(
                        f"Matched project manifest(s) in '{project_name}': {', '.join(manifests)}."
                    )
                    candidate.add_evidence(
                        f"Project inactive for {project_age_days} day(s) "
                        f"(stale threshold: {min_stale} day(s))."
                    )
                    candidate.add_evidence(
                        f"Reconstructible {ecosystem} artifact '{name}'; rebuild via: {rebuild_hint}."
                    )
                    if has_git:
                        candidate.add_evidence(
                            "Git repository detected (.git present); verify git status for "
                            "uncommitted work before removing artifacts."
                        )
                    else:
                        candidate.add_evidence(
                            "No .git directory detected in project root; confirm project is "
                            "backed up before removing artifacts."
                        )
                    candidate.add_evidence(
                        "Review-only recommendation: source code, project configuration, "
                        ".env files, local databases, and uncommitted work are never targeted."
                    )

                    if app_running:
                        candidate.add_blocker(
                            f"Active process detected inside project '{project_name}'; "
                            "close it before removing build/dependency artifacts."
                        )
                        candidate.add_evidence(
                            f"Active process(es) referencing project: {', '.join(active_procs[:3])}."
                        )

                    candidates.append(candidate)
                    continue

                if name.startswith("."):
                    continue

                if depth + 1 < depth_limit:
                    child_path = os.path.normpath(entry.path)
                    is_child_protected, _ = check_path_protection(child_path, home_dir=home_dir)
                    if not is_child_protected:
                        stack.append((child_path, depth + 1))

    candidates.sort(key=lambda c: (-c.size_bytes, c.target))
    return candidates
