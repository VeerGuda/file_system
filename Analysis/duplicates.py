"""
Analysis/duplicates.py

Staged, strictly read-only duplicate file detector.

Safety invariants:
- 100% read-only: never deletes, moves, or mutates any file; never spawns subprocesses.
- Strictly review-only: identical contents never prove a copy is unnecessary.
- Never hydrates APFS dataless / iCloud cloud-only files: checks SF_DATALESS,
  st_blocks == 0 (for non-empty files), and skips cloud-backed directories before open().
- Deduplicates hard links by (st_dev, st_ino) so the same physical file is never
  reported as a duplicate of itself.
- Skips file and directory symlinks (followlinks=False, O_NOFOLLOW).
- Detects mid-hash file mutations via before/after (st_size, st_mtime_ns) checks.
"""

from dataclasses import dataclass
import errno
import hashlib
import os
import stat
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from Analysis.policy import PROTECTED_SYSTEM_PREFIXES, check_path_protection
from models.cleanup_candidate import CleanupCandidate

DEFAULT_MIN_DUPLICATE_BYTES = 10 * 1024 * 1024  # 10 MB
PARTIAL_HASH_CHUNK_BYTES = 64 * 1024  # 64 KB first + 64 KB last
STREAM_CHUNK_BYTES = 64 * 1024
SF_DATALESS = 0x40000000  # macOS APFS dataless / evicted cloud file flag

EXCLUDED_DIR_NAMES = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "DerivedData",
    "__pycache__",
    ".Trash",
    ".file_cleanup",
})

_CLOUD_BACKED_SUBDIRS: Tuple[str, ...] = (
    "Library/Mobile Documents",
    "Library/CloudStorage",
)

_DEFAULT_SCAN_SUBDIRS: Tuple[str, ...] = (
    "Downloads",
    "Movies",
    "Music",
)

_REVIEW_ONLY_EVIDENCE_NOTE = (
    "Identical file contents do not prove one copy is unnecessary; "
    "manual review required (no automatic deletion)."
)


@dataclass(frozen=True)
class _FileRecord:
    path: str
    size_bytes: int
    mtime_ns: int
    inode: int


def is_cloud_only_file(st: os.stat_result) -> bool:
    """
    Return True if stat metadata indicates a cloud-only / APFS dataless file.

    Must be called on os.lstat() output BEFORE calling open() so macOS iCloud /
    FileProvider placeholders are never hydrated.
    """
    flags = getattr(st, "st_flags", 0) or 0
    if (flags & SF_DATALESS) != 0:
        return True
    blocks = getattr(st, "st_blocks", 1)
    if blocks == 0 and st.st_size > 0:
        return True
    return False


def _normalize_path(path: str) -> str:
    norm = os.path.normpath(path)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _is_same_or_descendant(path: str, root: str) -> bool:
    p = path.lower()
    r = root.lower()
    if r == "/":
        return p.startswith("/")
    r = r.rstrip("/")
    return p == r or p.startswith(r + "/")


def _expand_with_home(path: str, home_logical: str) -> str:
    if path == "~":
        return home_logical
    if path.startswith("~/"):
        return os.path.join(home_logical, path[2:])
    return os.path.expanduser(path)


def _resolve_roots(home_dir: Optional[str]) -> Tuple[str, Tuple[str, ...], Tuple[str, ...]]:
    effective_home = home_dir if home_dir is not None else os.path.expanduser("~")
    home_logical = _normalize_path(os.path.expanduser(effective_home))
    home_resolved = _normalize_path(os.path.realpath(home_logical))
    home_roots = (
        (home_logical, home_resolved)
        if home_logical.lower() != home_resolved.lower()
        else (home_resolved,)
    )

    # Allow scanning explicitly requested per-user temp directories (e.g.
    # /var/folders/.../T -> /private/var/folders/.../T on macOS) without
    # weakening /private protection for system directories like /private/etc.
    tmp_logical = _normalize_path(tempfile.gettempdir())
    tmp_resolved = _normalize_path(os.path.realpath(tmp_logical))
    temp_roots = (
        (tmp_logical, tmp_resolved)
        if tmp_logical.lower() != tmp_resolved.lower()
        else (tmp_resolved,)
    )
    return home_logical, home_roots, temp_roots


def _is_cloud_backed_dir(path: str, home_roots: Tuple[str, ...]) -> bool:
    norm = _normalize_path(path)
    for hroot in home_roots:
        if hroot == "/":
            continue
        for subdir in _CLOUD_BACKED_SUBDIRS:
            cloud_root = _normalize_path(os.path.join(hroot, subdir))
            if _is_same_or_descendant(norm, cloud_root):
                return True

    parts = [p.lower() for p in norm.replace("\\", "/").split("/") if p]
    for i in range(len(parts) - 1):
        if parts[i] == "library" and parts[i + 1] in ("mobile documents", "cloudstorage"):
            return True
    return False


def _is_protected_system_dir(
    path: str,
    home_roots: Tuple[str, ...],
    temp_roots: Tuple[str, ...],
) -> bool:
    norm = _normalize_path(path)
    try:
        resolved = _normalize_path(os.path.realpath(norm))
    except OSError:
        return True

    for candidate in (norm, resolved):
        # Paths strictly inside the effective home or per-user tempdir are
        # exempt from the broad '/private' system prefix on macOS.
        in_allowed_root = any(
            r != "/" and _is_same_or_descendant(candidate, r)
            for r in (*home_roots, *temp_roots)
        )
        if in_allowed_root:
            continue
        for prefix in PROTECTED_SYSTEM_PREFIXES:
            if _is_same_or_descendant(candidate, prefix):
                return True
    return False


def _read_exact(fd: int, length: int) -> bytes:
    """Read up to `length` bytes from fd, looping across short reads until EOF."""
    if length <= 0:
        return b""
    chunks: List[bytes] = []
    remaining = length
    while remaining > 0:
        data = os.read(fd, remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _open_readonly_nofollow(
    path: str,
    expected_size: int,
    expected_mtime_ns: Optional[int],
) -> Tuple[Optional[int], str]:
    """
    Validate via os.lstat() before opening with O_RDONLY | O_NOFOLLOW.

    Never opens symlinks, non-regular files, or cloud-only/dataless files.
    """
    try:
        pre_st = os.lstat(path)
    except PermissionError:
        return None, "permission"
    except FileNotFoundError:
        return None, "changed"
    except OSError:
        return None, "error"

    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        return None, "changed"
    if is_cloud_only_file(pre_st):
        return None, "changed"
    if pre_st.st_size != expected_size:
        return None, "changed"
    if expected_mtime_ns is not None and pre_st.st_mtime_ns != expected_mtime_ns:
        return None, "changed"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except PermissionError:
        return None, "permission"
    except FileNotFoundError:
        return None, "changed"
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "changed"
        return None, "error"

    return fd, "ok"


def _post_read_unchanged(
    fd: int,
    path: str,
    expected_size: int,
    expected_mtime_ns: int,
) -> bool:
    """Confirm via os.fstat() and os.lstat() that the file did not mutate during reading."""
    try:
        f_st = os.fstat(fd)
    except OSError:
        return False

    if f_st.st_size != expected_size or f_st.st_mtime_ns != expected_mtime_ns:
        return False

    try:
        p_st = os.lstat(path)
    except OSError:
        return False

    if (p_st.st_dev, p_st.st_ino) != (f_st.st_dev, f_st.st_ino):
        return False
    if p_st.st_size != expected_size or p_st.st_mtime_ns != expected_mtime_ns:
        return False
    return True


def _compute_partial_hash(
    path: str,
    expected_size: int,
    expected_mtime_ns: int,
) -> Tuple[Optional[str], str]:
    """
    Compute SHA-256 over the first 64 KB and (if larger than 64 KB) last 64 KB.

    Returns (digest, "ok") or (None, "changed" | "permission" | "error").
    """
    fd, status = _open_readonly_nofollow(path, expected_size, expected_mtime_ns)
    if fd is None:
        return None, status

    try:
        f_before = os.fstat(fd)
        if not stat.S_ISREG(f_before.st_mode) or is_cloud_only_file(f_before):
            return None, "changed"
        if f_before.st_size != expected_size or f_before.st_mtime_ns != expected_mtime_ns:
            return None, "changed"

        hasher = hashlib.sha256()
        first_len = min(expected_size, PARTIAL_HASH_CHUNK_BYTES)
        first_chunk = _read_exact(fd, first_len)
        if len(first_chunk) != first_len:
            return None, "changed"
        hasher.update(first_chunk)

        if expected_size > PARTIAL_HASH_CHUNK_BYTES:
            os.lseek(fd, expected_size - PARTIAL_HASH_CHUNK_BYTES, os.SEEK_SET)
            last_chunk = _read_exact(fd, PARTIAL_HASH_CHUNK_BYTES)
            if len(last_chunk) != PARTIAL_HASH_CHUNK_BYTES:
                return None, "changed"
            hasher.update(last_chunk)

        if not _post_read_unchanged(fd, path, expected_size, expected_mtime_ns):
            return None, "changed"

        return hasher.hexdigest(), "ok"
    except PermissionError:
        return None, "permission"
    except OSError:
        return None, "error"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _compute_full_hash(
    path: str,
    expected_size: int,
    expected_mtime_ns: int,
) -> Tuple[Optional[str], str]:
    """
    Stream a file in 64 KB chunks to compute its full SHA-256 digest.

    Returns (digest, "ok") or (None, "changed" | "permission" | "error").
    """
    fd, status = _open_readonly_nofollow(path, expected_size, expected_mtime_ns)
    if fd is None:
        return None, status

    try:
        f_before = os.fstat(fd)
        if not stat.S_ISREG(f_before.st_mode) or is_cloud_only_file(f_before):
            return None, "changed"
        if f_before.st_size != expected_size or f_before.st_mtime_ns != expected_mtime_ns:
            return None, "changed"

        hasher = hashlib.sha256()
        total_read = 0
        while True:
            chunk = os.read(fd, STREAM_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
            total_read += len(chunk)

        if total_read != expected_size:
            return None, "changed"

        if not _post_read_unchanged(fd, path, expected_size, expected_mtime_ns):
            return None, "changed"

        return hasher.hexdigest(), "ok"
    except PermissionError:
        return None, "permission"
    except OSError:
        return None, "error"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _verify_files_identical(path_a: str, path_b: str, expected_size: int) -> bool:
    """
    Confirm byte-for-byte identity of two files via 64 KB streaming comparison.

    Uses O_NOFOLLOW and refuses symlinks or cloud-only files.
    """
    fd_a, status_a = _open_readonly_nofollow(path_a, expected_size, None)
    if fd_a is None or status_a != "ok":
        return False

    fd_b: Optional[int] = None
    try:
        fd_b, status_b = _open_readonly_nofollow(path_b, expected_size, None)
        if fd_b is None or status_b != "ok":
            return False

        st_a = os.fstat(fd_a)
        st_b = os.fstat(fd_b)
        if (
            not stat.S_ISREG(st_a.st_mode)
            or not stat.S_ISREG(st_b.st_mode)
            or is_cloud_only_file(st_a)
            or is_cloud_only_file(st_b)
            or st_a.st_size != expected_size
            or st_b.st_size != expected_size
        ):
            return False

        total_read = 0
        while True:
            chunk_a = _read_exact(fd_a, STREAM_CHUNK_BYTES)
            chunk_b = _read_exact(fd_b, STREAM_CHUNK_BYTES)
            if chunk_a != chunk_b:
                return False
            if not chunk_a:
                break
            total_read += len(chunk_a)

        if total_read != expected_size:
            return False

        if not _post_read_unchanged(fd_a, path_a, expected_size, st_a.st_mtime_ns):
            return False
        if not _post_read_unchanged(fd_b, path_b, expected_size, st_b.st_mtime_ns):
            return False

        return True
    except OSError:
        return False
    finally:
        if fd_b is not None:
            try:
                os.close(fd_b)
            except OSError:
                pass
        try:
            os.close(fd_a)
        except OSError:
            pass


def find_duplicate_files(
    scan_dirs: Optional[Sequence[str]] = None,
    home_dir: Optional[str] = None,
    min_size_bytes: int = DEFAULT_MIN_DUPLICATE_BYTES,
    verify_bytes: bool = True,
    max_files: int = 50_000,
) -> Dict[str, Any]:
    """
    Detect exact duplicate files using a staged read-only pipeline.

    Stages:
    1. Metadata collection (os.walk followlinks=False, skip symlinks/cloud/protected/excluded,
       deduplicate hard links by (st_dev, st_ino), filter st_size >= min_size_bytes).
    2. Group by exact file size and discard unique sizes.
    3. Partial SHA-256 hash (first + last 64 KB) and discard unique partial hashes.
    4. Full streaming SHA-256 hash and group by full digest.
    5. Optional byte-for-byte verification against the group anchor.
    """
    home_logical, home_roots, temp_roots = _resolve_roots(home_dir)
    min_size = max(0, int(min_size_bytes))
    file_limit = max(0, int(max_files))

    if scan_dirs is None:
        effective_scan_dirs = [
            _normalize_path(os.path.join(home_logical, subdir))
            for subdir in _DEFAULT_SCAN_SUBDIRS
        ]
    else:
        effective_scan_dirs = [
            _normalize_path(_expand_with_home(str(d), home_logical))
            for d in scan_dirs
            if isinstance(d, str) and d.strip() and "\x00" not in d
        ]

    stats: Dict[str, int] = {
        "files_scanned": 0,
        "size_candidates": 0,
        "partial_hash_candidates": 0,
        "full_hashes_computed": 0,
        "skipped_symlinks": 0,
        "skipped_hardlinks": 0,
        "skipped_cloud_files": 0,
        "skipped_changed_files": 0,
        "skipped_permission_errors": 0,
    }

    seen_inodes: Set[Tuple[int, int]] = set()
    by_size: Dict[int, List[_FileRecord]] = {}

    def _on_walk_error(err: OSError) -> None:
        if isinstance(err, PermissionError):
            stats["skipped_permission_errors"] += 1

    # Stage 1: Metadata collection
    for root_dir in effective_scan_dirs:
        if stats["files_scanned"] >= file_limit:
            break

        try:
            root_st = os.lstat(root_dir)
        except PermissionError:
            stats["skipped_permission_errors"] += 1
            continue
        except OSError:
            continue

        if stat.S_ISLNK(root_st.st_mode):
            stats["skipped_symlinks"] += 1
            continue
        if not stat.S_ISDIR(root_st.st_mode):
            continue
        if _is_cloud_backed_dir(root_dir, home_roots):
            continue
        if _is_protected_system_dir(root_dir, home_roots, temp_roots):
            continue

        for dirpath, dirnames, filenames in os.walk(
            root_dir, topdown=True, onerror=_on_walk_error, followlinks=False
        ):
            if stats["files_scanned"] >= file_limit:
                dirnames[:] = []
                break

            kept_dirs: List[str] = []
            for dname in sorted(dirnames):
                if dname in EXCLUDED_DIR_NAMES:
                    continue
                dpath = os.path.join(dirpath, dname)
                try:
                    dst = os.lstat(dpath)
                except PermissionError:
                    stats["skipped_permission_errors"] += 1
                    continue
                except OSError:
                    continue
                if stat.S_ISLNK(dst.st_mode):
                    stats["skipped_symlinks"] += 1
                    continue
                if _is_cloud_backed_dir(dpath, home_roots):
                    continue
                if _is_protected_system_dir(dpath, home_roots, temp_roots):
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if stats["files_scanned"] >= file_limit:
                    dirnames[:] = []
                    break

                fpath = os.path.join(dirpath, fname)
                try:
                    fst = os.lstat(fpath)
                except PermissionError:
                    stats["skipped_permission_errors"] += 1
                    continue
                except OSError:
                    continue

                if stat.S_ISLNK(fst.st_mode):
                    stats["skipped_symlinks"] += 1
                    continue
                if not stat.S_ISREG(fst.st_mode):
                    continue
                if is_cloud_only_file(fst):
                    stats["skipped_cloud_files"] += 1
                    continue

                inode_key = (fst.st_dev, fst.st_ino)
                if inode_key in seen_inodes:
                    stats["skipped_hardlinks"] += 1
                    continue
                seen_inodes.add(inode_key)

                stats["files_scanned"] += 1
                if fst.st_size < min_size:
                    continue

                by_size.setdefault(fst.st_size, []).append(
                    _FileRecord(
                        path=fpath,
                        size_bytes=fst.st_size,
                        mtime_ns=fst.st_mtime_ns,
                        inode=fst.st_ino,
                    )
                )

    # Stage 2: Eliminate unique sizes
    size_buckets = [recs for recs in by_size.values() if len(recs) >= 2]
    stats["size_candidates"] = sum(len(recs) for recs in size_buckets)

    # Stage 3: Partial hash (first + last 64 KB)
    partial_buckets: List[List[_FileRecord]] = []
    for recs in size_buckets:
        by_partial: Dict[str, List[_FileRecord]] = {}
        for rec in recs:
            digest, status = _compute_partial_hash(rec.path, rec.size_bytes, rec.mtime_ns)
            if status == "ok" and digest is not None:
                by_partial.setdefault(digest, []).append(rec)
            elif status == "changed":
                stats["skipped_changed_files"] += 1
            elif status == "permission":
                stats["skipped_permission_errors"] += 1

        for bucket in by_partial.values():
            if len(bucket) >= 2:
                partial_buckets.append(bucket)

    stats["partial_hash_candidates"] = sum(len(b) for b in partial_buckets)

    # Stage 4: Full streaming SHA-256
    full_hash_groups: List[Tuple[str, List[_FileRecord]]] = []
    for bucket in partial_buckets:
        by_full: Dict[str, List[_FileRecord]] = {}
        for rec in bucket:
            digest, status = _compute_full_hash(rec.path, rec.size_bytes, rec.mtime_ns)
            if status == "ok" and digest is not None:
                stats["full_hashes_computed"] += 1
                by_full.setdefault(digest, []).append(rec)
            elif status == "changed":
                stats["skipped_changed_files"] += 1
            elif status == "permission":
                stats["skipped_permission_errors"] += 1

        for full_digest, full_recs in by_full.items():
            if len(full_recs) >= 2:
                full_hash_groups.append((full_digest, full_recs))

    # Stage 5: Optional byte-for-byte verification against group anchor
    groups: List[Dict[str, Any]] = []
    for full_digest, recs in full_hash_groups:
        ordered = sorted(recs, key=lambda r: r.path)
        if verify_bytes:
            anchor = ordered[0]
            verified = [anchor]
            for other in ordered[1:]:
                if _verify_files_identical(anchor.path, other.path, anchor.size_bytes):
                    verified.append(other)
                else:
                    stats["skipped_changed_files"] += 1
            final_recs = verified
        else:
            final_recs = ordered

        if len(final_recs) < 2:
            continue

        file_size = final_recs[0].size_bytes
        count = len(final_recs)
        wasted = file_size * (count - 1)
        groups.append({
            "sha256": full_digest,
            "file_size_bytes": file_size,
            "count": count,
            "wasted_bytes": wasted,
            "files": [
                {
                    "path": r.path,
                    "size_bytes": r.size_bytes,
                    "mtime_ns": r.mtime_ns,
                    "inode": r.inode,
                }
                for r in final_recs
            ],
        })

    groups.sort(key=lambda g: (-g["wasted_bytes"], -g["file_size_bytes"], g["sha256"]))

    return {
        "groups": groups,
        "total_groups": len(groups),
        "total_duplicate_files": sum(g["count"] for g in groups),
        "total_wasted_bytes": sum(g["wasted_bytes"] for g in groups),
        "stats": stats,
    }


def _format_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def duplicates_to_candidates(
    report: Dict[str, Any],
    home_dir: Optional[str] = None,
) -> List[CleanupCandidate]:
    """
    Convert duplicate groups into strictly review-only CleanupCandidate objects.

    No automatic deletion is ever proposed; every group is marked as a
    personal_file (safety_tier="C", recommended_action="review").
    """
    candidates: List[CleanupCandidate] = []
    groups = report.get("groups", []) if isinstance(report, dict) else []

    for idx, group in enumerate(groups, start=1):
        files = group.get("files", [])
        if not files:
            continue

        paths = [f["path"] for f in files if isinstance(f, dict) and f.get("path")]
        if not paths:
            continue

        sha256 = str(group.get("sha256", ""))
        file_size = int(group.get("file_size_bytes", 0))
        count = int(group.get("count", len(paths)))
        wasted_bytes = int(group.get("wasted_bytes", file_size * max(0, count - 1)))
        total_size = file_size * count

        is_protected = False
        protection_reasons: List[str] = []
        for p in paths:
            path_protected, reason = check_path_protection(p, home_dir=home_dir)
            if path_protected:
                is_protected = True
                protection_reasons.append(
                    f"{p}: {reason}" if reason else f"Protected path: {p}"
                )

        short_hash = sha256[:12] if sha256 else f"group{idx}"
        evidence = [
            (
                f"{count} identical files ({_format_bytes(file_size)} each, "
                f"{_format_bytes(wasted_bytes)} potentially reclaimable, "
                f"sha256={short_hash})."
            ),
            _REVIEW_ONLY_EVIDENCE_NOTE,
        ]
        for copy_idx, path in enumerate(paths, start=1):
            evidence.append(f"Duplicate copy {copy_idx}: {path}")

        candidate = CleanupCandidate(
            id=f"duplicate_{idx}_{short_hash}",
            target=paths[0],
            target_type="file",
            category="personal_file",
            safety_tier="D" if is_protected else "C",
            source="duplicate_detector",
            size_bytes=total_size,
            estimated_reclaim_bytes=wasted_bytes,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=is_protected,
            reversible=False,
            recommended_action=None if is_protected else "review",
            disposition="blocked" if is_protected else "review",
            evidence=evidence,
        )
        for blocker in protection_reasons:
            candidate.add_blocker(blocker)
        candidates.append(candidate)

    return candidates


def format_duplicates_report(report: Dict[str, Any]) -> str:
    """Format a duplicate detection report as a concise human-readable summary."""
    groups = report.get("groups", []) if isinstance(report, dict) else []
    total_groups = int(report.get("total_groups", len(groups)))
    total_files = int(report.get("total_duplicate_files", 0))
    total_wasted = int(report.get("total_wasted_bytes", 0))
    stats = report.get("stats", {}) if isinstance(report, dict) else {}

    lines = [
        "=== Duplicate Files Report (Read-Only / Review Only) ===",
        (
            f"Groups: {total_groups} | Duplicate files: {total_files} | "
            f"Potential reclaim: {_format_bytes(total_wasted)}"
        ),
        (
            f"Scanned: {stats.get('files_scanned', 0)} | "
            f"Size matches: {stats.get('size_candidates', 0)} | "
            f"Partial matches: {stats.get('partial_hash_candidates', 0)} | "
            f"Full hashes: {stats.get('full_hashes_computed', 0)}"
        ),
        (
            f"Skipped — symlinks: {stats.get('skipped_symlinks', 0)}, "
            f"hard links: {stats.get('skipped_hardlinks', 0)}, "
            f"cloud-only: {stats.get('skipped_cloud_files', 0)}, "
            f"changed: {stats.get('skipped_changed_files', 0)}, "
            f"permission errors: {stats.get('skipped_permission_errors', 0)}"
        ),
    ]

    if not groups:
        lines.append("No duplicate file groups found.")
        return "\n".join(lines)

    lines.append("")
    for idx, group in enumerate(groups, start=1):
        sha256 = str(group.get("sha256", ""))[:12]
        size_str = _format_bytes(int(group.get("file_size_bytes", 0)))
        wasted_str = _format_bytes(int(group.get("wasted_bytes", 0)))
        count = int(group.get("count", 0))
        lines.append(
            f"[{idx}] {count} copies x {size_str} "
            f"(reclaimable: {wasted_str}, sha256={sha256})"
        )
        for item in group.get("files", []):
            lines.append(f"    - {item.get('path', '')}")

    lines.append("")
    lines.append(f"Note: {_REVIEW_ONLY_EVIDENCE_NOTE}")
    return "\n".join(lines)
