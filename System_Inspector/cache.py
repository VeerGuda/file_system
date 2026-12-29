"""
System_Inspector/cache.py

Selective, symlink-safe atomic metadata cache and batched directory sizing helper
for read-only system collectors.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import stat
import subprocess
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple

CACHE_VERSION = 1
_CACHE_IO_LOCK = threading.Lock()
APP_METADATA_FIELDS = (
    "name",
    "version",
    "bundle_id",
    "min_os",
    "architecture",
    "developer",
    "app_size_bytes",
)


def empty_metadata_cache() -> Dict[str, Any]:
    """Return a fresh, empty metadata cache structure."""
    return {
        "version": CACHE_VERSION,
        "apps": {},
        "signatures": {},
    }


def get_metadata_cache_path(home_dir: Optional[str] = None) -> str:
    """Return <home>/.file_cleanup/metadata_cache.json."""
    if home_dir is None:
        base_home = os.path.expanduser("~")
    else:
        base_home = os.path.abspath(os.path.expanduser(home_dir))
    return os.path.normpath(os.path.join(base_home, ".file_cleanup", "metadata_cache.json"))


def _resolve_cache_path(
    cache_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    if cache_path is not None:
        return os.path.normpath(os.path.abspath(os.path.expanduser(cache_path)))
    return get_metadata_cache_path(home_dir=home_dir)


def load_metadata_cache(
    cache_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Load the selective metadata cache if present, valid, and symlink-safe.
    Returns an empty cache dictionary on missing, symlinked, unreadable, or corrupt files.
    """
    try:
        path = _resolve_cache_path(cache_path=cache_path, home_dir=home_dir)
        parent_dir = os.path.dirname(path)

        if os.path.islink(parent_dir) or os.path.islink(path):
            return empty_metadata_cache()
        if not os.path.exists(path):
            return empty_metadata_cache()

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return empty_metadata_cache()
            with os.fdopen(fd, "r", encoding="utf-8") as fp:
                fd = -1
                data = json.load(fp)
        finally:
            if fd >= 0:
                os.close(fd)

        if not isinstance(data, dict):
            return empty_metadata_cache()
        if data.get("version") != CACHE_VERSION:
            return empty_metadata_cache()

        apps = data.get("apps")
        signatures = data.get("signatures")
        if not isinstance(apps, dict) or not isinstance(signatures, dict):
            return empty_metadata_cache()

        return {
            "version": CACHE_VERSION,
            "apps": dict(apps),
            "signatures": dict(signatures),
        }
    except (OSError, ValueError, TypeError):
        return empty_metadata_cache()


def save_metadata_cache(
    cache: Dict[str, Any],
    cache_path: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> bool:
    """
    Atomically persist the metadata cache with 0o700 directory and 0o600 file permissions.
    Serializes writes via _CACHE_IO_LOCK and read-merges existing on-disk apps/signatures
    so concurrent collectors do not clobber each other's sections.
    Refuses symlinked cache directory or cache file; returns False safely on any error.
    """
    if not isinstance(cache, dict):
        return False

    tmp_path: Optional[str] = None
    with _CACHE_IO_LOCK:
        try:
            path = _resolve_cache_path(cache_path=cache_path, home_dir=home_dir)
            parent_dir = os.path.dirname(path)

            if os.path.lexists(parent_dir):
                if os.path.islink(parent_dir) or not os.path.isdir(parent_dir):
                    return False
            else:
                os.makedirs(parent_dir, mode=0o700, exist_ok=True)
                if os.path.islink(parent_dir) or not os.path.isdir(parent_dir):
                    return False

            try:
                os.chmod(parent_dir, 0o700)
            except OSError:
                pass

            if os.path.lexists(path):
                if os.path.islink(path) or os.path.isdir(path):
                    return False

            existing = load_metadata_cache(cache_path=path)
            merged_apps = dict(existing.get("apps", {}))
            apps = cache.get("apps")
            if isinstance(apps, dict):
                merged_apps.update(apps)

            merged_signatures = dict(existing.get("signatures", {}))
            signatures = cache.get("signatures")
            if isinstance(signatures, dict):
                merged_signatures.update(signatures)

            payload = {
                "version": CACHE_VERSION,
                "apps": merged_apps,
                "signatures": merged_signatures,
            }

            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=parent_dir,
                prefix=".metadata_cache.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = tmp.name
                os.fchmod(tmp.fileno(), 0o600)
                json.dump(payload, tmp, indent=2, sort_keys=True)
                tmp.flush()
                os.fsync(tmp.fileno())

            if os.path.islink(parent_dir) or os.path.islink(path):
                if tmp_path and os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                return False

            os.replace(tmp_path, path)
            tmp_path = None
            return True
        except (OSError, ValueError, TypeError):
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            return False


def get_cached_app_metadata(
    cache: Optional[Dict[str, Any]],
    app_path: str,
    mtime_ns: Optional[int],
    plist_mtime_ns: Optional[int],
) -> Optional[Dict[str, Any]]:
    """
    Look up cached app metadata, returning None on miss or when either app mtime_ns
    or Info.plist mtime_ns has changed.
    """
    if not isinstance(cache, dict) or mtime_ns is None or not app_path:
        return None
    apps = cache.get("apps")
    if not isinstance(apps, dict):
        return None

    entry = apps.get(os.path.normpath(app_path))
    if not isinstance(entry, dict):
        return None
    if entry.get("mtime_ns") != mtime_ns or entry.get("plist_mtime_ns") != plist_mtime_ns:
        return None

    for field in APP_METADATA_FIELDS:
        if field not in entry:
            return None
        val = entry[field]
        if field == "app_size_bytes":
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                return None
        elif not isinstance(val, str):
            return None

    return {field: entry[field] for field in APP_METADATA_FIELDS}


def set_cached_app_metadata(
    cache: Dict[str, Any],
    app_path: str,
    mtime_ns: Optional[int],
    plist_mtime_ns: Optional[int],
    metadata: Dict[str, Any],
) -> None:
    """Store app metadata keyed by normalized app_path and mtime fingerprints."""
    if (
        not isinstance(cache, dict)
        or mtime_ns is None
        or not app_path
        or not isinstance(metadata, dict)
    ):
        return

    apps = cache.get("apps")
    if not isinstance(apps, dict):
        apps = {}
        cache["apps"] = apps

    entry: Dict[str, Any] = {
        "mtime_ns": mtime_ns,
        "plist_mtime_ns": plist_mtime_ns,
    }
    for field in APP_METADATA_FIELDS:
        if field in metadata:
            entry[field] = metadata[field]
    apps[os.path.normpath(app_path)] = entry


def get_cached_signature(
    cache: Optional[Dict[str, Any]],
    exec_path: str,
    mtime_ns: Optional[int],
    size: Optional[int],
) -> Optional[str]:
    """
    Look up a cached codesign developer string, returning None on miss or when
    the executable's mtime_ns or size has changed.
    """
    if not isinstance(cache, dict) or mtime_ns is None or size is None or not exec_path:
        return None
    sigs = cache.get("signatures")
    if not isinstance(sigs, dict):
        return None

    entry = sigs.get(os.path.normpath(exec_path))
    if not isinstance(entry, dict):
        return None
    if entry.get("mtime_ns") != mtime_ns or entry.get("size") != size:
        return None

    developer = entry.get("developer")
    return developer if isinstance(developer, str) else None


def set_cached_signature(
    cache: Dict[str, Any],
    exec_path: str,
    mtime_ns: Optional[int],
    size: Optional[int],
    developer: str,
) -> None:
    """Store a codesign developer string keyed by normalized exec_path and stat fingerprint."""
    if (
        not isinstance(cache, dict)
        or mtime_ns is None
        or size is None
        or not exec_path
        or not isinstance(developer, str)
    ):
        return

    sigs = cache.get("signatures")
    if not isinstance(sigs, dict):
        sigs = {}
        cache["signatures"] = sigs

    sigs[os.path.normpath(exec_path)] = {
        "mtime_ns": mtime_ns,
        "size": size,
        "developer": developer,
    }


def _single_du_depth1(parent_dir: str, timeout: float = 20.0) -> Dict[str, int]:
    """Run a single `du -k -d 1 <parent_dir>` and parse `{norm_path: bytes}`."""
    try:
        res = subprocess.run(
            ["du", "-k", "-d", "1", parent_dir],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return {}

    sizes: Dict[str, int] = {}
    if not res.stdout:
        return sizes

    for line in res.stdout.splitlines():
        if "\t" not in line:
            continue
        kb_str, raw_path = line.split("\t", 1)
        try:
            kb = int(kb_str.strip())
        except ValueError:
            continue
        if kb < 0:
            continue
        sizes[os.path.normpath(raw_path)] = kb * 1024

    return sizes


def _measure_single_dir_du(child_path: str, timeout: float) -> Tuple[str, Optional[int]]:
    """Measure one non-symlink child directory via `du -sk` with shell=False."""
    try:
        res = subprocess.run(
            ["du", "-sk", child_path],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return child_path, None

    if not res.stdout:
        return child_path, None
    first_line = res.stdout.splitlines()[0]
    parts = first_line.split("\t", 1) if "\t" in first_line else first_line.split(None, 1)
    if not parts:
        return child_path, None
    try:
        kb = int(parts[0].strip())
    except ValueError:
        return child_path, None
    if kb < 0:
        return child_path, None
    return child_path, kb * 1024


def batch_dir_sizes_du(
    parent_dir: str,
    timeout: float = 20.0,
    max_workers: int = 1,
) -> Dict[str, int]:
    """
    Measure physical disk usage of parent_dir and all direct children.
    When max_workers <= 1, uses a single `du -k -d 1` invocation.
    When max_workers > 1, fans out bounded parallel `du -sk` across immediate
    non-symlink subdirectories and measures direct files via st_blocks.
    Returns `{norm_path: bytes}`, or `{}` safely on error.
    """
    if not parent_dir or not isinstance(parent_dir, str) or not os.path.isdir(parent_dir):
        return {}

    if not max_workers or max_workers <= 1:
        return _single_du_depth1(parent_dir, timeout=timeout)

    norm_parent = os.path.normpath(parent_dir)
    child_dirs: List[str] = []
    sizes: Dict[str, int] = {}
    direct_file_bytes = 0

    try:
        with os.scandir(parent_dir) as it:
            for entry in it:
                try:
                    if entry.is_symlink():
                        continue
                    norm_child = os.path.normpath(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        child_dirs.append(norm_child)
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        blocks = getattr(st, "st_blocks", 0)
                        sz = blocks * 512 if blocks > 0 else st.st_size
                        sizes[norm_child] = sz
                        direct_file_bytes += sz
                except OSError:
                    continue
    except OSError:
        return _single_du_depth1(parent_dir, timeout=timeout)

    if len(child_dirs) <= 1:
        return _single_du_depth1(parent_dir, timeout=timeout)

    worker_count = min(int(max_workers), 4)
    total_child_bytes = 0

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [
            pool.submit(_measure_single_dir_du, child_path, timeout)
            for child_path in child_dirs
        ]
        for fut in futures:
            child_path, sz = fut.result()
            if sz is not None:
                sizes[child_path] = sz
                total_child_bytes += sz

    sizes[norm_parent] = total_child_bytes + direct_file_bytes
    return sizes
