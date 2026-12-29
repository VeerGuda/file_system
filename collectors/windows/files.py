"""
collectors/windows/files.py

Read-only Windows file/storage hygiene collector producing the same normalized
snapshot schema as System_Inspector/files.py.
Strictly skips symlinks/junctions during directory walks and accepts injectable
env/home_dir/ps_runner arguments for cross-platform unit testing on macOS/Linux.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import datetime
import os
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from collectors.windows._powershell import run_powershell_json

_INSTALLER_EXTS = frozenset({".exe", ".msi", ".msix", ".appx", ".cab"})
_ARCHIVE_EXTS = frozenset({".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz"})
_ZIP_INSTALLER_TOKENS = ("install", "installer", "setup", "redist", "update", "updater")

_SAFE_CACHE_SUBDIR_NAMES = frozenset({
    "cache",
    "code cache",
    "gpucache",
    "shadercache",
    "dawncache",
    "grshadercache",
})

# Protected Tier-D or sensitive LocalAppData subtrees that must never be traversed
_PROTECTED_LOCALAPPDATA_SUBTREES = frozenset({
    "microsoft/credentials",
    "microsoft/protect",
    "microsoft/vault",
    "microsoft/crypto",
    "microsoft/windows/usrclass.dat",
    "temp",
})

_PROTECTED_TOP_DIRS = frozenset({
    "windows",
    "system32",
    "syswow64",
    "programdata",
})

_EXCLUDED_WALK_DIRS = frozenset({
    "node_modules",
    ".venv",
    "venv",
    ".git",
    "__pycache__",
})

_RECYCLE_BIN_PS_SCRIPT = (
    "$shell = New-Object -ComObject Shell.Application; "
    "$bin = $shell.NameSpace(10); "
    "if ($null -eq $bin) { "
    "[PSCustomObject]@{ available = $false; item_count = 0; size_bytes = 0 } | ConvertTo-Json -Compress "
    "} else { "
    "$items = @($bin.Items()); "
    "$total = [int64]0; "
    "foreach ($it in $items) { try { $total += [int64]$it.Size } catch {} }; "
    "[PSCustomObject]@{ available = $true; item_count = $items.Count; size_bytes = $total } | ConvertTo-Json -Compress "
    "}"
)


def _is_link_or_junction(path: str, entry: Optional[os.DirEntry] = None) -> bool:
    """Return True if path/entry is a symlink or NTFS junction."""
    try:
        if entry is not None and entry.is_symlink():
            return True
    except OSError:
        return True

    try:
        if os.path.islink(path):
            return True
    except OSError:
        return True

    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if isjunction(path):
                return True
        except OSError:
            return True

    return False


def _resolve_windows_roots(
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
) -> Dict[str, str]:
    """Resolve user profile, AppData, LocalAppData, Downloads, and Temp roots."""
    env_map = env if env is not None else os.environ

    if home_dir is not None:
        home = os.path.expanduser(str(home_dir))
    else:
        home = env_map.get("USERPROFILE") or os.path.expanduser("~")

    local_appdata = env_map.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    appdata = env_map.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    temp_dir = env_map.get("TEMP") or env_map.get("TMP") or os.path.join(local_appdata, "Temp")
    local_temp_dir = os.path.join(local_appdata, "Temp")
    downloads_dir = os.path.join(home, "Downloads")

    return {
        "home": os.path.normpath(home),
        "local_appdata": os.path.normpath(local_appdata),
        "appdata": os.path.normpath(appdata),
        "temp": os.path.normpath(temp_dir),
        "local_temp": os.path.normpath(local_temp_dir),
        "downloads": os.path.normpath(downloads_dir),
    }


def _safe_dir_size(path: str) -> int:
    """
    Calculate directory or file size in bytes strictly skipping symlinks and junctions.
    """
    if _is_link_or_junction(path):
        return 0
    try:
        if os.path.isfile(path):
            return os.stat(path, follow_symlinks=False).st_size
    except OSError:
        return 0

    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if _is_link_or_junction(entry.path, entry):
                        continue
                    try:
                        if entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        continue
        except (PermissionError, FileNotFoundError, OSError):
            continue
    return total


def _is_protected_localappdata_rel(rel_path: str) -> bool:
    norm_rel = rel_path.replace("\\", "/").strip("/").lower()
    if not norm_rel:
        return False
    for prefix in _PROTECTED_LOCALAPPDATA_SUBTREES:
        if norm_rel == prefix or norm_rel.startswith(prefix + "/"):
            return True
    first = norm_rel.split("/", 1)[0]
    if first in _PROTECTED_TOP_DIRS:
        return True
    return False


def _discover_safe_localappdata_caches(
    local_appdata: str,
    max_depth: int = 4,
) -> List[Tuple[str, str]]:
    """
    Find recognized cache subdirectories (Cache, Code Cache, GPUCache, etc.)
    under %LOCALAPPDATA% up to max_depth without touching browser profile databases
    or protected Tier-D paths.
    """
    results: List[Tuple[str, str]] = []
    if not os.path.isdir(local_appdata) or _is_link_or_junction(local_appdata):
        return results

    stack: List[Tuple[str, int]] = [(local_appdata, 0)]
    while stack:
        current, depth = stack.pop()
        if depth >= max_depth:
            continue
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if _is_link_or_junction(entry.path, entry):
                        continue
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue

                    rel = os.path.relpath(entry.path, local_appdata)
                    if _is_protected_localappdata_rel(rel):
                        continue

                    name_lower = entry.name.lower()
                    if name_lower in _SAFE_CACHE_SUBDIR_NAMES:
                        label = rel.replace("\\", "/")
                        results.append((label, os.path.normpath(entry.path)))
                        # Do not descend inside a matched cache dir
                        continue

                    if name_lower not in _EXCLUDED_WALK_DIRS:
                        stack.append((entry.path, depth + 1))
        except (PermissionError, FileNotFoundError, OSError):
            continue

    return results


def scan_user_caches(
    min_mb: float = 0.0,
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
    size_cache: Optional[Dict[str, int]] = None,
    max_workers: int = 1,
) -> Tuple[int, List[Dict[str, Any]]]:
    """
    Scans safe Windows cache/temp directories:
    %TEMP%, %LOCALAPPDATA%\\Temp, %LOCALAPPDATA%\\Microsoft\\Windows\\INetCache,
    and recognized app cache subdirs under %LOCALAPPDATA%.
    """
    _ = max_workers
    roots = _resolve_windows_roots(env=env, home_dir=home_dir)
    min_bytes = max(0, int(round(min_mb * (1024 ** 2))))

    candidates: List[Tuple[str, str]] = [
        ("Windows User Temp", roots["temp"]),
        ("LocalAppData Temp", roots["local_temp"]),
        (
            "Windows INetCache",
            os.path.normpath(
                os.path.join(roots["local_appdata"], "Microsoft", "Windows", "INetCache")
            ),
        ),
    ]
    candidates.extend(_discover_safe_localappdata_caches(roots["local_appdata"]))

    seen_paths: Set[str] = set()
    cache_entries: List[Dict[str, Any]] = []
    total_bytes = 0

    for label, path in candidates:
        norm_p = os.path.normpath(path)
        key = norm_p.lower()
        if key in seen_paths:
            continue
        seen_paths.add(key)

        if not os.path.isdir(norm_p) or _is_link_or_junction(norm_p):
            continue

        if size_cache is not None and norm_p in size_cache:
            sz_bytes = size_cache[norm_p]
        else:
            sz_bytes = _safe_dir_size(norm_p)
            if size_cache is not None:
                size_cache[norm_p] = sz_bytes

        total_bytes += sz_bytes
        if sz_bytes > 0 and sz_bytes >= min_bytes:
            cache_entries.append({
                "name": label,
                "path": norm_p,
                "size_mb": round(sz_bytes / (1024 ** 2), 2),
                "size_bytes": sz_bytes,
            })

    return total_bytes, sorted(cache_entries, key=lambda x: x["size_bytes"], reverse=True)


def _is_zip_installer(filename: str) -> bool:
    stem, ext = os.path.splitext(filename)
    if ext.lower() != ".zip":
        return False
    stem_lower = stem.lower()
    return any(tok in stem_lower for tok in _ZIP_INSTALLER_TOKENS)


def scan_downloads_junk(
    days_old_threshold: int = 30,
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
    now: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """
    Scans %USERPROFILE%\\Downloads for Windows installers (.exe, .msi, .msix,
    .appx, .cab, installer .zip files), archives, and old stale files.
    """
    roots = _resolve_windows_roots(env=env, home_dir=home_dir)
    downloads_dir = roots["downloads"]

    installers: List[Dict[str, Any]] = []
    archives: List[Dict[str, Any]] = []
    old_files: List[Dict[str, Any]] = []
    total_bytes = 0

    if not os.path.isdir(downloads_dir) or _is_link_or_junction(downloads_dir):
        return {
            "total_bytes": 0,
            "total_size_mb": 0.0,
            "installers": [],
            "archives": [],
            "old_files": [],
        }

    ref_now = now if now is not None else datetime.datetime.now()

    try:
        with os.scandir(downloads_dir) as it:
            for entry in it:
                if entry.name.startswith("."):
                    continue
                if _is_link_or_junction(entry.path, entry):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue

                sz_bytes = st.st_size
                sz_mb = sz_bytes / (1024 ** 2)
                total_bytes += sz_bytes

                mtime = datetime.datetime.fromtimestamp(st.st_mtime)
                days_old = max(0, (ref_now - mtime).days)

                file_info = {
                    "name": entry.name,
                    "path": os.path.normpath(entry.path),
                    "size_mb": round(sz_mb, 2),
                    "size_bytes": sz_bytes,
                    "days_old": days_old,
                    "modified": mtime.strftime("%Y-%m-%d"),
                }

                _, ext = os.path.splitext(entry.name)
                ext_lower = ext.lower()

                if ext_lower in _INSTALLER_EXTS or _is_zip_installer(entry.name):
                    installers.append(file_info)
                elif ext_lower in _ARCHIVE_EXTS:
                    archives.append(file_info)

                if days_old >= days_old_threshold and sz_mb >= 1.0:
                    old_files.append(file_info)
    except (PermissionError, FileNotFoundError, OSError):
        pass

    return {
        "total_bytes": total_bytes,
        "total_size_mb": round(total_bytes / (1024 ** 2), 2),
        "installers": sorted(installers, key=lambda x: x["size_bytes"], reverse=True),
        "archives": sorted(archives, key=lambda x: x["size_bytes"], reverse=True),
        "old_files": sorted(old_files, key=lambda x: x["size_bytes"], reverse=True),
    }


def scan_developer_caches(
    min_mb: float = 0.0,
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
    size_cache: Optional[Dict[str, int]] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """
    Scans known Windows developer tooling cache directories (pip, uv, npm,
    Gradle, Maven, Cargo).
    """
    roots = _resolve_windows_roots(env=env, home_dir=home_dir)
    home = roots["home"]
    local_appdata = roots["local_appdata"]
    appdata = roots["appdata"]
    min_bytes = max(0, int(round(min_mb * (1024 ** 2))))

    dev_targets: List[Tuple[str, str]] = [
        ("pip Cache", os.path.join(local_appdata, "pip", "Cache")),
        ("uv Cache", os.path.join(local_appdata, "uv", "cache")),
        ("npm Cache (Roaming)", os.path.join(appdata, "npm-cache")),
        ("npm Cache (Local)", os.path.join(local_appdata, "npm-cache")),
        ("Gradle Cache", os.path.join(home, ".gradle", "caches")),
        ("Maven Repository Cache", os.path.join(home, ".m2", "repository")),
        ("Cargo Registry Cache", os.path.join(home, ".cargo", "registry", "cache")),
    ]

    dev_caches: List[Dict[str, Any]] = []
    total_bytes = 0
    seen_paths: Set[str] = set()

    for name, raw_path in dev_targets:
        norm_p = os.path.normpath(raw_path)
        if norm_p.lower() in seen_paths:
            continue
        seen_paths.add(norm_p.lower())

        if not os.path.isdir(norm_p) or _is_link_or_junction(norm_p):
            continue

        if size_cache is not None and norm_p in size_cache:
            sz = size_cache[norm_p]
        else:
            sz = _safe_dir_size(norm_p)
            if size_cache is not None:
                size_cache[norm_p] = sz

        if sz > 0 and sz >= min_bytes:
            total_bytes += sz
            dev_caches.append({
                "name": name,
                "path": norm_p,
                "size_mb": round(sz / (1024 ** 2), 2),
                "size_bytes": sz,
            })

    return total_bytes, sorted(dev_caches, key=lambda x: x["size_bytes"], reverse=True)


def scan_system_logs(
    min_mb: float = 0.0,
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """
    Scans %LOCALAPPDATA%\\CrashDumps and .log files inside %TEMP% (read-only).
    """
    roots = _resolve_windows_roots(env=env, home_dir=home_dir)
    crash_dumps_dir = os.path.normpath(os.path.join(roots["local_appdata"], "CrashDumps"))
    temp_dir = roots["temp"]
    min_bytes = max(0, int(round(min_mb * (1024 ** 2))))

    total_bytes = 0
    log_entries: List[Dict[str, Any]] = []
    seen_paths: Set[str] = set()

    if os.path.isdir(crash_dumps_dir) and not _is_link_or_junction(crash_dumps_dir):
        try:
            with os.scandir(crash_dumps_dir) as it:
                for entry in it:
                    if _is_link_or_junction(entry.path, entry):
                        continue
                    norm_p = os.path.normpath(entry.path)
                    if norm_p.lower() in seen_paths:
                        continue
                    seen_paths.add(norm_p.lower())

                    sz = _safe_dir_size(norm_p)
                    total_bytes += sz
                    if sz > 0 and sz >= min_bytes:
                        log_entries.append({
                            "name": entry.name,
                            "path": norm_p,
                            "size_mb": round(sz / (1024 ** 2), 2),
                            "size_bytes": sz,
                        })
        except (PermissionError, FileNotFoundError, OSError):
            pass

    if os.path.isdir(temp_dir) and not _is_link_or_junction(temp_dir):
        try:
            with os.scandir(temp_dir) as it:
                for entry in it:
                    if _is_link_or_junction(entry.path, entry):
                        continue
                    if not entry.name.lower().endswith(".log"):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        sz = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue

                    norm_p = os.path.normpath(entry.path)
                    if norm_p.lower() in seen_paths:
                        continue
                    seen_paths.add(norm_p.lower())

                    total_bytes += sz
                    if sz > 0 and sz >= min_bytes:
                        log_entries.append({
                            "name": entry.name,
                            "path": norm_p,
                            "size_mb": round(sz / (1024 ** 2), 2),
                            "size_bytes": sz,
                        })
        except (PermissionError, FileNotFoundError, OSError):
            pass

    return total_bytes, sorted(log_entries, key=lambda x: x["size_bytes"], reverse=True)


def parse_recycle_bin_payload(payload: Any) -> Dict[str, Any]:
    """Normalize PowerShell Recycle Bin COM query JSON payload."""
    default = {
        "available": False,
        "item_count": 0,
        "size_bytes": 0,
        "size_mb": 0.0,
    }
    if not isinstance(payload, dict):
        return default

    available = bool(payload.get("available", False))
    try:
        item_count = max(0, int(payload.get("item_count", 0) or 0))
    except (ValueError, TypeError):
        item_count = 0

    try:
        size_bytes = max(0, int(payload.get("size_bytes", 0) or 0))
    except (ValueError, TypeError):
        size_bytes = 0

    if not available:
        return default

    return {
        "available": True,
        "item_count": item_count,
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 ** 2), 2),
    }


def scan_trash(
    ps_runner: Optional[Callable[[str, float], Any]] = None,
) -> Dict[str, Any]:
    """
    Query Windows Recycle Bin metadata (item count and total size) via read-only
    PowerShell Shell.Application COM query (namespace 10).
    Returns available=False / 0 gracefully when unavailable or on non-Windows.
    """
    if ps_runner is None:
        if sys.platform != "win32":
            return parse_recycle_bin_payload(None)
        payload = run_powershell_json(_RECYCLE_BIN_PS_SCRIPT, timeout=8.0)
    else:
        payload = ps_runner(_RECYCLE_BIN_PS_SCRIPT, 8.0)

    return parse_recycle_bin_payload(payload)


def scan_large_files(
    min_mb: float = 100.0,
    scan_dirs: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
    now: Optional[datetime.datetime] = None,
) -> List[Dict[str, Any]]:
    """
    Scans %USERPROFILE%\\Downloads and %TEMP% for large files >= min_mb.
    Never scans Documents, Desktop, or Pictures as cleanup targets.
    Strictly skips symlinks and junctions.
    """
    roots = _resolve_windows_roots(env=env, home_dir=home_dir)
    home = roots["home"]

    if scan_dirs is None:
        targets = [roots["downloads"], roots["temp"]]
    else:
        targets = [os.path.normpath(d) for d in scan_dirs]

    min_bytes = max(1, int(round(min_mb * (1024 ** 2))))
    ref_now = now if now is not None else datetime.datetime.now()

    large_files: List[Dict[str, Any]] = []
    seen_roots: Set[str] = set()
    seen_files: Set[str] = set()

    for folder in targets:
        norm_folder = os.path.normpath(folder)
        if norm_folder.lower() in seen_roots:
            continue
        seen_roots.add(norm_folder.lower())

        if not os.path.isdir(norm_folder) or _is_link_or_junction(norm_folder):
            continue

        stack = [norm_folder]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if entry.name.startswith("."):
                            continue
                        if _is_link_or_junction(entry.path, entry):
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if entry.name.lower() not in _EXCLUDED_WALK_DIRS:
                                    stack.append(entry.path)
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue

                        sz_bytes = st.st_size
                        if sz_bytes < min_bytes:
                            continue

                        norm_fp = os.path.normpath(entry.path)
                        if norm_fp.lower() in seen_files:
                            continue
                        seen_files.add(norm_fp.lower())

                        mtime = datetime.datetime.fromtimestamp(st.st_mtime)
                        days_old = max(0, (ref_now - mtime).days)
                        try:
                            rel_path = os.path.relpath(norm_fp, home)
                            location = (
                                norm_fp
                                if rel_path.startswith("..")
                                else f"~/{rel_path.replace(os.sep, '/')}"
                            )
                        except ValueError:
                            location = norm_fp

                        large_files.append({
                            "name": entry.name,
                            "path": norm_fp,
                            "location": location,
                            "size_mb": round(sz_bytes / (1024 ** 2), 2),
                            "size_bytes": sz_bytes,
                            "days_old": days_old,
                            "modified": mtime.strftime("%Y-%m-%d"),
                        })
            except (PermissionError, FileNotFoundError, OSError):
                continue

    return sorted(large_files, key=lambda x: x["size_bytes"], reverse=True)


def get_file_cleanup_snapshot(
    max_workers: int = 1,
    mode: str = "deep",
    size_cache: Optional[Dict[str, int]] = None,
    env: Optional[Mapping[str, str]] = None,
    home_dir: Optional[str] = None,
    ps_runner: Optional[Callable[[str, float], Any]] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Collects a normalized Windows storage hygiene snapshot matching the schema
    of System_Inspector/files.py.
    """
    _ = (mode, kwargs)
    shared_sizes = size_cache if size_cache is not None else {}

    def _run_caches_then_dev():
        c_bytes, c_entries = scan_user_caches(
            env=env, home_dir=home_dir, size_cache=shared_sizes, max_workers=1
        )
        d_bytes, d_entries = scan_developer_caches(
            env=env, home_dir=home_dir, size_cache=shared_sizes
        )
        return c_bytes, c_entries, d_bytes, d_entries

    if max_workers and max_workers > 1:
        with ThreadPoolExecutor(max_workers=min(max_workers, 5)) as pool:
            f_caches = pool.submit(_run_caches_then_dev)
            f_downloads = pool.submit(scan_downloads_junk, env=env, home_dir=home_dir)
            f_logs = pool.submit(scan_system_logs, env=env, home_dir=home_dir)
            f_trash = pool.submit(scan_trash, ps_runner=ps_runner)
            f_large = pool.submit(scan_large_files, env=env, home_dir=home_dir)

            cache_bytes, cache_entries, dev_bytes, dev_entries = f_caches.result()
            downloads_data = f_downloads.result()
            log_bytes, log_entries = f_logs.result()
            trash_data = f_trash.result()
            large_files = f_large.result()
    else:
        cache_bytes, cache_entries, dev_bytes, dev_entries = _run_caches_then_dev()
        downloads_data = scan_downloads_junk(env=env, home_dir=home_dir)
        log_bytes, log_entries = scan_system_logs(env=env, home_dir=home_dir)
        trash_data = scan_trash(ps_runner=ps_runner)
        large_files = scan_large_files(env=env, home_dir=home_dir)

    trash_bytes = int(trash_data.get("size_bytes", 0) or 0)
    installer_bytes = sum(i["size_bytes"] for i in downloads_data["installers"])
    safe_cleanable_bytes = trash_bytes + installer_bytes + dev_bytes + log_bytes

    return {
        "summary": {
            "safe_cleanable_mb": round(safe_cleanable_bytes / (1024 ** 2), 2),
            "safe_cleanable_gb": round(safe_cleanable_bytes / (1024 ** 3), 2),
            "total_caches_mb": round(cache_bytes / (1024 ** 2), 2),
            "total_caches_gb": round(cache_bytes / (1024 ** 3), 2),
            "trash_mb": round(trash_bytes / (1024 ** 2), 2),
            "downloads_mb": downloads_data["total_size_mb"],
            "dev_caches_mb": round(dev_bytes / (1024 ** 2), 2),
            "logs_mb": round(log_bytes / (1024 ** 2), 2),
            "large_files_count": len(large_files),
            "large_files_total_mb": round(sum(f["size_mb"] for f in large_files), 2),
        },
        "caches": cache_entries,
        "downloads": downloads_data,
        "developer_caches": dev_entries,
        "logs": log_entries,
        "trash": trash_data,
        "large_files": large_files,
    }
