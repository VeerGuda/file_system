"""
collectors/windows/software.py

Read-only Windows installed software collector using the Uninstall registry keys
(HKLM 64-bit, HKLM WOW6432Node 32-bit, and HKCU).
Imports cleanly on macOS/Linux via guarded winreg import and exposes pure/injectable
helpers for cross-platform unit testing.
"""

from __future__ import annotations

import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None  # type: ignore[assignment]

UNINSTALL_REGISTRY_PATHS: Tuple[Tuple[str, str, bool], ...] = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", False),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", True),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", False),
)

_YYYYMMDD_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})$")


def _clean_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip().strip("\x00")
        return stripped if stripped else None
    text = str(value).strip().strip("\x00")
    return text if text else None


def _is_system_component(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip() == "1"
    return False


def _parse_estimated_size_mb(value: Any) -> Optional[float]:
    """Convert Windows Uninstall EstimatedSize (in KB) to MB, or None if unavailable."""
    if value is None or isinstance(value, bool):
        return None
    try:
        kb = float(value)
    except (ValueError, TypeError):
        return None
    if kb <= 0:
        return None
    return round(kb / 1024.0, 2)


def _normalize_install_date(value: Any) -> Optional[str]:
    raw = _clean_str(value)
    if not raw:
        return None
    m = _YYYYMMDD_RE.match(raw)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    return raw


def _infer_architecture(
    raw_entry: Dict[str, Any],
    values: Dict[str, Any],
    install_location: Optional[str],
) -> str:
    explicit = _clean_str(raw_entry.get("architecture") or values.get("Architecture"))
    if explicit:
        return explicit

    if raw_entry.get("is_wow64"):
        return "x86"

    loc_lower = (install_location or "").lower()
    if "program files (x86)" in loc_lower:
        return "x86"
    if "program files" in loc_lower:
        return "x64"

    hive = str(raw_entry.get("hive") or "").upper()
    if hive == "HKLM":
        return "x64"
    return "Unknown"


def _entry_richness(entry: Dict[str, Any]) -> int:
    score = 0
    if entry.get("size_mb") is not None:
        score += 2
    if entry.get("install_location"):
        score += 2
    if entry.get("uninstall_string") or entry.get("quiet_uninstall_string"):
        score += 1
    if entry.get("publisher"):
        score += 1
    if entry.get("install_date"):
        score += 1
    return score


def normalize_uninstall_entry(raw_entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Normalize a single raw registry entry into the project's software schema.
    Returns None for Windows system subcomponents or entries with empty DisplayName.
    Supports both nested (`{"subkey": ..., "values": {...}}`) and flat dicts.
    """
    if not isinstance(raw_entry, dict):
        return None

    values = raw_entry.get("values")
    if not isinstance(values, dict):
        values = raw_entry

    if _is_system_component(values.get("SystemComponent")):
        return None

    name = _clean_str(values.get("DisplayName"))
    if not name:
        return None

    version = _clean_str(values.get("DisplayVersion")) or "Unknown"
    publisher = _clean_str(values.get("Publisher"))
    developer = publisher or "Unknown"

    install_location = _clean_str(values.get("InstallLocation"))
    if install_location:
        install_location = os.path.normpath(install_location)

    size_mb = _parse_estimated_size_mb(values.get("EstimatedSize"))
    app_size_mb = size_mb if size_mb is not None else 0.0
    app_size_bytes = int(round(size_mb * (1024 ** 2))) if size_mb is not None else 0

    install_date = _normalize_install_date(values.get("InstallDate"))
    uninstall_string = _clean_str(values.get("UninstallString"))
    quiet_uninstall_string = _clean_str(values.get("QuietUninstallString"))

    subkey = _clean_str(raw_entry.get("subkey") or values.get("ProductCode"))
    bundle_id = subkey

    architecture = _infer_architecture(raw_entry, values, install_location)

    return {
        "name": name,
        "version": version,
        "publisher": publisher,
        "developer": developer,
        "install_location": install_location,
        "path": install_location or "",
        "size_mb": size_mb,
        "app_size_bytes": app_size_bytes,
        "app_size_mb": app_size_mb,
        "data_size_mb": 0.0,
        "total_size_mb": app_size_mb,
        "install_date": install_date,
        "last_modified": install_date or "Unknown",
        "last_used": "Unknown",
        "uninstall_string": uninstall_string,
        "quiet_uninstall_string": quiet_uninstall_string,
        "architecture": architecture,
        "bundle_id": bundle_id,
        "type": "user_app",
        "associated_paths": [],
    }


def parse_uninstall_entries(raw_entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Filter, normalize, and deduplicate raw Windows Uninstall registry entries
    by (name.lower(), version).
    """
    deduped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for raw in raw_entries or []:
        normalized = normalize_uninstall_entry(raw)
        if normalized is None:
            continue
        key = (normalized["name"].lower(), str(normalized["version"]).lower())
        existing = deduped.get(key)
        if existing is None or _entry_richness(normalized) > _entry_richness(existing):
            deduped[key] = normalized

    return sorted(deduped.values(), key=lambda app: app["name"].lower())


def _read_winreg_uninstall_entries() -> List[Dict[str, Any]]:
    """Read-only enumeration of Windows Uninstall registry keys via winreg."""
    if winreg is None:
        return []

    hive_map = {
        "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", None),
        "HKCU": getattr(winreg, "HKEY_CURRENT_USER", None),
    }
    key_read = getattr(winreg, "KEY_READ", 0x20019)
    wow64_64 = getattr(winreg, "KEY_WOW64_64KEY", 0)
    wow64_32 = getattr(winreg, "KEY_WOW64_32KEY", 0)

    value_names = (
        "DisplayName",
        "DisplayVersion",
        "Publisher",
        "InstallLocation",
        "EstimatedSize",
        "InstallDate",
        "UninstallString",
        "QuietUninstallString",
        "SystemComponent",
    )

    raw_entries: List[Dict[str, Any]] = []
    for hive_name, reg_path, is_wow64 in UNINSTALL_REGISTRY_PATHS:
        root_hive = hive_map.get(hive_name)
        if root_hive is None:
            continue

        access = key_read
        if hive_name == "HKLM":
            access |= wow64_32 if is_wow64 else wow64_64

        try:
            parent_key = winreg.OpenKey(root_hive, reg_path, 0, access)
        except OSError:
            continue

        try:
            idx = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(parent_key, idx)
                except OSError:
                    break
                idx += 1

                try:
                    subkey = winreg.OpenKey(parent_key, subkey_name, 0, key_read)
                except OSError:
                    continue

                values: Dict[str, Any] = {}
                try:
                    for val_name in value_names:
                        try:
                            val, _ = winreg.QueryValueEx(subkey, val_name)
                            values[val_name] = val
                        except OSError:
                            continue
                finally:
                    winreg.CloseKey(subkey)

                raw_entries.append({
                    "hive": hive_name,
                    "subkey": subkey_name,
                    "is_wow64": is_wow64,
                    "values": values,
                })
        finally:
            winreg.CloseKey(parent_key)

    return raw_entries


def get_installed_software(
    max_workers: int = 1,
    registry_reader: Optional[Callable[[], Iterable[Dict[str, Any]]]] = None,
    raw_entries: Optional[Iterable[Dict[str, Any]]] = None,
    **kwargs: Any,
) -> List[Dict[str, Any]]:
    """
    Collect installed Windows software from the Uninstall registry keys.
    Strictly read-only. Returns [] gracefully on non-Windows when no source is injected.
    """
    _ = (max_workers, kwargs)
    if raw_entries is not None:
        entries = raw_entries
    elif registry_reader is not None:
        entries = registry_reader()
    else:
        entries = _read_winreg_uninstall_entries()

    return parse_uninstall_entries(entries)
