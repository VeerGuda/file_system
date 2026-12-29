"""
collectors/windows/services.py

Strictly read-only Windows service collector querying Win32_Service via
PowerShell CIM. Summarizes running, auto-start, and non-Windows-system
auto-start services with executable existence checks.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional

from collectors.windows._powershell import ensure_list, run_powershell_json
from collectors.windows.startup import (
    _extract_command_executable,
    _safe_path_exists,
)

_PS_WINDOWS_SERVICES = (
    "@(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue "
    "| Select-Object Name, DisplayName, State, StartMode, PathName, StartName) "
    "| ConvertTo-Json -Depth 3 -Compress"
)

_WINDOWS_SYSTEM_DIR_PREFIXES = (
    "c:/windows/",
    "/windows/",
    "system32/",
    "syswow64/",
)


def _is_windows_system_service(executable: Optional[str]) -> bool:
    """
    Return True if the extracted service executable resides under the Windows
    system directory (e.g. C:\\Windows\\System32\\...).
    """
    if not executable:
        return False
    norm = executable.replace("\\", "/").strip().lower()
    if norm.startswith(_WINDOWS_SYSTEM_DIR_PREFIXES):
        return True
    # Handle non-C: system drives such as D:\Windows\System32\...
    if len(norm) >= 11 and norm[1:11] == ":/windows/":
        return True
    return False


def _parse_windows_services(
    raw_services: Any,
    *,
    available: bool = True,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Pure parser for Win32_Service CIM records."""
    if not available:
        return {
            "available": False,
            "total_services": 0,
            "running_services": 0,
            "auto_start_services": 0,
            "non_windows_auto_start_count": 0,
            "non_windows_auto_start_services": [],
            "orphaned_auto_start_services": [],
            "services": [],
        }

    services: List[Dict[str, Any]] = []
    running_count = 0
    auto_start_count = 0
    non_win_auto: List[Dict[str, Any]] = []
    orphaned_auto: List[Dict[str, Any]] = []

    for rec in ensure_list(raw_services):
        if not isinstance(rec, dict):
            continue
        name = str(rec.get("Name") or "").strip()
        if not name:
            continue
        display_name = str(rec.get("DisplayName") or name).strip()
        state = str(rec.get("State") or "").strip() or None
        start_mode = str(rec.get("StartMode") or "").strip() or None
        path_name = str(rec.get("PathName") or "").strip() or None
        start_name = str(rec.get("StartName") or "").strip() or None

        executable = _extract_command_executable(path_name, env=env)
        is_windows_system = _is_windows_system_service(executable)
        is_running = (state or "").lower() == "running"
        is_auto_start = (start_mode or "").lower() in ("auto", "automatic")

        if is_running:
            running_count += 1
        if is_auto_start:
            auto_start_count += 1

        binary_exists: Optional[bool] = None
        if is_auto_start and not is_windows_system:
            binary_exists = _safe_path_exists(executable, path_exists=path_exists)

        entry: Dict[str, Any] = {
            "name": name,
            "display_name": display_name,
            "state": state,
            "start_mode": start_mode,
            "path_name": path_name,
            "start_name": start_name,
            "executable": executable,
            "is_windows_system": is_windows_system,
            "binary_exists": binary_exists,
        }
        services.append(entry)

        if is_auto_start and not is_windows_system:
            non_win_auto.append(entry)
            if executable and binary_exists is False:
                orphaned_auto.append(entry)

    return {
        "available": True,
        "total_services": len(services),
        "running_services": running_count,
        "auto_start_services": auto_start_count,
        "non_windows_auto_start_count": len(non_win_auto),
        "non_windows_auto_start_services": non_win_auto,
        "orphaned_auto_start_services": orphaned_auto,
        "services": services,
    }


def get_windows_services(
    *,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Query Win32_Service in read-only mode and return a structured summary."""
    raw = run_powershell_json(_PS_WINDOWS_SERVICES, timeout=15.0)
    if raw is None:
        return _parse_windows_services(
            [], available=False, path_exists=path_exists, env=env
        )
    return _parse_windows_services(
        raw, available=True, path_exists=path_exists, env=env
    )
