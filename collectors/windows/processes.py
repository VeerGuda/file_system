"""
collectors/windows/processes.py

Strictly read-only Windows process collector returning the normalized process
snapshot schema shared with System_Inspector/processes.py.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Iterable, List, Optional, Set

from collectors.windows._powershell import ensure_list, run_powershell_json

_PS_PROCESS_SNAPSHOT = (
    "$mem = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).TotalPhysicalMemory; "
    "$gp = @{}; "
    "Get-Process -ErrorAction SilentlyContinue | ForEach-Object { "
    "  $gp[$_.Id] = [PSCustomObject]@{ CPU = $_.CPU; WorkingSet64 = $_.WorkingSet64; ProcessName = $_.ProcessName } "
    "}; "
    "$procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { "
    "  $p = $gp[$_.ProcessId]; "
    "  [PSCustomObject]@{ "
    "    ProcessId = $_.ProcessId; "
    "    ParentProcessId = $_.ParentProcessId; "
    "    Name = $_.Name; "
    "    ExecutablePath = $_.ExecutablePath; "
    "    WorkingSet64 = if ($p -and $null -ne $p.WorkingSet64) { $p.WorkingSet64 } else { $_.WorkingSetSize }; "
    "    CPU = if ($p) { $p.CPU } else { $null } "
    "  } "
    "}); "
    "[PSCustomObject]@{ total_mem_bytes = $mem; processes = $procs } "
    "| ConvertTo-Json -Depth 4 -Compress"
)

_WINDOWS_SYSTEM_PROCESS_NAMES = frozenset({
    "system",
    "system idle process",
    "idle",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "spoolsv.exe",
})


def _win_basename(path: str) -> str:
    """Extract the filename from a Windows or POSIX path regardless of host OS."""
    if not path:
        return ""
    cleaned = path.replace("\\", "/").rstrip("/")
    return cleaned.rsplit("/", 1)[-1] if "/" in cleaned else cleaned


def _to_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _to_float(value: Any, default: float = 0.0) -> float:
    if value is None or isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return num if math.isfinite(num) else default


def get_app_name(command: str, name: Optional[str] = None) -> str:
    """Derive a clean application name from an executable path or process name."""
    base = _win_basename(command) if command else (name or "")
    if not base and name:
        base = name
    if base.lower().endswith(".exe") and len(base) > 4:
        return base[:-4]
    return base or "Unknown"


def get_app_type(command: str, name: Optional[str] = None) -> str:
    """Classify a Windows process into 'system', 'user_app', or 'other'."""
    norm = (command or "").replace("\\", "/").lower()
    base = _win_basename(command).lower() if command else (name or "").lower()

    if base in _WINDOWS_SYSTEM_PROCESS_NAMES:
        return "system"
    if "/windows/" in norm or norm.startswith("c:/windows/") or norm.startswith("\\systemroot\\"):
        return "system"
    if (
        "/program files/" in norm
        or "/program files (x86)/" in norm
        or "/appdata/local/programs/" in norm
        or "/windowsapps/" in norm
    ):
        return "user_app"
    return "other"


def top_cpu(processes: List[Dict[str, Any]], n: int = 10) -> List[Dict[str, Any]]:
    return sorted(processes, key=lambda p: p.get("cpu", 0.0), reverse=True)[:n]


def top_mem(processes: List[Dict[str, Any]], n: int = 10) -> List[Dict[str, Any]]:
    return sorted(processes, key=lambda p: p.get("mem", 0.0), reverse=True)[:n]


def group_by_application(processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregate processes by application name matching System_Inspector/processes.py."""
    apps: Dict[str, Dict[str, Any]] = {}
    for proc in processes:
        cmd = proc.get("command") or ""
        raw_name = proc.get("name")
        app_name = get_app_name(cmd, raw_name)
        key = app_name.lower()

        if key not in apps:
            apps[key] = {
                "name": app_name,
                "cpu": 0.0,
                "mem": 0.0,
                "count": 0,
                "command": cmd or (raw_name or app_name),
                "type": get_app_type(cmd, raw_name),
            }

        apps[key]["cpu"] = round(apps[key]["cpu"] + float(proc.get("cpu", 0.0)), 2)
        apps[key]["mem"] = round(apps[key]["mem"] + float(proc.get("mem", 0.0)), 2)
        apps[key]["count"] += 1

    return list(apps.values())


def _build_process_tree(processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build a cycle-safe hierarchical process tree (handles Windows PID 0 self-parent)."""
    children_map: Dict[int, List[Dict[str, Any]]] = {}
    all_pids: Set[int] = set()

    for proc in processes:
        pid = proc["pid"]
        ppid = proc["ppid"]
        all_pids.add(pid)
        if ppid != pid:
            children_map.setdefault(ppid, []).append(proc)

    def _make_node(proc: Dict[str, Any], visited: Set[int]) -> Dict[str, Any]:
        pid = proc["pid"]
        next_visited = visited | {pid}
        children = [
            _make_node(child, next_visited)
            for child in children_map.get(pid, [])
            if child["pid"] not in next_visited
        ]
        return {
            "pid": pid,
            "name": _win_basename(proc.get("command") or "") or proc.get("name") or str(pid),
            "cpu": proc["cpu"],
            "mem": proc["mem"],
            "children": children,
        }

    roots = [
        proc
        for proc in processes
        if proc["ppid"] not in all_pids or proc["ppid"] == proc["pid"]
    ]
    return [_make_node(root, set()) for root in roots]


def _normalize_process_records(
    records: Iterable[Any],
    total_mem_bytes: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Normalize raw Win32_Process + Get-Process records into process dicts."""
    total_mem = _to_int(total_mem_bytes, 0)
    processes: List[Dict[str, Any]] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        pid_raw = rec.get("ProcessId", rec.get("pid"))
        if pid_raw is None:
            continue
        pid = _to_int(pid_raw, -1)
        if pid < 0:
            continue

        ppid = _to_int(rec.get("ParentProcessId", rec.get("ppid")), 0)
        name = str(rec.get("Name") or rec.get("name") or rec.get("ProcessName") or "").strip()
        exec_path = rec.get("ExecutablePath") or rec.get("executable_path") or rec.get("command")
        command = str(exec_path).strip() if exec_path else name

        ws_raw = rec.get("WorkingSet64")
        if ws_raw is None:
            ws_raw = rec.get("WorkingSetSize", rec.get("working_set_bytes", 0))
        working_set_bytes = max(0, _to_int(ws_raw, 0))

        cpu_val = max(0.0, round(_to_float(rec.get("CPU", rec.get("cpu")), 0.0), 2))
        if total_mem > 0:
            mem_pct = round(min(100.0, (working_set_bytes / float(total_mem)) * 100.0), 2)
        else:
            mem_pct = round(max(0.0, _to_float(rec.get("mem"), 0.0)), 2)

        processes.append({
            "pid": pid,
            "ppid": ppid,
            "name": name or _win_basename(command),
            "cpu": cpu_val,
            "mem": mem_pct,
            "working_set_bytes": working_set_bytes,
            "command": command,
        })

    return processes


def _build_process_snapshot_from_records(
    records: Any,
    total_mem_bytes: Optional[int] = None,
    top_n: int = 10,
) -> Dict[str, Any]:
    """
    Pure parser helper that converts raw process records + total memory bytes
    into the normalized process snapshot dictionary.
    """
    processes = _normalize_process_records(ensure_list(records), total_mem_bytes)
    applications = group_by_application(processes)
    process_tree = _build_process_tree(processes)

    return {
        "total_processes": len(processes),
        "processes": processes,
        "top_cpu": top_cpu(processes, top_n),
        "top_memory": top_mem(processes, top_n),
        "applications": applications,
        "process_tree": process_tree,
    }


def get_process_snapshot(top_n: int = 10) -> Dict[str, Any]:
    """Collect a read-only Windows process snapshot matching System_Inspector/processes.py."""
    raw = run_powershell_json(_PS_PROCESS_SNAPSHOT, timeout=15.0)
    if not isinstance(raw, dict):
        return _build_process_snapshot_from_records([], total_mem_bytes=0, top_n=top_n)
    return _build_process_snapshot_from_records(
        raw.get("processes"),
        total_mem_bytes=raw.get("total_mem_bytes"),
        top_n=top_n,
    )


def get_processes() -> List[Dict[str, Any]]:
    """Return the normalized flat list of running Windows processes."""
    return get_process_snapshot()["processes"]
