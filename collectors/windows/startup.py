"""
collectors/windows/startup.py

Strictly read-only Windows startup collector covering Registry Run/RunOnce keys,
Startup folders, and enabled logon/boot Scheduled Tasks. Imports cleanly on
macOS/Linux and Windows.
"""

from __future__ import annotations

import os
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

from collectors.windows._powershell import ensure_list, run_powershell_json

_ENV_VAR_RE = re.compile(r"%([^%]+)%")
_UNQUOTED_EXE_RE = re.compile(
    r"^(.*?\.(?:exe|bat|cmd|com|vbs|ps1|msc|lnk|scr|msi))(?:\s|$)",
    re.IGNORECASE,
)

# (hive_name, subkey, item_type, source)
REGISTRY_RUN_KEYS: Tuple[Tuple[str, str, str, str], ...] = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "user_run", "registry_run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "user_run_once", "registry_run_once"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "machine_run", "registry_run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "machine_run_once", "registry_run_once"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "machine_run", "registry_run"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "machine_run_once", "registry_run_once"),
)

_PS_SCHEDULED_TASKS = (
    "@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { "
    "  $_.State -ne 'Disabled' -and "
    "  $_.TaskPath -notlike '\\Microsoft\\*' -and "
    "  ($_.Triggers | Where-Object { "
    "    $_.CimClass.CimClassName -in @('MSFT_TaskLogonTrigger','MSFT_TaskBootTrigger') "
    "  }) "
    "} | ForEach-Object { "
    "  $act = $_.Actions | Select-Object -First 1; "
    "  [PSCustomObject]@{ "
    "    TaskName = $_.TaskName; "
    "    TaskPath = $_.TaskPath; "
    "    State = [string]$_.State; "
    "    Execute = if ($act) { $act.Execute } else { $null }; "
    "    Arguments = if ($act) { $act.Arguments } else { $null } "
    "  } "
    "}) | ConvertTo-Json -Depth 3 -Compress"
)


def _expand_windows_env_vars(
    text: str,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Expand %VAR% placeholders case-insensitively without executing anything."""
    source_env = env if env is not None else os.environ
    ci_map = {k.upper(): v for k, v in source_env.items()}

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1).upper()
        return ci_map.get(key, match.group(0))

    expanded = _ENV_VAR_RE.sub(_replace, text)
    if expanded.lower().startswith("\\systemroot\\"):
        sys_root = ci_map.get("SYSTEMROOT") or ci_map.get("WINDIR") or r"C:\Windows"
        expanded = sys_root.rstrip("\\/") + expanded[len("\\SystemRoot"):]
    return expanded


def _extract_command_executable(
    command: Optional[str],
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """
    Safely extract the target executable path from a Windows command line string
    without invoking any shell or executing the target.
    """
    if not command or not isinstance(command, str):
        return None
    if "\x00" in command:
        return None

    text = command.strip()
    if not text:
        return None

    candidate: Optional[str] = None

    if text[0] in ('"', "'"):
        quote = text[0]
        end_idx = text.find(quote, 1)
        if end_idx > 1:
            candidate = text[1:end_idx].strip()
        else:
            candidate = text[1:].strip()
    else:
        m_exe = _UNQUOTED_EXE_RE.match(text)
        if m_exe:
            candidate = m_exe.group(1).strip()
        else:
            candidate = text.split()[0].strip()

    if not candidate:
        return None

    expanded = _expand_windows_env_vars(candidate, env=env).strip()
    if not expanded or "\x00" in expanded:
        return None
    return expanded


def _safe_path_exists(
    path: Optional[str],
    path_exists: Optional[Callable[[str], bool]] = None,
) -> bool:
    if not path or "\x00" in path:
        return False
    checker = path_exists if path_exists is not None else os.path.exists
    try:
        return bool(checker(path))
    except OSError:
        return False


def _make_startup_item(
    *,
    label: str,
    source: str,
    item_type: str,
    location: str,
    command: str,
    executable: Optional[str],
    binary_exists: bool,
    run_at_load: bool = True,
    disabled: bool = False,
) -> Dict[str, Any]:
    return {
        "label": label,
        "source": source,
        "type": item_type,
        "location": location,
        "plist_path": location,
        "filename": label,
        "command": command,
        "executable": executable,
        "binary_exists": binary_exists,
        "run_at_load": run_at_load,
        "keep_alive": False,
        "disabled": disabled,
        "developer": "Unknown",
        "pid": None,
        "status_code": None,
        "cpu": 0.0,
        "mem": 0.0,
        "is_running": False,
    }


def _read_winreg_values(hive_name: str, subkey: str) -> List[Tuple[str, str]]:
    """Read string values from a Windows Registry key in read-only mode."""
    if winreg is None:
        return []

    hive_map = {
        "HKCU": getattr(winreg, "HKEY_CURRENT_USER", None),
        "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", None),
    }
    hive = hive_map.get(hive_name)
    if hive is None:
        return []

    entries: List[Tuple[str, str]] = []
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, value, _val_type = winreg.EnumValue(key, idx)
                except OSError:
                    break
                idx += 1
                if isinstance(value, str) and value.strip():
                    entries.append((str(name), value))
    except OSError:
        return []
    return entries


def _collect_registry_startup_items(
    registry_reader: Optional[Callable[[str, str], Sequence[Tuple[str, str]]]] = None,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    reader = registry_reader if registry_reader is not None else _read_winreg_values
    items: List[Dict[str, Any]] = []

    for hive_name, subkey, item_type, source in REGISTRY_RUN_KEYS:
        try:
            values = reader(hive_name, subkey)
        except Exception:
            continue
        location = f"{hive_name}\\{subkey}"
        for name, raw_cmd in values:
            cmd = str(raw_cmd).strip()
            if not cmd:
                continue
            exec_path = _extract_command_executable(cmd, env=env)
            items.append(
                _make_startup_item(
                    label=str(name),
                    source=source,
                    item_type=item_type,
                    location=location,
                    command=cmd,
                    executable=exec_path,
                    binary_exists=_safe_path_exists(exec_path, path_exists=path_exists),
                    run_at_load=True,
                    disabled=False,
                )
            )
    return items


def _default_startup_dirs(
    env: Optional[Mapping[str, str]] = None,
) -> List[Tuple[str, str]]:
    source_env = env if env is not None else os.environ
    dirs: List[Tuple[str, str]] = []
    appdata = source_env.get("APPDATA")
    if appdata:
        dirs.append((
            "user_startup_folder",
            os.path.join(
                appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"
            ),
        ))
    programdata = source_env.get("ProgramData") or source_env.get("PROGRAMDATA")
    if programdata:
        dirs.append((
            "common_startup_folder",
            os.path.join(
                programdata, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"
            ),
        ))
    return dirs


def _collect_startup_folder_items(
    startup_dirs: Optional[Sequence[Tuple[str, str]]] = None,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    dirs = list(startup_dirs) if startup_dirs is not None else _default_startup_dirs(env=env)
    items: List[Dict[str, Any]] = []

    for item_type, folder_path in dirs:
        if not folder_path or not os.path.isdir(folder_path):
            continue
        try:
            entries = sorted(os.listdir(folder_path))
        except OSError:
            continue

        for entry_name in entries:
            if entry_name.lower() == "desktop.ini":
                continue
            full_path = os.path.join(folder_path, entry_name)
            if os.path.isdir(full_path):
                continue
            items.append(
                _make_startup_item(
                    label=entry_name,
                    source="startup_folder",
                    item_type=item_type,
                    location=full_path,
                    command=full_path,
                    executable=full_path,
                    binary_exists=_safe_path_exists(full_path, path_exists=path_exists),
                    run_at_load=True,
                    disabled=False,
                )
            )
    return items


def _parse_scheduled_tasks(
    raw_tasks: Any,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Pure parser for Get-ScheduledTask JSON records."""
    items: List[Dict[str, Any]] = []

    for task in ensure_list(raw_tasks):
        if not isinstance(task, dict):
            continue
        task_name = str(task.get("TaskName") or "").strip()
        if not task_name:
            continue
        task_path = str(task.get("TaskPath") or "\\").strip() or "\\"
        if task_path.lower().startswith("\\microsoft\\"):
            continue
        state = str(task.get("State") or "").strip()
        if state.lower() == "disabled":
            continue

        execute_raw = task.get("Execute")
        args_raw = task.get("Arguments")
        execute_str = str(execute_raw).strip() if execute_raw else ""
        args_str = str(args_raw).strip() if args_raw else ""

        cmd = f"{execute_str} {args_str}".strip() if execute_str else ""
        exec_path = _extract_command_executable(execute_str or cmd, env=env)
        location = f"{task_path.rstrip(chr(92))}\\{task_name}" if task_path != "\\" else f"\\{task_name}"

        items.append(
            _make_startup_item(
                label=task_name,
                source="scheduled_task",
                item_type="scheduled_task",
                location=location,
                command=cmd or "None",
                executable=exec_path,
                binary_exists=_safe_path_exists(exec_path, path_exists=path_exists),
                run_at_load=True,
                disabled=False,
            )
        )
    return items


def _build_startup_summary(items: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_source: Dict[str, int] = {}
    auto_start = 0
    running = 0
    orphaned = 0

    for item in items:
        src = str(item.get("source") or "unknown")
        by_source[src] = by_source.get(src, 0) + 1
        if (item.get("run_at_load") or item.get("keep_alive")) and not item.get("disabled"):
            auto_start += 1
        if item.get("is_running"):
            running += 1
        if item.get("executable") and not item.get("binary_exists"):
            orphaned += 1

    return {
        "total": len(items),
        "auto_start": auto_start,
        "running": running,
        "orphaned": orphaned,
        "by_source": by_source,
    }


def get_startup_items(
    *,
    registry_reader: Optional[Callable[[str, str], Sequence[Tuple[str, str]]]] = None,
    startup_dirs: Optional[Sequence[Tuple[str, str]]] = None,
    scheduled_tasks: Any = None,
    fetch_scheduled_tasks: bool = True,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Collect normalized Windows startup items across Registry, Startup folders, and Scheduled Tasks."""
    items: List[Dict[str, Any]] = []
    items.extend(
        _collect_registry_startup_items(
            registry_reader=registry_reader,
            path_exists=path_exists,
            env=env,
        )
    )
    items.extend(
        _collect_startup_folder_items(
            startup_dirs=startup_dirs,
            path_exists=path_exists,
            env=env,
        )
    )

    if scheduled_tasks is not None:
        raw_tasks = scheduled_tasks
    elif fetch_scheduled_tasks:
        raw_tasks = run_powershell_json(_PS_SCHEDULED_TASKS, timeout=15.0)
    else:
        raw_tasks = []

    items.extend(
        _parse_scheduled_tasks(raw_tasks, path_exists=path_exists, env=env)
    )
    return items


def get_startup_snapshot(
    *,
    registry_reader: Optional[Callable[[str, str], Sequence[Tuple[str, str]]]] = None,
    startup_dirs: Optional[Sequence[Tuple[str, str]]] = None,
    scheduled_tasks: Any = None,
    fetch_scheduled_tasks: bool = True,
    path_exists: Optional[Callable[[str], bool]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Return the normalized Windows startup snapshot with summary and entries."""
    items = get_startup_items(
        registry_reader=registry_reader,
        startup_dirs=startup_dirs,
        scheduled_tasks=scheduled_tasks,
        fetch_scheduled_tasks=fetch_scheduled_tasks,
        path_exists=path_exists,
        env=env,
    )
    return {
        "summary": _build_startup_summary(items),
        "items": items,
        "startup_entries": items,
    }
