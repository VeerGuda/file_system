"""
collectors/windows/_powershell.py

Shared read-only PowerShell and command execution helpers for Windows collectors.
All commands execute with shell=False and explicit timeouts. Never interpolate
untrusted user input into PowerShell scripts.
"""

from __future__ import annotations

import datetime
import json
import re
import subprocess
from typing import Any, List, Optional, Sequence

POWERSHELL_BASE_CMD: List[str] = [
    "powershell.exe",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
]

_DOTNET_DATE_RE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_DMTF_DATE_RE = re.compile(
    r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})\.\d+([+-]\d{3})$"
)


def ensure_list(data: Any) -> List[Any]:
    """Normalize PowerShell ConvertTo-Json single-object vs array output to a list."""
    if data is None:
        return []
    if isinstance(data, list):
        return data
    return [data]


def parse_powershell_json(raw: Optional[str]) -> Any:
    """Safely parse JSON stdout from PowerShell, returning None on empty or invalid input."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.lstrip("\ufeff").strip()
    if not cleaned:
        return None
    try:
        return json.loads(cleaned)
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def run_readonly_cmd(cmd: Sequence[str], timeout: float = 10.0) -> Optional[str]:
    """
    Run a read-only command with shell=False and a bounded timeout.
    Returns stdout text on success (returncode == 0), or None on error/timeout.
    """
    if not cmd:
        return None
    try:
        res = subprocess.run(
            list(cmd),
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError, ValueError):
        return None

    if res.returncode != 0:
        return None
    return res.stdout


def run_powershell_json(script: str, timeout: float = 10.0) -> Any:
    """
    Execute a static read-only PowerShell script that outputs JSON and parse it safely.
    Returns parsed Python data (dict/list/primitive) or None on any failure.
    """
    if not script or not isinstance(script, str):
        return None
    cmd = [*POWERSHELL_BASE_CMD, script]
    try:
        res = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError, ValueError):
        return None

    if res.returncode != 0 and not (res.stdout or "").strip():
        return None
    return parse_powershell_json(res.stdout)


def parse_wmi_datetime(value: Any) -> Optional[datetime.datetime]:
    """
    Parse a datetime value serialized by PowerShell ConvertTo-Json:
    - /Date(1700000000000)/ (epoch milliseconds, UTC)
    - ISO-8601 strings (e.g. '2026-01-01T12:00:00Z' or with offset)
    - DMTF WMI strings (e.g. '20260101120000.000000+000')
    Returns a timezone-aware UTC datetime, or None if unparseable.
    """
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(datetime.timezone.utc)
    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None

    m_dotnet = _DOTNET_DATE_RE.match(text)
    if m_dotnet:
        try:
            ms = int(m_dotnet.group(1))
            return datetime.datetime.fromtimestamp(
                ms / 1000.0, tz=datetime.timezone.utc
            )
        except (ValueError, OverflowError, OSError):
            return None

    m_dmtf = _DMTF_DATE_RE.match(text)
    if m_dmtf:
        try:
            year, month, day, hour, minute, second = (
                int(m_dmtf.group(i)) for i in range(1, 7)
            )
            offset_mins = int(m_dmtf.group(7))
            tz = datetime.timezone(datetime.timedelta(minutes=offset_mins))
            dt = datetime.datetime(year, month, day, hour, minute, second, tzinfo=tz)
            return dt.astimezone(datetime.timezone.utc)
        except (ValueError, OverflowError):
            return None

    try:
        iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.datetime.fromisoformat(iso_text)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None
