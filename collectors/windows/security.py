"""
collectors/windows/security.py

Read-only Windows security posture, Microsoft Defender detections, and
Windows Event Log summary collectors.
Uses static read-only PowerShell queries via collectors.windows._powershell
and exposes pure parser helpers for 100% unit-testability on macOS/Linux.
"""

from __future__ import annotations

import sys
from typing import Any, Callable, Dict, List, Optional

from collectors.windows._powershell import (
    ensure_list,
    parse_wmi_datetime,
    run_powershell_json,
)

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None  # type: ignore[assignment]

_DEFENDER_STATUS_PS = (
    "try { "
    "Get-MpComputerStatus -ErrorAction Stop | "
    "Select-Object AntivirusEnabled, RealTimeProtectionEnabled, "
    "AntivirusSignatureAge, BehaviorMonitorEnabled | "
    "ConvertTo-Json -Compress "
    "} catch { '' }"
)

_FIREWALL_PROFILE_PS = (
    "try { "
    "Get-NetFirewallProfile -ErrorAction Stop | "
    "Select-Object Name, Enabled | "
    "ConvertTo-Json -Compress "
    "} catch { '' }"
)

_BITLOCKER_VOLUME_PS = (
    "try { "
    "Get-BitLockerVolume -ErrorAction Stop | "
    "Select-Object MountPoint, ProtectionStatus, VolumeStatus | "
    "ConvertTo-Json -Compress "
    "} catch { '' }"
)

_UAC_PS = (
    "try { "
    "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
    "-Name EnableLUA -ErrorAction Stop).EnableLUA | ConvertTo-Json -Compress "
    "} catch { '' }"
)

_DEFENDER_DETECTIONS_PS = (
    "try { "
    "Get-MpThreatDetection -ErrorAction Stop | "
    "Select-Object -First 50 ThreatID, ThreatName, ProcessName, Resources, "
    "InitialDetectionTime, LastThreatStatusChangeTime, ActionSuccess, "
    "CleaningActionID, CurrentThreatExecutionStatusID, DomainUser | "
    "ConvertTo-Json -Compress -Depth 3 "
    "} catch { '' }"
)

_CLEANING_ACTION_MAP: Dict[int, str] = {
    0: "unknown",
    1: "clean",
    2: "quarantine",
    3: "remove",
    6: "allow",
    8: "user_defined",
    9: "no_action",
    10: "block",
}

_EVENT_LEVEL_MAP: Dict[int, str] = {
    1: "Critical",
    2: "Error",
    3: "Warning",
    4: "Information",
}


def _to_optional_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        return None
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "on", "enabled"):
            return True
        if low in ("false", "0", "no", "off", "disabled"):
            return False
    return None


def _to_optional_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _format_timestamp(value: Any) -> Optional[str]:
    dt = parse_wmi_datetime(value)
    if dt is not None:
        return dt.isoformat()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def parse_defender_status(payload: Any) -> Dict[str, Any]:
    """
    Parse Get-MpComputerStatus JSON output into normalized Defender fields.
    Missing or unavailable fields remain None (never fabricated).
    """
    result: Dict[str, Any] = {
        "defender_enabled": None,
        "defender_realtime": None,
        "defender_behavior_monitor": None,
        "defender_signature_age_days": None,
    }
    if not isinstance(payload, dict):
        return result

    result["defender_enabled"] = _to_optional_bool(payload.get("AntivirusEnabled"))
    result["defender_realtime"] = _to_optional_bool(
        payload.get("RealTimeProtectionEnabled")
    )
    result["defender_behavior_monitor"] = _to_optional_bool(
        payload.get("BehaviorMonitorEnabled")
    )

    sig_age = _to_optional_int(payload.get("AntivirusSignatureAge"))
    if sig_age is not None and sig_age >= 0:
        result["defender_signature_age_days"] = sig_age

    return result


def parse_firewall_profiles(payload: Any) -> Optional[str]:
    """
    Parse Get-NetFirewallProfile JSON output into 'enabled', 'disabled',
    'partial', or None if unavailable.
    """
    items = [p for p in ensure_list(payload) if isinstance(p, dict)]
    if not items:
        return None

    states: List[bool] = []
    for item in items:
        state = _to_optional_bool(item.get("Enabled"))
        if state is not None:
            states.append(state)

    if not states:
        return None
    if all(states):
        return "enabled"
    if not any(states):
        return "disabled"
    return "partial"


def parse_bitlocker_volumes(payload: Any) -> Optional[str]:
    """
    Parse Get-BitLockerVolume JSON output into 'on', 'off', or None.
    Prefers the OS drive (C:) when multiple volumes are present.
    """
    items = [v for v in ensure_list(payload) if isinstance(v, dict)]
    if not items:
        return None

    # Prefer C: (system volume) if present
    target = None
    for vol in items:
        mount = str(vol.get("MountPoint") or "").strip().upper()
        if mount.startswith("C:"):
            target = vol
            break
    if target is None:
        target = items[0]

    prot = target.get("ProtectionStatus")
    if isinstance(prot, int) and not isinstance(prot, bool):
        if prot == 1:
            return "on"
        if prot == 0:
            return "off"
    elif isinstance(prot, str):
        low = prot.strip().lower()
        if low in ("on", "1", "enabled"):
            return "on"
        if low in ("off", "0", "disabled"):
            return "off"

    vol_status = str(target.get("VolumeStatus") or "").strip().lower()
    if "encrypted" in vol_status and "decrypted" not in vol_status:
        return "on"
    if "decrypted" in vol_status:
        return "off"

    return None


def parse_uac_value(value: Any) -> Optional[bool]:
    """Parse EnableLUA registry value (1 -> True, 0 -> False, else None)."""
    if isinstance(value, dict):
        value = value.get("EnableLUA")
    return _to_optional_bool(value)


def _read_uac_winreg() -> Optional[int]:
    if winreg is None:
        return None
    hklm = getattr(winreg, "HKEY_LOCAL_MACHINE", None)
    key_read = getattr(winreg, "KEY_READ", 0x20019)
    if hklm is None:
        return None
    try:
        key = winreg.OpenKey(
            hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            0,
            key_read,
        )
    except OSError:
        return None
    try:
        val, _ = winreg.QueryValueEx(key, "EnableLUA")
        return val
    except OSError:
        return None
    finally:
        winreg.CloseKey(key)


def get_windows_security_posture(
    ps_runner: Optional[Callable[[str, float], Any]] = None,
    uac_reader: Optional[Callable[[], Any]] = None,
) -> Dict[str, Any]:
    """
    Collect read-only Windows security posture:
    - Microsoft Defender (enabled, realtime, behavior monitor, signature age)
    - Windows Firewall (enabled/disabled/partial)
    - BitLocker (on/off)
    - UAC (enabled/disabled)
    Returns None for any control that is unavailable (never fabricated).
    """
    if ps_runner is None and sys.platform != "win32":
        return {
            "defender_enabled": None,
            "defender_realtime": None,
            "defender_behavior_monitor": None,
            "defender_signature_age_days": None,
            "windows_firewall": None,
            "bitlocker": None,
            "uac_enabled": parse_uac_value(uac_reader()) if uac_reader else None,
        }

    runner = ps_runner if ps_runner is not None else run_powershell_json

    defender_payload = runner(_DEFENDER_STATUS_PS, 8.0)
    firewall_payload = runner(_FIREWALL_PROFILE_PS, 8.0)
    bitlocker_payload = runner(_BITLOCKER_VOLUME_PS, 8.0)

    if uac_reader is not None:
        uac_raw = uac_reader()
    else:
        uac_raw = _read_uac_winreg()
        if uac_raw is None:
            uac_raw = runner(_UAC_PS, 5.0)

    posture = parse_defender_status(defender_payload)
    posture["windows_firewall"] = parse_firewall_profiles(firewall_payload)
    posture["bitlocker"] = parse_bitlocker_volumes(bitlocker_payload)
    posture["uac_enabled"] = parse_uac_value(uac_raw)
    return posture


def parse_defender_detections(payload: Any) -> List[Dict[str, Any]]:
    """
    Parse Get-MpThreatDetection JSON output into normalized detection records
    for investigation findings.
    """
    detections: List[Dict[str, Any]] = []
    for item in ensure_list(payload):
        if not isinstance(item, dict):
            continue

        threat_name = item.get("ThreatName")
        if not isinstance(threat_name, str) or not threat_name.strip():
            tid = item.get("ThreatID")
            threat_name = f"ThreatID:{tid}" if tid is not None else "Unknown"
        else:
            threat_name = threat_name.strip()

        process = item.get("ProcessName")
        process_str = process.strip() if isinstance(process, str) and process.strip() else None

        raw_resources = item.get("Resources")
        resources: List[str] = []
        if isinstance(raw_resources, list):
            resources = [str(r).strip() for r in raw_resources if str(r).strip()]
        elif isinstance(raw_resources, str) and raw_resources.strip():
            resources = [raw_resources.strip()]

        detection_time = _format_timestamp(
            item.get("InitialDetectionTime") or item.get("LastThreatStatusChangeTime")
        )

        action_id = _to_optional_int(item.get("CleaningActionID"))
        action_success = _to_optional_bool(item.get("ActionSuccess"))
        if action_id is not None and action_id in _CLEANING_ACTION_MAP:
            action_label = _CLEANING_ACTION_MAP[action_id]
            if action_success is False:
                action_status = f"{action_label}_failed"
            elif action_success is True:
                action_status = f"{action_label}_succeeded"
            else:
                action_status = action_label
        elif action_success is True:
            action_status = "succeeded"
        elif action_success is False:
            action_status = "failed"
        else:
            action_status = "unknown"

        detections.append({
            "threat_name": threat_name,
            "process": process_str,
            "resources": resources,
            "detection_time": detection_time,
            "action_status": action_status,
        })

    return detections


def get_defender_detections(
    ps_runner: Optional[Callable[[str, float], Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Query recent Microsoft Defender threat detections via read-only
    Get-MpThreatDetection. Surfaced as investigation findings only.
    """
    if ps_runner is None:
        if sys.platform != "win32":
            return []
        payload = run_powershell_json(_DEFENDER_DETECTIONS_PS, timeout=10.0)
    else:
        payload = ps_runner(_DEFENDER_DETECTIONS_PS, 10.0)

    return parse_defender_detections(payload)


def parse_event_log_entries(
    payload: Any,
    hours: int = 24,
    max_events: int = 20,
) -> Dict[str, Any]:
    """
    Parse Get-WinEvent JSON output into a bounded summary of System and
    Application Critical/Error events.
    """
    if payload is None:
        return {
            "hours": hours,
            "available": False,
            "total_events": 0,
            "critical_count": 0,
            "error_count": 0,
            "by_log": {"System": 0, "Application": 0},
            "events": [],
        }

    raw_items = [e for e in ensure_list(payload) if isinstance(e, dict)]
    events: List[Dict[str, Any]] = []
    critical_count = 0
    error_count = 0
    by_log: Dict[str, int] = {"System": 0, "Application": 0}

    for item in raw_items[:max_events]:
        log_name = str(item.get("LogName") or "Unknown").strip() or "Unknown"
        level_num = _to_optional_int(item.get("Level"))
        level_name = (
            str(item.get("LevelDisplayName") or "").strip()
            or _EVENT_LEVEL_MAP.get(level_num or -1, "Unknown")
        )

        if level_num == 1 or level_name.lower() == "critical":
            critical_count += 1
        elif level_num == 2 or level_name.lower() == "error":
            error_count += 1

        if log_name in by_log:
            by_log[log_name] += 1
        else:
            by_log[log_name] = 1

        msg = item.get("Message")
        if isinstance(msg, str):
            msg_clean = " ".join(msg.split())
            if len(msg_clean) > 300:
                msg_clean = msg_clean[:297] + "..."
        else:
            msg_clean = ""

        events.append({
            "log_name": log_name,
            "level": level_name,
            "event_id": _to_optional_int(item.get("Id")),
            "provider": str(item.get("ProviderName") or "Unknown").strip() or "Unknown",
            "time_created": _format_timestamp(item.get("TimeCreated")),
            "message": msg_clean,
        })

    return {
        "hours": hours,
        "available": True,
        "total_events": len(events),
        "critical_count": critical_count,
        "error_count": error_count,
        "by_log": by_log,
        "events": events,
    }


def get_windows_event_log_summary(
    hours: int = 24,
    max_events: int = 20,
    ps_runner: Optional[Callable[[str, float], Any]] = None,
) -> Dict[str, Any]:
    """
    Query Windows System and Application Critical/Error events from the last
    `hours` (clamped 1..168), capped at `max_events` (clamped 1..100).
    Strictly read-only.
    """
    clamped_hours = min(max(int(hours), 1), 168)
    clamped_max = min(max(int(max_events), 1), 100)

    script = (
        f"$start = (Get-Date).AddHours(-{clamped_hours}); "
        "try { "
        "Get-WinEvent -FilterHashtable @{ "
        "LogName = @('System', 'Application'); "
        "Level = @(1, 2); "
        "StartTime = $start "
        f"}} -MaxEvents {clamped_max} -ErrorAction Stop | "
        "Select-Object LogName, Level, LevelDisplayName, Id, ProviderName, TimeCreated, Message | "
        "ConvertTo-Json -Compress -Depth 2 "
        "} catch { '[]' }"
    )

    if ps_runner is None:
        if sys.platform != "win32":
            return parse_event_log_entries(None, hours=clamped_hours, max_events=clamped_max)
        payload = run_powershell_json(script, timeout=12.0)
    else:
        payload = ps_runner(script, 12.0)

    return parse_event_log_entries(payload, hours=clamped_hours, max_events=clamped_max)
