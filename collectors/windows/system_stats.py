"""
collectors/windows/system_stats.py

Strictly read-only Windows system telemetry collector returning the normalized
system snapshot schema shared with System_Inspector/system_stats.py.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import datetime
import math
import os
import platform
import shutil
from typing import Any, Dict, List, Optional, Tuple

from collectors.windows._powershell import (
    ensure_list,
    parse_wmi_datetime,
    run_powershell_json,
)

# Static read-only PowerShell scripts (never interpolate untrusted user input).
_PS_OS_AND_MEMORY = (
    "$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue "
    "| Select-Object Caption, Version, BuildNumber, TotalVisibleMemorySize, FreePhysicalMemory, LastBootUpTime; "
    "$pf = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction SilentlyContinue "
    "| Select-Object AllocatedBaseSize, CurrentUsage); "
    "$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue "
    "| Select-Object Manufacturer, Model, NumberOfLogicalProcessors; "
    "$cpu = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue "
    "| Select-Object Name, NumberOfCores, NumberOfLogicalProcessors); "
    "[PSCustomObject]@{ os = $os; pagefile = $pf; computer_system = $cs; processors = $cpu } "
    "| ConvertTo-Json -Depth 4 -Compress"
)

_PS_BATTERY = (
    "$batt = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue "
    "| Select-Object BatteryStatus, EstimatedChargeRemaining); "
    "[PSCustomObject]@{ ok = $true; batteries = $batt } "
    "| ConvertTo-Json -Depth 3 -Compress"
)

_PS_DISK_IO = (
    "(Get-Counter -Counter '\\PhysicalDisk(_Total)\\Disk Transfers/sec','\\PhysicalDisk(_Total)\\Disk Bytes/sec' "
    "-SampleInterval 1 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples "
    "| Select-Object Path, CookedValue | ConvertTo-Json -Depth 3 -Compress"
)

_UNAVAILABLE_DISK_IO: Dict[str, Any] = {
    "available": False,
    "kb_per_transfer": None,
    "tps": None,
    "mb_per_sec": None,
}

# Win32_Battery.BatteryStatus values -> (power_source, charging_state)
_BATTERY_STATUS_MAP: Dict[int, Tuple[str, str]] = {
    1: ("Battery Power", "discharging"),
    2: ("AC Power", "ac attached"),
    3: ("AC Power", "charged"),
    4: ("Battery Power", "discharging"),
    5: ("Battery Power", "discharging"),
    6: ("AC Power", "charging"),
    7: ("AC Power", "charging"),
    8: ("AC Power", "charging"),
    9: ("AC Power", "charging"),
    11: ("AC Power", "charging"),
}


def _to_finite_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_cpu_samples(raw_data: Any) -> Dict[str, Any]:
    """
    Parse CPU utilization samples from Get-Counter JSON (or a list of numeric samples)
    into the normalized cpu_sampling dictionary.
    """
    sample_values: List[float] = []

    for entry in ensure_list(raw_data):
        if isinstance(entry, dict):
            if "CounterSamples" in entry:
                for sub in ensure_list(entry.get("CounterSamples")):
                    if isinstance(sub, dict):
                        val = _to_finite_float(sub.get("CookedValue"))
                        if val is not None:
                            sample_values.append(round(max(0.0, min(100.0, val)), 2))
            else:
                val = _to_finite_float(entry.get("CookedValue"))
                if val is not None:
                    sample_values.append(round(max(0.0, min(100.0, val)), 2))
        else:
            val = _to_finite_float(entry)
            if val is not None:
                sample_values.append(round(max(0.0, min(100.0, val)), 2))

    if sample_values:
        current_pct: Optional[float] = round(sample_values[-1], 2)
        avg_pct: Optional[float] = round(sum(sample_values) / len(sample_values), 2)
        min_pct: Optional[float] = round(min(sample_values), 2)
        max_pct: Optional[float] = round(max(sample_values), 2)
        sustained_high = bool(
            len(sample_values) >= 2 and min_pct >= 50.0 and avg_pct >= 60.0
        )
        transient_spike = bool(
            len(sample_values) >= 2 and max_pct >= 75.0 and min_pct < 40.0
        )
    else:
        current_pct = None
        avg_pct = None
        min_pct = None
        max_pct = None
        sustained_high = False
        transient_spike = False

    return {
        "current_percent": current_pct,
        "samples": sample_values,
        "avg_percent": avg_pct,
        "min_percent": min_pct,
        "max_percent": max_pct,
        "sample_count": len(sample_values),
        "sustained_high": sustained_high,
        "transient_spike": transient_spike,
    }


def _parse_memory_cim(
    os_cim: Any,
    pagefile_cim: Any = None,
) -> Dict[str, Any]:
    """
    Parse Win32_OperatingSystem and Win32_PageFileUsage CIM records into the
    normalized memory dictionary with derived pressure_level.
    """
    swap_total_mb: Optional[float] = None
    swap_used_mb: Optional[float] = None
    swap_free_mb: Optional[float] = None

    pf_entries = [e for e in ensure_list(pagefile_cim) if isinstance(e, dict)]
    if pf_entries:
        alloc_vals = [
            v for v in (_to_finite_float(e.get("AllocatedBaseSize")) for e in pf_entries)
            if v is not None and v >= 0.0
        ]
        used_vals = [
            v for v in (_to_finite_float(e.get("CurrentUsage")) for e in pf_entries)
            if v is not None and v >= 0.0
        ]
        if alloc_vals:
            swap_total_mb = round(sum(alloc_vals), 2)
        if used_vals:
            swap_used_mb = round(sum(used_vals), 2)
        if swap_total_mb is not None and swap_used_mb is not None:
            swap_free_mb = round(max(0.0, swap_total_mb - swap_used_mb), 2)

    os_dict = os_cim if isinstance(os_cim, dict) else {}
    total_kb = _to_finite_float(os_dict.get("TotalVisibleMemorySize"))
    free_kb = _to_finite_float(os_dict.get("FreePhysicalMemory"))

    if total_kb is None or free_kb is None or total_kb <= 0.0:
        return {
            "total_gb": 0.0,
            "free_gb": 0.0,
            "used_gb": 0.0,
            "available_gb": 0.0,
            "used_percent": 0.0,
            "pressure_level": None,
            "swap_total_mb": swap_total_mb,
            "swap_used_mb": swap_used_mb,
            "swap_free_mb": swap_free_mb,
            "pageouts": None,
        }

    free_kb = max(0.0, min(free_kb, total_kb))
    used_kb = max(0.0, total_kb - free_kb)

    kb_per_gb = 1024.0 * 1024.0
    total_gb = round(total_kb / kb_per_gb, 2)
    available_gb = round(free_kb / kb_per_gb, 2)
    used_gb = round(used_kb / kb_per_gb, 2)

    used_pct_exact = (used_kb / total_kb) * 100.0
    avail_pct_exact = (free_kb / total_kb) * 100.0
    used_percent = round(used_pct_exact, 2)

    if avail_pct_exact < 5.0 or used_pct_exact >= 95.0:
        pressure_level = "critical"
    elif (
        used_pct_exact >= 85.0
        and swap_used_mb is not None
        and swap_used_mb > 2048.0
    ):
        pressure_level = "warn"
    else:
        pressure_level = "normal"

    return {
        "total_gb": total_gb,
        "free_gb": available_gb,
        "used_gb": used_gb,
        "available_gb": available_gb,
        "used_percent": used_percent,
        "pressure_level": pressure_level,
        "swap_total_mb": swap_total_mb,
        "swap_used_mb": swap_used_mb,
        "swap_free_mb": swap_free_mb,
        "pageouts": None,
    }


def _parse_disk_io_counters(raw_data: Any) -> Dict[str, Any]:
    """Parse Get-Counter PhysicalDisk(_Total) samples into normalized disk_io dict."""
    tps: Optional[float] = None
    bytes_per_sec: Optional[float] = None

    for entry in ensure_list(raw_data):
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("Path") or "").lower()
        val = _to_finite_float(entry.get("CookedValue"))
        if val is None or val < 0.0:
            continue
        if "disk transfers/sec" in path:
            tps = val
        elif "disk bytes/sec" in path:
            bytes_per_sec = val

    if tps is None or bytes_per_sec is None:
        return dict(_UNAVAILABLE_DISK_IO)

    mb_per_sec = round(bytes_per_sec / (1024.0 * 1024.0), 2)
    kb_per_transfer = round((bytes_per_sec / tps) / 1024.0, 2) if tps > 0.0 else 0.0

    return {
        "available": True,
        "kb_per_transfer": kb_per_transfer,
        "tps": round(tps, 2),
        "mb_per_sec": mb_per_sec,
    }


def _parse_uptime_from_boot_time(
    boot_time: Any,
    now: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Parse LastBootUpTime into normalized uptime metrics."""
    boot_dt = parse_wmi_datetime(boot_time)
    if boot_dt is None:
        return {
            "uptime_seconds": None,
            "uptime_human": None,
            "uptime_days": None,
            "days": 0,
            "hours": 0,
            "minutes": 0,
            "formatted": None,
        }

    ref_now = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=datetime.timezone.utc)
    else:
        ref_now = ref_now.astimezone(datetime.timezone.utc)

    elapsed = max(0.0, (ref_now - boot_dt).total_seconds())
    uptime_seconds = int(elapsed)
    days = uptime_seconds // 86400
    hours = (uptime_seconds % 86400) // 3600
    minutes = (uptime_seconds % 3600) // 60
    human = f"{days} days, {hours} hours, {minutes} minutes"

    return {
        "uptime_seconds": uptime_seconds,
        "uptime_human": human,
        "uptime_days": round(elapsed / 86400.0, 2),
        "days": days,
        "hours": hours,
        "minutes": minutes,
        "formatted": human,
    }


def _parse_hardware_and_os_cim(
    os_cim: Any,
    cs_cim: Any,
    cpu_cim: Any,
    architecture: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Parse Win32_OperatingSystem, Win32_ComputerSystem, and Win32_Processor records."""
    os_dict = os_cim if isinstance(os_cim, dict) else {}
    cs_dict = cs_cim if isinstance(cs_cim, dict) else {}
    cpus = [c for c in ensure_list(cpu_cim) if isinstance(c, dict)]

    product_name = (str(os_dict["Caption"]).strip() or None) if os_dict.get("Caption") else None
    product_version = (str(os_dict["Version"]).strip() or None) if os_dict.get("Version") else None
    build_version = (
        str(os_dict["BuildNumber"]).strip() or None
        if os_dict.get("BuildNumber") is not None
        else None
    )

    model_raw = cs_dict.get("Model")
    model = (str(model_raw).strip() or None) if model_raw else None

    cpu_brand: Optional[str] = None
    physical_cores: Optional[int] = None
    logical_cores: Optional[int] = None

    if cpus:
        first_name = cpus[0].get("Name")
        if first_name:
            cpu_brand = str(first_name).strip() or None
        core_counts = [
            c_val for c_val in (_to_int(c.get("NumberOfCores")) for c in cpus)
            if c_val is not None and c_val > 0
        ]
        if core_counts:
            physical_cores = sum(core_counts)
        logical_counts = [
            l_val for l_val in (_to_int(c.get("NumberOfLogicalProcessors")) for c in cpus)
            if l_val is not None and l_val > 0
        ]
        if logical_counts:
            logical_cores = sum(logical_counts)

    if logical_cores is None:
        cs_logical = _to_int(cs_dict.get("NumberOfLogicalProcessors"))
        if cs_logical is not None and cs_logical > 0:
            logical_cores = cs_logical

    arch = architecture if architecture is not None else (platform.machine() or None)

    hardware = {
        "model": model,
        "model_identifier": model,
        "cpu_brand": cpu_brand,
        "logical_cores": logical_cores,
        "physical_cores": physical_cores,
        "architecture": arch,
    }
    os_info = {
        "product_name": product_name,
        "product_version": product_version,
        "build_version": build_version,
        "os_name": product_name,
        "os_version": product_version,
        "os_build": build_version,
    }
    return hardware, os_info


def _parse_battery_cim(
    battery_cim: Any,
    query_succeeded: bool = True,
) -> Dict[str, Any]:
    """Parse Win32_Battery CIM records into the normalized battery dictionary."""
    if not query_succeeded:
        return {
            "battery_present": None,
            "battery_percent": None,
            "power_source": None,
            "charging_state": None,
        }

    batteries = [b for b in ensure_list(battery_cim) if isinstance(b, dict)]
    if not batteries:
        return {
            "battery_present": False,
            "battery_percent": None,
            "power_source": "AC Power",
            "charging_state": None,
        }

    first = batteries[0]
    raw_pct = _to_int(first.get("EstimatedChargeRemaining"))
    battery_percent = max(0, min(100, raw_pct)) if raw_pct is not None else None

    status_code = _to_int(first.get("BatteryStatus"))
    power_source: Optional[str] = None
    charging_state: Optional[str] = None
    if status_code is not None and status_code in _BATTERY_STATUS_MAP:
        power_source, charging_state = _BATTERY_STATUS_MAP[status_code]
        if status_code == 2 and battery_percent == 100:
            charging_state = "charged"

    return {
        "battery_present": True,
        "battery_percent": battery_percent,
        "power_source": power_source,
        "charging_state": charging_state,
    }


def _collect_cpu_samples(cpu_samples: int = 3) -> Dict[str, Any]:
    n_samples = max(1, min(int(cpu_samples), 10))
    script = (
        f"(Get-Counter -Counter '\\Processor(_Total)\\% Processor Time' "
        f"-SampleInterval 1 -MaxSamples {n_samples} -ErrorAction SilentlyContinue).CounterSamples "
        "| Select-Object CookedValue | ConvertTo-Json -Depth 3 -Compress"
    )
    raw = run_powershell_json(script, timeout=max(10.0, float(n_samples) + 8.0))
    return _parse_cpu_samples(raw)


def _collect_disk_io() -> Dict[str, Any]:
    raw = run_powershell_json(_PS_DISK_IO, timeout=10.0)
    return _parse_disk_io_counters(raw)


def _collect_battery() -> Dict[str, Any]:
    raw = run_powershell_json(_PS_BATTERY, timeout=10.0)
    if not isinstance(raw, dict) or not raw.get("ok"):
        return _parse_battery_cim(None, query_succeeded=False)
    return _parse_battery_cim(raw.get("batteries"), query_succeeded=True)


def _collect_disk_usage(system_drive: Optional[str] = None) -> Dict[str, Any]:
    if system_drive is None:
        drive_env = os.environ.get("SystemDrive", "C:")
        drive = drive_env if drive_env.endswith(("\\", "/")) else f"{drive_env}\\"
    else:
        drive = system_drive

    try:
        usage = shutil.disk_usage(drive)
    except OSError:
        return {
            "total_bytes": 0,
            "used_bytes": 0,
            "free_bytes": 0,
            "total_gb": 0.0,
            "used_gb": 0.0,
            "free_gb": 0.0,
            "used_percent": 0.0,
        }

    total_bytes = int(usage.total)
    used_bytes = int(usage.used)
    free_bytes = int(usage.free)
    gb = 1024.0 ** 3
    used_pct = round((used_bytes / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0

    return {
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "free_bytes": free_bytes,
        "total_gb": round(total_bytes / gb, 2),
        "used_gb": round(used_bytes / gb, 2),
        "free_gb": round(free_bytes / gb, 2),
        "used_percent": used_pct,
    }


def _collect_security_posture() -> Dict[str, Any]:
    try:
        from collectors.windows.security import get_windows_security_posture

        posture = get_windows_security_posture()
        return posture if isinstance(posture, dict) else {}
    except Exception:
        return {}


def get_system_stats(cpu_samples: int = 3, include_io: bool = True) -> Dict[str, Any]:
    """
    Collect a structured, read-only Windows system telemetry snapshot matching
    the normalized schema of System_Inspector/system_stats.py.
    """
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_cpu = pool.submit(_collect_cpu_samples, cpu_samples)
        f_cim = pool.submit(run_powershell_json, _PS_OS_AND_MEMORY, 10.0)
        f_io = pool.submit(_collect_disk_io) if include_io else None
        f_batt = pool.submit(_collect_battery)
        f_sec = pool.submit(_collect_security_posture)

        disk_info = _collect_disk_usage()

        cpu_sampling = f_cpu.result()
        cim_bundle = f_cim.result()
        disk_io = f_io.result() if f_io is not None else dict(_UNAVAILABLE_DISK_IO)
        battery_info = f_batt.result()
        security_posture = f_sec.result()

    bundle = cim_bundle if isinstance(cim_bundle, dict) else {}
    os_cim = bundle.get("os")
    pagefile_cim = bundle.get("pagefile")
    cs_cim = bundle.get("computer_system")
    cpu_cim = bundle.get("processors")

    memory_info = _parse_memory_cim(os_cim, pagefile_cim)
    uptime_info = _parse_uptime_from_boot_time(
        os_cim.get("LastBootUpTime") if isinstance(os_cim, dict) else None
    )
    hardware_info, os_info = _parse_hardware_and_os_cim(os_cim, cs_cim, cpu_cim)

    current_cpu = cpu_sampling.get("current_percent")

    return {
        "cpu_percent": round(current_cpu, 2) if current_cpu is not None else 0.0,
        "cpu_sampling": cpu_sampling,
        "memory": memory_info,
        "disk": disk_info,
        "disk_io": disk_io,
        "uptime": uptime_info,
        "hardware": hardware_info,
        "os_info": os_info,
        "battery": battery_info,
        "thermal": {
            "cpu_speed_limit": None,
            "thermal_throttling": None,
        },
        "security_posture": security_posture,
    }
