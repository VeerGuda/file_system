# Statically Prints all system stats
from concurrent.futures import ThreadPoolExecutor
import os
import platform
import re
import subprocess
import time
from typing import Any, Dict, List, Optional

stats = os.statvfs("/")

_PRESSURE_LEVEL_MAP = {
    1: "normal",
    2: "warn",
    4: "critical",
}

_SWAP_TOKEN_RE = re.compile(
    r"\b(total|used|free)\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTPB]?)",
    re.IGNORECASE,
)


def _run_readonly_cmd(cmd: List[str], timeout: float = 3.0) -> Optional[subprocess.CompletedProcess]:
    """Run a read-only command with shell=False and a short timeout (<= 5s)."""
    clamped_timeout = min(max(float(timeout), 0.5), 5.0)
    try:
        return subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=clamped_timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _parse_cpu_usage_line(line: str) -> Optional[float]:
    """Extract busy CPU percent (100 - idle) from a macOS `top` CPU usage line."""
    if "CPU usage" not in line:
        return None
    parts = [p.strip() for p in line.split(",")]
    idle_part = None
    for part in parts:
        if "idle" in part.lower():
            idle_part = part
            break
    if idle_part is None and len(parts) >= 3:
        idle_part = parts[2]
    if not idle_part or "%" not in idle_part:
        return None
    try:
        idle = float(idle_part.split("%", 1)[0].strip().split()[-1])
    except (ValueError, IndexError):
        return None
    return round(max(0.0, min(100.0, 100.0 - idle)), 2)


# gets blocks & size, and compares how much is used - how much is free
def disk_usage():
    blocks = stats.f_blocks
    size = stats.f_frsize
    total = blocks * size
    free = stats.f_bavail * stats.f_frsize
    used = total - free
    return (used / total) * 100


# pulls from vm_stat which gives memory info in pages, converts from pages to raw stats
def memory_usage():
    output = subprocess.run(
        ["vm_stat"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    lines = output.stdout.splitlines()
    mem_stats = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        value = value.strip().rstrip(".")
        try:
            mem_stats[key.strip()] = int(value.strip())
        except ValueError:
            continue

    output = subprocess.run(
        ["sysctl", "-n", "hw.memsize"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
    )

    total_bytes = int(output.stdout.strip())
    page_size = os.sysconf("SC_PAGE_SIZE")
    free_bytes = mem_stats["Pages free"] * page_size
    active_bytes = mem_stats["Pages active"] * page_size
    inactive_bytes = mem_stats["Pages inactive"] * page_size
    wired_bytes = mem_stats["Pages wired down"] * page_size
    compressed_bytes = mem_stats["Pages occupied by compressor"] * page_size
    gb = 1024 ** 3
    return (
        total_bytes / gb,
        free_bytes / gb,
        active_bytes / gb,
        inactive_bytes / gb,
        wired_bytes / gb,
        compressed_bytes / gb,
    )


def cpu_usage():
    output = subprocess.run(
        ["top", "-l", "1", "-n", "0"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    for line in output.stdout.splitlines():
        if "CPU usage" in line:
            parts = line.split(",")
            idle_part = parts[2].strip()
            idle = float(idle_part.split("%")[0])
            return 100 - idle
    return None


def uptime():
    output = subprocess.run(
        ["sysctl", "-n", "kern.boottime"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    text = output.stdout
    sec_part = text.split("sec = ")[1]
    boot_time = int(sec_part.split(",")[0])
    uptime_seconds = time.time() - boot_time
    days = int(uptime_seconds // 86400)
    hours = int((uptime_seconds % 86400) // 3600)
    minutes = int((uptime_seconds % 3600) // 60)
    return (days, hours, minutes)


def cpu_usage_samples(samples: int = 3, interval: float = 0.5) -> Dict[str, Any]:
    """
    Sample CPU usage across multiple intervals via `top` to distinguish sustained
    high load from transient spikes. Returns None metrics when unavailable.
    """
    n_samples = 1 if samples <= 1 else int(samples)
    step = max(1, int(round(interval)))
    cmd = ["top", "-l", str(n_samples), "-n", "0", "-s", str(step)]
    sample_values: List[float] = []

    res = _run_readonly_cmd(cmd, timeout=5.0)
    if res is not None and res.stdout:
        for line in res.stdout.splitlines():
            val = _parse_cpu_usage_line(line)
            if val is not None:
                sample_values.append(val)

    if sample_values:
        current_pct: Optional[float] = round(sample_values[-1], 2)
        avg_pct: Optional[float] = round(sum(sample_values) / len(sample_values), 2)
        min_pct: Optional[float] = round(min(sample_values), 2)
        max_pct: Optional[float] = round(max(sample_values), 2)
        sustained_high = bool(len(sample_values) >= 2 and min_pct >= 50.0 and avg_pct >= 60.0)
        transient_spike = bool(len(sample_values) >= 2 and max_pct >= 75.0 and min_pct < 40.0)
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


def _to_mb(value: float, unit: str) -> float:
    u = unit.upper()
    if u == "G":
        return value * 1024.0
    if u == "T":
        return value * 1024.0 * 1024.0
    if u == "K":
        return value / 1024.0
    if u == "B":
        return value / (1024.0 * 1024.0)
    return value  # default M


def get_memory_pressure_and_swap() -> Dict[str, Any]:
    """
    Collect macOS kernel memory pressure level, swap usage (MB), and vm_stat
    pageout/swapin/swapout counters. Unavailable metrics are returned as None.
    """
    pressure_level: Optional[str] = None
    swap_total_mb: Optional[float] = None
    swap_used_mb: Optional[float] = None
    swap_free_mb: Optional[float] = None
    pageouts: Optional[int] = None
    swapins: Optional[int] = None
    swapouts: Optional[int] = None

    res_pressure = _run_readonly_cmd(
        ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"], timeout=2.0
    )
    if res_pressure is not None and res_pressure.returncode == 0:
        try:
            code = int(res_pressure.stdout.strip())
            pressure_level = _PRESSURE_LEVEL_MAP.get(code)
        except ValueError:
            pressure_level = None

    res_swap = _run_readonly_cmd(["sysctl", "-n", "vm.swapusage"], timeout=2.0)
    if res_swap is not None and res_swap.returncode == 0 and res_swap.stdout:
        parsed: Dict[str, float] = {}
        for match in _SWAP_TOKEN_RE.finditer(res_swap.stdout):
            key = match.group(1).lower()
            try:
                val = float(match.group(2))
            except ValueError:
                continue
            parsed[key] = round(_to_mb(val, match.group(3) or "M"), 2)
        swap_total_mb = parsed.get("total")
        swap_used_mb = parsed.get("used")
        swap_free_mb = parsed.get("free")

    res_vm = _run_readonly_cmd(["vm_stat"], timeout=2.0)
    if res_vm is not None and res_vm.returncode == 0 and res_vm.stdout:
        for line in res_vm.stdout.splitlines()[1:]:
            if ":" not in line:
                continue
            key, raw_val = line.split(":", 1)
            key_norm = key.strip().strip('"').lower()
            if key_norm not in ("pageouts", "swapins", "swapouts"):
                continue
            try:
                int_val = int(raw_val.strip().rstrip("."))
            except ValueError:
                continue
            if key_norm == "pageouts":
                pageouts = int_val
            elif key_norm == "swapins":
                swapins = int_val
            elif key_norm == "swapouts":
                swapouts = int_val

    return {
        "pressure_level": pressure_level,
        "swap_total_mb": swap_total_mb,
        "swap_used_mb": swap_used_mb,
        "swap_free_mb": swap_free_mb,
        "pageouts": pageouts,
        "swapins": swapins,
        "swapouts": swapouts,
    }


def get_disk_io_stats() -> Dict[str, Any]:
    """
    Sample real-time disk I/O via `iostat -d -c 2 -w 1`, parsing the 2nd numeric
    sample line (KB/t, tps, MB/s). Returns available=False when unavailable.
    """
    unavailable = {
        "available": False,
        "kb_per_transfer": None,
        "tps": None,
        "mb_per_sec": None,
    }
    res = _run_readonly_cmd(["iostat", "-d", "-c", "2", "-w", "1"], timeout=4.0)
    if res is None or res.returncode != 0 or not res.stdout:
        return unavailable

    numeric_rows: List[List[float]] = []
    for line in res.stdout.splitlines():
        tokens = line.split()
        if len(tokens) < 3:
            continue
        try:
            row = [float(tok) for tok in tokens]
        except ValueError:
            continue
        numeric_rows.append(row)

    if len(numeric_rows) < 2:
        return unavailable

    sample = numeric_rows[1]
    return {
        "available": True,
        "kb_per_transfer": round(sample[0], 2),
        "tps": round(sample[1], 2),
        "mb_per_sec": round(sample[2], 2),
    }


def get_hardware_and_os_info() -> Dict[str, Any]:
    """
    Collect macOS version/build via `sw_vers`, CPU/core/model via `sysctl`,
    and architecture via `platform.machine()`.
    """
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    os_build: Optional[str] = None
    cpu_brand: Optional[str] = None
    logical_cores: Optional[int] = None
    physical_cores: Optional[int] = None
    model_identifier: Optional[str] = None
    architecture: Optional[str] = platform.machine() or None

    res_sw = _run_readonly_cmd(["sw_vers"], timeout=2.0)
    if res_sw is not None and res_sw.returncode == 0 and res_sw.stdout:
        for line in res_sw.stdout.splitlines():
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            k = key.strip().lower()
            v = val.strip()
            if not v:
                continue
            if k == "productname":
                os_name = v
            elif k == "productversion":
                os_version = v
            elif k == "buildversion":
                os_build = v

    res_sys = _run_readonly_cmd(
        ["sysctl", "machdep.cpu.brand_string", "hw.ncpu", "hw.physicalcpu", "hw.model"],
        timeout=2.0,
    )
    if res_sys is not None and res_sys.stdout:
        for line in res_sys.stdout.splitlines():
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            k = key.strip()
            v = val.strip()
            if not v:
                continue
            if k == "machdep.cpu.brand_string":
                cpu_brand = v
            elif k == "hw.ncpu":
                try:
                    logical_cores = int(v)
                except ValueError:
                    pass
            elif k == "hw.physicalcpu":
                try:
                    physical_cores = int(v)
                except ValueError:
                    pass
            elif k == "hw.model":
                model_identifier = v

    return {
        "os_name": os_name,
        "os_version": os_version,
        "os_build": os_build,
        "cpu_brand": cpu_brand,
        "logical_cores": logical_cores,
        "physical_cores": physical_cores,
        "model_identifier": model_identifier,
        "architecture": architecture,
    }


def get_battery_and_thermal_info() -> Dict[str, Any]:
    """
    Collect battery/power source state via `pmset -g batt` and CPU thermal
    throttling limit via `pmset -g therm`. Returns None fields when unavailable.
    """
    battery_present: Optional[bool] = None
    battery_percent: Optional[int] = None
    power_source: Optional[str] = None
    charging_state: Optional[str] = None
    cpu_speed_limit: Optional[int] = None
    thermal_throttling: Optional[bool] = None

    res_batt = _run_readonly_cmd(["pmset", "-g", "batt"], timeout=2.0)
    if res_batt is not None and res_batt.returncode == 0 and res_batt.stdout.strip():
        lines = [ln.strip() for ln in res_batt.stdout.splitlines() if ln.strip()]
        for ln in lines:
            m_src = re.search(r"Now drawing from '([^']+)'", ln)
            if m_src:
                power_source = m_src.group(1).strip()
            if "InternalBattery" in ln or "%" in ln:
                m_pct = re.search(r"(\d+)%", ln)
                if m_pct:
                    battery_present = True
                    battery_percent = int(m_pct.group(1))
                parts = [p.strip() for p in ln.split(";")]
                if len(parts) >= 2 and parts[1]:
                    charging_state = parts[1].lower()
        if battery_present is None and power_source is not None:
            battery_present = False

    res_therm = _run_readonly_cmd(["pmset", "-g", "therm"], timeout=2.0)
    if res_therm is not None and res_therm.stdout:
        m_limit = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", res_therm.stdout)
        if m_limit:
            cpu_speed_limit = int(m_limit.group(1))
            thermal_throttling = bool(cpu_speed_limit < 100)

    return {
        "battery_present": battery_present,
        "battery_percent": battery_percent,
        "power_source": power_source,
        "charging_state": charging_state,
        "cpu_speed_limit": cpu_speed_limit,
        "thermal_throttling": thermal_throttling,
    }


def get_macos_security_posture() -> Dict[str, Optional[str]]:
    """
    Collect read-only macOS security posture (SIP, FileVault, Gatekeeper, Firewall).
    Returns None for any check that is unavailable or errors.
    """
    sip: Optional[str] = None
    filevault: Optional[str] = None
    gatekeeper: Optional[str] = None
    firewall: Optional[str] = None

    res_sip = _run_readonly_cmd(["csrutil", "status"], timeout=2.0)
    if res_sip is not None:
        text = f"{res_sip.stdout}\n{res_sip.stderr}".lower()
        if "disabled" in text:
            sip = "disabled"
        elif "custom" in text:
            sip = "custom"
        elif "enabled" in text:
            sip = "enabled"

    res_fv = _run_readonly_cmd(["fdesetup", "status"], timeout=2.0)
    if res_fv is not None:
        text = f"{res_fv.stdout}\n{res_fv.stderr}".lower()
        if "filevault is on" in text:
            filevault = "on"
        elif "filevault is off" in text:
            filevault = "off"

    res_spctl = _run_readonly_cmd(["spctl", "--status"], timeout=2.0)
    if res_spctl is not None:
        text = f"{res_spctl.stdout}\n{res_spctl.stderr}".lower()
        if "assessments disabled" in text:
            gatekeeper = "disabled"
        elif "assessments enabled" in text:
            gatekeeper = "enabled"

    res_fw = _run_readonly_cmd(
        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
        timeout=2.0,
    )
    if res_fw is not None:
        text = f"{res_fw.stdout}\n{res_fw.stderr}".lower()
        if "state = 0" in text or "firewall is disabled" in text:
            firewall = "disabled"
        elif "state = 1" in text or "state = 2" in text or "firewall is enabled" in text:
            firewall = "enabled"

    return {
        "sip": sip,
        "filevault": filevault,
        "gatekeeper": gatekeeper,
        "firewall": firewall,
    }


def get_system_stats(cpu_samples: int = 3, include_io: bool = True):
    """
    Collects a structured snapshot of system hardware and OS metrics:
    CPU usage % & sampling, detailed memory breakdown + pressure/swap, disk usage & I/O,
    uptime, hardware/OS metadata, battery/thermal state, and macOS security posture.
    """
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_cpu = pool.submit(cpu_usage_samples, cpu_samples)
        f_mem_extra = pool.submit(get_memory_pressure_and_swap)
        f_io = pool.submit(get_disk_io_stats) if include_io else None
        f_hw_os = pool.submit(get_hardware_and_os_info)
        f_batt_therm = pool.submit(get_battery_and_thermal_info)
        f_sec = pool.submit(get_macos_security_posture)

        mem_tuple = memory_usage()  # total, free, active, inactive, wired, compressed (in GB)
        disk_pct = disk_usage()
        days, hours, minutes = uptime()

        cpu_sampling = f_cpu.result()
        mem_extra = f_mem_extra.result()
        disk_io = (
            f_io.result()
            if f_io is not None
            else {
                "available": False,
                "kb_per_transfer": None,
                "tps": None,
                "mb_per_sec": None,
            }
        )
        hw_os = f_hw_os.result()
        batt_therm = f_batt_therm.result()
        security_posture = f_sec.result()

    cpu = cpu_sampling.get("current_percent")
    if cpu is None:
        try:
            cpu = cpu_usage()
        except (OSError, subprocess.SubprocessError, ValueError):
            cpu = None

    total_gb, free_gb, active_gb, inactive_gb, wired_gb, compressed_gb = mem_tuple
    used_gb = min(total_gb, active_gb + wired_gb + compressed_gb)
    available_gb = max(0.0, total_gb - used_gb)
    used_percent = round((used_gb / total_gb) * 100, 2) if total_gb > 0 else 0.0

    vfs = os.statvfs("/")
    disk_total_bytes = vfs.f_blocks * vfs.f_frsize
    disk_free_bytes = vfs.f_bavail * vfs.f_frsize
    disk_used_bytes = disk_total_bytes - disk_free_bytes

    return {
        "cpu_percent": round(cpu, 2) if cpu is not None else 0.0,
        "cpu_sampling": cpu_sampling,
        "memory": {
            "total_gb": round(total_gb, 2),
            "free_gb": round(free_gb, 2),
            "active_gb": round(active_gb, 2),
            "inactive_gb": round(inactive_gb, 2),
            "wired_gb": round(wired_gb, 2),
            "compressed_gb": round(compressed_gb, 2),
            "used_gb": round(used_gb, 2),
            "available_gb": round(available_gb, 2),
            "used_percent": used_percent,
            "pressure_level": mem_extra["pressure_level"],
            "swap_total_mb": mem_extra["swap_total_mb"],
            "swap_used_mb": mem_extra["swap_used_mb"],
            "swap_free_mb": mem_extra["swap_free_mb"],
            "pageouts": mem_extra["pageouts"],
        },
        "disk": {
            "total_bytes": disk_total_bytes,
            "used_bytes": disk_used_bytes,
            "free_bytes": disk_free_bytes,
            "total_gb": round(disk_total_bytes / (1024 ** 3), 2),
            "used_gb": round(disk_used_bytes / (1024 ** 3), 2),
            "free_gb": round(disk_free_bytes / (1024 ** 3), 2),
            "used_percent": round(disk_pct, 2),
        },
        "disk_io": disk_io,
        "uptime": {
            "days": days,
            "hours": hours,
            "minutes": minutes,
            "formatted": f"{days} days, {hours} hours, {minutes} minutes",
        },
        "hardware": {
            "cpu_brand": hw_os["cpu_brand"],
            "logical_cores": hw_os["logical_cores"],
            "physical_cores": hw_os["physical_cores"],
            "model_identifier": hw_os["model_identifier"],
            "architecture": hw_os["architecture"],
        },
        "os_info": {
            "os_name": hw_os["os_name"],
            "os_version": hw_os["os_version"],
            "os_build": hw_os["os_build"],
        },
        "battery": {
            "battery_present": batt_therm["battery_present"],
            "battery_percent": batt_therm["battery_percent"],
            "power_source": batt_therm["power_source"],
            "charging_state": batt_therm["charging_state"],
        },
        "thermal": {
            "cpu_speed_limit": batt_therm["cpu_speed_limit"],
            "thermal_throttling": batt_therm["thermal_throttling"],
        },
        "security_posture": security_posture,
    }


if __name__ == "__main__":
    usage = disk_usage()
    print(f"Disk Usage: {usage:.1f}%")

    result = memory_usage()
    print(f"Total: {result[0]:.2f} GB")
    print(f"Free: {result[1]:.2f} GB")
    print(f"Active: {result[2]:.2f} GB")
    print(f"Inactive: {result[3]:.2f} GB")
    print(f"Wired: {result[4]:.2f} GB")
    print(f"Compressed: {result[5]:.2f} GB")

    print(f"CPU Usage: {cpu_usage():.2f}%")
    days, hours, minutes = uptime()
    print(f"Uptime: {days} days, {hours} hours, {minutes} minutes")