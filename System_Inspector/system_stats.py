# Statically Prints all system stats
import os
import subprocess
import time
stats = os.statvfs("/")

#gets blocks & size, and compares how much is used - how much is free
def disk_usage():
    blocks = stats.f_blocks
    size = stats.f_frsize
    total = blocks * size
    free = stats.f_bavail * stats.f_frsize
    used = total-free
    return (used/total) * 100

#pulls from vm_stat which gives memory info in pages, converts from pages to raw stats
def memory_usage():
    output = subprocess.run(
        ["vm_stat"],
        capture_output=True,
        text=True
    )
    lines = output.stdout.splitlines()
    stats = {}
    for line in lines[1:]:
        key, value = line.split(":", 1)
        value = value.strip().rstrip(".")
        stats[key] = int(value.strip())

    output = subprocess.run(
    ["sysctl", "-n", "hw.memsize"],
    capture_output=True,
    text=True
    )

    total_bytes = int(output.stdout.strip())
    page_size = os.sysconf("SC_PAGE_SIZE")
    free_bytes = stats["Pages free"] * page_size
    active_bytes = stats["Pages active"] * page_size
    inactive_bytes = stats["Pages inactive"] * page_size
    wired_bytes = stats["Pages wired down"] * page_size
    compressed_bytes = stats["Pages occupied by compressor"] * page_size
    gb = 1024 ** 3
    return (total_bytes/gb,free_bytes/gb, active_bytes/gb, inactive_bytes/gb, wired_bytes/gb, compressed_bytes/gb)   

def cpu_usage():
    output = subprocess.run(
        ["top", "-l", "1","-n","0"],
        capture_output=True,
        text=True
    )
    ret = ""
    for line in output.stdout.splitlines():
        if "CPU usage" in line:
            parts = line.split(",")
            idle_part = parts[2].strip()
            idle = float(idle_part.split("%")[0])
            return 100 - idle

def uptime():
    output = subprocess.run(
        ["sysctl", "-n", "kern.boottime"],
        capture_output=True,
        text=True
    )
    text = output.stdout
    sec_part = text.split("sec = ")[1]
    boot_time = int(sec_part.split(",")[0])
    uptime_seconds = time.time() - boot_time
    days = int(uptime_seconds // 86400)
    hours = int((uptime_seconds % 86400) // 3600)
    minutes = int((uptime_seconds % 3600) // 60)
    return (days, hours, minutes)
    



def get_system_stats():
    """
    Collects a structured snapshot of system hardware and OS metrics:
    CPU usage %, detailed memory breakdown in bytes and GB, disk usage, and uptime.
    """
    cpu = cpu_usage()
    mem_tuple = memory_usage()  # total, free, active, inactive, wired, compressed (in GB)
    disk_pct = disk_usage()
    days, hours, minutes = uptime()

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
        "memory": {
            "total_gb": round(total_gb, 2),
            "free_gb": round(free_gb, 2),
            "active_gb": round(active_gb, 2),
            "inactive_gb": round(inactive_gb, 2),
            "wired_gb": round(wired_gb, 2),
            "compressed_gb": round(compressed_gb, 2),
            "used_gb": round(used_gb, 2),
            "available_gb": round(available_gb, 2),
            "used_percent": used_percent
        },
        "disk": {
            "total_bytes": disk_total_bytes,
            "used_bytes": disk_used_bytes,
            "free_bytes": disk_free_bytes,
            "total_gb": round(disk_total_bytes / (1024 ** 3), 2),
            "used_gb": round(disk_used_bytes / (1024 ** 3), 2),
            "free_gb": round(disk_free_bytes / (1024 ** 3), 2),
            "used_percent": round(disk_pct, 2)
        },
        "uptime": {
            "days": days,
            "hours": hours,
            "minutes": minutes,
            "formatted": f"{days} days, {hours} hours, {minutes} minutes"
        }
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