"""
Analysis/performance.py

Analyzes snapshot data to detect performance bottlenecks, resource saturation,
memory pressure, and application sprawl. Consumes ONLY structured snapshot data.
"""

from models.recommendation import create_recommendation, sort_recommendations

CORE_MACOS_UI_PROCESSES = frozenset({
    "WindowServer",
    "Dock",
    "Finder",
    "loginwindow",
    "SystemUIServer",
    "ControlCenter",
    "kernel_task",
    "launchd",
})


def analyze_system_vitals(snapshot):
    """
    Evaluates global CPU utilization, RAM pressure, disk capacity, and uptime.
    """
    findings = []
    system = snapshot.get("system", {})
    cpu_pct = system.get("cpu_percent", 0.0)
    mem = system.get("memory", {})
    disk = system.get("disk", {})
    uptime_info = system.get("uptime", {})

    # 1. Global CPU Pressure
    if cpu_pct >= 80.0:
        findings.append(create_recommendation(
            rec_id="perf-global-cpu-critical",
            category="performance",
            severity="high",
            title="High System CPU Utilization",
            reason=f"Current CPU load is at {cpu_pct:.1f}%, which may cause UI stutter and thermal throttling.",
            target="CPU",
            action="review_top_processes",
            reversible=True
        ))
    elif cpu_pct >= 50.0:
        findings.append(create_recommendation(
            rec_id="perf-global-cpu-moderate",
            category="performance",
            severity="medium",
            title="Elevated CPU Utilization",
            reason=f"System CPU load is at {cpu_pct:.1f}%.",
            target="CPU",
            action="review_top_processes",
            reversible=True
        ))

    # 2. Global Memory Pressure
    mem_used_pct = mem.get("used_percent", 0.0)
    compressed_gb = mem.get("compressed_gb", 0.0)
    total_gb = mem.get("total_gb", 16.0)

    if mem_used_pct >= 92.0 and compressed_gb >= (total_gb * 0.25):
        findings.append(create_recommendation(
            rec_id="perf-memory-pressure-high",
            category="performance",
            severity="high",
            title="High Memory Pressure & Significant Compression",
            reason=(
                f"RAM usage is {mem_used_pct:.1f}% with {compressed_gb:.2f} GB held in compressed memory. "
                "macOS is actively compressing memory pages to avoid swap thrashing."
            ),
            target="RAM",
            action="close_unused_apps",
            reversible=True
        ))
    elif mem_used_pct >= 85.0:
        findings.append(create_recommendation(
            rec_id="perf-memory-pressure-moderate",
            category="performance",
            severity="medium",
            title="Elevated Memory Usage",
            reason=f"System RAM is {mem_used_pct:.1f}% occupied ({mem.get('used_gb', 0):.1f} GB of {total_gb:.1f} GB).",
            target="RAM",
            action="review_memory_hogs",
            reversible=True
        ))

    # 3. Disk Space Capacity
    disk_used_pct = disk.get("used_percent", 0.0)
    disk_free_gb = disk.get("free_gb", 0.0)

    if disk_used_pct >= 90.0 or disk_free_gb < 20.0:
        findings.append(create_recommendation(
            rec_id="perf-disk-space-critical",
            category="performance",
            severity="high",
            title="Critically Low Available Disk Space",
            reason=(
                f"Primary drive is {disk_used_pct:.1f}% full with only {disk_free_gb:.1f} GB remaining. "
                "Low disk space severely impacts APFS swap allocation, caching, and system performance."
            ),
            target="/",
            action="run_disk_cleanup",
            reversible=True
        ))
    elif disk_used_pct >= 80.0:
        findings.append(create_recommendation(
            rec_id="perf-disk-space-warning",
            category="performance",
            severity="medium",
            title="Disk Storage Warning",
            reason=f"Primary drive is {disk_used_pct:.1f}% occupied ({disk_free_gb:.1f} GB free).",
            target="/",
            action="run_disk_cleanup",
            reversible=True
        ))

    # 4. Extended System Uptime
    days_up = uptime_info.get("days", 0)
    if days_up >= 30:
        findings.append(create_recommendation(
            rec_id="perf-extended-uptime",
            category="performance",
            severity="low",
            title="Extended System Uptime",
            reason=(
                f"The system has been running continuously for {days_up} days without a reboot. "
                "Restarting can flush stale memory leaks, system cache fragmentation, and lingering daemons."
            ),
            target="System Kernel",
            action="restart_system",
            reversible=True
        ))

    return findings


def analyze_application_resources(snapshot):
    """
    Evaluates individual running applications and background daemons for runaway
    CPU usage, excessive memory consumption, and multi-process sprawl.
    """
    findings = []
    inventory = snapshot.get("application_inventory", [])

    for app in inventory:
        if not app.get("running"):
            continue

        name = app.get("name", "Unknown")
        cpu_pct = app.get("cpu_percent", 0.0)
        mem_pct = app.get("mem_percent", 0.0)
        proc_count = app.get("process_count", 1)
        is_startup = app.get("startup", False)
        is_core_macos_ui = name in CORE_MACOS_UI_PROCESSES

        # High / Elevated CPU Application
        if cpu_pct >= 20.0:
            is_high_cpu = cpu_pct >= 35.0
            rec_prefix = "perf-app-high-cpu" if is_high_cpu else "perf-app-mod-cpu"
            base_reason = (
                f"{name} is currently utilizing {cpu_pct:.1f}% CPU across {proc_count} process(es)."
                if is_high_cpu
                else f"{name} is actively using {cpu_pct:.1f}% CPU."
            )
            if is_core_macos_ui:
                severity = "info"
                title = f"Core macOS Process {name} CPU Activity"
                reason = (
                    f"{base_reason} "
                    "This is a core macOS system/display process whose CPU reflects active graphics, "
                    "video, or external-display load — not a user app to kill."
                )
            else:
                severity = "high" if is_high_cpu else "medium"
                title = (
                    f"{name} is Consuming Significant CPU"
                    if is_high_cpu
                    else f"Elevated CPU Usage by {name}"
                )
                reason = base_reason

            findings.append(create_recommendation(
                rec_id=f"{rec_prefix}-{name.lower().replace(' ', '-')}",
                category="performance",
                severity=severity,
                title=title,
                reason=reason,
                target=name,
                action="inspect_app_activity",
                reversible=True
            ))

        # High Memory Application
        if mem_pct >= 25.0:
            findings.append(create_recommendation(
                rec_id=f"perf-app-high-mem-{name.lower().replace(' ', '-')}",
                category="performance",
                severity="high",
                title=f"{name} is Consuming Heavy Memory",
                reason=(
                    f"{name} accounts for {mem_pct:.1f}% of total system RAM across {proc_count} process(es). "
                    "Closing unused tabs or restarting the app may free substantial memory."
                ),
                target=name,
                action="restart_or_close_app",
                reversible=True
            ))
        elif mem_pct >= 15.0:
            findings.append(create_recommendation(
                rec_id=f"perf-app-mod-mem-{name.lower().replace(' ', '-')}",
                category="performance",
                severity="medium",
                title=f"Moderate Memory Footprint for {name}",
                reason=f"{name} is holding {mem_pct:.1f}% of system RAM.",
                target=name,
                action="monitor_app_memory",
                reversible=True
            ))

        # Process Sprawl
        if proc_count >= 30:
            findings.append(create_recommendation(
                rec_id=f"perf-process-sprawl-{name.lower().replace(' ', '-')}",
                category="performance",
                severity="low",
                title=f"High Process Sprawl in {name}",
                reason=(
                    f"{name} has spawned {proc_count} sub-processes/helper daemons. "
                    "Each helper maintains individual memory allocations and IPC channels."
                ),
                target=name,
                action="review_active_tabs_or_extensions",
                reversible=True
            ))

        # Startup daemons consuming active resources
        if is_startup and not is_core_macos_ui and (cpu_pct >= 5.0 or mem_pct >= 2.0):
            findings.append(create_recommendation(
                rec_id=f"perf-startup-resource-{name.lower().replace(' ', '-')}",
                category="performance",
                severity="medium",
                title=f"Auto-Starting Service {name} is Consuming Resources",
                reason=(
                    f"{name} is configured to start automatically at boot/login and is currently "
                    f"using {cpu_pct:.1f}% CPU and {mem_pct:.1f}% RAM."
                ),
                target=name,
                action="review_startup_config",
                reversible=True
            ))

    return findings


def analyze_performance(snapshot):
    """
    Main entry point for performance analysis.
    Consumes snapshot data and returns prioritized performance recommendations.
    """
    findings = []
    findings.extend(analyze_system_vitals(snapshot))
    findings.extend(analyze_application_resources(snapshot))
    return sort_recommendations(findings)
