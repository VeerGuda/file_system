#!/usr/bin/env python3
"""
main.py

Central Orchestrator and Diagnostic CLI for the File Cleanup / System Inspector.
Coordinates all system collectors, executes the unified analysis engine,
and generates structured executive diagnostic reports.
"""

import sys
import os
import json
import argparse

# Add workspace directory to sys.path
WORKSPACE_DIR = os.path.dirname(os.path.abspath(__file__))
if WORKSPACE_DIR not in sys.path:
    sys.path.insert(0, WORKSPACE_DIR)

from models.snapshot import build_snapshot, save_snapshot_json
from models.recommendation import sort_recommendations, filter_by_category
from Analysis.performance import analyze_performance
from Analysis.cleanup import analyze_cleanup
from Analysis.security import analyze_security


def format_bytes(bytes_val):
    """Formats bytes into human-readable MB or GB string."""
    if bytes_val >= 1024 ** 3:
        return f"{bytes_val / (1024 ** 3):.2f} GB"
    elif bytes_val >= 1024 ** 2:
        return f"{bytes_val / (1024 ** 2):.1f} MB"
    elif bytes_val >= 1024:
        return f"{bytes_val / 1024:.1f} KB"
    return f"{bytes_val} B"


def print_header(title, width=80):
    """Prints a section header."""
    print("\n" + "=" * width)
    print(f" {title}")
    print("=" * width)


def render_report(snapshot, perf_findings, cleanup_findings, sec_findings, show_all=False):
    """
    Renders an executive diagnostic report to stdout.
    """
    system = snapshot.get("system", {})
    cpu_pct = system.get("cpu_percent", 0.0)
    mem = system.get("memory", {})
    disk = system.get("disk", {})
    uptime_info = system.get("uptime", {})

    app_inventory = snapshot.get("application_inventory", [])
    files_summary = snapshot.get("files", {}).get("summary", {})
    startup_entries = snapshot.get("startup_entries", [])

    total_reclaimable_mb = sum(c.get("reclaimable_mb", 0.0) for c in cleanup_findings)
    total_reclaimable_gb = total_reclaimable_mb / 1024

    # 1. System Health & Vitals
    print_header("1. SYSTEM HEALTH & VITALS")
    print(f"  • CPU Utilization:   {cpu_pct:.1f}%")
    print(
        f"  • Memory Usage:      {mem.get('used_percent', 0.0):.1f}% "
        f"({mem.get('used_gb', 0.0):.2f} GB used / {mem.get('total_gb', 0.0):.2f} GB total, "
        f"{mem.get('compressed_gb', 0.0):.2f} GB compressed)"
    )
    print(
        f"  • Primary Storage:   {disk.get('used_percent', 0.0):.1f}% full "
        f"({disk.get('used_gb', 0.0):.1f} GB used / {disk.get('free_gb', 0.0):.1f} GB free)"
    )
    print(f"  • System Uptime:     {uptime_info.get('formatted', 'Unknown')}")

    # 2. Top Active Applications
    print_header("2. ACTIVE RESOURCE-CONSUMING APPLICATIONS")
    running_apps = [a for a in app_inventory if a.get("running")]
    running_sorted = sorted(
        running_apps,
        key=lambda x: (x.get("cpu_percent", 0.0), x.get("mem_percent", 0.0)),
        reverse=True
    )

    print(f"{'APPLICATION':<28} {'CPU%':<8} {'MEM%':<8} {'PROCS':<8} {'STORAGE FOOTPRINT':<18} {'STATUS'}")
    print("-" * 80)
    for a in running_sorted[:6]:
        name = a.get("name", "Unknown")[:26]
        cpu = f"{a.get('cpu_percent', 0.0):.1f}%"
        mem_str = f"{a.get('mem_percent', 0.0):.1f}%"
        procs = str(a.get("process_count", 1))
        tot_sz = f"{a.get('total_size_mb', 0.0):.1f} MB"
        status = "Installed App" if a.get("installed") else "System/CLI"
        print(f"{name:<28} {cpu:<8} {mem_str:<8} {procs:<8} {tot_sz:<18} {status}")

    # 3. Startup & Persistence Daemons
    print_header("3. STARTUP & PERSISTENCE SERVICES")
    active_daemons = [s for s in startup_entries if s.get("is_running")]
    auto_start_total = len([s for s in startup_entries if s.get("run_at_load") or s.get("keep_alive")])

    print(f"  • Total Configured Services: {len(startup_entries)}")
    print(f"  • Auto-Start on Boot/Login:  {auto_start_total}")
    print(f"  • Currently Executing in RAM: {len(active_daemons)}")

    if active_daemons:
        print(f"\n  {'ACTIVE DAEMON':<35} {'TYPE':<15} {'PID':<8} {'DEVELOPER'}")
        print("  " + "-" * 75)
        for d in active_daemons:
            label = d.get("label", "")[:33]
            stype = d.get("type", "")
            pid = str(d.get("pid", "-"))
            dev = d.get("developer", "Unknown")[:22]
            print(f"  {label:<35} {stype:<15} {pid:<8} {dev}")

    # 4. Storage Hygiene Overview
    print_header("4. STORAGE HYGIENE & RECLAIMABLE SPACE")
    print(f"  • Total Potential Space to Reclaim:  {total_reclaimable_gb:.2f} GB ({total_reclaimable_mb:.1f} MB)")
    print(f"  • Rebuildable Developer Caches:      {files_summary.get('dev_caches_mb', 0.0):.1f} MB (pip, npm, Homebrew)")
    print(f"  • Leftover Installers in Downloads:  {len(snapshot.get('files', {}).get('downloads', {}).get('installers', []))} files")
    print(f"  • Tracked Large Files (>=100MB):     {files_summary.get('large_files_count', 0)} files ({files_summary.get('large_files_total_mb', 0.0)/1024:.2f} GB)")

    # 5. Performance Findings
    print_header("5. PERFORMANCE FINDINGS & BOTTLENECK DIAGNOSIS")
    if perf_findings:
        for i, f in enumerate(perf_findings, 1):
            sev = f.get("severity", "info").upper()
            title = f.get("title", "")
            reason = f.get("reason", "")
            print(f"  {i}. [{sev}] {title}")
            print(f"     Why: {reason}")
            print()
    else:
        print("  No critical performance bottlenecks identified.")

    # 6. Cleanup Candidates
    print_header("6. RECOMMENDED CLEANUP CANDIDATES")
    if cleanup_findings:
        limit = len(cleanup_findings) if show_all else 8
        for i, c in enumerate(cleanup_findings[:limit], 1):
            sev = c.get("severity", "low").upper()
            title = c.get("title", "")
            reason = c.get("reason", "")
            reclaim = c.get("reclaimable_mb", 0.0)
            target = c.get("target", "")

            print(f"  {i}. [{sev}] {title} — Reclaim: {reclaim:.1f} MB")
            print(f"     Reason: {reason}")
            if target:
                print(f"     Path:   {target}")
            print()

        if len(cleanup_findings) > limit:
            remaining = len(cleanup_findings) - limit
            print(f"  ... and {remaining} more cleanup candidates (use --all to view all).")
    else:
        print("  No cleanup candidates found.")

    # 7. Security & Configuration Audit
    print_header("7. SECURITY & CONFIGURATION AUDIT")
    if sec_findings:
        for i, s in enumerate(sec_findings, 1):
            sev = s.get("severity", "info").upper()
            title = s.get("title", "")
            reason = s.get("reason", "")
            print(f"  {i}. [{sev}] {title}")
            print(f"     Detail: {reason}")
            print()
    else:
        print("  All persistence and application signatures appear standard.")

    print("\n" + "=" * 80)
    print(" END OF DIAGNOSTIC REPORT (All actions are read-only / non-destructive)")
    print("=" * 80 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="System Cleanup & Diagnostics Engine (macOS Prototype)"
    )
    parser.add_argument(
        "--json", "-j",
        action="store_true",
        help="Print complete report and findings in structured JSON format"
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Save complete snapshot and recommendations to a JSON file"
    )
    parser.add_argument(
        "--all", "-a",
        action="store_true",
        help="Show all cleanup findings in the terminal output without truncation"
    )

    args = parser.parse_args()

    if not args.json:
        print("Running comprehensive system diagnostics scan...")
        print("Collecting system telemetry, processes, software, startup, and storage...")

    # 1. Build unified snapshot (Collect once)
    snapshot = build_snapshot()

    # 2. Run analysis layer (Analyze many times)
    perf_findings = analyze_performance(snapshot)
    cleanup_findings = analyze_cleanup(snapshot)
    sec_findings = analyze_security(snapshot)

    all_recommendations = sort_recommendations(perf_findings + cleanup_findings + sec_findings)

    # 3. Handle JSON output
    if args.json or args.output:
        report_data = {
            "timestamp": snapshot.get("timestamp"),
            "system_vitals": snapshot.get("system"),
            "recommendations": {
                "total_count": len(all_recommendations),
                "performance": perf_findings,
                "cleanup": cleanup_findings,
                "security": sec_findings
            },
            "snapshot": snapshot
        }

        if args.output:
            with open(args.output, "w", encoding="utf-8") as fp:
                json.dump(report_data, fp, indent=2, default=str)
            if not args.json:
                print(f"\nComplete diagnostic report saved to: {args.output}")

        if args.json:
            print(json.dumps(report_data, indent=2, default=str))
            return

    # 4. Render human-readable terminal report
    render_report(snapshot, perf_findings, cleanup_findings, sec_findings, show_all=args.all)


if __name__ == "__main__":
    main()
