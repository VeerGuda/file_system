"""
Analysis/cleanup.py

Analyzes snapshot data to detect safe cleanup opportunities: leftover installers,
rebuildable developer caches, abandoned software, and large stale files.
Consumes ONLY structured snapshot data.
"""

from models.recommendation import create_recommendation, sort_recommendations


def analyze_installers_and_downloads(snapshot):
    """
    Identifies leftover disk images (.dmg), package installers (.pkg), and stale downloads.
    """
    findings = []
    files_data = snapshot.get("files", {})
    downloads = files_data.get("downloads", {})
    installers = downloads.get("installers", [])

    for inst in installers:
        name = inst.get("name")
        sz_bytes = inst.get("size_bytes", 0)
        sz_mb = inst.get("size_mb", 0.0)
        days_old = inst.get("days_old", 0)
        path = inst.get("path")

        if sz_mb < 5.0:
            continue

        if days_old >= 90:
            severity = "high"
            reason = (
                f"Disk image/installer '{name}' ({sz_mb:.1f} MB) has been sitting in ~/Downloads for "
                f"{days_old} days. Applications installed from disk images do not need the original installer."
            )
        elif days_old >= 30:
            severity = "medium"
            reason = f"Leftover installer '{name}' ({sz_mb:.1f} MB) was downloaded {days_old} days ago."
        else:
            severity = "low"
            reason = f"Recent installer file '{name}' ({sz_mb:.1f} MB) found in ~/Downloads."

        findings.append(create_recommendation(
            rec_id=f"cleanup-installer-{name.lower().replace(' ', '-').replace('.', '-')}",
            category="cleanup",
            severity=severity,
            title=f"Leftover Installer: {name}",
            reason=reason,
            target=path,
            action="move_to_trash",
            reclaimable_bytes=sz_bytes,
            reversible=True
        ))

    return findings


def analyze_developer_caches(snapshot):
    """
    Identifies rebuildable developer caches (pip, npm, Homebrew, Xcode DerivedData).
    """
    findings = []
    files_data = snapshot.get("files", {})
    dev_caches = files_data.get("developer_caches", [])

    for cache in dev_caches:
        name = cache.get("name")
        sz_bytes = cache.get("size_bytes", 0)
        sz_mb = cache.get("size_mb", 0.0)
        path = cache.get("path")

        if sz_mb < 200.0:
            continue

        severity = "high" if sz_mb >= 1000.0 else "medium"
        reason = (
            f"Developer cache '{name}' is consuming {sz_mb:.1f} MB ({sz_mb/1024:.2f} GB). "
            "These package and build caches are safely rebuildable on demand."
        )

        findings.append(create_recommendation(
            rec_id=f"cleanup-dev-cache-{name.lower().replace(' ', '-')}",
            category="cleanup",
            severity=severity,
            title=f"Rebuildable Developer Cache: {name}",
            reason=reason,
            target=path,
            action="clear_cache_directory",
            reclaimable_bytes=sz_bytes,
            reversible=True
        ))

    return findings


def analyze_unused_applications(snapshot):
    """
    Identifies installed applications consuming significant storage that have never been
    launched or have been abandoned for > 90 days.
    """
    findings = []
    apps = snapshot.get("applications", [])

    for app in apps:
        if app.get("type") == "system":
            continue

        name = app.get("name")
        total_mb = app.get("total_size_mb", 0.0)
        app_bytes = app.get("size_bytes", 0)
        data_bytes = sum(p.get("size_mb", 0) for p in app.get("associated_paths", [])) * (1024 ** 2)
        total_bytes = app_bytes + int(data_bytes)
        last_used = app.get("last_used", "Unknown")
        path = app.get("path")

        if total_mb < 300.0:
            continue

        if last_used == "Never":
            findings.append(create_recommendation(
                rec_id=f"cleanup-unused-app-never-{name.lower().replace(' ', '-')}",
                category="cleanup",
                severity="high" if total_mb >= 1000.0 else "medium",
                title=f"Unused Application: {name} (Never Opened)",
                reason=(
                    f"'{name}' occupies {total_mb:.1f} MB ({total_mb/1024:.2f} GB) of storage "
                    "but has never been opened on this system."
                ),
                target=path,
                action="review_for_uninstall",
                reclaimable_bytes=total_bytes,
                reversible=True
            ))
        elif last_used not in ("Unknown", "None", "Running"):
            # Check if inactive > 180 days
            try:
                import datetime
                dt = datetime.datetime.strptime(last_used, "%Y-%m-%d")
                days_ago = (datetime.datetime.now() - dt).days
                if days_ago >= 180 and total_mb >= 500.0:
                    findings.append(create_recommendation(
                        rec_id=f"cleanup-unused-app-stale-{name.lower().replace(' ', '-')}",
                        category="cleanup",
                        severity="medium",
                        title=f"Abandoned Application: {name}",
                        reason=(
                            f"'{name}' occupies {total_mb:.1f} MB ({total_mb/1024:.2f} GB) "
                            f"and was last used {days_ago} days ago ({last_used})."
                        ),
                        target=path,
                        action="review_for_uninstall",
                        reclaimable_bytes=total_bytes,
                        reversible=True
                    ))
            except Exception:
                pass

    return findings


def analyze_application_cache_bloat(snapshot):
    """
    Identifies unusually large application cache directories and stale updater staging folders.
    """
    findings = []
    files_data = snapshot.get("files", {})
    caches = files_data.get("caches", [])

    for c in caches:
        name = c.get("name")
        sz_bytes = c.get("size_bytes", 0)
        sz_mb = c.get("size_mb", 0.0)
        path = c.get("path")

        if sz_mb < 400.0:
            continue

        # Check for .ShipIt updater staging bloat
        if ".ShipIt" in name or "ShipIt" in name:
            findings.append(create_recommendation(
                rec_id=f"cleanup-shipit-cache-{name.lower().replace(' ', '-')}",
                category="cleanup",
                severity="medium",
                title=f"Stale Auto-Updater Cache: {name}",
                reason=(
                    f"Auto-update staging folder '{name}' holds {sz_mb:.1f} MB of temporary installer files "
                    "left over after application updates."
                ),
                target=path,
                action="clear_cache_directory",
                reclaimable_bytes=sz_bytes,
                reversible=True
            ))
        elif sz_mb >= 1500.0:
            findings.append(create_recommendation(
                rec_id=f"cleanup-large-app-cache-{name.lower().replace(' ', '-')}",
                category="cleanup",
                severity="medium",
                title=f"Large Application Cache: {name}",
                reason=f"Application cache '{name}' has grown to {sz_mb:.1f} MB ({sz_mb/1024:.2f} GB).",
                target=path,
                action="review_app_cache",
                reclaimable_bytes=sz_bytes,
                reversible=True
            ))

    return findings


def analyze_large_stale_files(snapshot):
    """
    Identifies very large files (>= 1 GB) in user directories that are candidates for archival or review.
    """
    findings = []
    files_data = snapshot.get("files", {})
    large_files = files_data.get("large_files", [])

    for lf in large_files:
        name = lf.get("name")
        sz_bytes = lf.get("size_bytes", 0)
        sz_mb = lf.get("size_mb", 0.0)
        days_old = lf.get("days_old", 0)
        location = lf.get("location")
        path = lf.get("path")

        if sz_mb >= 1000.0:  # >= 1 GB
            severity = "high" if sz_mb >= 10000.0 else "medium"
            reason = (
                f"File '{name}' ({sz_mb:.1f} MB / {sz_mb/1024:.2f} GB) located at {location} "
                f"was modified {days_old} days ago."
            )
            findings.append(create_recommendation(
                rec_id=f"cleanup-large-file-{name.lower().replace(' ', '-').replace('.', '-')}",
                category="cleanup",
                severity=severity,
                title=f"Large File Review: {name} ({sz_mb/1024:.1f} GB)",
                reason=reason,
                target=path,
                action="review_file",
                reclaimable_bytes=sz_bytes,
                reversible=True
            ))

    return findings


def analyze_cleanup(snapshot):
    """
    Main entry point for cleanup analysis.
    Consumes snapshot data and returns prioritized cleanup recommendations.
    """
    findings = []
    findings.extend(analyze_installers_and_downloads(snapshot))
    findings.extend(analyze_developer_caches(snapshot))
    findings.extend(analyze_unused_applications(snapshot))
    findings.extend(analyze_application_cache_bloat(snapshot))
    findings.extend(analyze_large_stale_files(snapshot))
    return sort_recommendations(findings)
