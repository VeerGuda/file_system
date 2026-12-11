"""
Static fixture data representing realistic scenarios, independent of the host machine.

Scenarios: normal app, resource-heavy app, orphaned startup item, unsigned app,
old installer, large cache, stale app, Intel/Rosetta app, missing executable.
"""

import copy
import datetime

MB = 1024 ** 2
GB = 1024 ** 3


def days_ago(n):
    return (datetime.datetime.now() - datetime.timedelta(days=n)).strftime("%Y-%m-%d")


# --------------------------------------------------------------------------- apps

def normal_app():
    return {
        "name": "Notes Plus", "version": "2.1", "bundle_id": "com.example.notesplus",
        "path": "/Applications/Notes Plus.app", "app_size_mb": 120.0, "data_size_mb": 10.0,
        "total_size_mb": 130.0, "architecture": "Apple Silicon (arm64)", "type": "user_app",
        "developer": "Example Corp", "last_modified": days_ago(20), "min_os": "13.0",
        "associated_paths": [{"path": "/Users/u/Library/Caches/com.example.notesplus", "size_mb": 10.0}],
        "last_used": days_ago(1),
    }


def resource_heavy_app():
    app = normal_app()
    app.update({"name": "Chromium", "bundle_id": "org.chromium.Chromium",
                "path": "/Applications/Chromium.app", "developer": "The Chromium Authors"})
    return app


def unsigned_app():
    app = normal_app()
    app.update({"name": "Homebrewed Tool", "bundle_id": "dev.local.tool",
                "path": "/Applications/Homebrewed Tool.app", "developer": "Unknown / Unsigned"})
    return app


def stale_app():
    app = normal_app()
    app.update({"name": "Old Editor", "bundle_id": "com.old.editor",
                "path": "/Applications/Old Editor.app", "app_size_mb": 900.0,
                "total_size_mb": 900.0, "associated_paths": [], "last_used": days_ago(800)})
    return app


def never_used_app():
    app = stale_app()
    app.update({"name": "Big Suite", "bundle_id": "com.big.suite",
                "path": "/Applications/Big Suite.app", "total_size_mb": 2048.0, "last_used": "Never"})
    return app


def rosetta_app():
    app = normal_app()
    app.update({"name": "Legacy Intel", "bundle_id": "com.legacy.intel",
                "path": "/Applications/Legacy Intel.app", "architecture": "Intel (x86_64)"})
    return app


def system_app():
    app = never_used_app()
    app.update({"name": "Chess", "path": "/System/Applications/Chess.app", "type": "system",
                "developer": "Unknown / Unsigned", "architecture": "Intel (x86_64)"})
    return app


# ----------------------------------------------------------------------- processes

def processes():
    return [
        {"pid": 1, "ppid": 0, "cpu": 0.1, "mem": 0.2, "command": "/sbin/launchd"},
        {"pid": 100, "ppid": 1, "cpu": 30.0, "mem": 12.0,
         "command": "/Applications/Chromium.app/Contents/MacOS/Chromium"},
        {"pid": 101, "ppid": 100, "cpu": 15.0, "mem": 8.0,
         "command": "/Applications/Chromium.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"},
        {"pid": 102, "ppid": 100, "cpu": 5.0, "mem": 10.0,
         "command": "/Applications/Chromium.app/Contents/MacOS/Chromium"},
        {"pid": 200, "ppid": 1, "cpu": 0.5, "mem": 1.0,
         "command": "/Applications/Notes Plus.app/Contents/MacOS/Notes Plus"},
        {"pid": 300, "ppid": 1, "cpu": 0.0, "mem": 0.1, "command": "/usr/libexec/syslogd"},
        {"pid": 400, "ppid": 1, "cpu": 2.0, "mem": 0.5, "command": "/usr/local/bin/syncagent"},
    ]


# ------------------------------------------------------------------------- startup

def startup_entry(**overrides):
    entry = {
        "label": "com.example.syncagent",
        "plist_path": "/Users/u/Library/LaunchAgents/com.example.syncagent.plist",
        "filename": "com.example.syncagent.plist", "type": "user_agent",
        "command": "/usr/local/bin/syncagent --daemon", "executable": "/usr/local/bin/syncagent",
        "binary_exists": True, "run_at_load": True, "keep_alive": False, "disabled": False,
        "developer": "Example Corp", "pid": None, "status_code": 0,
        "cpu": 0.0, "mem": 0.0, "is_running": False,
    }
    entry.update(overrides)
    return entry


def orphaned_startup_entry():
    """Orphaned startup item with a missing executable."""
    return startup_entry(
        label="com.removed.updater",
        plist_path="/Users/u/Library/LaunchAgents/com.removed.updater.plist",
        filename="com.removed.updater.plist",
        command="/Applications/Removed.app/Contents/MacOS/updater",
        executable="/Applications/Removed.app/Contents/MacOS/updater",
        binary_exists=False, developer="Missing Binary",
    )


# --------------------------------------------------------------------------- files

def old_installer():
    return {"name": "OldApp.dmg", "path": "/Users/u/Downloads/OldApp.dmg",
            "size_mb": 400.0, "size_bytes": 400 * MB, "days_old": 200, "modified": days_ago(200)}


def large_cache():
    return {"name": "com.spotify.client", "path": "/Users/u/Library/Caches/com.spotify.client",
            "size_mb": 2048.0, "size_bytes": 2 * GB}


def files_data():
    return {
        "summary": {},
        "caches": [large_cache()],
        "downloads": {"total_bytes": 400 * MB, "total_size_mb": 400.0,
                      "installers": [old_installer()], "archives": [], "old_files": [old_installer()]},
        "developer_caches": [{"name": "npm Cache", "path": "/Users/u/.npm",
                              "size_mb": 1500.0, "size_bytes": 1500 * MB}],
        "logs": [], "trash": [],
        "large_files": [{"name": "backup.zip", "path": "/Users/u/Documents/backup.zip",
                         "location": "~/Documents/backup.zip", "size_mb": 12000.0,
                         "size_bytes": 12000 * MB, "days_old": 400, "modified": days_ago(400)}],
    }


# ------------------------------------------------------------------------ snapshot

def system_data(**overrides):
    data = {
        "cpu_percent": 12.0,
        "memory": {"used_percent": 60.0, "compressed_gb": 1.0, "total_gb": 16.0, "used_gb": 9.6},
        "disk": {"used_percent": 50.0, "free_gb": 200.0},
        "uptime": {"days": 2},
    }
    data.update(overrides)
    return data


def snapshot(**overrides):
    snap = {
        "timestamp": "2026-12-11T00:00:00",
        "system": system_data(),
        "processes": processes(),
        "grouped_apps": [],
        "applications": [normal_app(), resource_heavy_app(), unsigned_app(), stale_app(),
                         never_used_app(), rosetta_app(), system_app()],
        "application_inventory": [],
        "startup_entries": [startup_entry(), orphaned_startup_entry()],
        "files": files_data(),
    }
    snap.update(overrides)
    return copy.deepcopy(snap)
