"""
collectors/macos/__init__.py

Thin macOS adapter wrapping the existing read-only System_Inspector collectors.
"""

from typing import Any

from System_Inspector.files import get_file_cleanup_snapshot
from System_Inspector.processes import get_processes
from System_Inspector.software import get_installed_software
from System_Inspector.startup import get_startup_items
from System_Inspector.system_stats import get_system_stats


class MacOSCollector:
    """PlatformCollector implementation backed by System_Inspector."""

    platform_name: str = "macos"

    def get_system_stats(self, **kwargs: Any) -> dict:
        return get_system_stats(**kwargs)

    def get_processes(self, **kwargs: Any) -> Any:
        return get_processes(**kwargs)

    def get_startup_items(self, **kwargs: Any) -> Any:
        return get_startup_items(**kwargs)

    def get_installed_software(self, **kwargs: Any) -> list:
        return get_installed_software(**kwargs)

    def get_file_cleanup_snapshot(self, **kwargs: Any) -> dict:
        return get_file_cleanup_snapshot(**kwargs)


__all__ = ["MacOSCollector"]
