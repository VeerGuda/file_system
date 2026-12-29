"""
collectors/base.py

OS-independent protocol defining the read-only system collector interface.
"""

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class PlatformCollector(Protocol):
    """Read-only system collector contract implemented per supported platform."""

    platform_name: str

    def get_system_stats(self, **kwargs: Any) -> dict: ...

    def get_processes(self, **kwargs: Any) -> Any: ...

    def get_startup_items(self, **kwargs: Any) -> Any: ...

    def get_installed_software(self, **kwargs: Any) -> list: ...

    def get_file_cleanup_snapshot(self, **kwargs: Any) -> dict: ...
