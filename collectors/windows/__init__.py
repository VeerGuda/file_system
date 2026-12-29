"""
collectors/windows/__init__.py

WindowsCollector facade implementing collectors.base.PlatformCollector and
delegating to read-only Windows sub-collectors.
"""

from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, List

from collectors.windows.files import get_file_cleanup_snapshot
from collectors.windows.processes import get_processes
from collectors.windows.security import (
    get_defender_detections,
    get_windows_event_log_summary,
    get_windows_security_posture,
)
from collectors.windows.services import get_windows_services
from collectors.windows.software import get_installed_software
from collectors.windows.startup import get_startup_items
from collectors.windows.system_stats import get_system_stats


def _call_with_accepted_kwargs(func: Callable[..., Any], kwargs: Dict[str, Any]) -> Any:
    """Forward only keyword arguments accepted by func's signature."""
    if not kwargs:
        return func()
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return func(**kwargs)

    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return func(**kwargs)

    filtered = {
        k: v
        for k, v in kwargs.items()
        if k in sig.parameters
        and sig.parameters[k].kind
        in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return func(**filtered)


class WindowsCollector:
    """Read-only PlatformCollector implementation for Windows."""

    platform_name: str = "windows"

    def get_system_stats(self, **kwargs: Any) -> Dict[str, Any]:
        return _call_with_accepted_kwargs(get_system_stats, kwargs)

    def get_processes(self, **kwargs: Any) -> Any:
        return _call_with_accepted_kwargs(get_processes, kwargs)

    def get_startup_items(self, **kwargs: Any) -> Any:
        return _call_with_accepted_kwargs(get_startup_items, kwargs)

    def get_installed_software(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return _call_with_accepted_kwargs(get_installed_software, kwargs)

    def get_file_cleanup_snapshot(self, **kwargs: Any) -> Dict[str, Any]:
        return _call_with_accepted_kwargs(get_file_cleanup_snapshot, kwargs)

    def get_services(self, **kwargs: Any) -> Dict[str, Any]:
        return _call_with_accepted_kwargs(get_windows_services, kwargs)

    def get_security_posture(self, **kwargs: Any) -> Dict[str, Any]:
        return _call_with_accepted_kwargs(get_windows_security_posture, kwargs)

    def get_defender_detections(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return _call_with_accepted_kwargs(get_defender_detections, kwargs)

    def get_event_log_summary(self, **kwargs: Any) -> Dict[str, Any]:
        return _call_with_accepted_kwargs(get_windows_event_log_summary, kwargs)


__all__ = ["WindowsCollector"]
