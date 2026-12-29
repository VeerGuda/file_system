"""
collectors/__init__.py

Platform collector factory and public exports.
"""

import sys
from typing import Optional

from collectors.base import PlatformCollector
from collectors.macos import MacOSCollector


def get_platform_collector(platform_name: Optional[str] = None) -> PlatformCollector:
    """
    Return the PlatformCollector for the requested platform (or current OS when None).

    Accepts 'macos'/'darwin' and 'windows'/'win32' (case-insensitive).
    Raises NotImplementedError for unsupported platforms.
    """
    target = sys.platform if platform_name is None else platform_name
    if not isinstance(target, str) or not target.strip():
        raise NotImplementedError(f"Unsupported platform: {platform_name!r}")

    normalized = target.strip().lower()
    if normalized in ("macos", "darwin"):
        return MacOSCollector()

    if normalized in ("windows", "win32"):
        try:
            from collectors.windows import WindowsCollector
        except ImportError as exc:
            raise NotImplementedError(
                "Windows collector is not available in this installation"
            ) from exc
        return WindowsCollector()

    raise NotImplementedError(f"Unsupported platform: {target!r}")


__all__ = [
    "PlatformCollector",
    "MacOSCollector",
    "get_platform_collector",
]
