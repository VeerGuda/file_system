"""
Analysis/windows_policy.py

Independent, conservative Windows Tier-D protection policy and read-only
temp/cache path classifier.

Uses `ntpath` and `PureWindowsPath` exclusively so Windows path normalization
and policy checks behave identically when executed on macOS, Linux, or Windows.
Strictly read-only — never touches the filesystem.
"""

import ntpath
from pathlib import PureWindowsPath
import re
from typing import Optional, Tuple

WINDOWS_RESERVED_DEVICE_NAMES = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
})

# Protected system directories under any drive root (<drive>\<entry>).
WINDOWS_PROTECTED_SYSTEM_ROOTS: Tuple[str, ...] = (
    "Windows",
    "Program Files",
    "Program Files (x86)",
    r"ProgramData\Microsoft",
    "System Volume Information",
    "Recovery",
    "Boot",
    "PerfLogs",
    "$Recycle.Bin",
)

# Exact-match top-level roots under any drive that must never be targeted directly.
WINDOWS_PROTECTED_EXACT_DRIVE_DIRS: Tuple[str, ...] = (
    "Users",
)

# Protected personal, credential, and browser profile subtrees under a user profile.
WINDOWS_PROTECTED_USER_SUBDIRS: Tuple[str, ...] = (
    "Documents",
    "Desktop",
    "Pictures",
    "Videos",
    "Music",
    "OneDrive",
    "Contacts",
    "Favorites",
    "Saved Games",
    r"AppData\Roaming\Microsoft\Protect",
    r"AppData\Roaming\Microsoft\Credentials",
    r"AppData\Local\Microsoft\Credentials",
    r"AppData\Roaming\Microsoft\Crypto",
    ".ssh",
    ".gnupg",
    r"AppData\Local\Google\Chrome\User Data",
    r"AppData\Local\Microsoft\Edge\User Data",
    r"AppData\Roaming\Mozilla\Firefox\Profiles",
)

# Exact-match AppData container roots that must never be targeted as a whole.
WINDOWS_PROTECTED_EXACT_USER_DIRS: Tuple[str, ...] = (
    "AppData",
    r"AppData\Local",
    r"AppData\LocalLow",
    r"AppData\Roaming",
)

# User-profile-relative safe temp/cache roots for read-only classification.
WINDOWS_SAFE_TEMP_ROOTS: Tuple[str, ...] = (
    r"AppData\Local\Temp",
    r"AppData\Local\CrashDumps",
    r"AppData\Local\Microsoft\Windows\INetCache",
    r"AppData\Local\pip\cache",
    r"AppData\Local\npm-cache",
    r"AppData\Roaming\npm-cache",
    r"AppData\Local\Yarn\Cache",
    r"AppData\Local\pnpm-store",
    r"AppData\Local\uv\cache",
)

_RECOGNIZED_CACHE_LEAF_DIRS = frozenset({
    "cache",
    "caches",
    "cache_data",
    "code cache",
    "gpucache",
    "temp",
})

_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:\\")
_DRIVE_ONLY_RE = re.compile(r"^[A-Za-z]:$")


def _has_win_traversal(raw_path: str) -> bool:
    parts = raw_path.replace("/", "\\").split("\\")
    return ".." in parts


def _is_win32_device_or_extended_path(raw_path: str) -> bool:
    slashed = raw_path.replace("/", "\\")
    return slashed.startswith("\\\\?\\") or slashed.startswith("\\\\.\\")


def _is_unc_path(raw_path: str) -> bool:
    slashed = raw_path.replace("/", "\\")
    return slashed.startswith("\\\\")


def _find_reserved_device_name(parts: Tuple[str, ...]) -> Optional[str]:
    for part in parts:
        if not part or part.endswith("\\") or ":" in part:
            continue
        # Windows strips trailing spaces/dots and treats NAME.ext as reserved device NAME.
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in WINDOWS_RESERVED_DEVICE_NAMES:
            return part
    return None


def _normalize_windows_drive_path(raw_path: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Validate and normalize a raw Windows path string without touching the OS.

    Returns `(normalized_path, error_reason)`. When `error_reason` is not None,
    the path is invalid/unsafe and must be treated as protected (fail closed).
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None, "Empty or invalid Windows path"

    if "\x00" in raw_path:
        return None, "Windows path contains null byte"

    if _is_win32_device_or_extended_path(raw_path):
        return None, "Win32 device or extended-length path is protected"

    if _is_unc_path(raw_path):
        return None, "UNC network path is protected"

    if _has_win_traversal(raw_path):
        return None, "Windows path contains parent directory traversal ('..')"

    slashed = raw_path.replace("/", "\\")
    if _DRIVE_ONLY_RE.match(slashed):
        return slashed.upper() + "\\", None

    if not _DRIVE_ABS_RE.match(slashed):
        return None, "Windows path must be an absolute drive path (e.g. C:\\...)"

    # Reject alternate data streams or stray colons outside the drive prefix.
    if ":" in slashed[2:]:
        return None, "Windows path contains unexpected colon outside drive prefix"

    norm = ntpath.normpath(slashed)
    drive, tail = ntpath.splitdrive(norm)
    if not drive or not tail.startswith("\\"):
        return None, "Windows path must be an absolute drive path"

    norm = drive.upper() + tail
    pwp = PureWindowsPath(norm)
    for part in pwp.parts[1:]:
        if part.endswith(".") or part.endswith(" "):
            return None, f"Windows path component has trailing dot or space: {part!r}"
    reserved = _find_reserved_device_name(pwp.parts[1:])
    if reserved is not None:
        return None, f"Windows path contains reserved device name: {reserved}"

    return norm, None


def _is_same_or_descendant_win(path_lower: str, root_lower: str) -> bool:
    r = root_lower.rstrip("\\")
    return path_lower == r or path_lower.startswith(r + "\\")


def _extract_user_relative_path(
    norm_path: str,
    user_profile: Optional[str],
) -> Tuple[bool, Optional[str]]:
    """
    Determine whether `norm_path` is a user profile root or inside one.

    Returns `(is_profile_root, relative_subpath_or_None)`.
    Checks explicit `user_profile` first, then falls back to `<drive>\\Users\\<user>`.
    """
    path_lower = norm_path.lower()

    if user_profile is not None:
        prof_norm, prof_err = _normalize_windows_drive_path(user_profile)
        if prof_err is None and prof_norm is not None:
            prof_lower = prof_norm.rstrip("\\").lower()
            if path_lower == prof_lower:
                return True, ""
            if path_lower.startswith(prof_lower + "\\"):
                return False, norm_path[len(prof_lower) + 1:]

    # Generic `<drive>\Users\<username>` check so personal/credential dirs of any
    # local user account remain protected even when user_profile is omitted.
    parts = PureWindowsPath(norm_path).parts
    # parts[0] is e.g. 'C:\\', parts[1] is 'Users', parts[2] is '<username>'
    if len(parts) >= 3 and parts[1].lower() == "users":
        if len(parts) == 3:
            return True, ""
        return False, "\\".join(parts[3:])

    return False, None


def _match_protected_user_subdir(rel_path: str) -> Optional[str]:
    rel_lower = rel_path.strip("\\").lower()
    if not rel_lower:
        return None

    first_segment = rel_lower.split("\\", 1)[0]
    if first_segment == "onedrive" or first_segment.startswith("onedrive - "):
        return "OneDrive"

    for subdir in WINDOWS_PROTECTED_USER_SUBDIRS:
        if _is_same_or_descendant_win(rel_lower, subdir.lower()):
            return subdir

    for exact_dir in WINDOWS_PROTECTED_EXACT_USER_DIRS:
        if rel_lower == exact_dir.lower():
            return exact_dir

    return None


def is_windows_protected_path(
    path: str,
    user_profile: Optional[str] = None,
    system_drive: str = "C:",
) -> Tuple[bool, Optional[str]]:
    """
    Return `(True, reason)` if `path` is protected under the conservative
    Windows Tier-D policy, or `(False, None)` otherwise.

    Works identically on macOS, Linux, and Windows via `ntpath`/`PureWindowsPath`.
    """
    norm_path, err = _normalize_windows_drive_path(path)
    if err is not None or norm_path is None:
        return True, err or "Invalid Windows path"

    # Normalize system_drive parameter for validation (policy protects system
    # roots on both the path's own drive and system_drive).
    _ = system_drive  # System roots are enforced across all drive letters.

    drive, tail = ntpath.splitdrive(norm_path)
    if tail == "\\":
        return True, f"Drive root '{drive}\\' is protected"

    path_lower = norm_path.lower()
    drive_lower = drive.lower()

    for exact_dir in WINDOWS_PROTECTED_EXACT_DRIVE_DIRS:
        if path_lower == f"{drive_lower}\\{exact_dir.lower()}":
            return True, f"System directory root '{drive}\\{exact_dir}' is protected"

    for sys_root in WINDOWS_PROTECTED_SYSTEM_ROOTS:
        root_lower = f"{drive_lower}\\{sys_root.lower()}"
        if _is_same_or_descendant_win(path_lower, root_lower):
            return True, f"Path is inside protected Windows system root: {drive}\\{sys_root}"

    is_profile_root, rel_path = _extract_user_relative_path(norm_path, user_profile)
    if is_profile_root:
        return True, "User profile root directory is protected"

    if rel_path is not None:
        matched_subdir = _match_protected_user_subdir(rel_path)
        if matched_subdir is not None:
            return True, f"Path is inside protected Windows user directory: {matched_subdir}"

    return False, None


def is_windows_temp_or_cache_path(
    path: str,
    user_profile: Optional[str] = None,
) -> bool:
    """
    Read-only classifier returning True if `path` resides in a recognized
    Windows user temp or cache location (e.g. AppData\\Local\\Temp or a
    recognized Cache subdirectory).

    Always returns False for invalid, traversal, UNC, device, reserved-name,
    system-root, or credential/personal paths.
    """
    norm_path, err = _normalize_windows_drive_path(path)
    if err is not None or norm_path is None:
        return False

    drive, tail = ntpath.splitdrive(norm_path)
    if tail == "\\":
        return False

    path_lower = norm_path.lower()
    drive_lower = drive.lower()
    for sys_root in WINDOWS_PROTECTED_SYSTEM_ROOTS:
        if _is_same_or_descendant_win(path_lower, f"{drive_lower}\\{sys_root.lower()}"):
            return False

    is_profile_root, rel_path = _extract_user_relative_path(norm_path, user_profile)
    if is_profile_root or not rel_path:
        return False

    rel_lower = rel_path.strip("\\").lower()

    # Never classify personal or credential subtrees as temp/cache.
    for blocked in (
        "documents",
        "desktop",
        "pictures",
        "videos",
        "music",
        "onedrive",
        "contacts",
        "favorites",
        "saved games",
        r"appdata\roaming\microsoft\protect",
        r"appdata\roaming\microsoft\credentials",
        r"appdata\local\microsoft\credentials",
        r"appdata\roaming\microsoft\crypto",
        ".ssh",
        ".gnupg",
    ):
        if _is_same_or_descendant_win(rel_lower, blocked):
            return False

    for safe_root in WINDOWS_SAFE_TEMP_ROOTS:
        if _is_same_or_descendant_win(rel_lower, safe_root.lower()):
            return True

    # Recognize explicit Cache / Code Cache / GPUCache subdirectories inside AppData\Local
    # (including browser cache subdirs when classified read-only outside Tier-D).
    if rel_lower.startswith("appdata\\local\\"):
        rel_parts = rel_lower.split("\\")[2:]
        if any(part in _RECOGNIZED_CACHE_LEAF_DIRS for part in rel_parts):
            return True

    return False


__all__ = [
    "WINDOWS_RESERVED_DEVICE_NAMES",
    "WINDOWS_PROTECTED_SYSTEM_ROOTS",
    "WINDOWS_PROTECTED_USER_SUBDIRS",
    "WINDOWS_SAFE_TEMP_ROOTS",
    "is_windows_protected_path",
    "is_windows_temp_or_cache_path",
]
