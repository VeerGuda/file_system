"""
cleaners/base.py

Shared strictly read-only probe runner and safe parsing/measurement helpers for
vendor-specific and macOS cleanup inspectors.

NEVER executes destructive commands, NEVER uses shell=True, and NEVER mutates
the filesystem.
"""

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import math
import os
import re
import shutil
import stat
import subprocess
from typing import Any, Dict, FrozenSet, Optional, Sequence, Tuple

ALLOWED_READONLY_COMMANDS: Dict[str, FrozenSet[Tuple[str, ...]]] = {
    "brew": frozenset({
        ("--cache",),
        ("cleanup", "--dry-run"),
        ("--version",),
    }),
    "npm": frozenset({
        ("config", "get", "cache"),
        ("--version",),
    }),
    "docker": frozenset({
        ("system", "df"),
        ("system", "df", "-v"),
        ("system", "df", "--format", "{{json .}}"),
        ("version", "--format", "{{.Server.Version}}"),
    }),
    "pip": frozenset({
        ("cache", "dir"),
        ("cache", "info"),
        ("--version",),
    }),
    "pip3": frozenset({
        ("cache", "dir"),
        ("cache", "info"),
        ("--version",),
    }),
    "uv": frozenset({
        ("cache", "dir"),
        ("--version",),
    }),
    "pnpm": frozenset({
        ("store", "path"),
        ("--version",),
    }),
    "yarn": frozenset({
        ("cache", "dir"),
        ("--version",),
    }),
    "xcrun": frozenset({
        ("simctl", "list", "devices", "unavailable", "--json"),
    }),
}

FORBIDDEN_FLAGS: FrozenSet[str] = frozenset({
    "--force",
    "-f",
    "--all",
    "-a",
    "--volumes",
})

_SIZE_UNITS: Dict[str, int] = {
    "b": 1,
    "byte": 1,
    "bytes": 1,
    "kb": 1000,
    "mb": 1000 ** 2,
    "gb": 1000 ** 3,
    "tb": 1000 ** 4,
    "pb": 1000 ** 5,
    "kib": 1024,
    "mib": 1024 ** 2,
    "gib": 1024 ** 3,
    "tib": 1024 ** 4,
    "pib": 1024 ** 5,
}

_HUMAN_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?|\.\d+)\s*([A-Za-z]+)$")


@dataclass(frozen=True)
class CommandOutput:
    """Structured result returned by run_readonly_probe."""

    executable: str
    resolved_path: Optional[str]
    args: Tuple[str, ...]
    returncode: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "executable": self.executable,
            "resolved_path": self.resolved_path,
            "args": list(self.args),
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "not_found": self.not_found,
            "error": self.error,
        }


def _validate_readonly_command(
    executable: str,
    args: Sequence[str],
) -> Tuple[str, Tuple[str, ...]]:
    if not isinstance(executable, str) or executable not in ALLOWED_READONLY_COMMANDS:
        raise ValueError(
            f"Executable {executable!r} is not explicitly allowlisted for read-only probes"
        )

    if isinstance(args, (str, bytes, bytearray)) or not isinstance(args, Sequence):
        raise ValueError("args must be a sequence of strings")

    args_tuple = tuple(args)
    if not all(isinstance(arg, str) for arg in args_tuple):
        raise ValueError("Every argument in args must be a str")

    for arg in args_tuple:
        if arg in FORBIDDEN_FLAGS:
            raise ValueError(
                f"Forbidden flag {arg!r} is never permitted in read-only probes"
            )

    if args_tuple not in ALLOWED_READONLY_COMMANDS[executable]:
        raise ValueError(
            f"Command {(executable, *args_tuple)!r} is not in ALLOWED_READONLY_COMMANDS"
        )

    return executable, args_tuple


def _coerce_and_truncate(raw: Any, max_chars: int) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    return text[:max_chars]


def run_readonly_probe(
    executable: str,
    args: Sequence[str],
    timeout: float = 10.0,
    max_output_chars: int = 200_000,
) -> CommandOutput:
    """
    Execute an explicitly allowlisted read-only command via subprocess without a shell.

    Raises ValueError immediately if the executable or arguments are not in
    ALLOWED_READONLY_COMMANDS or if any argument is in FORBIDDEN_FLAGS.
    """
    exe, args_tuple = _validate_readonly_command(executable, args)

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0.0
    ):
        raise ValueError("timeout must be a positive finite number")

    if isinstance(max_output_chars, bool) or not isinstance(max_output_chars, int) or max_output_chars < 0:
        raise ValueError("max_output_chars must be a non-negative int")

    resolved = shutil.which(exe)
    if resolved is None:
        return CommandOutput(
            executable=exe,
            resolved_path=None,
            args=args_tuple,
            returncode=None,
            stdout="",
            stderr="",
            timed_out=False,
            not_found=True,
            error=f"Executable not found on PATH: {exe}",
        )

    try:
        completed = subprocess.run(
            [resolved, *args_tuple],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return CommandOutput(
            executable=exe,
            resolved_path=resolved,
            args=args_tuple,
            returncode=None,
            stdout=_coerce_and_truncate(exc.stdout, max_output_chars),
            stderr=_coerce_and_truncate(exc.stderr, max_output_chars),
            timed_out=True,
            not_found=False,
            error=f"Read-only probe timed out after {timeout}s",
        )
    except (OSError, UnicodeError) as exc:
        return CommandOutput(
            executable=exe,
            resolved_path=resolved,
            args=args_tuple,
            returncode=None,
            stdout="",
            stderr="",
            timed_out=False,
            not_found=False,
            error=str(exc),
        )

    return CommandOutput(
        executable=exe,
        resolved_path=resolved,
        args=args_tuple,
        returncode=completed.returncode,
        stdout=_coerce_and_truncate(completed.stdout, max_output_chars),
        stderr=_coerce_and_truncate(completed.stderr, max_output_chars),
        timed_out=False,
        not_found=False,
        error=None,
    )


def parse_human_size(text: str) -> Optional[int]:
    """
    Safely parse human-readable byte sizes (decimal SI KB/MB/GB/TB = 1000^n or
    binary IEC KiB/MiB/GiB/TiB = 1024^n). Returns None on invalid, negative,
    or non-finite input.
    """
    if not isinstance(text, str):
        return None
    cleaned = text.strip()
    if not cleaned or len(cleaned) > 64:
        return None

    match = _HUMAN_SIZE_RE.match(cleaned)
    if not match:
        return None

    num_str, unit_str = match.group(1), match.group(2).lower()
    multiplier = _SIZE_UNITS.get(unit_str)
    if multiplier is None:
        return None

    try:
        value = Decimal(num_str)
    except InvalidOperation:
        return None

    if not value.is_finite() or value < 0:
        return None

    scaled = value * Decimal(multiplier)
    if not scaled.is_finite() or scaled < 0:
        return None

    return int(round(scaled))


def lookup_precomputed_size(
    path: str,
    precomputed_sizes: Optional[Dict[str, int]],
) -> Optional[int]:
    """
    Look up a non-negative precomputed byte size for `path`, checking the raw,
    normalized, and resolved paths. Callers must enforce path protection and
    symlink/lstat checks before trusting a returned size.
    """
    if not isinstance(precomputed_sizes, dict) or not precomputed_sizes:
        return None
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return None

    candidates = [path, os.path.normpath(path)]
    try:
        resolved = os.path.normpath(os.path.realpath(path))
        if resolved not in candidates:
            candidates.append(resolved)
    except OSError:
        pass

    for key in candidates:
        val = precomputed_sizes.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    return None


def measure_directory_bytes(path: str) -> int:
    """
    Compute the logical byte size of a file or directory strictly read-only
    using os.scandir with follow_symlinks=False.

    Never follows symlinks and returns 0 safely on missing or unreadable paths.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return 0

    try:
        root_stat = os.lstat(path)
    except OSError:
        return 0

    if stat.S_ISLNK(root_stat.st_mode):
        return 0
    if stat.S_ISREG(root_stat.st_mode):
        return max(0, int(root_stat.st_size))
    if not stat.S_ISDIR(root_stat.st_mode):
        return 0

    total = 0
    stack = [path]

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            entry_stat = entry.stat(follow_symlinks=False)
                            total += max(0, int(entry_stat.st_size))
                    except OSError:
                        continue
        except OSError:
            continue

    return total
