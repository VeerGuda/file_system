"""
Actions/lock.py

Cross-platform non-blocking advisory/mandatory file locking helpers.

Uses `fcntl.flock` on POSIX, `msvcrt.locking` on Windows, and a safe no-op
fallback if neither OS locking module is available.
"""

import contextlib
import errno
import math
import os
import stat
import time
from typing import Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX platforms
    msvcrt = None  # type: ignore[assignment]

_POSIX_CONTENTION_ERRNOS = frozenset({
    errno.EACCES,
    errno.EAGAIN,
    getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
})

_WINDOWS_CONTENTION_ERRNOS = frozenset({
    errno.EACCES,
    errno.EAGAIN,
    getattr(errno, "EDEADLK", errno.EACCES),
})


def acquire_file_lock(fd: int) -> None:
    """
    Acquire a non-blocking exclusive lock on open file descriptor `fd`.

    Raises `BlockingIOError` if the lock is currently held by another process
    or handle.
    """
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if isinstance(exc, BlockingIOError) or exc.errno in _POSIX_CONTENTION_ERRNOS:
                raise BlockingIOError(
                    exc.errno or errno.EAGAIN, "File lock is already held"
                ) from exc
            raise
        return

    if msvcrt is not None:
        # msvcrt.locking locks relative to the current file offset; pin to byte 0.
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            winerror = getattr(exc, "winerror", None)
            if (
                isinstance(exc, BlockingIOError)
                or exc.errno in _WINDOWS_CONTENTION_ERRNOS
                or winerror == 33  # ERROR_LOCK_VIOLATION
            ):
                raise BlockingIOError(
                    exc.errno or errno.EACCES, "File lock is already held"
                ) from exc
            raise
        return

    # Clean fallback when neither fcntl nor msvcrt is available.
    return None


def release_file_lock(fd: int) -> None:
    """Release an exclusive lock previously acquired on file descriptor `fd`."""
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return

    if msvcrt is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        return

    return None


@contextlib.contextmanager
def file_lock(
    lock_path: str,
    timeout: float = 0.0,
    poll_interval: float = 0.05,
) -> Iterator[str]:
    """
    Context manager acquiring an exclusive file lock on `lock_path`.

    When `timeout == 0.0` (default), raises `BlockingIOError` immediately on
    contention. When `timeout > 0.0`, retries until `timeout` seconds elapse and
    raises `TimeoutError` if still contested. Never follows a symlink lock file.
    """
    if not isinstance(lock_path, str) or not lock_path.strip() or "\x00" in lock_path:
        raise ValueError("lock_path must be a non-empty string without null bytes")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) < 0.0
    ):
        raise ValueError("timeout must be a non-negative finite number")
    if (
        isinstance(poll_interval, bool)
        or not isinstance(poll_interval, (int, float))
        or not math.isfinite(float(poll_interval))
        or float(poll_interval) <= 0.0
    ):
        raise ValueError("poll_interval must be a positive finite number")

    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, open_flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Lock file path must not be a symbolic link: '{lock_path}'") from exc
        if exc.errno == errno.EISDIR:
            raise ValueError(f"Lock file path must not be a directory: '{lock_path}'") from exc
        raise

    acquired = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Lock file path must be a regular file: '{lock_path}'")

        deadline = time.monotonic() + float(timeout)
        while True:
            try:
                acquire_file_lock(fd)
                acquired = True
                break
            except BlockingIOError:
                if float(timeout) == 0.0:
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise TimeoutError(
                        f"Timed out after {timeout:.2f}s waiting for lock '{lock_path}'"
                    ) from None
                time.sleep(min(float(poll_interval), remaining))

        yield lock_path
    finally:
        if acquired:
            try:
                release_file_lock(fd)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


__all__ = [
    "acquire_file_lock",
    "release_file_lock",
    "file_lock",
]
