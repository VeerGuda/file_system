"""
models/scan_session.py

OS-independent scan session model and symlink-safe, atomic persistence for
binding proposed cleanup actions to a specific point-in-time scan snapshot.

Persisted session files are NEVER trusted as execution instructions: every
loaded session is strictly schema-validated and every proposed action is
re-parsed through ProposedAction.from_dict().
"""

import copy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import errno
import json
import math
import os
import re
import stat
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple
import uuid

from Actions.models import ProposedAction
from Analysis.policy import (
    _canonicalize_parent,
    _has_raw_parent_traversal,
    _is_strict_descendant,
    _normalize_path,
    _resolve_home_roots,
    _safe_realpath,
    check_path_protection,
)

SESSION_SCHEMA_VERSION = 1
DEFAULT_SESSION_TTL_SECONDS = 1800
VALID_SESSION_STATUSES = frozenset({"active", "expired", "invalidated"})

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TRANSIENT_SNAPSHOT_KEYS = frozenset({"process_tree"})


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not allowed")


def _validate_session_id(session_id: Any) -> str:
    if (
        not isinstance(session_id, str)
        or not session_id
        or "\x00" in session_id
        or "/" in session_id
        or "\\" in session_id
        or ".." in session_id
        or _SESSION_ID_RE.match(session_id) is None
    ):
        raise ValueError(
            f"Invalid session_id {session_id!r}; must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$ "
            "without path separators or '..'"
        )
    return session_id


def _parse_iso_timestamp(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Session field '{field_name}' must be a non-empty ISO-8601 timestamp string")
    cleaned = value.strip()
    if "T" not in cleaned and "t" not in cleaned and " " not in cleaned:
        raise ValueError(f"Session field '{field_name}' must include date and time: {value!r}")
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp for '{field_name}': {value!r}") from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _coerce_now(now: Optional[Any] = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc)
    if isinstance(now, str):
        return _parse_iso_timestamp(now, "now")
    raise ValueError("now must be a datetime, ISO-8601 string, or None")


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_dict_list(items: Any, field_name: str) -> List[Dict[str, Any]]:
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError(f"Session field '{field_name}' must be a list of dicts")
    return copy.deepcopy(items)


def _validate_and_normalize_actions(items: Any) -> List[Dict[str, Any]]:
    if not isinstance(items, list):
        raise ValueError("Session field 'proposed_actions' must be a list")
    normalized: List[Dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            raise ValueError(f"Session proposed_actions[{idx}] must be a dict")
        action = ProposedAction.from_dict(entry)
        action_dict = action.to_dict()
        action_dict["metadata"] = copy.deepcopy(action.metadata)
        normalized.append(action_dict)
    return normalized


@dataclass
class ScanSession:
    """Represents a persisted scan snapshot and its bound proposed cleanup actions."""

    session_id: str
    schema_version: int = SESSION_SCHEMA_VERSION
    created_at: str = ""
    expires_at: str = ""
    platform: str = "macos"
    scan_mode: str = "deep"
    snapshot: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[Dict[str, Any]] = field(default_factory=list)
    proposed_actions: List[Dict[str, Any]] = field(default_factory=list)
    execution_results: List[Dict[str, Any]] = field(default_factory=list)
    status: str = "active"

    def __post_init__(self) -> None:
        _validate_session_id(self.session_id)

        if (
            isinstance(self.schema_version, bool)
            or not isinstance(self.schema_version, int)
            or self.schema_version != SESSION_SCHEMA_VERSION
        ):
            raise ValueError(
                f"Unsupported session schema_version {self.schema_version!r}; "
                f"expected {SESSION_SCHEMA_VERSION}"
            )

        if not isinstance(self.status, str) or self.status not in VALID_SESSION_STATUSES:
            raise ValueError(
                f"Invalid session status {self.status!r}; "
                f"valid statuses are: {sorted(VALID_SESSION_STATUSES)}"
            )

        if not isinstance(self.platform, str) or not self.platform.strip():
            raise ValueError("platform must be a non-empty string")

        if not isinstance(self.scan_mode, str) or not self.scan_mode.strip():
            raise ValueError("scan_mode must be a non-empty string")

        if not isinstance(self.created_at, str):
            raise ValueError("created_at must be a string")
        if self.created_at:
            _parse_iso_timestamp(self.created_at, "created_at")

        if not isinstance(self.expires_at, str):
            raise ValueError("expires_at must be a string")
        if self.expires_at:
            _parse_iso_timestamp(self.expires_at, "expires_at")

        if not isinstance(self.snapshot, dict):
            raise ValueError("snapshot must be a dict")

        self.recommendations = _validate_dict_list(self.recommendations, "recommendations")
        self.proposed_actions = _validate_and_normalize_actions(self.proposed_actions)
        self.execution_results = _validate_dict_list(self.execution_results, "execution_results")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "platform": self.platform,
            "scan_mode": self.scan_mode,
            "snapshot": copy.deepcopy(self.snapshot),
            "recommendations": copy.deepcopy(self.recommendations),
            "proposed_actions": copy.deepcopy(self.proposed_actions),
            "execution_results": copy.deepcopy(self.execution_results),
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanSession":
        if not isinstance(data, dict):
            raise ValueError("ScanSession.from_dict expects a dict")

        for req_key in ("schema_version", "session_id", "status"):
            if req_key not in data:
                raise ValueError(f"Missing required field '{req_key}'")

        created_at = data.get("created_at")
        expires_at = data.get("expires_at")
        _parse_iso_timestamp(created_at, "created_at")
        _parse_iso_timestamp(expires_at, "expires_at")

        snapshot = data.get("snapshot", {})
        if not isinstance(snapshot, dict):
            raise ValueError("Session field 'snapshot' must be a dict")

        return cls(
            session_id=data["session_id"],
            schema_version=data["schema_version"],
            created_at=created_at,
            expires_at=expires_at,
            platform=data.get("platform", "macos"),
            scan_mode=data.get("scan_mode", "deep"),
            snapshot=copy.deepcopy(snapshot),
            recommendations=data.get("recommendations", []),
            proposed_actions=data.get("proposed_actions", []),
            execution_results=data.get("execution_results", []),
            status=data["status"],
        )


def get_sessions_dir(home_dir: Optional[str] = None) -> str:
    """Return the default sessions directory path (<home>/.file_cleanup/sessions)."""
    home_logical, _ = _resolve_home_roots(home_dir)
    return _normalize_path(os.path.join(home_logical, ".file_cleanup", "sessions"))


def get_session_path(session_id: str, home_dir: Optional[str] = None) -> str:
    """Return the validated session file path (<home>/.file_cleanup/sessions/<session_id>.json)."""
    validated_id = _validate_session_id(session_id)
    return _normalize_path(os.path.join(get_sessions_dir(home_dir=home_dir), f"{validated_id}.json"))


def _validate_sessions_storage_safety(
    home_dir: Optional[str] = None,
    session_id: Optional[str] = None,
) -> Tuple[str, str, Optional[str]]:
    """
    Strictly read-only safety validation for <home>/.file_cleanup/sessions
    (and an optional session file). Rejects symlinked .file_cleanup,
    symlinked sessions directory, symlinked session files, and escapes
    outside home_resolved.
    """
    _, home_resolved = _resolve_home_roots(home_dir)
    if home_resolved == "/":
        raise ValueError("Home directory cannot be filesystem root '/'")

    managed_dir = _normalize_path(os.path.join(home_resolved, ".file_cleanup"))
    if os.path.lexists(managed_dir):
        if os.path.islink(managed_dir):
            raise ValueError(f"Managed directory must not be a symbolic link: '{managed_dir}'")
        if not os.path.isdir(managed_dir):
            raise ValueError(f"Managed path exists and is not a directory: '{managed_dir}'")

    sessions_dir = _normalize_path(os.path.join(managed_dir, "sessions"))
    if os.path.lexists(sessions_dir):
        if os.path.islink(sessions_dir):
            raise ValueError(f"Sessions directory must not be a symbolic link: '{sessions_dir}'")
        if not os.path.isdir(sessions_dir):
            raise ValueError(f"Sessions path exists and is not a directory: '{sessions_dir}'")

    session_file: Optional[str] = None
    if session_id is not None:
        validated_id = _validate_session_id(session_id)
        session_file = _normalize_path(os.path.join(sessions_dir, f"{validated_id}.json"))
        if _has_raw_parent_traversal(session_file):
            raise ValueError("Session path must not contain parent directory traversal ('..')")
        if os.path.islink(session_file):
            raise ValueError(f"Session file path must not be a symbolic link: '{session_file}'")
        if os.path.isdir(session_file):
            raise ValueError(f"Session file path must not be a directory: '{session_file}'")

        try:
            canonical_logical = _canonicalize_parent(session_file)
            resolved_path = _safe_realpath(session_file)
        except OSError as exc:
            raise ValueError(f"Unable to resolve session path safely: {exc}") from exc

        if not _is_strict_descendant(
            canonical_logical, home_resolved, case_insensitive=True
        ) or not _is_strict_descendant(resolved_path, home_resolved, case_insensitive=True):
            raise ValueError(f"Session file resolves outside home directory: '{session_file}'")

        is_protected, prot_reason = check_path_protection(session_file, home_dir=home_dir)
        if is_protected:
            raise ValueError(prot_reason or f"Session file path is protected: '{session_file}'")

    return managed_dir, sessions_dir, session_file


def _ensure_safe_sessions_dir(home_dir: Optional[str] = None) -> str:
    """Create <home>/.file_cleanup and <home>/.file_cleanup/sessions with 0o700, rejecting symlinks."""
    managed_dir, sessions_dir, _ = _validate_sessions_storage_safety(home_dir=home_dir)
    _, home_resolved = _resolve_home_roots(home_dir)

    for target_dir, label in ((managed_dir, "Managed"), (sessions_dir, "Sessions")):
        if not os.path.lexists(target_dir):
            try:
                os.mkdir(target_dir, 0o700)
                os.chmod(target_dir, 0o700)
            except FileExistsError:
                pass
        if os.path.islink(target_dir) or not os.path.isdir(target_dir):
            raise ValueError(f"{label} directory is invalid or a symbolic link: '{target_dir}'")
        resolved = _safe_realpath(target_dir)
        if not _is_strict_descendant(resolved, home_resolved, case_insensitive=True):
            raise ValueError(f"{label} directory resolves outside home directory: '{target_dir}'")

    return sessions_dir


def _sanitize_snapshot_for_session(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be a dict")
    return {
        k: copy.deepcopy(v)
        for k, v in snapshot.items()
        if k not in _TRANSIENT_SNAPSHOT_KEYS
    }


def _serialize_recommendations(recommendations: Sequence[Any]) -> List[Dict[str, Any]]:
    if not isinstance(recommendations, (list, tuple)):
        raise ValueError("recommendations must be a list or tuple")
    serialized: List[Dict[str, Any]] = []
    for idx, rec in enumerate(recommendations):
        if hasattr(rec, "to_dict") and callable(rec.to_dict):
            rec_dict = rec.to_dict()
        elif isinstance(rec, dict):
            rec_dict = copy.deepcopy(rec)
        else:
            raise ValueError(f"recommendations[{idx}] must be a dict or expose to_dict()")
        if not isinstance(rec_dict, dict):
            raise ValueError(f"recommendations[{idx}].to_dict() must return a dict")
        serialized.append(rec_dict)
    return serialized


def _serialize_and_bind_actions(
    proposed_actions: Sequence[Any],
    session_id: str,
) -> List[Dict[str, Any]]:
    if not isinstance(proposed_actions, (list, tuple)):
        raise ValueError("proposed_actions must be a list or tuple")
    serialized: List[Dict[str, Any]] = []
    for idx, item in enumerate(proposed_actions):
        if isinstance(item, ProposedAction):
            action = item
        elif isinstance(item, dict):
            action = ProposedAction.from_dict(item)
        else:
            raise ValueError(f"proposed_actions[{idx}] must be a ProposedAction or dict")
        action_dict = action.to_dict()
        metadata = copy.deepcopy(action.metadata)
        metadata["session_id"] = session_id
        action_dict["metadata"] = metadata
        serialized.append(action_dict)
    return serialized


def create_scan_session(
    snapshot: Dict[str, Any],
    recommendations: Sequence[Any],
    proposed_actions: Sequence[Any],
    *,
    scan_mode: str = "deep",
    platform_name: str = "macos",
    ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    now: Optional[Any] = None,
) -> ScanSession:
    """
    Create a new active ScanSession with a unique session_id, UTC timestamps,
    and every serialized ProposedAction bound to `metadata["session_id"]`.
    """
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, (int, float))
        or not math.isfinite(float(ttl_seconds))
        or float(ttl_seconds) <= 0.0
    ):
        raise ValueError("ttl_seconds must be a positive finite number")

    created_dt = _coerce_now(now)
    expires_dt = created_dt + timedelta(seconds=float(ttl_seconds))
    session_id = f"sess-{created_dt.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    clean_snapshot = _sanitize_snapshot_for_session(snapshot)
    serialized_recs = _serialize_recommendations(recommendations)
    serialized_actions = _serialize_and_bind_actions(proposed_actions, session_id)

    return ScanSession(
        session_id=session_id,
        schema_version=SESSION_SCHEMA_VERSION,
        created_at=_format_utc_iso(created_dt),
        expires_at=_format_utc_iso(expires_dt),
        platform=platform_name,
        scan_mode=scan_mode,
        snapshot=clean_snapshot,
        recommendations=serialized_recs,
        proposed_actions=serialized_actions,
        execution_results=[],
        status="active",
    )


def is_session_expired(session: ScanSession, now: Optional[Any] = None) -> bool:
    """Return True if the session is marked expired or `now` is at/past `expires_at`."""
    if not isinstance(session, ScanSession):
        raise ValueError("Expected a ScanSession instance")
    if session.status == "expired":
        return True
    expires_dt = _parse_iso_timestamp(session.expires_at, "expires_at")
    return _coerce_now(now) >= expires_dt


def save_scan_session(session: ScanSession, home_dir: Optional[str] = None) -> str:
    """
    Atomically persist a ScanSession to `<home>/.file_cleanup/sessions/<session_id>.json`
    with 0o700 directories, 0o600 file permissions, fsync, and symlink guards.
    """
    if not isinstance(session, ScanSession):
        raise ValueError("Expected a ScanSession instance")

    # Re-validate full structure via from_dict before persisting.
    validated = ScanSession.from_dict(session.to_dict())
    payload_dict = validated.to_dict()
    try:
        payload = json.dumps(payload_dict, indent=2, allow_nan=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise ValueError(f"ScanSession is not strictly JSON-serializable: {exc}") from exc

    sessions_dir = _ensure_safe_sessions_dir(home_dir=home_dir)
    _, _, session_file = _validate_sessions_storage_safety(
        home_dir=home_dir, session_id=validated.session_id
    )
    assert session_file is not None

    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=sessions_dir,
            prefix=f".{validated.session_id}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, session_file)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return get_session_path(validated.session_id, home_dir=home_dir)


def load_scan_session(
    session_id: str,
    home_dir: Optional[str] = None,
    now: Optional[Any] = None,
) -> ScanSession:
    """
    Load and strictly validate a persisted ScanSession from disk.

    Rejects symlinked directories/files via path validation + O_NOFOLLOW,
    rejects NaN/Infinity JSON constants, re-parses every ProposedAction, and
    marks status='expired' in memory if past expires_at without mutating disk.
    """
    validated_id = _validate_session_id(session_id)
    _, _, session_file = _validate_sessions_storage_safety(
        home_dir=home_dir, session_id=validated_id
    )
    assert session_file is not None

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(session_file, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(
                f"Session file path must not be a symbolic link: '{session_file}'"
            ) from exc
        if exc.errno == errno.EISDIR:
            raise ValueError(
                f"Session file path must not be a directory: '{session_file}'"
            ) from exc
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(f"Scan session not found: '{validated_id}'") from exc
        raise

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Session file must be a regular file: '{session_file}'")
        fd_owned = False
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = json.load(fh, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Corrupt or invalid scan session '{validated_id}': {exc}") from exc
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass

    session = ScanSession.from_dict(raw)
    if session.session_id != validated_id:
        raise ValueError(
            f"Session file ID mismatch: filename '{validated_id}' != payload '{session.session_id}'"
        )

    if session.status == "active" and is_session_expired(session, now=now):
        session.status = "expired"

    return session


def load_latest_session(
    home_dir: Optional[str] = None,
    now: Optional[Any] = None,
) -> Optional[ScanSession]:
    """
    Scan `<home>/.file_cleanup/sessions/*.json` read-only, skipping symlinked or
    corrupt files, and return the newest valid ScanSession by `created_at`.
    """
    managed_dir, sessions_dir, _ = _validate_sessions_storage_safety(home_dir=home_dir)
    if not os.path.lexists(managed_dir) or not os.path.lexists(sessions_dir):
        return None

    newest: Optional[Tuple[datetime, str, ScanSession]] = None
    try:
        with os.scandir(sessions_dir) as entries:
            for entry in entries:
                name = entry.name
                if name.startswith(".") or not name.endswith(".json"):
                    continue
                try:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue

                sid = name[:-5]
                try:
                    _validate_session_id(sid)
                    candidate = load_scan_session(sid, home_dir=home_dir, now=now)
                    created_dt = _parse_iso_timestamp(candidate.created_at, "created_at")
                except (ValueError, OSError, FileNotFoundError):
                    continue

                if newest is None or (created_dt, candidate.session_id) > (newest[0], newest[1]):
                    newest = (created_dt, candidate.session_id, candidate)
    except OSError:
        return None

    return newest[2] if newest is not None else None


def invalidate_scan_session(
    session_id: str,
    home_dir: Optional[str] = None,
) -> ScanSession:
    """Mark a persisted scan session as 'invalidated' and save atomically."""
    session = load_scan_session(session_id, home_dir=home_dir)
    session.status = "invalidated"
    save_scan_session(session, home_dir=home_dir)
    return session


def record_session_execution(
    session_id: str,
    action_result: Dict[str, Any],
    home_dir: Optional[str] = None,
) -> ScanSession:
    """Append an execution result dict to a persisted scan session and save atomically."""
    if hasattr(action_result, "to_dict") and callable(action_result.to_dict):
        result_dict = action_result.to_dict()
    elif isinstance(action_result, dict):
        result_dict = copy.deepcopy(action_result)
    else:
        raise ValueError("action_result must be a dict or expose to_dict()")

    if not isinstance(result_dict, dict):
        raise ValueError("action_result must serialize to a dict")

    try:
        json.dumps(result_dict, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"action_result is not strictly JSON-serializable: {exc}") from exc

    session = load_scan_session(session_id, home_dir=home_dir)
    session.execution_results.append(result_dict)
    save_scan_session(session, home_dir=home_dir)
    return session


def get_session_action(
    session: ScanSession,
    action_id: str,
    now: Optional[Any] = None,
) -> Tuple[Optional[ProposedAction], Optional[str]]:
    """
    Look up and strictly re-validate an action by `action_id` within `session`.

    Fails closed if the session is inactive/invalidated/expired, if the action
    cannot be re-parsed via ProposedAction.from_dict(), or if
    `action.metadata["session_id"]` does not match `session.session_id`.
    """
    if not isinstance(session, ScanSession):
        return None, "Invalid scan session; please run a new scan."

    if session.status == "invalidated":
        return (
            None,
            f"Scan session '{session.session_id}' has been invalidated; please run a new scan.",
        )

    if session.status != "active" or is_session_expired(session, now=now):
        return (
            None,
            f"Scan session '{session.session_id}' is expired or inactive "
            f"(status='{session.status}'); please rescan before executing actions.",
        )

    if not isinstance(action_id, str) or not action_id.strip():
        return None, "Invalid action_id; expected a non-empty string."

    matched_entry: Optional[Dict[str, Any]] = None
    for entry in session.proposed_actions:
        if isinstance(entry, dict) and entry.get("id") == action_id:
            matched_entry = entry
            break

    if matched_entry is None:
        return (
            None,
            f"Action '{action_id}' was not found in scan session '{session.session_id}'.",
        )

    try:
        action = ProposedAction.from_dict(matched_entry)
    except ValueError as exc:
        return (
            None,
            f"Action '{action_id}' in session '{session.session_id}' failed validation: {exc}",
        )

    bound_session_id = action.metadata.get("session_id")
    if bound_session_id != session.session_id:
        return (
            None,
            f"Action '{action_id}' session_id mismatch "
            f"(expected '{session.session_id}', got {bound_session_id!r}); "
            "refusing to execute unbound or tampered action.",
        )

    return action, None
