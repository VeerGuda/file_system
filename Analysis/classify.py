"""
Analysis/classify.py

Deterministic, explainable, strictly read-only classification and ownership
resolution engine for cleanup candidates.

Consumes structured snapshot data (and optional policy/home_dir overrides),
enforces centralized path protection via Analysis.policy, and outputs validated
CleanupCandidate objects without mutating the filesystem or invoking subprocesses.
"""

import datetime
import hashlib
import os
import re
import stat
from typing import Any, Dict, List, Optional, Tuple

from Analysis.policy import (
    DEFAULT_POLICY,
    PROTECTED_SYSTEM_PREFIXES,
    PolicyConfig,
    check_path_protection,
    is_in_downloads,
    is_in_standard_cache_dir,
)
from models.cleanup_candidate import CleanupCandidate

_REVERSE_DNS_TLDS = frozenset({
    "com",
    "org",
    "io",
    "net",
    "dev",
    "app",
    "co",
    "me",
    "edu",
    "gov",
    "ai",
    "ch",
    "de",
    "uk",
    "fr",
    "jp",
    "eu",
    "us",
    "ca",
    "au",
    "nl",
    "se",
    "so",
    "sh",
    "gg",
    "fm",
    "tv",
})

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

INSTALLER_EXTENSIONS = frozenset({".dmg", ".pkg", ".iso"})
ARCHIVE_EXTENSIONS = frozenset({".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz"})
_LOG_FILE_EXTENSIONS = frozenset({".log", ".crash", ".ips", ".diag", ".txt", ".out", ".err"})

_CLOUD_BACKED_SUBDIRS = (
    "library/mobile documents",
    "library/cloudstorage",
)
_DEVICE_BACKUP_SUBDIR = "library/application support/mobilesync/backup"
_ADMIN_LAUNCH_PREFIXES = (
    "/library/launchdaemons/",
    "/library/launchagents/",
)


# ---------------------------------------------------------------------------
# Pure helper functions
# ---------------------------------------------------------------------------

def is_apple_bundle_id(name: str) -> bool:
    """Return True if name is an Apple reverse-DNS identifier (com.apple.*)."""
    if not isinstance(name, str):
        return False
    lower = name.strip().lower()
    return lower == "com.apple" or lower.startswith("com.apple.")


def is_reverse_dns_bundle_id(name: str) -> bool:
    """
    Return True if name looks like a reverse-DNS bundle identifier
    (e.g. com.vendor.app, org.vendor.app, io.vendor.app, net.vendor.app, dev.vendor.app).
    """
    if not isinstance(name, str):
        return False
    cleaned = name.strip()
    if not cleaned or " " in cleaned or "/" in cleaned:
        return False
    parts = cleaned.split(".")
    if len(parts) < 3:
        return False
    if parts[0].lower() not in _REVERSE_DNS_TLDS:
        return False
    return all(bool(_SEGMENT_RE.match(part)) for part in parts)


def is_orphan_eligible_bundle_id(name: str) -> bool:
    """
    Return True if name is a third-party reverse-DNS bundle identifier eligible
    for orphan detection. Explicitly excludes com.apple.* identifiers.
    """
    return is_reverse_dns_bundle_id(name) and not is_apple_bundle_id(name)


def _coerce_now(now: Optional[datetime.datetime]) -> datetime.datetime:
    if now is None:
        return datetime.datetime.now()
    if isinstance(now, datetime.datetime):
        return now
    if isinstance(now, datetime.date):
        return datetime.datetime(now.year, now.month, now.day)
    return datetime.datetime.now()


def _parse_date_days(raw: Any, now: Optional[datetime.datetime] = None) -> Optional[int]:
    """Parse a YYYY-MM-DD string into non-negative elapsed days relative to now."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in ("unknown", "never", "running", "none"):
        return None
    try:
        dt = datetime.datetime.strptime(cleaned, "%Y-%m-%d")
    except ValueError:
        return None
    ref = _coerce_now(now)
    return max(0, (ref.date() - dt.date()).days)


def _home_roots(home_dir: Optional[str]) -> Tuple[str, str]:
    effective_home = home_dir if home_dir is not None else os.path.expanduser("~")
    home_logical = os.path.normpath(os.path.expanduser(effective_home))
    home_resolved = os.path.normpath(os.path.realpath(home_logical))
    return home_logical, home_resolved


def _is_non_bool_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _normalize_target_path(path: str, home_dir: Optional[str] = None) -> str:
    home_logical, _ = _home_roots(home_dir)
    if path == "~":
        expanded = home_logical
    elif path.startswith("~/"):
        expanded = os.path.join(home_logical, path[2:])
    else:
        expanded = os.path.expanduser(path)
    norm = os.path.normpath(expanded)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _dedup_key(path: str, home_dir: Optional[str] = None) -> str:
    norm = _normalize_target_path(path, home_dir=home_dir)
    home_logical, home_resolved = _home_roots(home_dir)
    if home_logical != "/" and home_logical.lower() != home_resolved.lower():
        hl_stripped = home_logical.rstrip("/")
        hl_lower = hl_stripped.lower()
        norm_lower = norm.lower()
        if norm_lower == hl_lower:
            norm = home_resolved
        elif norm_lower.startswith(hl_lower + "/"):
            tail = norm[len(hl_stripped):]
            norm = home_resolved.rstrip("/") + tail
    return norm.lower()


def _make_candidate_id(prefix: str, target: str) -> str:
    base = os.path.basename(target.rstrip("/")) or target
    slug = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")[:32] or "item"
    digest = hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"{prefix}-{slug}-{digest}"


def _extract_size_bytes(entry: Dict[str, Any]) -> int:
    raw_bytes = entry.get("size_bytes")
    if _is_non_bool_number(raw_bytes) and raw_bytes >= 0:
        return int(raw_bytes)
    raw_mb = entry.get("size_mb")
    if _is_non_bool_number(raw_mb) and raw_mb >= 0:
        return round(float(raw_mb) * (1024 ** 2))
    return 0


def _extract_age_days(
    entry: Dict[str, Any],
    now: Optional[datetime.datetime] = None,
) -> Optional[int]:
    for key in ("age_days", "days_old"):
        val = entry.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return max(0, val)
    return _parse_date_days(entry.get("modified"), now=now)


def _extract_app_folder_name(path: Optional[str]) -> Optional[str]:
    if not isinstance(path, str) or not path:
        return None
    if ".app/" in path:
        before_app = path.split(".app/", 1)[0]
        stem = os.path.basename(before_app)
        return stem or None
    base = os.path.basename(path.rstrip("/"))
    if base.lower().endswith(".app") and len(base) > 4:
        return base[:-4]
    return None


def _is_valid_bundle_id(bundle_id: Any) -> bool:
    if not isinstance(bundle_id, str):
        return False
    cleaned = bundle_id.strip()
    return bool(cleaned) and cleaned.lower() not in ("unknown", "none")


def _has_invalid_path_syntax(target: str, home_dir: Optional[str] = None) -> bool:
    if not isinstance(target, str) or not target.strip() or "\x00" in target:
        return True
    if ".." in target.replace("\\", "/").split("/"):
        return True
    norm = _normalize_target_path(target, home_dir=home_dir)
    return not os.path.isabs(norm)


def _is_unsafe_for_preserved_action(target: str, home_dir: Optional[str] = None) -> bool:
    """
    Return True if target has invalid syntax (traversal, null byte, relative),
    fails symlink resolution (e.g. ELOOP/PermissionError), or lies under a
    protected system prefix. Such paths must never preserve offload/native actions.
    """
    if _has_invalid_path_syntax(target, home_dir=home_dir):
        return True
    norm = _normalize_target_path(target, home_dir=home_dir)
    try:
        os.path.realpath(norm, strict=True)
    except FileNotFoundError:
        pass
    except OSError:
        return True
    return _is_system_prefix_path(target, home_dir=home_dir)


def _path_matches_home_subdir(
    target: str,
    subdir_lower: str,
    home_dir: Optional[str] = None,
) -> bool:
    if _has_invalid_path_syntax(target, home_dir=home_dir):
        return False

    norm_logical = _normalize_target_path(target, home_dir=home_dir)
    home_logical, home_resolved = _home_roots(home_dir)

    candidates = [norm_logical]
    try:
        candidates.append(os.path.normpath(os.path.realpath(norm_logical)))
    except OSError:
        pass

    subdir_clean = subdir_lower.strip("/")
    for hroot in (home_logical, home_resolved):
        if hroot == "/":
            continue
        prefix = os.path.normpath(os.path.join(hroot, subdir_clean)).lower().rstrip("/")
        for cand in candidates:
            cl = cand.lower()
            if cl == prefix or cl.startswith(prefix + "/"):
                return True

    # When home_dir is not explicitly provided, allow anchored synthetic /Users/<user>/<subdir> paths.
    if home_dir is None:
        for cand in candidates:
            parts = cand.lower().strip("/").split("/")
            if len(parts) >= 2 and parts[0] == "users" and parts[1]:
                rel = "/".join(parts[2:])
                if rel == subdir_clean or rel.startswith(subdir_clean + "/"):
                    return True

    return False


def _is_admin_launch_path(target: str, home_dir: Optional[str] = None) -> bool:
    """
    Return True if target (logical or resolved realpath) resides under global
    /Library/LaunchDaemons or /Library/LaunchAgents. Fail-closed on symlink errors.
    """
    norm_logical = _normalize_target_path(target, home_dir=home_dir)
    candidates = [norm_logical]
    try:
        candidates.append(os.path.normpath(os.path.realpath(norm_logical, strict=True)))
    except FileNotFoundError:
        candidates.append(os.path.normpath(os.path.realpath(norm_logical, strict=False)))
    except OSError:
        return True

    for cand in candidates:
        cl = cand.lower()
        if any(cl.startswith(prefix) for prefix in _ADMIN_LAUNCH_PREFIXES):
            return True
    return False


def _is_cloud_backed_path(target: str, home_dir: Optional[str] = None) -> bool:
    return any(
        _path_matches_home_subdir(target, subdir, home_dir=home_dir)
        for subdir in _CLOUD_BACKED_SUBDIRS
    )


def _is_device_backup_path(target: str, home_dir: Optional[str] = None) -> bool:
    return _path_matches_home_subdir(target, _DEVICE_BACKUP_SUBDIR, home_dir=home_dir)


def _is_system_prefix_path(target: str, home_dir: Optional[str] = None) -> bool:
    norm_logical = _normalize_target_path(target, home_dir=home_dir)
    _, home_resolved_raw = _home_roots(home_dir)
    home_resolved = home_resolved_raw.lower()

    candidates = [norm_logical]
    try:
        candidates.append(os.path.normpath(os.path.realpath(norm_logical)))
    except OSError:
        pass

    for cand in candidates:
        cl = cand.lower()
        # Do not confuse macOS /private/var/folders test homes with system paths.
        if home_resolved != "/" and (
            cl == home_resolved or cl.startswith(home_resolved + "/")
        ):
            continue
        for prefix in PROTECTED_SYSTEM_PREFIXES:
            pl = prefix.lower()
            if cl == pl or cl.startswith(pl + "/"):
                return True
    return False


def _apply_path_protection(
    candidate: CleanupCandidate,
    home_dir: Optional[str] = None,
    preserve_actions: Tuple[str, ...] = (),
) -> bool:
    """
    Enforce central path protection on any path-bearing candidate.
    If protected, sets protected=True, safety_tier='D', adds blocker/evidence,
    and clears any non-preserved recommended_action.
    """
    is_protected, reason = check_path_protection(candidate.target, home_dir=home_dir)
    if is_protected:
        candidate.protected = True
        candidate.safety_tier = "D"
        msg = reason or "Path is protected by centralized safety policy."
        candidate.add_blocker(msg)
        candidate.add_evidence(f"Protected path: {msg}")
        if candidate.recommended_action not in preserve_actions:
            candidate.recommended_action = None
    return is_protected


# ---------------------------------------------------------------------------
# 1. Ownership & App-State Index
# ---------------------------------------------------------------------------

def _index_key(
    index: Dict[str, Dict[str, Any]],
    key: Optional[str],
    record: Dict[str, Any],
    overwrite: bool = False,
) -> None:
    if not isinstance(key, str):
        return
    norm = key.strip().lower()
    if not norm or norm in ("unknown", "none"):
        return
    if overwrite or norm not in index:
        index[norm] = record


def _find_existing_record(
    index: Dict[str, Dict[str, Any]],
    keys: List[Optional[str]],
) -> Optional[Dict[str, Any]]:
    for key in keys:
        if not isinstance(key, str):
            continue
        norm = key.strip().lower()
        if norm and norm in index:
            return index[norm]
    return None


def _unique_owner_records(ownership_index: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    records = []
    for rec in ownership_index.values():
        rid = id(rec)
        if rid not in seen:
            seen.add(rid)
            records.append(rec)
    return records


def _new_owner_record(
    source: str,
    bundle_id: Optional[str] = None,
    installed: bool = False,
    running: bool = False,
    startup_enabled: bool = False,
    last_used_days: Optional[int] = None,
    last_used_raw: Any = None,
    app_type: str = "other",
    cpu_percent: float = 0.0,
    mem_percent: float = 0.0,
    path: str = "",
    folder_name: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "source": str(source),
        "bundle_id": bundle_id,
        "installed": installed,
        "running": running,
        "startup_enabled": startup_enabled,
        "last_used_days": last_used_days,
        "last_used_raw": last_used_raw,
        "app_type": app_type,
        "cpu_percent": cpu_percent,
        "mem_percent": mem_percent,
        "_path": path,
        "_folder_name": folder_name,
    }


def _match_app_path(
    cmd: str,
    path_to_record: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    cmd_lower = cmd.lower()
    for app_path_lower, rec in path_to_record.items():
        if cmd_lower.startswith(app_path_lower + "/"):
            return rec
    return None


def _find_bundle_prefix_owner(
    keys: List[str],
    index: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Return the owner whose bundle_id is the longest dot/dash prefix of any key."""
    best: Optional[Tuple[int, Dict[str, Any]]] = None
    records = _unique_owner_records(index)
    for key in keys:
        if "." not in key and "-" not in key:
            continue
        for rec in records:
            bid = rec.get("bundle_id")
            if not bid:
                continue
            bid_lower = bid.lower()
            if key.startswith(bid_lower + ".") or key.startswith(bid_lower + "-"):
                if best is None or len(bid_lower) > best[0]:
                    best = (len(bid_lower), rec)
    return best[1] if best is not None else None


def _apply_owner_fields(candidate: CleanupCandidate, owner: Dict[str, Any]) -> None:
    candidate.source = owner["source"]
    candidate.installed_app = owner["installed"]
    candidate.app_running = owner["running"]
    candidate.startup_enabled = owner["startup_enabled"]
    candidate.last_used_days = owner["last_used_days"]


def build_ownership_index(
    snapshot: Dict[str, Any],
    now: Optional[datetime.datetime] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Cross-references applications, application_inventory, processes, grouped_apps,
    and startup_entries into a lookup index keyed by lowercase bundle_id, display
    name, and .app folder name.
    """
    ref_now = _coerce_now(now)
    index: Dict[str, Dict[str, Any]] = {}
    path_to_record: Dict[str, Dict[str, Any]] = {}

    # 1. Installed applications
    for app in snapshot.get("applications", []) or []:
        if not isinstance(app, dict):
            continue
        display_name = app.get("name")
        app_path = app.get("path") or ""
        folder_name = _extract_app_folder_name(app_path)
        raw_bid = app.get("bundle_id")
        bundle_id = raw_bid.strip() if _is_valid_bundle_id(raw_bid) else None
        last_used_raw = app.get("last_used")
        last_used_days = _parse_date_days(last_used_raw, now=ref_now)
        source = display_name or folder_name or bundle_id or "Unknown"

        record = _find_existing_record(index, [bundle_id, display_name, folder_name])
        if record is None:
            record = _new_owner_record(
                source=source,
                bundle_id=bundle_id,
                installed=True,
                last_used_days=last_used_days,
                last_used_raw=last_used_raw,
                app_type=app.get("type", "user_app"),
                path=app_path,
                folder_name=folder_name,
            )
        else:
            record["installed"] = True
            if bundle_id and not record.get("bundle_id"):
                record["bundle_id"] = bundle_id
            if last_used_days is not None and record.get("last_used_days") is None:
                record["last_used_days"] = last_used_days
                record["last_used_raw"] = last_used_raw

        _index_key(index, bundle_id, record, overwrite=True)
        _index_key(index, display_name, record, overwrite=True)
        _index_key(index, folder_name, record, overwrite=True)
        if app_path:
            path_to_record[app_path.rstrip("/").lower()] = record

    # 2. Pre-merged application_inventory (if populated)
    for item in snapshot.get("application_inventory", []) or []:
        if not isinstance(item, dict):
            continue
        display_name = item.get("display_name") or item.get("name")
        item_name = item.get("name")
        item_path = item.get("path") or ""
        folder_name = _extract_app_folder_name(item_path)
        raw_bid = item.get("bundle_id")
        bundle_id = raw_bid.strip() if _is_valid_bundle_id(raw_bid) else None
        last_used_raw = item.get("last_used")
        last_used_days = _parse_date_days(last_used_raw, now=ref_now)
        cpu_val = round(float(item.get("cpu_percent", 0.0) or 0.0), 2)
        mem_val = round(float(item.get("mem_percent", 0.0) or 0.0), 2)

        record = _find_existing_record(index, [bundle_id, display_name, item_name, folder_name])
        if record is None:
            source = display_name or item_name or folder_name or bundle_id or "Unknown"
            record = _new_owner_record(
                source=source,
                bundle_id=bundle_id,
                installed=bool(item.get("installed", False)),
                running=bool(item.get("running", False)),
                startup_enabled=bool(item.get("startup", False)),
                last_used_days=last_used_days,
                last_used_raw=last_used_raw,
                app_type=item.get("type", "other"),
                cpu_percent=cpu_val,
                mem_percent=mem_val,
                path=item_path,
                folder_name=folder_name,
            )
        else:
            record["installed"] = record["installed"] or bool(item.get("installed", False))
            record["running"] = record["running"] or bool(item.get("running", False))
            record["startup_enabled"] = record["startup_enabled"] or bool(item.get("startup", False))
            record["cpu_percent"] = max(record["cpu_percent"], cpu_val)
            record["mem_percent"] = max(record["mem_percent"], mem_val)
            if bundle_id and not record.get("bundle_id"):
                record["bundle_id"] = bundle_id
            if last_used_days is not None and record.get("last_used_days") is None:
                record["last_used_days"] = last_used_days
                record["last_used_raw"] = last_used_raw

        _index_key(index, bundle_id, record)
        _index_key(index, display_name, record)
        _index_key(index, item_name, record)
        _index_key(index, folder_name, record)
        if item_path and item_path.lower().endswith(".app"):
            path_to_record.setdefault(item_path.rstrip("/").lower(), record)

    # 3. Grouped running applications
    for gapp in snapshot.get("grouped_apps", []) or []:
        if not isinstance(gapp, dict):
            continue
        name = gapp.get("name")
        cmd = gapp.get("command") or ""
        folder_name = _extract_app_folder_name(cmd)
        cpu_val = round(float(gapp.get("cpu", 0.0) or 0.0), 2)
        mem_val = round(float(gapp.get("mem", 0.0) or 0.0), 2)

        record = _find_existing_record(index, [name, folder_name])
        if record is None and cmd:
            record = _match_app_path(cmd, path_to_record)

        if record is None:
            source = name or folder_name or os.path.basename(cmd) or "Unknown"
            record = _new_owner_record(
                source=source,
                running=True,
                last_used_raw="Running",
                app_type=gapp.get("type", "other"),
                cpu_percent=cpu_val,
                mem_percent=mem_val,
                path=cmd,
                folder_name=folder_name,
            )
        else:
            record["running"] = True
            record["cpu_percent"] = max(record["cpu_percent"], cpu_val)
            record["mem_percent"] = max(record["mem_percent"], mem_val)

        _index_key(index, name, record)
        _index_key(index, folder_name, record)

    # 4. Raw processes (aggregated per app/executable so CPU/MEM aren't double-counted)
    proc_groups: Dict[str, Dict[str, Any]] = {}
    for proc in snapshot.get("processes", []) or []:
        if not isinstance(proc, dict):
            continue
        cmd = proc.get("command") or ""
        if not cmd:
            continue
        folder_name = _extract_app_folder_name(cmd)
        proc_name = folder_name or os.path.basename(cmd)
        if not proc_name:
            continue
        key = proc_name.lower()
        if key not in proc_groups:
            app_type = (
                "system"
                if cmd.startswith("/System/") or cmd.startswith("/usr/")
                else ("user_app" if ".app/" in cmd else "other")
            )
            proc_groups[key] = {
                "name": proc_name,
                "folder_name": folder_name,
                "command": cmd,
                "cpu": 0.0,
                "mem": 0.0,
                "app_type": app_type,
            }
        proc_groups[key]["cpu"] += float(proc.get("cpu", 0.0) or 0.0)
        proc_groups[key]["mem"] += float(proc.get("mem", 0.0) or 0.0)

    for pgroup in proc_groups.values():
        record = _find_existing_record(index, [pgroup["name"], pgroup["folder_name"]])
        if record is None:
            record = _match_app_path(pgroup["command"], path_to_record)

        cpu_val = round(pgroup["cpu"], 2)
        mem_val = round(pgroup["mem"], 2)
        if record is None:
            record = _new_owner_record(
                source=pgroup["name"],
                running=True,
                last_used_raw="Running",
                app_type=pgroup["app_type"],
                cpu_percent=cpu_val,
                mem_percent=mem_val,
                path=pgroup["command"],
                folder_name=pgroup["folder_name"],
            )
        else:
            record["running"] = True
            record["cpu_percent"] = max(record["cpu_percent"], cpu_val)
            record["mem_percent"] = max(record["mem_percent"], mem_val)

        _index_key(index, pgroup["name"], record)
        _index_key(index, pgroup["folder_name"], record)

    # 5. Startup entries
    for sentry in snapshot.get("startup_entries", []) or []:
        if not isinstance(sentry, dict):
            continue
        label = (sentry.get("label") or "").strip()
        exec_path = (sentry.get("executable") or "").strip()
        disabled = bool(sentry.get("disabled", False))
        binary_exists = sentry.get("binary_exists")
        is_running = bool(
            sentry.get("is_running")
            or sentry.get("running")
            or sentry.get("pid") is not None
        )
        cpu_val = round(float(sentry.get("cpu", 0.0) or 0.0), 2)
        mem_val = round(float(sentry.get("mem", 0.0) or 0.0), 2)

        record = _match_startup_to_owner(
            label=label,
            exec_path=exec_path,
            index=index,
            path_to_record=path_to_record,
        )

        if record is not None:
            if not disabled and binary_exists is not False:
                record["startup_enabled"] = True
            if is_running:
                record["running"] = True
            record["cpu_percent"] = max(record["cpu_percent"], cpu_val)
            record["mem_percent"] = max(record["mem_percent"], mem_val)
            if label and binary_exists is not False:
                _index_key(index, label, record)
        elif label and binary_exists is not False:
            record = _new_owner_record(
                source=label,
                bundle_id=label if is_reverse_dns_bundle_id(label) else None,
                installed=bool(binary_exists) if binary_exists is not None else False,
                running=is_running,
                startup_enabled=not disabled,
                last_used_raw="Running" if is_running else "Unknown",
                app_type=sentry.get("type", "daemon"),
                cpu_percent=cpu_val,
                mem_percent=mem_val,
                path=exec_path,
                folder_name=_extract_app_folder_name(exec_path),
            )
            _index_key(index, label, record)

    return index


def _match_startup_to_owner(
    label: str,
    exec_path: str,
    index: Dict[str, Dict[str, Any]],
    path_to_record: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Deterministically match a startup item's label or executable to an owner record."""
    label_lower = label.lower() if label else ""

    if label_lower and label_lower in index:
        return index[label_lower]

    if label_lower:
        prefix_owner = _find_bundle_prefix_owner([label_lower], index)
        if prefix_owner is not None:
            return prefix_owner

    if exec_path:
        if path_to_record:
            matched = _match_app_path(exec_path, path_to_record)
            if matched is not None:
                return matched
        else:
            exec_lower = exec_path.lower()
            for rec in _unique_owner_records(index):
                rec_path = (rec.get("_path") or "").rstrip("/").lower()
                if rec_path.endswith(".app") and exec_lower.startswith(rec_path + "/"):
                    return rec

        folder_name = _extract_app_folder_name(exec_path)
        if folder_name and folder_name.lower() in index:
            return index[folder_name.lower()]

        exec_base = os.path.basename(exec_path).lower()
        if exec_base and exec_base in index:
            return index[exec_base]

    return None


def _lookup_owner(
    ownership_index: Dict[str, Dict[str, Any]],
    name: Optional[str] = None,
    bundle_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Look up an owner record by exact bundle_id, exact name, .ShipIt/.savedState/.app
    stripped name, or installed bundle_id prefix (e.g. com.vendor.app.ShipIt).
    """
    if not ownership_index:
        return None

    candidates: List[str] = []
    if _is_valid_bundle_id(bundle_id):
        candidates.append(bundle_id.strip().lower())
    if isinstance(name, str) and name.strip():
        n = name.strip().lower()
        candidates.append(n)
        for suffix in (".shipit", ".savedstate", ".app"):
            if n.endswith(suffix) and len(n) > len(suffix):
                candidates.append(n[: -len(suffix)])

    for key in candidates:
        if key in ownership_index:
            return ownership_index[key]

    return _find_bundle_prefix_owner(candidates, ownership_index)


def _is_active_owner(owner: Optional[Dict[str, Any]]) -> bool:
    if owner is None:
        return False
    return bool(
        owner.get("installed")
        or owner.get("running")
        or owner.get("startup_enabled")
    )


def _lookup_vendor_cache_owners(
    entry_name: str,
    target_path: str,
    ownership_index: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Conservatively resolve vendor-grouped cache folders (e.g. ~/Library/Caches/Google)
    to matching installed or running owner records without following symlinks.
    """
    if not ownership_index or not isinstance(entry_name, str):
        return []
    vendor_raw = entry_name.strip()
    vendor_lower = vendor_raw.lower()
    if (
        len(vendor_lower) < 2
        or is_reverse_dns_bundle_id(vendor_raw)
        or is_apple_bundle_id(vendor_raw)
    ):
        return []

    matched: List[Dict[str, Any]] = []
    seen_ids: set = set()

    def _is_excluded_record(rec: Dict[str, Any]) -> bool:
        if rec.get("app_type") == "system":
            return True
        bid = rec.get("bundle_id")
        if isinstance(bid, str) and is_apple_bundle_id(bid):
            return True
        rec_path = rec.get("_path")
        if isinstance(rec_path, str) and rec_path.startswith("/System/"):
            return True
        return False

    def _add_match(rec: Optional[Dict[str, Any]], require_app: bool = False) -> None:
        if rec is None or _is_excluded_record(rec):
            return
        if not (rec.get("installed") or rec.get("running")):
            return
        if require_app and not (rec.get("installed") or rec.get("app_type") == "user_app"):
            return
        rid = id(rec)
        if rid not in seen_ids:
            seen_ids.add(rid)
            matched.append(rec)

    # 1. Inspect immediate non-symlink child directories (read-only, never following symlinks)
    if (
        isinstance(target_path, str)
        and target_path.strip()
        and not _has_invalid_path_syntax(target_path)
    ):
        scan_path = (
            os.path.expanduser(target_path)
            if target_path.startswith("~/")
            else target_path
        )
        try:
            st = os.lstat(scan_path)
        except OSError:
            st = None
        if st is not None and stat.S_ISDIR(st.st_mode):
            child_dirs: List[str] = []
            try:
                with os.scandir(scan_path) as it:
                    for child in it:
                        try:
                            if not child.is_dir(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        cname = child.name.strip()
                        if cname and not cname.startswith("."):
                            child_dirs.append(cname)
            except OSError:
                child_dirs = []

            for cname in sorted(child_dirs, key=str.lower):
                combined = _lookup_owner(ownership_index, name=f"{vendor_raw} {cname}")
                if combined is not None:
                    _add_match(combined)
                if is_orphan_eligible_bundle_id(cname):
                    cname_parts = cname.lower().split(".")
                    if len(cname_parts) >= 3 and cname_parts[1] == vendor_lower:
                        exact_child = _lookup_owner(ownership_index, name=cname)
                        if exact_child is not None:
                            _add_match(exact_child, require_app=True)

    # 2. Match installed/running apps by "<vendor> " name prefix or reverse-DNS vendor segment
    vendor_prefix = vendor_lower + " "
    prefix_matches: List[Dict[str, Any]] = []
    for rec in _unique_owner_records(ownership_index):
        if _is_excluded_record(rec) or not (rec.get("installed") or rec.get("running")):
            continue
        matched_record = False
        for cand_name in (rec.get("source"), rec.get("_folder_name")):
            if isinstance(cand_name, str) and cand_name.strip().lower().startswith(vendor_prefix):
                matched_record = True
                break
        if not matched_record:
            bid = rec.get("bundle_id")
            if isinstance(bid, str) and bid.strip():
                bid_lower = bid.strip().lower()
                if not is_apple_bundle_id(bid_lower):
                    parts = bid_lower.split(".")
                    if (
                        len(parts) >= 3
                        and parts[0] in _REVERSE_DNS_TLDS
                        and parts[1] == vendor_lower
                    ):
                        matched_record = True
        if matched_record:
            prefix_matches.append(rec)

    for rec in sorted(prefix_matches, key=lambda r: (r.get("source") or "").lower()):
        _add_match(rec)

    return matched


def _has_weak_filename_app_match(
    filename: str,
    ownership_index: Dict[str, Dict[str, Any]],
) -> Optional[str]:
    """
    Detect weak filename-only similarity between an installer filename and an
    installed app name. Returns the matched app name for evidence only — NEVER
    used to assert verified ownership.
    """
    stem = os.path.splitext(filename)[0].lower()
    stem_compact = re.sub(r"[^a-z0-9]", "", stem)
    stem_tokens = set(_TOKEN_RE.findall(stem))
    if not stem_compact:
        return None

    for rec in _unique_owner_records(ownership_index):
        if not rec.get("installed"):
            continue
        for candidate_name in (rec.get("source"), rec.get("_folder_name")):
            if not isinstance(candidate_name, str) or not candidate_name.strip():
                continue
            app_lower = candidate_name.strip().lower()
            app_compact = re.sub(r"[^a-z0-9]", "", app_lower)
            app_tokens = _TOKEN_RE.findall(app_lower)
            if len(app_compact) < 3 or not app_tokens:
                continue
            if app_compact in stem_compact or (
                all(tok in stem_tokens for tok in app_tokens)
                and sum(len(tok) for tok in app_tokens) >= 3
            ):
                return rec["source"]
    return None


# ---------------------------------------------------------------------------
# 2. Individual Classifiers
# ---------------------------------------------------------------------------

def _apply_running_cache_blocker(
    candidate: CleanupCandidate,
    active_owner: Optional[Dict[str, Any]],
) -> None:
    if active_owner is not None and active_owner["running"]:
        candidate.add_blocker(f"Close {active_owner['source']} before cleaning this cache.")
        candidate.add_evidence(
            f"{active_owner['source']} is currently running; close the application before clearing its cache."
        )


def classify_cache(
    entry: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """Classify an application cache directory using Apple ~/Library/Caches semantics."""
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)
    is_shipit = ".shipit" in name.lower() or name.lower().endswith("shipit")

    in_standard_cache = is_in_standard_cache_dir(target, home_dir=home_dir)
    owner = _lookup_owner(ownership_index, name=name, bundle_id=entry.get("bundle_id"))
    active_owner = owner if _is_active_owner(owner) else None

    candidate = CleanupCandidate(
        id=_make_candidate_id("cache", target),
        target=target,
        target_type="directory",
        category="cache",
        safety_tier="A" if in_standard_cache else "C",
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
    )

    if not in_standard_cache:
        candidate.reversible = True
        candidate.recommended_action = "review"
        candidate.add_evidence(
            f"Path '{target}' is outside standard ~/Library/Caches; cannot assume Apple reconstructible cache semantics."
        )
        if active_owner is not None:
            _apply_owner_fields(candidate, active_owner)
            _apply_running_cache_blocker(candidate, active_owner)
    else:
        candidate.safety_tier = "A"
        candidate.reconstructible = True
        candidate.persistent_state = False
        candidate.user_generated = False
        candidate.reversible = True
        candidate.recommended_action = "clear_cache"
        if active_owner is not None:
            _apply_owner_fields(candidate, active_owner)
            candidate.add_evidence(
                f"Located in standard ~/Library/Caches for '{active_owner['source']}'; reconstructible application cache."
            )
            _apply_running_cache_blocker(candidate, active_owner)
        elif is_orphan_eligible_bundle_id(name):
            candidate.category = "orphaned_cache"
            candidate.installed_app = False
            candidate.app_running = False
            candidate.startup_enabled = False
            candidate.add_evidence(
                f"Reverse-DNS cache '{name}' in ~/Library/Caches does not match any installed app, "
                "running process, or startup entry (orphaned cache)."
            )
        elif is_apple_bundle_id(name):
            candidate.add_evidence(
                f"Apple bundle identifier '{name}' in ~/Library/Caches is excluded from orphan classification; ownership/running state is unknown."
            )
        else:
            vendor_owners = (
                _lookup_vendor_cache_owners(
                    name,
                    _normalize_target_path(target, home_dir=home_dir),
                    ownership_index,
                )
                if owner is None
                else []
            )
            if vendor_owners:
                running_owners = [rec for rec in vendor_owners if rec.get("running")]
                installed_any = any(bool(rec.get("installed")) for rec in vendor_owners)
                startup_any = any(bool(rec.get("startup_enabled")) for rec in vendor_owners)
                last_used_vals = [
                    rec["last_used_days"]
                    for rec in vendor_owners
                    if rec.get("last_used_days") is not None
                ]
                min_last_used = min(last_used_vals) if last_used_vals else None

                if running_owners:
                    running_names = [rec["source"] for rec in running_owners]
                    candidate.source = (
                        running_names[0]
                        if len(running_names) == 1
                        else f"{name} ({', '.join(running_names[:3])})"
                    )
                    candidate.installed_app = installed_any
                    candidate.app_running = True
                    candidate.startup_enabled = startup_any
                    candidate.last_used_days = min_last_used
                    if len(running_names) == 1:
                        candidate.add_evidence(
                            f"Vendor cache folder '{name}' in ~/Library/Caches is associated with "
                            f"running app '{running_names[0]}'."
                        )
                    else:
                        candidate.add_evidence(
                            f"Vendor cache folder '{name}' in ~/Library/Caches is associated with "
                            f"running apps: {', '.join(running_names[:3])}."
                        )
                    for rec in running_owners:
                        _apply_running_cache_blocker(candidate, rec)
                else:
                    names = [rec["source"] for rec in vendor_owners]
                    candidate.installed_app = installed_any
                    candidate.app_running = False
                    candidate.startup_enabled = startup_any
                    candidate.last_used_days = min_last_used
                    if len(vendor_owners) == 1:
                        candidate.source = names[0]
                        candidate.recommended_action = "clear_cache"
                        candidate.add_evidence(
                            f"Vendor cache folder '{name}' in ~/Library/Caches is associated with "
                            f"installed app '{names[0]}' (currently closed); reconstructible application cache."
                        )
                    else:
                        candidate.source = f"{name} ({', '.join(names[:3])})"
                        candidate.recommended_action = "review"
                        candidate.add_evidence(
                            f"Shared vendor cache folder '{name}' in ~/Library/Caches is associated with "
                            f"multiple installed apps ({', '.join(names[:3])}); review before clearing."
                        )
            else:
                candidate.add_evidence(
                    f"Cache '{name}' in ~/Library/Caches has unknown ownership; app installation and running state are unknown."
                )

    if is_shipit:
        candidate.add_evidence(
            f"Auto-updater staging folder (.ShipIt) detected for '{name}'; holds temporary update downloads."
        )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_developer_cache(
    entry: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """Classify a rebuildable developer tooling cache (npm, pip, Homebrew, Xcode, etc.)."""
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)

    owner = (
        _lookup_owner(ownership_index, bundle_id=entry.get("bundle_id"))
        if entry.get("bundle_id")
        else None
    )
    active_owner = owner if _is_active_owner(owner) else None

    candidate = CleanupCandidate(
        id=_make_candidate_id("dev-cache", target),
        target=target,
        target_type="directory",
        category="developer_cache",
        safety_tier="A",
        source=active_owner["source"] if active_owner else str(name),
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
        last_used_days=active_owner["last_used_days"] if active_owner else None,
        installed_app=active_owner["installed"] if active_owner else None,
        app_running=active_owner["running"] if active_owner else None,
        startup_enabled=active_owner["startup_enabled"] if active_owner else None,
        reconstructible=True,
        user_generated=False,
        persistent_state=False,
        reversible=True,
        recommended_action="clear_cache",
    )

    candidate.add_evidence(
        f"Developer cache '{name}' is reconstructible on demand."
    )
    candidate.add_evidence(
        "Rebuild-time tradeoff: clearing this cache frees disk space now but may increase "
        "next build or package re-download times."
    )
    _apply_running_cache_blocker(candidate, active_owner)

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_application_support(
    entry: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """
    Classify ~/Library/Application Support directories and Apple device backups.
    Application Support is ALWAYS persistent state (Tier C, review) and never
    auto-cleaned as cache. Device backups are Tier D protected.
    """
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)

    is_backup = (
        entry.get("kind") == "device_backup"
        or _is_device_backup_path(target, home_dir=home_dir)
    )
    if is_backup:
        unsafe_path = _is_unsafe_for_preserved_action(target, home_dir=home_dir)
        can_preserve_native = (
            not unsafe_path and _is_device_backup_path(target, home_dir=home_dir)
        )
        candidate = CleanupCandidate(
            id=_make_candidate_id("device-backup", target),
            target=target,
            target_type="directory",
            category="device_backup",
            safety_tier="D",
            source=str(name),
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            age_days=age_days,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=True,
            reversible=False,
            recommended_action=None if unsafe_path else "open_native_management",
        )
        candidate.add_blocker(
            "Device backups are protected and cannot be cleaned automatically; use Finder or System Settings."
        )
        candidate.add_evidence(
            "Device backup directory (MobileSync/Backup) contains persistent device backups; manage via native macOS tools."
        )
        _apply_path_protection(
            candidate,
            home_dir=home_dir,
            preserve_actions=("open_native_management",) if can_preserve_native else (),
        )
        return candidate

    owner = _lookup_owner(ownership_index, name=name, bundle_id=entry.get("bundle_id"))
    active_owner = owner if _is_active_owner(owner) else None

    candidate = CleanupCandidate(
        id=_make_candidate_id("app-support", target),
        target=target,
        target_type="directory",
        category="app_support",
        safety_tier="C",
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
        reconstructible=False,
        persistent_state=True,
        reversible=False,
        recommended_action="review",
    )

    if active_owner is not None:
        _apply_owner_fields(candidate, active_owner)
        candidate.add_evidence(
            f"Application Support data for '{active_owner['source']}' holds persistent application state "
            "(Apple semantics) and must never be auto-cleaned as cache."
        )
    elif is_orphan_eligible_bundle_id(name):
        candidate.installed_app = False
        candidate.app_running = False
        candidate.startup_enabled = False
        candidate.add_evidence(
            f"No matching installed app, running process, or startup entry found for '{name}', "
            "but Application Support folders may hold surviving user state, databases, or licenses and require manual review."
        )
    elif is_apple_bundle_id(name):
        candidate.add_evidence(
            f"Apple Application Support folder '{name}' holds persistent state and is excluded from orphan classification; manual review required."
        )
    else:
        candidate.add_evidence(
            f"Application Support folder '{name}' has unknown ownership and may hold persistent user or app state; manual review required."
        )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_installer(
    entry: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """
    Classify installer files (.dmg, .pkg, .iso, or installer archives).
    Only verified bundle-ID matches assert ownership; weak filename-only
    similarity is explicitly unverified and downgraded to review.
    """
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    ext = os.path.splitext(name)[1].lower()
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)
    in_downloads = is_in_downloads(target, home_dir=home_dir)

    verified_bid = entry.get("verified_bundle_id") or entry.get("bundle_id")
    verified_owner: Optional[Dict[str, Any]] = None
    if _is_valid_bundle_id(verified_bid):
        looked_up = _lookup_owner(ownership_index, bundle_id=verified_bid)
        if looked_up is not None and looked_up.get("installed"):
            verified_owner = looked_up

    candidate = CleanupCandidate(
        id=_make_candidate_id("installer", target),
        target=target,
        target_type="file",
        category="installer",
        safety_tier="B",
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
        reconstructible=True if ext in (".dmg", ".pkg") else None,
        user_generated=False if ext in (".dmg", ".pkg") else None,
        persistent_state=False,
        reversible=True,
    )

    if verified_owner is not None:
        _apply_owner_fields(candidate, verified_owner)
        candidate.installed_app = True
        candidate.add_evidence(
            f"Verified bundle identity '{verified_bid}' matches installed application '{verified_owner['source']}'."
        )

    if ext == ".iso":
        candidate.recommended_action = "review"
        if in_downloads and (age_days is None or age_days >= policy.large_file_recent_days):
            candidate.add_evidence(
                f"ISO disk image '{name}' in ~/Downloads is a strong review candidate; "
                "ISOs may be OS installation media or archived disc images."
            )
        else:
            candidate.add_evidence(
                f"ISO disk image '{name}' requires manual review before removal."
            )
    elif ext in (".dmg", ".pkg"):
        if verified_owner is not None:
            candidate.recommended_action = "move_to_trash"
        else:
            weak_match = (
                entry.get("filename_match")
                or _has_weak_filename_app_match(name, ownership_index)
            )
            if weak_match:
                candidate.recommended_action = "review"
                candidate.add_evidence(
                    f"Filename '{name}' resembles installed app '{weak_match}', but filename-only "
                    "matching is unverified without a verified bundle identity; downgraded to review."
                )
            elif in_downloads:
                if age_days is not None and age_days < policy.large_file_recent_days:
                    candidate.recommended_action = "review"
                    candidate.add_evidence(
                        f"Unmatched installer '{name}' in ~/Downloads was recently downloaded "
                        f"({age_days} days ago < {policy.large_file_recent_days}-day threshold); "
                        "downgraded to review."
                    )
                else:
                    candidate.recommended_action = "move_to_trash"
                    candidate.add_evidence(
                        f"Unmatched installer '{name}' in ~/Downloads can be safely moved to Trash."
                    )
            else:
                candidate.recommended_action = "review"
                candidate.add_evidence(
                    f"Installer '{name}' is located outside ~/Downloads and has no verified bundle match; review before removal."
                )
    else:
        candidate.recommended_action = "review"
        candidate.add_evidence(
            f"Installer archive '{name}' requires review before removal."
        )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_trash_item(
    entry: Dict[str, Any],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """
    Classify an item inside ~/.Trash using configurable project age defaults.
    Emptying Trash is irreversible and always requires explicit confirmation.
    """
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)

    raw_tt = entry.get("target_type")
    if raw_tt in ("file", "directory"):
        target_type = raw_tt
    elif entry.get("is_dir") or os.path.isdir(target):
        target_type = "directory"
    else:
        target_type = "file"

    candidate = CleanupCandidate(
        id=_make_candidate_id("trash", target),
        target=target,
        target_type=target_type,
        category="trash",
        safety_tier="B",
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
        reconstructible=False,
        reversible=False,
    )

    if age_days is None:
        candidate.recommended_action = "review"
        candidate.add_evidence(
            f"Trash item '{name}' has unknown age; manual review and explicit confirmation required "
            "because emptying Trash is permanent."
        )
    elif age_days < policy.trash_ignore_days:
        candidate.recommended_action = None
        candidate.add_evidence(
            f"Trash item '{name}' is {age_days} days old (< configurable project default of "
            f"{policy.trash_ignore_days} days, not an Apple-defined rule); informational only."
        )
    elif age_days < policy.trash_strong_days:
        candidate.recommended_action = "review"
        candidate.add_evidence(
            f"Trash item '{name}' is {age_days} days old (within configurable project defaults of "
            f"{policy.trash_ignore_days}-{policy.trash_strong_days} days, not Apple-defined rules); "
            "low-priority review. Emptying Trash is permanent and requires explicit confirmation."
        )
    else:
        candidate.recommended_action = "review"
        candidate.add_evidence(
            f"Trash item '{name}' is {age_days} days old (>= configurable project default of "
            f"{policy.trash_strong_days} days, not an Apple-defined rule); strong cleanup candidate. "
            "Emptying Trash is permanent and requires explicit confirmation."
        )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_log(
    entry: Dict[str, Any],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """Classify a user/application log file or directory."""
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)

    ext = os.path.splitext(name)[1].lower()
    raw_tt = entry.get("target_type")
    if raw_tt in ("file", "directory"):
        target_type = raw_tt
    elif entry.get("is_dir") or os.path.isdir(target):
        target_type = "directory"
    elif ext in _LOG_FILE_EXTENSIONS or "." in name:
        target_type = "file"
    else:
        target_type = "directory"

    candidate = CleanupCandidate(
        id=_make_candidate_id("log", target),
        target=target,
        target_type=target_type,
        category="log",
        safety_tier="A",
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
        reconstructible=True,
        user_generated=False,
        persistent_state=False,
        reversible=True,
        recommended_action="move_to_trash",
    )
    candidate.add_evidence(
        f"Log artifact '{name}' is reconstructible and can be safely moved to Trash."
    )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def _classify_download_archive(
    entry: Dict[str, Any],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """Classify an archive file inside ~/Downloads."""
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)
    is_recent = age_days is not None and age_days < policy.large_file_recent_days

    candidate = CleanupCandidate(
        id=_make_candidate_id("archive", target),
        target=target,
        target_type="file",
        category="archive",
        safety_tier="B",
        size_bytes=size_bytes,
        estimated_reclaim_bytes=size_bytes,
        age_days=age_days,
        reversible=True,
        recommended_action=None if is_recent else "review",
    )

    if is_recent:
        candidate.add_evidence(
            f"Archive '{name}' in ~/Downloads was modified recently ({age_days} days ago < "
            f"{policy.large_file_recent_days}-day threshold); no cleanup recommended."
        )
    elif age_days is not None:
        candidate.add_evidence(
            f"Old archive '{name}' in ~/Downloads ({age_days} days old); review whether its contents "
            "have already been extracted before removing."
        )
    else:
        candidate.add_evidence(
            f"Archive '{name}' in ~/Downloads requires review before removal."
        )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_large_file(
    entry: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """
    Classify a large user file. Large files NEVER trigger automatic deletion;
    protection and recency checks run first.
    """
    target = entry.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    name = entry.get("name") or os.path.basename(target.rstrip("/")) or target
    size_bytes = _extract_size_bytes(entry)
    age_days = _extract_age_days(entry, now=now)

    # 1. Centralized path protection check runs first
    is_protected, prot_reason = check_path_protection(target, home_dir=home_dir)
    unsafe_path = _is_unsafe_for_preserved_action(target, home_dir=home_dir)

    # 2. Cloud-backed paths (iCloud Drive / CloudStorage) — never preserve offload on unsafe/system paths
    if not unsafe_path and _is_cloud_backed_path(target, home_dir=home_dir):
        candidate = CleanupCandidate(
            id=_make_candidate_id("cloud-file", target),
            target=target,
            target_type="file",
            category="cloud_backed",
            safety_tier="D",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            age_days=age_days,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=True,
            reversible=False,
            recommended_action="offload",
        )
        candidate.add_blocker(
            prot_reason or "Cloud-backed storage is protected and must never be auto-deleted."
        )
        candidate.add_evidence(
            f"Cloud-backed file '{name}' resides in iCloud Drive or CloudStorage; "
            "offload via cloud provider instead of deleting."
        )
        return candidate

    def _personal_candidate(
        protected: bool,
        recommended_action: Optional[str],
    ) -> CleanupCandidate:
        return CleanupCandidate(
            id=_make_candidate_id("large-file", target),
            target=target,
            target_type="file",
            category="personal_file",
            safety_tier="D",
            size_bytes=size_bytes,
            estimated_reclaim_bytes=size_bytes,
            age_days=age_days,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=protected,
            reversible=False,
            recommended_action=recommended_action,
        )

    # 3. Other protected paths (Documents, Desktop, Photos, Music, Keychains, traversal, system, etc.)
    if is_protected or unsafe_path:
        candidate = _personal_candidate(protected=True, recommended_action=None)
        msg = prot_reason or "Path is protected by centralized safety policy."
        candidate.add_blocker(msg)
        candidate.add_evidence(f"Protected path: {msg}")
        candidate.add_evidence("Large personal files in protected locations are never recommended for cleanup.")
        if age_days is not None and age_days < policy.large_file_recent_days:
            candidate.add_evidence(
                f"File was modified recently ({age_days} days ago < {policy.large_file_recent_days} days); "
                "no cleanup recommended."
            )
        return candidate

    ext = os.path.splitext(name)[1].lower()
    in_downloads = is_in_downloads(target, home_dir=home_dir)
    is_recent = age_days is not None and age_days < policy.large_file_recent_days

    # 4. Old installers in Downloads -> delegate to classify_installer
    if in_downloads and not is_recent and ext in INSTALLER_EXTENSIONS:
        return classify_installer(entry, ownership_index, home_dir=home_dir, policy=policy, now=now)

    # 5. Old archives in Downloads -> archive review
    if in_downloads and not is_recent and ext in ARCHIVE_EXTENSIONS:
        return _classify_download_archive(entry, home_dir=home_dir, policy=policy, now=now)

    # 6. Recent personal media/documents -> Tier D, no cleanup recommended
    if is_recent:
        candidate = _personal_candidate(protected=False, recommended_action=None)
        candidate.add_evidence(
            f"Recent personal file '{name}' (modified {age_days} days ago < {policy.large_file_recent_days}-day "
            "recency threshold); no cleanup recommended."
        )
        return candidate

    # 7. Other old large unprotected user files -> Tier D review (never auto-delete)
    candidate = _personal_candidate(protected=False, recommended_action="review")
    candidate.add_evidence(
        f"Large user file '{name}' requires manual review; large files are never automatically deleted."
    )
    return candidate


def _compute_app_sizes(app: Dict[str, Any]) -> Tuple[int, float, float]:
    """
    Accurately compute (total_bytes, total_mb, data_mb) for an application entry,
    handling schemas that omit size_bytes/app_size_bytes.
    """
    assoc_mb = sum(
        float(p.get("size_mb", 0.0) or 0.0)
        for p in (app.get("associated_paths") or [])
        if isinstance(p, dict)
    )
    raw_data_mb = app.get("data_size_mb")
    data_mb = float(raw_data_mb) if _is_non_bool_number(raw_data_mb) else 0.0
    data_mb = max(data_mb, assoc_mb)

    raw_data_bytes = app.get("data_size_bytes")
    if _is_non_bool_number(raw_data_bytes) and raw_data_bytes > 0:
        data_mb = max(data_mb, float(raw_data_bytes) / (1024 ** 2))
        data_bytes = int(raw_data_bytes)
    else:
        data_bytes = round(data_mb * (1024 ** 2))

    raw_size_bytes = app.get("size_bytes")
    raw_app_bytes = app.get("app_size_bytes")
    raw_total_mb = app.get("total_size_mb")
    raw_app_mb = app.get("app_size_mb")

    if _is_non_bool_number(raw_size_bytes) and raw_size_bytes > 0:
        total_bytes = int(raw_size_bytes)
    elif _is_non_bool_number(raw_app_bytes) and raw_app_bytes > 0:
        total_bytes = int(raw_app_bytes) + data_bytes
    elif _is_non_bool_number(raw_total_mb) and raw_total_mb > 0:
        total_bytes = round(float(raw_total_mb) * (1024 ** 2))
    elif _is_non_bool_number(raw_app_mb) and raw_app_mb > 0:
        total_bytes = round((float(raw_app_mb) + data_mb) * (1024 ** 2))
    else:
        total_bytes = data_bytes

    total_mb = total_bytes / (1024 ** 2)
    return max(0, total_bytes), total_mb, data_mb


def classify_unused_application(
    app: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> Optional[CleanupCandidate]:
    """
    Classify a potentially unused installed application for manual review.
    Ignores system software and guards against unreliable Spotlight 'Never' dates.
    """
    target = app.get("path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    # Ignore system software
    if app.get("type") == "system" or _is_system_prefix_path(target, home_dir=home_dir):
        return None

    name = app.get("name") or _extract_app_folder_name(target) or os.path.basename(target)
    total_bytes, total_mb, data_mb = _compute_app_sizes(app)
    if total_mb < policy.unused_app_min_mb:
        return None

    folder_name = _extract_app_folder_name(target)
    owner = (
        _lookup_owner(ownership_index, name=name, bundle_id=app.get("bundle_id"))
        or (
            _lookup_owner(ownership_index, name=folder_name)
            if folder_name
            else None
        )
    )

    app_running: Optional[bool]
    startup_enabled: Optional[bool]
    if owner is not None:
        app_running = bool(owner["running"])
        startup_enabled = bool(owner["startup_enabled"])
    else:
        app_running = app.get("running") if isinstance(app.get("running"), bool) else None
        startup_enabled = app.get("startup") if isinstance(app.get("startup"), bool) else None

    last_used_raw = app.get("last_used")
    if last_used_raw is None and owner is not None:
        last_used_raw = owner.get("last_used_raw")

    is_never = isinstance(last_used_raw, str) and last_used_raw.strip().lower() == "never"
    last_used_days = _parse_date_days(last_used_raw, now=now)
    if last_used_days is None and owner is not None and not is_never:
        last_used_days = owner.get("last_used_days")

    # Determine whether this app qualifies as an unused-app candidate
    if not is_never:
        if last_used_days is None or last_used_days <= policy.unused_app_min_days:
            return None

    candidate = CleanupCandidate(
        id=_make_candidate_id("app", target),
        target=target,
        target_type="app",
        category="installed_app",
        safety_tier="B",
        source=str(name),
        size_bytes=total_bytes,
        estimated_reclaim_bytes=total_bytes,
        last_used_days=last_used_days,
        installed_app=True,
        app_running=app_running,
        startup_enabled=startup_enabled,
        reconstructible=False,
        user_generated=False,
        persistent_state=data_mb > 0.0,
        reversible=False,
        recommended_action="review",
    )

    has_substantial_data = data_mb >= 100.0
    blocked_for_uninstall = False

    if app_running is True:
        blocked_for_uninstall = True
        candidate.add_blocker(f"{name} is currently running; do not uninstall an active application.")
        candidate.add_evidence(f"'{name}' is currently running in memory.")

    if startup_enabled is True:
        blocked_for_uninstall = True
        candidate.add_blocker(f"{name} has an enabled startup item; review startup configuration first.")
        candidate.add_evidence(f"'{name}' is configured to launch automatically at startup.")

    if is_never:
        if app_running is True or startup_enabled is True or has_substantial_data:
            blocked_for_uninstall = True
            candidate.add_evidence(
                f"Spotlight last-used metadata reports 'Never' for '{name}', but this signal may be unreliable "
                f"(running={app_running}, startup_enabled={startup_enabled}, associated_data={data_mb:.1f} MB)."
            )
            if has_substantial_data:
                candidate.add_blocker(
                    f"{name} has {data_mb:.1f} MB of associated data; Spotlight 'Never' cannot be used as sole evidence of disuse."
                )
        else:
            candidate.add_evidence(
                f"'{name}' ({total_mb:.1f} MB) reports Spotlight last-used 'Never' with no running processes, "
                "no startup items, and minimal associated data; review before uninstalling "
                "(Spotlight last-used metadata may occasionally be incomplete)."
            )
            if total_mb > policy.unused_app_strong_mb:
                candidate.add_evidence(
                    f"Large unused footprint ({total_mb:.1f} MB > {policy.unused_app_strong_mb:.0f} MB strong threshold)."
                )
    else:
        candidate.add_evidence(
            f"'{name}' ({total_mb:.1f} MB) was last used {last_used_days} days ago "
            f"(> {policy.unused_app_min_days}-day inactivity threshold); manual review required (never auto-uninstall)."
        )
        if total_mb > policy.unused_app_strong_mb and last_used_days > policy.unused_app_strong_days:
            candidate.add_evidence(
                f"Strong unused-application signal: footprint ({total_mb:.1f} MB > {policy.unused_app_strong_mb:.0f} MB) "
                f"and inactivity ({last_used_days} days > {policy.unused_app_strong_days} days) exceed strong thresholds."
            )

    if blocked_for_uninstall:
        candidate.recommended_action = None

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


def classify_startup_item(
    entry: Dict[str, Any],
    ownership_index: Dict[str, Dict[str, Any]],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Optional[CleanupCandidate]:
    """
    Classify orphaned startup items (missing binary) and active startup items
    consuming meaningful CPU/RAM for rarely used applications.
    """
    target = entry.get("plist_path") or ""
    if not isinstance(target, str) or not target.strip():
        return None

    label = (entry.get("label") or os.path.basename(target)).strip()
    executable = (entry.get("executable") or "").strip()
    disabled = bool(entry.get("disabled", False))
    binary_exists = entry.get("binary_exists")
    is_running = bool(
        entry.get("is_running")
        or entry.get("running")
        or entry.get("pid") is not None
    )
    cpu = float(entry.get("cpu", 0.0) or 0.0)
    mem = float(entry.get("mem", 0.0) or 0.0)

    is_orphaned = bool(executable) and binary_exists is False
    owner = _match_startup_to_owner(label=label, exec_path=executable, index=ownership_index)
    owner_last_used_days = owner.get("last_used_days") if owner is not None else None
    is_heavy_rarely_used = (
        not is_orphaned
        and not disabled
        and is_running
        and (cpu >= 5.0 or mem >= 2.0)
        and owner_last_used_days is not None
        and owner_last_used_days > 90
    )

    if not is_orphaned and not is_heavy_rarely_used:
        return None

    is_system_path = _is_system_prefix_path(target, home_dir=home_dir)
    requires_admin = (
        not is_system_path
        and (
            _is_admin_launch_path(target, home_dir=home_dir)
            or entry.get("type") in ("global_agent", "system_daemon")
        )
    )

    candidate = CleanupCandidate(
        id=_make_candidate_id("startup", target),
        target=target,
        target_type="startup_item",
        category="startup_item",
        safety_tier="B",
        source=None if is_orphaned else (owner["source"] if owner else label),
        size_bytes=0,
        estimated_reclaim_bytes=0,
        last_used_days=None if is_orphaned else owner_last_used_days,
        installed_app=False if is_orphaned else (owner["installed"] if owner else None),
        app_running=False if is_orphaned else True,
        startup_enabled=(not disabled) if is_orphaned else True,
        reconstructible=False,
        user_generated=False,
        persistent_state=False,
        reversible=True,
        recommended_action="disable_startup",
    )

    if is_orphaned:
        candidate.add_evidence(
            f"Orphaned startup item '{label}' references missing executable '{executable}'."
        )
    else:
        candidate.add_evidence(
            f"Active startup item '{label}' for rarely used application '{candidate.source}' "
            f"(last used {owner_last_used_days} days ago) is currently using {cpu:.1f}% CPU and {mem:.1f}% RAM."
        )

    candidate.add_evidence(
        "Single-sample CPU/RAM telemetry does not measure boot-time startup impact."
    )

    if requires_admin:
        candidate.add_blocker(
            f"Disabling system-wide startup plist '{target}' requires administrator privileges."
        )
        candidate.add_evidence(
            "Startup plist resides in /Library/LaunchDaemons or /Library/LaunchAgents and requires administrator privileges."
        )

    _apply_path_protection(candidate, home_dir=home_dir)
    return candidate


# ---------------------------------------------------------------------------
# 3. Snapshot Orchestrator
# ---------------------------------------------------------------------------

def classify_snapshot(
    snapshot: Dict[str, Any],
    home_dir: Optional[str] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
    now: Optional[datetime.datetime] = None,
) -> List[CleanupCandidate]:
    """
    Classify all supported snapshot sections into a deduplicated, deterministic
    list of CleanupCandidate objects.

    Ordering ensures more specific classifications win on path collisions
    (e.g. device_backups before application_support, developer_caches before
    caches, downloads.installers/archives before large_files).
    """
    ref_now = _coerce_now(now)
    ownership_index = build_ownership_index(snapshot, now=ref_now)
    files_data = snapshot.get("files") or {}
    downloads = files_data.get("downloads") or {}

    candidates: List[CleanupCandidate] = []
    seen_targets: set = set()

    def _add(cand: Optional[CleanupCandidate]) -> None:
        if cand is None:
            return
        key = _dedup_key(cand.target, home_dir=home_dir)
        if key in seen_targets:
            return
        seen_targets.add(key)
        candidates.append(cand)

    # 1. Device backups (before application_support)
    device_backups = list(files_data.get("device_backups") or []) + list(
        snapshot.get("device_backups") or []
    )
    for entry in device_backups:
        if isinstance(entry, dict):
            backup_entry = dict(entry)
            backup_entry.setdefault("kind", "device_backup")
            _add(
                classify_application_support(
                    backup_entry, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 2. Developer caches (before generic caches so ~/Library/Caches/pip & Homebrew aren't duplicated)
    for entry in files_data.get("developer_caches") or []:
        if isinstance(entry, dict):
            _add(
                classify_developer_cache(
                    entry, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 3. User/application caches
    for entry in files_data.get("caches") or []:
        if isinstance(entry, dict):
            _add(
                classify_cache(
                    entry, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 4. Application Support
    app_support_entries = list(files_data.get("application_support") or []) + list(
        snapshot.get("application_support") or []
    )
    for entry in app_support_entries:
        if isinstance(entry, dict):
            _add(
                classify_application_support(
                    entry, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 5. Downloads installers (before large_files)
    for entry in downloads.get("installers") or []:
        if isinstance(entry, dict):
            _add(
                classify_installer(
                    entry, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 6. Downloads archives (before large_files)
    for entry in downloads.get("archives") or []:
        if isinstance(entry, dict):
            _add(
                _classify_download_archive(
                    entry, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 7. Trash items
    for entry in files_data.get("trash") or []:
        if isinstance(entry, dict):
            _add(classify_trash_item(entry, home_dir=home_dir, policy=policy, now=ref_now))

    # 8. Logs
    for entry in files_data.get("logs") or []:
        if isinstance(entry, dict):
            _add(classify_log(entry, home_dir=home_dir, policy=policy, now=ref_now))

    # 9. Large files
    for entry in files_data.get("large_files") or []:
        if isinstance(entry, dict):
            _add(
                classify_large_file(
                    entry, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 10. Unused installed applications
    for app in snapshot.get("applications") or []:
        if isinstance(app, dict):
            _add(
                classify_unused_application(
                    app, ownership_index, home_dir=home_dir, policy=policy, now=ref_now
                )
            )

    # 11. Startup items
    for sentry in snapshot.get("startup_entries") or []:
        if isinstance(sentry, dict):
            _add(
                classify_startup_item(
                    sentry, ownership_index, home_dir=home_dir, policy=policy
                )
            )

    return candidates
