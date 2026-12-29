"""
Analysis/app_manager.py

Strictly read-only Unified Application Manager API.
Builds cross-platform (macOS & Windows) application profiles by correlating
installed software, live processes, startup items, background services,
per-application caches/data, and cleanup candidates.

Safety invariants:
- Strictly read-only: no subprocess calls, no filesystem mutations.
- Persistent application data (Application Support, Preferences, Containers,
  AppData/Roaming, etc.) is NEVER marked disposable.
- Maintenance and uninstall hints are informational ONLY and never executed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import re
from typing import Any, Dict, List, Optional, Set, Tuple

VALID_SORT_KEYS = frozenset({
    "footprint",
    "cache",
    "memory",
    "cpu",
    "name",
    "last_used",
})

VALID_PATH_ROLES = frozenset({"cache", "app_support", "logs", "other"})
NON_DISPOSABLE_ROLES = frozenset({"app_support", "other"})

VALID_MAINTENANCE_MECHANISMS = frozenset({
    "system_protected",
    "macos_app_bundle",
    "windows_uninstaller",
    "manual_review",
})

_NON_APP_INVENTORY_TYPES = frozenset({
    "daemon",
    "user_agent",
    "global_agent",
    "global_daemon",
    "launch_agent",
    "launch_daemon",
})

_DAEMON_STARTUP_TYPES = frozenset({
    "daemon",
    "global_daemon",
    "launch_daemon",
})

_UNKNOWN_SENTINELS = frozenset({
    "",
    "unknown",
    "none",
    "n/a",
    "(null)",
})

_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")
_WIN_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_TOKEN_SPLIT_RE = re.compile(r"[\s._\-/\\]+")

_MACOS_SYSTEM_PREFIXES = (
    "/system/",
    "/usr/",
    "/bin/",
    "/sbin/",
)


def _clean_str(value: Any) -> Optional[str]:
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip().strip("\x00")
    return text if text else None


def _clean_known_str(value: Any) -> Optional[str]:
    text = _clean_str(value)
    if text is None or text.lower() in _UNKNOWN_SENTINELS:
        return None
    return text


def _non_neg_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(round(value)) if value >= 0 else None
    return None


def _mb_to_bytes(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        mb = float(value)
    except (TypeError, ValueError):
        return None
    if mb < 0:
        return None
    return int(round(mb * (1024 ** 2)))


def _safe_float(value: Any, default: float = 0.0) -> float:
    if value is None or isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _norm_path(path: Optional[str]) -> str:
    """Normalize a macOS or Windows path to forward slashes without trailing slash."""
    if not path or not isinstance(path, str):
        return ""
    p = path.strip().replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    if len(p) > 1 and not (len(p) == 3 and p[1:3] == ":/"):
        p = p.rstrip("/")
    return p


def _norm_path_key(path: Optional[str]) -> str:
    return _norm_path(path).lower()


def _path_basename(path: Optional[str]) -> str:
    norm = _norm_path(path)
    if not norm:
        return ""
    return norm.rsplit("/", 1)[-1]


def _is_path_prefix(prefix: str, target: str) -> bool:
    """Return True if target equals prefix or is a child path under prefix."""
    p = _norm_path_key(prefix)
    t = _norm_path_key(target)
    if not p or not t:
        return False
    if t == p:
        return True
    if p.endswith("/"):
        return t.startswith(p)
    return t.startswith(p + "/")


def _is_windows_path(path: Optional[str]) -> bool:
    if not path or not isinstance(path, str):
        return False
    return bool(_WIN_DRIVE_RE.match(path.strip()))


def _is_windows_system_path(path: Optional[str]) -> bool:
    norm = _norm_path_key(path)
    if not norm:
        return False
    if norm.startswith("/windows/"):
        return True
    if len(norm) >= 11 and norm[1:11] == ":/windows/":
        return True
    return False


def _is_macos_system_path(path: Optional[str]) -> bool:
    norm = _norm_path_key(path)
    if not norm:
        return False
    return any(norm.startswith(prefix) for prefix in _MACOS_SYSTEM_PREFIXES)


def _detect_platform(snapshot: Dict[str, Any], raw_app: Optional[Dict[str, Any]] = None) -> str:
    plat = _clean_str(snapshot.get("platform"))
    if plat:
        low = plat.lower()
        if low in ("windows", "win32"):
            return "windows"
        if low in ("macos", "darwin"):
            return "macos"
    if raw_app is not None:
        if raw_app.get("uninstall_string") or raw_app.get("quiet_uninstall_string"):
            return "windows"
        loc = raw_app.get("install_location") or raw_app.get("path")
        if _is_windows_path(loc):
            return "windows"
        if isinstance(loc, str) and (loc.endswith(".app") or loc.startswith("/")):
            return "macos"
    if isinstance(snapshot.get("services"), dict) and snapshot["services"]:
        return "windows"
    return "macos"


def _parse_reference_date(snapshot: Dict[str, Any]) -> datetime.date:
    ts = _clean_str(snapshot.get("timestamp"))
    if ts:
        m = _DATE_PREFIX_RE.match(ts)
        if m:
            try:
                return datetime.date.fromisoformat(m.group(1))
            except ValueError:
                pass
    return datetime.date.today()


def _parse_last_used(
    raw_last_used: Any,
    explicit_days: Any,
    ref_date: datetime.date,
) -> Tuple[Optional[str], Optional[int]]:
    days = _non_neg_int(explicit_days)
    cleaned = _clean_str(raw_last_used)
    if cleaned is None or cleaned.lower() in _UNKNOWN_SENTINELS:
        return None, days

    low = cleaned.lower()
    if low == "never":
        return "Never", days
    if low == "running":
        return "Running", 0 if days is None else days

    m = _DATE_PREFIX_RE.match(cleaned)
    if m:
        date_str = m.group(1)
        if days is None:
            try:
                dt = datetime.date.fromisoformat(date_str)
                days = max(0, (ref_date - dt).days)
            except ValueError:
                days = None
        return date_str, days

    return cleaned, days


def _normalize_signature_status(
    raw_app: Dict[str, Any],
    platform_name: str,
) -> Optional[str]:
    explicit = raw_app.get("signature_status")
    if explicit is not None:
        val = _clean_str(explicit)
        if val is None:
            return "unknown"
        low = val.lower()
        if low in ("apple", "apple_system", "apple system", "apple (mac app store)"):
            return "apple"
        if low in ("signed", "valid", "verified", "developer_id"):
            return "signed"
        if low in ("unsigned", "not_signed", "none", "adhoc", "ad-hoc"):
            return "unsigned"
        if low in ("unknown", "n/a"):
            return "unknown"
        return low

    signed_flag = raw_app.get("signed")
    if isinstance(signed_flag, bool):
        return "signed" if signed_flag else "unsigned"

    # On macOS, System_Inspector/software.py stores codesign authority in `developer`.
    # On Windows, `developer` is the Uninstall registry Publisher (not a signature check),
    # so never fabricate signature_status from it.
    if platform_name == "macos":
        raw_dev = _clean_str(raw_app.get("developer"))
        if not raw_dev or raw_dev.lower() in _UNKNOWN_SENTINELS:
            return "unknown"
        dev_low = raw_dev.lower()
        if "unsigned" in dev_low:
            return "unsigned"
        if dev_low == "apple" or dev_low.startswith("apple ") or dev_low.startswith("apple("):
            return "apple"
        return "signed"

    return "unknown"


def _normalize_developer(raw_app: Dict[str, Any]) -> Optional[str]:
    raw_dev = _clean_str(raw_app.get("developer") or raw_app.get("publisher"))
    if not raw_dev:
        return None
    low = raw_dev.lower()
    if low in _UNKNOWN_SENTINELS or "unsigned" in low:
        return None
    return raw_dev


def _classify_associated_path_role(path: str, hint_role: Optional[str] = None) -> str:
    """
    Classify an associated path into one of: 'cache', 'app_support', 'logs', 'other'.
    Persistent data locations (Application Support, Preferences, Containers,
    AppData/Roaming) always classify as 'app_support' regardless of hints.
    """
    low = _norm_path_key(path)
    segments = [seg for seg in low.split("/") if seg]

    # Persistent data takes highest priority for safety
    if (
        "/library/application support" in low
        or "/library/preferences" in low
        or "/library/containers" in low
        or "/library/group containers" in low
        or "/appdata/roaming" in low
        or "/programdata/" in low
        or low.endswith("/programdata")
    ):
        return "app_support"

    if "/library/caches" in low:
        return "cache"

    if "/library/logs" in low:
        return "logs"

    # Windows AppData/Local: distinguish cache/temp/logs subpaths from persistent data
    if "/appdata/local" in low:
        if any(s in ("cache", "caches", "temp", "code cache", "gpucache") for s in segments):
            return "cache"
        if any(s in ("log", "logs") for s in segments) or low.endswith(".log"):
            return "logs"
        return "app_support"

    if hint_role in VALID_PATH_ROLES:
        return hint_role

    if any(s in ("cache", "caches") for s in segments):
        return "cache"
    if any(s in ("log", "logs") for s in segments) or low.endswith(".log"):
        return "logs"
    return "other"


def _normalize_associated_path_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize and enforce safety invariants on a single associated_paths dict."""
    path = _clean_str(entry.get("path")) or ""
    hint_role = _clean_str(entry.get("role"))
    role = _classify_associated_path_role(path, hint_role=hint_role)
    if role not in VALID_PATH_ROLES:
        role = "other"

    size_bytes = _non_neg_int(entry.get("size_bytes"))
    if size_bytes is None and "size_mb" in entry:
        size_bytes = _mb_to_bytes(entry.get("size_mb"))

    # Safety invariant: app_support and other are NEVER disposable
    if role in NON_DISPOSABLE_ROLES:
        disposable = False
    else:
        raw_disp = entry.get("disposable")
        disposable = bool(raw_disp) if isinstance(raw_disp, bool) else True

    return {
        "path": path,
        "role": role,
        "size_bytes": size_bytes,
        "disposable": disposable,
    }


@dataclass
class ApplicationProfile:
    """Unified, OS-independent read-only profile of an application."""

    # Identity & install metadata
    name: str
    bundle_id: Optional[str] = None
    version: Optional[str] = None
    install_location: Optional[str] = None
    architecture: Optional[str] = None
    developer: Optional[str] = None
    signature_status: Optional[str] = None
    is_system_app: bool = False
    last_used: Optional[str] = None
    last_used_days: Optional[int] = None

    # Storage breakdown
    app_size_bytes: int = 0
    cache_size_bytes: int = 0
    associated_data_bytes: int = 0
    total_footprint_bytes: int = 0
    associated_paths: List[Dict[str, Any]] = field(default_factory=list)

    # Live runtime & persistence
    running: bool = False
    process_count: int = 0
    pids: List[int] = field(default_factory=list)
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    startup_enabled: bool = False
    startup_entries: List[Dict[str, Any]] = field(default_factory=list)
    background_services: List[Dict[str, Any]] = field(default_factory=list)

    # Maintenance & uninstall guidance (informational ONLY, never auto-executed)
    maintenance_mechanism: str = "manual_review"
    uninstall_hint: Optional[str] = None
    cleanup_candidate_ids: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        normalized_paths: List[Dict[str, Any]] = []
        for entry in self.associated_paths or []:
            if not isinstance(entry, dict):
                continue
            norm = _normalize_associated_path_entry(entry)
            if norm["path"]:
                normalized_paths.append(norm)
        self.associated_paths = normalized_paths

        if self.maintenance_mechanism not in VALID_MAINTENANCE_MECHANISMS:
            self.maintenance_mechanism = "manual_review"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "bundle_id": self.bundle_id,
            "version": self.version,
            "install_location": self.install_location,
            "architecture": self.architecture,
            "developer": self.developer,
            "signature_status": self.signature_status,
            "is_system_app": self.is_system_app,
            "last_used": self.last_used,
            "last_used_days": self.last_used_days,
            "app_size_bytes": self.app_size_bytes,
            "cache_size_bytes": self.cache_size_bytes,
            "associated_data_bytes": self.associated_data_bytes,
            "total_footprint_bytes": self.total_footprint_bytes,
            "associated_paths": [dict(p) for p in self.associated_paths],
            "running": self.running,
            "process_count": self.process_count,
            "pids": list(self.pids),
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
            "startup_enabled": self.startup_enabled,
            "startup_entries": [dict(e) for e in self.startup_entries],
            "background_services": [dict(s) for s in self.background_services],
            "maintenance_mechanism": self.maintenance_mechanism,
            "uninstall_hint": self.uninstall_hint,
            "cleanup_candidate_ids": list(self.cleanup_candidate_ids),
        }


def _extract_folder_name(install_location: Optional[str], fallback_name: str) -> str:
    base = _path_basename(install_location)
    if base.lower().endswith(".app"):
        base = base[:-4]
    return base or fallback_name


def _app_search_keys(
    name: str,
    folder_name: str,
    bundle_id: Optional[str],
) -> Tuple[Set[str], Optional[str]]:
    names: Set[str] = set()
    for candidate in (name, folder_name):
        cleaned = (candidate or "").strip().lower()
        if cleaned:
            names.add(cleaned)
            compact = cleaned.replace(" ", "")
            if compact:
                names.add(compact)
    bid = bundle_id.lower() if bundle_id else None
    return names, bid


def _is_system_application(
    raw_app: Dict[str, Any],
    install_location: Optional[str],
) -> bool:
    explicit = raw_app.get("is_system_app")
    if isinstance(explicit, bool):
        return explicit

    app_type = (_clean_str(raw_app.get("type")) or "").lower()
    if app_type == "system":
        return True

    raw_dev = (_clean_str(raw_app.get("developer")) or "").lower()
    if raw_dev == "apple system":
        return True

    if _is_macos_system_path(install_location) or _is_windows_system_path(install_location):
        return True

    return False


def _determine_maintenance(
    raw_app: Dict[str, Any],
    install_location: Optional[str],
    is_system_app: bool,
    platform_name: str,
) -> Tuple[str, Optional[str]]:
    if is_system_app:
        return "system_protected", "Protected system application"

    uninstall_str = (
        _clean_str(raw_app.get("uninstall_string"))
        or _clean_str(raw_app.get("quiet_uninstall_string"))
    )
    if uninstall_str:
        return "windows_uninstaller", uninstall_str

    if platform_name == "windows" or _is_windows_path(install_location):
        return "manual_review", "Review in Windows Settings > Installed apps"

    norm_loc = _norm_path(install_location)
    if norm_loc.lower().endswith(".app") or (
        platform_name == "macos" and "/applications/" in norm_loc.lower()
    ):
        return "macos_app_bundle", "Move .app to Trash via Finder / Applications"

    return "manual_review", None


def _extract_services_list(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = snapshot.get("services")
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, dict)]
    if isinstance(raw, dict):
        inner = raw.get("services")
        if isinstance(inner, list):
            return [s for s in inner if isinstance(s, dict)]
    return []


def _extract_cache_entries(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    files = snapshot.get("files")
    if not isinstance(files, dict):
        return []
    caches = files.get("caches")
    if not isinstance(caches, list):
        return []
    return [c for c in caches if isinstance(c, dict)]


def _normalize_candidate_dict(candidate: Any) -> Optional[Dict[str, Any]]:
    if isinstance(candidate, dict):
        return candidate
    to_dict = getattr(candidate, "to_dict", None)
    if callable(to_dict):
        result = to_dict()
        if isinstance(result, dict):
            return result
    return None


def _find_matching_inventory_entry(
    install_location: Optional[str],
    bundle_id: Optional[str],
    name: str,
    folder_name: str,
    inventory: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    norm_loc = _norm_path_key(install_location)
    bid_low = bundle_id.lower() if bundle_id else None
    name_low = name.lower()
    folder_low = folder_name.lower()

    for inv in inventory:
        inv_path = _norm_path_key(inv.get("path"))
        if norm_loc and inv_path and inv_path == norm_loc:
            return inv

    if bid_low:
        for inv in inventory:
            inv_bid = (_clean_known_str(inv.get("bundle_id")) or "").lower()
            if inv_bid and inv_bid == bid_low:
                return inv

    for inv in inventory:
        inv_name = (_clean_str(inv.get("name")) or "").lower()
        inv_disp = (_clean_str(inv.get("display_name")) or "").lower()
        if name_low in (inv_name, inv_disp) or folder_low in (inv_name, inv_disp):
            return inv

    return None


def _match_cache_entry(
    cache_entry: Dict[str, Any],
    name_keys: Set[str],
    bid_low: Optional[str],
) -> bool:
    cache_path = _clean_str(cache_entry.get("path")) or ""
    cache_name = (_clean_str(cache_entry.get("name")) or _path_basename(cache_path)).lower()
    if not cache_name:
        return False

    if bid_low and (
        cache_name == bid_low
        or cache_name.startswith(bid_low + ".")
        or cache_name.startswith(bid_low + "-")
    ):
        return True

    if cache_name in name_keys:
        return True

    return False


def _collect_associated_paths(
    raw_app: Dict[str, Any],
    install_location: Optional[str],
    name_keys: Set[str],
    bid_low: Optional[str],
    snapshot_caches: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    by_path: Dict[str, Dict[str, Any]] = {}

    def _add_entry(entry: Dict[str, Any], default_role: Optional[str] = None) -> None:
        raw_path = _clean_str(entry.get("path"))
        if not raw_path:
            return
        # Never double-count the app bundle / install directory itself
        if install_location and _is_path_prefix(install_location, raw_path):
            return

        candidate = dict(entry)
        if default_role and not candidate.get("role"):
            candidate["role"] = default_role
        normalized = _normalize_associated_path_entry(candidate)
        key = _norm_path_key(normalized["path"])
        if not key:
            return

        existing = by_path.get(key)
        if existing is None:
            by_path[key] = normalized
            return

        # Prefer exact byte measurement over missing or MB-rounded size
        if existing["size_bytes"] is None and normalized["size_bytes"] is not None:
            existing["size_bytes"] = normalized["size_bytes"]
        elif (
            "size_bytes" in entry
            and _non_neg_int(entry.get("size_bytes")) is not None
            and normalized["size_bytes"] is not None
        ):
            existing["size_bytes"] = normalized["size_bytes"]

        # Preserve strictest safety posture on collision
        if existing["role"] in NON_DISPOSABLE_ROLES or normalized["role"] in NON_DISPOSABLE_ROLES:
            if normalized["role"] == "app_support":
                existing["role"] = "app_support"
            existing["disposable"] = False

    for item in raw_app.get("associated_paths") or []:
        if isinstance(item, dict):
            _add_entry(item)

    for cache_entry in snapshot_caches:
        if _match_cache_entry(cache_entry, name_keys, bid_low):
            _add_entry(cache_entry, default_role="cache")

    return list(by_path.values())


def _match_processes(
    processes: List[Dict[str, Any]],
    install_location: Optional[str],
    name_keys: Set[str],
) -> Tuple[List[int], float, float, int]:
    pids: List[int] = []
    seen_pids: Set[int] = set()
    total_cpu = 0.0
    total_mem = 0.0
    count = 0

    for proc in processes:
        if not isinstance(proc, dict):
            continue
        cmd = _clean_str(proc.get("command") or proc.get("exe") or proc.get("path")) or ""
        proc_name = _clean_str(proc.get("name")) or ""

        matched = False
        if install_location and cmd and _is_path_prefix(install_location, cmd):
            matched = True
        elif ".app/" in cmd:
            before_app = cmd.split(".app/", 1)[0]
            app_seg = before_app.rsplit("/", 1)[-1].lower()
            if app_seg in name_keys:
                matched = True
        else:
            base = _path_basename(cmd).lower()
            if base.endswith(".exe"):
                base = base[:-4]
            pname_low = proc_name.lower()
            if pname_low.endswith(".exe"):
                pname_low = pname_low[:-4]
            if (base and base in name_keys) or (pname_low and pname_low in name_keys):
                matched = True

        if not matched:
            continue

        count += 1
        pid = _non_neg_int(proc.get("pid"))
        if pid is not None and pid not in seen_pids:
            seen_pids.add(pid)
            pids.append(pid)

        total_cpu += _safe_float(proc.get("cpu", proc.get("cpu_percent")), 0.0)
        total_mem += _safe_float(proc.get("mem", proc.get("memory_percent")), 0.0)

    pids.sort()
    return pids, round(total_cpu, 2), round(total_mem, 2), count


def _match_grouped_app(
    grouped_apps: List[Dict[str, Any]],
    install_location: Optional[str],
    name_keys: Set[str],
) -> Optional[Dict[str, Any]]:
    for gapp in grouped_apps:
        if not isinstance(gapp, dict):
            continue
        gname = (_clean_str(gapp.get("name")) or "").lower()
        gcmd = _clean_str(gapp.get("command")) or ""
        if gname and gname in name_keys:
            return gapp
        if install_location and gcmd and _is_path_prefix(install_location, gcmd):
            return gapp
    return None


def _tokens(text: str) -> Set[str]:
    return {tok for tok in _TOKEN_SPLIT_RE.split(text.lower()) if tok}


def _match_startup_entries(
    startup_entries: List[Dict[str, Any]],
    install_location: Optional[str],
    name: str,
    folder_name: str,
    bundle_id: Optional[str],
    inv_startup_labels: Set[str],
) -> List[Dict[str, Any]]:
    matched: List[Dict[str, Any]] = []
    bid_low = bundle_id.lower() if bundle_id else None
    name_low = name.lower()
    folder_low = folder_name.lower()

    for entry in startup_entries:
        if not isinstance(entry, dict):
            continue
        label = _clean_str(entry.get("label") or entry.get("name")) or ""
        label_low = label.lower()
        exec_path = _clean_str(entry.get("executable") or entry.get("command")) or ""

        is_match = False
        if label_low and label_low in inv_startup_labels:
            is_match = True
        elif install_location and exec_path and _is_path_prefix(install_location, exec_path):
            is_match = True
        elif bid_low and label_low and (
            label_low == bid_low
            or label_low.startswith(bid_low + ".")
            or bid_low in label_low
        ):
            is_match = True
        elif label_low:
            label_tokens = _tokens(label_low)
            for candidate in (name_low, folder_low):
                if not candidate:
                    continue
                if label_low == candidate:
                    is_match = True
                    break
                if len(candidate) >= 3 and candidate in label_tokens:
                    is_match = True
                    break

        if is_match:
            matched.append(dict(entry))

    return matched


def _match_background_services(
    services: List[Dict[str, Any]],
    matched_startup: List[Dict[str, Any]],
    install_location: Optional[str],
    name: str,
    folder_name: str,
) -> List[Dict[str, Any]]:
    matched: List[Dict[str, Any]] = []
    seen_keys: Set[str] = set()
    name_low = name.lower()
    folder_low = folder_name.lower()

    for svc in services:
        if not isinstance(svc, dict):
            continue
        svc_name = _clean_str(svc.get("name")) or ""
        svc_disp = _clean_str(svc.get("display_name")) or ""
        svc_exec = _clean_str(svc.get("executable") or svc.get("path_name")) or ""

        is_match = False
        if install_location and svc_exec and _is_path_prefix(install_location, svc_exec):
            is_match = True
        else:
            disp_low = svc_disp.lower()
            sname_low = svc_name.lower()
            for candidate in (name_low, folder_low):
                if not candidate:
                    continue
                if sname_low == candidate or disp_low == candidate:
                    is_match = True
                    break
                if len(candidate) >= 3 and (
                    disp_low.startswith(candidate + " ")
                    or candidate in _tokens(disp_low)
                    or candidate in _tokens(sname_low)
                ):
                    is_match = True
                    break

        if is_match:
            key = (svc_name or svc_disp or svc_exec).lower()
            if key not in seen_keys:
                seen_keys.add(key)
                matched.append(dict(svc))

    # On macOS, launch daemons linked to the app are also background services
    for sentry in matched_startup:
        stype = (_clean_str(sentry.get("type")) or "").lower()
        if stype in _DAEMON_STARTUP_TYPES:
            key = (_clean_str(sentry.get("label") or sentry.get("name")) or "").lower()
            if key and key not in seen_keys:
                seen_keys.add(key)
                matched.append(dict(sentry))

    return matched


def _match_cleanup_candidates(
    candidates: List[Dict[str, Any]],
    install_location: Optional[str],
    associated_paths: List[Dict[str, Any]],
    startup_entries: List[Dict[str, Any]],
    name_keys: Set[str],
    bid_low: Optional[str],
) -> List[str]:
    if not candidates:
        return []

    path_prefixes: List[str] = []
    if install_location:
        path_prefixes.append(install_location)
    for ap in associated_paths:
        if ap.get("path"):
            path_prefixes.append(ap["path"])
    for se in startup_entries:
        for key in ("plist_path", "executable"):
            val = _clean_str(se.get(key))
            if val:
                path_prefixes.append(val)

    matched_ids: List[str] = []
    seen_ids: Set[str] = set()

    for cand in candidates:
        cid = _clean_str(cand.get("id"))
        if not cid or cid in seen_ids:
            continue

        target = _clean_str(cand.get("target")) or ""
        source = _clean_str(cand.get("source")) or ""
        source_low = source.lower()

        is_match = False
        if target and any(_is_path_prefix(prefix, target) for prefix in path_prefixes):
            is_match = True
        elif source_low:
            if (bid_low and source_low == bid_low) or source_low in name_keys:
                is_match = True
            elif any(_is_path_prefix(prefix, source) for prefix in path_prefixes):
                is_match = True

        if is_match:
            seen_ids.add(cid)
            matched_ids.append(cid)

    return matched_ids


def _collect_source_app_records(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_apps = snapshot.get("applications")
    raw_inv = snapshot.get("application_inventory")

    apps_list = [a for a in raw_apps if isinstance(a, dict)] if isinstance(raw_apps, list) else []
    inv_list = [i for i in raw_inv if isinstance(i, dict)] if isinstance(raw_inv, list) else []

    if not apps_list:
        if not inv_list:
            return []
        installed_inv = [
            i for i in inv_list
            if i.get("installed") is not False
            and (_clean_str(i.get("type")) or "").lower() not in _NON_APP_INVENTORY_TYPES
        ]
        return installed_inv if installed_inv else inv_list

    # Index already-present installed apps so we can also pick up any extra
    # installed apps present only in application_inventory.
    seen_paths: Set[str] = set()
    seen_bids: Set[str] = set()
    seen_names: Set[str] = set()

    for app in apps_list:
        loc = _norm_path_key(app.get("install_location") or app.get("path"))
        if loc:
            seen_paths.add(loc)
        bid = (_clean_known_str(app.get("bundle_id")) or "").lower()
        if bid:
            seen_bids.add(bid)
        nm = (_clean_str(app.get("name")) or "").lower()
        if nm:
            seen_names.add(nm)
        folder = _extract_folder_name(app.get("install_location") or app.get("path"), nm).lower()
        if folder:
            seen_names.add(folder)

    combined = list(apps_list)
    for inv in inv_list:
        if inv.get("installed") is not True:
            continue
        inv_type = (_clean_str(inv.get("type")) or "").lower()
        if inv_type in _NON_APP_INVENTORY_TYPES:
            continue
        inv_path = _norm_path_key(inv.get("path"))
        inv_bid = (_clean_known_str(inv.get("bundle_id")) or "").lower()
        inv_name = (_clean_str(inv.get("display_name") or inv.get("name")) or "").lower()
        if (inv_path and inv_path in seen_paths) or (inv_bid and inv_bid in seen_bids) or (inv_name and inv_name in seen_names):
            continue
        combined.append(inv)
        if inv_path:
            seen_paths.add(inv_path)
        if inv_bid:
            seen_bids.add(inv_bid)
        if inv_name:
            seen_names.add(inv_name)

    return combined


def _sort_profiles(profiles: List[ApplicationProfile], sort_by: str) -> List[ApplicationProfile]:
    if sort_by == "footprint":
        return sorted(profiles, key=lambda p: (-p.total_footprint_bytes, p.name.lower()))
    if sort_by == "cache":
        return sorted(profiles, key=lambda p: (-p.cache_size_bytes, -p.total_footprint_bytes, p.name.lower()))
    if sort_by == "memory":
        return sorted(profiles, key=lambda p: (-p.memory_percent, -p.cpu_percent, p.name.lower()))
    if sort_by == "cpu":
        return sorted(profiles, key=lambda p: (-p.cpu_percent, -p.memory_percent, p.name.lower()))
    if sort_by == "name":
        return sorted(profiles, key=lambda p: p.name.lower())
    if sort_by == "last_used":
        return sorted(
            profiles,
            key=lambda p: (
                p.last_used_days is None,
                -(p.last_used_days if p.last_used_days is not None else -1),
                p.name.lower(),
            ),
        )
    raise ValueError(
        f"Invalid sort_by {sort_by!r}; expected one of {sorted(VALID_SORT_KEYS)}"
    )


def build_app_profiles(
    snapshot: dict,
    candidates: Optional[list[dict]] = None,
    sort_by: str = "footprint",
) -> list[ApplicationProfile]:
    """
    Build unified, read-only ApplicationProfile objects from a macOS or Windows
    system snapshot and optional cleanup candidates.
    """
    if sort_by not in VALID_SORT_KEYS:
        raise ValueError(
            f"Invalid sort_by {sort_by!r}; expected one of {sorted(VALID_SORT_KEYS)}"
        )

    if not isinstance(snapshot, dict):
        return []

    source_apps = _collect_source_app_records(snapshot)
    if not source_apps:
        return []

    raw_inventory = snapshot.get("application_inventory")
    inventory = [i for i in raw_inventory if isinstance(i, dict)] if isinstance(raw_inventory, list) else []

    raw_processes = snapshot.get("processes")
    processes = [p for p in raw_processes if isinstance(p, dict)] if isinstance(raw_processes, list) else []

    raw_grouped = snapshot.get("grouped_apps")
    grouped_apps = [g for g in raw_grouped if isinstance(g, dict)] if isinstance(raw_grouped, list) else []

    raw_startup = snapshot.get("startup_entries")
    startup_entries = [s for s in raw_startup if isinstance(s, dict)] if isinstance(raw_startup, list) else []

    services = _extract_services_list(snapshot)
    snapshot_caches = _extract_cache_entries(snapshot)
    ref_date = _parse_reference_date(snapshot)

    normalized_candidates: List[Dict[str, Any]] = []
    if candidates:
        for cand in candidates:
            norm_c = _normalize_candidate_dict(cand)
            if norm_c is not None:
                normalized_candidates.append(norm_c)

    profiles: List[ApplicationProfile] = []

    for raw_app in source_apps:
        name = _clean_str(raw_app.get("display_name") or raw_app.get("name"))
        install_location = _clean_known_str(raw_app.get("install_location") or raw_app.get("path"))
        if not name:
            name = _extract_folder_name(install_location, "")
        if not name:
            continue

        platform_name = _detect_platform(snapshot, raw_app)
        folder_name = _extract_folder_name(install_location, name)
        bundle_id = _clean_known_str(raw_app.get("bundle_id"))
        version = _clean_known_str(raw_app.get("version"))
        architecture = _clean_known_str(raw_app.get("architecture"))
        developer = _normalize_developer(raw_app)
        signature_status = _normalize_signature_status(raw_app, platform_name)
        is_system_app = _is_system_application(raw_app, install_location)

        inv_match = _find_matching_inventory_entry(
            install_location, bundle_id, name, folder_name, inventory
        )

        # Last used metadata
        raw_last_used = raw_app.get("last_used")
        if (not raw_last_used or str(raw_last_used).strip().lower() in _UNKNOWN_SENTINELS) and inv_match:
            raw_last_used = inv_match.get("last_used")
        last_used, last_used_days = _parse_last_used(
            raw_last_used,
            raw_app.get("last_used_days"),
            ref_date,
        )

        # Storage breakdown (without double-counting app_size_bytes)
        app_size_bytes = _non_neg_int(raw_app.get("app_size_bytes"))
        if app_size_bytes is None:
            app_size_bytes = _mb_to_bytes(raw_app.get("app_size_mb"))
        if app_size_bytes is None:
            app_size_bytes = _mb_to_bytes(raw_app.get("size_mb"))
        if app_size_bytes is None and inv_match:
            app_size_bytes = _non_neg_int(inv_match.get("app_size_bytes"))
        if app_size_bytes is None:
            app_size_bytes = 0

        name_keys, bid_low = _app_search_keys(name, folder_name, bundle_id)
        associated_paths = _collect_associated_paths(
            raw_app,
            install_location,
            name_keys,
            bid_low,
            snapshot_caches,
        )

        cache_size_bytes = sum(
            p["size_bytes"]
            for p in associated_paths
            if p["role"] == "cache" and isinstance(p["size_bytes"], int)
        )
        associated_data_bytes = sum(
            p["size_bytes"]
            for p in associated_paths
            if p["role"] != "cache" and isinstance(p["size_bytes"], int)
        )

        # Fallback when only summary data_size_bytes/data_size_mb is available
        if not associated_paths:
            fallback_data = _non_neg_int(raw_app.get("data_size_bytes"))
            if fallback_data is None:
                fallback_data = _mb_to_bytes(raw_app.get("data_size_mb"))
            if fallback_data is None and inv_match:
                fallback_data = _non_neg_int(inv_match.get("data_size_bytes"))
            if fallback_data:
                associated_data_bytes = fallback_data

        total_footprint_bytes = app_size_bytes + cache_size_bytes + associated_data_bytes

        # Live runtime state
        pids, cpu_percent, memory_percent, process_count = _match_processes(
            processes, install_location, name_keys
        )

        if process_count == 0:
            gapp = _match_grouped_app(grouped_apps, install_location, name_keys)
            if gapp is not None:
                process_count = _non_neg_int(gapp.get("count")) or 1
                cpu_percent = round(_safe_float(gapp.get("cpu"), 0.0), 2)
                memory_percent = round(_safe_float(gapp.get("mem"), 0.0), 2)
                for pid in gapp.get("pids") or []:
                    p_int = _non_neg_int(pid)
                    if p_int is not None and p_int not in pids:
                        pids.append(p_int)
                pids.sort()

        if inv_match is not None:
            for pid in inv_match.get("matching_pids") or []:
                p_int = _non_neg_int(pid)
                if p_int is not None and p_int not in pids:
                    pids.append(p_int)
            pids.sort()
            if process_count == 0 and inv_match.get("running"):
                process_count = _non_neg_int(inv_match.get("process_count")) or max(1, len(pids))
                cpu_percent = round(_safe_float(inv_match.get("cpu_percent"), 0.0), 2)
                memory_percent = round(_safe_float(inv_match.get("mem_percent"), 0.0), 2)

        # Startup entries & background services
        inv_startup_labels = {
            str(lbl).strip().lower()
            for lbl in ((inv_match or {}).get("startup_labels") or [])
            if lbl
        }
        matched_startup = _match_startup_entries(
            startup_entries,
            install_location,
            name,
            folder_name,
            bundle_id,
            inv_startup_labels,
        )
        for se in matched_startup:
            for pid in se.get("matching_pids") or []:
                p_int = _non_neg_int(pid)
                if p_int is not None and p_int not in pids:
                    pids.append(p_int)
            se_pid = _non_neg_int(se.get("pid"))
            if se_pid is not None and se_pid not in pids:
                pids.append(se_pid)
        pids.sort()

        running = bool(
            process_count > 0
            or len(pids) > 0
            or bool((inv_match or {}).get("running"))
            or bool(raw_app.get("running"))
        )
        if running and process_count == 0:
            process_count = max(1, len(pids))

        startup_enabled = any(
            se.get("enabled") is not False for se in matched_startup
        ) or (not matched_startup and bool((inv_match or {}).get("startup")))

        matched_services = _match_background_services(
            services,
            matched_startup,
            install_location,
            name,
            folder_name,
        )

        # Maintenance guidance (informational ONLY)
        maintenance_mechanism, uninstall_hint = _determine_maintenance(
            raw_app,
            install_location,
            is_system_app,
            platform_name,
        )

        # Link matching cleanup candidates
        candidate_ids = _match_cleanup_candidates(
            normalized_candidates,
            install_location,
            associated_paths,
            matched_startup,
            name_keys,
            bid_low,
        )

        profiles.append(
            ApplicationProfile(
                name=name,
                bundle_id=bundle_id,
                version=version,
                install_location=install_location,
                architecture=architecture,
                developer=developer,
                signature_status=signature_status,
                is_system_app=is_system_app,
                last_used=last_used,
                last_used_days=last_used_days,
                app_size_bytes=app_size_bytes,
                cache_size_bytes=cache_size_bytes,
                associated_data_bytes=associated_data_bytes,
                total_footprint_bytes=total_footprint_bytes,
                associated_paths=associated_paths,
                running=running,
                process_count=process_count,
                pids=pids,
                cpu_percent=cpu_percent,
                memory_percent=memory_percent,
                startup_enabled=startup_enabled,
                startup_entries=matched_startup,
                background_services=matched_services,
                maintenance_mechanism=maintenance_mechanism,
                uninstall_hint=uninstall_hint,
                cleanup_candidate_ids=candidate_ids,
            )
        )

    return _sort_profiles(profiles, sort_by)


def get_app_profile(
    snapshot: dict,
    query: str,
    candidates: Optional[list[dict]] = None,
) -> Optional[ApplicationProfile]:
    """
    Look up a single ApplicationProfile by exact bundle_id (case-insensitive),
    then exact name (case-insensitive), then unique/best substring match.
    """
    if not isinstance(query, str) or not query.strip():
        return None

    q = query.strip().lower()
    profiles = build_app_profiles(snapshot, candidates=candidates, sort_by="footprint")
    if not profiles:
        return None

    # 1. Exact bundle_id match (case-insensitive)
    for profile in profiles:
        if profile.bundle_id and profile.bundle_id.lower() == q:
            return profile

    # 2. Exact name match (case-insensitive)
    for profile in profiles:
        if profile.name.lower() == q:
            return profile

    # 3. Substring match on name or bundle_id
    matches = [
        p for p in profiles
        if q in p.name.lower() or (p.bundle_id is not None and q in p.bundle_id.lower())
    ]
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0]

    # Best match: prefix match first, then shorter name, then larger footprint
    matches.sort(
        key=lambda p: (
            not p.name.lower().startswith(q),
            not (p.bundle_id is not None and p.bundle_id.lower().startswith(q)),
            len(p.name),
            -p.total_footprint_bytes,
            p.name.lower(),
        )
    )
    return matches[0]


def summarize_applications(profiles: list[ApplicationProfile]) -> dict:
    """Summarize aggregate storage, runtime, startup, and staleness counts."""
    items = list(profiles or [])
    return {
        "total_apps": len(items),
        "running_apps": sum(1 for p in items if p.running),
        "startup_enabled_apps": sum(1 for p in items if p.startup_enabled),
        "system_apps": sum(1 for p in items if p.is_system_app),
        "total_footprint_bytes": sum(p.total_footprint_bytes for p in items),
        "total_cache_bytes": sum(p.cache_size_bytes for p in items),
        "total_associated_data_bytes": sum(p.associated_data_bytes for p in items),
        "stale_apps_count": sum(
            1
            for p in items
            if p.last_used_days is not None
            and p.last_used_days >= 180
            and not p.running
            and not p.is_system_app
        ),
    }
