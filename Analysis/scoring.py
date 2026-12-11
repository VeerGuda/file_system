"""
Analysis/scoring.py

Strictly read-only, OS-independent scoring and disposition policy engine for
CleanupCandidate evaluation and ranking.

Performs zero filesystem mutations and zero subprocess calls.
"""

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from Analysis.policy import (
    CATEGORY_BASE_RISK,
    DEFAULT_POLICY,
    PROTECTED_SYSTEM_PREFIXES,
    PolicyConfig,
)
from Analysis.recipes import CleanupRecipe, get_recipe
from models.cleanup_candidate import CleanupCandidate

EXECUTABLE_CLEANUP_ACTIONS = frozenset({
    "move_to_trash",
    "clear_cache",
    "native_cleanup",
    "disable_startup",
    "quarantine_file",
})

REVIEW_GUIDANCE_ACTIONS = frozenset({
    "review",
    "open_native_management",
    "offload",
    "archive",
})

_ACTIONABLE_TIERS = frozenset({"A", "B"})

_AGE_SENSITIVE_CATEGORIES = frozenset({"installer", "trash"})

_CACHE_LIKE_CATEGORIES = frozenset({
    "temporary",
    "cache",
    "developer_cache",
    "vendor_managed_cache",
    "orphaned_cache",
    "log",
})

_APP_RUNNING_AFFECTED_CATEGORIES = frozenset({
    "cache",
    "orphaned_cache",
    "developer_cache",
    "vendor_managed_cache",
    "app_support",
    "installed_app",
    "log",
    "temporary",
    "unknown",
})

_DEVICE_BACKUP_SEGMENTS: Tuple[str, ...] = (
    "library",
    "application support",
    "mobilesync",
    "backup",
)

_MACOS_TEMP_HOME_PREFIXES: Tuple[str, ...] = (
    "/private/var/folders",
    "/private/tmp",
)

# Confidence scoring parameters (project policy defaults).
_CONFIDENCE_BASE = 0.45
_CONFIDENCE_BOOST_RECONSTRUCTIBLE = 0.20
_CONFIDENCE_BOOST_NATIVE_RECIPE = 0.18
_CONFIDENCE_BOOST_VERIFIED_SOURCE = 0.15
_CONFIDENCE_BOOST_ORPHANED_CACHE = 0.15
_CONFIDENCE_BOOST_APP_CLOSED = 0.10
_CONFIDENCE_BOOST_VERIFIED_INSTALLER = 0.12
_CONFIDENCE_BOOST_STALE = 0.08
_CONFIDENCE_BOOST_ORPHANED_STARTUP = 0.30
_CONFIDENCE_PENALTY_UNKNOWN_CACHE_OWNER = 0.05
_CONFIDENCE_PENALTY_UNKNOWN_AGE = 0.12
_CONFIDENCE_PENALTY_APP_RUNNING = 0.20
_CONFIDENCE_CAP_UNKNOWN_CACHE = 0.70
_CONFIDENCE_CAP_CACHE_MARGIN = 0.05
_CONFIDENCE_CAP_REVIEW_INSTALLER = 0.65
_CONFIDENCE_CAP_UNKNOWN_CATEGORY = 0.35

# Risk scoring adjustments & safety floors (project policy defaults).
_RISK_DEFAULT_FALLBACK = CATEGORY_BASE_RISK["unknown"]
_RISK_ADD_APP_RUNNING = 0.35
_RISK_ADD_NON_RECONSTRUCTIBLE = 0.15
_RISK_FLOOR_IRREVERSIBLE_TRASH = 0.30
_RISK_FLOOR_REVIEW_INSTALLER = 0.35
_RISK_FLOOR_PERSISTENT_STATE = CATEGORY_BASE_RISK["app_support"]
_RISK_FLOOR_USER_GENERATED = CATEGORY_BASE_RISK["cloud_backed"]
_RISK_FLOOR_PROTECTED_OR_TIER_D = CATEGORY_BASE_RISK["device_backup"]
_RISK_FLOOR_PERSONAL_FILE = CATEGORY_BASE_RISK["personal_file"]

# Benefit scoring parameters (project policy defaults).
_BYTES_PER_MB = float(1024 ** 2)
_BYTES_PER_GB = float(1024 ** 3)
_BENEFIT_STARTUP_RUNTIME = 0.35
_BENEFIT_SIZE_KNEE_MB = 25.0
_BENEFIT_SIZE_REF_MB = 20480.0  # 20 GiB saturation reference
_BENEFIT_DISK_FRACTION_REF_PCT = 10.0  # 10% of total disk saturation reference
_BENEFIT_WEIGHT_SIZE = 0.65
_BENEFIT_WEIGHT_DISK_FRACTION = 0.35
_DISK_PRESSURE_HIGH_USED_PCT = 90.0
_DISK_PRESSURE_HIGH_FREE_GB = 20.0
_DISK_PRESSURE_HIGH_MULT = 1.30
_DISK_PRESSURE_MOD_USED_PCT = 80.0
_DISK_PRESSURE_MOD_FREE_GB = 50.0
_DISK_PRESSURE_MOD_MULT = 1.15
_DISK_HEALTHY_USED_PCT = 50.0
_DISK_HEALTHY_MIN_FREE_GB = 100.0
_DISK_HEALTHY_UNKNOWN_PCT_FREE_GB = 200.0
_DISK_HEALTHY_MULT = 0.85

_UNSAFE_PATH_BLOCKER_MARKERS: Tuple[str, ...] = (
    "traversal",
    "('..')",
    "null byte",
    "must be absolute",
    "empty or invalid path",
    "unable to resolve path",
    "symlink",
    "protected system prefix",
    "root filesystem path",
    "home directory root",
    "password database extension",
    "password manager indicator",
)


def _clamp_score(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    fval = float(value)
    if math.isnan(fval):
        return 0.0
    if math.isinf(fval):
        return 1.0 if fval > 0.0 else 0.0
    return round(max(0.0, min(1.0, fval)), 4)


def _valid_disk_number(
    value: Any,
    *,
    allow_zero: bool = True,
    max_value: Optional[float] = None,
) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    if not math.isfinite(fval):
        return None
    if allow_zero:
        if fval < 0.0:
            return None
    elif fval <= 0.0:
        return None
    if max_value is not None and fval > max_value:
        return None
    return fval


def _format_bytes_human(num_bytes: int) -> str:
    if num_bytes >= _BYTES_PER_GB:
        return f"{num_bytes / _BYTES_PER_GB:.2f} GB"
    if num_bytes >= _BYTES_PER_MB:
        return f"{num_bytes / _BYTES_PER_MB:.1f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024.0:.1f} KB"
    return f"{num_bytes} B"


def _has_verified_source(candidate: CleanupCandidate) -> bool:
    return isinstance(candidate.source, str) and bool(candidate.source.strip())


def _get_candidate_recipe(candidate: CleanupCandidate) -> Optional[CleanupRecipe]:
    return get_recipe(candidate.native_cleanup_id) if candidate.native_cleanup_id else None


def _is_affected_by_running_app(
    candidate: CleanupCandidate,
    recipe: Optional[CleanupRecipe],
) -> bool:
    if recipe is not None and recipe.requires_app_stopped:
        return True
    return candidate.category in _APP_RUNNING_AFFECTED_CATEGORIES


def _is_in_macos_temp_home(lowered_path: str) -> bool:
    return any(lowered_path.startswith(prefix + "/") for prefix in _MACOS_TEMP_HOME_PREFIXES)


def _has_unsafe_path_syntax(
    target: str,
    *,
    allow_temp_home_prefix: bool = False,
) -> bool:
    if not isinstance(target, str) or not target.strip() or "\x00" in target:
        return True
    cleaned = target.strip().replace("\\", "/")
    if cleaned in ("/", "~", "~/"):
        return True
    if not (cleaned.startswith("/") or cleaned.startswith("~/")):
        return True
    if cleaned.startswith("//"):
        cleaned = "/" + cleaned.lstrip("/")
    if cleaned == "/":
        return True
    parts = cleaned.split("/")
    if ".." in parts:
        return True
    if cleaned.startswith("~/") and not any(part for part in parts[1:]):
        return True
    if cleaned.startswith("/"):
        lowered = cleaned.lower().rstrip("/")
        for prefix in PROTECTED_SYSTEM_PREFIXES:
            pl = prefix.lower()
            if lowered == pl or lowered.startswith(pl + "/"):
                if (
                    allow_temp_home_prefix
                    and pl == "/private"
                    and _is_in_macos_temp_home(lowered)
                ):
                    continue
                return True
    return False


def _is_device_backup_target_shape(target: str) -> bool:
    cleaned = target.strip().replace("\\", "/")
    parts = tuple(part.lower() for part in cleaned.split("/") if part)
    seg_len = len(_DEVICE_BACKUP_SEGMENTS)
    # Require a user/home prefix segment before Library/Application Support/MobileSync/Backup.
    for idx in range(1, len(parts) - seg_len + 1):
        if parts[idx : idx + seg_len] == _DEVICE_BACKUP_SEGMENTS:
            return True
    return False


def _has_unsafe_path_blocker(blockers: Sequence[str]) -> bool:
    for blocker in blockers:
        lowered = blocker.lower()
        if any(marker in lowered for marker in _UNSAFE_PATH_BLOCKER_MARKERS):
            return True
        if "protected home directory:" in lowered and "mobilesync/backup" not in lowered:
            return True
    return False


def _is_valid_device_backup_review(candidate: CleanupCandidate) -> bool:
    return (
        candidate.category == "device_backup"
        and candidate.recommended_action == "open_native_management"
        and not _has_unsafe_path_blocker(candidate.blockers)
        and _is_device_backup_target_shape(candidate.target)
        and not _has_unsafe_path_syntax(candidate.target, allow_temp_home_prefix=True)
    )


# ---------------------------------------------------------------------------
# 1. Disk Context Extraction
# ---------------------------------------------------------------------------

def _normalize_disk_context(
    disk_context: Optional[Dict[str, Any]],
) -> Dict[str, Optional[float]]:
    if not isinstance(disk_context, dict):
        return {"total_gb": None, "free_gb": None, "used_percent": None}
    return {
        "total_gb": _valid_disk_number(disk_context.get("total_gb"), allow_zero=False),
        "free_gb": _valid_disk_number(disk_context.get("free_gb"), allow_zero=True),
        "used_percent": _valid_disk_number(
            disk_context.get("used_percent"),
            allow_zero=True,
            max_value=100.0,
        ),
    }


def extract_disk_context(
    snapshot: Optional[Dict[str, Any]],
) -> Dict[str, Optional[float]]:
    """Safely extract total_gb, free_gb, and used_percent from snapshot['system']['disk']."""
    system = snapshot.get("system") if isinstance(snapshot, dict) else None
    disk = system.get("disk") if isinstance(system, dict) else None
    return _normalize_disk_context(disk)


# ---------------------------------------------------------------------------
# 2. Normalized Component Scorers (0.0 - 1.0)
# ---------------------------------------------------------------------------

def score_confidence(
    candidate: CleanupCandidate,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Tuple[float, List[str]]:
    """
    Score certainty of classification and cleanup recommendation in [0.0, 1.0].
    """
    score = _CONFIDENCE_BASE
    reasons: List[str] = [f"Baseline classification confidence ({_CONFIDENCE_BASE:.2f})"]

    has_source = _has_verified_source(candidate)
    recipe = _get_candidate_recipe(candidate)

    # Positive signals
    if candidate.reconstructible is True:
        score += _CONFIDENCE_BOOST_RECONSTRUCTIBLE
        reasons.append(
            f"Reconstructible target can be regenerated if cleared (+{_CONFIDENCE_BOOST_RECONSTRUCTIBLE:.2f})"
        )

    if candidate.native_cleanup_available is True:
        if recipe is not None:
            score += _CONFIDENCE_BOOST_NATIVE_RECIPE
            reasons.append(
                f"Validated native cleanup recipe '{recipe.id}' available "
                f"(+{_CONFIDENCE_BOOST_NATIVE_RECIPE:.2f})"
            )
        else:
            reasons.append(
                "Native cleanup flagged without a validated recipe ID; no native confidence boost applied"
            )

    if has_source:
        score += _CONFIDENCE_BOOST_VERIFIED_SOURCE
        reasons.append(
            f"Verified ownership source '{candidate.source}' (+{_CONFIDENCE_BOOST_VERIFIED_SOURCE:.2f})"
        )

    if (
        candidate.category == "orphaned_cache"
        and candidate.installed_app is False
        and candidate.app_running is False
        and candidate.startup_enabled is False
    ):
        score += _CONFIDENCE_BOOST_ORPHANED_CACHE
        reasons.append(
            "Confirmed orphaned cache (no installed app, running process, or startup item) "
            f"(+{_CONFIDENCE_BOOST_ORPHANED_CACHE:.2f})"
        )

    if candidate.app_running is False:
        score += _CONFIDENCE_BOOST_APP_CLOSED
        reasons.append(
            f"Owning application is not running (+{_CONFIDENCE_BOOST_APP_CLOSED:.2f})"
        )

    if (
        candidate.category == "installer"
        and candidate.installed_app is True
        and has_source
    ):
        score += _CONFIDENCE_BOOST_VERIFIED_INSTALLER
        reasons.append(
            f"Verified installer match for installed app '{candidate.source}' "
            f"(+{_CONFIDENCE_BOOST_VERIFIED_INSTALLER:.2f})"
        )

    stale_parts: List[str] = []
    age_threshold = (
        policy.trash_strong_days
        if candidate.category == "trash"
        else policy.large_file_recent_days
    )
    if candidate.age_days is not None and candidate.age_days >= age_threshold:
        stale_parts.append(f"age {candidate.age_days}d >= {age_threshold}d")
    if (
        candidate.last_used_days is not None
        and candidate.last_used_days >= policy.unused_app_min_days
    ):
        stale_parts.append(
            f"last used {candidate.last_used_days}d >= {policy.unused_app_min_days}d"
        )
    if stale_parts:
        score += _CONFIDENCE_BOOST_STALE
        reasons.append(
            f"Stale data ({', '.join(stale_parts)}) (+{_CONFIDENCE_BOOST_STALE:.2f})"
        )

    if candidate.category == "startup_item" and candidate.installed_app is False:
        score += _CONFIDENCE_BOOST_ORPHANED_STARTUP
        reasons.append(
            "Orphaned startup item with missing application/executable "
            f"(+{_CONFIDENCE_BOOST_ORPHANED_STARTUP:.2f})"
        )

    # Negative adjustments
    if candidate.category in _AGE_SENSITIVE_CATEGORIES and candidate.age_days is None:
        score -= _CONFIDENCE_PENALTY_UNKNOWN_AGE
        reasons.append(
            f"Unknown file age for {candidate.category} item (-{_CONFIDENCE_PENALTY_UNKNOWN_AGE:.2f})"
        )

    if candidate.app_running is True and _is_affected_by_running_app(candidate, recipe):
        score -= _CONFIDENCE_PENALTY_APP_RUNNING
        reasons.append(
            "Owning application is currently running; active state introduces uncertainty "
            f"(-{_CONFIDENCE_PENALTY_APP_RUNNING:.2f})"
        )

    # Conservative caps
    if candidate.category == "cache" and not has_source:
        score -= _CONFIDENCE_PENALTY_UNKNOWN_CACHE_OWNER
        cache_cap = min(
            _CONFIDENCE_CAP_UNKNOWN_CACHE,
            max(0.0, policy.actionable_min_confidence - _CONFIDENCE_CAP_CACHE_MARGIN),
        )
        score = min(score, cache_cap)
        reasons.append(
            f"Unknown ownership on cache; penalized (-{_CONFIDENCE_PENALTY_UNKNOWN_CACHE_OWNER:.2f}) "
            f"and capped <= {cache_cap:.2f} (below actionable threshold {policy.actionable_min_confidence:.2f})"
        )

    if candidate.category == "installer" and candidate.recommended_action == "review":
        score = min(score, _CONFIDENCE_CAP_REVIEW_INSTALLER)
        reasons.append(
            "Unverified, ISO, or recent installer marked for review; "
            f"confidence capped <= {_CONFIDENCE_CAP_REVIEW_INSTALLER:.2f}"
        )

    if candidate.category == "unknown":
        score = min(score, _CONFIDENCE_CAP_UNKNOWN_CATEGORY)
        reasons.append(
            f"Unknown category; confidence capped <= {_CONFIDENCE_CAP_UNKNOWN_CATEGORY:.2f}"
        )

    return _clamp_score(score), reasons


def score_risk(
    candidate: CleanupCandidate,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Tuple[float, List[str]]:
    """
    Score cleanup risk in [0.0, 1.0] using category/recipe base risk and
    contextual safety floors (project policy defaults).
    """
    del policy

    reasons: List[str] = []
    recipe = _get_candidate_recipe(candidate)
    if recipe is not None:
        risk = recipe.risk
        reasons.append(
            f"Base risk from validated recipe '{recipe.id}' ({risk:.2f})"
        )
    else:
        risk = CATEGORY_BASE_RISK.get(candidate.category, _RISK_DEFAULT_FALLBACK)
        reasons.append(
            f"Base risk for category '{candidate.category}' ({risk:.2f}, project policy)"
        )

    if candidate.app_running is True and _is_affected_by_running_app(candidate, recipe):
        risk += _RISK_ADD_APP_RUNNING
        reasons.append(
            "Owning application is currently running; active targets are never low risk "
            f"(+{_RISK_ADD_APP_RUNNING:.2f}, project policy)"
        )

    if candidate.reconstructible is False:
        risk += _RISK_ADD_NON_RECONSTRUCTIBLE
        reasons.append(
            "Target is not reconstructible if removed "
            f"(+{_RISK_ADD_NON_RECONSTRUCTIBLE:.2f}, project policy)"
        )

    if candidate.category == "trash" and not candidate.reversible:
        risk = max(risk, _RISK_FLOOR_IRREVERSIBLE_TRASH)
        reasons.append(
            "Emptying Trash is irreversible and requires explicit confirmation "
            f"(floor {_RISK_FLOOR_IRREVERSIBLE_TRASH:.2f}, project policy)"
        )

    if candidate.category == "installer" and candidate.recommended_action == "review":
        risk = max(risk, _RISK_FLOOR_REVIEW_INSTALLER)
        reasons.append(
            "Unverified, ISO, or recent installer requires manual review "
            f"(floor {_RISK_FLOOR_REVIEW_INSTALLER:.2f}, project policy)"
        )

    if candidate.persistent_state is True:
        risk = max(risk, _RISK_FLOOR_PERSISTENT_STATE)
        reasons.append(
            "Target holds persistent application or user state "
            f"(floor {_RISK_FLOOR_PERSISTENT_STATE:.2f}, project policy)"
        )

    if candidate.user_generated is True:
        risk = max(risk, _RISK_FLOOR_USER_GENERATED)
        reasons.append(
            "Target contains user-generated content "
            f"(floor {_RISK_FLOOR_USER_GENERATED:.2f}, project policy)"
        )

    if candidate.protected is True or candidate.safety_tier == "D":
        floor = (
            _RISK_FLOOR_PERSONAL_FILE
            if candidate.category == "personal_file"
            else _RISK_FLOOR_PROTECTED_OR_TIER_D
        )
        risk = max(risk, floor)
        reasons.append(
            f"Protected or Tier D candidate (floor {floor:.2f}, project policy)"
        )

    return _clamp_score(risk), reasons


def score_benefit(
    candidate: CleanupCandidate,
    disk_context: Optional[Dict[str, Optional[float]]] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Tuple[float, List[str]]:
    """
    Score cleanup benefit in [0.0, 1.0] from reclaimable size, fraction of total
    disk recovered, and disk pressure context.
    """
    del policy

    reclaim_bytes = candidate.estimated_reclaim_bytes
    if reclaim_bytes == 0:
        if candidate.category == "startup_item" and (
            candidate.installed_app is False
            or candidate.app_running is True
            or candidate.recommended_action == "disable_startup"
        ):
            return _clamp_score(_BENEFIT_STARTUP_RUNTIME), [
                "Startup item provides runtime/background overhead reduction "
                f"(benefit={_BENEFIT_STARTUP_RUNTIME:.2f}) with 0 bytes disk reclaim"
            ]
        return 0.0, ["Estimated reclaimable space is 0 bytes (benefit=0.0000)"]

    ctx = _normalize_disk_context(disk_context)
    total_gb = ctx["total_gb"]
    free_gb = ctx["free_gb"]
    used_percent = ctx["used_percent"]

    reclaim_mb = reclaim_bytes / _BYTES_PER_MB
    reclaim_gb = reclaim_bytes / _BYTES_PER_GB

    size_score = min(
        1.0,
        math.log1p(reclaim_mb / _BENEFIT_SIZE_KNEE_MB)
        / math.log1p(_BENEFIT_SIZE_REF_MB / _BENEFIT_SIZE_KNEE_MB),
    )

    reasons: List[str] = [
        f"Estimated reclaimable space: {_format_bytes_human(reclaim_bytes)} "
        f"({reclaim_bytes:,} bytes, size_score={size_score:.3f})"
    ]

    if total_gb is not None:
        disk_fraction_pct = (reclaim_gb / total_gb) * 100.0
        fraction_score = min(
            1.0,
            math.log1p(disk_fraction_pct) / math.log1p(_BENEFIT_DISK_FRACTION_REF_PCT),
        )
        base_benefit = (
            _BENEFIT_WEIGHT_SIZE * size_score
            + _BENEFIT_WEIGHT_DISK_FRACTION * fraction_score
        )
        reasons.append(
            f"Recovers {disk_fraction_pct:.2f}% of {total_gb:.1f} GB total disk "
            f"(fraction_score={fraction_score:.3f})"
        )
    else:
        base_benefit = size_score
        reasons.append(
            "Total disk capacity unavailable; benefit weighted from size magnitude only"
        )

    # Disk pressure adjustment
    high_pressure = (
        (used_percent is not None and used_percent >= _DISK_PRESSURE_HIGH_USED_PCT)
        or (free_gb is not None and free_gb < _DISK_PRESSURE_HIGH_FREE_GB)
    )
    moderate_pressure = (
        (used_percent is not None and used_percent >= _DISK_PRESSURE_MOD_USED_PCT)
        or (free_gb is not None and free_gb < _DISK_PRESSURE_MOD_FREE_GB)
    )
    healthy_headroom = (
        (
            used_percent is not None
            and used_percent < _DISK_HEALTHY_USED_PCT
            and (free_gb is None or free_gb >= _DISK_HEALTHY_MIN_FREE_GB)
        )
        or (
            used_percent is None
            and free_gb is not None
            and free_gb >= _DISK_HEALTHY_UNKNOWN_PCT_FREE_GB
        )
    )

    pressure_parts: List[str] = []
    if used_percent is not None:
        pressure_parts.append(f"used={used_percent:.1f}%")
    if free_gb is not None:
        pressure_parts.append(f"free={free_gb:.1f} GB")
    pressure_desc = ", ".join(pressure_parts) if pressure_parts else "metrics unavailable"

    if high_pressure:
        pressure_mult = _DISK_PRESSURE_HIGH_MULT
        reasons.append(
            f"High disk pressure ({pressure_desc}); applied {pressure_mult:.2f}x benefit boost"
        )
    elif moderate_pressure:
        pressure_mult = _DISK_PRESSURE_MOD_MULT
        reasons.append(
            f"Moderate disk pressure ({pressure_desc}); applied {pressure_mult:.2f}x benefit boost"
        )
    elif healthy_headroom:
        pressure_mult = _DISK_HEALTHY_MULT
        reasons.append(
            f"Healthy disk headroom ({pressure_desc}); applied {pressure_mult:.2f}x benefit dampening"
        )
    else:
        pressure_mult = 1.0
        reasons.append(
            f"Normal/unknown disk pressure ({pressure_desc}); no pressure multiplier applied"
        )

    return _clamp_score(base_benefit * pressure_mult), reasons


def score_actionability(
    confidence: float,
    benefit: float,
    risk: float,
    reversible: bool,
    native_cleanup_available: bool,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Tuple[float, List[str]]:
    """
    Compute composite actionability score in [0.0, 1.0] from PolicyConfig weights.
    """
    invalid_inputs: List[str] = []
    for name, val in (("confidence", confidence), ("benefit", benefit), ("risk", risk)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            invalid_inputs.append(name)
    if invalid_inputs:
        return 0.0, [
            f"Invalid non-finite or boolean input(s): {', '.join(invalid_inputs)}; "
            "actionability failed closed to 0.0000"
        ]

    conf_val = float(confidence)
    ben_val = float(benefit)
    risk_val = float(risk)
    rev_val = 1.0 if reversible else 0.0
    native_val = 1.0 if native_cleanup_available else 0.0

    conf_term = conf_val * policy.w_confidence
    ben_term = ben_val * policy.w_benefit
    rev_term = rev_val * policy.w_reversibility
    native_term = native_val * policy.w_native_support
    risk_term = risk_val * policy.w_risk_penalty

    raw = conf_term + ben_term + rev_term + native_term - risk_term
    clamped = _clamp_score(raw)

    reasons = [
        f"confidence={conf_val:.4f}*{policy.w_confidence:.2f} (+{conf_term:.4f})",
        f"benefit={ben_val:.4f}*{policy.w_benefit:.2f} (+{ben_term:.4f})",
        f"reversibility={rev_val:.1f}*{policy.w_reversibility:.2f} (+{rev_term:.4f})",
        f"native_support={native_val:.1f}*{policy.w_native_support:.2f} (+{native_term:.4f})",
        f"risk_penalty={risk_val:.4f}*{policy.w_risk_penalty:.2f} (-{risk_term:.4f})",
        f"raw={raw:.4f}, clamped={clamped:.4f}",
    ]
    return clamped, reasons


# ---------------------------------------------------------------------------
# 3. Centralized Disposition Policy
# ---------------------------------------------------------------------------

def determine_disposition(
    candidate: CleanupCandidate,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Tuple[str, str]:
    """
    Deterministically assign a candidate to one of:
    'actionable', 'review', 'informational', or 'blocked'.
    """
    # 1. Valid device backups surface under REVIEW with native management guidance
    #    while remaining Tier D protected from automated cleanup.
    if _is_valid_device_backup_review(candidate):
        return (
            "review",
            "Device backup is Tier D protected from automatic cleanup; "
            "review and manage via native macOS tools.",
        )

    # 2. Unprotected personal files or recent Trash items with no action -> informational.
    if not candidate.protected and not candidate.blockers and candidate.recommended_action is None:
        if candidate.category == "personal_file":
            return (
                "informational",
                "Unprotected personal file has no cleanup action recommended; informational only.",
            )
        if (
            candidate.category == "trash"
            and candidate.age_days is not None
            and candidate.age_days < policy.trash_ignore_days
        ):
            return (
                "informational",
                f"Recent Trash item ({candidate.age_days}d < {policy.trash_ignore_days}d "
                "project default) with no cleanup action recommended; informational only.",
            )

    # 3. Protected candidates or candidates with any blocker -> blocked.
    if candidate.protected or candidate.blockers:
        if candidate.protected and candidate.blockers:
            reason = f"Blocked: protected target ({candidate.blockers[0]})"
        elif candidate.protected:
            reason = "Blocked: target is protected by centralized safety policy."
        else:
            reason = f"Blocked: {candidate.blockers[0]}"
        return "blocked", reason

    confidence = candidate.confidence
    risk = candidate.risk
    benefit = candidate.benefit

    # 4. Actionable: safe Tier A/B executable cleanup meeting confidence, risk, and impact gates.
    reclaim_qualifies = (
        candidate.estimated_reclaim_bytes >= policy.actionable_min_reclaim_bytes
        or (
            candidate.category == "startup_item"
            and candidate.recommended_action == "disable_startup"
        )
    )
    if (
        candidate.safety_tier in _ACTIONABLE_TIERS
        and candidate.recommended_action in EXECUTABLE_CLEANUP_ACTIONS
        and confidence is not None
        and confidence >= policy.actionable_min_confidence
        and risk is not None
        and risk <= policy.actionable_max_risk
        and reclaim_qualifies
    ):
        return (
            "actionable",
            f"Tier {candidate.safety_tier} executable action '{candidate.recommended_action}' "
            f"passed gates (confidence={confidence:.2f} >= {policy.actionable_min_confidence:.2f}, "
            f"risk={risk:.2f} <= {policy.actionable_max_risk:.2f}).",
        )

    # Tiny cache/disposable items below meaningful size stay informational rather than flooding review.
    if (
        candidate.category in _CACHE_LIKE_CATEGORIES
        and candidate.recommended_action in EXECUTABLE_CLEANUP_ACTIONS
        and candidate.estimated_reclaim_bytes < policy.cache_min_meaningful_bytes
        and (benefit is None or benefit < policy.review_high_benefit)
    ):
        return (
            "informational",
            f"Small {candidate.category} item ({_format_bytes_human(candidate.estimated_reclaim_bytes)} "
            f"< {_format_bytes_human(policy.cache_min_meaningful_bytes)} meaningful threshold); "
            "informational only.",
        )

    # 5. Review: non-blocked, non-actionable items meeting guidance/signal gates.
    has_review_action = candidate.recommended_action in REVIEW_GUIDANCE_ACTIONS
    meets_confidence = (
        confidence is not None and confidence >= policy.review_min_confidence
    )
    meets_benefit = benefit is not None and benefit >= policy.review_high_benefit
    has_action_or_app_support = (
        candidate.recommended_action is not None or candidate.category == "app_support"
    )
    if (
        (has_review_action or meets_confidence or meets_benefit)
        and has_action_or_app_support
    ):
        return (
            "review",
            "Requires manual review before action "
            f"(action={candidate.recommended_action!r}, confidence={confidence}, "
            f"risk={risk}, benefit={benefit}).",
        )

    # 6. Informational: low-signal items or items with no recommended action.
    return (
        "informational",
        "Low-signal or non-actionable diagnostic item; informational only.",
    )


# ---------------------------------------------------------------------------
# 4. Orchestrators
# ---------------------------------------------------------------------------

def score_candidate(
    candidate: CleanupCandidate,
    disk_context: Optional[Dict[str, Optional[float]]] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> CleanupCandidate:
    """
    Score a single CleanupCandidate without mutating the input object.

    Returns a cloned CleanupCandidate populated with confidence, risk, benefit,
    actionability, disposition, and score explanation notes in evidence.
    """
    scored = CleanupCandidate.from_dict(candidate.to_dict())

    confidence, conf_reasons = score_confidence(scored, policy=policy)
    risk, risk_reasons = score_risk(scored, policy=policy)
    benefit, benefit_reasons = score_benefit(
        scored,
        disk_context=disk_context,
        policy=policy,
    )
    actionability, act_reasons = score_actionability(
        confidence=confidence,
        benefit=benefit,
        risk=risk,
        reversible=scored.reversible,
        native_cleanup_available=scored.native_cleanup_available,
        policy=policy,
    )

    scored.confidence = confidence
    scored.risk = risk
    scored.benefit = benefit
    scored.actionability = actionability

    disposition, disp_reason = determine_disposition(scored, policy=policy)
    scored.disposition = disposition

    scored.add_evidence(
        f"Score summary: confidence={confidence:.4f}, risk={risk:.4f}, "
        f"benefit={benefit:.4f}, actionability={actionability:.4f}, "
        f"disposition={disposition}."
    )
    if conf_reasons:
        scored.add_evidence("Confidence factors: " + "; ".join(conf_reasons))
    if risk_reasons:
        scored.add_evidence("Risk factors: " + "; ".join(risk_reasons))
    if benefit_reasons:
        scored.add_evidence("Benefit factors: " + "; ".join(benefit_reasons))
    if act_reasons:
        scored.add_evidence("Actionability factors: " + "; ".join(act_reasons))
    scored.add_evidence(f"Disposition rationale: {disp_reason}")

    return scored


def score_and_rank_candidates(
    candidates: Sequence[CleanupCandidate],
    snapshot: Optional[Dict[str, Any]] = None,
    policy: PolicyConfig = DEFAULT_POLICY,
) -> Dict[str, Any]:
    """
    Score, bucket, and deterministically rank a sequence of CleanupCandidates.
    """
    disk_context = extract_disk_context(snapshot)

    buckets: Dict[str, List[CleanupCandidate]] = {
        "actionable": [],
        "review": [],
        "informational": [],
        "blocked": [],
    }

    for candidate in candidates:
        scored = score_candidate(candidate, disk_context=disk_context, policy=policy)
        bucket_name = scored.disposition or "informational"
        buckets[bucket_name].append(scored)

    actionable = sorted(
        buckets["actionable"],
        key=lambda c: (-(c.actionability or 0.0), -c.estimated_reclaim_bytes, -(c.confidence or 0.0), c.id),
    )
    review = sorted(
        buckets["review"],
        key=lambda c: (-(c.benefit or 0.0), -c.estimated_reclaim_bytes, -(c.confidence or 0.0), c.id),
    )
    informational = sorted(
        buckets["informational"],
        key=lambda c: (-c.size_bytes, -(c.confidence or 0.0), c.id),
    )
    blocked = sorted(
        buckets["blocked"],
        key=lambda c: (-c.size_bytes, -(c.risk or 0.0), c.id),
    )

    limit = max(0, int(policy.top_recommendations_limit))
    top_recommendations = (actionable + review)[:limit]
    all_scored = actionable + review + informational + blocked

    return {
        "actionable": actionable,
        "review": review,
        "informational": informational,
        "blocked": blocked,
        "top_recommendations": top_recommendations,
        "all_scored": all_scored,
        "disk_context": disk_context,
    }
