"""
benchmarks/cleanup_effectiveness.py

Pure, deterministic, OS-independent evaluation metrics for cleanup storage
accounting and human-labeled recommendation quality reviews.

Never assumes recommendations are valid without explicit human labels, never
fabricates actual recovered disk bytes when unmeasured, and never mutates
files or executes cleanup commands.
"""

import json
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

REVERSIBLE_STAGED_ACTIONS = frozenset({
    "move_to_trash",
    "clear_cache",
    "quarantine_file",
})

APPROXIMATE_RECLAIM_RECIPES = frozenset({
    "npm_cache_verify",
})

VALID_REVIEW_LABELS = frozenset({
    "valid",
    "false_positive",
    "missed",
})


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _is_non_neg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _as_non_neg_int(value: Any, default: int = 0) -> int:
    return value if _is_non_neg_int(value) else default


def _extract_category(raw_cat: Any) -> str:
    return raw_cat.strip() if isinstance(raw_cat, str) and raw_cat.strip() else "unknown"


def _is_blocked_candidate(candidate: Any) -> bool:
    if _get_field(candidate, "disposition") == "blocked":
        return True
    if _get_field(candidate, "protected") is True:
        return True
    return False


def _is_approximate_candidate(candidate: Any) -> bool:
    if _get_field(candidate, "native_cleanup_id") in APPROXIMATE_RECLAIM_RECIPES:
        return True
    action = _get_field(candidate, "recommended_action")
    source = _get_field(candidate, "source")
    if action == "native_cleanup" and isinstance(source, str) and source.strip().lower() == "npm":
        return True
    return False


def _extract_record_staged_bytes(
    record: Dict[str, Any],
    candidate_bytes_by_id: Dict[str, int],
) -> int:
    """Extract byte footprint retained by a non-undone reversible history record."""
    metadata = record.get("metadata")
    if isinstance(metadata, dict):
        for key in (
            "staged_bytes",
            "size_bytes",
            "expected_size_bytes",
            "estimated_reclaim_bytes",
        ):
            raw = metadata.get(key)
            if _is_non_neg_int(raw):
                return raw

    for key in ("staged_bytes", "size_bytes", "estimated_reclaim_bytes"):
        raw = record.get(key)
        if _is_non_neg_int(raw):
            return raw

    for ref_key in ("source_recommendation_id", "action_id"):
        ref = record.get(ref_key)
        if isinstance(ref, str) and ref in candidate_bytes_by_id:
            return candidate_bytes_by_id[ref]

    return 0


def compute_storage_accounting(
    candidates: Sequence[Any],
    selected_ids: Optional[Iterable[str]] = None,
    history_records: Optional[Sequence[Dict[str, Any]]] = None,
    actual_recovered_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Compute honest, separated storage accounting across identified candidates,
    selected candidates, immediate vendor-native reclaim vs. reversible staged
    moves, bytes retained on disk for undo in history, and directly measured
    actual recovered bytes (which stays None when unmeasured).
    """
    if actual_recovered_bytes is not None and not _is_non_neg_int(actual_recovered_bytes):
        raise ValueError("actual_recovered_bytes must be a non-negative int or None")

    cand_list = list(candidates or [])
    candidate_bytes_by_id: Dict[str, int] = {}
    identified_reclaimable_bytes = 0
    identified_count = 0

    for cand in cand_list:
        cid = _get_field(cand, "id")
        reclaim = _as_non_neg_int(_get_field(cand, "estimated_reclaim_bytes", 0))
        if isinstance(cid, str) and cid:
            candidate_bytes_by_id[cid] = reclaim
            candidate_bytes_by_id[f"act-{cid}"] = reclaim
        if not _is_blocked_candidate(cand):
            identified_reclaimable_bytes += reclaim
            identified_count += 1

    if selected_ids is None:
        selected_candidates = [
            c
            for c in cand_list
            if not _is_blocked_candidate(c)
            and _get_field(c, "disposition") in ("actionable", None)
        ]
    else:
        selected_id_set: Set[str] = {str(item) for item in selected_ids}
        selected_candidates = [
            c
            for c in cand_list
            if not _is_blocked_candidate(c)
            and (
                str(_get_field(c, "id", "")) in selected_id_set
                or f"act-{_get_field(c, 'id', '')}" in selected_id_set
            )
        ]

    selected_candidate_bytes = sum(
        _as_non_neg_int(_get_field(c, "estimated_reclaim_bytes", 0))
        for c in selected_candidates
    )
    immediate_reclaim_bytes = sum(
        _as_non_neg_int(_get_field(c, "estimated_reclaim_bytes", 0))
        for c in selected_candidates
        if _get_field(c, "recommended_action") == "native_cleanup"
    )
    staged_for_undo_bytes = sum(
        _as_non_neg_int(_get_field(c, "estimated_reclaim_bytes", 0))
        for c in selected_candidates
        if _get_field(c, "recommended_action") in REVERSIBLE_STAGED_ACTIONS
    )
    approximate_reclaim_count = sum(
        1 for c in selected_candidates if _is_approximate_candidate(c)
    )

    retained_for_undo_bytes = 0
    retained_for_undo_count = 0
    for rec in history_records or []:
        if not isinstance(rec, dict):
            continue
        if (
            rec.get("success") is True
            and rec.get("reversible") is True
            and rec.get("undone") is False
            and rec.get("action_type") != "undo"
        ):
            retained_for_undo_count += 1
            retained_for_undo_bytes += _extract_record_staged_bytes(
                rec, candidate_bytes_by_id
            )

    return {
        "identified_reclaimable_bytes": identified_reclaimable_bytes,
        "selected_candidate_bytes": selected_candidate_bytes,
        "immediate_reclaim_bytes": immediate_reclaim_bytes,
        "staged_for_undo_bytes": staged_for_undo_bytes,
        "retained_for_undo_bytes": retained_for_undo_bytes,
        "actual_recovered_bytes": actual_recovered_bytes,
        "identified_count": identified_count,
        "selected_count": len(selected_candidates),
        "retained_for_undo_count": retained_for_undo_count,
        "approximate_reclaim_count": approximate_reclaim_count,
        "has_measured_recovery": actual_recovered_bytes is not None,
    }


def _compute_history_rates(
    history_records: Optional[Sequence[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Compute execution and undo success rates from history records."""
    action_attempts = 0
    action_successes = 0
    undo_attempts = 0
    undo_successes = 0

    for rec in history_records or []:
        if not isinstance(rec, dict):
            continue

        action_type = rec.get("action_type")
        if action_type == "undo" or rec.get("is_undo") is True:
            undo_attempts += 1
            if rec.get("success") is True:
                undo_successes += 1
            continue

        action_attempts += 1
        if rec.get("success") is True:
            action_successes += 1

        metadata = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        undo_attempted = (
            rec.get("undo_attempted") is True
            or metadata.get("undo_attempted") is True
        )
        undo_error = rec.get("undo_error") or metadata.get("undo_error")

        if undo_attempted:
            undo_attempts += 1
            if (
                rec.get("undone") is True
                or rec.get("undo_success") is True
                or metadata.get("undo_success") is True
            ):
                undo_successes += 1
        elif undo_error:
            undo_attempts += 1
        elif rec.get("undone") is True:
            undo_attempts += 1
            undo_successes += 1

    action_success_rate = (
        action_successes / action_attempts if action_attempts > 0 else None
    )
    undo_success_rate = (
        undo_successes / undo_attempts if undo_attempts > 0 else None
    )

    return {
        "action_attempts": action_attempts,
        "action_successes": action_successes,
        "action_success_rate": action_success_rate,
        "undo_attempts": undo_attempts,
        "undo_successes": undo_successes,
        "undo_success_rate": undo_success_rate,
    }


def evaluate_labeled_candidates(
    labeled_items: Sequence[Dict[str, Any]],
    missed_opportunities: Optional[Sequence[Any]] = None,
    history_records: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Evaluate precision, false-positive rate, missed opportunities, category
    breakdowns, and execution/undo success rates from explicit human labels.

    Each entry in `labeled_items` must specify `label` in
    {"valid", "false_positive", "missed"} (optional `category`, default "unknown").
    Items labeled "missed" (whether inside `labeled_items` or passed via
    `missed_opportunities`) count toward `missed_count` and do not inflate
    `total_reviewed` or distort precision.
    """
    valid_count = 0
    false_positive_count = 0
    missed_count = 0
    category_buckets: Dict[str, Dict[str, int]] = {}

    def _ensure_category(cat: str) -> Dict[str, int]:
        if cat not in category_buckets:
            category_buckets[cat] = {
                "valid_count": 0,
                "false_positive_count": 0,
                "missed_count": 0,
            }
        return category_buckets[cat]

    for item in labeled_items or []:
        if not isinstance(item, dict):
            raise ValueError("Each labeled item must be a dict")
        raw_label = item.get("label", item.get("verdict"))
        if not isinstance(raw_label, str):
            raise ValueError(
                f"Labeled item is missing a valid string 'label'; "
                f"expected one of {sorted(VALID_REVIEW_LABELS)}"
            )
        label = raw_label.strip().lower()
        if label not in VALID_REVIEW_LABELS:
            raise ValueError(
                f"Invalid review label {raw_label!r}; "
                f"expected one of {sorted(VALID_REVIEW_LABELS)}"
            )

        category = _extract_category(item.get("category"))
        bucket = _ensure_category(category)

        if label == "valid":
            valid_count += 1
            bucket["valid_count"] += 1
        elif label == "false_positive":
            false_positive_count += 1
            bucket["false_positive_count"] += 1
        else:
            missed_count += 1
            bucket["missed_count"] += 1

    for missed in missed_opportunities or []:
        if isinstance(missed, dict):
            category = _extract_category(missed.get("category"))
        elif isinstance(missed, str):
            category = "unknown"
        else:
            raise ValueError("Each missed opportunity must be a dict or str")

        missed_count += 1
        _ensure_category(category)["missed_count"] += 1

    total_reviewed = valid_count + false_positive_count
    precision: Optional[float] = (
        valid_count / total_reviewed if total_reviewed > 0 else None
    )
    false_positive_rate: Optional[float] = (
        false_positive_count / total_reviewed if total_reviewed > 0 else None
    )
    recall_denom = valid_count + missed_count
    recall: Optional[float] = (
        valid_count / recall_denom if recall_denom > 0 else None
    )

    by_category: Dict[str, Dict[str, Any]] = {}
    for cat in sorted(category_buckets):
        b = category_buckets[cat]
        cat_reviewed = b["valid_count"] + b["false_positive_count"]
        by_category[cat] = {
            "total_reviewed": cat_reviewed,
            "valid_count": b["valid_count"],
            "false_positive_count": b["false_positive_count"],
            "missed_count": b["missed_count"],
            "precision": (b["valid_count"] / cat_reviewed) if cat_reviewed > 0 else None,
            "false_positive_rate": (
                b["false_positive_count"] / cat_reviewed if cat_reviewed > 0 else None
            ),
        }

    history_rates = _compute_history_rates(history_records)

    return {
        "total_reviewed": total_reviewed,
        "valid_count": valid_count,
        "false_positive_count": false_positive_count,
        "precision": precision,
        "false_positive_rate": false_positive_rate,
        "recall": recall,
        "missed_count": missed_count,
        "action_success_rate": history_rates["action_success_rate"],
        "undo_success_rate": history_rates["undo_success_rate"],
        "action_attempts": history_rates["action_attempts"],
        "undo_attempts": history_rates["undo_attempts"],
        "by_category": by_category,
    }


def load_labeled_review(file_path: str) -> Dict[str, Any]:
    """Read-only loader for a JSON labeled review file."""
    with open(file_path, "r", encoding="utf-8") as fp:
        data = json.load(fp)
    if isinstance(data, list):
        return {"labeled_items": data, "missed_opportunities": []}
    if isinstance(data, dict):
        return {
            "labeled_items": list(data.get("labeled_items", [])),
            "missed_opportunities": list(data.get("missed_opportunities", [])),
            "metadata": dict(data.get("metadata", {}))
            if isinstance(data.get("metadata"), dict)
            else {},
        }
    raise ValueError("Labeled review JSON must be an object or array")
