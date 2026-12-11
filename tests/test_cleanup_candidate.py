"""
tests/test_cleanup_candidate.py

Unit tests for models.cleanup_candidate.CleanupCandidate and taxonomy constants.
"""

import json
import math
import pytest

from Actions.models import ALLOWED_ACTION_TYPES
from models.cleanup_candidate import (
    VALID_CATEGORIES,
    VALID_DISPOSITIONS,
    VALID_SAFETY_TIERS,
    VALID_TARGET_TYPES,
    CleanupCandidate,
)


def _make_candidate(**overrides) -> CleanupCandidate:
    base = {
        "id": "cand-001",
        "target": "/Users/test/Library/Caches/com.example.app",
        "target_type": "directory",
    }
    base.update(overrides)
    return CleanupCandidate(**base)


# ---------------------------------------------------------------------------
# Defaults & unknown-preservation semantics
# ---------------------------------------------------------------------------


def test_defaults_preserve_unknown_as_none():
    cand = _make_candidate()
    assert cand.id == "cand-001"
    assert cand.target == "/Users/test/Library/Caches/com.example.app"
    assert cand.target_type == "directory"
    assert cand.category == "unknown"

    # Non-negative counters default to 0; explicit boolean flags default to False.
    assert cand.size_bytes == 0
    assert cand.estimated_reclaim_bytes == 0
    assert cand.protected is False
    assert cand.native_cleanup_available is False
    assert cand.reversible is False
    assert cand.evidence == []
    assert cand.blockers == []

    # Unknown optional metadata, tri-state booleans, scores, and outcomes stay None
    # (never guessed as False, 0, or 0.0).
    unknown_none_fields = (
        "safety_tier",
        "source",
        "age_days",
        "last_used_days",
        "installed_app",
        "app_running",
        "startup_enabled",
        "reconstructible",
        "user_generated",
        "persistent_state",
        "native_cleanup_id",
        "confidence",
        "risk",
        "benefit",
        "actionability",
        "recommended_action",
        "disposition",
    )
    for field_name in unknown_none_fields:
        assert getattr(cand, field_name) is None, f"{field_name} should default to None"


def test_default_lists_not_shared_across_instances():
    c1 = _make_candidate(id="cand-1")
    c2 = _make_candidate(id="cand-2")
    c1.add_evidence("signal A")
    c1.add_blocker("blocker A")
    assert c2.evidence == []
    assert c2.blockers == []


def test_constants_are_frozensets():
    assert isinstance(VALID_TARGET_TYPES, frozenset)
    assert isinstance(VALID_CATEGORIES, frozenset)
    assert isinstance(VALID_SAFETY_TIERS, frozenset)
    assert isinstance(VALID_DISPOSITIONS, frozenset)
    assert VALID_SAFETY_TIERS == frozenset({"A", "B", "C", "D"})
    assert VALID_DISPOSITIONS == frozenset({"actionable", "review", "informational", "blocked"})
    assert "unknown" in VALID_CATEGORIES


# ---------------------------------------------------------------------------
# Valid enum / boundary values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target_type", sorted(VALID_TARGET_TYPES))
def test_valid_target_types(target_type):
    cand = _make_candidate(target_type=target_type)
    assert cand.target_type == target_type


@pytest.mark.parametrize("category", sorted(VALID_CATEGORIES))
def test_valid_categories(category):
    cand = _make_candidate(category=category)
    assert cand.category == category


@pytest.mark.parametrize("tier", sorted(VALID_SAFETY_TIERS))
def test_valid_safety_tiers(tier):
    cand = _make_candidate(safety_tier=tier)
    assert cand.safety_tier == tier


@pytest.mark.parametrize("action", sorted(ALLOWED_ACTION_TYPES))
def test_valid_recommended_actions(action):
    cand = _make_candidate(recommended_action=action)
    assert cand.recommended_action == action


@pytest.mark.parametrize("disposition", sorted(VALID_DISPOSITIONS))
def test_valid_dispositions(disposition):
    cand = _make_candidate(disposition=disposition)
    assert cand.disposition == disposition


@pytest.mark.parametrize("score_field", ["confidence", "risk", "benefit", "actionability"])
@pytest.mark.parametrize("val", [0, 1, 0.0, 0.5, 1.0])
def test_valid_score_boundaries_coerced_to_float(score_field, val):
    cand = _make_candidate(**{score_field: val})
    stored = getattr(cand, score_field)
    assert isinstance(stored, float)
    assert stored == float(val)


@pytest.mark.parametrize(
    "tri_bool_field",
    [
        "installed_app",
        "app_running",
        "startup_enabled",
        "reconstructible",
        "user_generated",
        "persistent_state",
    ],
)
@pytest.mark.parametrize("val", [None, True, False])
def test_valid_tristate_bools(tri_bool_field, val):
    cand = _make_candidate(**{tri_bool_field: val})
    assert getattr(cand, tri_bool_field) is val


# ---------------------------------------------------------------------------
# Validation errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field_name", ["id", "target"])
@pytest.mark.parametrize("bad_value", ["", "   ", "\t\n", None, 123, []])
def test_rejects_empty_or_non_str_id_and_target(field_name, bad_value):
    with pytest.raises(ValueError, match=f"{field_name} must be a non-empty string"):
        _make_candidate(**{field_name: bad_value})


@pytest.mark.parametrize("bad_val", ["symlink", "process", "FILE", "", None, 1])
def test_rejects_invalid_target_type(bad_val):
    with pytest.raises(ValueError, match="Invalid target_type"):
        _make_candidate(target_type=bad_val)


@pytest.mark.parametrize("bad_val", ["junk", "CACHE", "", None, 42])
def test_rejects_invalid_category(bad_val):
    with pytest.raises(ValueError, match="Invalid category"):
        _make_candidate(category=bad_val)


@pytest.mark.parametrize("bad_val", ["E", "a", "high", "", 1, True])
def test_rejects_invalid_safety_tier(bad_val):
    with pytest.raises(ValueError, match="Invalid safety_tier"):
        _make_candidate(safety_tier=bad_val)


@pytest.mark.parametrize(
    "bad_val",
    [
        "delete_file",
        "permanent_delete",
        "rm_rf",
        "run_command",
        "trash_file",
        "disable_startup_item",
        "REVIEW",
        "",
        99,
    ],
)
def test_rejects_invalid_recommended_action(bad_val):
    with pytest.raises(ValueError, match="Invalid recommended_action"):
        _make_candidate(recommended_action=bad_val)


@pytest.mark.parametrize("bad_val", ["delete", "ACTIONABLE", "skip", "", 0, False])
def test_rejects_invalid_disposition(bad_val):
    with pytest.raises(ValueError, match="Invalid disposition"):
        _make_candidate(disposition=bad_val)


@pytest.mark.parametrize("field_name", ["source", "native_cleanup_id"])
@pytest.mark.parametrize("bad_val", [123, True, ["x"], {"k": "v"}])
def test_rejects_non_str_optional_string_fields(field_name, bad_val):
    with pytest.raises(ValueError, match=f"{field_name} must be a str or None"):
        _make_candidate(**{field_name: bad_val})


@pytest.mark.parametrize("field_name", ["size_bytes", "estimated_reclaim_bytes"])
@pytest.mark.parametrize("bad_val", [-1, -1024, True, False, 1.5, "100", None])
def test_rejects_invalid_size_fields(field_name, bad_val):
    with pytest.raises(ValueError, match=f"{field_name} must be a non-negative int"):
        _make_candidate(**{field_name: bad_val})


@pytest.mark.parametrize("field_name", ["age_days", "last_used_days"])
@pytest.mark.parametrize("bad_val", [-1, -30, True, False, 3.5, "7"])
def test_rejects_invalid_optional_age_fields(field_name, bad_val):
    with pytest.raises(ValueError, match=f"{field_name} must be a non-negative int or None"):
        _make_candidate(**{field_name: bad_val})


@pytest.mark.parametrize("field_name", ["protected", "native_cleanup_available", "reversible"])
@pytest.mark.parametrize("bad_val", [0, 1, None, "true", "false", []])
def test_rejects_non_bool_required_bool_fields(field_name, bad_val):
    with pytest.raises(ValueError, match=f"{field_name} must be a bool"):
        _make_candidate(**{field_name: bad_val})


@pytest.mark.parametrize(
    "field_name",
    [
        "installed_app",
        "app_running",
        "startup_enabled",
        "reconstructible",
        "user_generated",
        "persistent_state",
    ],
)
@pytest.mark.parametrize("bad_val", [0, 1, "true", "yes", [], {}])
def test_rejects_non_bool_tristate_bool_fields(field_name, bad_val):
    with pytest.raises(ValueError, match=f"{field_name} must be a bool or None"):
        _make_candidate(**{field_name: bad_val})


@pytest.mark.parametrize("score_field", ["confidence", "risk", "benefit", "actionability"])
@pytest.mark.parametrize(
    "bad_val",
    [
        -0.001,
        -1,
        1.001,
        2.0,
        float("nan"),
        math.nan,
        float("inf"),
        float("-inf"),
        True,
        False,
        "0.5",
        [],
    ],
)
def test_rejects_invalid_scores(score_field, bad_val):
    with pytest.raises(ValueError, match=score_field):
        _make_candidate(**{score_field: bad_val})


@pytest.mark.parametrize("field_name", ["evidence", "blockers"])
@pytest.mark.parametrize(
    "bad_val",
    [
        "not a list",
        ("tuple",),
        {"set"},
        None,
        123,
        [1, 2],
        ["valid", None],
        ["valid", 42],
    ],
)
def test_rejects_invalid_evidence_and_blockers(field_name, bad_val):
    with pytest.raises(ValueError, match=f"{field_name} must be a list of strings"):
        _make_candidate(**{field_name: bad_val})


# ---------------------------------------------------------------------------
# add_evidence() and add_blocker()
# ---------------------------------------------------------------------------


def test_add_evidence_strips_ignores_empty_and_deduplicates_in_order():
    cand = _make_candidate()
    cand.add_evidence("  located in ~/Library/Caches  ")
    cand.add_evidence("")
    cand.add_evidence("   \t\n  ")
    cand.add_evidence("size exceeds 50 MB")
    cand.add_evidence("located in ~/Library/Caches")
    cand.add_evidence("  size exceeds 50 MB  ")
    cand.add_evidence("reconstructible by app")

    assert cand.evidence == [
        "located in ~/Library/Caches",
        "size exceeds 50 MB",
        "reconstructible by app",
    ]


def test_add_blocker_strips_ignores_empty_and_deduplicates_in_order():
    cand = _make_candidate()
    cand.add_blocker("  app is currently running  ")
    cand.add_blocker("")
    cand.add_blocker("   ")
    cand.add_blocker("protected path")
    cand.add_blocker("app is currently running")
    cand.add_blocker("  protected path  ")

    assert cand.blockers == [
        "app is currently running",
        "protected path",
    ]


@pytest.mark.parametrize("bad_msg", [None, 123, ["note"], {"msg": "x"}])
def test_add_evidence_and_blocker_reject_non_str(bad_msg):
    cand = _make_candidate()
    with pytest.raises(ValueError, match="evidence entry must be a str"):
        cand.add_evidence(bad_msg)
    with pytest.raises(ValueError, match="blocker entry must be a str"):
        cand.add_blocker(bad_msg)


# ---------------------------------------------------------------------------
# Serialization: to_dict() / from_dict()
# ---------------------------------------------------------------------------


def test_json_round_trip_minimal_preserves_none():
    original = _make_candidate()
    raw_json = json.dumps(original.to_dict())
    restored = CleanupCandidate.from_dict(json.loads(raw_json))
    assert restored == original
    assert restored.category == "unknown"
    assert restored.confidence is None
    assert restored.installed_app is None
    assert restored.disposition is None


def test_json_round_trip_fully_populated():
    original = CleanupCandidate(
        id="cand-full-01",
        target="/Users/test/Library/Caches/com.vendor.app",
        target_type="vendor_resource",
        category="vendor_managed_cache",
        safety_tier="B",
        source="cache_scanner",
        size_bytes=524_288_000,
        estimated_reclaim_bytes=524_288_000,
        age_days=45,
        last_used_days=30,
        installed_app=True,
        app_running=False,
        startup_enabled=False,
        reconstructible=True,
        user_generated=False,
        persistent_state=False,
        protected=False,
        native_cleanup_available=True,
        native_cleanup_id="brew_cleanup",
        reversible=True,
        confidence=0.92,
        risk=0.18,
        benefit=0.75,
        actionability=0.81,
        recommended_action="native_cleanup",
        disposition="actionable",
        evidence=["managed by Homebrew", "reconstructible cache"],
        blockers=[],
    )
    payload = json.dumps(original.to_dict())
    restored = CleanupCandidate.from_dict(json.loads(payload))
    assert restored == original


def test_to_dict_and_from_dict_defensive_list_copy():
    original = _make_candidate(evidence=["ev1"], blockers=["bl1"])
    dumped = original.to_dict()
    dumped["evidence"].append("mutated")
    dumped["blockers"].append("mutated")
    assert original.evidence == ["ev1"]
    assert original.blockers == ["bl1"]

    raw = {
        "id": "cand-copy",
        "target": "/Users/test/Downloads/archive.zip",
        "target_type": "file",
        "evidence": ["initial"],
        "blockers": ["initial_blocker"],
    }
    restored = CleanupCandidate.from_dict(raw)
    raw["evidence"].append("after_load")
    raw["blockers"].append("after_load")
    assert restored.evidence == ["initial"]
    assert restored.blockers == ["initial_blocker"]


@pytest.mark.parametrize("bad_input", [None, [], "not-a-dict", 42])
def test_from_dict_rejects_non_dict(bad_input):
    with pytest.raises(ValueError, match="expects a dict"):
        CleanupCandidate.from_dict(bad_input)


@pytest.mark.parametrize("missing_key", ["id", "target", "target_type"])
def test_from_dict_rejects_missing_required_key(missing_key):
    data = {
        "id": "cand-1",
        "target": "/Users/test/Downloads/a.dmg",
        "target_type": "file",
    }
    del data[missing_key]
    with pytest.raises(ValueError, match=missing_key):
        CleanupCandidate.from_dict(data)


def test_from_dict_rejects_invalid_list_fields():
    base = {
        "id": "cand-1",
        "target": "/Users/test/Downloads/a.dmg",
        "target_type": "file",
    }
    with pytest.raises(ValueError, match="evidence must be a list of strings"):
        CleanupCandidate.from_dict({**base, "evidence": "not-a-list"})
    with pytest.raises(ValueError, match="blockers must be a list of strings"):
        CleanupCandidate.from_dict({**base, "blockers": ("not-a-list",)})
