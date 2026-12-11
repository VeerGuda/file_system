"""
tests/test_scoring.py

Strictly read-only unit and integration tests for Stage D (`Analysis/scoring.py`):
1. `extract_disk_context` validation & sanitization
2. Component scorers (`score_confidence`, `score_risk`, `score_benefit`, `score_actionability`)
3. Disposition calibration (`determine_disposition` & `score_candidate`) across
   `actionable`, `review`, `informational`, and `blocked` buckets
4. Orchestration, non-mutation invariants, deterministic ranking & tie-breaking
   (`score_candidate`, `score_and_rank_candidates`), and full end-to-end integration
   (`classify_snapshot` + `inspect_device_backups` + mocked `inspect_homebrew` /
   `inspect_npm` / `inspect_docker` -> `enrich_candidates_with_recipes` ->
   `score_and_rank_candidates`).

All tests use mocked/static fixtures and `tmp_path` — real user files and real
external binaries are NEVER touched or invoked.
"""

import copy
import datetime
import json
import math
import os
import pytest

from Analysis.classify import (
    build_ownership_index,
    classify_cache,
    classify_large_file,
    classify_snapshot,
    classify_startup_item,
)
from Analysis.policy import DEFAULT_POLICY, PolicyConfig
from Analysis.scoring import (
    _clamp_score,
    determine_disposition,
    extract_disk_context,
    score_actionability,
    score_and_rank_candidates,
    score_benefit,
    score_candidate,
    score_confidence,
    score_risk,
)
from cleaners.base import CommandOutput
from cleaners.docker import inspect_docker
from cleaners.generic_macos import (
    enrich_candidates_with_recipes,
    inspect_device_backups,
)
from cleaners.homebrew import inspect_homebrew
from cleaners.npm import inspect_npm
from models.cleanup_candidate import CleanupCandidate

FIXED_NOW = datetime.datetime(2026, 12, 11, 12, 0, 0)

MIB = 1024 ** 2
GIB = 1024 ** 3


def _make_candidate(**overrides) -> CleanupCandidate:
    """Create a valid baseline CleanupCandidate for focused unit tests."""
    defaults = {
        "id": "cand-default",
        "target": "/Users/u/Library/Caches/com.example.App",
        "target_type": "directory",
        "category": "cache",
        "safety_tier": "A",
        "source": "ExampleApp",
        "size_bytes": 500 * MIB,
        "estimated_reclaim_bytes": 500 * MIB,
        "age_days": 45,
        "installed_app": True,
        "app_running": False,
        "startup_enabled": False,
        "reconstructible": True,
        "user_generated": False,
        "persistent_state": False,
        "protected": False,
        "native_cleanup_available": False,
        "native_cleanup_id": None,
        "reversible": True,
        "recommended_action": "clear_cache",
    }
    defaults.update(overrides)
    return CleanupCandidate(**defaults)


def _assert_unit_score(score: float, reasons) -> None:
    assert isinstance(score, float)
    assert not isinstance(score, bool)
    assert math.isfinite(score)
    assert 0.0 <= score <= 1.0
    assert isinstance(reasons, list)
    assert len(reasons) >= 1
    assert all(isinstance(r, str) and r.strip() for r in reasons)


def _make_tmp_home(tmp_path):
    home = tmp_path / "home"
    for rel in (
        "Library/Caches",
        "Library/Application Support",
        "Library/Application Support/MobileSync/Backup",
        "Library/LaunchAgents",
        "Documents",
        "Downloads",
        ".Trash",
    ):
        (home / rel).mkdir(parents=True, exist_ok=True)
    return home


# ===========================================================================
# 1. extract_disk_context
# ===========================================================================


class TestExtractDiskContext:
    def test_valid_system_disk_values(self):
        snapshot = {
            "system": {
                "disk": {
                    "total_gb": 512,
                    "free_gb": 48.25,
                    "used_percent": 90.6,
                }
            }
        }
        ctx = extract_disk_context(snapshot)
        assert ctx == {
            "total_gb": 512.0,
            "free_gb": 48.25,
            "used_percent": 90.6,
        }

    def test_valid_boundary_zero_and_hundred_values(self):
        ctx_full = extract_disk_context(
            {"system": {"disk": {"total_gb": 1.0, "free_gb": 0, "used_percent": 100}}}
        )
        assert ctx_full == {"total_gb": 1.0, "free_gb": 0.0, "used_percent": 100.0}

        ctx_empty = extract_disk_context(
            {"system": {"disk": {"total_gb": 256.0, "free_gb": 256.0, "used_percent": 0}}}
        )
        assert ctx_empty == {"total_gb": 256.0, "free_gb": 256.0, "used_percent": 0.0}

    @pytest.mark.parametrize(
        "snapshot",
        [
            None,
            {},
            {"system": None},
            {"system": {}},
            {"system": "not-a-dict"},
            {"system": {"disk": None}},
            {"system": {"disk": {}}},
            {"system": {"disk": ["not", "a", "dict"]}},
        ],
    )
    def test_missing_empty_or_non_dict_snapshot(self, snapshot):
        assert extract_disk_context(snapshot) == {
            "total_gb": None,
            "free_gb": None,
            "used_percent": None,
        }

    @pytest.mark.parametrize(
        "bad_value",
        [
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            -1,
            -0.001,
            "500",
            None,
            [],
        ],
    )
    def test_invalid_values_safely_sanitized_to_none(self, bad_value):
        snapshot = {
            "system": {
                "disk": {
                    "total_gb": bad_value,
                    "free_gb": bad_value,
                    "used_percent": bad_value,
                }
            }
        }
        assert extract_disk_context(snapshot) == {
            "total_gb": None,
            "free_gb": None,
            "used_percent": None,
        }

    def test_zero_total_gb_and_used_percent_above_100_rejected(self):
        snapshot = {
            "system": {
                "disk": {
                    "total_gb": 0,
                    "free_gb": 50.0,
                    "used_percent": 100.01,
                }
            }
        }
        assert extract_disk_context(snapshot) == {
            "total_gb": None,
            "free_gb": 50.0,
            "used_percent": None,
        }


# ===========================================================================
# 2. Component Scorers
# ===========================================================================


class TestScoreConfidence:
    def test_high_confidence_for_vendor_caches_orphaned_closed_and_verified_dmg(self):
        cases = {
            "homebrew": _make_candidate(
                id="brew",
                target="/Users/u/Library/Caches/Homebrew",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                source="Homebrew",
                app_running=None,
                installed_app=None,
                reconstructible=True,
                native_cleanup_available=True,
                native_cleanup_id="homebrew_cleanup",
                reversible=False,
                recommended_action="native_cleanup",
            ),
            "npm": _make_candidate(
                id="npm",
                target="/Users/u/.npm",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                source="npm",
                app_running=None,
                installed_app=None,
                reconstructible=True,
                native_cleanup_available=True,
                native_cleanup_id="npm_cache_verify",
                reversible=False,
                recommended_action="native_cleanup",
            ),
            "docker_build_cache": _make_candidate(
                id="docker-build",
                target="docker://build_cache",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                source="Docker",
                app_running=None,
                installed_app=None,
                reconstructible=True,
                native_cleanup_available=True,
                native_cleanup_id="docker_build_cache",
                reversible=False,
                recommended_action="native_cleanup",
            ),
            "orphaned_cache": _make_candidate(
                id="orphan-discord",
                target="/Users/u/Library/Caches/com.hnc.Discord",
                category="orphaned_cache",
                source=None,
                installed_app=False,
                app_running=False,
                startup_enabled=False,
                reconstructible=True,
                age_days=None,
            ),
            "closed_known_cache": _make_candidate(
                id="closed-slack",
                target="/Users/u/Library/Caches/com.tinyspeck.slackmacgap",
                category="cache",
                source="Slack",
                installed_app=True,
                app_running=False,
                reconstructible=True,
                age_days=None,
            ),
            "old_verified_dmg_running_app": _make_candidate(
                id="verified-dmg",
                target="/Users/u/Downloads/Slack-4.40.dmg",
                target_type="file",
                category="installer",
                safety_tier="B",
                source="Slack",
                installed_app=True,
                app_running=True,
                reconstructible=True,
                age_days=60,
                recommended_action="move_to_trash",
            ),
        }

        for label, cand in cases.items():
            score, reasons = score_confidence(cand)
            _assert_unit_score(score, reasons)
            assert score >= 0.85, f"{label} expected confidence >= 0.85, got {score} ({reasons})"

        # Specifically verify running owning app does NOT penalize verified .dmg installer
        dmg_running = cases["old_verified_dmg_running_app"]
        _, running_reasons = score_confidence(dmg_running)
        assert not any("currently running" in r.lower() for r in running_reasons)

    def test_unvalidated_native_cleanup_id_gets_no_native_boost(self):
        valid_native = _make_candidate(
            category="vendor_managed_cache",
            source="Homebrew",
            app_running=None,
            age_days=None,
            native_cleanup_available=True,
            native_cleanup_id="homebrew_cleanup",
        )
        unvalidated_native = _make_candidate(
            category="vendor_managed_cache",
            source="Homebrew",
            app_running=None,
            age_days=None,
            native_cleanup_available=True,
            native_cleanup_id="nonexistent_recipe_id",
        )
        valid_score, _ = score_confidence(valid_native)
        unval_score, unval_reasons = score_confidence(unvalidated_native)
        _assert_unit_score(unval_score, unval_reasons)
        assert valid_score > unval_score
        assert any("without a validated recipe" in r.lower() for r in unval_reasons)

    def test_lower_confidence_capped_below_actionable_for_uncertain_candidates(self):
        unknown_owner_cache = _make_candidate(
            id="unknown-cache",
            category="cache",
            source=None,
            reconstructible=True,
            app_running=False,
            age_days=90,
        )
        unverified_dmg = _make_candidate(
            id="guess-dmg",
            target="/Users/u/Downloads/Slack.dmg",
            target_type="file",
            category="installer",
            safety_tier="B",
            source=None,
            installed_app=None,
            app_running=None,
            reconstructible=True,
            age_days=90,
            recommended_action="review",
        )
        unknown_cat = _make_candidate(
            id="unknown-cat",
            category="unknown",
            safety_tier="C",
            source="Something",
            reconstructible=True,
            app_running=False,
            age_days=120,
            recommended_action="review",
        )

        c_cache, r_cache = score_confidence(unknown_owner_cache)
        c_dmg, r_dmg = score_confidence(unverified_dmg)
        c_unk, r_unk = score_confidence(unknown_cat)

        for sc, rs in ((c_cache, r_cache), (c_dmg, r_dmg), (c_unk, r_unk)):
            _assert_unit_score(sc, rs)
            assert sc < DEFAULT_POLICY.actionable_min_confidence

        assert c_cache <= 0.70
        assert c_dmg <= 0.65
        assert c_unk <= 0.35

        # Custom stricter actionable_min_confidence also tightens unknown-owner cache cap
        custom_policy = PolicyConfig(actionable_min_confidence=0.60)
        c_cache_custom, _ = score_confidence(unknown_owner_cache, policy=custom_policy)
        assert c_cache_custom <= 0.55

    def test_custom_policy_trash_strong_days_honored(self):
        trash_45d = _make_candidate(
            id="trash-45d",
            target="/Users/u/.Trash/old-export.zip",
            target_type="file",
            category="trash",
            safety_tier="B",
            source=None,
            age_days=45,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            reversible=False,
            recommended_action="review",
        )
        trash_60d = _make_candidate(
            id="trash-60d",
            target="/Users/u/.Trash/older-export.zip",
            target_type="file",
            category="trash",
            safety_tier="B",
            source=None,
            age_days=60,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            reversible=False,
            recommended_action="review",
        )

        default_45, default_reasons = score_confidence(trash_45d, policy=DEFAULT_POLICY)
        custom_policy = PolicyConfig(trash_strong_days=60)
        custom_45, custom_reasons = score_confidence(trash_45d, policy=custom_policy)
        custom_60, custom_60_reasons = score_confidence(trash_60d, policy=custom_policy)

        _assert_unit_score(default_45, default_reasons)
        _assert_unit_score(custom_45, custom_reasons)
        _assert_unit_score(custom_60, custom_60_reasons)

        assert default_45 > custom_45
        assert custom_60 == pytest.approx(default_45)
        assert custom_60 > custom_45
        assert any("45d >= 30d" in r for r in default_reasons)
        assert not any("stale data" in r.lower() for r in custom_reasons)
        assert any("60d >= 60d" in r for r in custom_60_reasons)


class TestScoreRisk:
    @pytest.mark.parametrize(
        "recipe_id,kwargs,expected_risk",
        [
            (
                "homebrew_cleanup",
                {"category": "vendor_managed_cache", "reconstructible": True, "app_running": None},
                0.15,
            ),
            (
                "docker_build_cache",
                {"category": "vendor_managed_cache", "reconstructible": True, "app_running": None},
                0.20,
            ),
            (
                "docker_unused_images_containers",
                {"category": "vendor_managed_cache", "reconstructible": True, "app_running": None},
                0.50,
            ),
            (
                "docker_volumes",
                {
                    "category": "app_support",
                    "safety_tier": "C",
                    "reconstructible": False,
                    "persistent_state": True,
                    "protected": True,
                    "app_running": None,
                },
                0.95,
            ),
        ],
    )
    def test_uses_validated_recipe_base_risk(self, recipe_id, kwargs, expected_risk):
        cand = _make_candidate(native_cleanup_id=recipe_id, **kwargs)
        risk, reasons = score_risk(cand)
        _assert_unit_score(risk, reasons)
        assert risk == pytest.approx(expected_risk)
        assert any(recipe_id in r for r in reasons)

    def test_safety_floors_enforced(self):
        protected_cand = _make_candidate(category="cache", protected=True, safety_tier="A")
        tier_d_cand = _make_candidate(category="cache", protected=False, safety_tier="D")
        personal_cand = _make_candidate(
            category="personal_file",
            protected=True,
            safety_tier="D",
            reconstructible=True,
            user_generated=False,
            persistent_state=False,
        )
        persistent_cand = _make_candidate(category="cache", persistent_state=True)
        user_gen_cand = _make_candidate(category="cache", user_generated=True)
        trash_cand = _make_candidate(
            category="trash",
            safety_tier="B",
            reconstructible=True,
            reversible=False,
            recommended_action="review",
        )
        review_installer = _make_candidate(
            category="installer",
            safety_tier="B",
            reconstructible=True,
            reversible=True,
            recommended_action="review",
        )

        r_prot, rs_prot = score_risk(protected_cand)
        r_tierd, rs_tierd = score_risk(tier_d_cand)
        r_pers_file, rs_pers_file = score_risk(personal_cand)
        r_persist, rs_persist = score_risk(persistent_cand)
        r_ugen, rs_ugen = score_risk(user_gen_cand)
        r_trash, rs_trash = score_risk(trash_cand)
        r_inst, rs_inst = score_risk(review_installer)

        for sc, rs in (
            (r_prot, rs_prot),
            (r_tierd, rs_tierd),
            (r_pers_file, rs_pers_file),
            (r_persist, rs_persist),
            (r_ugen, rs_ugen),
            (r_trash, rs_trash),
            (r_inst, rs_inst),
        ):
            _assert_unit_score(sc, rs)

        assert r_prot >= 0.90
        assert r_tierd >= 0.90
        assert r_pers_file >= 0.95
        assert r_persist >= 0.70
        assert r_ugen >= 0.85
        assert r_trash >= 0.30
        assert r_inst >= 0.35

    def test_running_app_bumps_cache_risk_without_bumping_verified_dmg(self):
        closed_cache = _make_candidate(category="cache", app_running=False, reconstructible=True)
        running_cache = _make_candidate(category="cache", app_running=True, reconstructible=True)
        r_closed, _ = score_risk(closed_cache)
        r_running, reasons_running = score_risk(running_cache)
        _assert_unit_score(r_running, reasons_running)
        assert r_running == pytest.approx(r_closed + 0.35)

        dmg_closed = _make_candidate(
            target="/Users/u/Downloads/Slack.dmg",
            target_type="file",
            category="installer",
            safety_tier="B",
            source="Slack",
            installed_app=True,
            app_running=False,
            reconstructible=True,
            native_cleanup_id="macos_downloads_installers",
            recommended_action="move_to_trash",
        )
        dmg_running = _make_candidate(
            target="/Users/u/Downloads/Slack.dmg",
            target_type="file",
            category="installer",
            safety_tier="B",
            source="Slack",
            installed_app=True,
            app_running=True,
            reconstructible=True,
            native_cleanup_id="macos_downloads_installers",
            recommended_action="move_to_trash",
        )
        r_dmg_closed, _ = score_risk(dmg_closed)
        r_dmg_running, reasons_dmg_running = score_risk(dmg_running)
        _assert_unit_score(r_dmg_running, reasons_dmg_running)
        assert r_dmg_running == pytest.approx(r_dmg_closed)
        assert r_dmg_running == pytest.approx(0.15)


class TestScoreBenefit:
    def test_same_reclaim_scores_higher_under_high_disk_pressure_than_spacious_disk(self):
        cand = _make_candidate(size_bytes=5 * GIB, estimated_reclaim_bytes=5 * GIB)
        tight_disk = {"total_gb": 128.0, "free_gb": 10.0, "used_percent": 92.0}
        spacious_disk = {"total_gb": 4000.0, "free_gb": 3200.0, "used_percent": 20.0}

        tight_score, tight_reasons = score_benefit(cand, disk_context=tight_disk)
        spacious_score, spacious_reasons = score_benefit(cand, disk_context=spacious_disk)

        _assert_unit_score(tight_score, tight_reasons)
        _assert_unit_score(spacious_score, spacious_reasons)
        assert tight_score > spacious_score
        assert any("high disk pressure" in r.lower() for r in tight_reasons)
        assert any("healthy disk headroom" in r.lower() for r in spacious_reasons)

    def test_zero_bytes_returns_zero_except_actionable_or_heavy_startup_items(self):
        zero_storage = _make_candidate(size_bytes=0, estimated_reclaim_bytes=0)
        b_zero, r_zero = score_benefit(zero_storage)
        _assert_unit_score(b_zero, r_zero)
        assert b_zero == 0.0

        orphaned_startup = _make_candidate(
            target="/Users/u/Library/LaunchAgents/com.gone.helper.plist",
            target_type="startup_item",
            category="startup_item",
            safety_tier="B",
            size_bytes=0,
            estimated_reclaim_bytes=0,
            installed_app=False,
            app_running=False,
            recommended_action="disable_startup",
        )
        heavy_startup = _make_candidate(
            target="/Users/u/Library/LaunchAgents/com.heavy.helper.plist",
            target_type="startup_item",
            category="startup_item",
            safety_tier="B",
            size_bytes=0,
            estimated_reclaim_bytes=0,
            installed_app=True,
            app_running=True,
            recommended_action="review",
        )
        idle_startup = _make_candidate(
            target="/Users/u/Library/LaunchAgents/com.idle.helper.plist",
            target_type="startup_item",
            category="startup_item",
            safety_tier="B",
            size_bytes=0,
            estimated_reclaim_bytes=0,
            installed_app=True,
            app_running=False,
            recommended_action=None,
        )

        b_orphan, r_orphan = score_benefit(orphaned_startup)
        b_heavy, r_heavy = score_benefit(heavy_startup)
        b_idle, r_idle = score_benefit(idle_startup)
        _assert_unit_score(b_orphan, r_orphan)
        _assert_unit_score(b_heavy, r_heavy)
        _assert_unit_score(b_idle, r_idle)

        assert b_orphan == pytest.approx(0.35)
        assert b_heavy == pytest.approx(0.35)
        assert b_idle == 0.0

    def test_extreme_byte_values_never_overflow_unit_interval(self):
        huge = _make_candidate(size_bytes=10 ** 18, estimated_reclaim_bytes=10 ** 18)
        b_huge, r_huge = score_benefit(
            huge,
            disk_context={"total_gb": 128.0, "free_gb": 1.0, "used_percent": 99.5},
        )
        _assert_unit_score(b_huge, r_huge)
        assert b_huge == 1.0


class TestScoreActionability:
    def test_exact_formula_with_custom_policy_weights(self):
        policy = PolicyConfig(
            w_confidence=0.40,
            w_benefit=0.25,
            w_reversibility=0.15,
            w_native_support=0.20,
            w_risk_penalty=0.60,
        )
        score, reasons = score_actionability(
            confidence=0.90,
            benefit=0.80,
            risk=0.20,
            reversible=True,
            native_cleanup_available=False,
            policy=policy,
        )
        _assert_unit_score(score, reasons)
        # 0.90*0.40 + 0.80*0.25 + 1.0*0.15 + 0.0*0.20 - 0.20*0.60 = 0.36 + 0.20 + 0.15 - 0.12 = 0.59
        assert score == pytest.approx(0.59)

        # Native support enabled, non-reversible, upper/lower clamping
        score_high, _ = score_actionability(
            confidence=1.0,
            benefit=1.0,
            risk=0.0,
            reversible=True,
            native_cleanup_available=True,
            policy=PolicyConfig(
                w_confidence=0.60,
                w_benefit=0.60,
                w_reversibility=0.20,
                w_native_support=0.20,
                w_risk_penalty=0.10,
            ),
        )
        assert score_high == 1.0

        score_low, _ = score_actionability(
            confidence=0.10,
            benefit=0.10,
            risk=0.95,
            reversible=False,
            native_cleanup_available=False,
            policy=policy,
        )
        assert score_low == 0.0

    @pytest.mark.parametrize(
        "bad_val",
        [float("nan"), float("inf"), float("-inf"), True, False],
    )
    def test_fails_closed_to_zero_on_non_finite_or_bool_inputs(self, bad_val):
        for kwargs in (
            {"confidence": bad_val, "benefit": 0.8, "risk": 0.1},
            {"confidence": 0.9, "benefit": bad_val, "risk": 0.1},
            {"confidence": 0.9, "benefit": 0.8, "risk": bad_val},
        ):
            score, reasons = score_actionability(
                reversible=True,
                native_cleanup_available=True,
                **kwargs,
            )
            assert score == 0.0
            assert reasons
            assert any("failed closed" in r.lower() for r in reasons)

    def test_clamp_score_nan_and_non_numeric_regression(self):
        assert _clamp_score(float("nan")) == 0.0
        assert _clamp_score(float("-inf")) == 0.0
        assert _clamp_score(float("inf")) == 1.0
        assert _clamp_score(True) == 0.0
        assert _clamp_score(False) == 0.0
        assert _clamp_score(-0.5) == 0.0
        assert _clamp_score(1.5) == 1.0


# ===========================================================================
# 3. Disposition Calibration
# ===========================================================================


class TestDispositionActionable:
    def test_actionable_scenarios(self):
        scenarios = {
            "homebrew_4_8gb": _make_candidate(
                id="brew-stale",
                target="/Users/u/Library/Caches/Homebrew",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="A",
                source="Homebrew",
                size_bytes=int(5.2 * GIB),
                estimated_reclaim_bytes=int(4.8 * GIB),
                age_days=None,
                installed_app=None,
                app_running=None,
                reconstructible=True,
                native_cleanup_available=True,
                native_cleanup_id="homebrew_cleanup",
                reversible=False,
                recommended_action="native_cleanup",
            ),
            "orphaned_discord_cache_2_1gb": _make_candidate(
                id="orphan-discord",
                target="/Users/u/Library/Caches/com.hnc.Discord",
                target_type="directory",
                category="orphaned_cache",
                safety_tier="A",
                source=None,
                size_bytes=int(2.1 * GIB),
                estimated_reclaim_bytes=int(2.1 * GIB),
                age_days=None,
                installed_app=False,
                app_running=False,
                startup_enabled=False,
                reconstructible=True,
                reversible=True,
                recommended_action="clear_cache",
            ),
            "closed_app_known_cache_1gb": _make_candidate(
                id="closed-slack-cache",
                target="/Users/u/Library/Caches/com.tinyspeck.slackmacgap",
                target_type="directory",
                category="cache",
                safety_tier="A",
                source="Slack",
                size_bytes=1 * GIB,
                estimated_reclaim_bytes=1 * GIB,
                installed_app=True,
                app_running=False,
                reconstructible=True,
                reversible=True,
                recommended_action="clear_cache",
            ),
            "old_verified_dmg_even_when_app_open": _make_candidate(
                id="verified-slack-dmg",
                target="/Users/u/Downloads/Slack-4.40.dmg",
                target_type="file",
                category="installer",
                safety_tier="B",
                source="Slack",
                size_bytes=220 * MIB,
                estimated_reclaim_bytes=220 * MIB,
                age_days=60,
                installed_app=True,
                app_running=True,
                reconstructible=True,
                reversible=True,
                recommended_action="move_to_trash",
            ),
            "docker_build_cache_3gb": _make_candidate(
                id="docker-build",
                target="docker://build_cache",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="A",
                source="Docker",
                size_bytes=3 * GIB,
                estimated_reclaim_bytes=3 * GIB,
                age_days=None,
                installed_app=None,
                app_running=None,
                reconstructible=True,
                native_cleanup_available=True,
                native_cleanup_id="docker_build_cache",
                reversible=False,
                recommended_action="native_cleanup",
            ),
            "npm_large_cache_1_5gb": _make_candidate(
                id="npm-cache",
                target="/Users/u/.npm",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="A",
                source="npm",
                size_bytes=int(1.5 * GIB),
                estimated_reclaim_bytes=int(1.5 * GIB),
                age_days=None,
                installed_app=None,
                app_running=None,
                reconstructible=True,
                native_cleanup_available=True,
                native_cleanup_id="npm_cache_verify",
                reversible=False,
                recommended_action="native_cleanup",
            ),
        }

        for name, cand in scenarios.items():
            scored = score_candidate(cand)
            assert scored.disposition == "actionable", (
                f"{name}: expected actionable, got {scored.disposition} "
                f"(conf={scored.confidence}, risk={scored.risk}, ben={scored.benefit})"
            )
            assert scored.confidence >= DEFAULT_POLICY.actionable_min_confidence
            assert scored.risk <= DEFAULT_POLICY.actionable_max_risk


class TestDispositionReview:
    def test_large_unused_app_xcode_18gb_11_months(self):
        xcode = _make_candidate(
            id="app-xcode",
            target="/Applications/Xcode.app",
            target_type="app",
            category="installed_app",
            safety_tier="B",
            source="Xcode",
            size_bytes=18 * GIB,
            estimated_reclaim_bytes=18 * GIB,
            age_days=None,
            last_used_days=330,
            installed_app=True,
            app_running=False,
            startup_enabled=False,
            reconstructible=False,
            persistent_state=True,
            reversible=False,
            recommended_action="review",
        )
        scored = score_candidate(xcode)
        assert scored.disposition == "review"
        assert scored.risk >= 0.70

    @pytest.mark.parametrize(
        "target",
        [
            "/Users/u/Library/Application Support/MobileSync/Backup/00008110-001",
            "/private/var/folders/ab/cd/T/pytest-home/Library/Application Support/MobileSync/Backup/00008110-001",
        ],
    )
    def test_local_iphone_device_backup_review_retains_tier_d_protection(self, target):
        backup = _make_candidate(
            id="iphone-backup",
            target=target,
            target_type="directory",
            category="device_backup",
            safety_tier="D",
            source="00008110-001",
            size_bytes=31 * GIB,
            estimated_reclaim_bytes=31 * GIB,
            age_days=120,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=True,
            native_cleanup_available=False,
            native_cleanup_id="macos_device_backups",
            reversible=False,
            recommended_action="open_native_management",
            blockers=[
                "Device backups are protected and cannot be cleaned automatically; use Finder or System Settings.",
                "Path is inside protected home directory: Library/Application Support/MobileSync/Backup",
            ],
        )
        scored = score_candidate(backup)
        assert scored.disposition == "review"
        assert scored.protected is True
        assert scored.safety_tier == "D"
        assert scored.risk >= 0.90
        assert scored.recommended_action == "open_native_management"

    def test_valid_device_backup_with_ellipsis_in_blocker_stays_review(self):
        backup = _make_candidate(
            id="iphone-backup-ellipsis",
            target="/Users/u/Library/Application Support/MobileSync/Backup/00008110-002",
            target_type="directory",
            category="device_backup",
            safety_tier="D",
            source="00008110-002",
            size_bytes=31 * GIB,
            estimated_reclaim_bytes=31 * GIB,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=True,
            reversible=False,
            recommended_action="open_native_management",
            blockers=["Protected backup; open Finder or System Settings..."],
        )
        scored = score_candidate(backup)
        assert scored.disposition == "review"
        assert scored.protected is True
        assert scored.safety_tier == "D"

    def test_review_other_scenarios(self):
        scenarios = {
            "orphaned_app_support": _make_candidate(
                id="orphan-appsup",
                target="/Users/u/Library/Application Support/com.oldvendor.App",
                target_type="directory",
                category="app_support",
                safety_tier="C",
                source=None,
                size_bytes=900 * MIB,
                estimated_reclaim_bytes=900 * MIB,
                installed_app=False,
                app_running=False,
                startup_enabled=False,
                reconstructible=False,
                persistent_state=True,
                reversible=False,
                recommended_action="review",
            ),
            "filename_only_guessed_dmg": _make_candidate(
                id="guess-dmg",
                target="/Users/u/Downloads/Slack.dmg",
                target_type="file",
                category="installer",
                safety_tier="B",
                source=None,
                size_bytes=180 * MIB,
                estimated_reclaim_bytes=180 * MIB,
                age_days=90,
                installed_app=None,
                app_running=None,
                reconstructible=True,
                reversible=True,
                recommended_action="review",
            ),
            "old_large_iso": _make_candidate(
                id="old-iso",
                target="/Users/u/Downloads/ubuntu-24.04.iso",
                target_type="file",
                category="installer",
                safety_tier="B",
                source=None,
                size_bytes=4 * GIB,
                estimated_reclaim_bytes=4 * GIB,
                age_days=120,
                installed_app=None,
                app_running=None,
                reconstructible=None,
                user_generated=None,
                reversible=True,
                recommended_action="review",
            ),
            "docker_unused_images": _make_candidate(
                id="docker-images",
                target="docker://images",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="Docker",
                size_bytes=6 * GIB,
                estimated_reclaim_bytes=4 * GIB,
                age_days=None,
                installed_app=None,
                app_running=None,
                reconstructible=True,
                native_cleanup_available=False,
                native_cleanup_id="docker_unused_images_containers",
                reversible=False,
                recommended_action="review",
            ),
            "docker_stopped_containers": _make_candidate(
                id="docker-containers",
                target="docker://containers",
                target_type="vendor_resource",
                category="vendor_managed_cache",
                safety_tier="B",
                source="Docker",
                size_bytes=1 * GIB,
                estimated_reclaim_bytes=500 * MIB,
                age_days=None,
                installed_app=None,
                app_running=None,
                reconstructible=False,
                native_cleanup_available=False,
                native_cleanup_id="docker_unused_images_containers",
                reversible=False,
                recommended_action="review",
            ),
            "old_trash_45d": _make_candidate(
                id="old-trash",
                target="/Users/u/.Trash/old-archive.tar.gz",
                target_type="file",
                category="trash",
                safety_tier="B",
                source=None,
                size_bytes=800 * MIB,
                estimated_reclaim_bytes=800 * MIB,
                age_days=45,
                installed_app=None,
                app_running=None,
                reconstructible=False,
                reversible=False,
                recommended_action="review",
            ),
            "heavy_active_startup_rarely_used_app": _make_candidate(
                id="heavy-startup",
                target="/Users/u/Library/LaunchAgents/com.rare.sync.plist",
                target_type="startup_item",
                category="startup_item",
                safety_tier="B",
                source="RareSync",
                size_bytes=0,
                estimated_reclaim_bytes=0,
                age_days=None,
                last_used_days=200,
                installed_app=True,
                app_running=True,
                startup_enabled=True,
                reconstructible=False,
                reversible=True,
                recommended_action="disable_startup",
            ),
        }

        for name, cand in scenarios.items():
            scored = score_candidate(cand)
            assert scored.disposition == "review", (
                f"{name}: expected review, got {scored.disposition} "
                f"(conf={scored.confidence}, risk={scored.risk}, ben={scored.benefit})"
            )


class TestDispositionInformational:
    def test_recent_personal_video_24gb_is_informational(self):
        video = _make_candidate(
            id="recent-video",
            target="/Users/u/Movies/raw-4k-shoot.mov",
            target_type="file",
            category="personal_file",
            safety_tier="D",
            source=None,
            size_bytes=24 * GIB,
            estimated_reclaim_bytes=24 * GIB,
            age_days=1,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=False,
            reversible=False,
            recommended_action=None,
        )
        scored = score_candidate(video)
        assert scored.disposition == "informational"
        assert scored.risk >= 0.95

    def test_recent_trash_under_7_days_is_informational(self):
        recent_trash = _make_candidate(
            id="recent-trash",
            target="/Users/u/.Trash/notes.pdf",
            target_type="file",
            category="trash",
            safety_tier="B",
            source=None,
            size_bytes=120 * MIB,
            estimated_reclaim_bytes=120 * MIB,
            age_days=3,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            reversible=False,
            protected=False,
            recommended_action=None,
        )
        scored = score_candidate(recent_trash)
        assert scored.disposition == "informational"

    def test_tiny_cache_below_50mb_is_informational(self):
        tiny_cache = _make_candidate(
            id="tiny-cache",
            target="/Users/u/Library/Caches/com.tinyspeck.slackmacgap",
            category="cache",
            safety_tier="A",
            source="Slack",
            size_bytes=12 * MIB,
            estimated_reclaim_bytes=12 * MIB,
            installed_app=True,
            app_running=False,
            reconstructible=True,
            reversible=True,
            recommended_action="clear_cache",
        )
        scored = score_candidate(tiny_cache)
        assert scored.disposition == "informational"


class TestDispositionBlocked:
    def test_running_app_cache_blocked(self):
        chrome_cache = _make_candidate(
            id="running-chrome",
            target="/Users/u/Library/Caches/com.google.Chrome",
            category="cache",
            safety_tier="A",
            source="Google Chrome",
            size_bytes=2 * GIB,
            estimated_reclaim_bytes=2 * GIB,
            installed_app=True,
            app_running=True,
            reconstructible=True,
            reversible=True,
            recommended_action="clear_cache",
            blockers=["Close Google Chrome before cleaning this cache."],
        )
        scored = score_candidate(chrome_cache)
        assert scored.disposition == "blocked"
        assert scored.risk >= 0.45

    def test_protected_paths_documents_system_and_symlink_into_protected_dir(self, tmp_path):
        home = _make_tmp_home(tmp_path)
        doc_file = home / "Documents" / "taxes.pdf"
        doc_file.write_bytes(b"secret")

        # Symlink inside ~/Library/Caches pointing into ~/Documents
        symlink_cache = home / "Library" / "Caches" / "com.sneaky.cache"
        os.symlink(str(home / "Documents"), str(symlink_cache))

        ownership_index = build_ownership_index({}, now=FIXED_NOW)

        cand_docs = classify_large_file(
            {"name": "taxes.pdf", "path": str(doc_file), "size_bytes": 2 * GIB, "age_days": 200},
            ownership_index,
            home_dir=str(home),
            now=FIXED_NOW,
        )
        cand_sys = classify_cache(
            {"name": "SystemCache", "path": "/System/Library/Caches/com.apple.boot", "size_bytes": 1 * GIB},
            ownership_index,
            home_dir=str(home),
            now=FIXED_NOW,
        )
        cand_sym = classify_cache(
            {"name": "com.sneaky.cache", "path": str(symlink_cache), "size_bytes": 1 * GIB},
            ownership_index,
            home_dir=str(home),
            now=FIXED_NOW,
        )

        for label, cand in (("docs", cand_docs), ("system", cand_sys), ("symlink", cand_sym)):
            assert cand is not None
            scored = score_candidate(cand)
            assert scored.disposition == "blocked", f"{label} must be blocked"
            assert scored.protected is True
            assert scored.safety_tier == "D"
            assert scored.risk >= 0.90

    def test_docker_volumes_blocked(self):
        volumes = _make_candidate(
            id="vendor-docker-volumes",
            target="docker://volumes",
            target_type="vendor_resource",
            category="app_support",
            safety_tier="C",
            source="Docker",
            size_bytes=12 * GIB,
            estimated_reclaim_bytes=8 * GIB,
            age_days=None,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            persistent_state=True,
            protected=True,
            native_cleanup_available=False,
            native_cleanup_id="docker_volumes",
            reversible=False,
            recommended_action="review",
            blockers=[
                "Docker volumes store persistent application/database state; "
                "never auto-clean or pass --volumes."
            ],
        )
        scored = score_candidate(volumes)
        assert scored.disposition == "blocked"
        assert scored.risk >= 0.90

    def test_admin_required_launch_daemon_blocked(self):
        daemon = classify_startup_item(
            {
                "label": "com.vendor.orphaned.daemon",
                "plist_path": "/Library/LaunchDaemons/com.vendor.orphaned.daemon.plist",
                "executable": "/Library/Application Support/GoneVendor/daemon",
                "binary_exists": False,
                "disabled": False,
                "type": "system_daemon",
            },
            ownership_index={},
        )
        assert daemon is not None
        scored = score_candidate(daemon)
        assert scored.disposition == "blocked"
        assert any("administrator" in b.lower() for b in scored.blockers)

    @pytest.mark.parametrize(
        "case_name,target,blockers",
        [
            (
                "traversal_dotdot",
                "/Users/u/Library/Application Support/MobileSync/Backup/../../Documents",
                ["Path contains parent directory traversal ('..')"],
            ),
            (
                "system_prefix",
                "/System/Library/Application Support/MobileSync/Backup/00008110-001",
                ["Device backups are protected."],
            ),
            (
                "private_etc_prefix",
                "/private/etc/Library/Application Support/MobileSync/Backup/00008110-001",
                ["Device backups are protected."],
            ),
            (
                "relative_path",
                "Users/u/Library/Application Support/MobileSync/Backup/00008110-001",
                ["Device backups are protected."],
            ),
            (
                "documents_blocker",
                "/Users/u/Library/Application Support/MobileSync/Backup/00008110-001",
                ["Path is inside protected home directory: Documents"],
            ),
            (
                "kdbx_blocker",
                "/Users/u/Library/Application Support/MobileSync/Backup/00008110-001",
                ["Path matches protected password database extension (.kdbx)"],
            ),
            (
                "protected_system_prefix_blocker",
                "/Users/u/Library/Application Support/MobileSync/Backup/00008110-001",
                ["Path is inside protected system prefix: /System"],
            ),
        ],
    )
    def test_unsafe_device_backup_variants_never_bypass_blocked(
        self, case_name, target, blockers
    ):
        unsafe_backup = _make_candidate(
            id=f"unsafe-backup-{case_name}",
            target=target,
            target_type="directory",
            category="device_backup",
            safety_tier="D",
            source="00008110-001",
            size_bytes=31 * GIB,
            estimated_reclaim_bytes=31 * GIB,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=True,
            reversible=False,
            recommended_action="open_native_management",
            blockers=list(blockers),
        )
        scored = score_candidate(unsafe_backup)
        assert scored.disposition == "blocked", f"{case_name} must be blocked, got {scored.disposition}"

        disp, _ = determine_disposition(scored)
        assert disp == "blocked"


# ===========================================================================
# 4. Orchestration, Invariants, Ranking & End-to-End Integration
# ===========================================================================


class TestOrchestrationAndInvariants:
    def test_score_candidate_is_non_mutating_and_appends_score_explanations(self):
        original = _make_candidate(
            id="immutable-check",
            evidence=["Initial classification evidence."],
            blockers=[],
        )
        before = copy.deepcopy(original.to_dict())

        scored = score_candidate(
            original,
            disk_context={"total_gb": 512.0, "free_gb": 40.0, "used_percent": 92.0},
        )

        # Input candidate and its lists are completely untouched
        assert scored is not original
        assert original.to_dict() == before
        assert original.confidence is None
        assert original.risk is None
        assert original.benefit is None
        assert original.actionability is None
        assert original.disposition is None
        assert original.evidence == ["Initial classification evidence."]

        # Scored clone has populated scores, disposition, and explanations
        assert scored.confidence is not None
        assert scored.risk is not None
        assert scored.benefit is not None
        assert scored.actionability is not None
        assert scored.disposition == "actionable"
        assert scored.evidence[0] == "Initial classification evidence."
        joined = "\n".join(scored.evidence)
        assert "Score summary:" in joined
        assert "Confidence factors:" in joined
        assert "Risk factors:" in joined
        assert "Benefit factors:" in joined
        assert "Actionability factors:" in joined
        assert "Disposition rationale:" in joined

    def test_score_and_rank_candidates_partitioning_sorting_tiebreaking_and_cap(self):
        # 5 actionable items including an exact tie-break on (actionability, size, confidence) -> id
        act_big = _make_candidate(
            id="act-big",
            target="/Users/u/Library/Caches/Homebrew",
            target_type="vendor_resource",
            category="vendor_managed_cache",
            source="Homebrew",
            size_bytes=6 * GIB,
            estimated_reclaim_bytes=6 * GIB,
            app_running=None,
            reconstructible=True,
            native_cleanup_available=True,
            native_cleanup_id="homebrew_cleanup",
            reversible=False,
            recommended_action="native_cleanup",
        )
        act_tie_b = _make_candidate(
            id="act-tie-b",
            target="/Users/u/Library/Caches/com.app.beta",
            category="cache",
            source="Beta",
            size_bytes=1 * GIB,
            estimated_reclaim_bytes=1 * GIB,
            age_days=45,
        )
        act_tie_a = _make_candidate(
            id="act-tie-a",
            target="/Users/u/Library/Caches/com.app.alpha",
            category="cache",
            source="Alpha",
            size_bytes=1 * GIB,
            estimated_reclaim_bytes=1 * GIB,
            age_days=45,
        )
        act_small = _make_candidate(
            id="act-small",
            target="/Users/u/Library/Caches/com.app.small",
            category="cache",
            source="Small",
            size_bytes=100 * MIB,
            estimated_reclaim_bytes=100 * MIB,
            age_days=45,
        )
        act_mid = _make_candidate(
            id="act-mid",
            target="/Users/u/Library/Caches/com.app.mid",
            category="cache",
            source="Mid",
            size_bytes=500 * MIB,
            estimated_reclaim_bytes=500 * MIB,
            age_days=45,
        )

        # 5 review items (with tie-break on id)
        rev_huge = _make_candidate(
            id="rev-huge",
            target="/Applications/Xcode.app",
            target_type="app",
            category="installed_app",
            safety_tier="B",
            source="Xcode",
            size_bytes=18 * GIB,
            estimated_reclaim_bytes=18 * GIB,
            last_used_days=300,
            reconstructible=False,
            reversible=False,
            recommended_action="review",
        )
        rev_tie_b = _make_candidate(
            id="rev-tie-b",
            target="/Users/u/Downloads/b.iso",
            target_type="file",
            category="installer",
            safety_tier="B",
            source=None,
            size_bytes=2 * GIB,
            estimated_reclaim_bytes=2 * GIB,
            age_days=90,
            installed_app=None,
            app_running=None,
            recommended_action="review",
        )
        rev_tie_a = _make_candidate(
            id="rev-tie-a",
            target="/Users/u/Downloads/a.iso",
            target_type="file",
            category="installer",
            safety_tier="B",
            source=None,
            size_bytes=2 * GIB,
            estimated_reclaim_bytes=2 * GIB,
            age_days=90,
            installed_app=None,
            app_running=None,
            recommended_action="review",
        )
        rev_small_1 = _make_candidate(
            id="rev-small-1",
            target="/Users/u/.Trash/old1.zip",
            target_type="file",
            category="trash",
            safety_tier="B",
            source=None,
            size_bytes=300 * MIB,
            estimated_reclaim_bytes=300 * MIB,
            age_days=50,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            reversible=False,
            recommended_action="review",
        )
        rev_small_2 = _make_candidate(
            id="rev-small-2",
            target="/Users/u/.Trash/old2.zip",
            target_type="file",
            category="trash",
            safety_tier="B",
            source=None,
            size_bytes=200 * MIB,
            estimated_reclaim_bytes=200 * MIB,
            age_days=50,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            reversible=False,
            recommended_action="review",
        )

        # 2 informational items (tie-break by size then id)
        info_b = _make_candidate(
            id="info-b",
            target="/Users/u/Movies/b.mov",
            target_type="file",
            category="personal_file",
            safety_tier="D",
            source=None,
            size_bytes=10 * GIB,
            estimated_reclaim_bytes=10 * GIB,
            age_days=1,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=False,
            reversible=False,
            recommended_action=None,
        )
        info_a = _make_candidate(
            id="info-a",
            target="/Users/u/Movies/a.mov",
            target_type="file",
            category="personal_file",
            safety_tier="D",
            source=None,
            size_bytes=10 * GIB,
            estimated_reclaim_bytes=10 * GIB,
            age_days=1,
            installed_app=None,
            app_running=None,
            reconstructible=False,
            user_generated=True,
            persistent_state=True,
            protected=False,
            reversible=False,
            recommended_action=None,
        )

        # 2 blocked items (tie-break by size, risk, id)
        blk_b = _make_candidate(
            id="blk-b",
            target="/Users/u/Documents/b.pdf",
            target_type="file",
            category="personal_file",
            safety_tier="D",
            source=None,
            size_bytes=5 * GIB,
            estimated_reclaim_bytes=5 * GIB,
            protected=True,
            recommended_action=None,
            blockers=["Protected Documents"],
        )
        blk_a = _make_candidate(
            id="blk-a",
            target="/Users/u/Documents/a.pdf",
            target_type="file",
            category="personal_file",
            safety_tier="D",
            source=None,
            size_bytes=5 * GIB,
            estimated_reclaim_bytes=5 * GIB,
            protected=True,
            recommended_action=None,
            blockers=["Protected Documents"],
        )

        # Intentionally scrambled input order
        raw_candidates = [
            blk_b,
            rev_small_2,
            info_b,
            act_tie_b,
            rev_tie_b,
            act_small,
            rev_huge,
            blk_a,
            act_big,
            info_a,
            rev_tie_a,
            act_tie_a,
            rev_small_1,
            act_mid,
        ]
        snapshot = {"system": {"disk": {"total_gb": 512.0, "free_gb": 30.0, "used_percent": 94.1}}}

        result = score_and_rank_candidates(raw_candidates, snapshot=snapshot)

        assert set(result.keys()) == {
            "actionable",
            "review",
            "informational",
            "blocked",
            "top_recommendations",
            "all_scored",
            "disk_context",
        }
        assert result["disk_context"] == {"total_gb": 512.0, "free_gb": 30.0, "used_percent": 94.1}

        # Bucket counts & deterministic ordering + id tie-breaking
        assert [c.id for c in result["actionable"]] == [
            "act-big",
            "act-tie-a",
            "act-tie-b",
            "act-mid",
            "act-small",
        ]
        assert [c.id for c in result["review"]] == [
            "rev-huge",
            "rev-tie-a",
            "rev-tie-b",
            "rev-small-1",
            "rev-small-2",
        ]
        assert [c.id for c in result["informational"]] == ["info-a", "info-b"]
        assert [c.id for c in result["blocked"]] == ["blk-a", "blk-b"]

        # Default cap = 8, actionable prioritized before review
        top = result["top_recommendations"]
        assert len(top) == 8
        assert [c.id for c in top] == [
            "act-big",
            "act-tie-a",
            "act-tie-b",
            "act-mid",
            "act-small",
            "rev-huge",
            "rev-tie-a",
            "rev-tie-b",
        ]
        assert all(c.disposition in ("actionable", "review") for c in top)

        # all_scored preserves actionable -> review -> informational -> blocked order
        expected_all = (
            result["actionable"]
            + result["review"]
            + result["informational"]
            + result["blocked"]
        )
        assert [c.id for c in result["all_scored"]] == [c.id for c in expected_all]
        assert len(result["all_scored"]) == len(raw_candidates)

        # Custom top_recommendations_limit honored
        res_limit_3 = score_and_rank_candidates(
            raw_candidates,
            snapshot=snapshot,
            policy=PolicyConfig(top_recommendations_limit=3),
        )
        assert [c.id for c in res_limit_3["top_recommendations"]] == [
            "act-big",
            "act-tie-a",
            "act-tie-b",
        ]

        res_limit_0 = score_and_rank_candidates(
            raw_candidates,
            snapshot=snapshot,
            policy=PolicyConfig(top_recommendations_limit=0),
        )
        assert res_limit_0["top_recommendations"] == []

    def test_end_to_end_pipeline_integration(self, tmp_path, monkeypatch):
        home = _make_tmp_home(tmp_path)

        # 1. Create a realistic device backup directory under tmp_path home
        backup_dir = home / "Library" / "Application Support" / "MobileSync" / "Backup" / "00008110-001A"
        backup_dir.mkdir(parents=True)
        (backup_dir / "Manifest.db").write_bytes(b"backup-data")

        # 2. Create Homebrew & npm cache directories under tmp_path home
        brew_cache = home / "Library" / "Caches" / "Homebrew"
        brew_cache.mkdir(parents=True)
        (brew_cache / "old-pkg.tar.gz").write_bytes(b"brew")

        npm_cache = home / ".npm"
        npm_cache.mkdir(parents=True)
        (npm_cache / "_cacache").mkdir()
        (npm_cache / "_cacache" / "index").write_bytes(b"npm")

        # Keep filesystem lightweight while simulating multi-GB footprints
        monkeypatch.setattr(
            "cleaners.generic_macos.measure_directory_bytes",
            lambda _path: 31 * GIB,
        )
        monkeypatch.setattr(
            "cleaners.npm.measure_directory_bytes",
            lambda _path: int(1.5 * GIB),
        )

        # 3. Mocked strictly read-only probe runners for Homebrew, npm, Docker
        def fake_brew_probe(exe, args):
            assert exe == "brew"
            if tuple(args) == ("--cache",):
                return CommandOutput("brew", "/opt/homebrew/bin/brew", ("--cache",), 0, str(brew_cache) + "\n", "")
            if tuple(args) == ("cleanup", "--dry-run"):
                stdout = (
                    f"Would remove: {brew_cache}/downloads/old-formula.tar.gz (4.8GB)\n"
                    "==> This operation would free approximately 4.8GB of disk space.\n"
                )
                return CommandOutput("brew", "/opt/homebrew/bin/brew", ("cleanup", "--dry-run"), 0, stdout, "")
            raise AssertionError(f"Unexpected brew probe: {args}")

        def fake_npm_probe(exe, args):
            assert exe == "npm"
            assert tuple(args) == ("config", "get", "cache")
            return CommandOutput("npm", "/usr/local/bin/npm", ("config", "get", "cache"), 0, str(npm_cache) + "\n", "")

        def fake_docker_probe(exe, args):
            assert exe == "docker"
            assert tuple(args) == ("system", "df", "--format", "{{json .}}")
            rows = [
                {"Type": "Images", "TotalCount": "8", "Active": "2", "Size": "6GB", "Reclaimable": "4GB (66%)"},
                {"Type": "Containers", "TotalCount": "4", "Active": "1", "Size": "800MB", "Reclaimable": "500MB (62%)"},
                {"Type": "Local Volumes", "TotalCount": "3", "Active": "1", "Size": "10GB", "Reclaimable": "6GB (60%)"},
                {"Type": "Build Cache", "TotalCount": "25", "Active": "0", "Size": "3GB", "Reclaimable": "3GB (100%)"},
            ]
            stdout = "\n".join(json.dumps(r) for r in rows) + "\n"
            return CommandOutput("docker", "/usr/local/bin/docker", tuple(args), 0, stdout, "")

        # 4. Synthetic snapshot covering all four buckets
        snapshot = {
            "system": {
                "disk": {
                    "total_gb": 512.0,
                    "free_gb": 18.0,
                    "used_percent": 96.5,
                }
            },
            "applications": [
                {
                    "name": "Google Chrome",
                    "path": "/Applications/Google Chrome.app",
                    "bundle_id": "com.google.Chrome",
                    "last_used": "2026-12-11",
                    "type": "user_app",
                },
                {
                    "name": "Slack",
                    "path": "/Applications/Slack.app",
                    "bundle_id": "com.tinyspeck.slackmacgap",
                    "last_used": "2026-12-10",
                    "type": "user_app",
                },
                {
                    "name": "Xcode",
                    "path": "/Applications/Xcode.app",
                    "bundle_id": "com.apple.dt.Xcode",
                    "last_used": "2026-01-10",
                    "app_size_mb": 18432.0,
                    "data_size_mb": 512.0,
                    "type": "user_app",
                },
                {
                    "name": "RareSync",
                    "path": "/Applications/RareSync.app",
                    "bundle_id": "com.rare.sync",
                    "last_used": "2026-05-01",
                    "type": "user_app",
                },
            ],
            "grouped_apps": [
                {
                    "name": "Google Chrome",
                    "command": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "cpu": 12.0,
                    "mem": 8.0,
                    "type": "user_app",
                }
            ],
            "startup_entries": [
                {
                    "label": "com.rare.sync.agent",
                    "plist_path": str(home / "Library" / "LaunchAgents" / "com.rare.sync.agent.plist"),
                    "executable": "/Applications/RareSync.app/Contents/MacOS/RareSync",
                    "binary_exists": True,
                    "disabled": False,
                    "is_running": True,
                    "cpu": 9.5,
                    "mem": 3.5,
                    "type": "user_agent",
                },
                {
                    "label": "com.gone.admin.daemon",
                    "plist_path": "/Library/LaunchDaemons/com.gone.admin.daemon.plist",
                    "executable": "/Library/Application Support/Gone/daemon",
                    "binary_exists": False,
                    "disabled": False,
                    "type": "system_daemon",
                },
            ],
            "files": {
                "caches": [
                    {
                        "name": "com.google.Chrome",
                        "path": str(home / "Library" / "Caches" / "com.google.Chrome"),
                        "size_bytes": 2 * GIB,
                        "age_days": 10,
                    },
                    {
                        "name": "com.tinyspeck.slackmacgap",
                        "path": str(home / "Library" / "Caches" / "com.tinyspeck.slackmacgap"),
                        "size_bytes": 1 * GIB,
                        "age_days": 20,
                    },
                    {
                        "name": "com.hnc.Discord",
                        "path": str(home / "Library" / "Caches" / "com.hnc.Discord"),
                        "size_bytes": int(2.1 * GIB),
                        "age_days": 60,
                    },
                    {
                        "name": "com.tinyspeck.slackmacgap.ShipIt",
                        "path": str(home / "Library" / "Caches" / "com.tinyspeck.slackmacgap.ShipIt"),
                        "size_bytes": 10 * MIB,
                        "age_days": 5,
                    },
                ],
                "downloads": {
                    "installers": [
                        {
                            "name": "Slack-4.40.dmg",
                            "path": str(home / "Downloads" / "Slack-4.40.dmg"),
                            "size_bytes": 220 * MIB,
                            "age_days": 60,
                            "verified_bundle_id": "com.tinyspeck.slackmacgap",
                        },
                        {
                            "name": "GoogleChrome.dmg",
                            "path": str(home / "Downloads" / "GoogleChrome.dmg"),
                            "size_bytes": 250 * MIB,
                            "age_days": 90,
                        },
                    ],
                },
                "trash": [
                    {
                        "name": "yesterday.pdf",
                        "path": str(home / ".Trash" / "yesterday.pdf"),
                        "size_bytes": 80 * MIB,
                        "age_days": 2,
                    },
                    {
                        "name": "old-export.tar",
                        "path": str(home / ".Trash" / "old-export.tar"),
                        "size_bytes": 600 * MIB,
                        "age_days": 45,
                    },
                ],
                "large_files": [
                    {
                        "name": "raw-4k-video.mov",
                        "path": str(home / "Movies" / "raw-4k-video.mov"),
                        "size_bytes": 24 * GIB,
                        "age_days": 1,
                    },
                    {
                        "name": "important-docs.zip",
                        "path": str(home / "Documents" / "important-docs.zip"),
                        "size_bytes": 5 * GIB,
                        "age_days": 120,
                    },
                ],
            },
        }

        # Execute Stage B -> Stage C -> Stage D pipeline
        candidates = []
        candidates.extend(classify_snapshot(snapshot, home_dir=str(home), now=FIXED_NOW))
        candidates.extend(inspect_device_backups(home_dir=str(home), now=FIXED_NOW))
        candidates.extend(inspect_homebrew(home_dir=str(home), probe_runner=fake_brew_probe))
        candidates.extend(inspect_npm(home_dir=str(home), probe_runner=fake_npm_probe))
        candidates.extend(inspect_docker(probe_runner=fake_docker_probe))

        enriched = enrich_candidates_with_recipes(candidates)
        ranked = score_and_rank_candidates(enriched, snapshot=snapshot)

        by_target = {c.target: c for c in ranked["all_scored"]}

        # Verify every scored candidate has valid scores & explanations
        for cand in ranked["all_scored"]:
            assert cand.disposition in ("actionable", "review", "informational", "blocked")
            for field in (cand.confidence, cand.risk, cand.benefit, cand.actionability):
                assert field is not None and 0.0 <= field <= 1.0
            assert any(ev.startswith("Score summary:") for ev in cand.evidence)

        # Actionable bucket expectations
        assert by_target[str(brew_cache)].disposition == "actionable"
        assert by_target[str(npm_cache)].disposition == "actionable"
        assert by_target["docker://build_cache"].disposition == "actionable"
        assert by_target[str(home / "Library" / "Caches" / "com.hnc.Discord")].disposition == "actionable"
        assert by_target[str(home / "Library" / "Caches" / "com.tinyspeck.slackmacgap")].disposition == "actionable"
        assert by_target[str(home / "Downloads" / "Slack-4.40.dmg")].disposition == "actionable"

        # Review bucket expectations (including tmp_path device backup retaining Tier D protection)
        scored_backup = by_target[str(backup_dir)]
        assert scored_backup.disposition == "review"
        assert scored_backup.protected is True
        assert scored_backup.safety_tier == "D"
        assert scored_backup.recommended_action == "open_native_management"

        assert by_target["/Applications/Xcode.app"].disposition == "review"
        assert by_target[str(home / "Downloads" / "GoogleChrome.dmg")].disposition == "review"
        assert by_target["docker://images"].disposition == "review"
        assert by_target["docker://containers"].disposition == "review"
        assert by_target[str(home / ".Trash" / "old-export.tar")].disposition == "review"
        assert by_target[str(home / "Library" / "LaunchAgents" / "com.rare.sync.agent.plist")].disposition == "review"

        # Informational bucket expectations
        assert by_target[str(home / "Movies" / "raw-4k-video.mov")].disposition == "informational"
        assert by_target[str(home / ".Trash" / "yesterday.pdf")].disposition == "informational"
        assert by_target[str(home / "Library" / "Caches" / "com.tinyspeck.slackmacgap.ShipIt")].disposition == "informational"

        # Blocked bucket expectations
        assert by_target[str(home / "Library" / "Caches" / "com.google.Chrome")].disposition == "blocked"
        assert by_target[str(home / "Documents" / "important-docs.zip")].disposition == "blocked"
        assert by_target["docker://volumes"].disposition == "blocked"
        assert by_target["/Library/LaunchDaemons/com.gone.admin.daemon.plist"].disposition == "blocked"

        # Top recommendations cap & ordering
        assert len(ranked["top_recommendations"]) == DEFAULT_POLICY.top_recommendations_limit
        act_count = len(ranked["actionable"])
        assert all(c.disposition == "actionable" for c in ranked["top_recommendations"][:act_count])
        assert all(c.disposition == "review" for c in ranked["top_recommendations"][act_count:])
        assert len(ranked["all_scored"]) == len(enriched)
