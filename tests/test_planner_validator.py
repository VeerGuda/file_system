"""
tests/test_planner_validator.py

Strictly read-only unit tests for Actions/planner.py and Actions/validator.py.
Uses tmp_path and static fixtures only; never touches real user files or runs
mutating commands.
"""

import os
import stat
from types import SimpleNamespace
import pytest

from Actions.models import ActionResult, ProposedAction, ValidationResult
from Actions.planner import (
    format_dry_run_preview,
    plan_action_from_candidate,
    plan_actions,
    preview_action,
)
from Actions.validator import (
    ALLOWED_DEV_CACHE_HOME_SUBDIRS,
    EXECUTABLE_ACTION_TYPES,
    _check_startup_location,
    _is_virtual_vendor_target,
    validate_action,
)
from models.cleanup_candidate import CleanupCandidate
import fixtures as F

MB = 1024 ** 2
GB = 1024 ** 3


def _make_candidate(**overrides) -> CleanupCandidate:
    base = {
        "id": "cand-001",
        "target": "/Users/test/Downloads/OldApp.dmg",
        "target_type": "file",
        "category": "installer",
        "safety_tier": "A",
        "source": "OldApp",
        "size_bytes": 250 * MB,
        "estimated_reclaim_bytes": 250 * MB,
        "reconstructible": True,
        "user_generated": False,
        "persistent_state": False,
        "protected": False,
        "reversible": True,
        "recommended_action": "move_to_trash",
        "disposition": "actionable",
        "confidence": 0.92,
        "risk": 0.15,
        "benefit": 0.65,
        "actionability": 0.80,
        "evidence": ["Old installer in ~/Downloads."],
        "blockers": [],
    }
    base.update(overrides)
    return CleanupCandidate(**base)


def _make_action(**overrides) -> ProposedAction:
    base = {
        "id": "act-001",
        "action_type": "move_to_trash",
        "target": "/Users/test/Downloads/OldApp.dmg",
        "source_recommendation_id": "cand-001",
        "risk": "low",
        "reversible": True,
        "requires_admin": False,
        "description": "Move installer to Trash",
        "metadata": {},
    }
    base.update(overrides)
    return ProposedAction(**base)


# ===========================================================================
# Actions/planner.py
# ===========================================================================


class TestPlanActionFromCandidate:
    def test_converts_eligible_tier_a_file_with_scan_stat(self, tmp_path):
        dmg = tmp_path / "Downloads" / "OldApp.dmg"
        dmg.parent.mkdir(parents=True)
        dmg.write_bytes(b"installer-payload-12345")
        st = os.lstat(dmg)

        cand = _make_candidate(
            id="inst-1",
            target=str(dmg),
            safety_tier="A",
            risk=0.15,
            estimated_reclaim_bytes=200 * MB,
        )
        action = plan_action_from_candidate(cand, disk_context={"used_percent": 50.0, "free_gb": 120.0})

        assert isinstance(action, ProposedAction)
        assert action.id == "act-inst-1"
        assert action.action_type == "move_to_trash"
        assert action.target == str(dmg)
        assert action.source_recommendation_id == "inst-1"
        assert action.risk == "low"
        assert action.reversible is True
        assert action.requires_admin is False
        assert action.metadata["expected_mtime"] == pytest.approx(st.st_mtime)
        assert action.metadata["expected_size_bytes"] == st.st_size
        assert action.metadata["impact_type"] == "storage"
        assert action.metadata["planned_command"] is None
        assert action.metadata["category"] == "installer"
        assert action.metadata["safety_tier"] == "A"
        assert action.metadata["estimated_reclaim_bytes"] == 200 * MB

    def test_directory_captures_mtime_without_regular_file_size(self, tmp_path):
        cache_dir = tmp_path / "Library" / "Caches" / "com.removed.app"
        cache_dir.mkdir(parents=True)
        (cache_dir / "blob.bin").write_bytes(b"abc")
        st = os.lstat(cache_dir)

        cand = _make_candidate(
            id="cache-1",
            target=str(cache_dir),
            target_type="directory",
            category="orphaned_cache",
            safety_tier="B",
            recommended_action="clear_cache",
            risk=0.40,
        )
        action = plan_action_from_candidate(cand)
        assert action is not None
        assert action.risk == "medium"
        assert action.metadata["expected_mtime"] == pytest.approx(st.st_mtime)
        assert "expected_size_bytes" not in action.metadata

    def test_symlink_and_missing_target_omit_scan_stat(self, tmp_path):
        real_file = tmp_path / "Downloads" / "real.dmg"
        real_file.parent.mkdir(parents=True)
        real_file.write_bytes(b"payload")
        link_file = tmp_path / "Downloads" / "link.dmg"
        link_file.symlink_to(real_file)

        symlink_action = plan_action_from_candidate(_make_candidate(target=str(link_file)))
        assert symlink_action is not None
        assert "expected_mtime" not in symlink_action.metadata
        assert "expected_size_bytes" not in symlink_action.metadata

        missing_action = plan_action_from_candidate(
            _make_candidate(target=str(tmp_path / "Downloads" / "gone.dmg"))
        )
        assert missing_action is not None
        assert "expected_mtime" not in missing_action.metadata
        assert "expected_size_bytes" not in missing_action.metadata

    def test_native_cleanup_sets_display_only_planned_command(self):
        cand = _make_candidate(
            id="vendor-docker-build-cache",
            target="docker://build_cache",
            target_type="vendor_resource",
            category="vendor_managed_cache",
            safety_tier="A",
            source="Docker",
            native_cleanup_available=True,
            native_cleanup_id="docker_build_cache",
            reversible=False,
            recommended_action="native_cleanup",
        )
        action = plan_action_from_candidate(cand)
        assert action is not None
        assert action.action_type == "native_cleanup"
        assert action.metadata["native_cleanup_id"] == "docker_build_cache"
        assert action.metadata["planned_command"] == ["docker", "builder", "prune"]
        assert "expected_mtime" not in action.metadata
        assert "docker builder prune" in action.description

    @pytest.mark.parametrize(
        "category,target_type,disk_context,reclaim,expected_impact",
        [
            ("startup_item", "startup_item", {"used_percent": 95.0, "free_gb": 5.0}, 0, "performance"),
            ("installer", "file", {"used_percent": 85.0, "free_gb": 50.0}, 100 * MB, "performance_and_storage"),
            ("installer", "file", {"used_percent": 60.0, "free_gb": 19.9}, 100 * MB, "performance_and_storage"),
            ("installer", "file", {"used_percent": 92.0, "free_gb": 5.0}, 0, "storage"),
            ("installer", "file", {"used_percent": 60.0, "free_gb": 80.0}, 100 * MB, "storage"),
            ("installer", "file", None, 100 * MB, "storage"),
        ],
    )
    def test_impact_type_computation(
        self, category, target_type, disk_context, reclaim, expected_impact
    ):
        recommended = "disable_startup" if category == "startup_item" else "move_to_trash"
        cand = _make_candidate(
            category=category,
            target_type=target_type,
            recommended_action=recommended,
            estimated_reclaim_bytes=reclaim,
        )
        action = plan_action_from_candidate(cand, disk_context=disk_context)
        assert action is not None
        assert action.metadata["impact_type"] == expected_impact

    @pytest.mark.parametrize(
        "target,expected_admin",
        [
            ("/Library/LaunchDaemons/com.example.daemon.plist", True),
            ("/Library/LaunchAgents/com.example.agent.plist", True),
            ("/Users/test/Library/LaunchAgents/com.example.user.plist", False),
        ],
    )
    def test_requires_admin_for_startup_locations(self, target, expected_admin):
        cand = _make_candidate(
            id="startup-1",
            target=target,
            target_type="startup_item",
            category="startup_item",
            safety_tier="B",
            recommended_action="disable_startup",
            estimated_reclaim_bytes=0,
        )
        action = plan_action_from_candidate(cand)
        assert action is not None
        assert action.requires_admin is expected_admin

    @pytest.mark.parametrize("bad_disposition", ["review", "informational", "blocked"])
    def test_returns_none_for_non_actionable_dispositions(self, bad_disposition):
        cand = _make_candidate(disposition=bad_disposition)
        assert plan_action_from_candidate(cand) is None

    def test_returns_none_for_protected_candidate(self):
        cand = _make_candidate(protected=True)
        assert plan_action_from_candidate(cand) is None

    def test_returns_none_when_blockers_present(self):
        cand = _make_candidate(blockers=["Close Chromium before cleaning this cache."])
        assert plan_action_from_candidate(cand) is None

    @pytest.mark.parametrize("bad_tier", ["C", "D"])
    def test_returns_none_for_tier_c_or_d(self, bad_tier):
        cand = _make_candidate(safety_tier=bad_tier)
        assert plan_action_from_candidate(cand) is None

    @pytest.mark.parametrize(
        "non_exec_action",
        [None, "review", "open_native_management", "offload", "archive"],
    )
    def test_returns_none_for_non_executable_recommended_action(self, non_exec_action):
        cand = _make_candidate(recommended_action=non_exec_action)
        assert plan_action_from_candidate(cand) is None

    def test_returns_none_for_non_candidate_input(self):
        assert plan_action_from_candidate({"id": "not-a-candidate"}) is None  # type: ignore[arg-type]


def test_plan_actions_filters_ineligible_and_preserves_order(tmp_path):
    dmg1 = tmp_path / "Downloads" / "First.dmg"
    dmg2 = tmp_path / "Downloads" / "Second.dmg"
    dmg1.parent.mkdir(parents=True)
    dmg1.write_bytes(b"111")
    dmg2.write_bytes(b"222")

    candidates = [
        _make_candidate(id="first", target=str(dmg1)),
        _make_candidate(id="skip-review", disposition="review"),
        _make_candidate(id="skip-blocked", blockers=["Blocked"]),
        _make_candidate(id="skip-tier-c", safety_tier="C"),
        _make_candidate(id="second", target=str(dmg2)),
    ]
    planned = plan_actions(candidates)
    assert [a.id for a in planned] == ["act-first", "act-second"]


class TestFormatDryRunPreview:
    def test_move_to_trash_preview(self, tmp_path):
        action = _make_action(
            action_type="move_to_trash",
            target=str(tmp_path / "Downloads" / "OldApp.dmg"),
            metadata={"estimated_reclaim_bytes": 500 * MB, "impact_type": "storage"},
        )
        text = format_dry_run_preview(action, ValidationResult(valid=True), home_dir=str(tmp_path))
        assert "WOULD MOVE" in text
        assert "~/.Trash/OldApp.dmg" in text
        assert f"Destination: {tmp_path / '.Trash' / 'OldApp.dmg'}" in text
        assert "DRY-RUN ONLY" in text

    def test_clear_cache_preview(self, tmp_path):
        target = str(tmp_path / "Library" / "Caches" / "com.example.old")
        action = _make_action(
            action_type="clear_cache",
            target=target,
            metadata={"estimated_reclaim_bytes": 120 * MB, "impact_type": "storage"},
        )
        text = format_dry_run_preview(action, ValidationResult(valid=True))
        assert f"WOULD CLEAR CACHE: {target}" in text
        assert "DRY-RUN ONLY" in text

    @pytest.mark.parametrize(
        "planned_cmd",
        [["docker", "builder", "prune"], ("docker", "builder", "prune")],
    )
    def test_native_cleanup_preview_accepts_list_and_tuple_command(self, planned_cmd):
        action = _make_action(
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={
                "native_cleanup_id": "docker_build_cache",
                "planned_command": planned_cmd,
                "estimated_reclaim_bytes": 2 * GB,
                "impact_type": "performance_and_storage",
            },
        )
        text = format_dry_run_preview(action, ValidationResult(valid=True))
        assert "WOULD RUN (vendor-native): docker builder prune" in text
        assert "Impact: performance_and_storage" in text
        assert "DRY-RUN ONLY" in text

    def test_disable_startup_preview(self, tmp_path):
        target = str(tmp_path / "Library" / "LaunchAgents" / "com.example.old.plist")
        action = _make_action(
            action_type="disable_startup",
            target=target,
            metadata={"impact_type": "performance"},
        )
        text = format_dry_run_preview(action, ValidationResult(valid=True))
        assert f"WOULD DISABLE STARTUP: {target}" in text
        assert "Impact: performance" in text

    def test_quarantine_file_preview(self, tmp_path):
        target = str(tmp_path / "Downloads" / "suspect.bin")
        action = _make_action(
            action_type="quarantine_file",
            target=target,
            risk="high",
            metadata={"estimated_reclaim_bytes": 10 * MB},
        )
        text = format_dry_run_preview(action, ValidationResult(valid=True), home_dir=str(tmp_path))
        assert "WOULD QUARANTINE" in text
        assert "~/.file_cleanup/quarantine/suspect.bin" in text
        assert f"Destination: {tmp_path / '.file_cleanup' / 'quarantine' / 'suspect.bin'}" in text

    def test_blocked_preview_when_validation_fails(self):
        action = _make_action(target="/System/Library/CoreServices")
        vr = ValidationResult(valid=False, reason="Path is inside protected system prefix: /System")
        text = format_dry_run_preview(action, vr)
        assert text.startswith("BLOCKED: Path is inside protected system prefix: /System")
        assert "Action ID:  act-001" in text
        assert "Target:     /System/Library/CoreServices" in text
        assert "WOULD" not in text


class TestPreviewAction:
    def test_valid_preview_returns_dry_run_result_and_never_mutates_disk(self, tmp_path):
        dmg = tmp_path / "Downloads" / "Installer.dmg"
        dmg.parent.mkdir(parents=True)
        payload = b"immutable-installer-contents"
        dmg.write_bytes(payload)
        before_stat = os.lstat(dmg)

        cand = _make_candidate(target=str(dmg))
        action = plan_action_from_candidate(cand)
        assert action is not None

        result = preview_action(action, snapshot={}, home_dir=str(tmp_path))
        assert isinstance(result, ActionResult)
        assert result.dry_run is True
        assert result.success is True
        assert result.error is None
        assert result.original_path == str(dmg)
        assert result.new_path == str(tmp_path / ".Trash" / "Installer.dmg")
        assert "WOULD MOVE" in result.message

        # File must be completely untouched on disk
        assert dmg.exists()
        assert dmg.read_bytes() == payload
        after_stat = os.lstat(dmg)
        assert after_stat.st_mtime == before_stat.st_mtime
        assert after_stat.st_size == before_stat.st_size
        assert not (tmp_path / ".Trash").exists()

    def test_blocked_preview_returns_dry_run_failure_and_untouched_disk(self, tmp_path):
        secret = tmp_path / "Documents" / "tax_return.pdf"
        secret.parent.mkdir(parents=True)
        secret.write_bytes(b"sensitive-document")

        action = _make_action(action_type="move_to_trash", target=str(secret))
        result = preview_action(action, snapshot={}, home_dir=str(tmp_path))

        assert result.dry_run is True
        assert result.success is False
        assert result.error is not None
        assert result.new_path is None
        assert result.message.startswith("BLOCKED:")
        assert secret.exists() and secret.read_bytes() == b"sensitive-document"


# ===========================================================================
# Actions/validator.py
# ===========================================================================


class TestValidatorGate1ActionType:
    @pytest.mark.parametrize(
        "non_exec_type",
        ["review", "open_native_management", "offload", "archive"],
    )
    def test_rejects_non_executable_action_types(self, non_exec_type, tmp_path):
        target = tmp_path / "Downloads" / "item.zip"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"x")

        action = _make_action(action_type=non_exec_type, target=str(target))
        res = validate_action(action, home_dir=str(tmp_path))
        assert res.valid is False
        assert res.checks["action_type_executable"] is False
        assert "not executable" in (res.reason or "").lower()

    def test_rejects_non_proposed_action_object(self):
        res = validate_action("not-an-action")  # type: ignore[arg-type]
        assert res.valid is False
        assert res.checks["valid_action_object"] is False

    def test_executable_action_types_exact(self):
        assert EXECUTABLE_ACTION_TYPES == frozenset({
            "move_to_trash",
            "clear_cache",
            "native_cleanup",
            "disable_startup",
            "quarantine_file",
        })


class TestValidatorGate2AdminPrivilege:
    def test_blocks_requires_admin_unless_allow_admin_true(self, tmp_path):
        plist = tmp_path / "Library" / "LaunchAgents" / "com.example.test.plist"
        plist.parent.mkdir(parents=True)
        plist.write_text("<plist/>")

        action = _make_action(
            action_type="disable_startup",
            target=str(plist),
            requires_admin=True,
        )
        blocked = validate_action(action, home_dir=str(tmp_path), allow_admin=False)
        assert blocked.valid is False
        assert blocked.checks["admin_permission"] is False
        assert "administrator" in (blocked.reason or "").lower()

        allowed = validate_action(action, home_dir=str(tmp_path), allow_admin=True)
        assert allowed.valid is True
        assert allowed.checks["admin_permission"] is True


class TestValidatorGate3NativeCleanupAndVirtualUri:
    @pytest.mark.parametrize(
        "planned_cmd",
        [["docker", "builder", "prune"], ("docker", "builder", "prune")],
    )
    def test_accepts_valid_recipe_with_list_or_tuple_command(self, planned_cmd):
        action = _make_action(
            action_type="native_cleanup",
            target="docker://build_cache",
            reversible=False,
            metadata={
                "native_cleanup_id": "docker_build_cache",
                "planned_command": planned_cmd,
            },
        )
        res = validate_action(action)
        assert res.valid is True
        assert res.checks["native_recipe_valid"] is True

    def test_accepts_filesystem_backed_native_recipes(self, tmp_path):
        brew_dir = tmp_path / "Library" / "Caches" / "Homebrew"
        brew_dir.mkdir(parents=True)
        npm_dir = tmp_path / ".npm"
        npm_dir.mkdir(parents=True)

        brew_act = _make_action(
            action_type="native_cleanup",
            target=str(brew_dir),
            reversible=False,
            metadata={
                "native_cleanup_id": "homebrew_cleanup",
                "planned_command": ["brew", "cleanup"],
            },
        )
        npm_act = _make_action(
            action_type="native_cleanup",
            target=str(npm_dir),
            reversible=False,
            metadata={
                "native_cleanup_id": "npm_cache_verify",
                "planned_command": ("npm", "cache", "verify"),
            },
        )
        assert validate_action(brew_act, home_dir=str(tmp_path)).valid is True
        assert validate_action(npm_act, home_dir=str(tmp_path)).valid is True

    @pytest.mark.parametrize("bad_id", [None, "", "nonexistent_recipe"])
    def test_rejects_unknown_or_missing_native_cleanup_id(self, bad_id):
        action = _make_action(
            action_type="native_cleanup",
            target="docker://build_cache",
            metadata={"native_cleanup_id": bad_id},
        )
        res = validate_action(action)
        assert res.valid is False
        assert res.checks["native_recipe_valid"] is False

    @pytest.mark.parametrize(
        "recipe_id",
        ["docker_volumes", "docker_unused_images_containers", "macos_standard_caches"],
    )
    def test_rejects_recipe_with_none_native_cleanup_command(self, recipe_id):
        action = _make_action(
            action_type="native_cleanup",
            target="docker://volumes",
            metadata={"native_cleanup_id": recipe_id},
        )
        res = validate_action(action)
        assert res.valid is False
        assert res.checks["native_recipe_valid"] is False
        assert "does not define an executable" in (res.reason or "")

    @pytest.mark.parametrize(
        "tampered_cmd",
        [
            ["docker", "system", "prune", "-a"],
            ["docker", "builder", "prune", "--force"],
            "docker builder prune",
            ["docker", "builder", 123],
            None,
        ],
    )
    def test_rejects_tampered_or_malformed_planned_command(self, tampered_cmd):
        action = _make_action(
            action_type="native_cleanup",
            target="docker://build_cache",
            metadata={
                "native_cleanup_id": "docker_build_cache",
                "planned_command": tampered_cmd,
            },
        )
        res = validate_action(action)
        assert res.valid is False
        assert res.checks["native_recipe_valid"] is False

    @pytest.mark.parametrize(
        "bad_uri",
        [
            "docker://",
            "http://example.com",
            "file:///tmp/x",
            "docker://..",
            "docker://a..b",
            "docker://build_cache/extra",
        ],
    )
    def test_virtual_uri_guard_rejects_malformed_or_disallowed_uris(self, bad_uri, tmp_path):
        action = _make_action(
            action_type="native_cleanup",
            target=bad_uri,
            metadata={
                "native_cleanup_id": "docker_build_cache",
                "planned_command": ["docker", "builder", "prune"],
            },
        )
        assert _is_virtual_vendor_target(action) is False
        res = validate_action(action, home_dir=str(tmp_path))
        assert res.valid is False

    @pytest.mark.parametrize(
        "recipe_id,cmd",
        [
            ("homebrew_cleanup", ["brew", "cleanup"]),
            ("npm_cache_verify", ["npm", "cache", "verify"]),
        ],
    )
    def test_virtual_uri_guard_rejects_docker_uri_with_filesystem_recipes(
        self, recipe_id, cmd, tmp_path
    ):
        action = _make_action(
            action_type="native_cleanup",
            target="docker://build_cache",
            metadata={"native_cleanup_id": recipe_id, "planned_command": cmd},
        )
        assert _is_virtual_vendor_target(action) is False
        res = validate_action(action, home_dir=str(tmp_path))
        assert res.valid is False


class TestValidatorGate4FilesystemTargets:
    @pytest.mark.parametrize("protected_target", ["/System", "/System/Library/CoreServices"])
    def test_rejects_protected_system_paths(self, protected_target, tmp_path):
        action = _make_action(action_type="move_to_trash", target=protected_target)
        res = validate_action(action, home_dir=str(tmp_path))
        assert res.valid is False
        assert res.checks["path_protected"] is True

    def test_rejects_protected_home_documents_and_escaping_symlink(self, tmp_path):
        docs_dir = tmp_path / "Documents"
        docs_dir.mkdir(parents=True)
        secret = docs_dir / "notes.txt"
        secret.write_text("keep")

        # Direct protected path
        res_direct = validate_action(
            _make_action(action_type="move_to_trash", target=str(secret)),
            home_dir=str(tmp_path),
        )
        assert res_direct.valid is False
        assert res_direct.checks["path_protected"] is True

        # Symlink in ~/Downloads escaping into ~/Documents
        downloads = tmp_path / "Downloads"
        downloads.mkdir(parents=True)
        escape_link = downloads / "sneaky.dmg"
        escape_link.symlink_to(secret)
        res_escape = validate_action(
            _make_action(action_type="move_to_trash", target=str(escape_link)),
            home_dir=str(tmp_path),
        )
        assert res_escape.valid is False
        assert res_escape.checks["path_protected"] is True

    def test_rejects_leaf_symlink_and_trailing_slash_directory_symlink(self, tmp_path):
        downloads = tmp_path / "Downloads"
        downloads.mkdir(parents=True)
        real_file = downloads / "real.dmg"
        real_file.write_bytes(b"data")
        leaf_link = downloads / "alias.dmg"
        leaf_link.symlink_to(real_file)

        res_leaf = validate_action(
            _make_action(action_type="move_to_trash", target=str(leaf_link)),
            home_dir=str(tmp_path),
        )
        assert res_leaf.valid is False
        assert res_leaf.checks["not_symlink"] is False

        caches = tmp_path / "Library" / "Caches"
        caches.mkdir(parents=True)
        real_cache = caches / "com.real.app"
        real_cache.mkdir()
        dir_link = caches / "com.alias.app"
        dir_link.symlink_to(real_cache, target_is_directory=True)

        # Trailing slash must NOT mask the leaf directory symlink
        res_trailing = validate_action(
            _make_action(action_type="clear_cache", target=f"{dir_link}/"),
            home_dir=str(tmp_path),
        )
        assert res_trailing.valid is False
        assert res_trailing.checks["not_symlink"] is False

    def test_rejects_missing_target_as_stale_scan(self, tmp_path):
        missing = tmp_path / "Downloads" / "already_deleted.dmg"
        res = validate_action(
            _make_action(action_type="move_to_trash", target=str(missing)),
            home_dir=str(tmp_path),
        )
        assert res.valid is False
        assert res.checks["target_exists"] is False
        assert "scan may be stale" in (res.reason or "").lower()

    def test_clear_cache_allowed_locations_and_rejections(self, tmp_path):
        # Standard ~/Library/Caches allowed
        std_cache = tmp_path / "Library" / "Caches" / "com.example.app"
        std_cache.mkdir(parents=True)
        assert validate_action(
            _make_action(action_type="clear_cache", target=str(std_cache)),
            home_dir=str(tmp_path),
        ).valid is True

        # Every ALLOWED_DEV_CACHE_HOME_SUBDIRS entry allowed
        for subdir in ALLOWED_DEV_CACHE_HOME_SUBDIRS:
            dev_dir = tmp_path / subdir / "subcache"
            dev_dir.mkdir(parents=True, exist_ok=True)
            res = validate_action(
                _make_action(action_type="clear_cache", target=str(dev_dir)),
                home_dir=str(tmp_path),
            )
            assert res.valid is True, f"Expected {subdir} to be allowed, got {res}"

        # Arbitrary directory like ~/Downloads rejected for clear_cache
        arbitrary = tmp_path / "Downloads" / "not_a_cache"
        arbitrary.mkdir(parents=True)
        bad_res = validate_action(
            _make_action(action_type="clear_cache", target=str(arbitrary)),
            home_dir=str(tmp_path),
        )
        assert bad_res.valid is False
        assert bad_res.checks["in_allowed_location"] is False

    @pytest.mark.parametrize("action_type", ["move_to_trash", "quarantine_file"])
    def test_move_to_trash_and_quarantine_require_inside_home(self, action_type, tmp_path):
        home = tmp_path / "home"
        inside = home / "Downloads" / "sample.dmg"
        inside.parent.mkdir(parents=True)
        inside.write_bytes(b"ok")

        assert validate_action(
            _make_action(action_type=action_type, target=str(inside)),
            home_dir=str(home),
        ).valid is True

        # Home root itself is protected / rejected
        assert validate_action(
            _make_action(action_type=action_type, target=str(home)),
            home_dir=str(home),
        ).valid is False

        # Outside home is rejected
        outside = tmp_path / "outside.dmg"
        outside.write_bytes(b"nope")
        res_out = validate_action(
            _make_action(action_type=action_type, target=str(outside)),
            home_dir=str(home),
        )
        assert res_out.valid is False

    def test_disable_startup_user_agent_and_non_plist_rejection(self, tmp_path):
        agents = tmp_path / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        valid_plist = agents / "com.example.helper.plist"
        valid_plist.write_text("<plist/>")
        non_plist = agents / "com.example.helper.sh"
        non_plist.write_text("#!/bin/sh\n")
        bare_plist = agents / ".plist"
        bare_plist.write_text("<plist/>")
        wrong_dir = tmp_path / "Downloads" / "com.example.helper.plist"
        wrong_dir.parent.mkdir(parents=True)
        wrong_dir.write_text("<plist/>")

        assert validate_action(
            _make_action(action_type="disable_startup", target=str(valid_plist)),
            home_dir=str(tmp_path),
        ).valid is True

        for bad_target in (non_plist, bare_plist, wrong_dir):
            res = validate_action(
                _make_action(action_type="disable_startup", target=str(bad_target)),
                home_dir=str(tmp_path),
            )
            assert res.valid is False
            assert res.checks["in_allowed_location"] is False

    def test_disable_startup_global_launchdaemon_requires_allow_admin_and_never_system(
        self, tmp_path, monkeypatch
    ):
        daemon_target = "/Library/LaunchDaemons/com.example.synthetic.plist"
        fake_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_mtime=1700000000.0, st_size=64)

        orig_islink = os.path.islink
        orig_lexists = os.path.lexists
        orig_lstat = os.lstat

        monkeypatch.setattr(
            os.path, "islink", lambda p: False if p == daemon_target else orig_islink(p)
        )
        monkeypatch.setattr(
            os.path, "lexists", lambda p: True if p == daemon_target else orig_lexists(p)
        )
        monkeypatch.setattr(
            os, "lstat", lambda p: fake_stat if p == daemon_target else orig_lstat(p)
        )

        # Even if action.requires_admin is falsely set to False, Gate 4d blocks without allow_admin=True
        act = _make_action(
            action_type="disable_startup",
            target=daemon_target,
            requires_admin=False,
        )
        denied = validate_action(act, home_dir=str(tmp_path), allow_admin=False)
        assert denied.valid is False
        assert denied.checks["in_allowed_location"] is False
        assert "administrator" in (denied.reason or "").lower()

        # Allowed when allow_admin=True
        allowed = validate_action(act, home_dir=str(tmp_path), allow_admin=True)
        assert allowed.valid is True
        assert allowed.checks["in_allowed_location"] is True

        # /System LaunchDaemons MUST ALWAYS be rejected even when allow_admin=True
        sys_daemon = "/System/Library/LaunchDaemons/com.apple.fake.plist"
        sys_res = validate_action(
            _make_action(action_type="disable_startup", target=sys_daemon, requires_admin=True),
            home_dir=str(tmp_path),
            allow_admin=True,
        )
        assert sys_res.valid is False
        loc_ok, loc_reason = _check_startup_location(
            sys_daemon, home_dir=str(tmp_path), allow_admin=True
        )
        assert loc_ok is False
        assert "/System" in (loc_reason or "")

    def test_metadata_freshness_rejects_stale_mtime_and_stale_size(self, tmp_path):
        dmg = tmp_path / "Downloads" / "app.dmg"
        dmg.parent.mkdir(parents=True)
        dmg.write_bytes(b"0123456789")
        st = os.lstat(dmg)

        # Exact match passes
        ok = validate_action(
            _make_action(
                action_type="move_to_trash",
                target=str(dmg),
                metadata={"expected_mtime": st.st_mtime, "expected_size_bytes": st.st_size},
            ),
            home_dir=str(tmp_path),
        )
        assert ok.valid is True
        assert ok.checks["metadata_fresh"] is True

        # Within 1.0s mtime tolerance passes
        within_tol = validate_action(
            _make_action(
                action_type="move_to_trash",
                target=str(dmg),
                metadata={"expected_mtime": st.st_mtime - 0.5, "expected_size_bytes": st.st_size},
            ),
            home_dir=str(tmp_path),
        )
        assert within_tol.valid is True

        # > 1.0s mtime drift fails
        stale_mtime = validate_action(
            _make_action(
                action_type="move_to_trash",
                target=str(dmg),
                metadata={"expected_mtime": st.st_mtime - 5.0, "expected_size_bytes": st.st_size},
            ),
            home_dir=str(tmp_path),
        )
        assert stale_mtime.valid is False
        assert stale_mtime.checks["metadata_fresh"] is False

        # Size mismatch fails for regular file
        stale_size = validate_action(
            _make_action(
                action_type="move_to_trash",
                target=str(dmg),
                metadata={"expected_mtime": st.st_mtime, "expected_size_bytes": st.st_size + 1},
            ),
            home_dir=str(tmp_path),
        )
        assert stale_size.valid is False
        assert stale_size.checks["metadata_fresh"] is False

        # Non-finite mtime or bool size fails closed
        bad_meta = validate_action(
            _make_action(
                action_type="move_to_trash",
                target=str(dmg),
                metadata={"expected_mtime": float("nan")},
            ),
            home_dir=str(tmp_path),
        )
        assert bad_meta.valid is False
        assert bad_meta.checks["metadata_fresh"] is False


class TestValidatorGate5RunningAppGuard:
    def test_blocks_clear_cache_when_owner_running_via_metadata_source(self, tmp_path):
        cache_dir = tmp_path / "Library" / "Caches" / "custom-chromium-dir"
        cache_dir.mkdir(parents=True)
        snap = F.snapshot()  # Chromium is running in F.processes()

        action = _make_action(
            action_type="clear_cache",
            target=str(cache_dir),
            metadata={"source": "Chromium"},
        )
        res = validate_action(action, snapshot=snap, home_dir=str(tmp_path))
        assert res.valid is False
        assert res.checks["app_not_running"] is False
        assert "Chromium" in (res.reason or "")

    def test_blocks_clear_cache_when_owner_running_with_empty_metadata_fallback(self, tmp_path):
        # Basename matches running Chromium's bundle_id ("org.chromium.Chromium") with metadata={}
        cache_dir = tmp_path / "Library" / "Caches" / "org.chromium.Chromium"
        cache_dir.mkdir(parents=True)
        snap = F.snapshot()

        action = _make_action(
            action_type="clear_cache",
            target=str(cache_dir),
            metadata={},
        )
        res = validate_action(action, snapshot=snap, home_dir=str(tmp_path))
        assert res.valid is False
        assert res.checks["app_not_running"] is False
        assert "currently running" in (res.reason or "").lower()

    def test_allows_clear_cache_when_owning_app_is_closed(self, tmp_path):
        # Old Editor (com.old.editor) is installed in F.snapshot() but NOT in F.processes()
        cache_dir = tmp_path / "Library" / "Caches" / "com.old.editor"
        cache_dir.mkdir(parents=True)
        snap = F.snapshot()

        for meta in ({"source": "Old Editor"}, {}):
            action = _make_action(
                action_type="clear_cache",
                target=str(cache_dir),
                metadata=meta,
            )
            res = validate_action(action, snapshot=snap, home_dir=str(tmp_path))
            assert res.valid is True
            assert res.checks["app_not_running"] is True
