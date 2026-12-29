"""
tests/test_action_models.py

Unit tests for Actions.models and Actions package exports.
"""

import json
import pytest

import Actions
from Actions import (
    ALLOWED_ACTION_TYPES,
    ALLOWED_NATIVE_CLEANUP_COMMANDS,
    EXECUTABLE_ACTION_TYPES,
    INCOMPLETE_ACTION_STATES,
    REVERSIBLE_UNDO_ACTION_TYPES,
    VALID_ACTION_STATES,
    VALID_RISK_LEVELS,
    ActionResult,
    ProposedAction,
    ValidationResult,
    acquire_action_lock,
    append_history_record,
    begin_journal_entry,
    collect_recovery_summary,
    execute_action,
    finalize_journal_entry,
    find_incomplete_journal_entries,
    format_dry_run_preview,
    format_recovery_report,
    get_history_path,
    get_last_reversible_record,
    get_lock_path,
    get_record_by_id,
    load_history,
    mark_record_undone,
    plan_action_from_candidate,
    plan_actions,
    preview_action,
    undo_action,
    undo_last_action,
    update_journal_state,
    validate_action,
    validate_undo,
)
from Actions import executor as action_executor
from Actions import history as action_history
from Actions import models as action_models
from Actions import planner as action_planner
from Actions import recovery as action_recovery
from Actions import undo as action_undo
from Actions import validator as action_validator


def _make_action(**overrides) -> ProposedAction:
    base = {
        "id": "act-001",
        "action_type": "move_to_trash",
        "target": "/Users/test/Downloads/old_installer.dmg",
        "source_recommendation_id": "rec-001",
    }
    base.update(overrides)
    return ProposedAction(**base)


# ---------------------------------------------------------------------------
# Package-level exports & constants
# ---------------------------------------------------------------------------


def test_package_exports():
    expected_all = {
        "ALLOWED_ACTION_TYPES",
        "ALLOWED_NATIVE_CLEANUP_COMMANDS",
        "EXECUTABLE_ACTION_TYPES",
        "VALID_RISK_LEVELS",
        "ProposedAction",
        "ValidationResult",
        "ActionResult",
        "validate_action",
        "plan_action_from_candidate",
        "plan_actions",
        "format_dry_run_preview",
        "preview_action",
        "execute_action",
        "VALID_ACTION_STATES",
        "INCOMPLETE_ACTION_STATES",
        "get_history_path",
        "get_lock_path",
        "acquire_action_lock",
        "load_history",
        "append_history_record",
        "begin_journal_entry",
        "finalize_journal_entry",
        "update_journal_state",
        "find_incomplete_journal_entries",
        "get_record_by_id",
        "get_last_reversible_record",
        "mark_record_undone",
        "REVERSIBLE_UNDO_ACTION_TYPES",
        "validate_undo",
        "undo_action",
        "undo_last_action",
        "collect_recovery_summary",
        "format_recovery_report",
    }
    assert set(Actions.__all__) == expected_all
    assert Actions.ALLOWED_ACTION_TYPES is action_models.ALLOWED_ACTION_TYPES
    assert Actions.ALLOWED_NATIVE_CLEANUP_COMMANDS is action_executor.ALLOWED_NATIVE_CLEANUP_COMMANDS
    assert Actions.EXECUTABLE_ACTION_TYPES is action_validator.EXECUTABLE_ACTION_TYPES
    assert Actions.REVERSIBLE_UNDO_ACTION_TYPES is action_undo.REVERSIBLE_UNDO_ACTION_TYPES
    assert Actions.VALID_RISK_LEVELS is action_models.VALID_RISK_LEVELS
    assert Actions.VALID_ACTION_STATES is action_history.VALID_ACTION_STATES
    assert Actions.INCOMPLETE_ACTION_STATES is action_history.INCOMPLETE_ACTION_STATES
    assert Actions.ProposedAction is action_models.ProposedAction
    assert Actions.ValidationResult is action_models.ValidationResult
    assert Actions.ActionResult is action_models.ActionResult
    assert Actions.validate_action is action_validator.validate_action
    assert Actions.plan_action_from_candidate is action_planner.plan_action_from_candidate
    assert Actions.plan_actions is action_planner.plan_actions
    assert Actions.format_dry_run_preview is action_planner.format_dry_run_preview
    assert Actions.preview_action is action_planner.preview_action
    assert Actions.execute_action is action_executor.execute_action
    assert Actions.get_history_path is action_history.get_history_path
    assert Actions.get_lock_path is action_history.get_lock_path
    assert Actions.acquire_action_lock is action_history.acquire_action_lock
    assert Actions.load_history is action_history.load_history
    assert Actions.append_history_record is action_history.append_history_record
    assert Actions.begin_journal_entry is action_history.begin_journal_entry
    assert Actions.finalize_journal_entry is action_history.finalize_journal_entry
    assert Actions.update_journal_state is action_history.update_journal_state
    assert Actions.find_incomplete_journal_entries is action_history.find_incomplete_journal_entries
    assert Actions.get_record_by_id is action_history.get_record_by_id
    assert Actions.get_last_reversible_record is action_history.get_last_reversible_record
    assert Actions.mark_record_undone is action_history.mark_record_undone
    assert Actions.validate_undo is action_undo.validate_undo
    assert Actions.undo_action is action_undo.undo_action
    assert Actions.undo_last_action is action_undo.undo_last_action
    assert Actions.collect_recovery_summary is action_recovery.collect_recovery_summary
    assert Actions.format_recovery_report is action_recovery.format_recovery_report
    assert expected_all.issubset(set(dir(Actions)))
    with pytest.raises(AttributeError):
        _ = getattr(Actions, "nonexistent_symbol")


EXPECTED_ALLOWED_ACTION_TYPES = frozenset({
    "move_to_trash",
    "quarantine_file",
    "clear_cache",
    "native_cleanup",
    "disable_startup",
    "offload",
    "archive",
    "open_native_management",
    "review",
})


def test_constants_exact_values_and_immutable():
    assert isinstance(ALLOWED_ACTION_TYPES, frozenset)
    assert len(ALLOWED_ACTION_TYPES) == 9
    assert ALLOWED_ACTION_TYPES == EXPECTED_ALLOWED_ACTION_TYPES
    assert isinstance(VALID_RISK_LEVELS, frozenset)
    assert VALID_RISK_LEVELS == frozenset({"low", "medium", "high"})


# ---------------------------------------------------------------------------
# ProposedAction valid creation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "action_type",
    sorted(EXPECTED_ALLOWED_ACTION_TYPES),
)
def test_proposed_action_valid_action_types(action_type):
    action = _make_action(action_type=action_type)
    assert action.action_type == action_type
    assert action.risk == "low"
    assert action.reversible is True
    assert action.requires_admin is False
    assert action.description == ""
    assert action.metadata == {}


@pytest.mark.parametrize("risk", ["low", "medium", "high"])
def test_proposed_action_valid_risk_levels(risk):
    action = _make_action(risk=risk)
    assert action.risk == risk


def test_proposed_action_explicit_optional_fields():
    action = _make_action(
        action_type="disable_startup",
        risk="medium",
        reversible=True,
        requires_admin=True,
        description="Disable helper agent at login",
        metadata={"label": "com.example.helper", "size_bytes": 4096},
    )
    assert action.requires_admin is True
    assert action.description == "Disable helper agent at login"
    assert action.metadata == {"label": "com.example.helper", "size_bytes": 4096}


# ---------------------------------------------------------------------------
# ProposedAction safety refusals & validation errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_action_type",
    [
        "delete_file",
        "permanent_delete",
        "rm_rf",
        "unlink",
        "shred",
        "run_command",
        "exec_shell",
        "shell",
        "sudo",
        "uninstall_app",
        # Legacy names removed in taxonomy update
        "trash_file",
        "disable_startup_item",
        "",
        "   ",
        "MOVE_TO_TRASH",
        None,
        123,
    ],
)
def test_proposed_action_rejects_disallowed_action_types(bad_action_type):
    with pytest.raises(ValueError, match="Invalid action_type"):
        _make_action(action_type=bad_action_type)


@pytest.mark.parametrize("bad_risk", ["critical", "none", "LOW", "", "  ", None, 2])
def test_proposed_action_rejects_invalid_risk(bad_risk):
    with pytest.raises(ValueError, match="Invalid risk"):
        _make_action(risk=bad_risk)


@pytest.mark.parametrize("field_name", ["id", "target", "source_recommendation_id"])
@pytest.mark.parametrize("bad_value", ["", "   ", "\t\n", None, 42, []])
def test_proposed_action_rejects_empty_or_non_str_required_fields(field_name, bad_value):
    with pytest.raises(ValueError, match=f"{field_name} must be a non-empty string"):
        _make_action(**{field_name: bad_value})


@pytest.mark.parametrize("bad_bool", [1, 0, "true", "false", None, []])
def test_proposed_action_rejects_non_bool_reversible(bad_bool):
    with pytest.raises(ValueError, match="reversible must be a bool"):
        _make_action(reversible=bad_bool)


@pytest.mark.parametrize("bad_bool", [1, 0, "true", "false", None, {}])
def test_proposed_action_rejects_non_bool_requires_admin(bad_bool):
    with pytest.raises(ValueError, match="requires_admin must be a bool"):
        _make_action(requires_admin=bad_bool)


@pytest.mark.parametrize("bad_desc", [None, 123, ["desc"], {"text": "x"}])
def test_proposed_action_rejects_non_str_description(bad_desc):
    with pytest.raises(ValueError, match="description must be a str"):
        _make_action(description=bad_desc)


@pytest.mark.parametrize("bad_meta", [None, [], "key=val", 123, ("a", 1)])
def test_proposed_action_rejects_non_dict_metadata(bad_meta):
    with pytest.raises(ValueError, match="metadata must be a dict"):
        _make_action(metadata=bad_meta)


# ---------------------------------------------------------------------------
# ProposedAction serialization: to_dict() and from_dict()
# ---------------------------------------------------------------------------


def test_proposed_action_json_round_trip():
    original = _make_action(
        action_type="quarantine_file",
        risk="high",
        reversible=True,
        requires_admin=False,
        description="Quarantine suspicious binary",
        metadata={"sha256": "abc123", "size_mb": 12.5},
    )
    payload = json.dumps(original.to_dict())
    restored = ProposedAction.from_dict(json.loads(payload))
    assert restored == original


def test_proposed_action_from_dict_uses_defaults_when_optional_keys_omitted():
    minimal = {
        "id": "act-min",
        "action_type": "clear_cache",
        "target": "/Users/test/Library/Caches/com.example.app",
        "source_recommendation_id": "rec-cache",
    }
    action = ProposedAction.from_dict(minimal)
    assert action.risk == "low"
    assert action.reversible is True
    assert action.requires_admin is False
    assert action.description == ""
    assert action.metadata == {}


def test_proposed_action_to_dict_defensive_copy():
    action = _make_action(metadata={"k": "v"})
    as_dict = action.to_dict()
    as_dict["id"] = "mutated"
    as_dict["metadata"]["k"] = "changed"
    as_dict["metadata"]["extra"] = 999

    assert action.id == "act-001"
    assert action.metadata == {"k": "v"}


def test_proposed_action_from_dict_defensive_copy():
    raw = {
        "id": "act-copy",
        "action_type": "move_to_trash",
        "target": "/tmp/a.log",
        "source_recommendation_id": "rec-1",
        "metadata": {"k": "v"},
    }
    action = ProposedAction.from_dict(raw)
    raw["metadata"]["k"] = "mutated"
    assert action.metadata == {"k": "v"}


@pytest.mark.parametrize("bad_input", [None, [], "not-a-dict", 42, ("a", "b")])
def test_proposed_action_from_dict_rejects_non_dict(bad_input):
    with pytest.raises(ValueError, match="expects a dict"):
        ProposedAction.from_dict(bad_input)


@pytest.mark.parametrize(
    "missing_key",
    ["id", "action_type", "target", "source_recommendation_id"],
)
def test_proposed_action_from_dict_missing_required_key(missing_key):
    data = {
        "id": "act-1",
        "action_type": "move_to_trash",
        "target": "/tmp/x",
        "source_recommendation_id": "rec-1",
    }
    del data[missing_key]
    with pytest.raises(ValueError, match=missing_key):
        ProposedAction.from_dict(data)


def test_proposed_action_from_dict_missing_all_required_keys():
    with pytest.raises(ValueError, match="Missing required field"):
        ProposedAction.from_dict({})


def test_proposed_action_from_dict_rejects_invalid_values():
    data = {
        "id": "act-bad",
        "action_type": "delete_file",
        "target": "/tmp/x",
        "source_recommendation_id": "rec-1",
    }
    with pytest.raises(ValueError, match="Invalid action_type"):
        ProposedAction.from_dict(data)

    bad_meta = {
        "id": "act-bad-meta",
        "action_type": "move_to_trash",
        "target": "/tmp/x",
        "source_recommendation_id": "rec-1",
        "metadata": ["not", "a", "dict"],
    }
    with pytest.raises(ValueError, match="metadata must be a dict"):
        ProposedAction.from_dict(bad_meta)


# ---------------------------------------------------------------------------
# ValidationResult
# ---------------------------------------------------------------------------


def test_validation_result_defaults_and_to_dict():
    vr = ValidationResult(valid=True)
    assert vr.valid is True
    assert vr.reason is None
    assert vr.checks == {}
    assert vr.to_dict() == {"valid": True, "reason": None, "checks": {}}


def test_validation_result_explicit_and_defensive_copy():
    vr = ValidationResult(
        valid=False,
        reason="Target path is protected",
        checks={"exists": True, "protected_path": False},
    )
    as_dict = vr.to_dict()
    assert as_dict == {
        "valid": False,
        "reason": "Target path is protected",
        "checks": {"exists": True, "protected_path": False},
    }
    # JSON serializable
    assert json.loads(json.dumps(as_dict)) == as_dict

    # Defensive copy of checks
    as_dict["checks"]["protected_path"] = True
    as_dict["checks"]["injected"] = 1
    assert vr.checks == {"exists": True, "protected_path": False}


# ---------------------------------------------------------------------------
# ActionResult
# ---------------------------------------------------------------------------


def test_action_result_defaults_and_to_dict():
    res = ActionResult(
        success=True,
        dry_run=True,
        action_id="act-001",
        action_type="move_to_trash",
        target="/Users/test/Downloads/old.dmg",
        message="Dry run: would move file to Trash",
    )
    expected = {
        "success": True,
        "dry_run": True,
        "action_id": "act-001",
        "action_type": "move_to_trash",
        "target": "/Users/test/Downloads/old.dmg",
        "message": "Dry run: would move file to Trash",
        "original_path": None,
        "new_path": None,
        "reversible": True,
        "error": None,
        "actual_recovered_bytes": None,
    }
    as_dict = res.to_dict()
    assert as_dict == expected
    assert json.loads(json.dumps(as_dict)) == expected


def test_action_result_explicit_fields_and_error():
    res = ActionResult(
        success=False,
        dry_run=False,
        action_id="act-002",
        action_type="quarantine_file",
        target="/Users/test/Downloads/bad.bin",
        message="Failed to quarantine file",
        original_path="/Users/test/Downloads/bad.bin",
        new_path="/Users/test/.quarantine/bad.bin",
        reversible=False,
        error="PermissionError: access denied",
    )
    as_dict = res.to_dict()
    assert as_dict["success"] is False
    assert as_dict["dry_run"] is False
    assert as_dict["original_path"] == "/Users/test/Downloads/bad.bin"
    assert as_dict["new_path"] == "/Users/test/.quarantine/bad.bin"
    assert as_dict["reversible"] is False
    assert as_dict["error"] == "PermissionError: access denied"
    assert json.loads(json.dumps(as_dict)) == as_dict
