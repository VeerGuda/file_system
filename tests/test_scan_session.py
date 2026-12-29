"""
tests/test_scan_session.py

Strictly isolated unit tests for models.scan_session and live running-app
revalidation in Actions.validator / Actions.executor.

All filesystem state lives strictly inside tmp_path.
"""

from datetime import datetime, timedelta, timezone
import json
import os
import stat
import subprocess
import pytest

from Actions.executor import execute_action
from Actions.history import load_history
from Actions.models import ActionResult, ProposedAction
from Actions.validator import validate_action
from models.scan_session import (
    DEFAULT_SESSION_TTL_SECONDS,
    SESSION_SCHEMA_VERSION,
    ScanSession,
    create_scan_session,
    get_session_action,
    get_session_path,
    get_sessions_dir,
    invalidate_scan_session,
    is_session_expired,
    load_latest_session,
    load_scan_session,
    record_session_execution,
    save_scan_session,
)


def _make_action(home_path, action_id="act-001", action_type="move_to_trash", **overrides) -> ProposedAction:
    target = overrides.pop("target", str(home_path / "Downloads" / "sample.dmg"))
    base = {
        "id": action_id,
        "action_type": action_type,
        "target": target,
        "source_recommendation_id": "rec-001",
        "risk": "low",
        "reversible": True,
        "requires_admin": False,
        "description": "Sample cleanup action",
        "metadata": {"source": "SampleApp"},
    }
    base.update(overrides)
    return ProposedAction(**base)


def _make_snapshot_with_closed_app(home_path, app_name="Slack", bundle_id="com.tinyspeck.slackmacgap"):
    return {
        "timestamp": "2026-01-01T12:00:00Z",
        "process_tree": {"transient": "should-be-stripped"},
        "processes": [],
        "grouped_apps": [],
        "applications": [
            {
                "name": app_name,
                "bundle_id": bundle_id,
                "path": f"/Applications/{app_name}.app",
            }
        ],
        "application_inventory": [
            {
                "name": app_name,
                "bundle_id": bundle_id,
                "path": f"/Applications/{app_name}.app",
                "running": False,
                "installed": True,
            }
        ],
        "startup_entries": [],
    }


# ---------------------------------------------------------------------------
# Lifecycle: create / save / load / latest / expiry / invalidate / record
# ---------------------------------------------------------------------------


def test_create_save_load_round_trip_permissions_and_action_binding(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    now = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

    act1 = _make_action(home, action_id="act-1")
    act2_dict = _make_action(home, action_id="act-2", action_type="clear_cache").to_dict()
    snap = _make_snapshot_with_closed_app(home)
    recs = [{"id": "rec-001", "title": "Clean cache"}]

    session = create_scan_session(
        snapshot=snap,
        recommendations=recs,
        proposed_actions=[act1, act2_dict],
        scan_mode="quick",
        platform_name="macos",
        ttl_seconds=1800,
        now=now,
    )

    assert session.schema_version == SESSION_SCHEMA_VERSION
    assert session.status == "active"
    assert session.scan_mode == "quick"
    assert session.created_at == "2026-06-01T10:00:00Z"
    assert session.expires_at == "2026-06-01T10:30:00Z"
    assert "process_tree" not in session.snapshot
    assert len(session.proposed_actions) == 2
    for serialized_action in session.proposed_actions:
        assert serialized_action["metadata"]["session_id"] == session.session_id

    saved_path = save_scan_session(session, home_dir=str(home))
    assert saved_path == get_session_path(session.session_id, home_dir=str(home))
    assert os.path.isfile(saved_path)

    managed_mode = stat.S_IMODE(os.lstat(home / ".file_cleanup").st_mode)
    sessions_mode = stat.S_IMODE(os.lstat(get_sessions_dir(home_dir=str(home))).st_mode)
    file_mode = stat.S_IMODE(os.lstat(saved_path).st_mode)
    assert managed_mode == 0o700
    assert sessions_mode == 0o700
    assert file_mode == 0o600

    loaded = load_scan_session(
        session.session_id,
        home_dir=str(home),
        now=now + timedelta(minutes=5),
    )
    assert loaded.to_dict() == session.to_dict()
    assert loaded.status == "active"

    action, err = get_session_action(loaded, "act-1", now=now + timedelta(minutes=5))
    assert err is None
    assert isinstance(action, ProposedAction)
    assert action.id == "act-1"
    assert action.metadata["session_id"] == session.session_id

    missing, missing_err = get_session_action(loaded, "act-missing", now=now + timedelta(minutes=5))
    assert missing is None
    assert "not found" in (missing_err or "")


def test_load_latest_session_empty_newest_and_skips_corrupt_or_symlinked(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    # Empty home returns None without creating .file_cleanup
    assert load_latest_session(home_dir=str(home)) is None
    assert not (home / ".file_cleanup").exists()

    t1 = datetime(2026, 6, 1, 9, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

    s1 = create_scan_session({}, [], [_make_action(home, "act-1")], now=t1)
    s2 = create_scan_session({}, [], [_make_action(home, "act-2")], now=t2)
    save_scan_session(s1, home_dir=str(home))
    save_scan_session(s2, home_dir=str(home))

    sessions_dir = get_sessions_dir(home_dir=str(home))
    # Corrupt JSON file
    (tmp_path / "home" / ".file_cleanup" / "sessions" / "sess-corrupt.json").write_text(
        "{not valid json", encoding="utf-8"
    )
    # Symlinked session file pointing to an external newer-looking file
    outside = tmp_path / "outside.json"
    s_outside = create_scan_session({}, [], [], now=t2 + timedelta(hours=1))
    outside.write_text(json.dumps(s_outside.to_dict()), encoding="utf-8")
    os.symlink(str(outside), os.path.join(sessions_dir, f"{s_outside.session_id}.json"))

    latest = load_latest_session(home_dir=str(home), now=t2 + timedelta(minutes=1))
    assert latest is not None
    assert latest.session_id == s2.session_id


def test_session_expiry_invalidation_and_record_execution(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    session = create_scan_session(
        {}, [], [_make_action(home, "act-1")], ttl_seconds=600, now=t0
    )
    save_scan_session(session, home_dir=str(home))

    assert is_session_expired(session, now=t0 + timedelta(seconds=599)) is False
    assert is_session_expired(session, now=t0 + timedelta(seconds=600)) is True

    # Loading past expiry marks status='expired' in memory without mutating disk
    loaded_expired = load_scan_session(
        session.session_id, home_dir=str(home), now=t0 + timedelta(seconds=601)
    )
    assert loaded_expired.status == "expired"
    raw_on_disk = json.loads(
        open(get_session_path(session.session_id, home_dir=str(home)), encoding="utf-8").read()
    )
    assert raw_on_disk["status"] == "active"

    # Expired session refused by get_session_action
    act, err = get_session_action(loaded_expired, "act-1", now=t0 + timedelta(seconds=601))
    assert act is None
    assert "expired" in (err or "").lower()

    # Record execution (supports both ActionResult and dict)
    res_obj = ActionResult(
        success=True,
        dry_run=False,
        action_id="act-1",
        action_type="move_to_trash",
        target=str(home / "Downloads" / "sample.dmg"),
        message="Moved",
    )
    updated = record_session_execution(session.session_id, res_obj, home_dir=str(home))
    assert len(updated.execution_results) == 1
    assert updated.execution_results[0]["action_id"] == "act-1"

    updated2 = record_session_execution(
        session.session_id, {"action_id": "act-2", "success": False}, home_dir=str(home)
    )
    assert len(updated2.execution_results) == 2

    # Non-JSON-serializable / NaN execution result rejected
    with pytest.raises(ValueError, match="JSON-serializable"):
        record_session_execution(
            session.session_id, {"bad": float("nan")}, home_dir=str(home)
        )

    # Invalidate session persists status='invalidated' and blocks get_session_action
    inv = invalidate_scan_session(session.session_id, home_dir=str(home))
    assert inv.status == "invalidated"
    reloaded = load_scan_session(session.session_id, home_dir=str(home), now=t0)
    assert reloaded.status == "invalidated"
    act_inv, err_inv = get_session_action(reloaded, "act-1", now=t0)
    assert act_inv is None
    assert "invalidated" in (err_inv or "").lower()


# ---------------------------------------------------------------------------
# Tamper & Security Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_version", [0, 2, "1", True, None])
def test_tamper_wrong_schema_version_rejected(tmp_path, bad_version):
    home = tmp_path / "home"
    home.mkdir()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    session = create_scan_session({}, [], [], now=now)
    path = save_scan_session(session, home_dir=str(home))

    data = json.loads(open(path, encoding="utf-8").read())
    data["schema_version"] = bad_version
    open(path, "w", encoding="utf-8").write(json.dumps(data))

    with pytest.raises(ValueError, match="schema_version"):
        load_scan_session(session.session_id, home_dir=str(home), now=now)


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "..",
        "../escape",
        "sess/sub",
        "sess\\sub",
        "sess\x00evil",
        ".leadingdot",
        "-leadingdash",
        "a..b",
    ],
)
def test_invalid_session_id_rejected(tmp_path, bad_id):
    home = tmp_path / "home"
    home.mkdir()
    with pytest.raises(ValueError, match="Invalid session_id"):
        get_session_path(bad_id, home_dir=str(home))
    with pytest.raises(ValueError, match="Invalid session_id"):
        load_scan_session(bad_id, home_dir=str(home))


def test_tamper_filename_payload_session_id_mismatch_rejected(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    session = create_scan_session({}, [], [], now=now)
    path = save_scan_session(session, home_dir=str(home))

    data = json.loads(open(path, encoding="utf-8").read())
    data["session_id"] = "sess-other-12345678"
    open(path, "w", encoding="utf-8").write(json.dumps(data))

    with pytest.raises(ValueError, match="mismatch"):
        load_scan_session(session.session_id, home_dir=str(home), now=now)


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_tamper_json_nonstandard_constants_rejected(tmp_path, constant):
    home = tmp_path / "home"
    home.mkdir()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    session = create_scan_session({}, [], [], now=now)
    path = save_scan_session(session, home_dir=str(home))

    raw = (
        '{"session_id": "' + session.session_id + '", "schema_version": 1, '
        '"created_at": "2026-06-01T12:00:00Z", "expires_at": "2026-06-01T12:30:00Z", '
        '"status": "active", "snapshot": {"cpu": ' + constant + '}}'
    )
    open(path, "w", encoding="utf-8").write(raw)

    with pytest.raises(ValueError, match="Non-standard JSON constant"):
        load_scan_session(session.session_id, home_dir=str(home), now=now)


@pytest.mark.parametrize("bad_action_type", ["delete_file", "rm_rf", "shell", "permanent_delete"])
def test_tamper_destructive_action_type_in_session_rejected(tmp_path, bad_action_type):
    home = tmp_path / "home"
    home.mkdir()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    session = create_scan_session({}, [], [_make_action(home, "act-1")], now=now)
    path = save_scan_session(session, home_dir=str(home))

    data = json.loads(open(path, encoding="utf-8").read())
    data["proposed_actions"][0]["action_type"] = bad_action_type
    open(path, "w", encoding="utf-8").write(json.dumps(data))

    with pytest.raises(ValueError, match="Invalid action_type"):
        load_scan_session(session.session_id, home_dir=str(home), now=now)


def test_tamper_mismatched_action_metadata_session_id_refused(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    session = create_scan_session({}, [], [_make_action(home, "act-1")], now=now)
    path = save_scan_session(session, home_dir=str(home))

    data = json.loads(open(path, encoding="utf-8").read())
    data["proposed_actions"][0]["metadata"]["session_id"] = "sess-forged-99999999"
    open(path, "w", encoding="utf-8").write(json.dumps(data))

    loaded = load_scan_session(session.session_id, home_dir=str(home), now=now)
    act, err = get_session_action(loaded, "act-1", now=now)
    assert act is None
    assert "session_id mismatch" in (err or "")


def test_symlinked_managed_dir_sessions_dir_and_session_file_refused(tmp_path):
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    outside = tmp_path / "outside"
    outside.mkdir()

    # 1. Symlinked .file_cleanup
    home1 = tmp_path / "home1"
    home1.mkdir()
    os.symlink(str(outside), str(home1 / ".file_cleanup"))
    s1 = create_scan_session({}, [], [], now=now)
    with pytest.raises(ValueError, match="symbolic link"):
        save_scan_session(s1, home_dir=str(home1))
    with pytest.raises(ValueError, match="symbolic link"):
        load_scan_session(s1.session_id, home_dir=str(home1), now=now)
    with pytest.raises(ValueError, match="symbolic link"):
        load_latest_session(home_dir=str(home1), now=now)

    # 2. Symlinked sessions dir
    home2 = tmp_path / "home2"
    (home2 / ".file_cleanup").mkdir(parents=True)
    os.symlink(str(outside), str(home2 / ".file_cleanup" / "sessions"))
    s2 = create_scan_session({}, [], [], now=now)
    with pytest.raises(ValueError, match="symbolic link"):
        save_scan_session(s2, home_dir=str(home2))
    with pytest.raises(ValueError, match="symbolic link"):
        load_scan_session(s2.session_id, home_dir=str(home2), now=now)
    with pytest.raises(ValueError, match="symbolic link"):
        load_latest_session(home_dir=str(home2), now=now)

    # 3. Symlinked <id>.json
    home3 = tmp_path / "home3"
    (home3 / ".file_cleanup" / "sessions").mkdir(parents=True)
    s3 = create_scan_session({}, [], [], now=now)
    outside_file = outside / "target.json"
    outside_file.write_text(json.dumps(s3.to_dict()), encoding="utf-8")
    os.symlink(str(outside_file), get_session_path(s3.session_id, home_dir=str(home3)))
    with pytest.raises(ValueError, match="symbolic link"):
        load_scan_session(s3.session_id, home_dir=str(home3), now=now)
    with pytest.raises(ValueError, match="symbolic link"):
        save_scan_session(s3, home_dir=str(home3))


# ---------------------------------------------------------------------------
# Live running-app revalidation in validator & executor
# ---------------------------------------------------------------------------


def test_live_process_check_catches_reopened_app_in_validator_and_executor(tmp_path):
    home = tmp_path / "home"
    cache_dir = home / "Library" / "Caches" / "com.tinyspeck.slackmacgap"
    cache_dir.mkdir(parents=True)
    cache_file = cache_dir / "data.bin"
    cache_file.write_bytes(b"cache-bytes")

    # At scan time, Slack was closed (running=False)
    snap = _make_snapshot_with_closed_app(home, app_name="Slack", bundle_id="com.tinyspeck.slackmacgap")
    action = ProposedAction(
        id="act-slack-cache",
        action_type="clear_cache",
        target=str(cache_dir),
        source_recommendation_id="rec-slack",
        metadata={"source": "Slack", "bundle_id": "com.tinyspeck.slackmacgap"},
    )

    # Without live_process_check, snapshot says closed -> valid
    res_static = validate_action(action, snapshot=snap, home_dir=str(home), live_process_check=False)
    assert res_static.valid is True

    # Live process collector reports Slack was reopened!
    def reopened_slack_collector():
        return [
            {
                "pid": 4242,
                "ppid": 1,
                "cpu": 1.2,
                "mem": 2.5,
                "command": "/Applications/Slack.app/Contents/MacOS/Slack",
            }
        ]

    res_live = validate_action(
        action,
        snapshot=snap,
        home_dir=str(home),
        live_process_check=True,
        process_collector=reopened_slack_collector,
    )
    assert res_live.valid is False
    assert res_live.checks["live_process_check"] is True
    assert res_live.checks["app_not_running"] is False
    assert "Slack" in (res_live.reason or "")
    assert "currently running" in (res_live.reason or "")

    # execute_action with live_process_check=True refuses and leaves cache untouched
    exec_res = execute_action(
        action,
        dry_run=False,
        snapshot=snap,
        home_dir=str(home),
        live_process_check=True,
        process_collector=reopened_slack_collector,
    )
    assert exec_res.success is False
    assert "BLOCKED:" in exec_res.message
    assert "Slack" in (exec_res.error or "")
    assert cache_dir.is_dir()
    assert cache_file.read_bytes() == b"cache-bytes"
    assert not (home / ".file_cleanup" / "cache_backup").exists()
    hist = load_history(home_dir=str(home))
    assert len(hist) == 1
    assert hist[0]["success"] is False


@pytest.mark.parametrize(
    "exc_to_raise",
    [
        OSError("ps unavailable"),
        subprocess.SubprocessError("ps timed out"),
    ],
)
def test_live_process_check_graceful_fallback_on_ps_failure(tmp_path, exc_to_raise):
    home = tmp_path / "home"
    cache_dir = home / "Library" / "Caches" / "com.tinyspeck.slackmacgap"
    cache_dir.mkdir(parents=True)
    (cache_dir / "blob.bin").write_bytes(b"abc")

    snap = _make_snapshot_with_closed_app(home, app_name="Slack", bundle_id="com.tinyspeck.slackmacgap")
    action = ProposedAction(
        id="act-slack-cache",
        action_type="clear_cache",
        target=str(cache_dir),
        source_recommendation_id="rec-slack",
        metadata={"source": "Slack", "bundle_id": "com.tinyspeck.slackmacgap"},
    )

    def failing_collector():
        raise exc_to_raise

    res = validate_action(
        action,
        snapshot=snap,
        home_dir=str(home),
        live_process_check=True,
        process_collector=failing_collector,
    )
    # Graceful fallback: does not crash, records live_process_check=False, falls back to snapshot
    assert res.valid is True
    assert res.checks["live_process_check"] is False
    assert res.checks["app_not_running"] is True
