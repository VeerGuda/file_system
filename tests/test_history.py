"""
tests/test_history.py

Unit tests for Actions.history atomic JSON storage, validation, permissions,
query helpers, and strict read-only safety guards.

All filesystem operations are strictly isolated inside pytest's `tmp_path`.
"""

import json
import os
import re
import stat

import pytest

from Actions.history import (
    append_history_record,
    get_history_path,
    get_last_reversible_record,
    get_record_by_id,
    load_history,
    mark_record_undone,
)

UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
RECORD_ID_RE = re.compile(r"^hist-\d{8}T\d{6}Z-[0-9a-f]{8}$")


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Provide a clean temporary home directory inside tmp_path and isolate HOME."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def _sample_record(**overrides):
    rec = {
        "action_id": "act-001",
        "action_type": "move_to_trash",
        "target": "~/Downloads/old.dmg",
        "original_path": "/tmp/fake/Downloads/old.dmg",
        "new_path": "/tmp/fake/.Trash/old.dmg",
        "success": True,
        "reversible": True,
        "source_recommendation_id": "rec-001",
        "message": "Moved to Trash",
        "error": None,
        "metadata": {"reason": "Old installer", "nested": {"k": "v"}},
    }
    rec.update(overrides)
    return rec


# ---------------------------------------------------------------------------
# Path resolution & read-only behavior
# ---------------------------------------------------------------------------


def test_get_history_path_uses_home_dir_without_creating_dirs(tmp_path):
    path = get_history_path(home_dir=str(tmp_path))
    expected = os.path.normpath(os.path.join(str(tmp_path), ".file_cleanup", "history.json"))
    assert path == expected
    assert not (tmp_path / ".file_cleanup").exists()


def test_load_history_missing_file_returns_empty_and_creates_zero_dirs(isolated_home):
    records = load_history(home_dir=str(isolated_home))
    assert records == []
    assert not (isolated_home / ".file_cleanup").exists()

    # Query helpers also stay read-only when history does not exist
    assert get_record_by_id("act-001", home_dir=str(isolated_home)) is None
    assert get_last_reversible_record(home_dir=str(isolated_home)) is None
    assert not (isolated_home / ".file_cleanup").exists()


# ---------------------------------------------------------------------------
# Round-trip, permissions, and corrupt/non-standard JSON handling
# ---------------------------------------------------------------------------


def test_append_and_load_history_round_trip_and_permissions(isolated_home):
    r1 = append_history_record(
        _sample_record(action_id="act-1", source_recommendation_id="rec-1"),
        home_dir=str(isolated_home),
    )
    r2 = append_history_record(
        _sample_record(
            id="hist-custom-002",
            action_id="act-2",
            timestamp="2026-01-02T03:04:05Z",
            action_type="clear_cache",
            source_recommendation_id="rec-2",
        ),
        home_dir=str(isolated_home),
    )

    managed_dir = isolated_home / ".file_cleanup"
    history_file = managed_dir / "history.json"
    assert managed_dir.is_dir()
    assert history_file.is_file()
    assert stat.S_IMODE(os.lstat(managed_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(history_file).st_mode) == 0o600

    loaded = load_history(home_dir=str(isolated_home))
    assert loaded == [r1, r2]
    assert RECORD_ID_RE.match(r1["id"])
    assert UTC_ISO_RE.match(r1["timestamp"])
    assert r2["id"] == "hist-custom-002"
    assert r2["timestamp"] == "2026-01-02T03:04:05Z"

    # Returned list/dicts are defensive copies
    loaded[0]["metadata"]["nested"]["k"] = "mutated"
    reloaded = load_history(home_dir=str(isolated_home))
    assert reloaded[0]["metadata"]["nested"]["k"] == "v"


def test_custom_history_path_inside_tmp_path_round_trip_and_permissions(tmp_path, isolated_home):
    custom_path = tmp_path / "custom_hist_dir" / "history.json"
    stored = append_history_record(
        _sample_record(action_id="act-custom"),
        history_path=str(custom_path),
        home_dir=str(isolated_home),
    )
    assert custom_path.is_file()
    assert stat.S_IMODE(os.lstat(custom_path.parent).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(custom_path).st_mode) == 0o600
    assert load_history(history_path=str(custom_path), home_dir=str(isolated_home)) == [stored]
    # Default dir was never touched
    assert not (isolated_home / ".file_cleanup").exists()


@pytest.mark.parametrize(
    "bad_payload",
    [
        "{not valid json",
        '{"not": "a list"}',
        '"just a string"',
        "12345",
        "[1, 2, 3]",
        '[{"a": NaN}]',
        '[{"a": Infinity}]',
        '[{"a": -Infinity}]',
    ],
)
def test_load_and_append_reject_corrupt_or_nonstandard_json_without_clobbering(
    isolated_home, bad_payload
):
    managed_dir = isolated_home / ".file_cleanup"
    managed_dir.mkdir(mode=0o700)
    history_file = managed_dir / "history.json"
    raw_bytes = bad_payload.encode("utf-8")
    history_file.write_bytes(raw_bytes)

    with pytest.raises(ValueError, match="Corrupt history file"):
        load_history(home_dir=str(isolated_home))

    # File must remain completely untouched
    assert history_file.read_bytes() == raw_bytes

    # Appending must also fail without clobbering the corrupt file
    with pytest.raises(ValueError, match="Corrupt history file"):
        append_history_record(_sample_record(), home_dir=str(isolated_home))
    assert history_file.read_bytes() == raw_bytes


# ---------------------------------------------------------------------------
# Safety rejections (zero dirs created)
# ---------------------------------------------------------------------------


def test_rejects_symlinked_history_json(isolated_home, tmp_path):
    managed_dir = isolated_home / ".file_cleanup"
    managed_dir.mkdir(mode=0o700)
    real_target = tmp_path / "outside_target.json"
    real_target.write_text("[]", encoding="utf-8")

    link_path = managed_dir / "history.json"
    os.symlink(str(real_target), str(link_path))

    with pytest.raises(ValueError, match="symbolic link"):
        load_history(home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="symbolic link"):
        append_history_record(_sample_record(), home_dir=str(isolated_home))
    assert real_target.read_text(encoding="utf-8") == "[]"


def test_rejects_directory_at_history_json(isolated_home):
    managed_dir = isolated_home / ".file_cleanup"
    managed_dir.mkdir(mode=0o700)
    dir_at_file = managed_dir / "history.json"
    dir_at_file.mkdir()

    with pytest.raises(ValueError, match="must not be a directory"):
        load_history(home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="must not be a directory"):
        append_history_record(_sample_record(), home_dir=str(isolated_home))


def test_rejects_symlinked_file_cleanup_dir(isolated_home, tmp_path):
    decoy_dir = tmp_path / "decoy_dir"
    decoy_dir.mkdir()
    os.symlink(str(decoy_dir), str(isolated_home / ".file_cleanup"))

    with pytest.raises(ValueError, match="symbolic link"):
        load_history(home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="symbolic link"):
        append_history_record(_sample_record(), home_dir=str(isolated_home))
    assert list(decoy_dir.iterdir()) == []


def test_rejects_symlinked_custom_history_parent_and_ancestor(isolated_home, tmp_path):
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()

    # Immediate parent symlink outside home
    parent_link = tmp_path / "parent_link"
    os.symlink(str(real_dir), str(parent_link))
    with pytest.raises(ValueError, match="symbolic link"):
        load_history(history_path=str(parent_link / "history.json"), home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="symbolic link"):
        append_history_record(
            _sample_record(),
            history_path=str(parent_link / "history.json"),
            home_dir=str(isolated_home),
        )

    # Ancestor symlink outside home (grandparent is a symlink)
    nested_under_link = parent_link / "sub" / "history.json"
    with pytest.raises(ValueError):
        load_history(history_path=str(nested_under_link), home_dir=str(isolated_home))
    with pytest.raises(ValueError):
        append_history_record(
            _sample_record(),
            history_path=str(nested_under_link),
            home_dir=str(isolated_home),
        )

    # Immediate parent symlink inside home
    inside_real = isolated_home / "real_sub"
    inside_real.mkdir()
    inside_link = isolated_home / "link_sub"
    os.symlink(str(inside_real), str(inside_link))
    with pytest.raises(ValueError, match="symbolic link"):
        load_history(history_path=str(inside_link / "history.json"), home_dir=str(isolated_home))

    assert list(real_dir.iterdir()) == []
    assert list(inside_real.iterdir()) == []


@pytest.mark.parametrize(
    "bad_path",
    [
        "~/Documents/history.json",
        "/System/Library/history.json",
        "/private/etc/history.json",
        "~/Downloads/../Documents/history.json",
        "",
        "   ",
        "/tmp/bad\x00history.json",
    ],
)
def test_rejects_protected_or_malformed_history_paths_creating_zero_dirs(isolated_home, bad_path):
    with pytest.raises(ValueError):
        load_history(history_path=bad_path, home_dir=str(isolated_home))
    with pytest.raises(ValueError):
        append_history_record(_sample_record(), history_path=bad_path, home_dir=str(isolated_home))

    assert not (isolated_home / "Documents").exists()
    assert not (isolated_home / "Downloads").exists()
    assert not (isolated_home / ".file_cleanup").exists()


def test_rejects_explicit_protected_documents_abs_path_creating_zero_dirs(isolated_home):
    docs_hist = isolated_home / "Documents" / "history.json"
    with pytest.raises(ValueError, match="protected"):
        load_history(history_path=str(docs_hist), home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="protected"):
        append_history_record(
            _sample_record(),
            history_path=str(docs_hist),
            home_dir=str(isolated_home),
        )
    assert not (isolated_home / "Documents").exists()


# ---------------------------------------------------------------------------
# append_history_record validation & defensive copies
# ---------------------------------------------------------------------------


def test_append_history_record_auto_generates_id_and_timestamp(isolated_home):
    minimal = {
        "action_id": "act-auto",
        "action_type": "move_to_trash",
        "target": "~/Downloads/a.dmg",
        "success": True,
        "reversible": True,
        "source_recommendation_id": "rec-auto",
    }
    stored = append_history_record(minimal, home_dir=str(isolated_home))
    assert RECORD_ID_RE.match(stored["id"])
    assert UTC_ISO_RE.match(stored["timestamp"])
    assert stored["undone"] is False
    assert stored["undone_at"] is None
    assert stored["original_path"] is None
    assert stored["new_path"] is None
    assert stored["message"] == ""
    assert stored["error"] is None
    assert stored["metadata"] == {}
    # Original input dict was not mutated
    assert "id" not in minimal
    assert "timestamp" not in minimal


@pytest.mark.parametrize(
    "missing_field",
    [
        "action_id",
        "action_type",
        "target",
        "success",
        "reversible",
        "source_recommendation_id",
    ],
)
def test_append_history_record_rejects_missing_required_fields(isolated_home, missing_field):
    rec = _sample_record()
    del rec[missing_field]
    with pytest.raises(ValueError, match="missing required field"):
        append_history_record(rec, home_dir=str(isolated_home))
    assert not (isolated_home / ".file_cleanup").exists()


@pytest.mark.parametrize(
    "bad_record",
    [
        "not-a-dict",
        None,
        [],
        _sample_record(action_id=""),
        _sample_record(action_id="   "),
        _sample_record(action_id=123),
        _sample_record(id=""),
        _sample_record(timestamp=12345),
        _sample_record(action_type=None),
        _sample_record(target=""),
        _sample_record(source_recommendation_id=None),
        _sample_record(success=1),
        _sample_record(success="true"),
        _sample_record(reversible=0),
        _sample_record(undone="false"),
        _sample_record(undone_at=123),
        _sample_record(original_path=123),
        _sample_record(new_path=["x"]),
        _sample_record(error=99),
        _sample_record(message=None),
        _sample_record(metadata=["not", "a", "dict"]),
        _sample_record(metadata={"bad": float("nan")}),
        _sample_record(metadata={"bad": float("inf")}),
        _sample_record(metadata={"bad": {1, 2, 3}}),
    ],
)
def test_append_history_record_rejects_invalid_types(isolated_home, bad_record):
    with pytest.raises(ValueError):
        append_history_record(bad_record, home_dir=str(isolated_home))
    assert not (isolated_home / ".file_cleanup").exists()


def test_append_history_record_preserves_defensive_copies(isolated_home):
    input_rec = _sample_record(metadata={"tags": ["a", "b"], "nested": {"x": 1}})
    returned = append_history_record(input_rec, home_dir=str(isolated_home))

    # Mutate both the input dict and the returned dict
    input_rec["metadata"]["tags"].append("mutated-input")
    input_rec["metadata"]["nested"]["x"] = 999
    returned["metadata"]["tags"].append("mutated-return")
    returned["metadata"]["nested"]["x"] = -1

    loaded = load_history(home_dir=str(isolated_home))
    assert len(loaded) == 1
    assert loaded[0]["metadata"] == {"tags": ["a", "b"], "nested": {"x": 1}}


# ---------------------------------------------------------------------------
# get_record_by_id, get_last_reversible_record, mark_record_undone
# ---------------------------------------------------------------------------


def test_get_record_by_id_matches_id_or_action_id_and_prefers_most_recent(isolated_home):
    r1 = append_history_record(
        _sample_record(id="hist-001", action_id="act-shared", message="first"),
        home_dir=str(isolated_home),
    )
    r2 = append_history_record(
        _sample_record(id="hist-002", action_id="act-shared", message="second"),
        home_dir=str(isolated_home),
    )
    r3 = append_history_record(
        _sample_record(id="act-shared", action_id="act-other", message="exact-id-match"),
        home_dir=str(isolated_home),
    )

    assert get_record_by_id("hist-001", home_dir=str(isolated_home)) == r1
    assert get_record_by_id("hist-002", home_dir=str(isolated_home)) == r2
    # Exact `id` match takes priority over `action_id` match
    assert get_record_by_id("act-shared", home_dir=str(isolated_home)) == r3
    # Matches by `action_id`
    assert get_record_by_id("act-other", home_dir=str(isolated_home)) == r3

    # When multiple records share the same action_id and none has it as id, prefers most recent
    append_history_record(
        _sample_record(id="hist-004", action_id="act-dup", message="older"),
        home_dir=str(isolated_home),
    )
    r5 = append_history_record(
        _sample_record(id="hist-005", action_id="act-dup", message="newer"),
        home_dir=str(isolated_home),
    )
    assert get_record_by_id("act-dup", home_dir=str(isolated_home)) == r5

    # Missing / invalid IDs
    assert get_record_by_id("does-not-exist", home_dir=str(isolated_home)) is None
    assert get_record_by_id("", home_dir=str(isolated_home)) is None
    assert get_record_by_id("   ", home_dir=str(isolated_home)) is None
    assert get_record_by_id(None, home_dir=str(isolated_home)) is None  # type: ignore[arg-type]


def test_get_last_reversible_record_skips_failed_nonreversible_and_undone(isolated_home):
    # Eligible record #1
    r1 = append_history_record(
        _sample_record(id="hist-1", action_id="act-1", success=True, reversible=True),
        home_dir=str(isolated_home),
    )
    # Eligible record #2 (will be marked undone)
    append_history_record(
        _sample_record(
            id="hist-2", action_id="act-2", success=True, reversible=True, undone=True
        ),
        home_dir=str(isolated_home),
    )
    # Failed record (even if reversible=True)
    append_history_record(
        _sample_record(id="hist-3", action_id="act-3", success=False, reversible=True),
        home_dir=str(isolated_home),
    )
    # Non-reversible record (e.g. native_cleanup)
    append_history_record(
        _sample_record(
            id="hist-4",
            action_id="act-4",
            action_type="native_cleanup",
            success=True,
            reversible=False,
        ),
        home_dir=str(isolated_home),
    )

    assert get_last_reversible_record(home_dir=str(isolated_home)) == r1

    # Once r1 is undone, no reversible records remain
    mark_record_undone("hist-1", home_dir=str(isolated_home))
    assert get_last_reversible_record(home_dir=str(isolated_home)) is None


def test_mark_record_undone_updates_atomically_and_validates_errors(isolated_home):
    r1 = append_history_record(
        _sample_record(id="hist-u1", action_id="act-u1"),
        home_dir=str(isolated_home),
    )
    r2 = append_history_record(
        _sample_record(id="hist-u2", action_id="act-u2"),
        home_dir=str(isolated_home),
    )

    # Mark by id with auto timestamp
    updated1 = mark_record_undone("hist-u1", home_dir=str(isolated_home))
    assert updated1["id"] == r1["id"]
    assert updated1["undone"] is True
    assert UTC_ISO_RE.match(updated1["undone_at"])

    # Mark by action_id with explicit timestamp
    updated2 = mark_record_undone(
        "act-u2",
        home_dir=str(isolated_home),
        undone_at="2026-06-01T12:00:00Z",
    )
    assert updated2["id"] == r2["id"]
    assert updated2["undone"] is True
    assert updated2["undone_at"] == "2026-06-01T12:00:00Z"

    # File permissions remain 0o600 and JSON is intact
    history_file = isolated_home / ".file_cleanup" / "history.json"
    assert stat.S_IMODE(os.lstat(history_file).st_mode) == 0o600
    reloaded = load_history(home_dir=str(isolated_home))
    assert reloaded == [updated1, updated2]

    # Already undone -> ValueError
    with pytest.raises(ValueError, match="already undone"):
        mark_record_undone("hist-u1", home_dir=str(isolated_home))

    # Missing record / blank / non-str -> KeyError
    with pytest.raises(KeyError):
        mark_record_undone("nonexistent-id", home_dir=str(isolated_home))
    with pytest.raises(KeyError):
        mark_record_undone("   ", home_dir=str(isolated_home))

    # Invalid undone_at -> ValueError
    append_history_record(_sample_record(id="hist-u3", action_id="act-u3"), home_dir=str(isolated_home))
    with pytest.raises(ValueError, match="undone_at"):
        mark_record_undone("hist-u3", home_dir=str(isolated_home), undone_at="  ")


def test_mark_record_undone_enforces_symlink_safety(isolated_home, tmp_path):
    # First create a real history file, then replace it with a symlink
    real_target = tmp_path / "external_history.json"
    sample = [_sample_record(id="hist-sym", action_id="act-sym", timestamp="2026-01-01T00:00:00Z")]
    real_target.write_text(json.dumps(sample), encoding="utf-8")

    managed_dir = isolated_home / ".file_cleanup"
    managed_dir.mkdir(mode=0o700)
    os.symlink(str(real_target), str(managed_dir / "history.json"))

    with pytest.raises(ValueError, match="symbolic link"):
        mark_record_undone("hist-sym", home_dir=str(isolated_home))

    # External file untouched
    assert json.loads(real_target.read_text(encoding="utf-8"))[0].get("undone") is not True
