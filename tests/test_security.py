import os

from Analysis import security as SE
import fixtures as F


def ids(recs):
    return {r["id"] for r in recs}


def test_orphaned_startup():
    [r] = SE.analyze_orphaned_startup_entries(F.snapshot())
    assert r["id"] == "sec-orphaned-startup-com-removed-updater"
    assert r["severity"] == "high"  # run_at_load
    assert r["category"] == "startup"
    assert r["target"].endswith("com.removed.updater.plist")


def test_orphaned_not_run_at_load_is_medium():
    snap = F.snapshot(startup_entries=[dict(F.orphaned_startup_entry(), run_at_load=False)])
    assert SE.analyze_orphaned_startup_entries(snap)[0]["severity"] == "medium"


def test_unsigned_background_services():
    snap = F.snapshot(startup_entries=[
        F.startup_entry(label="a", developer="Unknown / Unsigned", is_running=True),
        F.startup_entry(label="b", developer="Unknown / Unsigned"),
        F.startup_entry(label="c"),
    ])
    sev = {r["id"]: r["severity"] for r in SE.analyze_unsigned_background_services(snap)}
    assert sev == {"sec-unsigned-startup-a": "medium", "sec-unsigned-startup-b": "low"}


def test_unsigned_apps_skip_system():
    assert ids(SE.analyze_unsigned_applications(F.snapshot())) == {"sec-unsigned-app-homebrewed-tool"}


def test_unusual_paths():
    snap = F.snapshot(startup_entries=[
        F.startup_entry(label="t", executable="/tmp/evil"),
        F.startup_entry(label="d", executable=os.path.expanduser("~/Downloads/x")),
        F.startup_entry(label="ok"),
        F.startup_entry(label="none", executable=None),
    ])
    assert ids(SE.analyze_unusual_executable_paths(snap)) == {
        "sec-suspicious-path-t", "sec-suspicious-path-d"}


def test_rosetta_is_informational():
    recs = SE.analyze_rosetta_translation(F.snapshot())
    assert {r["target"] for r in recs} == {"/Applications/Legacy Intel.app", "/System/Applications/Chess.app"}
    assert all(r["severity"] == "info" and r["category"] == "performance" for r in recs)


def test_analyze_security_sorted():
    recs = SE.analyze_security(F.snapshot())
    order = {"high": 4, "medium": 3, "low": 2, "info": 1}
    sev = [order[r["severity"]] for r in recs]
    assert sev == sorted(sev, reverse=True)
    assert recs[0]["severity"] == "high"
