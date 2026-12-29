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


def test_homebrew_unsigned_services_downgraded_to_info_while_traversal_and_spoofing_stay_medium():
    snap = F.snapshot(startup_entries=[
        # Legitimate Homebrew services -> downgraded to "info"
        F.startup_entry(
            label="com.user.node",
            executable="/opt/homebrew/bin/node",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="homebrew.mxcl.redis",
            executable="/usr/local/opt/redis/bin/redis-server",
            developer="Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="homebrew.mxcl.postgresql",
            executable="/usr/local/Cellar/postgresql/16/bin/postgres",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="homebrew.mxcl.nginx",
            executable="/usr/local/bin/nginx",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="homebrew.mxcl.noexec",
            executable=None,
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        # Path traversal & spoofed labels -> MUST remain "medium"
        F.startup_entry(
            label="com.evil.traversal",
            executable="/opt/homebrew/../../tmp/evil",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="homebrew.mxcl.evil",
            executable="/Users/victim/.hidden/evil",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="homebrew.mxcl.bin-traversal",
            executable="/usr/local/bin/../../tmp/evil",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
        F.startup_entry(
            label="com.nonbrew.localbin",
            executable="/usr/local/bin/evil",
            developer="Unknown / Unsigned",
            is_running=True,
        ),
    ])

    by_id = {r["id"]: r for r in SE.analyze_unsigned_background_services(snap)}

    for rec_id in (
        "sec-unsigned-startup-com-user-node",
        "sec-unsigned-startup-homebrew-mxcl-redis",
        "sec-unsigned-startup-homebrew-mxcl-postgresql",
        "sec-unsigned-startup-homebrew-mxcl-nginx",
        "sec-unsigned-startup-homebrew-mxcl-noexec",
    ):
        assert by_id[rec_id]["severity"] == "info"
        assert "homebrew" in by_id[rec_id]["reason"].lower()

    for rec_id in (
        "sec-unsigned-startup-com-evil-traversal",
        "sec-unsigned-startup-homebrew-mxcl-evil",
        "sec-unsigned-startup-homebrew-mxcl-bin-traversal",
        "sec-unsigned-startup-com-nonbrew-localbin",
    ):
        assert by_id[rec_id]["severity"] == "medium"


def test_analyze_os_security_posture_findings_and_finding_types():
    snap = F.snapshot(system=F.system_data(
        security_posture={
            "sip": "disabled",
            "gatekeeper": "disabled",
            "filevault": "off",
            "firewall": "disabled",
        }
    ))
    by_id = {r["id"]: r for r in SE.analyze_os_security_posture(snap)}
    assert set(by_id) == {
        "sec-os-sip-disabled",
        "sec-os-gatekeeper-disabled",
        "sec-os-filevault-off",
        "sec-os-firewall-disabled",
    }
    assert (by_id["sec-os-sip-disabled"]["severity"], by_id["sec-os-sip-disabled"]["finding_type"]) == (
        "high", "confirmed_problem"
    )
    assert (
        by_id["sec-os-gatekeeper-disabled"]["severity"],
        by_id["sec-os-gatekeeper-disabled"]["finding_type"],
    ) == ("high", "confirmed_problem")
    assert (by_id["sec-os-filevault-off"]["severity"], by_id["sec-os-filevault-off"]["finding_type"]) == (
        "medium", "suspected_cause"
    )
    assert (
        by_id["sec-os-firewall-disabled"]["severity"],
        by_id["sec-os-firewall-disabled"]["finding_type"],
    ) == ("low", "observation")


def test_analyze_os_security_posture_healthy_absent_or_none_returns_empty():
    assert SE.analyze_os_security_posture(F.snapshot()) == []
    assert SE.analyze_os_security_posture(F.snapshot(system=F.system_data(security_posture=None))) == []
    assert SE.analyze_os_security_posture(F.snapshot(system=F.system_data(security_posture={}))) == []
    assert SE.analyze_os_security_posture(F.snapshot(system=F.system_data(
        security_posture={
            "sip": "enabled",
            "gatekeeper": "enabled",
            "filevault": "on",
            "firewall": "enabled",
        }
    ))) == []
