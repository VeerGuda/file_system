from models import recommendation as R


def rec(i, sev, cat="cleanup", size=0):
    return R.create_recommendation(i, cat, sev, f"t{i}", "r", reclaimable_bytes=size)


def test_create_defaults_and_normalization():
    r = R.create_recommendation("x", "BOGUS", "CRITICAL", "Title", "Because",
                                reclaimable_bytes=3 * 1024 ** 3)
    assert r["category"] == "cleanup"
    assert r["severity"] == "info"
    assert r["description"] == "Because"
    assert r["reclaimable_gb"] == 3.0 and r["reclaimable_mb"] == 3072.0
    assert r["reversible"] is True and r["target"] is None


def test_create_uppercase_valid_values():
    r = R.create_recommendation("x", "Security", "HIGH", "t", "r")
    assert (r["category"], r["severity"]) == ("security", "high")
    assert r["reclaimable_mb"] == 0.0


def test_sort_by_severity_then_size():
    recs = [rec("a", "low", size=10), rec("b", "high", size=1), rec("c", "info"),
            rec("d", "high", size=100), rec("e", "medium")]
    assert [r["id"] for r in R.sort_recommendations(recs)] == ["d", "b", "e", "a", "c"]


def test_filters():
    recs = [rec("a", "low", "security"), rec("b", "high"), rec("c", "high", "security")]
    assert [r["id"] for r in R.filter_by_category(recs, "security")] == ["a", "c"]
    assert [r["id"] for r in R.filter_by_severity(recs, "high")] == ["b", "c"]
    assert R.filter_by_category(recs, "startup") == []


def test_finding_type_constants_normalization_and_filter():
    assert R.VALID_FINDING_TYPES == frozenset({"observation", "suspected_cause", "confirmed_problem"})

    r_default = R.create_recommendation("d", "performance", "info", "t", "r")
    assert r_default["finding_type"] == "observation"

    r_upper = R.create_recommendation(
        "u", "performance", "high", "t", "r", finding_type="CONFIRMED_PROBLEM"
    )
    assert r_upper["finding_type"] == "confirmed_problem"

    r_suspected = R.create_recommendation(
        "s", "security", "medium", "t", "r", finding_type="Suspected_Cause"
    )
    assert r_suspected["finding_type"] == "suspected_cause"

    r_invalid = R.create_recommendation(
        "i", "cleanup", "low", "t", "r", finding_type="definitely_bogus"
    )
    assert r_invalid["finding_type"] == "observation"

    r_non_str = R.create_recommendation(
        "n", "cleanup", "low", "t", "r", finding_type=None
    )
    assert r_non_str["finding_type"] == "observation"

    recs = [r_default, r_upper, r_suspected, r_invalid]
    assert [r["id"] for r in R.filter_by_finding_type(recs, "confirmed_problem")] == ["u"]
    assert [r["id"] for r in R.filter_by_finding_type(recs, "suspected_cause")] == ["s"]
    assert [r["id"] for r in R.filter_by_finding_type(recs, "observation")] == ["d", "i"]
    assert R.filter_by_finding_type(recs, "unknown") == []
