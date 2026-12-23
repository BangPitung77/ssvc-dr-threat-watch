import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import seed_assets  # noqa: E402

CFG = {
    "opencti": {"watch_label": "ssvc-dr:watch"},
    "assets": [
        {"name": "php8.3", "vendor": "PHP Group", "version": "8.3.6-0ubuntu0.24.04.9", "host": "web02",
         "exposure": "open", "human_impact": "very high", "purl": "pkg:deb/ubuntu/php8.3", "cves": ["cve-2026-17543"]},
        {"name": "brotli", "version": "1.1.0-2"},
    ],
}


def test_plan_is_offline_and_complete():
    steps = seed_assets.plan(CFG)
    assert steps[0]["labels"] == ["ssvc-dr:watch", "exposure:open", "impact:very-high"]
    assert steps[0]["software"] == {"type": "software", "name": "php8.3", "vendor": "PHP Group",
                                    "version": "8.3.6-0ubuntu0.24.04.9", "x_opencti_purl": "pkg:deb/ubuntu/php8.3"}
    assert steps[0]["cves"] == ["CVE-2026-17543"]
    assert steps[1]["labels"] == ["ssvc-dr:watch"] and steps[1]["cves"] == []


def test_apply_call_shapes():
    calls = []

    def rec(name, result=None):
        def f(**kw):
            calls.append((name, kw))
            return result(kw) if callable(result) else result
        return f

    api = types.SimpleNamespace(
        label=types.SimpleNamespace(read_or_create_unchecked=rec("label", lambda kw: {"id": "L-" + kw["value"]})),
        stix_cyber_observable=types.SimpleNamespace(create=rec("sw", lambda kw: {"id": "SW-" + kw["observableData"]["name"]}),
                                                    add_label=rec("add_label")),
        vulnerability=types.SimpleNamespace(read=rec("vread", None), create=rec("vcreate", lambda kw: {"id": "V-" + kw["name"]})),
        stix_core_relationship=types.SimpleNamespace(create=rec("rel", {"id": "R"})),
    )
    seed_assets.apply(api, seed_assets.plan(CFG), out=lambda *_: None)
    names = [c[0] for c in calls]
    assert names.count("label") == 3  # each label once, cached
    rel = [kw for n, kw in calls if n == "rel"]
    assert rel == [{"fromId": "SW-php8.3", "toId": "V-CVE-2026-17543", "relationship_type": "has"}]
    vread = [kw for n, kw in calls if n == "vread"][0]
    assert vread["filters"]["filters"][0] == {"key": "name", "values": ["CVE-2026-17543"]}
    sw = [kw for n, kw in calls if n == "sw"][0]
    assert sw["objectLabel"] == ["L-ssvc-dr:watch", "L-exposure:open", "L-impact:very-high"]
