import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from threat_watch import ssvc  # noqa: E402
from threat_watch.__main__ import run_demo  # noqa: E402
from threat_watch.config import Config  # noqa: E402

LAB = os.environ.get("SSVC_DR_LAB", "/home/claude/ssvc-dr-lab/en/index.html")


def test_table_matches_lab():
    if not os.path.exists(LAB):
        return
    lab_t = re.search(r'const T="([a-z]+)"', open(LAB, encoding="utf-8").read()).group(1)
    assert lab_t == ssvc._TABLE and len(lab_t) == 72


def test_urgency_rows():
    assert ssvc.urgency("active", "open", "yes", "high") == ("Immediate", 70)
    assert ssvc.urgency("public poc", "open", "yes", "high") == ("Out-of-cycle", 46)
    assert ssvc.urgency("none", "open", "yes", "high") == ("Scheduled", 22)
    assert ssvc.urgency(0, 0, 0, 0) == ("Defer", 0)


def test_exploitation_takes_the_highest_signal():
    cfg = Config()
    v = {"x_opencti_ssvc_exploitation": "none", "labels": []}
    assert ssvc.map_exploitation(v, None, cfg)[0] == "none"
    v["labels"] = ["exploit-public"]
    assert ssvc.map_exploitation(v, None, cfg)[0] == "public poc"
    ex, why = ssvc.map_exploitation(v, {"dateAdded": "2026-12-09"}, cfg)
    assert ex == "active" and any("KEV" in w for w in why)


def test_automatable_prefers_cisa_record_and_flags_heuristics():
    assert ssvc.map_automatable({"x_opencti_ssvc_automatable": "no"}) [0:3:2] == ("no", False)
    au, why, confirm = ssvc.map_automatable({"x_opencti_cvss_vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
    assert au == "yes" and confirm
    au, _, confirm = ssvc.map_automatable({"x_opencti_cvss_vector_string": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"})
    assert au == "no" and confirm


def test_demo_feed(tmp_path):
    out = str(tmp_path / "feed.json")
    feed = run_demo(out)
    assert json.load(open(out)) == feed
    by = {i["cve"]: i for i in feed["items"]}
    assert feed["counts"] == {"zero_day": 1, "needs_evidence": 4, "watching": 0, "apps": 5}
    z = by["DEMO-2026-0001"]
    assert z["zero_day"] and z["synthetic"] and z["patch"]["status"] == "none"
    assert z["patch"]["next_check"] == "2026-12-22T10:45:00Z"  # re-checked hourly while exploited
    assert [h["ref"] for h in by["CVE-2026-142748"]["patch"]["hits"]] == ["KB5137282"]
    assert by["CVE-2026-17543"]["patch"]["hits"][0]["detail"].startswith("php8.3 8.3.6-0ubuntu0.24.04.11")
    assert by["CVE-2026-111497"]["patch"]["hits"][0]["ref"] == "USN-8956-1"
    assert [by[c]["ssvc"]["urgency"] for c in ("CVE-2026-142748", "CVE-2026-47291", "CVE-2026-17543", "CVE-2026-111497")] == \
        ["Immediate", "Out-of-cycle", "Scheduled", "Immediate"]
    case = by["CVE-2026-142748"]["lab_case"]
    assert case["miss"] == 1 and case["int"] == 1  # held until staging evidence is entered
    assert "token" not in json.dumps(feed).lower()


class _Stub:
    def __init__(self, **fns):
        self.__dict__.update(fns)


def test_opencti_source_call_shapes():
    from threat_watch.opencti_source import OpenCTISource
    calls = []
    label = _Stub(read=lambda **k: calls.append(("label", k)) or {"id": "lab-1"})
    sco = _Stub(list=lambda **k: calls.append(("sco", k)) or [
        {"id": "sw-1", "name": "php8.3", "version": "8.3.6", "objectLabel": [{"value": "ssvc-dr:watch"}]}])
    rel = _Stub(list=lambda **k: calls.append(("rel", k)) or [{"to": {"id": "v-1"}}, {"to": {"id": "v-1"}}])
    vul = _Stub(read=lambda **k: {"id": "v-1", "name": "CVE-2026-17543", "x_opencti_cisa_kev": False,
                                  "objectLabel": [], "externalReferences": [{"source_name": "cve", "url": "https://x"}]})
    src = OpenCTISource("http://o", "t", client=_Stub(label=label, stix_cyber_observable=sco,
                                                       stix_core_relationship=rel, vulnerability=vul))
    sw = src.watched_software("ssvc-dr:watch")
    assert sw[0]["labels"] == ["ssvc-dr:watch"] and sw[0]["version"] == "8.3.6"
    assert calls[1][1]["types"] == ["Software"]
    assert calls[1][1]["filters"]["filters"][0] == {"key": "objectLabel", "values": ["lab-1"]}
    vs = src.vulnerabilities_for("sw-1")
    assert len(vs) == 1 and vs[0]["name"] == "CVE-2026-17543"   # duplicate relationship ignored
    assert calls[2][1] == {"fromId": "sw-1", "relationship_type": "has", "toTypes": ["Vulnerability"], "getAll": True}


def test_check_reports_watch_list(monkeypatch):
    """--check reads version, user and the watch list through the same read-only calls."""
    import sys, types
    from threat_watch import check, config as config_mod, opencti_source

    fake_pycti = types.SimpleNamespace(__version__="6.9.12")
    monkeypatch.setitem(sys.modules, "pycti", fake_pycti)

    class Src:
        def __init__(self, *a, **k):
            self.api = types.SimpleNamespace(query=lambda q: {"data": {
                "about": {"version": "6.9.12"},
                "me": {"name": "ssvc-dr-watch", "capabilities": [{"name": "KNOWLEDGE"}, {"name": "KNOWLEDGE_KNUPDATE"}]}}})
        def watched_software(self, label):
            return [{"id": "s1", "name": "php8.3", "version": "8.3.6"}]
        def vulnerabilities_for(self, sid):
            return []
    monkeypatch.setattr(opencti_source, "OpenCTISource", Src)
    monkeypatch.setenv("OPENCTI_TOKEN", "x")
    cfg = config_mod.Config()
    lines = []
    rc = check.run(cfg, out=lines.append)
    text = "\n".join(lines)
    assert rc == 2
    assert "connected to OpenCTI 6.9.12" in text
    assert "CVE-2026-27960" in text
    assert "KNOWLEDGE_KNUPDATE" in text and "read-only service account" in text
    assert "no application has a 'has' relationship" in text


def test_opencti_ssvc_enum_values():
    """OpenCTI's CVE connector writes 'proof_of_concept'; the mapping must accept it."""
    from threat_watch import ssvc
    assert ssvc._idx(ssvc.EXPLOITATION, "proof_of_concept") == 1
    assert ssvc._idx(ssvc.EXPLOITATION, "poc") == 1
    assert ssvc._idx(ssvc.EXPLOITATION, "public_poc") == 1
    assert ssvc._idx(ssvc.HUMAN_IMPACT, "very-high") == 3


def test_feed_file_is_world_readable(tmp_path):
    import stat
    from threat_watch.engine import write_atomic
    p = tmp_path / "threat-watch.json"
    write_atomic(str(p), {"schema": "x"})
    assert stat.S_IMODE(p.stat().st_mode) == 0o644
