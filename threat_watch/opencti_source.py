"""Read-only access to OpenCTI through pycti.

The worker never writes to OpenCTI. It reads:
  - Software observables that carry the watch label (your application list);
  - Vulnerabilities linked to them by a "has" relationship (Software -> Vulnerability);
  - the CVSS, EPSS, CISA KEV and CISA SSVC fields OpenCTI stores on each vulnerability.

Tested against recorded fixtures only. Field names follow pycti 7.261215.0;
check them on the first run against your instance (see README, "First run").
"""

VULN_FIELDS = (
    "id", "name", "description", "created_at", "updated_at",
    "x_opencti_cvss_base_score", "x_opencti_cvss_base_severity", "x_opencti_cvss_vector_string",
    "x_opencti_cvss_v4_base_score", "x_opencti_epss_score", "x_opencti_epss_percentile",
    "x_opencti_cisa_kev", "x_opencti_ssvc_exploitation", "x_opencti_ssvc_automatable",
    "x_opencti_ssvc_technical_impact", "x_opencti_first_seen_active",
)


def _labels(obj):
    out = []
    for lab in obj.get("objectLabel") or []:
        out.append(lab.get("value") if isinstance(lab, dict) else str(lab))
    return [l for l in out if l]


def _refs(obj):
    refs = []
    for r in obj.get("externalReferences") or []:
        if isinstance(r, dict) and r.get("url"):
            refs.append({"source": r.get("source_name", ""), "url": r["url"]})
    return refs


def normalise_software(o):
    return {
        "id": o.get("id"),
        "name": o.get("name") or o.get("x_opencti_product") or o.get("observable_value"),
        "vendor": o.get("vendor") or "",
        "version": o.get("version") or "",
        "cpe": o.get("cpe") or "",
        "purl": o.get("x_opencti_purl") or "",
        "labels": _labels(o),
    }


def normalise_vuln(o):
    v = {k: o.get(k) for k in VULN_FIELDS}
    v["labels"] = _labels(o)
    v["references"] = _refs(o)
    return v


class OpenCTISource:
    def __init__(self, url, token, verify_tls=True, client=None):
        if client is None:
            from pycti import OpenCTIApiClient  # imported here so tests run without pycti
            client = OpenCTIApiClient(url, token, ssl_verify=verify_tls, log_level="error")
        self.api = client
        self.url = url

    def _label_id(self, value):
        lab = self.api.label.read(filters={
            "mode": "and", "filters": [{"key": "value", "values": [value]}], "filterGroups": []})
        return lab["id"] if lab else None

    def watched_software(self, label_value):
        label_id = self._label_id(label_value)
        if not label_id:
            return []
        rows = self.api.stix_cyber_observable.list(
            types=["Software"],
            filters={"mode": "and", "filters": [{"key": "objectLabel", "values": [label_id]}], "filterGroups": []},
            getAll=True,
        )
        return [normalise_software(o) for o in rows or []]

    def vulnerabilities_for(self, software_id):
        rels = self.api.stix_core_relationship.list(
            fromId=software_id, relationship_type="has", toTypes=["Vulnerability"], getAll=True) or []
        seen, out = set(), []
        for rel in rels:
            target = rel.get("to") or {}
            vid = target.get("id")
            if not vid or vid in seen:
                continue
            seen.add(vid)
            full = self.api.vulnerability.read(id=vid)
            if full:
                out.append(normalise_vuln(full))
        return out
