"""SSVC Deployer urgency and the mapping from threat intelligence to its inputs.

The table is the CERT/CC Deployer decision table v1.0.0
(deployer_patch_application_priority_1_0_0.csv), encoded in the same row
order as the SSVC-DR lab: index = ex*24 + sx*8 + au*4 + hi.
The 22 Dec 2026 simulation checked it against the CSV: 72 of 72 rows match.

Every mapped value carries its provenance, because Exposure and Human Impact
depend on the deployment and Automatable may come from a heuristic. The lab
shows these so that an analyst can confirm or correct them.
"""

EXPLOITATION = ["none", "public poc", "active"]
EXPOSURE = ["small", "controlled", "open"]
AUTOMATABLE = ["no", "yes"]
HUMAN_IMPACT = ["low", "medium", "high", "very high"]

_TABLE = "ddssdsssdsssssssdssssssodsssssssdssssssosssossoossoosooossoooooosooiooii"
OUTCOME = {"d": "Defer", "s": "Scheduled", "o": "Out-of-cycle", "i": "Immediate"}


def urgency(ex, sx, au, hi):
    """Return (outcome label, CERT/CC row) for value names or indices."""
    ex = _idx(EXPLOITATION, ex)
    sx = _idx(EXPOSURE, sx)
    au = _idx(AUTOMATABLE, au)
    hi = _idx(HUMAN_IMPACT, hi)
    row = ex * 24 + sx * 8 + au * 4 + hi
    return OUTCOME[_TABLE[row]], row


def _idx(values, v):
    if isinstance(v, int):
        if 0 <= v < len(values):
            return v
        raise ValueError(f"index {v} out of range for {values}")
    key = str(v).strip().lower().replace("_", " ")
    # OpenCTI stores the CISA value "poc" as "proof_of_concept" (SsvcExploitation enum).
    if key in ("poc", "proof of concept", "proof-of-concept"):
        key = "public poc"
    if key == "very-high":
        key = "very high"
    if key not in values:
        raise ValueError(f"unknown value {v!r}; expected one of {values}")
    return values.index(key)


def _label_set(vuln):
    return {str(l).lower() for l in vuln.get("labels", [])}


def map_exploitation(vuln, kev_entry, cfg):
    """Highest exploitation state across all signals, with every signal listed."""
    signals = []
    labels = _label_set(vuln)
    if vuln.get("x_opencti_cisa_kev"):
        signals.append(("active", "CISA KEV flag in OpenCTI"))
    if kev_entry:
        signals.append(("active", f"CISA KEV catalogue, added {kev_entry.get('dateAdded', '?')}"))
    for lab in cfg.zero_day_labels:
        if lab.lower() in labels:
            signals.append(("active", f"OpenCTI label '{lab}'"))
    rec = (vuln.get("x_opencti_ssvc_exploitation") or "").strip().lower()
    if rec in EXPLOITATION:
        signals.append((rec, "CISA SSVC record in OpenCTI"))
    for lab in cfg.poc_labels:
        if lab.lower() in labels:
            signals.append(("public poc", f"OpenCTI label '{lab}'"))
    if not signals:
        return "none", ["No exploitation signal in OpenCTI or the KEV catalogue"]
    best = max(signals, key=lambda s: EXPLOITATION.index(s[0]))[0]
    return best, [f"{v}: {src}" for v, src in signals]


def map_automatable(vuln):
    rec = (vuln.get("x_opencti_ssvc_automatable") or "").strip().lower()
    if rec in AUTOMATABLE:
        return rec, "CISA SSVC record in OpenCTI", False
    vec = vuln.get("x_opencti_cvss_vector_string") or ""
    parts = dict(p.split(":", 1) for p in vec.split("/")[1:] if ":" in p)
    if parts:
        auto = parts.get("AV") == "N" and parts.get("PR") == "N" and parts.get("UI") == "N"
        return ("yes" if auto else "no"), f"Heuristic from CVSS vector {vec}; confirm", True
    return "no", "No CVSS vector or SSVC record; assumed no, confirm", True


def map_context(software, cfg):
    """Exposure and Human Impact for one asset: OpenCTI labels, then watch.yaml, then defaults."""
    labels = _label_set(software)
    out = {}
    for key, prefix, values in (("exposure", "exposure:", EXPOSURE), ("human_impact", "impact:", HUMAN_IMPACT)):
        val, src, assumed = None, None, False
        for lab in labels:
            if lab.startswith(prefix) and lab[len(prefix):].replace("-", " ") in values:
                val, src = lab[len(prefix):].replace("-", " "), f"OpenCTI label '{lab}'"
        asset = cfg.asset_for(software)
        if val is None and asset and asset.get(key):
            val, src = str(asset[key]).lower(), "watch.yaml asset entry"
        if val is None:
            val, src, assumed = cfg.defaults[key], "Default in watch.yaml; confirm", True
        out[key] = (val, src, assumed)
    return out
