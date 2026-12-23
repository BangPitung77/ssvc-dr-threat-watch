"""Connection check: python -m threat_watch --config watch.yaml --check

Reads only. Prints what the worker would see and what to fix before the first cycle.
"""
import logging
import re

ME_QUERY = "query { about { version } me { name user_email capabilities { name } } }"
# Capabilities a read-only watch user should not hold (names as OpenCTI reports them).
WRITE_HINTS = ("BYPASS", "KNUPDATE", "KNDELETE", "SETTINGS", "SET_ACCESSES")


def _ver(text):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _advisories(version):
    v = _ver(version)
    notes = []
    # CVE-2026-27960 (CVSS 9.8): unauthenticated API access as any user, 6.6.0 to 6.9.12; fixed in 6.9.13.
    if v and (6, 6, 0) <= v <= (6, 9, 12):
        notes.append("This version is affected by CVE-2026-27960 (API access as any user, CVSS 9.8). Upgrade before connecting anything.")
    return notes


def run(cfg, out=print):
    ok = True
    out(f"OpenCTI URL: {cfg.opencti_url}")
    out(f"TLS verification: {cfg.opencti_verify_tls}")
    try:
        import pycti
        out(f"pycti: {pycti.__version__}")
    except Exception as exc:
        out(f"FAIL  pycti is not installed ({exc}). Run: pip install pycti==<your OpenCTI version>")
        return 1

    from .opencti_source import OpenCTISource
    logging.disable(logging.CRITICAL)  # pycti logs a full traceback on failure; the summary below is enough
    try:
        src = OpenCTISource(cfg.opencti_url, cfg.opencti_token, cfg.opencti_verify_tls)
    except Exception as exc:
        logging.disable(logging.NOTSET)
        out(f"FAIL  could not connect: {exc}")
        out("      Check: the URL opens from this machine; the token is current and not revoked;")
        out("      the user's role has 'Allow token usage'; a private CA needs verify_tls: /path/to/ca.pem.")
        return 1
    logging.disable(logging.NOTSET)

    try:
        data = src.api.query(ME_QUERY)["data"]
    except Exception:
        data = src.api.query("query { about { version } me { name user_email } }")["data"]
    version = (data.get("about") or {}).get("version", "?")
    me = data.get("me") or {}
    out(f"OK    connected to OpenCTI {version} as '{me.get('name')}'")
    if pycti.__version__ != version:
        out(f"WARN  pycti {pycti.__version__} differs from the platform {version}. Install pycti=={version}.")
    for note in _advisories(version):
        ok = False
        out("WARN  " + note)

    caps = [c.get("name", "") for c in me.get("capabilities") or [] if isinstance(c, dict)]
    if caps:
        risky = sorted({c for c in caps if any(h in c for h in WRITE_HINTS)})
        out("      capabilities: " + ", ".join(sorted(caps)))
        if risky:
            out("WARN  this user can change data (" + ", ".join(risky) + "). Use a read-only service account.")

    software = src.watched_software(cfg.watch_label)
    if not software:
        out(f"WARN  no Software observable carries the label '{cfg.watch_label}' (or the label does not exist yet).")
        return 1
    out(f"OK    {len(software)} watched application(s)")
    linked = 0
    for sw in software[:25]:
        vulns = src.vulnerabilities_for(sw["id"])
        linked += bool(vulns)
        out(f"      {sw['name']} {sw['version']}: {len(vulns)} linked vulnerability(ies)")
    if not linked:
        out("WARN  no application has a 'has' relationship to a Vulnerability, so the watch list stays empty.")
        ok = False
    if len(software) > 25:
        out(f"      (checked the first 25 of {len(software)})")
    out("Done. Nothing was written to OpenCTI." if ok else "Done with warnings. Nothing was written to OpenCTI.")
    return 0 if ok else 2
