"""Public sources: the CISA KEV catalogue and the patch finders.

Each finder returns PatchHit records. A hit is "fix" when the source names a
fixed version or update for this asset's platform, and "advisory" when it only
points at a vendor advisory or patch reference.
"""
import json
import time
import urllib.parse
from dataclasses import asdict, dataclass

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
OSV_QUERY = "https://api.osv.dev/v1/query"
MSRC_UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates('{cve}')"
NVD_CVE = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"


class Http:
    """Small JSON client with retries. Returns None on 404."""

    def __init__(self, user_agent, timeout=30, nvd_api_key=None):
        import requests
        self.s = requests.Session()
        self.s.headers.update({"User-Agent": user_agent, "Accept": "application/json"})
        self.timeout = timeout
        self.nvd_api_key = nvd_api_key

    def get_json(self, url, headers=None):
        return self._req("GET", url, headers=headers)

    def post_json(self, url, body):
        return self._req("POST", url, body=body)

    def _req(self, method, url, headers=None, body=None):
        h = dict(headers or {})
        if url.startswith("https://services.nvd.nist.gov") and self.nvd_api_key:
            h["apiKey"] = self.nvd_api_key
        for attempt in range(3):
            r = self.s.request(method, url, headers=h, json=body, timeout=self.timeout)
            if r.status_code == 404:
                return None
            if r.status_code in (429, 503):
                time.sleep(6 * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json()
        r.raise_for_status()


@dataclass
class PatchHit:
    source: str
    kind: str            # "fix" or "advisory"
    ref: str             # USN, KB, OSV id or advisory title
    url: str
    detail: str = ""     # fixed version, product name
    published: str = ""

    def as_dict(self):
        return asdict(self)


class Kev:
    def __init__(self, http):
        self.http = http
        self.by_cve = {}

    def load(self):
        data = self.http.get_json(KEV_URL) or {}
        self.by_cve = {v["cveID"]: v for v in data.get("vulnerabilities", []) if v.get("cveID")}
        return self


def _platform(sw, asset):
    return (asset or {}).get("platform") or ""


class OsvUbuntu:
    """Ubuntu fixes through OSV (UBUNTU-CVE-... records). Ubuntu asks that its own
    JSON API not be used in automation, so OSV is the source here."""
    name = "OSV (Ubuntu)"

    def applies(self, sw, asset):
        return _platform(sw, asset).startswith("Ubuntu:")

    def find(self, http, cve, sw, asset):
        rec = http.get_json(OSV_VULN.format(id="UBUNTU-" + cve))
        if not rec:
            return []
        eco, pkg = _platform(sw, asset), (asset or {}).get("package") or sw["name"]
        hits = []
        for aff in rec.get("affected", []):
            p = aff.get("package", {})
            if p.get("ecosystem") != eco or p.get("name") != pkg:
                continue
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if ev.get("fixed"):
                        hits.append(PatchHit(self.name, "fix", rec.get("id", ""),
                                             f"https://osv.dev/vulnerability/{rec.get('id', '')}",
                                             f"{pkg} {ev['fixed']} ({eco})", rec.get("modified", "")))
        for ref in rec.get("references", []):
            if "/security/notices/USN-" in ref.get("url", ""):
                usn = ref["url"].rstrip("/").split("/")[-1]
                for h in hits:
                    h.ref = usn
                    h.url = ref["url"]
        return hits


class Msrc:
    """Microsoft fixes from the MSRC CVRF API (no key needed)."""
    name = "MSRC"

    def applies(self, sw, asset):
        return "microsoft" in sw.get("vendor", "").lower() or bool((asset or {}).get("msrc_products"))

    def find(self, http, cve, sw, asset):
        upd = http.get_json(MSRC_UPDATES.format(cve=cve)) or {}
        keys = [k.lower() for k in (asset or {}).get("msrc_products", [])]
        hits = []
        for u in upd.get("value", []):
            doc = http.get_json(u["CvrfUrl"]) or {}
            names = {p["ProductID"]: p["Value"] for p in doc.get("ProductTree", {}).get("FullProductName", [])}
            for v in doc.get("Vulnerability", []):
                if v.get("CVE") != cve:
                    continue
                for rem in v.get("Remediations", []):
                    if rem.get("Type") != 2:      # 2 = Vendor Fix
                        continue
                    prods = [names.get(pid, pid) for pid in rem.get("ProductID", [])]
                    match = [p for p in prods if all(k in p.lower() for k in keys)] if keys else prods
                    if not match:
                        continue
                    kb = rem.get("Description", {}).get("Value", "")
                    hits.append(PatchHit(self.name, "fix", ("KB" + kb) if kb.isdigit() else kb,
                                         rem.get("URL", ""), "; ".join(match[:3]),
                                         u.get("InitialReleaseDate", "")))
        return hits


class OsvPackage:
    """Fixed versions for packages identified by purl (npm, PyPI, Maven, Go, ...)."""
    name = "OSV"

    def applies(self, sw, asset):
        purl = sw.get("purl") or (asset or {}).get("purl", "")
        return purl.startswith("pkg:") and not purl.startswith("pkg:generic/")

    def find(self, http, cve, sw, asset):
        purl = (sw.get("purl") or (asset or {}).get("purl", "")).split("@")[0]
        res = http.post_json(OSV_QUERY, {"package": {"purl": purl}, "version": sw.get("version", "")}) or {}
        hits = []
        for rec in res.get("vulns", []):
            if cve not in [rec.get("id")] + rec.get("aliases", []):
                continue
            for aff in rec.get("affected", []):
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if ev.get("fixed"):
                            hits.append(PatchHit(self.name, "fix", rec["id"], f"https://osv.dev/vulnerability/{rec['id']}",
                                                 f"{purl} {ev['fixed']}", rec.get("modified", "")))
        return hits


class NvdRefs:
    """Patch and vendor-advisory references from NVD. Advisory only: it does not
    say which update fixes this asset."""
    name = "NVD"

    def applies(self, sw, asset):
        return True

    def find(self, http, cve, sw, asset):
        res = http.get_json(NVD_CVE.format(cve=urllib.parse.quote(cve))) or {}
        hits = []
        for item in res.get("vulnerabilities", []):
            for ref in item.get("cve", {}).get("references", []):
                tags = ref.get("tags", [])
                if "Patch" in tags or "Vendor Advisory" in tags:
                    hits.append(PatchHit(self.name, "advisory", ", ".join(tags), ref["url"]))
        return hits


def finders(cfg):
    out = []
    if cfg.sources.get("osv", True):
        out += [OsvUbuntu(), OsvPackage()]
    if cfg.sources.get("msrc", True):
        out.append(Msrc())
    if cfg.sources.get("nvd", True):
        out.append(NvdRefs())
    return out


def dumps(o):
    return json.dumps(o, ensure_ascii=False, sort_keys=True)
