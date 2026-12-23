"""One watch cycle: read OpenCTI, detect new and newly exploited vulnerabilities,
search for patches, and write the feed that the lab's Threat watch tab reads."""
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone

from . import ssvc
from .sources import Kev, finders

FEED_SCHEMA = "ssvc-dr-threat-watch/1"


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def run_cycle(cfg, src, http, store, now=None, demo=False):
    now = now or datetime.now(timezone.utc)
    t = iso(now)
    status, events = {}, []

    kev = Kev(http)
    if cfg.sources.get("kev", True):
        try:
            kev.load()
            status["CISA KEV"] = ("ok", f"{len(kev.by_cve)} entries")
        except Exception as e:  # keep going: OpenCTI may carry the KEV flag too
            status["CISA KEV"] = ("error", str(e)[:160])

    try:
        software = src.watched_software(cfg.watch_label)
        status["OpenCTI"] = ("ok", f"{len(software)} watched applications")
    except Exception as e:
        status["OpenCTI"] = ("error", str(e)[:160])
        software = []

    for sw in software:
        store.put_software(sw, t)
        for v in src.vulnerabilities_for(sw["id"]):
            cve = v["name"]
            kev_e = kev.by_cve.get(cve)
            ex, ex_src = ssvc.map_exploitation(v, kev_e, cfg)
            prev = store.get_vuln(v["id"])
            store.put_vuln(v, ex, ex_src, kev_e, t)
            if prev is None:
                events.append(store.add_event(t, "new", cve, sw["id"], f"New in OpenCTI for {sw['name']}"))
            elif prev["exploitation"] != "active" and ex == "active":
                events.append(store.add_event(t, "exploited", cve, sw["id"], "; ".join(ex_src)))
            store.ensure_link(sw["id"], v["id"], t)

    sw_by_id, vulns = store.software(), store.vulns()
    for link in store.links():
        sw, v = sw_by_id.get(link["sw_id"]), vulns.get(link["vuln_id"])
        if not sw or not v or (link["next_check"] and parse(link["next_check"]) > now):
            continue
        asset = cfg.asset_for(sw) or {}
        hits = []
        for f in finders(cfg):
            if not f.applies(sw, asset):
                continue
            try:
                hits += [h.as_dict() for h in f.find(http, v["cve"], sw, asset)]
                status.setdefault(f.name, ("ok", "checked"))
            except Exception as e:
                status[f.name] = ("error", str(e)[:160])
        pstat = "fix" if any(h["kind"] == "fix" for h in hits) else "advisory" if hits else "none"
        if pstat == "fix" and link["patch_status"] != "fix":
            refs = ", ".join(sorted({h["ref"] for h in hits if h["kind"] == "fix"}))
            events.append(store.add_event(t, "patch_found", v["cve"], sw["id"], refs))
        exploited = v["exploitation"] == "active"
        zero_day = exploited and pstat != "fix"
        zsince = link["zero_day_since"]
        if zero_day and not zsince:
            zsince = t
            events.append(store.add_event(t, "zero_day", v["cve"], sw["id"],
                                          f"Exploited and no fix found yet for {sw['name']}"))
        if not zero_day:
            zsince = None
        hours = cfg.zero_day_recheck_hours if zero_day else 24 if pstat == "fix" else cfg.patch_recheck_hours
        store.update_link(sw["id"], v["id"], patch_status=pstat, hits=hits, last_check=t,
                          next_check=iso(now + timedelta(hours=hours)), zero_day_since=zsince)
    store.commit()

    feed = build_feed(cfg, store, now, status, demo)
    write_atomic(cfg.feed_path, feed)
    return feed, events


def post_deploy_steps(sw, v, asset, exposure):
    steps = ["Confirm that the fixed version is installed and running."]
    vendor = (sw.get("vendor") or "").lower()
    platform = asset.get("platform", "")
    if "microsoft" in vendor:
        steps.append("Reboot the host and confirm the reboot before closing the record.")
    elif platform.startswith("Ubuntu:"):
        steps.append("Restart every service that loads the package (needrestart lists them).")
    if asset.get("kind") == "library" or str(sw.get("name", "")).startswith("lib"):
        steps.append("Find bundled copies of the library (containers, language runtimes) and update them too.")
    if v["exploitation"] == "active" and exposure == "open":
        steps.append("Check for compromise before closing the record, and rotate secrets the flaw could expose.")
    steps += asset.get("post_deploy", [])
    return steps


def build_feed(cfg, store, now, status, demo=False):
    sw_by_id, vulns = store.software(), store.vulns()
    evs = store.events()
    items = []
    for link in store.links():
        sw, v = sw_by_id.get(link["sw_id"]), vulns.get(link["vuln_id"])
        if not sw or not v:
            continue
        d = v["data"]
        asset = cfg.asset_for(sw) or {}
        au, au_src, au_assumed = ssvc.map_automatable(d)
        ctx = ssvc.map_context(sw, cfg)
        sx, sx_src, sx_assumed = ctx["exposure"]
        hi, hi_src, hi_assumed = ctx["human_impact"]
        urg, row = ssvc.urgency(v["exploitation"], sx, au, hi)
        pstat = link["patch_status"]
        zero_day = v["exploitation"] == "active" and pstat != "fix"
        fixes = [h for h in link["hits"] if h["kind"] == "fix"]
        state = ("zero-day" if zero_day else "needs-evidence" if pstat == "fix"
                 else "advisory" if pstat == "advisory" else "watching")
        timeline = []
        if d.get("created_at"):
            timeline.append({"ts": d["created_at"], "what": "Vulnerability created in OpenCTI"})
        if v["kev"]:
            timeline.append({"ts": v["kev"].get("dateAdded", "") + "T00:00:00Z",
                             "what": f"Added to CISA KEV (due {v['kev'].get('dueDate', '?')})"})
        for h in fixes:
            if h.get("published"):
                timeline.append({"ts": h["published"], "what": f"Fix released: {h['ref']} ({h['source']})"})
        for e in reversed(evs):  # oldest first, so same-second events keep their order
            if e["cve"] == v["cve"] and e["sw_id"] == sw["id"]:
                timeline.append({"ts": e["ts"], "what": f"Worker: {e['kind'].replace('_', ' ')}: {e['detail']}"})
        timeline.sort(key=lambda x: x["ts"])
        fix_ref = ", ".join(sorted({h["ref"] for h in fixes})) or "no fix yet"
        items.append({
            "id": f"{v['cve']}@{sw['id']}",
            "cve": v["cve"],
            "title": (d.get("description") or "").split(". ")[0][:160],
            "synthetic": "synthetic" in [l.lower() for l in d.get("labels", [])],
            "software": {k: sw.get(k) for k in ("id", "name", "vendor", "version")} | {
                "host": asset.get("host", ""), "platform": asset.get("platform", "")},
            "cvss": d.get("x_opencti_cvss_base_score"),
            "cvss_vector": d.get("x_opencti_cvss_vector_string"),
            "epss": d.get("x_opencti_epss_score"),
            "kev": v["kev"] and {k: v["kev"].get(k) for k in ("dateAdded", "dueDate", "knownRansomwareCampaignUse")},
            "ssvc": {
                "exploitation": {"value": v["exploitation"], "why": v["exploitation_src"]},
                "exposure": {"value": sx, "why": sx_src, "confirm": sx_assumed},
                "automatable": {"value": au, "why": au_src, "confirm": au_assumed},
                "human_impact": {"value": hi, "why": hi_src, "confirm": hi_assumed},
                "urgency": urg, "cert_row": row,
            },
            "patch": {"status": pstat, "hits": link["hits"], "last_check": link["last_check"],
                      "next_check": link["next_check"]},
            "zero_day": zero_day, "zero_day_since": link["zero_day_since"],
            "state": state,
            "timeline": timeline,
            "post_deploy": post_deploy_steps(sw, v, asset, sx),
            "lab_case": {
                "ex": ssvc.EXPLOITATION.index(v["exploitation"]), "sx": ssvc.EXPOSURE.index(sx),
                "au": ssvc.AUTOMATABLE.index(au), "hi": ssvc.HUMAN_IMPACT.index(hi),
                "S": 0, "F": 0, "D": 0, "ai": 0, "int": 1, "reg": 0, "miss": 1,
                "patch": f"{fix_ref} ({v['cve']})",
                "system": " ".join(x for x in (asset.get("host"), sw.get("name"), sw.get("version")) if x),
            },
        })
    order = {"zero-day": 0, "needs-evidence": 1, "advisory": 2, "watching": 3}
    urg_rank = {"Immediate": 0, "Out-of-cycle": 1, "Scheduled": 2, "Defer": 3}
    items.sort(key=lambda i: (order[i["state"]], urg_rank[i["ssvc"]["urgency"]], -(i["cvss"] or 0)))
    apps = []
    for sid, sw in sw_by_id.items():
        ls = [l for l in store.links() if l["sw_id"] == sid]
        asset = cfg.asset_for(sw) or {}
        apps.append({"id": sid, "name": sw["name"], "vendor": sw.get("vendor"), "version": sw.get("version"),
                     "host": asset.get("host", ""), "platform": asset.get("platform", ""),
                     "open": sum(1 for l in ls if l["patch_status"] != "fix"),
                     "total": len(ls),
                     "last_check": max((l["last_check"] or "" for l in ls), default=""),
                     "next_check": min((l["next_check"] or "" for l in ls if l["next_check"]), default="")})
    return {
        "schema": FEED_SCHEMA, "generated_at": iso(now), "demo": demo,
        "opencti": {"host": cfg.opencti_url.split("//")[-1].split("/")[0], "watch_label": cfg.watch_label},
        "sources": [{"name": k, "status": s, "detail": d} for k, (s, d) in status.items()],
        "counts": {
            "zero_day": sum(i["state"] == "zero-day" for i in items),
            "needs_evidence": sum(i["state"] == "needs-evidence" for i in items),
            "watching": sum(i["state"] in ("watching", "advisory") for i in items),
            "apps": len(apps),
        },
        "items": items, "software": sorted(apps, key=lambda a: a["name"].lower()),
        "events": evs[:50],
    }


def write_atomic(path, obj):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".feed-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    # mkstemp creates 0600; the web server that serves the feed runs as another user.
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
