"""Register your applications in OpenCTI so the threat watch can follow them.

For each entry of the `assets` list in watch.yaml, this tool:
  1. creates the Software observable (name, vendor, version, cpe, purl), or finds it if it exists;
  2. adds the watch label (default `ssvc-dr:watch`) and, when given, `exposure:<value>` and `impact:<value>`;
  3. links it with a "has" relationship to each CVE listed under `cves:`, creating a bare
     Vulnerability when OpenCTI does not have it yet (the CVE or KEV connector fills it in later).

It prints the plan and writes nothing unless you pass --apply.

Writing needs an account that may create knowledge, read from OPENCTI_SEED_TOKEN.
Never give it the worker's read-only token, and never the other way round.

    python tools/seed_assets.py --config watch.yaml            # show the plan
    python tools/seed_assets.py --config watch.yaml --apply    # write it to OpenCTI
    python tools/seed_assets.py --config deploy/watch.yaml --url http://localhost:8080 --apply   # Docker stack
"""
import argparse
import os
import sys

import yaml

LABEL_COLOURS = {"ssvc-dr:watch": "#e8590c", "exposure": "#1c7ed6", "impact": "#7048e8"}
FILTER = lambda key, value: {"mode": "and", "filters": [{"key": key, "values": [value]}], "filterGroups": []}


def plan(cfg):
    """Turn watch.yaml into a list of steps; no network."""
    watch_label = (cfg.get("opencti") or {}).get("watch_label", "ssvc-dr:watch")
    steps = []
    for a in cfg.get("assets") or []:
        if not a.get("name"):
            raise SystemExit("Every asset needs a name.")
        labels = [watch_label]
        if a.get("exposure"):
            labels.append("exposure:" + str(a["exposure"]).strip().lower())
        if a.get("human_impact"):
            labels.append("impact:" + str(a["human_impact"]).strip().lower().replace(" ", "-"))
        data = {"type": "software", "name": a["name"]}
        for key, field in (("vendor", "vendor"), ("version", "version"), ("cpe", "cpe"), ("purl", "x_opencti_purl")):
            if a.get(key):
                data[field] = str(a[key])
        cves = [str(c).strip().upper() for c in a.get("cves") or []]
        steps.append({"software": data, "labels": labels, "cves": cves, "host": a.get("host", "")})
    return steps


def describe(steps, out=print):
    for s in steps:
        sw = s["software"]
        out(f"Software {sw['name']} {sw.get('version', '')}".rstrip() + (f" ({s['host']})" if s["host"] else ""))
        out("  labels: " + ", ".join(s["labels"]))
        out("  has: " + (", ".join(s["cves"]) if s["cves"] else "(no CVE listed)"))


def apply(api, steps, out=print):
    label_ids = {}

    def label_id(value):
        if value not in label_ids:
            colour = LABEL_COLOURS.get(value) or LABEL_COLOURS.get(value.split(":")[0], "#868e96")
            lab = api.label.read_or_create_unchecked(value=value, color=colour)
            if not lab:
                raise SystemExit(f"Could not read or create label '{value}': this account may not create labels.")
            label_ids[value] = lab["id"]
        return label_ids[value]

    for s in steps:
        ids = [label_id(v) for v in s["labels"]]
        sw = api.stix_cyber_observable.create(observableData=dict(s["software"]), objectLabel=ids)
        if not sw or not sw.get("id"):
            raise SystemExit(f"OpenCTI did not return the Software '{s['software']['name']}'.")
        for lid in ids:  # make sure an existing observable gets the labels too
            api.stix_cyber_observable.add_label(id=sw["id"], label_id=lid)
        out(f"OK  Software {s['software']['name']} -> {sw['id']}")
        for cve in s["cves"]:
            vuln = api.vulnerability.read(filters=FILTER("name", cve))
            if not vuln:
                vuln = api.vulnerability.create(name=cve)
                out(f"    created Vulnerability {cve}")
            api.stix_core_relationship.create(fromId=sw["id"], toId=vuln["id"], relationship_type="has")
            out(f"    has {cve}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--config", default="watch.yaml")
    p.add_argument("--apply", action="store_true", help="write to OpenCTI (default: show the plan only)")
    p.add_argument("--url", help="OpenCTI address, if not the one in the config (e.g. http://localhost:8080 from the host)")
    a = p.parse_args(argv)
    with open(a.config, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    steps = plan(cfg)
    if not steps:
        print("No assets in", a.config)
        return 1
    describe(steps)
    if not a.apply:
        print("\nNothing written. Run again with --apply to create these in OpenCTI.")
        return 0
    token = os.environ.get("OPENCTI_SEED_TOKEN")
    if not token:
        print("Set OPENCTI_SEED_TOKEN to the token of an account that may create knowledge.", file=sys.stderr)
        return 1
    oc = cfg.get("opencti") or {}
    from pycti import OpenCTIApiClient
    api = OpenCTIApiClient(a.url or oc.get("url", "http://localhost:8080"), token,
                           ssl_verify=oc.get("verify_tls", True), log_level="error")
    apply(api, steps)
    return 0


if __name__ == "__main__":
    sys.exit(main())
