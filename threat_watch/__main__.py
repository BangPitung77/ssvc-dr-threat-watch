"""CLI.

  python -m threat_watch --config watch.yaml           run forever, every poll_minutes
  python -m threat_watch --config watch.yaml --once    one cycle (for cron or a systemd timer)
  python -m threat_watch --config watch.yaml --check   test the connection, token and watch list
  python -m threat_watch --demo --out demo-feed.json   offline demo from fixtures
"""
import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone

from . import config as config_mod
from .engine import run_cycle
from .store import Store

log = logging.getLogger("threat_watch")
HERE = os.path.dirname(os.path.abspath(__file__))
DEMO_DIR = os.path.join(HERE, "..", "fixtures", "demo")
NOTIFY = {"zero_day", "exploited", "patch_found"}


def notify(cfg, events):
    url = os.environ.get(cfg.webhook_url_env)
    hot = [e for e in events if e["kind"] in NOTIFY]
    if not url or not hot:
        return
    import requests
    text = "\n".join(f"[{e['kind'].replace('_', ' ')}] {e['cve']}: {e['detail']}" for e in hot)
    try:
        requests.post(url, json={"text": "SSVC-DR threat watch\n" + text}, timeout=15)
    except Exception as exc:  # a failed notification must not stop the watch
        log.warning("webhook failed: %s", exc)


def run_demo(out):
    from .demo import FakeOpenCTI, FixtureHttp
    cfg = config_mod.load(os.path.join(DEMO_DIR, "watch.yaml"))
    cfg.feed_path = out
    db = out + ".sqlite"
    if os.path.exists(db):
        os.remove(db)
    store = Store(db)
    http = FixtureHttp(os.path.join(DEMO_DIR, "http.json"))
    feed = None
    # Two cycles: the second one sees a vulnerability that appeared in between.
    for ts in ("2026-12-20T08:00:00Z", "2026-12-22T09:45:00Z"):
        now = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        src = FakeOpenCTI(os.path.join(DEMO_DIR, "opencti.json"), now)
        feed, events = run_cycle(cfg, src, http, store, now=now, demo=True)
        for e in events:
            log.info("%s %s %s", e["kind"], e["cve"], e["detail"])
    os.remove(db)
    return feed


def main(argv=None):
    p = argparse.ArgumentParser(prog="threat_watch")
    p.add_argument("--config", default="watch.yaml")
    p.add_argument("--once", action="store_true")
    p.add_argument("--demo", action="store_true")
    p.add_argument("--check", action="store_true", help="test the OpenCTI connection and exit")
    p.add_argument("--out", default="demo-feed.json")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if a.demo:
        feed = run_demo(a.out)
        print(json.dumps(feed["counts"]))
        return 0

    cfg = config_mod.load(a.config)
    if a.check:
        from .check import run as run_check
        return run_check(cfg)

    from .opencti_source import OpenCTISource
    from .sources import Http
    src = OpenCTISource(cfg.opencti_url, cfg.opencti_token, cfg.opencti_verify_tls)
    http = Http(cfg.user_agent, nvd_api_key=os.environ.get(cfg.nvd_api_key_env))
    store = Store(cfg.db_path)
    while True:
        feed, events = run_cycle(cfg, src, http, store)
        for e in events:
            log.info("%s %s %s", e["kind"], e["cve"], e["detail"])
        notify(cfg, events)
        log.info("feed written: %s %s", cfg.feed_path, json.dumps(feed["counts"]))
        if a.once:
            return 0
        time.sleep(max(1, cfg.poll_minutes) * 60)


if __name__ == "__main__":
    sys.exit(main())
