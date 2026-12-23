"""Configuration: watch.yaml plus environment variables for secrets."""
import os
from dataclasses import dataclass, field

import yaml


@dataclass
class Config:
    opencti_url: str = "http://localhost:8080"
    opencti_token_env: str = "OPENCTI_TOKEN"
    opencti_verify_tls: bool = True
    watch_label: str = "ssvc-dr:watch"
    poll_minutes: int = 15
    patch_recheck_hours: float = 6
    zero_day_recheck_hours: float = 1
    zero_day_labels: list = field(default_factory=lambda: ["zero-day", "0day", "exploited-in-the-wild"])
    poc_labels: list = field(default_factory=lambda: ["exploit-public", "poc-public"])
    sources: dict = field(default_factory=lambda: {"kev": True, "osv": True, "msrc": True, "nvd": True})
    nvd_api_key_env: str = "NVD_API_KEY"
    defaults: dict = field(default_factory=lambda: {"exposure": "controlled", "human_impact": "medium"})
    assets: list = field(default_factory=list)
    feed_path: str = "threat-watch.json"
    db_path: str = "threat-watch.sqlite"
    webhook_url_env: str = "TW_WEBHOOK_URL"
    user_agent: str = "ssvc-dr-threat-watch/0.1"

    @property
    def opencti_token(self):
        tok = os.environ.get(self.opencti_token_env, "")
        if not tok:
            raise SystemExit(f"Set the OpenCTI API token in the {self.opencti_token_env} environment variable.")
        return tok

    def asset_for(self, software):
        """Match a watch.yaml asset entry by OpenCTI id, else by name (and version when given)."""
        for a in self.assets:
            if a.get("opencti_id") and a["opencti_id"] == software.get("id"):
                return a
        for a in self.assets:
            if a.get("name", "").lower() == str(software.get("name", "")).lower():
                if not a.get("version") or a["version"] == software.get("version"):
                    return a
        return None


def load(path):
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    cfg = Config()
    oc = raw.get("opencti", {})
    cfg.opencti_url = oc.get("url", cfg.opencti_url).rstrip("/")
    cfg.opencti_token_env = oc.get("token_env", cfg.opencti_token_env)
    cfg.opencti_verify_tls = oc.get("verify_tls", cfg.opencti_verify_tls)
    cfg.watch_label = oc.get("watch_label", cfg.watch_label)
    w = raw.get("watch", {})
    for k in ("poll_minutes", "patch_recheck_hours", "zero_day_recheck_hours", "zero_day_labels", "poc_labels"):
        if k in w:
            setattr(cfg, k, w[k])
    cfg.sources.update(raw.get("sources", {}))
    cfg.defaults.update(raw.get("defaults", {}))
    cfg.assets = raw.get("assets", []) or []
    out = raw.get("output", {})
    cfg.feed_path = out.get("feed_path", cfg.feed_path)
    cfg.db_path = out.get("db_path", cfg.db_path)
    cfg.webhook_url_env = out.get("webhook_url_env", cfg.webhook_url_env)
    return cfg
