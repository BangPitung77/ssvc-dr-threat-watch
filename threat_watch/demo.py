"""Offline stand-ins for OpenCTI and the public APIs, driven by recorded fixtures.
Used by --demo and the tests. Nothing here touches the network."""
import json
from datetime import datetime, timezone


class FakeOpenCTI:
    def __init__(self, path, now=None):
        with open(path, encoding="utf-8") as fh:
            self.data = json.load(fh)
        self.now = now

    def _visible(self, obj):
        at = obj.get("_appears_at")
        if not at or self.now is None:
            return True
        return datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) <= self.now

    def watched_software(self, label):
        return [s for s in self.data["software"] if label in s.get("labels", []) and self._visible(s)]

    def vulnerabilities_for(self, software_id):
        out = []
        for vid in self.data["has"].get(software_id, []):
            v = self.data["vulnerabilities"][vid]
            if self._visible(v):
                out.append({k: v for k, v in v.items() if not k.startswith("_")})
        return out


class FixtureHttp:
    """Answers GET/POST from a URL -> JSON map; unknown URLs behave like 404."""

    def __init__(self, path):
        with open(path, encoding="utf-8") as fh:
            self.map = json.load(fh)
        self.calls = []

    def get_json(self, url, headers=None):
        self.calls.append(("GET", url))
        return self.map.get(url)

    def post_json(self, url, body):
        self.calls.append(("POST", url))
        return self.map.get(url + "#" + json.dumps(body, sort_keys=True))
