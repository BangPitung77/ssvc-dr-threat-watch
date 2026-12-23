"""SQLite state, so the worker can tell what is new between runs."""
import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS software(id TEXT PRIMARY KEY, data TEXT, last_seen TEXT);
CREATE TABLE IF NOT EXISTS vuln(id TEXT PRIMARY KEY, cve TEXT, data TEXT, first_seen TEXT,
  exploitation TEXT, exploitation_src TEXT, kev TEXT);
CREATE TABLE IF NOT EXISTS link(sw_id TEXT, vuln_id TEXT, first_seen TEXT, patch_status TEXT DEFAULT 'none',
  hits TEXT DEFAULT '[]', last_check TEXT, next_check TEXT, zero_day_since TEXT, PRIMARY KEY(sw_id, vuln_id));
CREATE TABLE IF NOT EXISTS event(n INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, kind TEXT, cve TEXT, sw_id TEXT, detail TEXT);
"""


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def put_software(self, sw, now):
        self.db.execute("INSERT INTO software VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, last_seen=excluded.last_seen",
                        (sw["id"], json.dumps(sw), now))

    def software(self):
        return {r["id"]: json.loads(r["data"]) | {"last_seen": r["last_seen"]} for r in self.db.execute("SELECT * FROM software")}

    def get_vuln(self, vid):
        r = self.db.execute("SELECT * FROM vuln WHERE id=?", (vid,)).fetchone()
        return dict(r) if r else None

    def put_vuln(self, v, exploitation, ex_src, kev, now):
        self.db.execute(
            "INSERT INTO vuln(id,cve,data,first_seen,exploitation,exploitation_src,kev) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET data=excluded.data, exploitation=excluded.exploitation, "
            "exploitation_src=excluded.exploitation_src, kev=excluded.kev",
            (v["id"], v["name"], json.dumps(v), now, exploitation, json.dumps(ex_src), json.dumps(kev)))

    def vulns(self):
        out = {}
        for r in self.db.execute("SELECT * FROM vuln"):
            d = dict(r)
            d["data"] = json.loads(d["data"])
            d["exploitation_src"] = json.loads(d["exploitation_src"] or "[]")
            d["kev"] = json.loads(d["kev"] or "null")
            out[d["id"]] = d
        return out

    def ensure_link(self, sw_id, vuln_id, now):
        self.db.execute("INSERT OR IGNORE INTO link(sw_id,vuln_id,first_seen,next_check) VALUES(?,?,?,?)",
                        (sw_id, vuln_id, now, now))

    def links(self):
        return [dict(r) | {"hits": json.loads(r["hits"] or "[]")} for r in self.db.execute("SELECT * FROM link")]

    def update_link(self, sw_id, vuln_id, **kw):
        if "hits" in kw:
            kw["hits"] = json.dumps(kw["hits"])
        sets = ", ".join(f"{k}=?" for k in kw)
        self.db.execute(f"UPDATE link SET {sets} WHERE sw_id=? AND vuln_id=?", (*kw.values(), sw_id, vuln_id))

    def add_event(self, ts, kind, cve, sw_id, detail):
        self.db.execute("INSERT INTO event(ts,kind,cve,sw_id,detail) VALUES(?,?,?,?,?)", (ts, kind, cve, sw_id, detail))
        return {"ts": ts, "kind": kind, "cve": cve, "sw_id": sw_id, "detail": detail}

    def events(self, limit=500):
        return [dict(r) for r in self.db.execute("SELECT * FROM event ORDER BY n DESC LIMIT ?", (limit,))]

    def commit(self):
        self.db.commit()
