"""The Scout's own crawl log and settings. Only the Scout reads or writes them (spec 017 FR-024).

Kept in the Scout's own volume (SQLite), never in the shared database.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from copy import deepcopy
from pathlib import Path
from typing import Any

STATE_DIR = Path(os.environ.get("GZ_SCOUT_STATE", "/scout"))
DEFAULTS_FILE = Path(os.environ.get("GZ_SCOUT_DEFAULTS", "/app/data/intel/scout_settings.json"))
POLICY_FILE = Path(os.environ.get("GZ_CRAWL_POLICY", "/app/data/intel/crawl_policy.json"))

RANGES: dict[str, tuple[float, float]] = {
    "publish_window_days": (1, 60), "workers": (1, 16), "host_delay_seconds": (1, 60),
    "feed_interval_minutes": (1, 1440), "revisit_hours": (0.05, 168), "demo_revisit_minutes": (1, 120),
    "pages_per_cve": (1, 50), "depth": (0, 4), "deep_looks_per_hour": (0, 200), "max_page_mb": (0.1, 20),
    "fetch_timeout_seconds": (2, 120), "nvd_recent_max": (0, 500),
    "nvd_modified_max": (0, 500), "nvd_modified_hours": (1, 720),
}
BOOLS = {"follow_official_refs", "demo_mode"}
MODES = {"live", "replay"}
ROLES = {"parser", "reasoner", "judge", "jev"}


class SettingsError(ValueError):
    pass


def validate(s: dict[str, Any]) -> dict[str, Any]:
    out = deepcopy(s)
    for k, (lo, hi) in RANGES.items():
        if k not in out:
            raise SettingsError(f"{k} is missing")
        try:
            v = float(out[k])
        except (TypeError, ValueError):
            raise SettingsError(f"{k} must be a number")
        if not lo <= v <= hi:
            raise SettingsError(f"{k}={out[k]} is out of range {lo:g} to {hi:g}")
        out[k] = int(v) if float(v).is_integer() and k not in ("revisit_hours", "max_page_mb") else v
    for k in BOOLS:
        if not isinstance(out.get(k), bool):
            raise SettingsError(f"{k} must be true or false")
    if out.get("mode") not in MODES:
        raise SettingsError(f"mode must be one of {sorted(MODES)}")
    feeds = out.get("feeds")
    if not isinstance(feeds, dict) or not all(isinstance(v, bool) for v in feeds.values()):
        raise SettingsError("feeds must map feed names to true or false")
    models = out.get("models") or {}
    for role, model in models.items():
        if model not in ROLES:
            raise SettingsError(f"model {model!r} for {role} is not in the gateway config")
    dl = out.get("deep_look") or {}
    for k in ("cvss_min", "epss_min"):
        if k in dl and not 0 <= float(dl[k]) <= (10 if k == "cvss_min" else 1):
            raise SettingsError(f"deep_look.{k} is out of range")
    return out


class State:
    def __init__(self, path: Path | None = None):
        path = path or STATE_DIR / "crawl.sqlite"
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS seen_entries (key TEXT PRIMARY KEY, cve_id TEXT, hash TEXT, at REAL);
        CREATE TABLE IF NOT EXISTS revisits (url TEXT PRIMARY KEY, cve_id TEXT, kind TEXT, hash TEXT,
            seeded INTEGER, next_at REAL, last_at REAL, entry_id INTEGER);
        CREATE TABLE IF NOT EXISTS fetches (id INTEGER PRIMARY KEY, url TEXT, cve_id TEXT, at REAL,
            outcome TEXT, reason TEXT, changed INTEGER);
        CREATE TABLE IF NOT EXISTS judged (cve_id TEXT, url TEXT, verdict TEXT, reason TEXT, PRIMARY KEY (cve_id, url));
        CREATE TABLE IF NOT EXISTS proposed_hosts (host TEXT PRIMARY KEY, found_on TEXT, at REAL);
        CREATE TABLE IF NOT EXISTS settings_log (id INTEGER PRIMARY KEY, at REAL, who TEXT, key TEXT, old TEXT, new TEXT);
        CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS deep_looks (cve_id TEXT PRIMARY KEY, at REAL, reason TEXT);
        """)

    # settings -------------------------------------------------------------------------------
    def settings(self) -> dict[str, Any]:
        row = self.db.execute("SELECT v FROM kv WHERE k = 'settings'").fetchone()
        if row:
            stored = json.loads(row[0])
            defaults = {k: v for k, v in json.loads(DEFAULTS_FILE.read_text()).items() if not k.startswith("_")}
            missing = {k: v for k, v in defaults.items() if k not in stored}
            if missing:            # a setting added later: its default joins the stored settings
                stored.update(missing)
                self.db.execute("INSERT OR REPLACE INTO kv VALUES ('settings', ?)", (json.dumps(stored),))
            return stored
        s = validate({k: v for k, v in json.loads(DEFAULTS_FILE.read_text()).items() if not k.startswith("_")})
        self.db.execute("INSERT OR REPLACE INTO kv VALUES ('settings', ?)", (json.dumps(s),))
        return s

    def change_settings(self, changes: dict[str, Any], who: str) -> dict[str, Any]:
        cur = self.settings()
        new = deepcopy(cur)
        for k, v in changes.items():
            if k not in cur:
                raise SettingsError(f"unknown setting {k}")
            new[k] = v
        new = validate(new)
        now = time.time()
        for k in changes:
            if cur.get(k) != new.get(k):
                self.db.execute("INSERT INTO settings_log (at, who, key, old, new) VALUES (?,?,?,?,?)",
                                (now, who, k, json.dumps(cur.get(k)), json.dumps(new.get(k))))
        self.db.execute("INSERT OR REPLACE INTO kv VALUES ('settings', ?)", (json.dumps(new),))
        return new

    def settings_log(self) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT at, who, key, old, new FROM settings_log ORDER BY id DESC LIMIT 100").fetchall()
        return [{"at": r[0], "who": r[1], "key": r[2], "old": json.loads(r[3]), "new": json.loads(r[4])} for r in rows]

    @staticmethod
    def policy() -> dict[str, Any]:
        return json.loads(POLICY_FILE.read_text())

    # crawl log --------------------------------------------------------------------------------
    def entry_seen(self, key: str, h: str) -> bool:
        row = self.db.execute("SELECT hash FROM seen_entries WHERE key = ?", (key,)).fetchone()
        return bool(row and row[0] == h)

    def mark_entry(self, key: str, cve_id: str, h: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO seen_entries VALUES (?,?,?,?)", (key, cve_id, h, time.time()))

    def judged(self, cve_id: str, url: str) -> tuple[str, str] | None:
        row = self.db.execute("SELECT verdict, reason FROM judged WHERE cve_id = ? AND url = ?", (cve_id, url)).fetchone()
        return (row[0], row[1]) if row else None

    def judge(self, cve_id: str, url: str, verdict: str, reason: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO judged VALUES (?,?,?,?)", (cve_id, url, verdict, reason))

    def log_fetch(self, url: str, cve_id: str | None, outcome: str, reason: str, changed: bool = False) -> None:
        self.db.execute("INSERT INTO fetches (url, cve_id, at, outcome, reason, changed) VALUES (?,?,?,?,?,?)",
                        (url, cve_id, time.time(), outcome, reason, int(changed)))

    def add_revisit(self, url: str, cve_id: str, kind: str, h: str, seeded: bool, next_at: float,
                    entry_id: int | None) -> None:
        self.db.execute("INSERT OR REPLACE INTO revisits VALUES (?,?,?,?,?,?,?,?)",
                        (url, cve_id, kind, h, int(seeded), next_at, time.time(), entry_id))

    def due_revisits(self, now: float) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT url, cve_id, kind, hash, seeded, entry_id FROM revisits WHERE next_at <= ?",
                               (now,)).fetchall()
        return [dict(zip(["url", "cve_id", "kind", "hash", "seeded", "entry_id"], r)) for r in rows]

    def propose_host(self, host: str, found_on: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO proposed_hosts VALUES (?,?,?)", (host, found_on, time.time()))

    def deep_looks_last_hour(self) -> int:
        return self.db.execute("SELECT count(*) FROM deep_looks WHERE at > ?", (time.time() - 3600,)).fetchone()[0]

    def mark_deep_look(self, cve_id: str, reason: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO deep_looks VALUES (?,?,?)", (cve_id, time.time(), reason))

    def stats(self) -> dict[str, Any]:
        q = lambda s: self.db.execute(s).fetchone()[0]  # noqa: E731
        return {"fetches": q("SELECT count(*) FROM fetches"), "last_fetch": q("SELECT max(at) FROM fetches"),
                "last_change": q("SELECT max(at) FROM fetches WHERE changed = 1"),
                "revisits": q("SELECT count(*) FROM revisits"),
                "proposed_hosts": [r[0] for r in self.db.execute("SELECT host FROM proposed_hosts ORDER BY at DESC LIMIT 20")]}
