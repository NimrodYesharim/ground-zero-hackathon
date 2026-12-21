"""The Scout: works on its own from the intel feed and its own revisit list.

Its only triggers are the feed (seeded feed folder; live KEV/NVD when online) and its crawl log.
Its only inputs are outside pages (seeded copies for seeded entries), the crawl policy, its settings
and its crawl log. It writes feed entries, source documents, proofs, claims and decisions into the
database and reads none of them back. Nothing calls it except its own settings endpoint.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections import deque
from typing import Any
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from groundzero import config, db
from groundzero.evidence import decisions
from groundzero.intel.scout import decide, fetch, live, session
from groundzero.intel.scout.state import SettingsError, State


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


class Scout:
    def __init__(self, state: State | None = None):
        self.state = state or State()
        self.web = fetch.SeededWeb()
        self.live_fetcher: fetch.LiveFetcher | None = None
        self.last_feed_read = 0.0
        self.lock = threading.Lock()

    # feed -------------------------------------------------------------------------------------
    def seeded_entries(self) -> list[dict[str, Any]]:
        out = []
        if not config.FEED_DIR.exists():
            return out
        for p in sorted(config.FEED_DIR.glob("*.json")):
            try:
                e = json.loads(p.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            if isinstance(e, dict) and e.get("cve_id"):
                e.setdefault("feed", "seeded")
                out.append(e)
        return out

    def status(self, state: str, doing: str, cve_id: str | None = None, url: str | None = None) -> None:
        """Write what the Scout is doing now (dashboards show it). Never fails the Scout."""
        try:
            settings = self.state.settings()
            nxt = self.last_feed_read + float(settings["feed_interval_minutes"]) * 60
            with db.connect(retries=1) as conn:
                conn.execute("INSERT INTO scout_status (id, state, doing, cve_id, url, next_feed, updated_at) "
                             "VALUES (1, %s, %s, %s, %s, to_timestamp(%s), now()) ON CONFLICT (id) DO UPDATE SET "
                             "state = EXCLUDED.state, doing = EXCLUDED.doing, cve_id = EXCLUDED.cve_id, url = EXCLUDED.url, "
                             "next_feed = EXCLUDED.next_feed, updated_at = now()",
                             (state, doing[:300], cve_id, (url or "")[:500] or None, nxt))
        except Exception:
            pass

    def store_entry(self, e: dict[str, Any], deep: bool, reason: str) -> int:
        body = {k: v for k, v in e.items() if k not in ("feed", "scenario")}
        h = _sha(json.dumps(body, sort_keys=True))
        with db.connect() as conn:
            row = conn.execute(
                "INSERT INTO feed_entries (cve_id, feed, scenario, entry, content_hash, deep_look, reason) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (cve_id, content_hash) DO UPDATE SET reason = feed_entries.reason "
                "RETURNING entry_id",
                (e["cve_id"], e.get("feed", "seeded"), e.get("scenario"), db.jsonb(body), h, deep, reason)).fetchone()
        return int(row["entry_id"])

    def store_doc(self, cve_id: str, url: str, kind: str, text: str, simulated: bool, entry_id: int | None) -> bool:
        h = _sha(text)
        with db.connect() as conn:
            row = conn.execute(
                "INSERT INTO source_docs (cve_id, source, kind, url, sha256, simulated, text, entry_id) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (cve_id, sha256) DO NOTHING RETURNING doc_id",
                (cve_id, kind, kind, url, h, simulated, text, entry_id)).fetchone()
        return row is not None

    # crawling ---------------------------------------------------------------------------------
    def crawl(self, entry: dict[str, Any], entry_id: int, seeded: bool) -> dict[str, int]:
        settings, policy = self.state.settings(), self.state.policy()
        cve_id, name = entry["cve_id"], entry.get("name")
        bucket = entry.get("scenario") or "live"
        max_pages, max_depth = int(settings["pages_per_cve"]), int(settings["depth"])
        queue: deque[tuple[str, int, str | None]] = deque((u, 0, None) for u in entry.get("start", []))
        opened: set[str] = set()
        counts = {"kept": 0, "turned_down": 0, "skipped": 0}
        revisit_s = (settings["demo_revisit_minutes"] * 60) if settings.get("demo_mode") else settings["revisit_hours"] * 3600
        while queue:
            url, depth, found_on = queue.popleft()
            if url in opened or self.state.judged(cve_id, url):
                continue
            if len(opened) >= max_pages:
                decisions.record(agent="scout", kind="D3", subject={"cve_id": cve_id, "url": url}, action="skip",
                                 decided_by="rule", reason=f"cap of {max_pages} pages per CVE reached",
                                 key=f"D3cap:{cve_id}:{url}")
                counts["skipped"] += 1
                continue
            if found_on is not None:
                o = decide.open_link(cve_id, name, url, found_on, policy, settings, bucket, resolve=not seeded)
                if not o.yes:
                    self.state.judge(cve_id, url, "skipped", o.reason)
                    if "not on the allow list" in o.reason:
                        self.state.propose_host(urlsplit(url).hostname or "", found_on)
                    counts["skipped"] += 1
                    continue
            else:
                v = fetch.allowed(policy, settings, url, resolve=not seeded)
                if not v.ok:
                    self.state.judge(cve_id, url, "skipped", v.reason)
                    decisions.record(agent="scout", kind="D3", subject={"cve_id": cve_id, "url": url}, action="skip",
                                     decided_by="rule", reason=v.reason, key=f"D3:{cve_id}:{url}")
                    counts["skipped"] += 1
                    continue
            opened.add(url)
            self.status("crawling", f"reading page {len(opened)} for {cve_id}: {urlsplit(url).hostname}", cve_id, url)
            got = self.get_page(url, seeded, settings)
            if got is None:
                if depth == 0:   # a start page that failed (rate limit, outage): the revisit list tries it again
                    self.state.add_revisit(url, cve_id, fetch.classify(policy, url), "", seeded,
                                           time.time() + revisit_s, entry_id)
                counts["skipped"] += 1
                continue
            text, links = got
            o = decide.keep_page(cve_id, name, url, text, bucket)
            self.state.judge(cve_id, url, "kept" if o.yes else "turned down", o.reason)
            if o.yes:
                kind = fetch.classify(policy, url)
                self.store_doc(cve_id, url, kind, text, seeded, entry_id)
                self.state.add_revisit(url, cve_id, kind, _sha(text), seeded, time.time() + revisit_s, entry_id)
                counts["kept"] += 1
            else:
                counts["turned_down"] += 1
            if depth < max_depth:
                for link in links:
                    if link not in opened:
                        queue.append((link, depth + 1, url))
            elif links:
                for link in links:
                    if link not in opened and not self.state.judged(cve_id, link):
                        self.state.judge(cve_id, link, "skipped", f"deeper than the depth cap of {max_depth}")
                        decisions.record(agent="scout", kind="D3", subject={"cve_id": cve_id, "url": link,
                                                                            "found_on": url}, action="skip",
                                         decided_by="rule", reason=f"deeper than the depth cap of {max_depth}",
                                         key=f"D3:{cve_id}:{link}")
        return counts

    def _recorded_copy(self, url: str, why: str) -> tuple[str, list[str]] | None:
        """A live fetch failed (rate limit, outage): use this page as the live session recorded it earlier, if it did."""
        rec = session.load_page(url)
        if rec is None:
            self.state.log_fetch(url, None, "failed", why)
            return None
        self.state.log_fetch(url, None, "ok", f"live fetch failed ({why[:60]}); copy recorded earlier in session {session.name()}")
        return rec

    def get_page(self, url: str, seeded: bool, settings: dict[str, Any]) -> tuple[str, list[str]] | None:
        if seeded:
            page = self.web.get(url)
            if page is None:
                self.state.log_fetch(url, None, "missing", "no seeded copy of this address")
                return None
            self.state.log_fetch(url, None, "ok", "seeded copy")
            return fetch.drop_code(page[0]), page[1]
        if config.OFFLINE or settings.get("mode") == "replay":   # the recorded live session; never the web
            rec = session.load_page(url)
            if rec is None:
                self.state.log_fetch(url, None, "blocked", "offline: no outside fetch and no recording")
                return None
            self.state.log_fetch(url, None, "ok", f"replay of live session {session.name()}")
            return rec
        self.live_fetcher = self.live_fetcher or fetch.LiveFetcher(settings)
        self.live_fetcher.settings = settings
        rec_cve = live.record_page_cve(url)
        if rec_cve:  # an official record: read it through the record API, references become links
            cve = live.nvd_record(self.live_fetcher, rec_cve)
            if not cve:
                return self._recorded_copy(url, "NVD record not available")
            text, refs, _ = live.render_nvd(cve)
            self.state.log_fetch(url, None, "ok", "live record")
            session.save_page(url, text, refs)
            return text, refs
        status, body, ctype = self.live_fetcher.get(url)
        if status != 200 or not body:
            return self._recorded_copy(url, f"{status} {ctype}"[:200])
        if "html" in ctype or body.lstrip().startswith("<"):
            links = fetch.links_in(body, url)
            text = fetch.html_to_text(body)
        else:
            links, text = [], body
        self.state.log_fetch(url, None, "ok", "live")
        session.save_page(url, fetch.drop_code(text), links)
        return fetch.drop_code(text), links

    # cycle ------------------------------------------------------------------------------------
    def process_entry(self, e: dict[str, Any]) -> None:
        key = f"{e.get('feed', 'seeded')}:{e['cve_id']}"
        h = _sha(json.dumps(e, sort_keys=True))
        if self.state.entry_seen(key, h):
            return
        seeded = e.get("feed", "seeded") == "seeded"
        if seeded:
            deep, reason = True, "seeded feed entry: deep look by rule"
        else:
            settings = self.state.settings()
            o = decide.deep_look(e, settings.get("deep_look", {}), "live")
            deep, reason = o.yes, o.reason
            if deep and self.state.deep_looks_last_hour() >= int(settings["deep_looks_per_hour"]):
                return  # the cap is on deep looks only: this one is taken in a later cycle; others are still recorded
        entry_id = self.store_entry(e, deep, reason)
        if deep:
            self.state.mark_deep_look(e["cve_id"], reason)
            self.crawl(e, entry_id, seeded)
        self.state.mark_entry(key, e["cve_id"], h)

    def revisit(self) -> None:
        settings = self.state.settings()
        revisit_s = (settings["demo_revisit_minutes"] * 60) if settings.get("demo_mode") else settings["revisit_hours"] * 3600
        due = self.state.due_revisits(time.time())
        for i, r in enumerate(due, 1):
            self.status("revisiting", f"checking page {i} of {len(due)} for changes ({r['cve_id']})", r["cve_id"], r["url"])
            got = self.get_page(r["url"], bool(r["seeded"]), settings)
            if got is None:
                self.state.add_revisit(r["url"], r["cve_id"], r["kind"], r["hash"], bool(r["seeded"]),
                                       time.time() + revisit_s, r["entry_id"])
                continue
            text = got[0]
            h = _sha(text)
            changed = h != r["hash"]
            if changed:
                self.store_doc(r["cve_id"], r["url"], r["kind"], text, bool(r["seeded"]), r["entry_id"])
            self.state.log_fetch(r["url"], r["cve_id"], "revisit", "changed" if changed else "unchanged", changed)
            self.state.add_revisit(r["url"], r["cve_id"], r["kind"], h, bool(r["seeded"]), time.time() + revisit_s,
                                   r["entry_id"])

    def cycle(self) -> None:
        with self.lock:
            for e in self.seeded_entries():
                self.process_entry(e)
            settings = self.state.settings()
            if (not config.OFFLINE and settings.get("mode") == "live"
                    and time.time() - self.last_feed_read >= settings["feed_interval_minutes"] * 60):
                self.last_feed_read = time.time()
                self.status("reading feeds", "reading the KEV catalog and NVD's new and changed records")
                entries = live.read_feeds(settings, self.state)
                session.save_entries(entries)
                for i, e in enumerate(entries, 1):
                    if i % 10 == 1:
                        self.status("reading feeds", f"sorting {len(entries)} feed records: {i} of {len(entries)}", e["cve_id"])
                    self.process_entry(e)
            elif ((config.OFFLINE or settings.get("mode") == "replay")
                  and time.time() - self.last_feed_read >= 30):
                self.last_feed_read = time.time()   # replay: the recorded session's entries, no outside call
                for e in session.load_entries():
                    self.process_entry(e)
            self.revisit()
            self.status("waiting", "waiting for the next feed read")


# settings endpoint (the page's settings panel talks to this, never through the database) -------
app = FastAPI(title="Scout settings")
_scout: Scout | None = None


class Change(BaseModel):
    changes: dict[str, Any]
    who: str = "analyst"


@app.get("/settings")
def get_settings() -> dict[str, Any]:
    assert _scout
    return {"settings": _scout.state.settings(), "log": _scout.state.settings_log(),
            "whitelist": _scout.state.policy().get("allow", []), "budget_usd": config.DAILY_BUDGET_USD}


@app.post("/settings")
def post_settings(c: Change) -> dict[str, Any]:
    assert _scout
    try:
        return {"settings": _scout.state.change_settings(c.changes, c.who)}
    except SettingsError as exc:
        raise HTTPException(400, str(exc))


@app.get("/status")
def status() -> dict[str, Any]:
    assert _scout
    mode = _scout.state.settings().get("mode")
    shown = "replay" if config.OFFLINE else ("recorded example" if mode == "replay" else "live")
    return dict(_scout.state.stats(), mode=shown, session=session.info())


def loop(scout: Scout) -> None:
    while True:
        try:
            scout.cycle()
        except Exception as exc:  # the Scout never stops
            print(f"scout: cycle failed: {type(exc).__name__}: {exc}", flush=True)
        time.sleep(float(os.environ.get("GZ_SCOUT_TICK", "3")))


def main() -> None:
    global _scout
    db.wait_until_seeded()
    _scout = Scout()
    threading.Thread(target=loop, args=(_scout,), daemon=True).start()
    uvicorn.run(app, host="0.0.0.0", port=8300, log_level="warning")


if __name__ == "__main__":
    main()
