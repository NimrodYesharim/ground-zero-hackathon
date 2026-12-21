"""Heartbeat (spec 017): wakes every GZ_BEAT_SECONDS, and at once when the database announces a change.

It watches the database only, never the feed, and never calls the Scout (A22). Each beat writes a
beat row: what it saw, what it queued, what it started. The work queue holds three kinds of item:

  triage  a feed entry the Scout stored: D1, does this CVE concern the fleet?
  intel   a relevant CVE with unread source documents: Librarian, Gatekeeper, Compactor
  run     a relevant CVE whose card has a version no run has graded yet: the run's graph

With GZ_AUTONOMY=0 beats still look and say what they saw, and start nothing.
"""
from __future__ import annotations

import hashlib
import json
import select
import sys
import time
import traceback
from typing import Any

from groundzero import config, db, orchestrator, runs
from groundzero import steps  # noqa: F401  (registers the run's steps)
from groundzero.fleet import profiler
from groundzero.intel import pipeline


def _q(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db.connect(reader=True) as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _queue(kind: str, cve_id: str, trigger: dict[str, Any], key: str, beat_id: int | None) -> bool:
    with db.connect() as conn:
        row = conn.execute("INSERT INTO work_queue (kind, cve_id, trigger, trigger_key, beat_id) VALUES (%s,%s,%s,%s,%s) "
                           "ON CONFLICT (kind, cve_id, trigger_key) DO NOTHING RETURNING item_id",
                           (kind, cve_id, db.jsonb(trigger), key, beat_id)).fetchone()
    return row is not None


def _set(item_id: int, status: str, note: str, run_id: int | None = None) -> None:
    with db.connect() as conn:
        conn.execute("UPDATE work_queue SET status = %s, note = %s, run_id = coalesce(%s, run_id), done_at = now() "
                     "WHERE item_id = %s", (status, note[:500], run_id, item_id))


def fleet_signature() -> str:
    rows = _q("SELECT product, coalesce(vendor,'') AS vendor FROM device_software GROUP BY 1,2 ORDER BY 1,2")
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()[:12]


def watch(beat_id: int | None) -> dict[str, Any]:
    """Look at the database and queue what is new. Returns counts of what was seen."""
    saw: dict[str, Any] = {}
    sig = fleet_signature()
    # 1. stored feed entries with no triage for this fleet yet (a fleet change re-checks them, A22)
    entries = _q("SELECT DISTINCT ON (cve_id) entry_id, cve_id, scenario, content_hash "
                 "FROM feed_entries WHERE deep_look ORDER BY cve_id, entry_id DESC")
    saw["new_entries"] = sum(_queue("triage", e["cve_id"], {"entry_id": e["entry_id"], "scenario": e["scenario"]},
                                    f"{e['content_hash'][:16]}:{sig}", beat_id) for e in entries)
    # 1b. a CVE found not relevant before its card existed (a feed entry often names no product) is triaged again
    #     once per card version, now with the card's products
    rel_now = {r["cve_id"] for r in _q("SELECT DISTINCT cve_id FROM work_queue WHERE kind = 'triage' AND status = 'done'")}
    skipped = [r["cve_id"] for r in _q("SELECT DISTINCT cve_id FROM work_queue WHERE kind = 'triage' AND status = 'skipped'")
               if r["cve_id"] not in rel_now]
    recheck = _q("SELECT c.cve_id, c.version, (SELECT max(entry_id) FROM feed_entries f WHERE f.cve_id = c.cve_id "
                 "AND f.deep_look) AS entry_id FROM intel_cards_current c WHERE c.cve_id = ANY(%s)", (skipped,))
    saw["recheck_with_card"] = sum(_queue("triage", c["cve_id"], {"entry_id": c["entry_id"], "card_version": c["version"]},
                                          f"card:v{c['version']}:{sig}", beat_id) for c in recheck if c["entry_id"])
    # 2. triaged CVEs with unread source documents. Every deep-look CVE gets a card, relevant or not
    #    (spec 018 story 1, scenario 3); triage decides only whether its devices are graded.
    rel_ids = [r["cve_id"] for r in _q("SELECT DISTINCT cve_id FROM work_queue WHERE kind = 'triage' AND status = 'done'")]
    triaged = [r["cve_id"] for r in _q("SELECT DISTINCT cve_id FROM work_queue WHERE kind = 'triage' "
                                       "AND status IN ('done', 'skipped')")]
    unread = _q("SELECT cve_id, count(*) AS n, max(doc_id) AS last FROM source_docs WHERE read_at IS NULL "
                "AND cve_id = ANY(%s) GROUP BY 1", (triaged,))
    for u in unread:
        _queue("intel", u["cve_id"], {"unread": u["n"]}, f"doc:{u['last']}", beat_id)
    saw["unread_docs"] = sum(u["n"] for u in unread)
    # 3. a run per relevant CVE for each (newest feed entry, card version) not run yet, once its documents are
    #    all read: a new card version or a new feed entry starts one run (spec 017: work starts from a feed entry)
    cards = _q("SELECT c.cve_id, c.version, c.changed_fields, (SELECT max(entry_id) FROM feed_entries f "
               "WHERE f.cve_id = c.cve_id AND f.deep_look) AS entry_id FROM intel_cards_current c WHERE c.cve_id = ANY(%s) "
               "AND NOT EXISTS (SELECT 1 FROM source_docs d WHERE d.cve_id = c.cve_id AND d.read_at IS NULL)", (rel_ids,))
    cards = [c for c in cards if not _q("SELECT 1 FROM work_queue WHERE kind = 'run' AND cve_id = %s AND trigger_key = %s",
                                        (c["cve_id"], f"card:v{c['version']}:entry:{c['entry_id']}"))]
    for c in cards:
        _queue("run", c["cve_id"], {"card_version": c["version"], "changed_fields": c["changed_fields"],
                                    "entry_id": c["entry_id"]}, f"card:v{c['version']}:entry:{c['entry_id']}", beat_id)
    saw["new_cards"] = len(cards)
    return saw


def _next(kind: str) -> dict[str, Any] | None:
    rows = _q("SELECT w.*, coalesce((SELECT max(first_seen) FROM feed_entries f WHERE f.cve_id = w.cve_id), "
              "w.created_at) AS fresh FROM work_queue w WHERE w.status = 'queued' AND w.kind = %s "
              "ORDER BY fresh DESC, item_id LIMIT 1", (kind,))
    return rows[0] if rows else None


def do_triage(item: dict[str, Any], beat_id: int) -> str:
    e = _q("SELECT * FROM feed_entries WHERE entry_id = %s", (item["trigger"]["entry_id"],))[0]
    entry = dict(e["entry"], cve_id=e["cve_id"], scenario=e["scenario"])
    card = _q("SELECT card FROM intel_cards_current WHERE cve_id = %s", (e["cve_id"],))
    t = profiler.triage(entry, card[0]["card"] if card else None, beat_id=beat_id, bucket=e["scenario"] or "live")
    _set(item["item_id"], "done" if t.relevant else "skipped", ("relevant: " if t.relevant else "not relevant: ") + t.reason)
    return f"triage {e['cve_id']}: {'relevant' if t.relevant else 'not relevant'} ({t.reason})"


def do_intel(item: dict[str, Any]) -> str:
    e = _q("SELECT scenario FROM feed_entries WHERE cve_id = %s ORDER BY entry_id DESC LIMIT 1", (item["cve_id"],))
    out = pipeline.intel_job(item["cve_id"])
    _set(item["item_id"], "done", f"read {out['read']}; card {out['card']}")
    return f"intel {item['cve_id']} ({(e[0]['scenario'] if e else None) or 'live'}): read {out['read']['docs']} page(s)"


def do_run(item: dict[str, Any], beat_id: int) -> str:
    e = _q("SELECT entry_id, scenario, entry FROM feed_entries WHERE cve_id = %s ORDER BY entry_id DESC LIMIT 1",
           (item["cve_id"],))
    scenario = (e[0]["scenario"] if e else None) or "live"
    trigger = {"feed_entry": dict(e[0]["entry"], cve_id=item["cve_id"]) if e else {"cve_id": item["cve_id"]},
               "entry_id": e[0]["entry_id"] if e else None, "beat_id": beat_id, **item["trigger"]}
    with db.connect() as conn:
        conn.execute("UPDATE work_queue SET status = 'running' WHERE item_id = %s", (item["item_id"],))
    try:
        run_id = orchestrator.run(scenario, [item["cve_id"]], trigger, beat_id=beat_id)
    except runs.RunBusy:
        with db.connect() as conn:
            conn.execute("UPDATE work_queue SET status = 'queued' WHERE item_id = %s", (item["item_id"],))
        return f"run for {item['cve_id']} waits: another run is running"
    r = runs.get_run(run_id) or {}
    _set(item["item_id"], "done" if r.get("status") == "finished" else "failed", f"run {run_id} {r.get('status')}", run_id)
    return f"run {run_id} for {item['cve_id']} ({scenario}): {r.get('status')}"


def beat_once() -> dict[str, Any]:
    with db.connect() as conn:
        beat_id = conn.execute("SELECT nextval('beats_beat_id_seq') AS b").fetchone()["b"]
    saw = watch(beat_id)
    started: list[str] = []
    if config.AUTONOMY:
        while (item := _next("triage")) is not None:          # cheap: every new entry, every beat
            started.append(do_triage(item, beat_id))
        item = _next("run") or _next("intel")                   # heavy: one per beat, newest entry first
        if item:
            started.append(do_run(item, beat_id) if item["kind"] == "run" else do_intel(item))
    queued = _q("SELECT kind, cve_id FROM work_queue WHERE status = 'queued' ORDER BY item_id")
    if not config.AUTONOMY:
        note = "autonomy is off: nothing started" + (f" ({len(queued)} item(s) waiting)" if queued else "")
    elif started:
        note = "; ".join(started)
    elif any(saw.values()):
        note = "saw changes, nothing to start yet"
    else:
        note = "nothing new"
    with db.connect() as conn:
        conn.execute("INSERT INTO beats (beat_id, autonomy, saw, queued, started, note) VALUES (%s,%s,%s,%s,%s,%s)",
                     (beat_id, config.AUTONOMY, db.jsonb(saw), db.jsonb(queued), db.jsonb(started), note[:2000]))
    print(f"beat {beat_id}: {note[:300]}", flush=True)
    return {"beat_id": beat_id, "started": started, "queued": queued}


def main() -> None:
    db.wait_until_seeded()
    while True:
        try:
            conn = db.connect(retries=120)
            conn.execute("SET application_name = 'gz-beat'")
            for ch in ("source_doc", "feed_entry", "intel_card", "run_finished"):
                conn.execute(f"LISTEN {ch}")
            while True:
                try:
                    out = beat_once()
                except Exception as exc:
                    print(f"beat failed: {exc}\n{traceback.format_exc(limit=4)}", flush=True)
                    out = {"started": [], "queued": []}
                if out["started"] and out["queued"]:
                    continue  # more work is waiting: the next beat at once
                select.select([conn.fileno()], [], [], config.BEAT_SECONDS)
                list(conn.notifies(timeout=0))
                time.sleep(0.5)
        except Exception as exc:
            print(f"beat: connection lost ({exc}); retrying", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
