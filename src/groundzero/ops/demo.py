"""Demo command: `demo <scenario>`. It only publishes the scenario's feed entry into the seeded feed
(outside the database) and then watches. It never calls a pipeline step and never writes the entry
into the database (spec 017 FR-006).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from groundzero import config, db

WATCH_SECONDS = 240


def scenarios() -> list[str]:
    return sorted(p.name for p in config.SOURCES_DIR.iterdir() if (p / "manifest.json").exists()) \
        if config.SOURCES_DIR.exists() else []


def publish(scenario: str) -> dict:
    m = json.loads((config.SOURCES_DIR / scenario / "manifest.json").read_text())
    entry = dict(m["feed_entry"], scenario=scenario, feed="seeded",
                 published_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    config.FEED_DIR.mkdir(parents=True, exist_ok=True)
    target = config.FEED_DIR / f"{entry['cve_id']}.json"
    if target.exists():
        old = json.loads(target.read_text())
        entry["published_at"] = old.get("published_at", entry["published_at"])  # same entry, not a new one
    target.write_text(json.dumps(entry, indent=1))
    # the unrelated entries that triage is seen to turn down (data, spec 017 FR-007)
    extra = config.DATA_DIR / "feed" / "unrelated"
    for p in sorted(extra.glob("*.json")) if extra.exists() else []:
        t = config.FEED_DIR / p.name
        if not t.exists():
            t.write_text(p.read_text())
    return entry


def _print_new(conn, seen: dict, cve_id: str) -> None:
    for d in conn.execute("SELECT decision_id, agent, kind, action, decided_by, reason, subject FROM agent_decisions "
                          "WHERE decision_id > %s AND subject->>'cve_id' = %s ORDER BY decision_id",
                          (seen["decision"], cve_id)).fetchall():
        seen["decision"] = d["decision_id"]
        what = d["subject"].get("url") or d["subject"].get("field") or d["subject"].get("group") or ""
        print(f"  [{d['agent']} {d['kind']}] {d['action']} {what} ({d['decided_by']}: {(d['reason'] or '')[:110]})", flush=True)


def watch_card(cve_id: str, since: float) -> dict | None:
    seen = {"decision": 0}
    with db.connect(reader=True) as conn:
        row = conn.execute("SELECT coalesce(max(decision_id), 0) AS m FROM agent_decisions "
                           "WHERE created_at < to_timestamp(%s)", (since,)).fetchone()
        seen["decision"] = row["m"]
    deadline = time.time() + WATCH_SECONDS
    card = None
    stable = 0
    while time.time() < deadline:
        with db.connect(reader=True) as conn:
            _print_new(conn, seen, cve_id)
            card = conn.execute("SELECT * FROM intel_cards_current WHERE cve_id = %s", (cve_id,)).fetchone()
            unread = conn.execute("SELECT count(*) AS n FROM source_docs WHERE cve_id = %s AND read_at IS NULL",
                                  (cve_id,)).fetchone()["n"]
            ndocs = conn.execute("SELECT count(*) AS n FROM source_docs WHERE cve_id = %s", (cve_id,)).fetchone()["n"]
        if card and unread == 0 and ndocs > 0:
            stable += 1
            if stable >= 2:
                return dict(card)
        time.sleep(2)
    return dict(card) if card else None


def print_card(card: dict) -> None:
    c = card["card"]
    print(f"\nintel card {card['cve_id']} version {card['version']} (changed: {', '.join(card['changed_fields'])})")
    for k in ("products", "affected", "fixed", "eol_branches", "preconditions", "mitigations", "deployment", "exploitation"):
        if c.get(k):
            print(f"  {k}: {json.dumps(c[k])[:300]}")
    print(f"  iocs: {json.dumps(c.get('iocs'))[:300]}")
    if c.get("scoped"):
        print(f"  scoped: {json.dumps(c['scoped'])[:300]}")
    for x in card.get("conflicts") or []:
        print(f"  conflict {x['field']} [{x['kind']}, {x['decided_by']}]: "
              + " vs ".join(f"{v['source']}={json.dumps(v['value'])}" for v in x["values"]))
    if card.get("gaps"):
        print(f"  gaps: {card['gaps']}")
    with db.connect(reader=True) as conn:
        r = conn.execute("SELECT verdict, count(*) AS n FROM claims WHERE agent = 'librarian' AND subject->>'cve_id' = %s "
                         "GROUP BY verdict", (card["cve_id"],)).fetchall()
    print("  librarian claims: " + ", ".join(f"{x['verdict']} {x['n']}" for x in r))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="demo")
    ap.add_argument("scenario")
    ap.add_argument("--plant-off", action="store_true", help="checks only: run without the planted claim")
    args = ap.parse_args(argv)
    known = scenarios()
    if args.scenario not in known:
        print(f"unknown scenario {args.scenario!r}; known: {', '.join(known)}")
        return 1
    db.wait_until_seeded()
    t0 = time.time()
    entry = publish(args.scenario)
    print(f"published feed entry {entry['cve_id']} ({entry.get('name')}) for {args.scenario}; watching", flush=True)
    card = watch_card(entry["cve_id"], t0)
    if not card:
        print("no intel card within the watch time")
        return 1
    print_card(card)
    return 0


if __name__ == "__main__":
    sys.exit(main())
