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

WATCH_SECONDS = 300


def scenarios() -> list[str]:
    return sorted(p.name for p in config.SOURCES_DIR.iterdir() if (p / "manifest.json").exists()) \
        if config.SOURCES_DIR.exists() else []


def publish(scenario: str) -> dict:
    m = json.loads((config.SOURCES_DIR / scenario / "manifest.json").read_text())
    entry = dict(m["feed_entry"], scenario=scenario, feed="seeded",
                 published_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    config.FEED_DIR.mkdir(parents=True, exist_ok=True)
    target = config.FEED_DIR / f"{entry['cve_id']}.json"
    # each publish is a new feed entry (its own time), so each demo is one run started by the heartbeat;
    # the pages and the card are unchanged, so the intel step has nothing new and the answers replay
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


def watch_run(cve_id: str, since: float) -> dict | None:
    """Wait for the beat to start a run on this CVE, stream its messages, return it when scored."""
    deadline = time.time() + WATCH_SECONDS
    run, last_event, said = None, 0, set()
    while time.time() < deadline:
        with db.connect(reader=True) as conn:
            for b in conn.execute("SELECT beat_id, note FROM beats WHERE at >= to_timestamp(%s) AND note LIKE %s "
                                  "ORDER BY beat_id", (since, f"%{cve_id}%")).fetchall():
                if b["beat_id"] not in said:
                    said.add(b["beat_id"])
                    part = next((x for x in b["note"].split("; ") if cve_id in x), b["note"])
                    print(f"  [beat {b['beat_id']}] {part[:200]}", flush=True)
            if run is None:
                run = conn.execute("SELECT * FROM runs WHERE %s = ANY(cve_ids) AND started_at >= to_timestamp(%s) "
                                   "ORDER BY run_id DESC LIMIT 1", (cve_id, since)).fetchone()
                if run:
                    print(f"\nrun {run['run_id']} started by beat {run['beat_id']} "
                          f"(trigger: feed entry {run['trigger'].get('feed_entry', {}).get('cve_id')}, "
                          f"card v{run['trigger'].get('card_version')})", flush=True)
            if run:
                for e in conn.execute("SELECT event_id, agent, kind, body FROM run_events WHERE run_id = %s AND event_id > %s "
                                      "AND kind IN ('message','grade','error') ORDER BY event_id",
                                      (run["run_id"], last_event)).fetchall():
                    last_event = e["event_id"]
                    b = e["body"]
                    if e["kind"] == "grade":
                        print(f"  [correlator] {b['grade']:<12} {len(b['devices']):>3} device(s) "
                              f"({b['decided_by']}): {b['reason'][:110]}", flush=True)
                    else:
                        print(f"  [{e['agent']}] {b.get('text') or b.get('error') or ''}"[:220], flush=True)
                cur = conn.execute("SELECT * FROM runs WHERE run_id = %s", (run["run_id"],)).fetchone()
                sc = conn.execute("SELECT * FROM scores WHERE run_id = %s", (run["run_id"],)).fetchone()
                if cur["status"] == "failed":
                    print(f"run {cur['run_id']} failed at step {cur['failed_step']}: {(cur['error'] or '')[:300]}")
                    return dict(cur)
                if cur["status"] == "finished" and sc:
                    return dict(cur) | {"score": dict(sc)}
        time.sleep(1)
    return dict(run) if run else None


def print_score(run: dict) -> None:
    sc = run.get("score") or {}
    pct = lambda x: "n/a" if x is None else f"{float(x):.0%}"  # noqa: E731
    print("\n=== score ===")
    print(f"run {run['run_id']} · {run['scenario']} · {', '.join(run['cve_ids'])} · mode {run['mode']}"
          + (f" ({run['mode_note']})" if run.get("mode_note") else ""))
    print(f"devices {run.get('device_count')} in {run.get('variant_count')} variants; "
          f"{run.get('model_variants')} variant(s) sent to the model")
    if sc.get("agreement") is None:
        print("agreement: no key entries for this CVE (scored for hallucinations only)")
    else:
        print(f"agreement {pct(sc['agreement'])} · precision {pct(sc['precision'])} · recall {pct(sc['recall'])} "
              f"· wrongly confirmed {sc['false_confirmed']} · keyed {(sc.get('hallucination') or {}).get('keyed_devices', '?')} "
              f"of {run.get('device_count') or '?'} devices (the rest are not in the key for this CVE)")
    h = sc.get("hallucination") or {}
    for name, x in sorted((h.get("agents") or {}).items()):
        print(f"  {name:<12} claims {x['claims']:>4}  rejected {x['rejected']:>3}  rate {x['rate']:.1%}")
    p = h.get("planted") or {}
    print(f"  planted      claims {p.get('claims', 0):>4}  rejected {p.get('rejected', 0):>3}  (counted apart)")
    print(f"cost ${float(run['cost_usd']):.4f} · tokens in {run['tokens_in']} out {run['tokens_out']}")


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
    run = watch_run(entry["cve_id"], t0)
    if not run:
        print("no run started within the watch time")
        return 1
    if run.get("status") != "finished":
        return 1
    print_score(run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
