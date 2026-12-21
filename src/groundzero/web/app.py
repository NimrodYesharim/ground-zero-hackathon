"""Analyst page: a console over the database. Read-only, except settings changes, which go to the Scout's
own endpoint (the Scout writes them). Nothing is loaded from outside the machine.
"""
from __future__ import annotations

import asyncio
import json
import os
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from sse_starlette.sse import EventSourceResponse

from groundzero import db

app = FastAPI(title="Ground Zero")
PAGE = Path(__file__).with_name("console.html")
SCOUT = os.environ.get("GZ_SCOUT_URL", "http://scout:8300")


def _plain(x: Any) -> Any:
    if isinstance(x, (datetime, date)):
        return x.isoformat()
    if isinstance(x, Decimal):
        return float(x)
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_plain(v) for v in x]
    if x is not None and type(x).__name__ in ("IPv4Address", "IPv6Address", "IPv4Interface", "IPv6Interface"):
        return str(x)
    return x


def q(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db.connect(reader=True, retries=5) as conn:
        return [_plain(dict(r)) for r in conn.execute(sql, params).fetchall()]


def one(sql: str, params: tuple = ()) -> dict[str, Any] | None:
    rows = q(sql, params)
    return rows[0] if rows else None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "runs": one("SELECT count(*) AS n FROM runs")["n"]}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return PAGE.read_text()


@app.get("/api/runs")
def runs_list() -> dict[str, Any]:
    latest = q("SELECT DISTINCT ON (scenario) run_id, scenario, status, started_at, cve_ids FROM runs "
               "ORDER BY scenario, run_id DESC")
    beat = one("SELECT beat_id, at, autonomy, note FROM beats ORDER BY beat_id DESC LIMIT 1")
    return {"latest": sorted(latest, key=lambda r: -r["run_id"]), "beat": beat}


@app.get("/api/run/{run_id}")
def run(run_id: int) -> dict[str, Any]:
    r = one("SELECT * FROM runs WHERE run_id = %s", (run_id,))
    if not r:
        raise HTTPException(404, "no such run")
    counts = q("SELECT grade, count(*) AS n FROM grades WHERE run_id = %s GROUP BY grade", (run_id,))
    score = one("SELECT * FROM scores WHERE run_id = %s ORDER BY created_at DESC LIMIT 1", (run_id,))
    hits = one("SELECT count(*) AS lines, count(DISTINCT device_id) AS devices, "
               "count(DISTINCT device_id) FILTER (WHERE outcome = 'success') AS success FROM hunt_hits WHERE run_id = %s", (run_id,))
    gk = q("SELECT agent, planted, verdict, count(*) AS n FROM claims WHERE run_id = %s GROUP BY 1, 2, 3", (run_id,))
    return {"run": r, "grades": {c["grade"]: c["n"] for c in counts}, "score": score, "hits": hits, "gatekeeper": gk}


@app.get("/api/run/{run_id}/devices")
def devices(run_id: int) -> list[dict[str, Any]]:
    return q("SELECT g.device_id, d.hostname, d.type, d.criticality, d.exposure, g.cve_id, g.grade, g.variant, g.decided_by, g.reason, "
             "g.collect, (SELECT count(*) FROM hunt_hits h WHERE h.run_id = g.run_id AND h.device_id = g.device_id) AS hits, "
             "(SELECT bool_or(outcome = 'success') FROM hunt_hits h WHERE h.run_id = g.run_id AND h.device_id = g.device_id) AS exploited, "
             "c.evidence->>'contradiction' AS contradiction "
             "FROM grades g JOIN devices d USING (device_id) "
             "LEFT JOIN cases c ON c.device_id = g.device_id AND c.cve_id = g.cve_id "
             "WHERE g.run_id = %s ORDER BY g.device_id", (run_id,))


@app.get("/api/run/{run_id}/device/{device_id}")
def device(run_id: int, device_id: str) -> dict[str, Any]:
    g = one("SELECT * FROM grades WHERE run_id = %s AND device_id = %s", (run_id, device_id))
    if not g:
        raise HTTPException(404, "no grade for this device in this run")
    dev = one("SELECT device_id, hostname, type, vendor, model, os, os_version, site, zone, criticality, exposure, internet_facing, host(mgmt_ip) AS ip FROM devices "
              "WHERE device_id = %s", (device_id,))
    proofs = q("SELECT proof_id, kind, ref, excerpt FROM proofs WHERE proof_id = ANY(%s) ORDER BY proof_id",
               (g.get("proof_ids") or [],))
    claims = q("SELECT claim_id, agent, statement, verdict, reason, proof_ids, planted FROM claims "
               "WHERE run_id = %s AND subject->>'device_id' = %s ORDER BY claim_id", (run_id, device_id))
    hits = q("SELECT h.log_id, h.indicator, h.outcome, h.proof_id, p.excerpt FROM hunt_hits h JOIN proofs p USING (proof_id) "
             "WHERE h.run_id = %s AND h.device_id = %s ORDER BY h.log_id", (run_id, device_id))
    case = one("SELECT status, approved, decided_by_analyst, prev_grade, evidence FROM cases WHERE device_id = %s AND cve_id = %s",
               (device_id, g["cve_id"]))
    decisions = q("SELECT decision_id, agent, kind, question, decided_by, action, reason, proof_ids FROM agent_decisions "
                  "WHERE run_id = %s AND subject->>'device_id' = %s ORDER BY decision_id", (run_id, device_id))
    return {"grade": g, "device": dev, "proofs": proofs, "claims": claims, "hits": hits, "case": case, "decisions": decisions}


@app.get("/api/proof/{proof_id}")
def proof(proof_id: int) -> dict[str, Any]:
    p = one("SELECT proof_id, kind, cve_id, device_id, ref, excerpt FROM proofs WHERE proof_id = %s", (proof_id,))
    if not p:
        raise HTTPException(404, "no such proof")
    if p["kind"] == "source_passage" and (p.get("ref") or {}).get("doc_id"):
        p["source"] = one("SELECT doc_id, url, source, kind, fetched_at FROM source_docs WHERE doc_id = %s", (p["ref"]["doc_id"],))
    return p


@app.get("/api/card/{cve_id}")
def card(cve_id: str) -> dict[str, Any]:
    c = one("SELECT cve_id, version, card, created_at FROM intel_cards_current WHERE cve_id = %s", (cve_id,))
    versions = q("SELECT version, created_at FROM intel_cards WHERE cve_id = %s ORDER BY version", (cve_id,))
    facts = q("SELECT claim_id, statement, value, verdict, reason, proof_ids, model FROM claims "
              "WHERE agent = 'librarian' AND subject->>'cve_id' = %s ORDER BY claim_id DESC LIMIT 120", (cve_id,))
    entry = one("SELECT entry_id, feed, entry, deep_look, reason, first_seen FROM feed_entries WHERE cve_id = %s "
                "ORDER BY entry_id DESC LIMIT 1", (cve_id,))
    return {"card": c, "versions": versions, "facts": facts, "entry": entry}


@app.get("/api/run/{run_id}/gatekeeper")
def gatekeeper(run_id: int) -> list[dict[str, Any]]:
    return q("SELECT claim_id, agent, model, planted, statement, verdict, stage, reason, proof_ids, "
             "subject->>'device_id' AS device_id FROM claims WHERE run_id = %s ORDER BY claim_id", (run_id,))


@app.get("/api/run/{run_id}/hunt")
def hunt(run_id: int) -> dict[str, Any]:
    search = q("SELECT body, ts FROM run_events WHERE run_id = %s AND agent = 'hunter' AND kind IN ('search', 'rule') "
               "ORDER BY event_id", (run_id,))
    hits = q("SELECT h.device_id, h.log_id, h.indicator, h.outcome, h.proof_id, p.excerpt FROM hunt_hits h "
             "JOIN proofs p USING (proof_id) WHERE h.run_id = %s ORDER BY h.device_id, h.log_id", (run_id,))
    run = one("SELECT cve_ids FROM runs WHERE run_id = %s", (run_id,)) or {"cve_ids": []}
    rules = q("SELECT rule_id, cve_id, status, approved, decided_by_analyst, decided_at, test_result FROM rules "
              "WHERE format = 'sigma' AND cve_id = ANY(%s) ORDER BY rule_id DESC", (run["cve_ids"],))
    log = q("SELECT decision_id, decision, analyst, note, at, ref->>'rule_id' AS rule_id FROM decision_log WHERE kind = 'rule' "
            "AND ref->>'cve_id' = ANY(%s) ORDER BY decision_id DESC", (run["cve_ids"],))
    return {"events": search, "hits": hits, "rules": rules, "rule_log": log}


SYNC = os.environ.get("GZ_SPLUNK_SYNC_URL", "http://splunk-sync:8400")


@app.post("/api/rule/{rule_id}/{action}")
def rule_decision(rule_id: int, action: str) -> JSONResponse:
    """Approve, reject or undo a detection rule. The decision is written and Splunk synced by splunk-sync."""
    if action not in ("approve", "reject", "undo"):
        raise HTTPException(400, "approve, reject or undo")
    try:
        r = requests.post(f"{SYNC}/rule/{rule_id}/{action}", params={"who": "analyst page"}, timeout=90)
        return JSONResponse(r.json(), status_code=r.status_code)
    except requests.RequestException as exc:
        return JSONResponse({"ok": False, "error": f"the rule service did not answer ({type(exc).__name__}); retry"},
                            status_code=503)


@app.get("/api/run/{run_id}/decisions")
def run_decisions(run_id: int) -> list[dict[str, Any]]:
    r = one("SELECT cve_ids, finished_at FROM runs WHERE run_id = %s", (run_id,))
    if not r:
        return []
    # the run's own decisions, and the ones about its CVE that led to it (Scout, triage, Compactor)
    return q("SELECT decision_id, created_at AS at, run_id, agent, kind, subject, question, answer, probability, decided_by, model, "
             "action, reason, proof_ids, claim_id FROM agent_decisions WHERE run_id = %s OR (run_id IS NULL AND "
             "subject->>'cve_id' = ANY(%s) AND created_at <= coalesce(%s, now())) ORDER BY decision_id",
             (run_id, r["cve_ids"], r["finished_at"]))


@app.get("/api/live")
def live() -> dict[str, Any]:
    entries = q("SELECT entry_id, cve_id, feed, scenario, deep_look, reason, first_seen, entry->>'name' AS name "
                "FROM feed_entries ORDER BY entry_id DESC LIMIT 30")
    scout = q("SELECT decision_id, created_at AS at, agent, kind, subject, question, decided_by, action, reason, probability FROM agent_decisions "
              "WHERE agent IN ('scout', 'profiler') ORDER BY decision_id DESC LIMIT 80")
    docs = q("SELECT doc_id, cve_id, url, kind, fetched_at, read_at FROM source_docs ORDER BY doc_id DESC LIMIT 40")
    cards = q("SELECT cve_id, version, created_at FROM intel_cards_current ORDER BY created_at DESC LIMIT 20")
    gk = q("SELECT agent, verdict, count(*) AS n FROM claims WHERE run_id IS NULL GROUP BY 1, 2 ORDER BY 1, 2")
    cost = one("SELECT coalesce(sum(cost_usd), 0) AS today, count(*) AS calls FROM llm_calls WHERE created_at >= current_date AND NOT replayed")
    try:
        scout_status = requests.get(f"{SCOUT}/status", timeout=3).json()
    except Exception:
        scout_status = {"mode": "unknown", "session": {}}
    return {"entries": entries, "decisions": scout, "docs": docs, "cards": cards, "gatekeeper": gk, "cost": cost,
            "scout": {"mode": scout_status.get("mode"), "session": scout_status.get("session")}}


@app.get("/api/settings")
def settings_get() -> dict[str, Any]:
    try:
        r = requests.get(f"{SCOUT}/settings", timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        raise HTTPException(503, f"the Scout does not answer ({type(exc).__name__})")


@app.post("/api/settings")
async def settings_post(request: Request) -> JSONResponse:
    body = await request.json()
    try:
        r = requests.post(f"{SCOUT}/settings", json={"changes": body.get("changes") or {}, "who": "analyst page"}, timeout=10)
    except Exception as exc:
        raise HTTPException(503, f"the Scout does not answer ({type(exc).__name__})")
    return JSONResponse(r.json(), status_code=r.status_code)


@app.get("/api/stream")
async def stream(request: Request, run_id: int | None = None) -> EventSourceResponse:
    """The run's events from the start, then new events, beats and decisions as they come."""
    async def gen():
        last_ev = 0
        last_dec = one("SELECT coalesce(max(decision_id), 0) AS m FROM agent_decisions")["m"] if run_id else 0
        last_beat = 0
        while not await request.is_disconnected():
            evs = await asyncio.to_thread(q, "SELECT event_id, run_id, ts, agent, kind, body FROM run_events WHERE "
                                          "event_id > %s AND (%s::bigint IS NULL OR run_id = %s) ORDER BY event_id LIMIT 500",
                                          (last_ev, run_id, run_id))
            for e in evs:
                last_ev = e["event_id"]
                yield {"event": "run_event", "data": json.dumps(e)}
            decs = await asyncio.to_thread(q, "SELECT decision_id, created_at AS at, run_id, agent, kind, subject, question, decided_by, action, reason, "
                                           "proof_ids FROM agent_decisions WHERE decision_id > %s ORDER BY decision_id LIMIT 200",
                                           (last_dec,))
            for d in decs:
                last_dec = d["decision_id"]
                yield {"event": "decision", "data": json.dumps(d)}
            b = await asyncio.to_thread(one, "SELECT beat_id, at, autonomy, note FROM beats ORDER BY beat_id DESC LIMIT 1")
            if b and b["beat_id"] != last_beat:
                last_beat = b["beat_id"]
                yield {"event": "beat", "data": json.dumps(b)}
            await asyncio.sleep(1)
    return EventSourceResponse(gen())
