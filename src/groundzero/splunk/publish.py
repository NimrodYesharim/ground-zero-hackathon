"""Sender: run results into Splunk index gz_runs through the event collector (spec 015, docs/13).

A service of its own, so it never blocks a run. Every couple of seconds it reads the database through the
read-only role, builds the rows, and sends the ones whose content changed. Each row has a stable
`event_key` and a `rev` (a hash of its content): a resend of the same content adds nothing, a changed
row (an analyst decision, a rule state) is a new row with the same key and a new rev, and the panels
keep the newest row per key. At start it reads back which revs Splunk already holds.

Never sent: anything from the answer key (no expected grade, no story, no per-device agreement), golden
exploit events, links to public exploit code. No scenario, CVE or product is named here.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import time
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import requests
import yaml

from groundzero import config, db
from groundzero.splunk import client

_LITELLM = Path(__file__).parents[3] / "deploy/litellm.yaml"


@functools.lru_cache(maxsize=1)
def _aliases() -> dict[str, str]:
    """The proxy's own config: model alias (parser, reasoner, judge) -> the real model, without the router prefix."""
    try:
        conf = yaml.safe_load(_LITELLM.read_text()) or {}
        return {m["model_name"]: str(m["litellm_params"]["model"]).removeprefix("openrouter/")
                for m in conf.get("model_list", []) if m.get("model_name") and m.get("litellm_params", {}).get("model")}
    except Exception:            # a missing or broken proxy config never stops the sender: names stay as aliases
        return {}


PROMPT_CAP = 8000
ANSWER_CAP = 4000


def prompt_text(request: Any) -> str | None:
    """A model call's messages as readable text, each under its role, cut at PROMPT_CAP characters."""
    msgs = (request or {}).get("messages") if isinstance(request, dict) else None
    if not msgs:
        return None
    t = "\n\n".join(f"{str(m.get('role', '')).upper()}\n{m.get('content', '')}" for m in msgs if isinstance(m, dict))
    return t if len(t) <= PROMPT_CAP else t[:PROMPT_CAP] + "… (cut)"


def answer_text(response: Any) -> str | None:
    """The model's answer as text: a string as it is, anything else as JSON, cut at ANSWER_CAP characters."""
    if response is None:
        return None
    t = response if isinstance(response, str) else json.dumps(response, ensure_ascii=False)
    return t if len(t) <= ANSWER_CAP else t[:ANSWER_CAP] + "… (cut)"


def model_name(model: str | None) -> str | None:
    """The real model behind an alias; a name that is not an alias (jev-1.16.0) is already real."""
    return _aliases().get(model, model) if model else model

HEC = os.environ.get("GZ_SPLUNK_HEC", "https://splunk:8088/services/collector/event")
INDEX = "gz_runs"
GRADES = ("confirmed", "likely", "mitigated", "unknown", "not_affected")


def _plain(x: Any) -> Any:
    if isinstance(x, (datetime, date)):
        return x.isoformat()
    if isinstance(x, Decimal):
        return float(x)
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_plain(v) for v in x]
    if x is not None and type(x).__name__.startswith("IPv"):
        return str(x)
    return x


def _ts(x: Any) -> float:
    if isinstance(x, datetime):
        return x.timestamp()
    return time.time()


def q(conn, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


# --------------------------------------------------------------------------------------------- rows
def build_rows(conn) -> list[tuple[str, str, float, dict[str, Any]]]:
    """(sourcetype, event_key, time, fields) for everything the dashboards show."""
    out: list[tuple[str, str, float, dict[str, Any]]] = []
    runs = q(conn, "SELECT r.*, (SELECT agent || ': ' || coalesce(body->>'text', kind) FROM run_events e "
                   "WHERE e.run_id = r.run_id ORDER BY event_id DESC LIMIT 1) AS step FROM runs r")
    scen = {r["run_id"]: r["scenario"] for r in runs}
    cve_scen = {c: r["scenario"] for r in sorted(runs, key=lambda x: x["run_id"]) for c in (r["cve_ids"] or [])}
    run_cve = {r["run_id"]: ",".join(r["cve_ids"] or []) for r in runs}
    for r in runs:
        cve = ",".join(r["cve_ids"] or [])
        out.append(("gz:run", f"run:{r['run_id']}", _ts(r["started_at"]), {
            "run_id": r["run_id"], "scenario": r["scenario"], "cve_id": cve, "status": r["status"],
            "mode": r["mode"], "mode_note": r.get("mode_note"), "search_backend": (r.get("search_backend") or "").split(":")[0],
            "search_reason": r.get("search_backend"), "step": (r.get("step") or "")[:160],
            "started": r["started_at"], "finished": r["finished_at"], "devices": r.get("device_count"),
            "variants": r.get("variant_count"), "model_variants": r.get("model_variants"),
            "cost_usd": r.get("cost_usd"), "tokens_in": r.get("tokens_in"), "tokens_out": r.get("tokens_out"),
            "failed_step": r.get("failed_step")}))
    # grades with the device, its case and short proof excerpts
    cases = q(conn, "SELECT g.*, d.hostname, d.os, d.type, d.exposure, d.internet_facing, d.criticality, "
                    "c.approved, c.decided_by_analyst, c.prev_grade, c.evidence->>'contradiction' AS contradiction, "
                    "(SELECT string_agg(left(p.excerpt, 140), ' | ' ORDER BY p.proof_id) FROM proofs p "
                    " WHERE p.proof_id = ANY(g.proof_ids)) AS facts "
                    "FROM grades g JOIN devices d USING (device_id) "
                    "LEFT JOIN cases c ON c.device_id = g.device_id AND c.cve_id = g.cve_id AND c.run_id = g.run_id")
    cost = device_costs(conn)
    for g in cases:
        c = cost.get((g["run_id"], g["device_id"], g["cve_id"]), {})
        out.append(("gz:case", f"case:{g['run_id']}:{g['device_id']}:{g['cve_id']}", _ts(g["created_at"]), {
            "run_id": g["run_id"], "scenario": scen.get(g["run_id"]), "cve_id": g["cve_id"],
            "device": g["device_id"], "hostname": g["hostname"], "os": g["os"], "device_type": g["type"],
            "exposure": g["exposure"], "internet_facing": bool(g["internet_facing"]), "criticality": g["criticality"],
            "grade": g["grade"], "exposed": g["grade"] in ("confirmed", "likely"), "decided_by": g["decided_by"],
            "variant": g["variant"], "reason": g["reason"], "rule_trace": " → ".join(g["rule_trace"] or []),
            "collect": g["collect"], "facts": g["facts"], "approved": g["approved"],
            "decided_by_analyst": g["decided_by_analyst"], "prev_grade": g["prev_grade"],
            "contradiction": g["contradiction"], **c}))
    hits = q(conn, "SELECT h.*, d.hostname, l.ts, host(l.src_ip) AS src_ip, l.path, l.status, r.cve_ids "
                   "FROM hunt_hits h JOIN devices d USING (device_id) JOIN sim_logs l USING (log_id) JOIN runs r USING (run_id)")
    for h in hits:
        out.append(("gz:hit", f"hit:{h['run_id']}:{h['log_id']}:{h['indicator']}", _ts(h["ts"]), {
            "run_id": h["run_id"], "scenario": scen.get(h["run_id"]), "cve_id": ",".join(h["cve_ids"] or []),
            "device": h["device_id"], "hostname": h["hostname"], "log_id": h["log_id"], "src_ip": h["src_ip"],
            "indicator": h["indicator"], "outcome": h["outcome"], "path": h["path"], "status": h["status"],
            "proof_id": h["proof_id"]}))
    claims = q(conn, "SELECT c.claim_id, c.run_id, c.agent, c.model, c.subject, c.statement, c.verdict, c.stage, c.planted, "
                     "c.reason, c.created_at, "
                     "CASE WHEN c.verdict = 'unsupported' THEN l.request END AS request, "
                     "CASE WHEN c.verdict = 'unsupported' THEN l.response END AS response "
                     "FROM claims c LEFT JOIN llm_calls l ON l.call_id = c.call_id")
    for c in claims:
        subj = c["subject"] or {}
        row = {
            "run_id": c["run_id"], "scenario": scen.get(c["run_id"]) or "intel", "cve_id": subj.get("cve_id"),
            "claim_id": c["claim_id"], "agent": c["agent"], "model": c["model"], "device": subj.get("device_id"),
            "statement": (c["statement"] or "")[:300], "verdict": c["verdict"] or "pending", "stage": c["stage"],
            "planted": bool(c["planted"]), "reason": (c["reason"] or "")[:300]}
        # a rejected claim (a hallucination) carries the prompt and the answer that made it, so it can be read
        if c["verdict"] == "unsupported" and c["request"] is not None:
            row["prompt"] = prompt_text(c["request"])
            row["model_answer"] = answer_text(c["response"])
        out.append(("gz:verdict", f"verdict:{c['claim_id']}", _ts(c["created_at"]), row))
    # the score: aggregates only, never a per-device expected grade
    for s in q(conn, "SELECT s.*, r.cost_usd, r.tokens_in, r.tokens_out, r.device_count, r.model_variants, r.variant_count "
                     "FROM scores s JOIN runs r USING (run_id)"):
        hal = s.get("hallucination") or {}
        out.append(("gz:score", f"score:{s['run_id']}", _ts(s["created_at"]), {
            "run_id": s["run_id"], "scenario": scen.get(s["run_id"]), "cve_id": s["cve_id"],
            "agreement": s["agreement"], "precision": s["precision"], "recall": s["recall"],
            "false_confirmed": s["false_confirmed"], "keyed_devices": hal.get("keyed_devices"),
            "planted_caught": hal.get("planted_caught", hal.get("planted_rejected")),
            "devices": s["device_count"], "variants": s["variant_count"], "model_variants": s["model_variants"],
            "cost_usd": s["cost_usd"], "tokens_in": s["tokens_in"], "tokens_out": s["tokens_out"]}))
    for r in q(conn, "SELECT * FROM rules WHERE format = 'sigma'"):
        body = r["body"] or ""
        spl = body.split("# spl\n", 1)[1].strip() if "# spl\n" in body else ""
        test = r.get("test_result") or {}
        state = "enabled" if r["approved"] else ("rejected" if r["approved"] is False else "draft")
        out.append(("gz:rule", f"rule:{r['rule_id']}", _ts(r.get("decided_at")), {
            "rule_id": r["rule_id"], "cve_id": r.get("cve_id"), "scenario": cve_scen.get(r.get("cve_id")), "state": state,
            "saved_search": test.get("saved_search"), "spl": spl, "tp": test.get("tp"), "fp": test.get("fp"),
            "attack_lines": test.get("attack_lines"), "clean_lines": test.get("clean_lines"),
            "splunk_equals_stored": test.get("splunk_equals_stored"), "decided_by_analyst": r.get("decided_by_analyst")}))
    # intel: feed entries and card versions
    # each feed entry with what it led to: the card created, updated (and what changed), or seen again unchanged
    cards_by_cve: dict[str, list[dict[str, Any]]] = {}
    for c in q(conn, "SELECT cve_id, version, changed_fields, created_at FROM intel_cards ORDER BY cve_id, version"):
        cards_by_cve.setdefault(c["cve_id"], []).append(c)
    entries = q(conn, "SELECT f.*, (SELECT count(*) FROM source_docs d WHERE d.cve_id = f.cve_id) AS pages, "
                      "(SELECT count(*) FROM claims c WHERE c.agent = 'librarian' AND c.subject->>'cve_id' = f.cve_id "
                      " AND c.verdict = 'supported') AS facts FROM feed_entries f ORDER BY f.cve_id, f.first_seen")
    for i, e in enumerate(entries):
        ent = e["entry"] or {}
        nxt = entries[i + 1] if i + 1 < len(entries) and entries[i + 1]["cve_id"] == e["cve_id"] else None
        seen = sum(1 for x in entries[:i + 1] if x["cve_id"] == e["cve_id"])
        made = [c for c in cards_by_cve.get(e["cve_id"], []) if c["created_at"] >= e["first_seen"]
                and (nxt is None or c["created_at"] < nxt["first_seen"])]
        before = [c for c in cards_by_cve.get(e["cve_id"], []) if c["created_at"] < e["first_seen"]]
        if made:
            c = made[-1]
            action = "card created" if c["version"] == 1 else f"card updated to v{c['version']}"
            new = ", ".join(c["changed_fields"] or []) if c["version"] > 1 else "first card: " + ", ".join((c["changed_fields"] or [])[:6])
        elif before:
            action, new = f"seen again · card v{before[-1]['version']} unchanged", "nothing new on the card"
        elif e["deep_look"]:
            action, new = "reading the pages", "card not ready yet"
        else:
            action, new = "recorded only", e["reason"] or ""
        out.append(("gz:intel", f"entry:{e['entry_id']}", _ts(e["first_seen"]), {
            "kind": "entry", "scenario": e["scenario"] or "live", "cve_id": e["cve_id"], "feed": e["feed"],
            "name": ent.get("name"), "vendor": ent.get("vendor"), "product": ent.get("product"),
            "deep_look": bool(e["deep_look"]), "why": e["reason"], "pages": e["pages"], "facts": e["facts"],
            "in_kev": ent.get("in_kev"), "cvss": ent.get("cvss"), "date_added": ent.get("date_added"),
            "card_action": action, "whats_new": new[:300], "times_seen": seen,
            "description": (ent.get("description") or "")[:1200], "link": (ent.get("start") or [None])[0],
            "status": ent.get("status")}))
    for c in q(conn, "SELECT cve_id, version, changed_fields, created_at, card FROM intel_cards"):
        card = c["card"] or {}
        prod = ", ".join(sorted({p.get("product") for p in card.get("products", []) if p.get("product")}))
        out.append(("gz:intel", f"card:{c['cve_id']}:{c['version']}", _ts(c["created_at"]), {
            "kind": "card", "cve_id": c["cve_id"], "card_version": c["version"], "product": prod,
            "changed": ", ".join(c["changed_fields"] or []), "fixed": ", ".join(map(str, card.get("fixed", []))),
            "scenario": cve_scen.get(c["cve_id"]), "name": card.get("name") or card.get("title")}))
    for d in q(conn, "SELECT * FROM agent_decisions"):
        subj = d["subject"] or {}
        out.append(("gz:decision", f"decision:{d['decision_id']}", _ts(d["created_at"]), {
            "run_id": d["run_id"], "scenario": scen.get(d["run_id"]), "cve_id": subj.get("cve_id"),
            "agent": d["agent"], "kind": d["kind"], "question": d["question"], "decided_by": d["decided_by"],
            "action": d["action"], "reason": (d["reason"] or "")[:300], "probability": d["probability"],
            "device": subj.get("device_id"), "url": subj.get("url")}))
    for d in q(conn, "SELECT * FROM decision_log"):
        ref = d["ref"] or {}
        out.append(("gz:decision", f"analyst:{d['decision_id']}", _ts(d["at"]), {
            "agent": "analyst", "kind": f"{d['kind']}_decision", "question": f"{d['decision']} {d['kind']} "
            f"{ref.get('rule_id') or ref.get('device_id') or ''}".strip(), "decided_by": d["analyst"] or "analyst",
            "action": d["decision"], "reason": (d["note"] or "")[:300], "cve_id": ref.get("cve_id"),
            "rule_id": ref.get("rule_id")}))
    # every model call with the CVE it was for: its run's CVE, else the claim it checked, else the one CVE its
    # request names; and the phase it belongs to
    for m in q(conn, "SELECT l.call_id, l.run_id, l.role, l.model, l.agent, l.replayed, l.stop_reason, l.tokens_in, "
                     "l.tokens_out, l.cost_usd, l.list_cost_usd, l.latency_ms, l.kind, l.created_at, "
                     "(SELECT c.subject->>'cve_id' FROM claims c WHERE c.call_id = l.call_id AND c.subject ? 'cve_id' LIMIT 1) AS claim_cve, "
                     "(SELECT CASE WHEN count(DISTINCT x[1]) = 1 THEN min(x[1]) END "
                     " FROM regexp_matches(l.request::text, '(CVE-[0-9]{4}-[0-9]+)', 'g') AS x) AS request_cve "
                     "FROM llm_calls l"):
        agent = m["agent"] or m["role"]
        phase = ("finding and reading the intel" if m["run_id"] is None else
                 "hunt and rule" if agent == "hunter" else "grading the fleet")
        out.append(("gz:llm", f"llm:{m['call_id']}", _ts(m["created_at"]), {
            "run_id": m["run_id"], "scenario": scen.get(m["run_id"]),
            "cve_id": run_cve.get(m["run_id"]) or m["claim_cve"] or m["request_cve"], "phase": phase,
            "agent": agent, "role": m["role"],
            "model": m["model"], "model_name": model_name(m["model"]), "kind": m["kind"], "replayed": bool(m["replayed"]), "stop": m["stop_reason"],
            "tokens_in": m["tokens_in"], "tokens_out": m["tokens_out"], "cost_usd": m["cost_usd"],
            "live_price_usd": live_price(m), "latency_ms": m["latency_ms"]}))
    out += next_steps(conn, scen)
    out += agents(conn, runs, scen)
    # the CVE's life: the world's events (never the golden rows, never a link) and ours
    for e in q(conn, "SELECT event_id, cve_id, stage, ts, ts_approx, source, note FROM exploit_events "
                     "WHERE source <> 'golden' AND cve_id IN (SELECT cve_id FROM intel_cards)"):
        out.append(("gz:timeline", f"world:{e['event_id']}", _ts(e["ts"]), {
            "cve_id": e["cve_id"], "scenario": cve_scen.get(e["cve_id"]), "stage": e["stage"], "date": e["ts"],
            "approx": e["ts_approx"], "origin": e["source"], "note": (e["note"] or "")[:200], "ours": False}))
    for e in q(conn, "SELECT min(entry_id) AS entry_id, cve_id, min(first_seen) AS ts FROM feed_entries "
                     "WHERE cve_id IN (SELECT cve_id FROM intel_cards) GROUP BY cve_id"):
        out.append(("gz:timeline", f"ours:entry:{e['cve_id']}", _ts(e["ts"]), {
            "cve_id": e["cve_id"], "scenario": cve_scen.get(e["cve_id"]), "stage": "entry seen", "date": e["ts"],
            "origin": "feed", "note": f"feed entry {e['entry_id']}", "ours": True}))
    for c in q(conn, "SELECT cve_id, version, created_at FROM intel_cards"):
        out.append(("gz:timeline", f"ours:card:{c['cve_id']}:{c['version']}", _ts(c["created_at"]), {
            "cve_id": c["cve_id"], "scenario": cve_scen.get(c["cve_id"]), "stage": "card version", "date": c["created_at"],
            "origin": "librarian", "note": f"card v{c['version']}", "ours": True}))
    for r in runs:
        for c in r["cve_ids"] or []:
            out.append(("gz:timeline", f"ours:run:{r['run_id']}:{c}", _ts(r["started_at"]), {
                "cve_id": c, "scenario": r["scenario"], "stage": "run", "date": r["started_at"], "origin": "orchestrator",
                "note": f"run {r['run_id']} {r['status']}", "ours": True}))
    for d in q(conn, "SELECT decision_id, ref->>'cve_id' AS cve_id, decision, at FROM decision_log WHERE kind = 'rule'"):
        out.append(("gz:timeline", f"ours:rule:{d['decision_id']}", _ts(d["at"]), {
            "cve_id": d["cve_id"], "scenario": cve_scen.get(d["cve_id"]), "stage": f"rule {d['decision']}",
            "date": d["at"], "origin": "analyst", "note": f"detection rule {d['decision']}", "ours": True}))
    # sources: pages kept (stored) and turned down (the Scout's decisions); never a link to public exploit code
    poc = {r["url"] for r in q(conn, "SELECT url FROM exploit_events WHERE url IS NOT NULL AND source = 'poc_github'")}
    for d in q(conn, "SELECT doc_id, cve_id, source, kind, fetched_at, simulated, url, "
                     "(SELECT count(*) FROM claims c WHERE c.agent = 'librarian' AND c.verdict = 'supported' AND "
                     " c.subject->>'cve_id' = s.cve_id AND c.subject->>'doc_id' = s.doc_id::text) AS facts, "
                     "substring(url from '://([^/]+)') AS domain FROM source_docs s"):
        out.append(("gz:source", f"doc:{d['doc_id']}", _ts(d["fetched_at"]), {
            "cve_id": d["cve_id"], "scenario": cve_scen.get(d["cve_id"]), "domain": d["domain"] or d["source"],
            "kind": d["kind"], "kept": True, "seeded": bool(d["simulated"]), "facts": d["facts"],
            "url": d["url"] if not d["simulated"] and d["url"] not in poc and "/poc" not in (d["url"] or "").lower() else None,
            "reason": "kept"}))
    return out


def agents(conn, runs: list[dict[str, Any]], scen: dict[int, str]) -> list[tuple[str, str, float, dict[str, Any]]]:
    """gz:agent: each agent's state per run (working, done, rejected) and how long it took."""
    rows = []
    now = time.time()
    for r in q(conn, "SELECT e.run_id, e.agent, min(e.ts) AS t0, max(e.ts) AS t1, "
                     "(SELECT count(*) FROM claims c WHERE c.run_id = e.run_id AND c.agent = e.agent AND c.verdict = 'unsupported' "
                     " AND NOT c.planted) AS rejected FROM run_events e GROUP BY 1, 2"):
        run = next((x for x in runs if x["run_id"] == r["run_id"]), {})
        last = run.get("step", "").split(":")[0] if run.get("status") == "running" else None
        state = "working" if last == r["agent"] else ("rejected" if r["rejected"] else "done")
        rows.append(("gz:agent", f"agent:{r['run_id']}:{r['agent']}", _ts(r["t0"]), {
            "run_id": r["run_id"], "scenario": scen.get(r["run_id"]), "agent": r["agent"], "state": state,
            "started": r["t0"], "seconds": round((r["t1"] - r["t0"]).total_seconds(), 1)}))
    # the Scout says what it is doing (scout_status, written by the Scout)
    st = q(conn, "SELECT state, doing, cve_id, url, next_feed, updated_at FROM scout_status WHERE id = 1")
    if st:
        x = st[0]
        fresh = now - x["updated_at"].timestamp() < 90
        state = "working" if fresh and x["state"] != "waiting" else ("idle" if fresh else "stopped")
        doing = x["doing"] if fresh else "no word from the Scout for over 90 s"
        if x["state"] == "waiting" and x["next_feed"]:
            doing += " at " + x["next_feed"].strftime("%H:%M:%S") + " UTC"
        rows.append(("gz:agent", "agent:intel:scout", now, {"agent": "scout", "state": state, "scenario": "live",
                                                             "doing": doing, "cve_id": x["cve_id"],
                                                             "url": x["url"] if "poc" not in (x["url"] or "").lower() else None,
                                                             "activity": x["state"]}))
    # the other intel agents: working when they wrote something in the last two minutes
    for agent, sql in (("scout", "SELECT max(first_seen) FROM feed_entries"), ("librarian", "SELECT max(created_at) FROM claims WHERE agent = 'librarian'"),
                       ("compactor", "SELECT max(created_at) FROM intel_cards")):
        t = conn.execute(sql).fetchone()
        t = list(t.values())[0] if t else None
        state = "idle" if t is None else ("working" if now - t.timestamp() < 120 else "done")
        if agent == "scout" and st:
            continue
        rows.append(("gz:agent", f"agent:intel:{agent}", now, {"agent": agent, "state": state, "scenario": "live",
                                                              "last": t}))
    return rows


def live_price(m: dict[str, Any]) -> float:
    """What the call costs when made live: its own price when it was live or recorded with one, else the model
    client's price table on its tokens (one place for prices: groundzero.llm.PRICES)."""
    from groundzero import llm
    for v in (m.get("list_cost_usd"), m.get("cost_usd")):
        if v:
            return float(v)
    return round(llm._cost(m.get("role") or "reasoner", int(m.get("tokens_in") or 0), int(m.get("tokens_out") or 0)), 8)


def device_costs(conn) -> dict[tuple, dict[str, Any]]:
    """What one device's grade cost, divided by code from the model-call log (docs/13, cost of what you see):
    its grade (the variant's call ÷ the devices in the variant), the Gatekeeper checks that name it, its share of
    the run's hunt, its share of the CVE's intel. Paid, and at the live price (a replay pays $0)."""
    from collections import Counter, defaultdict
    calls = {c["call_id"]: dict(c, live=live_price(c)) for c in q(conn,
             "SELECT call_id, run_id, agent, role, request::text AS request, cost_usd, list_cost_usd, tokens_in, tokens_out "
             "FROM llm_calls")}
    claims = {c["claim_id"]: c for c in q(conn, "SELECT claim_id, agent, call_id, subject->>'cve_id' AS cve FROM claims")}
    grades = q(conn, "SELECT run_id, device_id, cve_id, variant, claim_ids FROM grades")
    devices = [r["device_id"] for r in q(conn, "SELECT device_id FROM devices")]
    vsize = Counter((g["run_id"], g["cve_id"], g["variant"]) for g in grades)
    ndev = {r["cve_id"]: r["n"] for r in q(conn, "SELECT cve_id, count(DISTINCT device_id) AS n FROM grades GROUP BY 1")}
    rundev = {r["run_id"]: r["device_count"] or 1 for r in q(conn, "SELECT run_id, device_count FROM runs")}
    checks: dict[tuple, list[float]] = defaultdict(lambda: [0.0, 0.0])
    hunt: dict[int, list[float]] = defaultdict(lambda: [0.0, 0.0])
    intel: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])
    cve_of_call = {c["call_id"]: c["cve"] for c in claims.values() if c["call_id"] and c["cve"]}
    for c in calls.values():
        paid, live = float(c["cost_usd"] or 0), float(c["live"] or 0)
        if c["run_id"] is None:
            cve = cve_of_call.get(c["call_id"])
            if cve:
                intel[cve][0] += paid
                intel[cve][1] += live
        elif c["agent"] == "hunter":
            hunt[c["run_id"]][0] += paid / rundev.get(c["run_id"], 1)
            hunt[c["run_id"]][1] += live / rundev.get(c["run_id"], 1)
        elif c["agent"] == "gatekeeper":
            named = [d for d in devices if d in (c["request"] or "")]
            for d in named:
                checks[(c["run_id"], d)][0] += paid / len(named)
                checks[(c["run_id"], d)][1] += live / len(named)
    out: dict[tuple, dict[str, Any]] = {}
    for g in grades:
        n = vsize[(g["run_id"], g["cve_id"], g["variant"])] or 1
        gp = gl = 0.0
        tok = 0
        for cid in g["claim_ids"] or []:
            cl = claims.get(cid)
            call = calls.get(cl["call_id"]) if cl and cl["agent"] == "correlator" else None
            if call:
                gp += float(call["cost_usd"] or 0) / n
                gl += float(call["live"] or 0) / n
                tok += int((call["tokens_in"] or 0) + (call["tokens_out"] or 0)) // n
        ch, hu, it = checks[(g["run_id"], g["device_id"])], hunt[g["run_id"]], intel[g["cve_id"]]
        nd = ndev.get(g["cve_id"]) or 1
        parts = {"cost_grade": gp, "cost_grade_live": gl, "cost_checks": ch[0], "cost_checks_live": ch[1],
                 "cost_hunt": hu[0], "cost_hunt_live": hu[1], "cost_intel": it[0] / nd, "cost_intel_live": it[1] / nd}
        parts = {k: round(v, 9) for k, v in parts.items()}
        parts["cost_total"] = round(sum(v for k, v in parts.items() if not k.endswith("_live")), 9)
        parts["cost_total_live"] = round(sum(v for k, v in parts.items() if k.endswith("_live")), 9)
        parts["tokens_grade"] = tok
        out[(g["run_id"], g["device_id"], g["cve_id"])] = parts
    return out


def next_steps(conn, scen: dict[int, str]) -> list[tuple[str, str, float, dict[str, Any]]]:
    """gz:next: what to do per CVE, built by code from the card, the grades and the rule; no model."""
    rows = []
    latest = q(conn, "SELECT DISTINCT ON (c) c AS cve_id, run_id FROM runs, unnest(cve_ids) c WHERE status = 'finished' "
                     "ORDER BY c, run_id DESC")
    for lr in latest:
        cve, run_id = lr["cve_id"], lr["run_id"]
        card = (q(conn, "SELECT card FROM intel_cards_current WHERE cve_id = %s", (cve,)) or [{}])[0].get("card") or {}
        g = {r["grade"]: r["n"] for r in q(conn, "SELECT grade, count(*) AS n FROM grades WHERE run_id = %s AND cve_id = %s "
                                                 "GROUP BY 1", (run_id, cve))}
        collect = q(conn, "SELECT collect, count(*) AS n FROM grades WHERE run_id = %s AND cve_id = %s AND collect IS NOT NULL "
                          "GROUP BY 1 ORDER BY 2 DESC LIMIT 2", (run_id, cve))
        rule = q(conn, "SELECT approved FROM rules WHERE cve_id = %s ORDER BY rule_id DESC LIMIT 1", (cve,))
        steps = []
        exposed = g.get("confirmed", 0) + g.get("likely", 0)
        if exposed and card.get("fixed"):
            steps.append((f"Upgrade the {exposed} exposed device(s) to a fixed release: {', '.join(map(str, card['fixed']))}",
                          "card field: fixed"))
        mit = [m.get("text") or m.get("key") for m in card.get("mitigations", []) if m.get("text") or m.get("key")]
        if exposed and mit:
            steps.append((f"Until patched, apply on the likely devices: {mit[0]}", "card field: mitigations"))
        for c in collect:
            steps.append((f"On {c['n']} device(s): {c['collect']}", "grades: collection request"))
        if rule and rule[0]["approved"] is None:
            steps.append(("Approve the detection rule so Splunk watches for the attack", "rule: draft"))
        elif not rule and (card.get("iocs") or {}) and any((card.get("iocs") or {}).values()):
            steps.append(("A detection rule will be drafted from the card's indicators", "card field: iocs"))
        for i, (action, cites) in enumerate(steps, 1):
            rows.append(("gz:next", f"next:{cve}:{i}", time.time(), {
                "cve_id": cve, "run_id": run_id, "scenario": scen.get(run_id), "order": i, "action": action,
                "cites": cites}))
        # remove stale steps by sending an empty row for the next index is not needed: panels keep the latest run's set
    return rows


# --------------------------------------------------------------------------------------------- sending
def _rev(fields: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(_plain(fields), sort_keys=True, default=str).encode()).hexdigest()[:12]


def held_revs() -> dict[str, str]:
    rows = client.oneshot(f'search index={INDEX} | sort 0 - sent_at | dedup event_key | table event_key rev', timeout=120)
    return {r["event_key"]: r["rev"] for r in rows if r.get("event_key")}


def send(rows: list[tuple[str, str, float, dict[str, Any]]], have: dict[str, str]) -> int:
    token = os.environ.get("SPLUNK_HEC_TOKEN", "")
    batch, keys = [], []
    for st, key, ts, fields in rows:
        f = {k: v for k, v in _plain(fields).items() if v is not None and v != ""}
        rev = _rev(f)
        if have.get(key) == rev:
            continue
        ev = dict(f, event_key=key, rev=rev, sent_at=time.time())
        batch.append(json.dumps({"time": ts, "index": INDEX, "sourcetype": st, "source": "groundzero:publish",
                                 "host": "groundzero", "event": ev}, default=str))
        keys.append((key, rev))
    for i in range(0, len(batch), 300):
        r = requests.post(HEC, headers={"Authorization": f"Splunk {token}"}, data="\n".join(batch[i:i + 300]),
                          verify=config.SPLUNK_VERIFY, timeout=30)
        r.raise_for_status()
    for k, v in keys:
        have[k] = v
    return len(batch)


def main() -> None:
    from groundzero.splunk import setup
    if not config.SPLUNK_ON:
        print("splunk-publish: Splunk switched off; nothing to send", flush=True)
        while True:
            time.sleep(3600)
    have: dict[str, str] | None = None
    last_setup = 0.0
    while True:
        ok, why = client.health()
        if not ok:
            have = None
            time.sleep(15)
            continue
        try:
            if have is None:
                have = held_revs()
                print(f"splunk-publish: Splunk holds {len(have)} row key(s)", flush=True)
            if time.time() - last_setup > 300:
                setup.ensure()           # dashboards from the files, saved searches follow the database
                last_setup = time.time()
            with db.connect(reader=True, retries=5) as conn:
                rows = build_rows(conn)
            n = send(rows, have)
            if n:
                print(f"splunk-publish: sent {n} changed row(s) of {len(rows)}", flush=True)
                setup.sync_rules()
        except Exception as exc:
            print(f"splunk-publish: {type(exc).__name__}: {str(exc)[:240]}", flush=True)
            have = None
            time.sleep(10)
            continue
        time.sleep(2)


if __name__ == "__main__":
    main()
