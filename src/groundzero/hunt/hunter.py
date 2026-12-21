"""Hunter: searches every device's web logs for the card's indicators, through the read-only tools.

Each burst of hits (one device, one source, within minutes) gets one outcome, success or attempt, from its
lines and their neighbours: a rule where the lines settle it (a refused request is an attempt, a later
request to the uploaded file that succeeded is a success), Jev (D8) where they do not. The outcome is a
claim that cites its lines, checked by the Gatekeeper. A new attacker address seen in the hits may be
worth a search on all devices (D9), three at most. A success on a device graded not affected or mitigated
is a contradiction and gets exactly one re-check (D10). Grades are never overwritten; the case is flagged.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from groundzero import db, llm, questions, runs
from groundzero.correlation import correlator
from groundzero.evidence import decisions, gatekeeper, ledger
from groundzero.hunt import sigma
from groundzero.tools import client as tools

MAX_FOLLOW_UPS = 3
BURST_MINUTES = 10


def _line(h: dict[str, Any]) -> str:
    return (f"{h['ts']} {h['device_id']} {h['src_ip']} {h['method']} {h['path']} {h['status']} "
            f"ua=\"{h['user_agent'] or ''}\" upload=\"{h['upload_filename'] or ''}\" log_id={h['log_id']}")


def _bursts(hits: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    out: list[list[dict[str, Any]]] = []
    for h in sorted(hits, key=lambda x: (x["device_id"], x["src_ip"] or "", x["ts"], x["log_id"])):
        last = out[-1][-1] if out else None
        if (last and last["device_id"] == h["device_id"] and last["src_ip"] == h["src_ip"]
                and (datetime.fromisoformat(h["ts"]) - datetime.fromisoformat(last["ts"])).total_seconds()
                <= BURST_MINUTES * 60):
            out[-1].append(h)
        else:
            out.append([h])
    return out


def _matched(h: dict[str, Any], iocs: dict[str, Any]) -> str:
    import re
    for ua in iocs.get("user_agent_contains") or []:
        if ua.lower() in (h.get("user_agent") or "").lower():
            return f"user agent contains {ua}"
    for p in iocs.get("upload_filename_regex") or []:
        try:
            if h.get("upload_filename") and re.fullmatch(p.strip("^$"), h["upload_filename"]):
                return f"upload name matches {p}"
        except re.error:
            continue
    if h.get("src_ip") in (iocs.get("ips") or []):
        return f"source address {h['src_ip']}"
    return "indicator"


def _outcome_rule(burst: list[dict[str, Any]], around: list[dict[str, Any]]) -> tuple[str | None, str]:
    """Success versus attempt from the lines, not the status code alone. None: the lines do not settle it."""
    if all((h["status"] or 0) >= 400 for h in burst):
        return "attempt", f"every request was refused (status {', '.join(sorted({str(h['status']) for h in burst}))})"
    names = {h["upload_filename"] for h in burst if h.get("upload_filename")}
    ids = {h["log_id"] for h in burst}
    later = [x for x in around if x["log_id"] not in ids and any(n in (x["path"] or "") for n in names)]
    ok_later = [x for x in later if 200 <= (x["status"] or 0) < 400]
    if ok_later:
        return "success", f"a later request to the uploaded file succeeded (log {ok_later[0]['log_id']})"
    if later:
        return "attempt", f"later requests to the uploaded file failed (log {later[0]['log_id']})"
    return None, "the requests were accepted, and no later line shows whether the upload worked"


def _decide_outcome(run_id: int, cve_id: str, burst: list[dict[str, Any]], bucket: str) -> tuple[str | None, str, str, Any]:
    """Returns (outcome or None for unrelated, decided_by, reason, model answer)."""
    first = burst[0]
    around = tools.call("logs_get_lines", device_id=first["device_id"], log_id=first["log_id"], minutes=15) or []
    out, why = _outcome_rule(burst, around)
    if out:
        return out, "rule", why, None
    neighbours = [x for x in around if x["log_id"] not in {h["log_id"] for h in burst}][:20]
    state, qs = questions.hit_outcome({"lines": [_line(h) for h in burst]}, [_line(x) for x in neighbours])
    r = llm.judge(state, qs, run_id=run_id, bucket=bucket, agent="hunter", prompt_version=questions.VERSION)
    if not r.ok:
        return "attempt", "pending", f"{why}; the judgment did not come back ({r.stop_reason}), so it counts as an attempt", None
    ans = (r.content or {}).get("outcome") or {}
    pick = ans.get("choice")
    p = float((ans.get("probabilities") or {}).get(pick, ans.get("confidence") or 0))
    if pick == "successful" and p >= 0.80:
        return "success", "jev", f"{why}; Jev read the lines as a successful exploitation ({p:.2f})", ans
    if pick == "unrelated" and p >= 0.80:
        return None, "jev", f"Jev read the lines as ordinary traffic ({p:.2f})", ans
    return "attempt", "jev", f"{why}; Jev did not read them as a success ({pick} {p:.2f})", ans


def _grade_of(run_id: int, device_id: str, cve_id: str) -> str | None:
    with db.connect(reader=True) as conn:
        row = conn.execute("SELECT grade FROM grades WHERE run_id = %s AND device_id = %s AND cve_id = %s",
                           (run_id, device_id, cve_id)).fetchone()
    return row["grade"] if row else None


def _store_burst(run_id: int, cve_id: str, burst: list[dict[str, Any]], iocs: dict[str, Any], search: dict[str, Any],
                 bucket: str, follow_up: str | None = None) -> dict[str, Any] | None:
    dev = burst[0]["device_id"]
    pids: dict[int, dict[str, Any]] = {}
    for h in burst:
        ref = {"table": "sim_logs", "log_id": h["log_id"], "backend": search.get("backend"),
               "search": search.get("spl") or "stored-log query", "sid": search.get("sid")}
        pid = ledger.store_proof("log_hit", ref, _line(h), cve_id=cve_id, device_id=dev)
        pids[pid] = {"proof_id": pid, "kind": "log_hit", "cve_id": cve_id, "device_id": dev, "ref": ref, "excerpt": _line(h)}
    outcome, by, why, ans = _decide_outcome(run_id, cve_id, burst, bucket)
    src = burst[0]["src_ip"]
    ind = follow_up or _matched(burst[0], iocs)
    decisions.record(agent="hunter", kind="D8", subject={"cve_id": cve_id, "device_id": dev, "log_ids": [h["log_id"] for h in burst]},
                     question="Did these requests exploit the device?", answer=ans, decided_by=by,
                     action=outcome or "not a hit", reason=why, proof_ids=list(pids), run_id=run_id,
                     key=f"D8:{run_id}:{dev}:{burst[0]['log_id']}")
    if outcome is None:
        return None
    verb = "exploited" if outcome == "success" else "probed"
    cid, verdict = gatekeeper.submit_inline(
        agent="hunter", subject={"cve_id": cve_id, "device_id": dev},
        statement=f"{dev} was {verb} from {src}: {len(burst)} request(s) carrying {ind} ({outcome}; {why})",
        value={"src_ip": src}, proofs=pids, run_id=run_id, claim_key=f"hunt:{run_id}:{dev}:{burst[0]['log_id']}")
    with db.connect() as conn:
        for h in burst:
            pid = next(p for p, v in pids.items() if v["ref"]["log_id"] == h["log_id"])
            conn.execute("INSERT INTO hunt_hits (run_id, device_id, log_id, indicator, outcome, proof_id) "
                         "VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                         (run_id, dev, h["log_id"], ind, outcome, pid))
    for h in burst:
        runs.event(run_id, "hunter", "hit", {"cve_id": cve_id, "device_id": dev, "log_id": h["log_id"],
                                             "src_ip": src, "indicator": ind, "outcome": outcome,
                                             "claim_id": cid, "verdict": verdict})
    return {"device_id": dev, "src_ip": src, "outcome": outcome, "claim_id": cid, "verdict": verdict,
            "proof_ids": list(pids), "log_ids": [h["log_id"] for h in burst]}


def _recheck(run_id: int, cve_id: str, card: dict[str, Any], facts_by_dev: dict[str, Any], hit: dict[str, Any]) -> None:
    """D10: a success on a device graded not affected or mitigated. Exactly one re-check; grades stay."""
    dev = hit["device_id"]
    grade = _grade_of(run_id, dev, cve_id)
    if grade not in ("not_affected", "mitigated"):
        return
    f = facts_by_dev.get(dev)
    again = correlator.rules(card, f) if f is not None else None
    re_grade = again.grade if again else "undecided by rules"
    why = (f"a successful hit from {hit['src_ip']} contradicts the grade {grade.replace('_', ' ')}; one re-check "
           f"of the rules gave {re_grade.replace('_', ' ')}" + (f" ({again.reason})" if again else ""))
    decisions.record(agent="hunter", kind="D10", subject={"cve_id": cve_id, "device_id": dev},
                     question="Does a successful hit contradict the device's grade?", answer={"grade": grade, "recheck": re_grade},
                     decided_by="rule", action="re-checked; flagged for the analyst", reason=why,
                     proof_ids=hit["proof_ids"], claim_id=hit["claim_id"], run_id=run_id, key=f"D10:{run_id}:{dev}")
    with db.connect() as conn:
        conn.execute("UPDATE cases SET evidence = coalesce(evidence, '{}'::jsonb) || %s WHERE device_id = %s AND cve_id = %s",
                     (db.jsonb({"contradiction": why, "contradiction_claim": hit["claim_id"]}), dev, cve_id))
    runs.event(run_id, "hunter", "contradiction", {"cve_id": cve_id, "device_id": dev, "grade": grade,
                                                   "recheck": re_grade, "text": why})


def _follow_ups(run_id: int, cve_id: str, hits: list[dict[str, Any]], iocs: dict[str, Any], bucket: str) -> list[dict[str, Any]]:
    """D9: new attacker addresses seen in the hits, worth a search on all devices? Three searches at most."""
    known = set(iocs.get("ips") or [])
    cands = sorted({h["src_ip"] for h in hits if h.get("src_ip") and h["src_ip"] not in known})
    done: list[dict[str, Any]] = []
    searches = 0
    for ip in cands:
        try:
            private = ipaddress.ip_address(ip).is_private
        except ValueError:
            continue
        if private:
            decisions.record(agent="hunter", kind="D9", subject={"cve_id": cve_id, "indicator": ip}, decided_by="rule",
                             question="Is this address worth a search on all devices?", action="no search",
                             reason="an internal address; ordinary traffic uses it too", run_id=run_id, key=f"D9:{run_id}:{ip}")
            continue
        state, qs = questions.follow_up_worth(ip, {"seen_in": [_line(h) for h in hits if h["src_ip"] == ip][:5]})
        r = llm.judge(state, qs, run_id=run_id, bucket=bucket, agent="hunter", prompt_version=questions.VERSION)
        p = llm.noul((r.content or {}).get("worth")) if r.ok else None
        if llm.decide_noul(p) != "yes":
            decisions.record(agent="hunter", kind="D9", subject={"cve_id": cve_id, "indicator": ip}, decided_by="jev" if r.ok else "pending",
                             question="Is this address worth a search on all devices?", probability=p, action="no search",
                             reason="not judged specific to the attacker", run_id=run_id, key=f"D9:{run_id}:{ip}")
            continue
        if searches >= MAX_FOLLOW_UPS:
            decisions.record(agent="hunter", kind="D9", subject={"cve_id": cve_id, "indicator": ip}, decided_by="rule",
                             question="Is this address worth a search on all devices?", probability=p,
                             action="refused", reason=f"the cap of {MAX_FOLLOW_UPS} follow-up searches is reached",
                             run_id=run_id, key=f"D9:{run_id}:{ip}")
            runs.message(run_id, "hunter", f"follow-up search for {ip} refused: cap of {MAX_FOLLOW_UPS} reached")
            continue
        seen = [h for h in hits if h["src_ip"] == ip][:5]
        cid, gv, pids = gatekeeper.check_decision(
            agent="hunter", subject={"cve_id": cve_id, "field": "follow_up"},
            statement=f"the address {ip} is specific to the attacker and worth a search on all devices", value=ip,
            run_id=run_id, model=r.model, call_id=r.call_id, bucket=bucket, key=f"D9:{run_id}:{ip}",
            evidence=[("log_hit", {"follow_up": ip, "log_ids": [h["log_id"] for h in seen]},
                       "\n".join(_line(h) for h in seen))])
        if gv != gatekeeper.SUPPORTED:
            decisions.record(agent="hunter", kind="D9", subject={"cve_id": cve_id, "indicator": ip}, decided_by="jev",
                             question="Is this address worth a search on all devices?", probability=p, action="no search",
                             reason=f"model said worth a search, but the Gatekeeper found it {gv}", claim_id=cid,
                             proof_ids=pids, run_id=run_id, key=f"D9:{run_id}:{ip}")
            continue
        searches += 1
        decisions.record(agent="hunter", kind="D9", subject={"cve_id": cve_id, "indicator": ip}, decided_by="jev",
                         question="Is this address worth a search on all devices?", probability=p, claim_id=cid,
                         proof_ids=pids, action="search all devices", reason="judged specific to the attacker; Gatekeeper supported",
                         run_id=run_id, key=f"D9:{run_id}:{ip}")
        res = tools.call("logs_search", indicators={"ips": [ip]}) or {}
        done.append({"indicator": ip, "result": res})
    return done


def hunt(run_id: int, cve_id: str, card: dict[str, Any], facts: list[Any], bucket: str) -> dict[str, Any]:
    iocs = card.get("iocs") or {}
    if not any(iocs.get(k) for k in ("user_agent_contains", "upload_filename_regex", "ips")):
        runs.message(run_id, "hunter", "the card carries no indicators; no log search")
        return {"hits": 0, "backend": None}
    rule = sigma.draft(cve_id, iocs)
    if rule:
        runs.event(run_id, "hunter", "rule", {"cve_id": cve_id, "rule_id": rule["rule_id"], "spl": rule["spl"]})
    res = tools.call("logs_search", indicators=iocs) or {}
    with db.connect() as conn:
        conn.execute("UPDATE runs SET search_backend = %s WHERE run_id = %s",
                     (f"{res.get('backend')}: {res.get('backend_reason')}", run_id))
    runs.event(run_id, "hunter", "search", {"cve_id": cve_id, "backend": res.get("backend"), "reason": res.get("backend_reason"),
                                            "spl": res.get("spl") or (rule or {}).get("spl"), "sid": res.get("sid"),
                                            "total": res.get("total"), "capped": res.get("capped"),
                                            "cross_check": res.get("cross_check"), "skipped": res.get("skipped")})
    for s in res.get("skipped") or []:
        runs.message(run_id, "hunter", f"skipped indicator {s['indicator']}: {s['reason']}")
    if res.get("capped"):
        runs.message(run_id, "hunter", f"the search cap cut the results: {res.get('total')} lines matched")
    hits = res.get("hits") or []
    found = [x for b in _bursts(hits) if (x := _store_burst(run_id, cve_id, b, iocs, res, bucket))]
    extra = _follow_ups(run_id, cve_id, hits, iocs, bucket)
    seen = {h["log_id"] for h in hits}
    for f in extra:
        new = [h for h in (f["result"].get("hits") or []) if h["log_id"] not in seen]
        seen |= {h["log_id"] for h in new}
        found += [x for b in _bursts(new) if (x := _store_burst(run_id, cve_id, b, iocs, f["result"], bucket,
                                                                follow_up=f"follow-up address {f['indicator']}"))]
    by_dev = {f.device_id: f for f in facts}
    for hit in found:
        if hit["outcome"] == "success":
            _recheck(run_id, cve_id, card, by_dev, hit)
    devs = sorted({h["device_id"] for h in found})
    srcs = sorted({h["src_ip"] for h in found})
    succ = sorted({h["device_id"] for h in found if h["outcome"] == "success"})
    runs.message(run_id, "hunter", f"searched every device's logs with {res.get('backend')} ({res.get('backend_reason')}): "
                 f"{len(seen)} line(s) on {len(devs)} device(s) from {', '.join(srcs) or 'no source'}; "
                 f"success on {', '.join(succ) or 'none'}")
    return {"hits": len(seen), "devices": devs, "sources": srcs, "success": succ, "backend": res.get("backend")}
