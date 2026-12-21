"""Compactor: builds the intel card from supported claims only, and inserts a new card version.

D4: two different values for one field. Rule first: equal after normalising means no conflict.
Otherwise a Jev pick (same value, different scope, real conflict). A pending answer takes the rule
path: a fact that carries its own narrower scope is a different scope, otherwise a real conflict
settled by the source order. D5: a required group left empty publishes the card with the gap
marked; a present precondition too vague to test is judged by Jev. Nothing ever asks the Scout.
"""
from __future__ import annotations

import os
import re
from collections import defaultdict
from typing import Any

from groundzero import db, llm, questions, versions
from groundzero.evidence import decisions, gatekeeper, ledger

PRECEDENCE = [s.strip() for s in os.environ.get("GZ_SOURCE_PRECEDENCE", "vendor,nvd,distro,kev,writeup").split(",")]
REQUIRED = ("affected", "fixed")


def _rank(source: str | None) -> int:
    return PRECEDENCE.index(source) if source in PRECEDENCE else len(PRECEDENCE)


def _norm_text(s: Any) -> str:
    return re.sub(r"\s+", " ", str(s or "")).strip().lower().replace(" = ", "=")


def _fact_key(field: str, v: dict[str, Any]) -> str:
    """The thing a value is about, so two values about the same thing can be compared."""
    if field == "fixed":
        return versions.parse(str(v.get("version", ""))).branch(2)
    if field == "eol_branches":
        return str(v.get("branch", ""))
    if field in ("preconditions", "mitigations"):
        return _norm_text(v.get("key") or v.get("text"))
    if field == "iocs":
        return f"{v.get('type')}:{_norm_text(v.get('value') or v.get('pattern'))}"
    if field == "affected":
        return f"{_norm_text(v.get('product'))}:{v.get('from') or v.get('from_excluding') or ''}"
    if field == "deployment":
        return _norm_text(v.get("mode"))
    if field == "products":
        return _norm_text(v.get("product"))
    if field == "exploitation":  # a timeline of events, never one value
        return f"{_norm_text(v.get('status'))}:{v.get('date') or ''}"
    return field


def _same(field: str, a: dict[str, Any], b: dict[str, Any]) -> bool:
    if field == "fixed":
        return versions.same_version(str(a.get("version")), str(b.get("version")))
    if field == "affected":
        ends = lambda v: (v.get("to_including"), v.get("to_excluding"))  # noqa: E731
        return ends(a) == ends(b)
    keys = set(a) | set(b)
    keys -= {"product", "vendor", "applies_to", "text", "risk", "example"} if field != "products" else set()
    return all(_norm_text(a.get(k)) == _norm_text(b.get(k)) for k in keys)


def _classify(cve_id: str, field: str, fa: dict, fb: dict, bucket: str, beat_id: int | None) -> tuple[str, str, str]:
    """D4. Returns (kind, decided_by, reason)."""
    a = {"value": fa["value"], "source": fa["source"], "scope": fa.get("scope"), "quote": fa["quote"]}
    b = {"value": fb["value"], "source": fb["source"], "scope": fb.get("scope"), "quote": fb["quote"]}
    state, qs = questions.conflict_kind(field, a, b)
    r = llm.judge(state, qs, bucket=bucket, agent="compactor", prompt_version=questions.VERSION)
    q = f"Do the two values for {field} really conflict?"
    subject = {"cve_id": cve_id, "field": field, "claims": [fa["claim_id"], fb["claim_id"]]}
    key = f"D4:{cve_id}:{field}:{min(fa['claim_id'], fb['claim_id'])}:{max(fa['claim_id'], fb['claim_id'])}"
    if r.ok:
        ans = (r.content or {}).get("kind") or {}
        pick = ans.get("choice")
        p = float((ans.get("probabilities") or {}).get(pick, ans.get("confidence") or 0))
        if pick and p >= 0.80:
            # the decision is a claim that cites the two passages it was made from
            pids = [pid for f in (fa, fb) for pid in f["proof_ids"]]
            proofs = ledger.get_proofs(pids)
            cid, v = gatekeeper.submit_inline(agent="compactor", subject={"cve_id": cve_id, "field": field},
                                              statement=f"{field}: {pick.replace('_', ' ')} between {fa['source']} and {fb['source']}",
                                              value=None, proofs=proofs, model=r.model, call_id=r.call_id,
                                              bucket=bucket, claim_key="claim:" + key)
            if v == gatekeeper.SUPPORTED:
                reason = f"model: {pick} ({p:.2f})"
                decisions.record(agent="compactor", kind="D4", subject=subject, question=q, decided_by="jev",
                                 model=r.model, answer=pick, probability=p, proof_ids=pids, claim_id=cid,
                                 action=pick, reason=reason, beat_id=beat_id, key=key)
                return pick, "jev", reason
    # rule path
    if bool(fa.get("scope")) != bool(fb.get("scope")):
        kind, reason = "different_scope", "rule path: one fact carries its own narrower scope (" + (fa.get("scope") or fb.get("scope")) + ")"
    else:
        kind, reason = "real_conflict", "rule path: incompatible values, settled by the source order"
    if not r.ok:
        reason += f"; model pending ({r.stop_reason})"
    decisions.record(agent="compactor", kind="D4", subject=subject, question=q, decided_by="rule", answer=kind,
                     action=kind, reason=reason, beat_id=beat_id, key=key)
    return kind, "rule", reason


def build(cve_id: str, entry: dict[str, Any], claims: list[dict[str, Any]], doc_ids: list[int],
          bucket: str = "live", beat_id: int | None = None) -> dict[str, Any] | None:
    """Assemble and insert a card version. Returns the inserted row, or None when unchanged."""
    facts = []
    for c in claims:
        if c["verdict"] != "supported" or c["agent"] != "librarian":
            continue
        subj = c["subject"] or {}
        proofs = ledger.get_proofs(c["proof_ids"])
        field, scope = subj.get("field"), subj.get("scope")
        if field == "backports":  # fixes in a packager's own builds: the fixed field, narrower scope
            field, scope = "fixed", scope or (c["value"] or {}).get("packager") or "packager builds"
        facts.append({"claim_id": c["claim_id"], "field": field, "value": c["value"] or {},
                      "source": subj.get("source"), "scope": scope, "proof_ids": c["proof_ids"],
                      "quote": " ".join(p["excerpt"] for p in proofs.values())[:400]})
    groups: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for f in facts:
        groups[f["field"]][_fact_key(f["field"], f["value"])].append(f)

    card: dict[str, Any] = {"subject": {k: entry.get(k) for k in ("cve_id", "name", "vendor", "product")},
                            "products": [], "affected": [], "fixed": [], "eol_branches": [], "preconditions": [],
                            "mitigations": [], "iocs": {"user_agent_contains": [], "upload_filename_regex": [], "ips": []},
                            "deployment": [], "exploitation": [], "scoped": []}
    field_claims: dict[str, list[int]] = defaultdict(list)
    conflicts: list[dict[str, Any]] = []

    for field, by_key in groups.items():
        for key, fs in by_key.items():
            fs.sort(key=lambda f: (_rank(f["source"]), f["claim_id"]))
            upstream = [f for f in fs if not f.get("scope")]
            scoped = [f for f in fs if f.get("scope")]
            chosen = upstream[0] if upstream else None
            # every distinct value against the chosen one
            for other in fs:
                if chosen is None or other is chosen or _same(field, chosen["value"], other["value"]):
                    continue
                if any(c["claim_ids"] == sorted([chosen["claim_id"], other["claim_id"]]) for c in conflicts):
                    continue
                kind, by, why = _classify(cve_id, field, chosen, other, bucket, beat_id)
                if kind == "same_value":
                    continue
                conflicts.append({"field": field, "key": key, "kind": kind, "decided_by": by, "reason": why,
                                  "claim_ids": sorted([chosen["claim_id"], other["claim_id"]]),
                                  "values": [{"value": f["value"], "source": f["source"], "scope": f.get("scope"),
                                              "claim_id": f["claim_id"]} for f in (chosen, other)],
                                  "kept": chosen["value"] if kind == "real_conflict" else "both"})
                if kind == "different_scope" and other not in scoped:
                    scoped.append(other)
            if chosen is not None:
                _place(card, field, chosen["value"])
                field_claims[field] += [f["claim_id"] for f in upstream if _same(field, chosen["value"], f["value"])]
            for s in scoped:
                card["scoped"].append({"field": field, "value": s["value"], "scope": s.get("scope") or "narrower scope",
                                       "source": s["source"], "claim_id": s["claim_id"]})
                field_claims["scoped"].append(s["claim_id"])
                if chosen is None and not upstream:
                    # a scoped fact with no upstream counterpart: recorded as different scope against the field
                    pass

    # scoped facts on a field that also has upstream facts are a different-scope disagreement
    for s in card["scoped"]:
        if card.get(s["field"]) and not any(s["claim_id"] in c["claim_ids"] for c in conflicts):
            ups = [f for f in facts if f["field"] == s["field"] and not f.get("scope")]
            if any(_same(s["field"], f["value"], s["value"]) for f in ups):
                continue  # the same value from a narrower source: agreement, not a disagreement
            up = ups[0] if ups else None
            if up:
                conflicts.append({"field": s["field"], "key": "scope", "kind": "different_scope", "decided_by": "rule",
                                  "reason": f"the {s['source']} fact applies to {s['scope']}; both hold",
                                  "claim_ids": sorted([up["claim_id"], s["claim_id"]]),
                                  "values": [{"value": up["value"], "source": up["source"], "claim_id": up["claim_id"]},
                                             {"value": s["value"], "source": s["source"], "scope": s["scope"],
                                              "claim_id": s["claim_id"]}], "kept": "both"})
                decisions.record(agent="compactor", kind="D4", subject={"cve_id": cve_id, "field": s["field"],
                                                                        "claims": [up["claim_id"], s["claim_id"]]},
                                 question=f"Do the two values for {s['field']} really conflict?", decided_by="rule",
                                 answer="different_scope", action="different_scope",
                                 reason=f"rule: the {s['source']} fact names its own scope ({s['scope']})",
                                 beat_id=beat_id, key=f"D4s:{cve_id}:{up['claim_id']}:{s['claim_id']}")

    # D5: required groups and vague preconditions
    gaps = [g for g in REQUIRED if not card.get(g)]
    for g in gaps:
        decisions.record(agent="compactor", kind="D5", subject={"cve_id": cve_id, "group": g},
                         question="Is the card good enough to grade devices on?", decided_by="rule",
                         answer=False, action="publish with gap marked",
                         reason=f"required group {g} is empty; devices that depend on it grade unknown",
                         beat_id=beat_id, key=f"D5:{cve_id}:{g}:{len(doc_ids)}")
    for p in list(card["preconditions"]):
        if p.get("key") and p.get("value"):
            continue
        state, qs = questions.field_too_vague("preconditions", p, "")
        r = llm.judge(state, qs, bucket=bucket, agent="compactor", prompt_version=questions.VERSION)
        verdict = llm.decide_noul(llm.noul((r.content or {}).get("testable"))) if r.ok else "pending"
        cid = None
        if verdict == "no":
            ptext = _norm_text(p)
            cid, gv, _ = gatekeeper.check_decision(
                agent="compactor", subject={"cve_id": cve_id, "field": "preconditions"},
                statement=f"the precondition '{ptext}' names no setting or fact a device record can show",
                value=None, model=r.model, call_id=r.call_id, bucket=bucket, key=f"D5v:{cve_id}:{ptext}",
                evidence=[("source_passage", {"card_field": "preconditions", "cve": cve_id, "text": ptext},
                           f"card precondition for {cve_id}: {ptext}")])
            if gv != gatekeeper.SUPPORTED:
                verdict = "unsettled"          # nothing acts on an unchecked answer: kept as stated
        if verdict == "no":
            p["vague"] = True
            gaps.append(f"preconditions:{p.get('key') or p.get('text') or 'unnamed'}")
        decisions.record(agent="compactor", kind="D5", subject={"cve_id": cve_id, "precondition": p},
                         question="Is this precondition concrete enough to test on a device?",
                         decided_by="jev" if r.ok else "rule", model=r.model, answer=verdict,
                         action="marked vague" if verdict == "no" else "kept",
                         reason="model judged it untestable; Gatekeeper supported" if verdict == "no" else "kept as stated",
                         claim_id=cid, beat_id=beat_id, key=f"D5v:{cve_id}:{_norm_text(p)}")

    for k in ("products", "affected", "fixed", "eol_branches", "preconditions", "mitigations", "deployment", "exploitation"):
        card[k] = sorted(card[k], key=lambda x: str(x))
    for k in card["iocs"]:
        card["iocs"][k] = sorted(set(card["iocs"][k]))
    with db.connect() as conn:
        row = conn.execute(
            "INSERT INTO intel_cards (cve_id, version, card, field_claims, source_doc_ids, gaps, conflicts) "
            "VALUES (%s, 0, %s, %s, %s, %s, %s) RETURNING cve_id, version, changed_fields",
            (cve_id, db.jsonb(card), db.jsonb({k: sorted(set(v)) for k, v in field_claims.items()}),
             sorted(set(doc_ids)), sorted(set(gaps)), db.jsonb(conflicts))).fetchone()
    return dict(row) if row else None


def _place(card: dict[str, Any], field: str, v: dict[str, Any]) -> None:
    if field == "fixed":
        card["fixed"].append(str(v.get("version")))
    elif field == "eol_branches":
        card["eol_branches"].append(str(v.get("branch")))
    elif field == "iocs":
        t = v.get("type")
        if t == "upload_filename_regex" and v.get("pattern"):
            card["iocs"]["upload_filename_regex"].append(v["pattern"])
        elif t == "user_agent_contains" and v.get("value"):
            card["iocs"]["user_agent_contains"].append(str(v["value"]))
        elif t == "ip" and v.get("value"):
            card["iocs"]["ips"].append(str(v["value"]))
    elif field in card and isinstance(card[field], list):
        card[field].append({k: x for k, x in v.items() if x not in (None, "")})
