"""Preconditions of a kind the rules do not know (spec 018 FR-008, decision D6).

For each such precondition, D6 asks once which device field answers it. For every device the rules left
exposed (confirmed or likely), the Correlator reads that field through the read-only tools and asks Jev
once per distinct value whether the fact shows the precondition holds, citing the fact as a proof.
Holds: the grade stands. Does not hold: mitigated. Unsettled: at most likely. No fact: unknown, with a
collection request. Code decides; Jev only judges.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from groundzero import llm, questions
from groundzero.evidence import decisions, gatekeeper, ledger
from groundzero.tools import client as tools

KNOWN_KINDS = {"setting", "config", "runtime_flag", "module", "hardware", "deployment", "version"}
SKIP_FIELDS = {"device_id", "hostname", "profile_updated_at", "mgmt_ip", "owner", "site", "tags", "vendor_origin",
               "vendor_of_concern", "criticality"}


def unknown_preconditions(card: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in card.get("preconditions") or [] if (p.get("kind") or "other").lower() not in KNOWN_KINDS]


def _text(p: dict[str, Any]) -> str:
    return " ".join(str(p.get(k) or "") for k in ("key", "value", "text", "statement")).strip()


def _excerpt(device: dict[str, Any], fld: str, p: dict[str, Any]) -> str | None:
    v = device.get(fld)
    if v in (None, "", [], {}):
        return None
    if isinstance(v, list):
        words = {w for w in re.findall(r"[a-z0-9_.-]{3,}", _text(p).lower())}
        hits = [x for x in v if words & set(re.findall(r"[a-z0-9_.-]{3,}", json.dumps(x).lower()))]
        v = (hits or v)[:30]
    return json.dumps({fld: v}, sort_keys=True, default=str)[:1500]


class Checker:
    def __init__(self, card: dict[str, Any], cve_id: str, run_id: int, bucket: str):
        self.pre = unknown_preconditions(card)
        self.cve_id, self.run_id, self.bucket = cve_id, run_id, bucket
        self.field: dict[int, str | None] = {}
        self.cache: dict[str, tuple[str, float | None, Any]] = {}
        self.devices: dict[str, dict[str, Any]] = {}

    def _pick_field(self, i: int, p: dict[str, Any], device: dict[str, Any]) -> str | None:
        if i in self.field:
            return self.field[i]
        fields = sorted(k for k in device if k not in SKIP_FIELDS)
        state, qs = questions.which_fact(p, fields)
        r = llm.judge(state, qs, run_id=self.run_id, bucket=self.bucket, agent="correlator", prompt_version=questions.VERSION)
        ans = (r.content or {}).get("field") or {} if r.ok else {}
        pick = ans.get("choice")
        prob = float((ans.get("probabilities") or {}).get(pick, ans.get("confidence") or 0)) if pick else None
        fld = pick if (pick in fields and prob is not None and prob >= 0.80) else None
        cid = None
        if fld:
            cid, gv, _ = gatekeeper.check_decision(
                agent="correlator", subject={"cve_id": self.cve_id, "field": "precondition_fact"},
                statement=f"the device field {fld} is the fact that tests the precondition '{_text(p)}'", value=fld,
                run_id=self.run_id, model=r.model, call_id=r.call_id, bucket=self.bucket, key=f"D6u:{self.run_id}:{i}",
                evidence=[("source_passage", {"card_field": "preconditions", "cve": self.cve_id, "text": _text(p)},
                           f"card precondition for {self.cve_id}: {_text(p)}"),
                          ("device_fact", {"device_record_fields": fields}, "device record fields: " + ", ".join(fields))])
            if gv != gatekeeper.SUPPORTED:
                fld = None
        decisions.record(claim_id=cid, agent="correlator", kind="D6", subject={"cve_id": self.cve_id, "precondition": _text(p)},
                         question="Which device field answers this precondition?", answer=ans,
                         probability=prob, decided_by="jev" if r.ok else "pending",
                         action=f"read {fld}" if fld else "collect", run_id=self.run_id,
                         reason=(f"the device field {fld} answers it" if fld else "no device field answers it; to be collected"),
                         key=f"D6u:{self.run_id}:{i}")
        self.field[i] = fld
        return fld

    def check(self, device_id: str, g: Any, proofs: dict[str, int]) -> Any:
        """Return the device's grade after the unknown-kind preconditions; g itself when nothing applies."""
        from groundzero.correlation.correlator import Grade
        if not self.pre or g.grade not in ("confirmed", "likely"):
            return g
        if device_id not in self.devices:
            self.devices[device_id] = tools.call("fleet_get_device", device_id=device_id) or {}
        dev = self.devices[device_id]
        out = g
        for i, p in enumerate(self.pre):
            fld = self._pick_field(i, p, dev)
            ex = _excerpt(dev, fld, p) if fld else None
            if ex is None:
                what = f"{fld} for: {_text(p)}" if fld else f"a fact that shows: {_text(p)}"
                return Grade("unknown", "rule", f"precondition of kind {p.get('kind') or 'other'} not answered by any "
                             f"collected fact ({_text(p)})", out.trace + [f"no fact for precondition {_text(p)}"],
                             out.uses, collect=f"collect {what}", claim_ids=out.claim_ids)
            pid = ledger.store_proof("device_fact", {"device": device_id, "fact": f"field:{fld}", "excerpt": ex[:300]},
                                     ex, device_id=device_id)
            name = f"precondition:{i}"
            proofs[name] = pid
            h = hashlib.sha256(f"{i}:{ex}".encode()).hexdigest()[:16]
            if h not in self.cache:
                state, qs = questions.precondition_holds(p, json.loads(ex))
                r = llm.judge(state, qs, run_id=self.run_id, bucket=self.bucket, agent="correlator",
                              prompt_version=questions.VERSION)
                prob = llm.noul((r.content or {}).get("holds")) if r.ok else None
                self.cache[h] = (llm.decide_noul(prob), prob, r)
            verdict, prob, r = self.cache[h]
            cid, v = gatekeeper.submit_inline(
                agent="correlator", subject={"cve_id": self.cve_id, "device_id": device_id},
                statement=f"{device_id}: the precondition '{_text(p)}' {'holds' if verdict == 'yes' else 'does not hold' if verdict == 'no' else 'is unsettled'} by its {fld}",
                value=None, proofs={pid: {"proof_id": pid, "kind": "device_fact", "device_id": device_id, "cve_id": None,
                                          "excerpt": ex}},
                run_id=self.run_id, model=getattr(r, "model", None), call_id=getattr(r, "call_id", None),
                claim_key=f"pre:{self.run_id}:{device_id}:{i}")
            why = f"{fld} {'shows' if verdict == 'yes' else 'does not show' if verdict == 'no' else 'does not settle'} '{_text(p)}'" \
                  + (f" (Jev {prob:.2f})" if prob is not None else "")
            trace = out.trace + [f"precondition of kind {p.get('kind') or 'other'}: {why}"]
            uses = sorted(set(out.uses + [name]))
            if verdict == "no":
                return Grade("mitigated", "model", f"{out.reason}; but {why}", trace, uses, claim_ids=out.claim_ids + [cid])
            if verdict != "yes":
                out = Grade("likely", "model", f"{out.reason}; {why}", trace, uses, collect=out.collect, claim_ids=out.claim_ids + [cid])
            else:
                out = Grade(out.grade, out.decided_by, f"{out.reason}; {why}", trace, uses, collect=out.collect,
                            claim_ids=out.claim_ids + [cid])
        return out
