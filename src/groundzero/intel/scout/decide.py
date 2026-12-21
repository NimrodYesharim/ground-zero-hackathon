"""The Scout's decisions (spec 017 D2, D3; spec 018 D11, D12). The rule runs first; a typed Jev
judgment only where the rule cannot decide; code acts on the answer; a model decision is a claim
that passes the Gatekeeper before anything is done on it. A pending answer takes the rule path.

The Scout reads nothing back from the database: these functions use only the page, the link and
the crawl policy, and write proofs, claims and decisions.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from groundzero import llm, questions
from groundzero.evidence import decisions, gatekeeper, ledger
from groundzero.intel.scout import fetch

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


@dataclass
class Outcome:
    yes: bool
    reason: str
    decided_by: str


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _page_proof(cve_id: str, url: str, text: str) -> tuple[int, dict[int, dict[str, Any]]]:
    excerpt = text[:6000]
    pid = ledger.store_proof("source_passage", {"url": url, "sha256": _sha(text), "start": 0, "end": len(excerpt)},
                             excerpt, cve_id=cve_id)
    return pid, {pid: {"proof_id": pid, "kind": "source_passage", "cve_id": cve_id, "device_id": None, "excerpt": excerpt}}


def _model_noul(kind: str, state_q: tuple[dict, dict], qname: str, bucket: str) -> tuple[str, float | None, llm.Result]:
    state, qs = state_q
    r = llm.judge(state, qs, bucket=bucket, agent="scout", prompt_version=questions.VERSION)
    if not r.ok:
        return "pending", None, r
    p = llm.noul((r.content or {}).get(qname))
    return llm.decide_noul(p), p, r


def keep_page(cve_id: str, name: str | None, url: str, text: str, bucket: str) -> Outcome:
    """D2 (with D12's rule): is this page about the CVE, and does it carry facts for the card?"""
    low = text.lower()
    names_cve = cve_id.lower() in low
    names_name = bool(name) and name.lower() in low
    others = sorted({c.upper() for c in CVE_RE.findall(text)} - {cve_id.upper()})
    subject = {"cve_id": cve_id, "url": url}
    key = f"D2:{cve_id}:{url}:{_sha(text)[:16]}"
    if not names_cve and not names_name:
        if others:
            reason = f"page is about {', '.join(others[:3])}, not {cve_id}"
            decisions.record(agent="scout", kind="D12", subject=subject, action="turn down", decided_by="rule",
                             question="Which CVE is this page about?", answer=others[:3], reason=reason, key="D12:" + key)
        else:
            reason = f"page names neither {cve_id} nor {name or 'its name'}"
        decisions.record(agent="scout", kind="D2", subject=subject, action="turn down", decided_by="rule",
                         question="Is this page about the CVE and does it carry facts for the card?",
                         answer=False, reason=reason, key=key)
        return Outcome(False, reason, "rule")
    verdict, p, r = _model_noul("D2", questions.page_relevance(cve_id, name, text), "carries_facts", bucket)
    q = "Does the page carry versions, fixes, preconditions, mitigations or indicators for this CVE?"
    if verdict in ("pending", "unsettled"):
        reason = (f"page names {cve_id if names_cve else name}; model {'pending (' + r.stop_reason + ')' if verdict == 'pending' else 'unsettled'}"
                  "; rule path: kept")
        decisions.record(agent="scout", kind="D2", subject=subject, action="keep", decided_by="rule", question=q,
                         answer=None, probability=p, reason=reason, key=key)
        return Outcome(True, reason, "rule")
    pid, proofs = _page_proof(cve_id, url, text)
    found = cve_id if names_cve else name
    if verdict == "yes":
        cid, v = gatekeeper.submit_inline(agent="scout", subject={"cve_id": cve_id, "field": "page_relevance"},
                                          statement=f"{url} carries facts for {cve_id}", value=found, proofs=proofs,
                                          model=r.model, call_id=r.call_id, bucket=bucket, claim_key="claim:" + key)
        keep = v == gatekeeper.SUPPORTED
        reason = f"model: carries facts ({p:.2f}); Gatekeeper {v}" + ("" if keep else "; turned down")
    else:
        cid, v = gatekeeper.submit_inline(agent="scout", subject={"cve_id": cve_id, "field": "page_relevance"},
                                          statement=f"{url} names {cve_id} but carries no facts for its card",
                                          value=None, proofs=proofs, model=r.model, call_id=r.call_id, bucket=bucket,
                                          claim_key="claim:" + key)
        keep = v != gatekeeper.SUPPORTED  # act only on a supported decision; otherwise the rule path keeps it
        reason = f"model: no facts for the card ({p:.2f}); Gatekeeper {v}" + ("; rule path: kept" if keep else "")
    decisions.record(agent="scout", kind="D2", subject=subject, action="keep" if keep else "turn down",
                     decided_by="jev", model=r.model, question=q, answer=verdict, probability=p, proof_ids=[pid],
                     claim_id=cid, reason=reason, key=key)
    return Outcome(keep, reason, "jev")


def open_link(cve_id: str, name: str | None, url: str, found_on: str, policy: dict, settings: dict,
              bucket: str, resolve: bool = True) -> Outcome:
    """D3: is this unseen link worth opening? Deny list never; allow list only; the model never widens."""
    v = fetch.allowed(policy, settings, url, found_on=found_on, resolve=resolve)
    subject = {"cve_id": cve_id, "url": url, "found_on": found_on}
    key = f"D3:{cve_id}:{url}"
    q = "Is this link worth opening for the CVE's card?"
    if not v.ok:
        decisions.record(agent="scout", kind="D3", subject=subject, action="skip", decided_by="rule", question=q,
                         answer=False, reason=v.reason, key=key)
        return Outcome(False, v.reason, "rule")
    verdict, p, r = _model_noul("D3", questions.link_worth(cve_id, name, url, found_on), "worth_opening", bucket)
    if verdict in ("pending", "unsettled") or verdict == "yes":
        why = {"pending": f"model pending ({r.stop_reason}); rule path: open", "unsettled": "model unsettled; rule path: open",
               "yes": f"model: worth opening ({(p or 0):.2f})"}[verdict]
        decisions.record(agent="scout", kind="D3", subject=subject, action="open",
                         decided_by="jev" if verdict == "yes" else "rule", model=r.model if verdict == "yes" else None,
                         question=q, answer=verdict, probability=p, reason=f"{v.reason}; {why}", key=key)
        return Outcome(True, f"{v.reason}; {why}", "jev" if verdict == "yes" else "rule")
    # model says no: a decision claim citing the page the link was found on
    pid, proofs = _page_proof(cve_id, found_on, f"link {url} found on {found_on}")
    cid, gv = gatekeeper.submit_inline(agent="scout", subject={"cve_id": cve_id, "field": "link"},
                                       statement=f"{url} is not worth opening for {cve_id}", value=None, proofs=proofs,
                                       model=r.model, call_id=r.call_id, bucket=bucket, claim_key="claim:" + key)
    skip = gv == gatekeeper.SUPPORTED
    reason = f"model: not worth opening ({(p or 0):.2f}); Gatekeeper {gv}" + ("" if skip else "; rule path: open")
    decisions.record(agent="scout", kind="D3", subject=subject, action="skip" if skip else "open", decided_by="jev",
                     model=r.model, question=q, answer=verdict, probability=p, proof_ids=[pid], claim_id=cid,
                     reason=reason, key=key)
    return Outcome(not skip, reason, "jev")


def deep_look(record: dict[str, Any], thresholds: dict[str, Any], bucket: str) -> Outcome:
    """D11: is this new CVE record worth a deep look? Rule thresholds come from the settings."""
    cve_id = record["cve_id"]
    key = f"D11:{cve_id}"
    q = "Is this new CVE record worth a deep look?"
    status = (record.get("status") or "").lower()
    if "reject" in status or "reserved" in status:
        reason = f"record is {status}"
        decisions.record(agent="scout", kind="D11", subject={"cve_id": cve_id}, action="record only",
                         decided_by="rule", question=q, answer=False, reason=reason, key=key)
        return Outcome(False, reason, "rule")
    why = []
    if record.get("in_kev") and thresholds.get("in_kev", True):
        why.append("in KEV")
    if (record.get("cvss") or 0) >= float(thresholds.get("cvss_min", 9.0)):
        why.append(f"CVSS {record['cvss']}")
    if (record.get("epss") or 0) >= float(thresholds.get("epss_min", 0.5)):
        why.append(f"EPSS {record['epss']}")
    if why:
        reason = "rule: " + ", ".join(why)
        decisions.record(agent="scout", kind="D11", subject={"cve_id": cve_id}, action="deep look",
                         decided_by="rule", question=q, answer=True, reason=reason, key=key)
        return Outcome(True, reason, "rule")
    verdict, p, r = _model_noul("D11", questions.record_deep_look(record.get("description") or ""),
                                "remote_widespread", bucket)
    if verdict != "yes":
        reason = {"pending": f"below thresholds; model pending ({r.stop_reason}); record only",
                  "unsettled": "below thresholds; model unsettled; record only",
                  "no": f"below thresholds; model: not remote and widespread ({(p or 0):.2f})"}[verdict]
        decisions.record(agent="scout", kind="D11", subject={"cve_id": cve_id}, action="record only",
                         decided_by="jev" if verdict == "no" else "rule", model=r.model, question=q, answer=verdict,
                         probability=p, reason=reason, key=key)
        return Outcome(False, reason, "jev" if verdict == "no" else "rule")
    text = record.get("description") or ""
    pid = ledger.store_proof("source_passage", {"url": record.get("url") or f"record:{cve_id}", "sha256": _sha(text),
                                                "start": 0, "end": len(text)}, text or cve_id, cve_id=cve_id)
    proofs = {pid: {"proof_id": pid, "kind": "source_passage", "cve_id": cve_id, "device_id": None, "excerpt": text}}
    cid, gv = gatekeeper.submit_inline(agent="scout", subject={"cve_id": cve_id, "field": "deep_look"},
                                       statement=f"{cve_id} is a remotely reachable flaw in widely deployed software",
                                       value=None, proofs=proofs, model=r.model, call_id=r.call_id, bucket=bucket,
                                       claim_key="claim:" + key)
    ok = gv == gatekeeper.SUPPORTED
    reason = f"model: remote and widespread ({(p or 0):.2f}); Gatekeeper {gv}"
    decisions.record(agent="scout", kind="D11", subject={"cve_id": cve_id}, action="deep look" if ok else "record only",
                     decided_by="jev", model=r.model, question=q, answer=verdict, probability=p, proof_ids=[pid],
                     claim_id=cid, reason=reason, key=key)
    return Outcome(ok, reason, "jev")
