"""Gatekeeper: every claim is checked against its stored proof before anything is done on it.

Stage 1 (rules, no model): every cited proof exists, belongs to the claim's subject, and holds the
claimed value, versions compared as versions. Stage 2 (one typed Jev judgment) runs only when
stage 1 cannot decide: supports, contradicts or says nothing, 0.80 or more to decide, otherwise
pending. An unsupported verdict changes only with new proof or a recorded analyst override.
"""
from __future__ import annotations

import re
from typing import Any

from groundzero import config, db, llm, questions, runs, versions
from groundzero.evidence import ledger

SUPPORTED, UNSUPPORTED, PENDING = "supported", "unsupported", "pending"


def _norm(s: str) -> str:
    s = s.lower().replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')
    s = re.sub(r"\s*=\s*", "=", s)
    return re.sub(r"\s+", " ", s).strip()


META_KEYS = {"kind", "type", "field", "scope", "applies_to", "required_for", "precedence_note",
             "pattern", "by", "rule", "status_kind"}


def _scalars(value: Any) -> list[Any]:
    """Every value the proof must hold: all leaf values except labels such as kind or type."""
    if value is None:
        return []
    if isinstance(value, dict):
        out: list[Any] = []
        for k, v in value.items():
            if k in META_KEYS:
                continue
            out += _scalars(v)
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        for v in value:
            out += _scalars(v)
        return out
    if isinstance(value, str) and not value.strip():
        return []
    return [value]


def _pattern_check(value: Any, text: str) -> tuple[bool, str] | None:
    """A file-name pattern is supported when the quoted example is in the proof and fully matches it."""
    if not (isinstance(value, dict) and value.get("pattern")):
        return None
    try:
        rx = re.compile(f"^(?:{value['pattern']})$")
    except re.error as exc:
        return False, f"pattern does not compile: {exc}"
    ex = str(value.get("example") or "")
    if not ex:
        return False, "pattern has no example quoted from the page"
    if ex not in text:
        return False, f"example {ex} is not in the cited text"
    if not rx.fullmatch(ex):
        return False, f"pattern does not match its own example {ex}"
    return True, "pattern matches the example quoted from the page"


def _is_version(x: Any) -> bool:
    return isinstance(x, str) and bool(re.fullmatch(r"v?\d+(\.\d+){1,3}([-+~][0-9A-Za-z.+~-]*)?", x.strip()))


def stage1(claim: dict[str, Any], proofs: dict[int, dict[str, Any]]) -> tuple[str | None, str, str | None]:
    """Returns (verdict or None when inconclusive, reason, missing-or-contradicting proof text)."""
    pids = [int(p) for p in (claim.get("proof_ids") or [])]
    if not pids:
        return UNSUPPORTED, "no proof cited", "no proof was cited"
    subject = claim.get("subject") or {}
    for pid in pids:
        p = proofs.get(pid)
        if p is None:
            return UNSUPPORTED, f"proof {pid} does not exist", f"proof {pid} (missing)"
        if subject.get("cve_id") and p.get("cve_id") and p["cve_id"] != subject["cve_id"]:
            return UNSUPPORTED, f"proof {pid} belongs to {p['cve_id']}, not {subject['cve_id']}", p["excerpt"][:500]
        if subject.get("device_id") and p.get("device_id") and p["device_id"] != subject["device_id"]:
            return UNSUPPORTED, f"proof {pid} belongs to device {p['device_id']}, not {subject['device_id']}", p["excerpt"][:500]
    text = "\n".join(proofs[p]["excerpt"] for p in pids)
    pc = _pattern_check(claim.get("value"), text)
    if pc is not None:
        return (SUPPORTED if pc[0] else UNSUPPORTED), pc[1], (None if pc[0] else text[:500])
    needles = _scalars(claim.get("value"))
    if not needles:
        return SUPPORTED, "proof exists for the subject; the claim states no value to compare", None
    missing: list[str] = []
    for n in needles:
        if isinstance(n, bool):
            continue
        if _is_version(str(n)):
            if versions.text_has_version(text, str(n)):
                continue
            found = versions.versions_in(text)
            device_proof = all(proofs[p]["kind"] in ("device_fact", "command_output") for p in pids)
            if found and (device_proof or claim.get("subject", {}).get("exact_version")):
                return UNSUPPORTED, f"proof shows {', '.join(found[:3])}, not {n}", text[:500]
            missing.append(str(n))
            continue
        if _norm(str(n)) in _norm(text):
            continue
        missing.append(str(n))
    if not missing:
        return SUPPORTED, "every claimed value is in the cited proof", None
    if all(proofs[p]["kind"] in ("device_fact", "command_output") for p in pids):
        # a device's own record is exact for what it covers: a value it does not show is not supported
        return UNSUPPORTED, f"the device's own record does not show {', '.join(missing[:3])}", text[:500]
    return None, f"value not found literally in the proof: {', '.join(missing[:3])}", text[:500]


def stage2(claim: dict[str, Any], proofs: dict[int, dict[str, Any]], run_id: int | None,
           bucket: str) -> tuple[str, str, int | None]:
    passages = [proofs[int(p)]["excerpt"][:3000] for p in claim["proof_ids"] if int(p) in proofs]
    state, qs = questions.stage2(claim["statement"], claim.get("value"), passages)
    r = llm.judge(state, qs, run_id=run_id, bucket=bucket, agent="gatekeeper", prompt_version=questions.VERSION)
    if not r.ok:
        return PENDING, f"stage 2 judgment pending ({r.stop_reason})", r.call_id
    ans = (r.content or {}).get("support") or {}
    probs = ans.get("probabilities") or {}
    pick = ans.get("choice")
    p = float(probs.get(pick, ans.get("confidence") or 0))
    if p < config.STAGE2_MIN:
        return PENDING, f"stage 2 not decided ({pick} at {p:.2f})", r.call_id
    if pick == "supports":
        return SUPPORTED, f"stage 2: the cited text supports the claim ({p:.2f})", r.call_id
    if pick == "contradicts":
        return UNSUPPORTED, f"stage 2: the cited text contradicts the claim ({p:.2f})", r.call_id
    return UNSUPPORTED, f"stage 2: the cited text says nothing about the claim ({p:.2f})", r.call_id


def check(claim_id: int, bucket: str = "live") -> str:
    """Check one claim and store its verdict. Returns the verdict."""
    claim = ledger.get_claim(claim_id)
    if claim["verdict"] == UNSUPPORTED:
        return UNSUPPORTED  # only new proof (attach_proof) or an analyst override may change it
    if claim["verdict"] == SUPPORTED:
        return SUPPORTED
    proofs = ledger.get_proofs(claim["proof_ids"])
    return _decide(claim, proofs, bucket)


def _decide(claim: dict[str, Any], proofs: dict[int, dict[str, Any]], bucket: str) -> str:
    verdict, reason, missing = stage1(claim, proofs)
    stage = 1
    if verdict is None:
        stage = 2
        v2, reason2, _ = stage2(claim, proofs, claim.get("run_id"), bucket)
        verdict, reason = v2, f"{reason}; {reason2}"
    _store(claim, verdict, stage, reason, missing)
    return verdict


def attach_proof(claim_id: int, proof_id: int, bucket: str = "live") -> str:
    """New proof is the only way (besides an analyst) to reopen an unsupported claim."""
    with db.connect() as conn:
        conn.execute("UPDATE claims SET proof_ids = array_append(proof_ids, %s), verdict = 'pending', "
                     "decided_at = NULL WHERE claim_id = %s AND NOT (%s = ANY(proof_ids))",
                     (proof_id, claim_id, proof_id))
    return check(claim_id, bucket)


def _store(claim: dict[str, Any], verdict: str, stage: int, reason: str, missing: str | None) -> None:
    with db.connect() as conn:
        conn.execute("UPDATE claims SET verdict = %s, stage = %s, reason = %s, "
                     "decided_at = CASE WHEN %s <> 'pending' THEN now() END WHERE claim_id = %s",
                     (verdict, stage, reason[:1000], verdict, claim["claim_id"]))
        if verdict == UNSUPPORTED:
            conn.execute(
                "INSERT INTO hallucinations (claim_id, run_id, agent, model, missing, reason, prompt, planted) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (claim_id) DO NOTHING",
                (claim["claim_id"], claim.get("run_id"), claim["agent"], claim.get("model"),
                 (missing or reason)[:2000], reason[:1000], claim.get("prompt"), claim.get("planted", False)))
    if claim.get("run_id"):
        runs.event(claim["run_id"], "gatekeeper", "verdict",
                   {"claim_id": claim["claim_id"], "verdict": verdict, "stage": stage, "reason": reason[:300],
                    "agent": claim["agent"], "planted": claim.get("planted", False),
                    "statement": claim["statement"][:300]})


def submit(*, agent: str, subject: dict[str, Any], statement: str, value: Any, proof_ids: list[int],
           run_id: int | None = None, model: str | None = None, planted: bool = False, call_id: int | None = None,
           prompt: str | None = None, claim_key: str | None = None, bucket: str = "live") -> tuple[int, str]:
    """Store a claim and check it at once. Returns (claim_id, verdict)."""
    cid = ledger.add_claim(agent=agent, subject=subject, statement=statement, value=value, proof_ids=proof_ids,
                           run_id=run_id, model=model, planted=planted, call_id=call_id, prompt=prompt,
                           claim_key=claim_key)
    return cid, check(cid, bucket)


def submit_inline(*, agent: str, subject: dict[str, Any], statement: str, value: Any,
                  proofs: dict[int, dict[str, Any]], run_id: int | None = None, model: str | None = None,
                  call_id: int | None = None, prompt: str | None = None, claim_key: str | None = None,
                  bucket: str = "live") -> tuple[int, str]:
    """Like submit, but checks against proofs the caller just stored, without reading claims back.

    Used by the Scout, which reads no claims (spec 017 FR-024)."""
    cid = ledger.add_claim(agent=agent, subject=subject, statement=statement, value=value,
                           proof_ids=list(proofs), run_id=run_id, model=model, call_id=call_id, prompt=prompt,
                           claim_key=claim_key)
    claim = {"claim_id": cid, "agent": agent, "subject": subject, "statement": statement, "value": value,
             "proof_ids": list(proofs), "run_id": run_id, "model": model, "prompt": prompt, "planted": False}
    return cid, _decide(claim, proofs, bucket)


def check_decision(*, agent: str, subject: dict[str, Any], statement: str, value: Any,
                   evidence: list[tuple[str, dict[str, Any], str]], run_id: int | None = None,
                   model: str | None = None, call_id: int | None = None, key: str,
                   bucket: str = "live") -> tuple[int, str, list[int]]:
    """A model decision as a claim (spec 017 FR-011): store the proofs it rests on (kind, ref, excerpt), then
    check it inline. The caller acts only on SUPPORTED. Returns (claim_id, verdict, proof_ids)."""
    proofs: dict[int, dict[str, Any]] = {}
    for kind, ref, excerpt in evidence:
        pid = ledger.store_proof(kind, ref, excerpt, cve_id=subject.get("cve_id"), device_id=subject.get("device_id"))
        proofs[pid] = {"proof_id": pid, "kind": kind, "cve_id": subject.get("cve_id"),
                       "device_id": subject.get("device_id"), "excerpt": excerpt}
    cid, verdict = submit_inline(agent=agent, subject=subject, statement=statement, value=value, proofs=proofs,
                                 run_id=run_id, model=model, call_id=call_id, claim_key="decision:" + key, bucket=bucket)
    return cid, verdict, list(proofs)
