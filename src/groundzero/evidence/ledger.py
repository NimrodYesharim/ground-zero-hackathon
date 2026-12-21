"""Evidence ledger: proofs and claims. Proof rows are written only by deterministic code.

Storing a proof again returns the existing row and never overwrites its excerpt.
"""
from __future__ import annotations

import hashlib
from typing import Any

from groundzero import db, runs


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def store_proof(kind: str, ref: dict[str, Any], excerpt: str, cve_id: str | None = None,
                device_id: str | None = None) -> int:
    """Idempotent by (kind, ref). Command outputs are stored in full."""
    with db.connect() as conn:
        row = conn.execute(
            "INSERT INTO proofs (kind, cve_id, device_id, ref, excerpt, sha256) VALUES (%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (kind, ref) DO NOTHING RETURNING proof_id",
            (kind, cve_id, device_id, db.jsonb(ref), excerpt, _sha(excerpt))).fetchone()
        if row:
            return int(row["proof_id"])
        return int(conn.execute("SELECT proof_id FROM proofs WHERE kind = %s AND ref = %s",
                                (kind, db.jsonb(ref))).fetchone()["proof_id"])


def passage_proof(doc_id: int, text: str, quote: str, cve_id: str) -> int | None:
    """A source_passage proof for a quote found verbatim (whitespace normalised) in the document."""
    span = find_quote(text, quote)
    if span is None:
        return None
    start, end = span
    return store_proof("source_passage", {"doc_id": doc_id, "start": start, "end": end}, text[start:end], cve_id=cve_id)


def _norm_ws(s: str) -> tuple[str, list[int]]:
    """Collapse whitespace; return the normalised text and a map back to original offsets."""
    out, idx, prev_space = [], [], False
    for i, ch in enumerate(s):
        if ch.isspace():
            if prev_space:
                continue
            out.append(" ")
            idx.append(i)
            prev_space = True
        else:
            out.append(ch)
            idx.append(i)
            prev_space = False
    return "".join(out), idx


def _canon_quotes(s: str) -> str:
    return (s.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
             .replace("\u2013", "-").replace("\u2014", "-").replace('"', "'"))


def find_quote(text: str, quote: str) -> tuple[int, int] | None:
    """Offsets of quote in text after whitespace normalisation, or None."""
    if not quote or not quote.strip():
        return None
    nt, idx = _norm_ws(_canon_quotes(text))
    nq, _ = _norm_ws(_canon_quotes(quote.strip()))
    pos = nt.find(nq)
    if pos < 0:
        pos = nt.lower().find(nq.lower())
        if pos < 0:
            return None
    start = idx[pos]
    end = idx[pos + len(nq) - 1] + 1
    return start, end


def get_proofs(proof_ids: list[int]) -> dict[int, dict[str, Any]]:
    if not proof_ids:
        return {}
    with db.connect(reader=True) as conn:
        rows = conn.execute("SELECT * FROM proofs WHERE proof_id = ANY(%s)", (list(proof_ids),)).fetchall()
    return {int(r["proof_id"]): dict(r) for r in rows}


def add_claim(*, agent: str, subject: dict[str, Any], statement: str, value: Any, proof_ids: list[int],
              run_id: int | None = None, model: str | None = None, planted: bool = False,
              call_id: int | None = None, prompt: str | None = None, claim_key: str | None = None) -> int:
    """Store a pending claim. With a claim_key, the same claim stored again returns the existing row."""
    with db.connect() as conn:
        if claim_key:
            row = conn.execute("SELECT claim_id FROM claims WHERE claim_key = %s", (claim_key,)).fetchone()
            if row:
                return int(row["claim_id"])
        row = conn.execute(
            "INSERT INTO claims (run_id, agent, model, subject, statement, value, proof_ids, verdict, planted, call_id, "
            "prompt, claim_key) VALUES (%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s,%s,%s) "
            "ON CONFLICT (claim_key) WHERE claim_key IS NOT NULL DO UPDATE SET claim_key = EXCLUDED.claim_key "
            "RETURNING claim_id",
            (run_id, agent, model, db.jsonb(subject), statement, db.jsonb(value), list(proof_ids), planted, call_id,
             prompt, claim_key)).fetchone()
        claim_id = int(row["claim_id"])
    if run_id:
        runs.event(run_id, agent, "claim", {"claim_id": claim_id, "statement": statement, "planted": planted})
    return claim_id


def get_claim(claim_id: int) -> dict[str, Any]:
    with db.connect(reader=True) as conn:
        return dict(conn.execute("SELECT * FROM claims WHERE claim_id = %s", (claim_id,)).fetchone())
