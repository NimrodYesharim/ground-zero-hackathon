"""The one decision log (spec 017 FR-010): every agent decision, by rule or by model."""
from __future__ import annotations

from typing import Any

from groundzero import db, runs


def record(*, agent: str, kind: str, subject: dict[str, Any], action: str, decided_by: str,
           question: str | None = None, answer: Any = None, probability: float | None = None,
           model: str | None = None, proof_ids: list[int] | None = None, reason: str | None = None,
           claim_id: int | None = None, run_id: int | None = None, beat_id: int | None = None,
           key: str | None = None) -> int:
    """Store one decision. With a key, recording the same decision again returns the first row."""
    with db.connect() as conn:
        # no read first: the insert itself tells a new decision from a repeat (A22, the Scout reads nothing back)
        row = conn.execute(
            "INSERT INTO agent_decisions (beat_id, run_id, agent, kind, subject, question, proof_ids, decided_by, "
            "model, answer, probability, action, reason, claim_id, decision_key) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (decision_key) WHERE decision_key IS NOT NULL DO UPDATE SET decision_key = EXCLUDED.decision_key "
            "RETURNING decision_id, (xmax = 0) AS inserted",
            (beat_id, run_id, agent, kind, db.jsonb(subject), question, list(proof_ids or []), decided_by, model,
             db.jsonb(answer), probability, action, reason, claim_id, key)).fetchone()
        did, inserted = int(row["decision_id"]), bool(row["inserted"])
    if run_id and inserted:
        runs.event(run_id, agent, "decision", {"decision_id": did, "kind": kind, "action": action,
                                               "decided_by": decided_by, "reason": (reason or "")[:300]})
    return did
