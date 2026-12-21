"""Replay check (spec 007 SC-002/SC-003, spec 017 SC-006): the latest run of a scenario, reduced to what must be
identical between two offline runs from a clean start: its score and its decision log, row for row.

Prints the rows and a digest, and exits 1 when the run is missing, unscored, or had any offline miss or
pending model answer. It never skips. Usage: docker compose run --rm --entrypoint python demo -m groundzero.ops.replay_check <scenario>
"""
from __future__ import annotations

import hashlib
import json
import sys

from groundzero import db

DROP = {"decision_id", "created_at", "beat_id", "run_id", "claim_id", "proof_ids", "decision_key"}


def main(scenario: str) -> int:
    with db.connect(reader=True) as conn:
        run = conn.execute("SELECT run_id, cve_ids, mode, status FROM runs WHERE scenario = %s ORDER BY run_id DESC LIMIT 1",
                           (scenario,)).fetchone()
        if not run:
            print(f"FAIL  no run for {scenario}")
            return 1
        score = conn.execute("SELECT agreement, per_grade, precision, recall, false_confirmed FROM scores WHERE run_id = %s",
                             (run["run_id"],)).fetchone()
        misses = conn.execute("SELECT count(*) AS n FROM llm_calls WHERE stop_reason <> 'end_turn' AND "
                              "(run_id = %s OR (run_id IS NULL AND EXISTS (SELECT 1 FROM unnest(%s::text[]) c "
                              "WHERE request::text LIKE '%%' || c || '%%')))",
                              (run["run_id"], list(run["cve_ids"]))).fetchone()["n"]
        live = conn.execute("SELECT count(*) AS n FROM llm_calls WHERE NOT replayed").fetchone()["n"]
        rows = conn.execute(
            "SELECT * FROM agent_decisions WHERE run_id = %s OR (run_id IS NULL AND subject->>'cve_id' = ANY(%s)) "
            "ORDER BY agent, kind, subject::text, action", (run["run_id"], run["cve_ids"])).fetchall()
        grades = conn.execute("SELECT device_id, grade FROM grades WHERE run_id = %s ORDER BY device_id",
                              (run["run_id"],)).fetchall()
    def norm(k, v):
        if k == "probability" and v is not None:
            return float(v)
        if k == "subject" and isinstance(v, dict):   # claim ids are row numbers, not decisions
            return {a: b for a, b in v.items() if a not in ("claims", "claim_ids")}
        return v
    decs = [{k: norm(k, v) for k, v in dict(r).items() if k not in DROP} for r in rows]
    decs.sort(key=lambda d: json.dumps(d, sort_keys=True, default=str))
    sc = {k: (float(v) if isinstance(v, (int, float)) or hasattr(v, "as_integer_ratio") else v) for k, v in dict(score or {}).items()}
    body = json.dumps({"score": sc, "decisions": decs, "grades": [dict(g) for g in grades]}, sort_keys=True, default=str)
    digest = hashlib.sha256(body.encode()).hexdigest()[:16]
    print(f"run {run['run_id']} · {scenario} · mode {run['mode']} · {run['status']}")
    print(f"score: {json.dumps(sc, sort_keys=True, default=str)}")
    print(f"decisions: {len(decs)} rows · grades: {len(grades)} · digest of score, decisions and grades: {digest}")
    for d in decs:
        print(f"  {d['agent']:<10} {d['kind']:<4} {d['decided_by']:<7} {str(d['action'])[:30]:<30} "
              f"{json.dumps(d['subject'], sort_keys=True)[:90]}")
    ok = True
    if run["status"] != "finished" or not score:
        print("FAIL  the run did not finish with a score"); ok = False
    if misses:
        print(f"FAIL  {misses} model call(s) had no recorded answer (offline miss or pending)"); ok = False
    if live and run["mode"] == "offline":
        print(f"FAIL  {live} live model call(s) in an offline run"); ok = False
    print("PASS  replayable: no offline miss, scored" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: replay_check <scenario>")
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
