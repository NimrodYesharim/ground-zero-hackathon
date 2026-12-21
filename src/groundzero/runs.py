"""Runs and run events. Every run row carries its scenario; every step saves an event."""
from __future__ import annotations

from typing import Any

import psycopg

from groundzero import config, db, llm


class RunBusy(RuntimeError):
    pass


def start_run(scenario: str, cve_ids: list[str], trigger: dict[str, Any] | None = None,
              beat_id: int | None = None) -> int:
    mode = "offline" if config.OFFLINE else "online"
    llm.reset_degraded()   # each run tries the live services again; a drop mid-run switches it to recordings
    try:
        with db.connect() as conn:
            row = conn.execute(
                "INSERT INTO runs (scenario, cve_ids, mode, status, trigger, beat_id) VALUES (%s, %s, %s, 'running', %s, %s) "
                "RETURNING run_id", (scenario, cve_ids, mode, db.jsonb(trigger or {}), beat_id)).fetchone()
            return int(row["run_id"])
    except psycopg.errors.UniqueViolation as exc:
        raise RunBusy("another run is still running; one run at a time") from exc


def event(run_id: int, agent: str, kind: str, body: dict[str, Any] | str) -> int:
    if isinstance(body, str):
        body = {"text": body}
    with db.connect() as conn:
        row = conn.execute(
            "INSERT INTO run_events (run_id, agent, kind, body) VALUES (%s, %s, %s, %s) RETURNING event_id",
            (run_id, agent, kind, db.jsonb(body))).fetchone()
        return int(row["event_id"])


def message(run_id: int, agent: str, text: str, **extra: Any) -> int:
    return event(run_id, agent, "message", {"text": text, **extra})


def _sum_calls(conn: psycopg.Connection, run_id: int) -> dict[str, Any]:
    return conn.execute(
        "SELECT coalesce(sum(tokens_in),0) AS tin, coalesce(sum(tokens_out),0) AS tout, "
        "coalesce(sum(cost_usd),0) AS cost FROM llm_calls WHERE run_id = %s", (run_id,)).fetchone()


def finish_run(run_id: int) -> None:
    deg = llm.degraded()
    with db.connect() as conn:
        s = _sum_calls(conn, run_id)
        conn.execute(
            "UPDATE runs SET status = 'finished', finished_at = now(), tokens_in = %s, tokens_out = %s, cost_usd = %s, "
            "mode = CASE WHEN %s THEN 'offline' ELSE mode END, "
            "mode_note = coalesce(%s, mode_note) WHERE run_id = %s",
            (s["tin"], s["tout"], s["cost"], deg["on"],
             (f"switched to recorded answers: {deg['reason']}" if deg["on"] else None), run_id))


def fail_run(run_id: int, step: str, error: str) -> None:
    with db.connect() as conn:
        s = _sum_calls(conn, run_id)
        conn.execute(
            "UPDATE runs SET status = 'failed', finished_at = now(), failed_step = %s, error = %s, "
            "tokens_in = %s, tokens_out = %s, cost_usd = %s WHERE run_id = %s",
            (step, error[:2000], s["tin"], s["tout"], s["cost"], run_id))
    try:
        event(run_id, "orchestrator", "error", {"step": step, "error": error[:500]})
    except Exception:
        pass


def get_run(run_id: int) -> dict[str, Any] | None:
    with db.connect(reader=True) as conn:
        row = conn.execute("SELECT * FROM runs WHERE run_id = %s", (run_id,)).fetchone()
        return dict(row) if row else None
