"""Scorer: the only service that mounts the answer key, read-only.

It waits for the database, listens for finished runs and stores a score per run. The key is read
only here, at run time. Nothing from the key is written anywhere except the computed figures.
"""
from __future__ import annotations

import json
import select
import sys
import time
from typing import Any

from groundzero import config, db


def load_key() -> dict[str, Any] | None:
    """Load the answer key files from the mount. Returns None if the mount is missing."""
    if not config.KEY_DIR.exists():
        return None
    key: dict[str, Any] = {}
    for p in sorted(config.KEY_DIR.glob("*.json")):
        try:
            key[p.stem] = json.loads(p.read_text())
        except json.JSONDecodeError:
            continue
    return key


def score_run(run_id: int) -> None:
    """Filled in by slice 3 (spec 006). Until then a finished run is acknowledged only."""
    from groundzero.scoring import compute
    compute.score(run_id, load_key())


def listen() -> None:
    db.wait_until_seeded()
    conn = db.connect(retries=120)
    conn.execute("SET application_name = 'gz-scorer'")
    conn.execute("LISTEN run_finished")
    print(f"scorer: listening; key mounted: {config.KEY_DIR.exists()}", flush=True)
    # catch up on finished runs that have no score yet
    for r in conn.execute("SELECT run_id FROM runs r WHERE status = 'finished' "
                          "AND NOT EXISTS (SELECT 1 FROM scores s WHERE s.run_id = r.run_id) ORDER BY run_id").fetchall():
        _safe_score(r["run_id"])
    while True:
        if select.select([conn.fileno()], [], [], 30) == ([], [], []):
            conn.execute("SELECT 1")
            continue
        for n in conn.notifies(timeout=0):
            try:
                run_id = int(json.loads(n.payload)["run_id"])
            except (ValueError, KeyError):
                continue
            _safe_score(run_id)


def _safe_score(run_id: int) -> None:
    try:
        score_run(run_id)
        print(f"scorer: run {run_id} scored", flush=True)
    except Exception as exc:
        print(f"scorer: run {run_id} not scored: {type(exc).__name__}: {exc}", flush=True)


def main() -> None:
    while True:
        try:
            listen()
        except Exception as exc:  # reconnect after a database restart
            print(f"scorer: connection lost ({exc}); retrying", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
