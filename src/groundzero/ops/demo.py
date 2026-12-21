"""Demo command: `demo <scenario>`.

Slice 1 skeleton: checks that the scenario exists as data, starts a run of the (still empty) graph,
prints its events and exits. From slice 3 it only publishes the scenario's feed entry and watches.
"""
from __future__ import annotations

import argparse
import sys

from groundzero import config, db, orchestrator, runs


def scenarios() -> list[str]:
    return sorted(p.name for p in config.SOURCES_DIR.iterdir() if p.is_dir()) if config.SOURCES_DIR.exists() else []


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="demo")
    ap.add_argument("scenario")
    ap.add_argument("--plant-off", action="store_true", help="checks only: run without the planted claim")
    args = ap.parse_args(argv)
    known = scenarios()
    if args.scenario not in known:
        print(f"unknown scenario {args.scenario!r}; known: {', '.join(known)}")
        return 1
    db.wait_until_seeded()
    try:
        run_id = orchestrator.run(args.scenario, [], trigger={"kind": "demo-skeleton"})
    except runs.RunBusy as exc:
        print(str(exc))
        return 1
    with db.connect(reader=True) as conn:
        for e in conn.execute("SELECT agent, kind, body FROM run_events WHERE run_id = %s ORDER BY event_id",
                              (run_id,)).fetchall():
            print(f"[{e['agent']}] {e['kind']}: {e['body'].get('text') or e['body']}")
    r = runs.get_run(run_id)
    print(f"run {run_id}  {r['scenario']}  mode={r['mode']}  status={r['status']}"
          + (f"  failed at {r['failed_step']}" if r.get("failed_step") else ""))
    return 0 if r["status"] == "finished" else 1


if __name__ == "__main__":
    sys.exit(main())
