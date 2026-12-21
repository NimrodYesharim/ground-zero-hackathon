"""Heartbeat: wakes every GZ_BEAT_SECONDS, and at once when the database announces a change.

It watches the database only, never the feed, and never calls the Scout. Slice 2: new source
documents of a CVE are read into its card (phase 1). Slice 3 adds beat rows, the work queue,
triage, runs and the decision log of each beat.
"""
from __future__ import annotations

import select
import sys
import time
import traceback

from groundzero import config, db
from groundzero.intel import pipeline


def unread_cves() -> list[str]:
    with db.connect(reader=True) as conn:
        rows = conn.execute("SELECT d.cve_id FROM source_docs d JOIN feed_entries e ON e.cve_id = d.cve_id "
                            "WHERE d.read_at IS NULL AND e.deep_look GROUP BY d.cve_id "
                            "ORDER BY max(e.first_seen) DESC, d.cve_id").fetchall()
    return [r["cve_id"] for r in rows]


def beat_once() -> list[str]:
    """One CVE per pass, newest feed entry first, so a new entry never waits behind a backlog."""
    done = []
    for cve in unread_cves()[:1]:
        try:
            out = pipeline.intel_job(cve)
            print(f"beat: {cve} read {out['read']}; card {out['card']}", flush=True)
            done.append(cve)
        except Exception as exc:
            print(f"beat: intel job for {cve} failed: {exc}\n{traceback.format_exc(limit=3)}", flush=True)
    return done


def main() -> None:
    db.wait_until_seeded()
    while True:
        try:
            conn = db.connect(retries=120)
            conn.execute("SET application_name = 'gz-beat'")
            for ch in ("source_doc", "feed_entry", "profile_changed", "intel_card", "run_finished"):
                conn.execute(f"LISTEN {ch}")
            while True:
                if beat_once():
                    continue  # more may be waiting; re-sort before the next one
                select.select([conn.fileno()], [], [], config.BEAT_SECONDS)
                list(conn.notifies(timeout=0))
                time.sleep(0.5)  # let a burst of notices settle
        except Exception as exc:
            print(f"beat: connection lost ({exc}); retrying", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
