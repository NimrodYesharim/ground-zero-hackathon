"""Splunk log loader: the stored web log lines into index gz_web (source type gz:web) through HEC.

Same fields and log_id as the stored lines. Only lines the index does not hold are sent, so a second
load adds nothing. Run as a service: it waits for Splunk, loads, and checks again every few minutes
(a fresh Splunk container starts empty). Splunk never blocks a run.
"""
from __future__ import annotations

import json
import os
import sys
import time

import requests

from groundzero import config, db
from groundzero.splunk import client

HEC = os.environ.get("GZ_SPLUNK_HEC", "https://splunk:8088/services/collector/event")


def stored_lines() -> list[dict]:
    with db.connect(reader=True, retries=30) as conn:
        rows = conn.execute("SELECT log_id, device_id, ts, host(src_ip) AS src_ip, method, path, user_agent, "
                            "upload_filename, status FROM sim_logs ORDER BY log_id").fetchall()
    return [dict(r) for r in rows]


def indexed_ids() -> set[int]:
    rows = client.oneshot('search index=gz_web sourcetype="gz:web" | stats count by log_id | fields log_id', timeout=60)
    return {int(r["log_id"]) for r in rows if str(r.get("log_id", "")).isdigit()}


def load() -> tuple[int, int]:
    """Send the missing lines. Returns (sent, already indexed)."""
    have = indexed_ids()
    lines = [x for x in stored_lines() if x["log_id"] not in have]
    token = os.environ.get("SPLUNK_HEC_TOKEN", "")
    batch = []
    for x in lines:
        ev = {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in x.items()}
        batch.append(json.dumps({"time": x["ts"].timestamp(), "index": "gz_web", "sourcetype": "gz:web",
                                 "host": x["device_id"], "source": "groundzero:sim_logs", "event": ev}))
    for i in range(0, len(batch), 200):
        r = requests.post(HEC, headers={"Authorization": f"Splunk {token}"}, data="\n".join(batch[i:i + 200]),
                          verify=config.SPLUNK_VERIFY, timeout=30)
        r.raise_for_status()
    return len(lines), len(have)


def main() -> None:
    if not config.SPLUNK_ON:
        print("splunk-load: Splunk switched off; nothing to load", flush=True)
        while True:
            time.sleep(3600)
    while True:
        ok, why = client.health()
        if not ok:
            print(f"splunk-load: waiting for Splunk ({why})", flush=True)
            time.sleep(20)
            continue
        try:
            sent, had = load()
            print(f"splunk-load: sent {sent} line(s); the index already held {had}" +
                  ("; nothing to add" if not sent else ""), flush=True)
        except Exception as exc:
            print(f"splunk-load: load failed ({type(exc).__name__}: {str(exc)[:200]}); retrying", flush=True)
            time.sleep(30)
            continue
        time.sleep(300)


if __name__ == "__main__":
    sys.exit(main())
