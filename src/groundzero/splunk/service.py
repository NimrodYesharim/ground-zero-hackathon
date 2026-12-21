"""splunk-sync service: the sender loop (publish.py) in a thread, and the rule decision endpoint the page
forwards to. Splunk never blocks a run: when it is down the loop waits and catches up when it returns."""
from __future__ import annotations

import threading

from fastapi import FastAPI

from groundzero.splunk import publish, setup

app = FastAPI()


@app.on_event("startup")
def _start() -> None:
    threading.Thread(target=publish.main, daemon=True).start()


@app.post("/rule/{rule_id}/{action}")
def rule_decision(rule_id: int, action: str, who: str = "analyst page") -> dict:
    return setup.decide(rule_id, action, who)


@app.get("/status")
def status() -> dict:
    return {"ok": True}
