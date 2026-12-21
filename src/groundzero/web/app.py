"""Analyst page. Slice 1: health and a minimal status view. The console is built in slice 4."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from groundzero import db

app = FastAPI(title="Ground Zero")


@app.get("/health")
def health() -> dict:
    with db.connect(reader=True, retries=5) as conn:
        n = conn.execute("SELECT count(*) AS n FROM runs").fetchone()["n"]
    return {"status": "ok", "runs": n}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return ("<!doctype html><html><head><meta charset='utf-8'><title>Ground Zero</title></head>"
            "<body style='font:18px system-ui;margin:2rem'><h1>Ground Zero</h1>"
            "<p>The analyst console is built in slice 4.</p></body></html>")
