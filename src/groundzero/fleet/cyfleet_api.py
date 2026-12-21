"""Mock CyFleet API: the fleet's device profiles, read-only.

Every request runs on the read-only database role in a read-only transaction. No write method
exists; any POST, PUT, PATCH or DELETE is refused with 405.
"""
from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from groundzero import db

app = FastAPI(title="Mock CyFleet API (read-only)")

PROFILE_TABLES = {
    "software": ("device_software", "product, version"),
    "config": ("device_config", "key"),
    "services": ("device_services", "port, proto"),
    "processes": ("device_processes", "pid"),
    "units": ("device_units", "name"),
    "protocols": ("device_protocols", "protocol"),
    "accounts": ("device_accounts", "name"),
    "tasks": ("device_tasks", "name"),
    "command_outputs": ("device_command_outputs", "command"),
}

# Devices held back from the fleet until they are released as data (spec 017, S6.6).
HELD_FILE = os.environ.get("GZ_FLEET_HELD", "/app/data/fleet/held.json")


def _held() -> set[str]:
    import json
    from pathlib import Path
    p = Path(HELD_FILE)
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text())
        return set(data.get("held", [])) - set(data.get("released", []))
    except Exception:
        return set()


def _rows(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db.connect(reader=True, retries=30) as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _clean(row: dict[str, Any]) -> dict[str, Any]:
    row.pop("story", None)
    for k, v in list(row.items()):
        if v is not None and not isinstance(v, (str, int, float, bool, list, dict)):
            row[k] = str(v)
    return row


@app.middleware("http")
async def refuse_writes(request: Request, call_next):
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        return JSONResponse({"error": "read-only API: writes are refused"}, status_code=405)
    return await call_next(request)


@app.get("/health")
def health() -> dict[str, Any]:
    n = _rows("SELECT count(*) AS n FROM devices")[0]["n"]
    return {"status": "ok", "devices": n - len(_held())}


@app.get("/devices")
def list_devices(type: str | None = None, vendor: str | None = None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM devices WHERE true"
    params: list[Any] = []
    if type:
        sql += " AND type = %s"
        params.append(type)
    if vendor:
        sql += " AND lower(vendor) = lower(%s)"
        params.append(vendor)
    held = _held()
    rows = _rows(sql + " ORDER BY device_id", tuple(params))
    return [_clean(r) for r in rows if r["device_id"] not in held]


@app.get("/devices/{device_id}")
def get_device(device_id: str) -> dict[str, Any]:
    if device_id in _held():
        raise HTTPException(404, f"unknown device {device_id}")
    rows = _rows("SELECT * FROM devices WHERE device_id = %s", (device_id,))
    if not rows:
        raise HTTPException(404, f"unknown device {device_id}")
    out = _clean(rows[0])
    for key, (table, order) in PROFILE_TABLES.items():
        out[key] = [_clean(r) for r in _rows(
            f"SELECT * FROM {table} WHERE device_id = %s ORDER BY {order}", (device_id,))]
    return out


@app.get("/links")
def links() -> list[dict[str, Any]]:
    held = _held()
    return [r for r in _rows("SELECT src_device, dst_device FROM device_links ORDER BY 1, 2")
            if r["src_device"] not in held and r["dst_device"] not in held]
