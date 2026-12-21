"""Log search by indicators. One interface, two backends (stored logs, Splunk), same row shape.

Invalid patterns and addresses are skipped and named, never fatal. File name patterns are anchored
to the whole name. A search cap is reported when it cuts results.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from groundzero import db

COLUMNS = ["log_id", "device_id", "ts", "src_ip", "method", "path", "status", "user_agent", "upload_filename"]
CAP = 500


def anchor(pattern: str) -> str:
    p = pattern
    if p.startswith("^"):
        p = p[1:]
    if p.endswith("$") and not p.endswith("\\$"):
        p = p[:-1]
    return f"^(?:{p})$"


def clean_indicators(indicators: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Validate indicators. Returns the usable ones and the skipped ones with a reason."""
    skipped: list[dict[str, str]] = []
    uas = [u for u in (indicators.get("user_agent_contains") or []) if isinstance(u, str) and u.strip()]
    ips: list[str] = []
    for ip in indicators.get("ips") or []:
        try:
            ips.append(str(ipaddress.ip_address(str(ip).strip())))
        except ValueError:
            skipped.append({"indicator": str(ip), "kind": "ip", "reason": "not a valid address"})
    patterns: list[str] = []
    raw = indicators.get("upload_filename_regex")
    raw_list = raw if isinstance(raw, list) else ([raw] if raw else [])
    for p in raw_list:
        try:
            re.compile(anchor(str(p)))
            patterns.append(anchor(str(p)))
        except re.error as exc:
            skipped.append({"indicator": str(p), "kind": "upload_filename_regex", "reason": f"invalid pattern: {exc}"})
    return {"user_agent_contains": uas, "ips": ips, "upload_filename_regex": patterns}, skipped


def search_stored(indicators: dict[str, Any], device_ids: list[str] | None = None) -> dict[str, Any]:
    ind, skipped = clean_indicators(indicators)
    conds: list[str] = []
    params: list[Any] = []
    for ua in ind["user_agent_contains"]:
        conds.append("user_agent ILIKE %s")
        params.append("%" + ua.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    for p in ind["upload_filename_regex"]:
        conds.append("upload_filename ~ %s")
        params.append(p)
    if ind["ips"]:
        conds.append("host(src_ip) = ANY(%s)")
        params.append(ind["ips"])
    if not conds:
        return {"backend": "stored", "hits": [], "skipped": skipped, "capped": False, "total": 0}
    sql = f"SELECT {', '.join(COLUMNS)} FROM sim_logs WHERE ({' OR '.join(conds)})"
    if device_ids:
        sql += " AND device_id = ANY(%s)"
        params.append(device_ids)
    with db.connect(reader=True, retries=10) as conn:
        total = conn.execute(f"SELECT count(*) AS n FROM ({sql}) q", tuple(params)).fetchone()["n"]
        rows = conn.execute(sql + f" ORDER BY ts, log_id LIMIT {CAP}", tuple(params)).fetchall()
    hits = []
    for r in rows:
        h = dict(r)
        h["ts"] = h["ts"].isoformat()
        h["src_ip"] = str(h["src_ip"]) if h["src_ip"] is not None else None
        hits.append(h)
    return {"backend": "stored", "hits": hits, "skipped": skipped, "capped": total > CAP, "total": total}


def search(indicators: dict[str, Any], device_ids: list[str] | None = None,
           backend: str | None = None) -> dict[str, Any]:
    """Search with the chosen backend. Splunk is added in slice 4; until then stored logs answer."""
    result = search_stored(indicators, device_ids)
    result["backend_reason"] = "stored logs" if backend in (None, "stored") else "Splunk backend not built yet"
    return result
