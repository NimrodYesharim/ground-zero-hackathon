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


def _rows_by_ids(ids: list[int]) -> list[dict[str, Any]]:
    if not ids:
        return []
    with db.connect(reader=True, retries=10) as conn:
        rows = conn.execute(f"SELECT {', '.join(COLUMNS)} FROM sim_logs WHERE log_id = ANY(%s) ORDER BY ts, log_id",
                            (ids,)).fetchall()
    out = []
    for r in rows:
        h = dict(r)
        h["ts"] = h["ts"].isoformat()
        h["src_ip"] = str(h["src_ip"]) if h["src_ip"] is not None else None
        out.append(h)
    return out


def spl_for(indicators: dict[str, Any], device_ids: list[str] | None = None) -> str | None:
    """The SPL text of the indicators: the Sigma rule's conversion, restricted to the devices when given."""
    from groundzero.hunt import sigma
    ind, _ = clean_indicators(indicators)
    y = sigma.rule_yaml("hunt", {k: [p[4:-2] if k == "upload_filename_regex" else p for p in v] for k, v in ind.items()})
    if not y:
        return None
    spl = sigma.to_spl(y)
    if device_ids:
        spl += " | search " + " OR ".join(f'host="{d}"' for d in device_ids)
    return spl + " | dedup log_id | fields log_id, host"


def search_splunk(indicators: dict[str, Any], device_ids: list[str] | None = None) -> dict[str, Any]:
    from groundzero.splunk import client
    _, skipped = clean_indicators(indicators)
    spl = spl_for(indicators, device_ids)
    if not spl:
        return {"backend": "splunk", "hits": [], "skipped": skipped, "capped": False, "total": 0, "spl": None, "sid": None}
    sid, rows = client.search_job(spl)
    ids = sorted({int(r["log_id"]) for r in rows if str(r.get("log_id", "")).isdigit()})
    hits = _rows_by_ids(ids)   # same row shape as the stored search: the proof points at the stored line
    return {"backend": "splunk", "hits": hits[:CAP], "skipped": skipped, "capped": len(hits) > CAP,
            "total": len(hits), "spl": spl, "sid": sid}


def search(indicators: dict[str, Any], device_ids: list[str] | None = None,
           backend: str | None = None) -> dict[str, Any]:
    """Splunk by default when it is healthy, the stored logs when not. Every Splunk search is cross-checked
    against the stored-log search; the result says which backend answered and why."""
    from groundzero import config
    from groundzero.splunk import client
    stored = search_stored(indicators, device_ids)
    if backend == "stored":
        stored["backend_reason"] = "stored logs asked for"
        return stored
    if not config.SPLUNK_ON:
        stored["backend_reason"] = "Splunk is switched off (GZ_SPLUNK=0); searched the stored logs"
        return stored
    ok, why = client.health(timeout=5)
    if not ok:
        stored["backend_reason"] = f"Splunk not healthy ({why}); searched the stored logs"
        stored["spl"] = spl_for(indicators, device_ids)
        return stored
    try:
        sp = search_splunk(indicators, device_ids)
    except Exception as exc:
        stored["backend_reason"] = f"Splunk search failed ({type(exc).__name__}); searched the stored logs"
        stored["spl"] = spl_for(indicators, device_ids)
        return stored
    a = {h["log_id"] for h in sp["hits"]}
    b = {h["log_id"] for h in stored["hits"]}
    sp["cross_check"] = {"same": a == b, "splunk": len(a), "stored": len(b),
                         "splunk_only": sorted(a - b)[:20], "stored_only": sorted(b - a)[:20]}
    sp["backend_reason"] = f"Splunk healthy ({why})" + ("" if a == b else "; cross-check differs from the stored logs")
    if a != b:   # 010 FR-009: proofs come from the stored logs; Splunk's search text and id stay on them
        sp["hits"], sp["total"], sp["capped"] = stored["hits"], stored["total"], stored["capped"]
        sp["backend_reason"] += ", so the stored-log hits are used"
    return sp


def lines_around(device_id: str, log_id: int, minutes: int = 15) -> list[dict[str, Any]]:
    """The device's lines within some minutes of one line, for reading a hit in context."""
    with db.connect(reader=True, retries=10) as conn:
        rows = conn.execute(
            f"SELECT {', '.join(COLUMNS)} FROM sim_logs WHERE device_id = %s AND ts BETWEEN "
            "(SELECT ts FROM sim_logs WHERE log_id = %s) - make_interval(mins => %s) AND "
            "(SELECT ts FROM sim_logs WHERE log_id = %s) + make_interval(mins => %s) ORDER BY ts, log_id LIMIT 60",
            (device_id, log_id, minutes, log_id, minutes)).fetchall()
    out = []
    for r in rows:
        h = dict(r)
        h["ts"] = h["ts"].isoformat()
        h["src_ip"] = str(h["src_ip"]) if h["src_ip"] is not None else None
        out.append(h)
    return out
