"""Score a finished run against the answer key (spec 006). Runs only inside the scorer service.

The key is searched for device ids paired with one of the five grades for the run's CVE, wherever
they sit in the file; `story` fields are never read. Only aggregate figures leave this module:
agreement, the confusion counts, precision and recall for "exposed", false-confirmed, and the
hallucination rates per agent and model with the planted claim apart.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from groundzero import db, runs

GRADES = ("confirmed", "likely", "mitigated", "unknown", "not_affected")
EXPOSED = {"confirmed", "likely"}
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
SKIP = {"story"}


def _grade(v: Any) -> str | None:
    if not isinstance(v, str):
        return None
    g = re.sub(r"[\s-]+", "_", v.strip().lower())
    return g if g in GRADES else None


def expected_grades(key: dict[str, Any], device_ids: set[str], cve_ids: set[str],
                    scenario: str | None) -> dict[tuple[str, str], str]:
    """(device, cve) -> expected grade. A value under a key naming a grade wins over any other."""
    found: dict[tuple[str, str], tuple[int, str]] = {}
    only_cve = next(iter(cve_ids)) if len(cve_ids) == 1 else None

    def put(dev: str, cve: str | None, g: str, rank: int) -> None:
        cve = cve or only_cve
        if cve not in cve_ids:
            return
        k = (dev, cve)
        if k not in found or rank > found[k][0]:
            found[k] = (rank, g)

    def walk(node: Any, dev: str | None, cve: str | None, keyname: str = "") -> None:
        if isinstance(node, dict):
            d, c = dev, cve
            for k, v in node.items():
                if k in SKIP:
                    continue
                if isinstance(v, str) and v in device_ids:
                    d = v
                if isinstance(v, str) and CVE.match(v):
                    c = v.upper()
                if isinstance(v, list) and len(v) == 1 and isinstance(v[0], str) and CVE.match(v[0]):
                    c = v[0].upper()
            for k, v in node.items():
                if k in SKIP:
                    continue
                kd = k if k in device_ids else d
                kc = k.upper() if CVE.match(k) else c
                g = _grade(v)
                if g and kd:
                    put(kd, kc, g, 2 if ("grade" in k.lower() or "expected" in k.lower()) else 1)
                elif isinstance(v, (dict, list)):
                    walk(v, kd, kc, k)
        elif isinstance(node, list):
            for x in node:
                walk(x, dev, cve, keyname)

    for data in key.values():
        walk(data, None, None)
    return {k: v[1] for k, v in found.items()}


def score(run_id: int, key: dict[str, Any] | None) -> dict[str, Any] | None:
    run = runs.get_run(run_id)
    if not run or run["status"] != "finished":
        return None
    with db.connect() as conn:
        rows = conn.execute("SELECT device_id, cve_id, grade FROM grades WHERE run_id = %s", (run_id,)).fetchall()
        claims = conn.execute("SELECT c.agent, coalesce(c.model, 'rule') AS model, c.verdict, "
                              "coalesce(h.planted, c.agent = 'planted') AS planted "
                              "FROM claims c LEFT JOIN hallucinations h USING (claim_id) WHERE c.run_id = %s",
                              (run_id,)).fetchall()
        all_devices = {r["device_id"] for r in conn.execute("SELECT device_id FROM devices").fetchall()}
    ours = {(r["device_id"], r["cve_id"]): r["grade"] for r in rows}
    cves = set(run["cve_ids"])
    exp = expected_grades(key or {}, all_devices, cves, run.get("scenario")) if key else {}
    out: dict[str, Any] = {"run_id": run_id, "cve_id": ",".join(sorted(cves))}
    if exp:
        conf: dict[str, dict[str, int]] = {g: defaultdict(int) for g in GRADES}
        agree = 0
        for k, g in exp.items():
            mine = ours.get(k, "missing")
            conf[g][mine] += 1
            agree += mine == g
        tp = sum(1 for k, g in exp.items() if g in EXPOSED and ours.get(k) in EXPOSED)
        fp = sum(1 for k, g in exp.items() if g not in EXPOSED and ours.get(k) in EXPOSED)
        fn = sum(1 for k, g in exp.items() if g in EXPOSED and ours.get(k) not in EXPOSED)
        out.update(agreement=agree / len(exp), precision=tp / (tp + fp) if tp + fp else None,
                   recall=tp / (tp + fn) if tp + fn else None,
                   false_confirmed=sum(1 for k, g in exp.items() if g == "not_affected" and ours.get(k) == "confirmed"),
                   per_grade={g: dict(v) for g, v in conf.items()}, keyed_devices=len(exp))
    else:
        out.update(agreement=None, precision=None, recall=None, false_confirmed=None, per_grade={}, keyed_devices=0)
    hall: dict[str, Any] = {"agents": {}, "models": {}, "planted": {"claims": 0, "rejected": 0}}
    for c in claims:
        if c["planted"]:
            hall["planted"]["claims"] += 1
            hall["planted"]["rejected"] += c["verdict"] == "unsupported"
            continue
        for grp, name in (("agents", c["agent"]), ("models", c["model"])):
            h = hall[grp].setdefault(name, {"claims": 0, "rejected": 0})
            h["claims"] += 1
            h["rejected"] += c["verdict"] == "unsupported"
    for grp in ("agents", "models"):
        for h in hall[grp].values():
            h["rate"] = round(h["rejected"] / h["claims"], 4) if h["claims"] else 0.0
    hall["keyed_devices"] = out["keyed_devices"]
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO scores (run_id, cve_id, agreement, per_grade, precision, recall, false_confirmed, hallucination) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (run_id) DO UPDATE SET agreement = EXCLUDED.agreement, "
            "per_grade = EXCLUDED.per_grade, precision = EXCLUDED.precision, recall = EXCLUDED.recall, "
            "false_confirmed = EXCLUDED.false_confirmed, hallucination = EXCLUDED.hallucination",
            (run_id, out["cve_id"], out["agreement"], db.jsonb(out["per_grade"]), out["precision"], out["recall"],
             out["false_confirmed"], db.jsonb(hall)))
    runs.event(run_id, "scorer", "score", {k: out[k] for k in ("agreement", "precision", "recall", "false_confirmed",
                                                                 "keyed_devices")} | {"hallucination": hall})
    return out
