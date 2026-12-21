"""Score a finished run against the answer key (spec 006). Runs only inside the scorer service.

The key is searched for devices (by id or hostname) paired with one of the five grades for the run's
CVE, wherever they sit in the file, the per-device story included (research R9: the story supplies
the expected grade; Nimi approved the scorer reading it, Dec 21). This module is the only code that
reads the key, inside the scorer only, and only aggregate figures leave it. Only aggregate figures leave this module:
agreement, the confusion counts, precision and recall for "exposed", false-confirmed, and the
hallucination rates per agent and model with the planted claim apart.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from groundzero import db, runs

DIAG: dict[str, int] = {}
GRADES = ("confirmed", "likely", "mitigated", "unknown", "not_affected")
EXPOSED = {"confirmed", "likely"}
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
SKIP: set[str] = set()
GRADE_WORDS = re.compile(r"\b(confirmed|likely|mitigated|unknown|not[ _-]affected)\b", re.I)


def _grade(v: Any) -> str | None:
    if not isinstance(v, str):
        return None
    g = re.sub(r"[\s-]+", "_", v.strip().lower())
    return g if g in GRADES else None


def expected_grades(key: dict[str, Any], device_ids: set[str] | dict[str, str], cve_ids: set[str],
                    scenario: str | None, names: dict[str, str] | None = None) -> dict[tuple[str, str], str]:
    """(device, cve) -> expected grade. A value under a key naming a grade wins over any other; a
    grade word in free text counts last. device_ids maps every name of a device (id, hostname) to its id."""
    alias = device_ids if isinstance(device_ids, dict) else {d: d for d in device_ids}
    # the run's own names for its CVE (scenario, the feed entry's name) may stand for the CVE id in the key
    cve_alias = {k.lower(): v for k, v in (names or {}).items() if k}

    def as_cve(x: Any) -> str | None:
        if not isinstance(x, str):
            return None
        if CVE.match(x):
            return x.upper()
        return cve_alias.get(x.strip().lower())
    device_ids = set(alias)
    found: dict[tuple[str, str], tuple[int, str]] = {}
    DIAG.clear()
    DIAG.update({"grade_values": 0, "text_with_grade": 0, "text_multi_grade": 0, "with_device": 0,
                 "with_cve": 0, "with_run_cve": 0})
    only_cve = next(iter(cve_ids)) if len(cve_ids) == 1 else None

    def put(dev: str, cve: str | None, g: str, rank: int) -> None:
        DIAG["with_cve"] += cve is not None
        DIAG["with_run_cve"] += cve in cve_ids
        dev = alias.get(dev, dev)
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
                if as_cve(v):
                    c = as_cve(v)
                if isinstance(v, list) and len(v) == 1 and as_cve(v[0]):
                    c = as_cve(v[0])
                if isinstance(v, list) and any(x in cve_ids for x in (as_cve(y) for y in v)):
                    c = next(x for x in (as_cve(y) for y in v) if x in cve_ids)
            for k, v in node.items():
                if k in SKIP:
                    continue
                kd = k if k in device_ids else d
                kc = as_cve(k) or c
                g = _grade(v)
                if isinstance(v, str):
                    words = {m.lower().replace(" ", "_").replace("-", "_") for m in GRADE_WORDS.findall(v)}
                    DIAG["grade_values"] += bool(g)
                    DIAG["text_with_grade"] += bool(words) and not g
                    DIAG["text_multi_grade"] += len(words) > 1
                    DIAG["with_device"] += bool(words) and bool(kd)
                if g and kd:
                    put(kd, kc, g, 2 if ("grade" in k.lower() or "expected" in k.lower()) else 1)
                elif isinstance(v, str) and kd and len({m.lower().replace(" ", "_").replace("-", "_")
                                                        for m in GRADE_WORDS.findall(v)}) == 1:
                    put(kd, kc, _grade(GRADE_WORDS.search(v).group(1).replace(" ", "_").replace("-", "_")), 0)
                elif isinstance(v, list) and v and all(isinstance(x, str) for x in v) and kd:
                    # a list of strings, such as a story's lines: an exact grade first, else one grade word
                    exact = [_grade(x) for x in v if _grade(x)]
                    if exact:
                        put(kd, kc, exact[0], 1)
                    else:
                        words = {m.lower().replace(" ", "_").replace("-", "_") for x in v for m in GRADE_WORDS.findall(x)}
                        if len(words) == 1:
                            put(kd, kc, _grade(words.pop()), 0)
                elif isinstance(v, (dict, list)):
                    walk(v, kd, kc, k)
        elif isinstance(node, list):
            for x in node:
                walk(x, dev, cve, keyname)

    for data in key.values():
        walk(data, None, None)
    return {k: v[1] for k, v in found.items()}


def key_counts(key: dict[str, Any], names: dict[str, str]) -> dict[str, int]:
    """Counts only, never values: what the key holds that the matcher could use."""
    c = {"files": len(key), "device_mentions": 0, "cve_mentions": 0, "grade_words": 0, "story_fields": 0,
         "dicts": 0, "strings": 0}

    def walk(n: Any, k: str = "") -> None:
        if isinstance(n, dict):
            c["dicts"] += 1
            for kk, v in n.items():
                c["device_mentions"] += kk in names
                c["cve_mentions"] += bool(CVE.match(kk))
                c["story_fields"] += kk == "story"
                walk(v, kk)
        elif isinstance(n, list):
            for x in n:
                walk(x, k)
        elif isinstance(n, str):
            c["strings"] += 1
            c["device_mentions"] += n in names or any(w in names for w in re.findall(r"[\w.-]+", n)[:200])
            c["cve_mentions"] += len(re.findall(r"CVE-\d{4}-\d{4,}", n))
            c["grade_words"] += len(GRADE_WORDS.findall(n))
    for v in key.values():
        walk(v)
    return c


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
        all_devices: dict[str, str] = {}
        for r in conn.execute("SELECT device_id, hostname, host(mgmt_ip) AS ip FROM devices").fetchall():
            for name in (r["device_id"], r["hostname"], r["ip"]):
                if name:
                    all_devices[name] = r["device_id"]
    ours = {(r["device_id"], r["cve_id"]): r["grade"] for r in rows}
    cves = set(run["cve_ids"])
    names = {run.get("scenario") or "": next(iter(cves))} if len(cves) == 1 else {}
    entry_name = ((run.get("trigger") or {}).get("feed_entry") or {}).get("name")
    if entry_name and len(cves) == 1:
        names[entry_name] = next(iter(cves))
    exp = expected_grades(key or {}, all_devices, cves, run.get("scenario"), names) if key else {}
    out: dict[str, Any] = {"run_id": run_id, "cve_id": ",".join(sorted(cves))}
    if key:
        print(f"scorer: key counts for run {run_id}: {key_counts(key, all_devices)}; matcher {DIAG}; matched {len(exp)}",
              flush=True)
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
