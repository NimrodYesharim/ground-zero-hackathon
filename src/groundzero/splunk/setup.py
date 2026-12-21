"""Splunk follows the database (specs 015 and 016).

- Dashboards: every file in deploy/splunk/dashboards/ is created or replaced in app `groundzero` through REST.
- Saved searches: one per CVE that has a rule, named from the rule's own data. A draft is disabled; an
  approved rule is enabled; reject and undo disable. Nothing is deleted. A re-run never changes an approved
  saved search's query.
- Detection test: the CVE's recorded set (data/detection/<cve>.jsonl) is loaded into gz_detect once, the
  rule runs there in Splunk and on the same lines in code, both are compared with the labels and stored.
- Rule decisions from the page (approve, reject, undo) are written here, with who, when and Splunk's answer.

The rows the dashboards show are read through the read-only role (publish.py). The writes here are the
rule's test result and the analyst's rule decisions, which belong to the rule.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

import requests
import yaml

from groundzero import config, db
from groundzero.splunk import client

APP = "groundzero"
DASH_DIR = Path(os.environ.get("GZ_DASH_DIR", "/app/deploy/splunk/dashboards"))
DETECT_DIR = config.DATA_DIR / "detection"
HEC = os.environ.get("GZ_SPLUNK_HEC", "https://splunk:8088/services/collector/event")


def _rest(method: str, path: str, data: dict[str, Any] | None = None, ok404: bool = False) -> dict[str, Any] | None:
    r = requests.request(method, client.mgmt(f"/servicesNS/nobody/{APP}{path}"), auth=client._auth(),
                         verify=config.SPLUNK_VERIFY, timeout=60, data=dict(data or {}, output_mode="json")
                         if method == "POST" else None, params={"output_mode": "json"} if method == "GET" else None)
    if r.status_code == 404 and ok404:
        return None
    r.raise_for_status()
    return r.json() if r.text else {}


# --------------------------------------------------------------------------------------------- dashboards
def _view_xml(defn: dict[str, Any]) -> str:
    label = defn.get("title", "Ground Zero")
    return (f'<dashboard version="2">\n<label>{label}</label>\n<description>{defn.get("description", "")}'
            f'</description>\n<definition><![CDATA[\n{json.dumps(defn, indent=1)}\n]]></definition>\n'
            '<meta type="hiddenElements"><![CDATA[{"hideEdit":false,"hideOpenInSearch":false,"hideExport":false}]]>'
            '</meta>\n</dashboard>')


def ensure_dashboards() -> list[str]:
    made = []
    for f in sorted(DASH_DIR.glob("*.json")):
        name = f.stem
        xml = _view_xml(json.loads(f.read_text()))
        cur = _rest("GET", f"/data/ui/views/{name}", ok404=True)
        if cur is None:
            _rest("POST", "/data/ui/views", {"name": name, "eai:data": xml})
        elif cur["entry"][0]["content"].get("eai:data") != xml:
            _rest("POST", f"/data/ui/views/{name}", {"eai:data": xml})
        made.append(name)
    return made


# --------------------------------------------------------------------------------------------- rules
def saved_search_names() -> dict[int, str]:
    """One saved search per rule, named from the run's data (016 FR-002): GZ <scenario> <cve> indicators; a later
    rule for the same CVE gets its rule number, so an approved saved search is never rewritten (FR-008)."""
    with db.connect(reader=True, retries=5) as conn:
        rules = [dict(r) for r in conn.execute("SELECT rule_id, cve_id FROM rules WHERE format = 'sigma' AND cve_id IS NOT NULL "
                                               "ORDER BY rule_id").fetchall()]
        scen = {r["c"]: r["scenario"] for r in conn.execute(
            "SELECT DISTINCT ON (c) c, scenario FROM runs, unnest(cve_ids) c ORDER BY c, run_id DESC").fetchall()}
    names, first = {}, set()
    for r in rules:
        base = f"GZ {scen.get(r['cve_id'], 'live')} {r['cve_id']} indicators"
        names[r["rule_id"]] = base if r["cve_id"] not in first else f"{base} r{r['rule_id']}"
        first.add(r["cve_id"])
    return names


def saved_search_name(rule: dict[str, Any]) -> str:
    return saved_search_names().get(rule["rule_id"], f"GZ live {rule['cve_id']} indicators r{rule['rule_id']}")


def _spl(body: str) -> str:
    return body.split("# spl\n", 1)[1].strip() if "# spl\n" in body else ""


def _sigma(body: str) -> dict[str, Any]:
    y = body.split("# sigma\n", 1)[-1].split("\n# spl\n", 1)[0]
    return yaml.safe_load(y) or {}


def sync_rules() -> list[dict[str, Any]]:
    """Each rule's saved search follows its row: enabled if and only if approved. A draft's query follows the rule;
    an approved saved search's query is never changed. Nothing is deleted."""
    out = []
    names = saved_search_names()
    with db.connect(reader=True, retries=5) as conn:
        rules = [dict(r) for r in conn.execute(
            "SELECT rule_id, cve_id, body, approved FROM rules WHERE format = 'sigma' AND cve_id IS NOT NULL "
            "ORDER BY rule_id").fetchall()]
    for r in rules:
        name, spl = names[r["rule_id"]], _spl(r["body"])
        sig = _sigma(r["body"])
        want_on = r["approved"] is True
        desc = (f"Sigma rule {sig.get('id')} ({r['cve_id']}). "
                + ("Approved by the analyst on the Ground Zero page." if want_on else "draft: awaiting analyst approval"))
        q = requests.utils.quote(name, safe="")
        cur = _rest("GET", f"/saved/searches/{q}", ok404=True)
        common = {"description": desc, "dispatch.earliest_time": "-15m", "dispatch.latest_time": "now",
                  "cron_schedule": "* * * * *", "is_scheduled": "1", "alert_type": "number of events",
                  "alert_comparator": "greater than", "alert_threshold": "0", "alert.track": "1",
                  "alert.severity": "5", "disabled": "0" if want_on else "1"}
        if cur is None:
            _rest("POST", "/saved/searches", dict(common, name=name, search=spl))
            action = "created"
        else:
            c = cur["entry"][0]["content"]
            is_off = str(c.get("disabled")).lower() in ("1", "true")
            upd: dict[str, Any] = {}
            if is_off == want_on:
                upd["disabled"] = common["disabled"]
            if c.get("description") != desc:
                upd["description"] = desc
            if not want_on and is_off and c.get("search") != spl:   # only a disabled draft follows new rule text
                upd["search"] = spl
            if upd:
                _rest("POST", f"/saved/searches/{q}", upd)
            action = "updated" if upd else "unchanged"
        out.append({"rule_id": r["rule_id"], "saved_search": name, "enabled": want_on, "action": action})
    return out


def dispatch_once(name: str) -> str:
    """Run the saved search once over all logs (approve)."""
    r = _rest("POST", f"/saved/searches/{requests.utils.quote(name, safe='')}/dispatch",
              {"dispatch.earliest_time": "0", "dispatch.latest_time": "now", "trigger_actions": "1"})
    return (r or {}).get("sid", "")


# --------------------------------------------------------------------------------------------- detection test
def matches(rule: dict[str, Any], line: dict[str, Any]) -> bool:
    """The Sigma detection on one log line, in code: contains (any case), full-match regex, equals."""
    det = rule.get("detection") or {}
    hits = {}
    for sel, conds in det.items():
        if sel == "condition":
            continue
        ok = False
        for key, vals in conds.items():
            field, _, mod = key.partition("|")
            v = str(line.get(field) or "")
            for want in vals if isinstance(vals, list) else [vals]:
                if mod == "contains" and str(want).lower() in v.lower():
                    ok = True
                elif mod == "re" and v and re.search(str(want), v):
                    ok = True
                elif not mod and v == str(want):
                    ok = True
        hits[sel] = ok
    return any(hits.get(s.strip()) for s in str(det.get("condition", "")).split(" or "))


def _detect_loaded(cve: str) -> set[int]:
    rows = client.oneshot(f'search index=gz_detect cve_id="{cve}" | stats count by line_no', timeout=60)
    return {int(r["line_no"]) for r in rows if str(r.get("line_no", "")).isdigit()}


def detection_test(rule: dict[str, Any]) -> dict[str, Any]:
    cve = rule["cve_id"]
    f = DETECT_DIR / f"{cve}.jsonl"
    if not f.exists():
        return {"recorded_set": False, "note": "no recorded set: the rule cannot be approved"}
    lines = [dict(json.loads(x), line_no=i) for i, x in enumerate(f.read_text().splitlines(), 1) if x.strip()]
    sig = _sigma(rule["body"])
    stored = {x["line_no"] for x in lines if matches(sig, x)}
    have = _detect_loaded(cve)
    todo = [x for x in lines if x["line_no"] not in have]
    if todo:
        token = os.environ.get("SPLUNK_HEC_TOKEN", "")
        body = "\n".join(json.dumps({"index": "gz_detect", "sourcetype": "gz:web", "source": f"detection:{cve}",
                                     "event": dict(x, cve_id=cve)}) for x in todo)
        requests.post(HEC, headers={"Authorization": f"Splunk {token}"}, data=body, verify=config.SPLUNK_VERIFY,
                      timeout=30).raise_for_status()
        for _ in range(30):
            if len(_detect_loaded(cve)) >= len(lines):
                break
            time.sleep(1)
    spl = _spl(rule["body"]).replace('index=gz_web sourcetype="gz:web"', f'index=gz_detect cve_id="{cve}"', 1)
    rows = client.oneshot(spl + " | fields line_no", timeout=60)
    splunk = {int(r["line_no"]) for r in rows if str(r.get("line_no", "")).isdigit()}
    attack = {x["line_no"] for x in lines if x.get("label") == "attack"}
    clean = {x["line_no"] for x in lines if x.get("label") != "attack"}

    def tally(found: set[int]) -> dict[str, int]:
        return {"tp": len(found & attack), "fp": len(found & clean)}
    return {"recorded_set": True, "attack_lines": len(attack), "clean_lines": len(clean), **tally(splunk),
            "splunk": tally(splunk), "stored": tally(stored), "splunk_equals_stored": splunk == stored,
            "saved_search": saved_search_name(rule), "tested_at": time.time()}


def test_rules() -> list[dict[str, Any]]:
    """Run the detection test for every rule that has none yet; store the result on the rule."""
    out = []
    with db.connect(retries=5) as conn:
        rules = [dict(r) for r in conn.execute("SELECT rule_id, cve_id, body, test_result FROM rules WHERE format = 'sigma' "
                                               "AND cve_id IS NOT NULL").fetchall()]
        for r in rules:
            if (r["test_result"] or {}).get("tested_at"):
                continue
            res = detection_test(r)
            conn.execute("UPDATE rules SET test_result = %s WHERE rule_id = %s", (json.dumps(res), r["rule_id"]))
            out.append({"rule_id": r["rule_id"], **res})
    return out


# --------------------------------------------------------------------------------------------- decisions
def decide(rule_id: int, action: str, who: str = "analyst page") -> dict[str, Any]:
    """approve | reject | undo. Logged with who, when and Splunk's answer; nothing is deleted."""
    if action not in ("approve", "reject", "undo"):
        return {"ok": False, "error": f"unknown action {action}"}
    with db.connect(retries=5) as conn:
        r = conn.execute("SELECT rule_id, cve_id, body, approved, test_result FROM rules WHERE rule_id = %s",
                         (rule_id,)).fetchone()
        if not r:
            return {"ok": False, "error": f"no rule {rule_id}"}
        r = dict(r)
        if action == "approve" and not (r["test_result"] or {}).get("recorded_set"):
            return {"ok": False, "error": "no recorded set: the rule cannot be approved"}
        new = {"approve": True, "reject": False, "undo": None}[action]
        conn.execute("UPDATE rules SET approved = %s, decided_by_analyst = %s, decided_at = now(), status = %s "
                     "WHERE rule_id = %s", (new, who, {True: "enabled", False: "rejected", None: "draft"}[new], rule_id))
    answer: dict[str, Any] = {}
    try:
        ok, why = client.health()
        if not ok:
            answer = {"splunk": "not healthy", "reason": why, "note": "Splunk follows the database when it returns"}
        else:
            answer["sync"] = sync_rules()
            if action == "approve":
                answer["sid"] = dispatch_once(saved_search_name(r))
            name = saved_search_name(r)
            c = _rest("GET", f"/saved/searches/{requests.utils.quote(name, safe='')}")["entry"][0]["content"]
            answer["saved_search"] = name
            answer["enabled_in_splunk"] = str(c.get("disabled")).lower() not in ("1", "true")
    except Exception as exc:
        answer = {"splunk": "error", "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}
    with db.connect(retries=5) as conn:
        # the database's trigger logged the decision (who, when); add the CVE and Splunk's answer to that row
        conn.execute("UPDATE decision_log SET ref = ref || %s, note = %s WHERE decision_id = (SELECT max(decision_id) "
                     "FROM decision_log WHERE kind = 'rule' AND ref->>'rule_id' = %s)",
                     (json.dumps({"cve_id": r["cve_id"], "splunk": answer}), "Splunk: " + json.dumps(answer)[:600],
                      str(rule_id)))
    return {"ok": True, "rule_id": rule_id, "action": action, "approved": new, "splunk": answer}


def ensure() -> dict[str, Any]:
    return {"dashboards": ensure_dashboards(), "tests": test_rules(), "rules": sync_rules()}
