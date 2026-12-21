"""Health check: one PASS or FAIL line per check. Exit 0 only if all pass.

It never prints a secret and never names a scenario.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Callable

import psycopg
import requests

from groundzero import config, db
from groundzero.splunk import client as splunk

# Field names that would carry answer-key content. None may appear in a runtime table, a shipped
# data file, or anything that reaches Splunk.
KEY_FIELDS = {"story", "truth", "ground_truth", "fleet_truth", "expected_grade", "true_grade",
              "answer_key", "key_grade", "gold_grade", "label_grade"}
KEY_FILE_HINTS = ("answer_key", "fleet_truth")

results: list[tuple[bool, str, str]] = []


def check(name: str) -> Callable:
    def wrap(fn: Callable[[], tuple[bool, str]]) -> Callable:
        try:
            ok, detail = fn()
        except Exception as exc:  # a check that crashes is a FAIL, never a crash of the health check
            ok, detail = False, f"{type(exc).__name__}: {str(exc)[:200]}"
        results.append((ok, name, detail))
        return fn
    return wrap


def run_all() -> int:
    @check("database seeded")
    def _seed():
        with db.connect(retries=15) as conn:
            c = conn.execute("SELECT (SELECT count(*) FROM cves) AS cves, (SELECT count(*) FROM devices) AS devices, "
                             "(SELECT count(*) FROM sim_logs) AS logs, (SELECT count(*) FROM device_links) AS links"
                             ).fetchone()
            seeded = conn.execute("SELECT done FROM gz_seed_state WHERE id = 1").fetchone()
        ok = c["cves"] >= 345 and c["devices"] == 127 and c["logs"] == 843 and seeded and seeded["done"]
        return ok, f"{c['cves']} CVEs, {c['devices']} devices, {c['logs']} log lines, {c['links']} links"

    @check("test database separate")
    def _testdb():
        with db.connect(dbname="groundzero_test", retries=3) as conn:
            n = conn.execute("SELECT count(*) AS n FROM devices").fetchone()["n"]
        return n == 127, f"groundzero_test holds its own copy ({n} devices)"

    @check("answer key hidden")
    def _key():
        problems: list[str] = []
        searched: list[str] = []
        for dbname in ("groundzero", "groundzero_test"):
            with db.connect(dbname=dbname, retries=3) as conn:
                cols = conn.execute(
                    "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public'"
                ).fetchall()
            searched.append(f"{dbname} ({len({c['table_name'] for c in cols})} tables)")
            for c in cols:
                if c["column_name"].lower() in KEY_FIELDS:
                    problems.append(f"{dbname}.{c['table_name']}.{c['column_name']}")
        # every shipped data file: JSON keys and JSONL keys
        nfiles = 0
        for p in config.DATA_DIR.rglob("*"):
            if not p.is_file():
                continue
            nfiles += 1
            if any(h in p.name.lower() for h in KEY_FILE_HINTS):
                problems.append(f"file {p}")
                continue
            if p.suffix in (".json", ".jsonl"):
                try:
                    texts = p.read_text().splitlines() if p.suffix == ".jsonl" else [p.read_text()]
                    for t in texts:
                        if t.strip():
                            bad = _json_keys(json.loads(t)) & KEY_FIELDS
                            if bad:
                                problems.append(f"{p.relative_to(config.DATA_DIR)} has {sorted(bad)}")
                                break
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
        searched.append(f"{nfiles} data files")
        # this image: no key file anywhere, and the key is not mounted here
        for root in ("/app", "/home", "/tmp", "/srv", "/opt"):
            for p in Path(root).rglob("*") if Path(root).exists() else []:
                if any(h in p.name.lower() for h in KEY_FILE_HINTS):
                    problems.append(f"image file {p}")
        searched.append("app image")
        mounts = Path("/proc/mounts").read_text() if Path("/proc/mounts").exists() else ""
        if str(config.KEY_DIR) in mounts.split() or Path(config.KEY_DIR).exists():
            problems.append(f"key path {config.KEY_DIR} is present in this container")
        searched.append("mounts")
        # every app container checked itself at start (groundzero.ops.selfcheck): only the scorer holds the key
        want = {"groundzero.fleet.cyfleet_api", "groundzero.tools.mcp_server", "groundzero.intel.scout.service",
                "groundzero.beat", "groundzero.splunk.load", "groundzero.splunk.service", "groundzero.web.app",
                "groundzero.scoring.score"}
        with db.connect(retries=3) as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT DISTINCT ON (service) service, key_present, detail FROM container_checks "
                "ORDER BY service, checked_at DESC").fetchall()]
        seen = {r["service"]: r for r in rows}
        for svc in sorted(want - set(seen)):
            problems.append(f"no start check from {svc}")
        for r in rows:
            if r["key_present"] and r["service"] != "groundzero.scoring.score":
                problems.append(f"{r['service']} holds the key ({r['detail']})")
        scorer_ok = seen.get("groundzero.scoring.score", {}).get("key_present")
        searched.append(f"{len(want & set(seen))} app containers' own start checks (scorer "
                        f"{'holds the key, read-only, as designed' if scorer_ok else 'does not see the key'})")
        # the run results in Splunk (spec 015 FR-006): no answer-key field name in index gz_runs
        try:
            from groundzero.splunk import client as sc
            ok, why = sc.health()
            if ok:
                names = {r.get("field", "").lower() for r in sc.oneshot(
                    "search index=gz_runs | fieldsummary | fields field", timeout=120)}
                bad = names & KEY_FIELDS
                if bad:
                    problems.append(f"Splunk gz_runs has {sorted(bad)}")
                searched.append(f"Splunk gz_runs ({len(names)} field names)")
            else:
                searched.append(f"Splunk gz_runs not searched: {why}")
        except Exception as exc:
            searched.append(f"Splunk gz_runs not searched: {type(exc).__name__}")
        if problems:
            return False, "found: " + "; ".join(problems[:5])
        return True, "searched " + ", ".join(searched)

    @check("fleet API read-only")
    def _cyfleet():
        h = requests.get(f"{config.CYFLEET_URL}/health", timeout=10).json()
        w = requests.post(f"{config.CYFLEET_URL}/devices", json={}, timeout=10)
        return (h.get("status") == "ok" and w.status_code == 405,
                f"{h.get('devices')} devices served; a write got {w.status_code}")

    @check("read-only tools")
    def _tools():
        from groundzero.tools import client as tools
        names = tools.list_tools()
        devices = tools.call("fleet_list_devices")
        with db.connect(reader=True, retries=3) as conn:
            try:
                conn.execute("INSERT INTO run_events (run_id, agent, kind) VALUES (0, 'x', 'message')")
                wrote = True
            except psycopg.Error:
                wrote = False
        ok = len(names) >= 7 and isinstance(devices, list) and len(devices) > 0 and not wrote
        return ok, f"{len(names)} tools, {len(devices)} devices through the tools, write on the tools' role refused"

    @check("model gateway or recordings")
    def _gateway():
        rec = config.RECORDINGS_DIR
        nrec = sum(1 for _ in rec.rglob("*.json")) if rec.exists() else 0
        if config.OFFLINE:
            return rec.exists(), f"offline: {nrec} recorded answers available"
        missing = [k for k in ("OPENROUTER_API_KEY", "TYPESAFE_API_KEY", "LITELLM_MASTER_KEY")
                   if not config.secret_present(k)]
        try:
            r = requests.get(f"{config.GATEWAY_URL}/health/liveliness", timeout=10)
            up = r.status_code == 200
        except requests.RequestException:
            up = False
        budget = f"daily budget ${config.DAILY_BUDGET_USD:.2f}"
        if not up:
            return False, f"gateway not answering; {nrec} recordings; {budget}"
        if missing:
            return False, f"gateway up, but empty in .env: {', '.join(missing)}; {nrec} recordings; {budget}"
        return True, f"gateway up, keys set; {nrec} recordings; {budget}"

    @check("analyst page")
    def _page():
        r = requests.get(f"{config.PAGE_URL}/health", timeout=10)
        return r.status_code == 200, f"page answers {r.status_code}"

    @check("scorer waiting")
    def _scorer():
        with db.connect(retries=3) as conn:
            row = conn.execute("SELECT count(*) AS n FROM pg_stat_activity WHERE application_name = 'gz-scorer'").fetchone()
        return row["n"] > 0, "scorer is listening for finished runs" if row["n"] else "scorer is not connected"

    @check("heartbeat")
    def _beat():
        with db.connect(retries=3) as conn:
            live = conn.execute("SELECT count(*) AS n FROM pg_stat_activity WHERE application_name = 'gz-beat'").fetchone()["n"]
            has = conn.execute("SELECT to_regclass('public.beats') IS NOT NULL AS ok").fetchone()["ok"]
            last = conn.execute("SELECT beat_id, extract(epoch FROM now() - at) AS age, note FROM beats "
                                "ORDER BY beat_id DESC LIMIT 1").fetchone() if has else None
        sw = "on" if config.AUTONOMY else "OFF (nothing starts by itself)"
        if not live:
            return False, "the orchestrator's heartbeat is not connected"
        if not last:
            return True, f"connected, no beat yet; autonomy {sw}; every {config.BEAT_SECONDS}s"
        fresh = last["age"] <= config.BEAT_SECONDS * 3 + 120
        return fresh, (f"last beat {last['beat_id']} {int(last['age'])}s ago ({last['note'][:60]}); autonomy {sw}; "
                       f"every {config.BEAT_SECONDS}s" + ("" if fresh else "; beats have stopped"))

    @check("splunk")
    def _splunk():
        if not config.SPLUNK_ON:
            return True, "switched off (GZ_SPLUNK=0); the hunt uses stored logs"
        ok, why = splunk.health()
        if not ok:
            return False, why
        with db.connect(reader=True) as conn:
            stored = {r["device_id"]: r["n"] for r in conn.execute(
                "SELECT device_id, count(*) AS n FROM sim_logs GROUP BY device_id").fetchall()}
        rows = splunk.oneshot('search index=gz_web sourcetype="gz:web" | stats dc(log_id) AS n by host', timeout=60)
        indexed = {r["host"]: int(r["n"]) for r in rows}
        short = sorted(d for d, n in stored.items() if indexed.get(d, 0) != n)
        total_s, total_i = sum(stored.values()), sum(indexed.get(d, 0) for d in stored)
        if short:
            return False, (f"ready ({why}) but {total_i} of {total_s} lines indexed; differs on "
                           + ", ".join(f"{d} ({indexed.get(d, 0)} of {stored[d]})" for d in short[:5]))
        return True, f"ready ({why}); {total_i} of {total_s} lines indexed, every device matches"

    for ok, name, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    failed = sum(1 for ok, _, _ in results if not ok)
    print("ALL PASS" if not failed else f"{failed} FAILED")
    return 0 if not failed else 1


def _json_keys(obj) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k).lower())
            keys |= _json_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            keys |= _json_keys(v)
    return keys


if __name__ == "__main__":
    sys.exit(run_all())
