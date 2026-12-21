"""Splunk REST access. Secrets come from the environment and are never printed or logged."""
from __future__ import annotations

import json
import os
from typing import Any

import requests
import urllib3

from groundzero import config

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ACCEPT_VARS = ["SPLUNK_START_ARGS", "SPLUNK_GENERAL_TERMS"]
SECRET_VARS = ["SPLUNK_PASSWORD", "SPLUNK_HEC_TOKEN"]


def empty_settings() -> list[str]:
    return [n for n in ACCEPT_VARS + SECRET_VARS if not os.environ.get(n, "").strip()]


def _auth() -> tuple[str, str]:
    return ("admin", os.environ.get("SPLUNK_PASSWORD", ""))


def mgmt(path: str) -> str:
    return f"https://{config.SPLUNK_HOST}:8089{path}"


def health(timeout: float = 5) -> tuple[bool, str]:
    """Ready, or the reason it is not."""
    missing = empty_settings()
    if missing:
        return False, ("settings empty in .env: " + ", ".join(missing)
                       + " (Nimi fills them after reading Splunk's terms)")
    try:
        r = requests.get(mgmt("/services/server/health/splunkd?output_mode=json"), auth=_auth(),
                         verify=config.SPLUNK_VERIFY, timeout=timeout)
    except requests.RequestException as exc:
        return False, f"not reachable on the management port ({type(exc).__name__}); still starting or not running"
    if r.status_code == 401:
        return False, "management port refused the admin login"
    if r.status_code != 200:
        return False, f"management port answered {r.status_code}"
    try:
        h = r.json()["entry"][0]["content"]["health"]
    except Exception:
        h = "unknown"
    if h == "red":
        try:
            d = requests.get(mgmt("/services/server/health/splunkd/details?output_mode=json"), auth=_auth(),
                             verify=config.SPLUNK_VERIFY, timeout=timeout).json()["entry"][0]["content"]
        except Exception:
            d = {}
        if only_resource_red(d):
            return True, "splunkd health red only on resource usage (IO wait under emulation); it accepts data"
    if h not in ("green", "yellow"):
        return False, f"splunkd health is {h}"
    return True, f"splunkd health {h}"


def only_resource_red(details: dict) -> bool:
    """True when the only top-level feature that is red is Resource Usage: Splunk is slow, not down."""
    red = [k for k, v in (details.get("features") or {}).items() if (v or {}).get("health") == "red"]
    return red == ["Resource Usage"]


def oneshot(spl: str, timeout: float = 30, count: int = 0) -> list[dict[str, Any]]:
    """Run a search over all time and return its result rows."""
    spl = spl if spl.lstrip().startswith(("search ", "|")) else "search " + spl
    r = requests.post(mgmt("/services/search/v2/jobs/export"), auth=_auth(), verify=config.SPLUNK_VERIFY,
                      timeout=timeout, data={"search": spl, "output_mode": "json", "earliest_time": "0",
                                             "latest_time": "now", "count": count})
    r.raise_for_status()
    rows = []
    for line in r.text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("result"):
            rows.append(obj["result"])
    return rows


def search_job(spl: str, timeout: float = 60) -> tuple[str, list[dict[str, Any]]]:
    """Run a search over all time as a job, so it has a search id. Returns (sid, rows)."""
    q = spl if spl.lstrip().startswith(("search ", "|")) else "search " + spl
    r = requests.post(mgmt("/services/search/jobs"), auth=_auth(), verify=config.SPLUNK_VERIFY, timeout=timeout,
                      data={"search": q, "exec_mode": "blocking", "earliest_time": "0", "latest_time": "now",
                            "output_mode": "json"})
    r.raise_for_status()
    sid = r.json()["sid"]
    res = requests.get(mgmt(f"/services/search/jobs/{sid}/results"), auth=_auth(), verify=config.SPLUNK_VERIFY,
                       timeout=timeout, params={"output_mode": "json", "count": 0})
    res.raise_for_status()
    return sid, res.json().get("results", [])
