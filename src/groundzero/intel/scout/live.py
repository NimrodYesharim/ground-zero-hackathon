"""Live feeds for the Scout: CISA KEV (with the publish-window backfill) and recent NVD records.

Feed addresses come from data/intel/feeds.json. NVD records are rendered to text in the same
form as a seeded record, so the Librarian's structured-record rule reads both the same way.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from groundzero.intel.scout import fetch

FEEDS_FILE = Path(os.environ.get("GZ_FEEDS_FILE", "/app/data/intel/feeds.json"))


def record_page(cve_id: str) -> str:
    """The official record page of a CVE, from feeds.json (no host in code)."""
    return _feeds()["nvd"]["record_page"].format(cve_id=cve_id)


def record_page_cve(url: str) -> str | None:
    """The CVE whose official record page this URL is, else None."""
    import re
    pat = re.escape(_feeds()["nvd"]["record_page"]).replace(re.escape("{cve_id}"), r"(CVE-\d{4}-\d{4,7})")
    m = re.match("^" + pat + "$", url, re.I)
    return m.group(1).upper() if m else None


def _feeds() -> dict[str, Any]:
    return json.loads(FEEDS_FILE.read_text())


def _get_json(fetcher: fetch.LiveFetcher, url: str) -> Any | None:
    status, body, _ = fetcher.get(url)
    if status != 200 or not body:
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return None


# records the recent-records pass already read: the record page needs no second call (NVD rate-limits keyless use)
_RECORDS: dict[str, dict[str, Any]] = {}


def nvd_record(fetcher: fetch.LiveFetcher, cve_id: str) -> dict[str, Any] | None:
    if cve_id in _RECORDS:
        return _RECORDS[cve_id]
    base = _feeds()["nvd"]["url"]
    data = _get_json(fetcher, f"{base}?cveId={cve_id}")
    vulns = (data or {}).get("vulnerabilities") or []
    if vulns:
        _RECORDS[cve_id] = vulns[0]["cve"]
    return vulns[0]["cve"] if vulns else None


def render_nvd(cve: dict[str, Any]) -> tuple[str, list[str], dict[str, Any]]:
    """Text in the seeded record's form, the reference links, and the facts for D11."""
    cve_id = cve["id"]
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cvss = None
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        for m in (cve.get("metrics") or {}).get(key, []):
            cvss = cvss or m.get("cvssData", {}).get("baseScore")
    cwes = [d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])]
    lines = [f"{cve_id} Detail", f"Published: {cve.get('published', '')[:10]}", f"Description: {desc}"]
    if cvss is not None:
        lines.append(f"CVSS base score: {cvss}")
    if cwes:
        lines.append("Weakness: " + ", ".join(sorted(set(cwes))))
    lines += ["", "Known affected software configurations"]
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                s = m.get("criteria", "")
                if m.get("versionStartIncluding"):
                    s += f"  from {m['versionStartIncluding']} (including)"
                if m.get("versionStartExcluding"):
                    s += f"  from {m['versionStartExcluding']} (excluding)"
                if m.get("versionEndExcluding"):
                    s += f" up to {m['versionEndExcluding']} (excluding)"
                if m.get("versionEndIncluding"):
                    s += f" up to {m['versionEndIncluding']} (including)"
                lines.append(s)
    refs = [r["url"] for r in cve.get("references", []) if r.get("url")]
    facts = {"cvss": cvss, "description": desc, "status": cve.get("vulnStatus", "")}
    return "\n".join(lines), refs, facts


def read_feeds(settings: dict[str, Any], state) -> list[dict[str, Any]]:
    """New live entries within the publish window. Each entry's start pages are its NVD record's
    references; the NVD record itself is served to the crawl as its first page."""
    fetcher = fetch.LiveFetcher(settings)
    feeds = _feeds()
    window = datetime.now(timezone.utc) - timedelta(days=int(settings["publish_window_days"]))
    entries: list[dict[str, Any]] = []
    kev_ids: set[str] = set()
    if settings.get("feeds", {}).get("kev"):
        data = _get_json(fetcher, feeds["kev"]["url"])
        state.log_fetch(feeds["kev"]["url"], None, "ok" if data else "failed", "KEV feed")
        for v in (data or {}).get("vulnerabilities", []):
            try:
                added = datetime.fromisoformat(v["dateAdded"]).replace(tzinfo=timezone.utc)
            except (KeyError, ValueError):
                continue
            if added < window:
                continue
            kev_ids.add(v["cveID"])
            entries.append({"cve_id": v["cveID"], "feed": "kev", "name": v.get("vulnerabilityName"),
                            "vendor": v.get("vendorProject"), "product": v.get("product"),
                            "date_added": v.get("dateAdded"), "in_kev": True,
                            "description": v.get("shortDescription", ""),
                            "start": [record_page(v['cveID'])]})
    if settings.get("feeds", {}).get("nvd") and int(settings.get("nvd_recent_max", 0)) > 0:
        base = feeds["nvd"]["url"]
        start = max(window, datetime.now(timezone.utc) - timedelta(days=7))  # NVD allows short windows only
        want = int(settings["nvd_recent_max"])
        q = (f"{base}?pubStartDate={start.strftime('%Y-%m-%dT%H:%M:%S.000')}"
             f"&pubEndDate={datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000')}")
        # NVD lists the oldest first: ask for the count, then read the newest records
        head = _get_json(fetcher, f"{q}&resultsPerPage=1")
        total = int((head or {}).get("totalResults") or 0)
        url = f"{q}&resultsPerPage={want}&startIndex={max(0, total - want)}"
        data = _get_json(fetcher, url) if head else None
        state.log_fetch(url, None, "ok" if data else "failed", "NVD recent records")
        items = list((data or {}).get("vulnerabilities", []))
        # records NVD changed recently (new scores, status, references): a changed record is a new entry, its card is
        # updated; the newest first, as many as nvd_modified_max
        mod_max = int(settings.get("nvd_modified_max", 0))
        if mod_max > 0:
            now = datetime.now(timezone.utc)
            mq = (f"{base}?lastModStartDate={(now - timedelta(hours=int(settings.get('nvd_modified_hours', 24)))).strftime('%Y-%m-%dT%H:%M:%S.000')}"
                  f"&lastModEndDate={now.strftime('%Y-%m-%dT%H:%M:%S.000')}")
            mhead = _get_json(fetcher, f"{mq}&resultsPerPage=1")
            mtotal = int((mhead or {}).get("totalResults") or 0)
            murl = f"{mq}&resultsPerPage={mod_max}&startIndex={max(0, mtotal - mod_max)}"
            mdata = _get_json(fetcher, murl) if mhead else None
            state.log_fetch(murl, None, "ok" if mdata else "failed", "NVD recently changed records")
            have = {i["cve"]["id"] for i in items}
            items += [i for i in (mdata or {}).get("vulnerabilities", []) if i["cve"]["id"] not in have]
        for item in items:
            cve = item["cve"]
            _RECORDS[cve["id"]] = cve
            if cve["id"] in kev_ids:
                continue
            _, _, facts = render_nvd(cve)
            entries.append({"cve_id": cve["id"], "feed": "nvd", "name": None, "vendor": None, "product": None,
                            "in_kev": False, "cvss": facts["cvss"], "description": facts["description"],
                            "status": facts["status"], "start": [record_page(cve['id'])]})
    return entries
