"""A Sigma rule from the card's indicators, and its SPL text through pySigma (pinned). Stored as a draft.

Field names in the rule are the stored log's column names, so the SPL runs on index gz_web as is.
"""
from __future__ import annotations

import hashlib
from typing import Any

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection

from groundzero import db


def rule_yaml(cve_id: str, iocs: dict[str, Any]) -> str | None:
    sel: dict[str, Any] = {}
    if iocs.get("user_agent_contains"):
        sel["sel_ua"] = {"user_agent|contains": list(iocs["user_agent_contains"])}
    pats = iocs.get("upload_filename_regex") or []
    pats = pats if isinstance(pats, list) else [pats]
    if pats:
        sel["sel_file"] = {"upload_filename|re": [f"^(?:{p.strip('^$')})$" for p in pats]}
    if iocs.get("ips"):
        sel["sel_ip"] = {"src_ip": list(iocs["ips"])}
    if not sel:
        return None
    rid = hashlib.sha256(f"{cve_id}:{sorted(sel)}".encode()).hexdigest()
    rule = {"title": f"Indicators of {cve_id}", "id": f"{rid[:8]}-{rid[8:12]}-{rid[12:16]}-{rid[16:20]}-{rid[20:32]}",
            "status": "experimental", "description": f"Web log lines that carry the published indicators of {cve_id}",
            "logsource": {"category": "webserver"}, "detection": dict(sel, condition=" or ".join(sorted(sel))),
            "level": "high", "tags": [f"cve.{cve_id.lower()}"]}
    return yaml.safe_dump(rule, sort_keys=False)


def to_spl(rule: str) -> str:
    q = SplunkBackend().convert(SigmaCollection.from_yaml(rule))
    return "index=gz_web sourcetype=\"gz:web\" " + q[0]


def draft(cve_id: str, iocs: dict[str, Any]) -> dict[str, Any] | None:
    """Store (or find) the draft rule for these indicators. The same indicators give the same row."""
    y = rule_yaml(cve_id, iocs)
    if not y:
        return None
    spl = to_spl(y)
    body = f"# sigma\n{y}\n# spl\n{spl}\n"
    with db.connect() as conn:
        row = conn.execute("SELECT rule_id FROM rules WHERE format = 'sigma' AND body = %s", (body,)).fetchone()
        if not row:
            row = conn.execute("INSERT INTO rules (format, body, approved, cve_id) VALUES ('sigma', %s, NULL, %s) RETURNING rule_id",
                               (body, cve_id)).fetchone()
    return {"rule_id": row["rule_id"], "sigma": y, "spl": spl}
