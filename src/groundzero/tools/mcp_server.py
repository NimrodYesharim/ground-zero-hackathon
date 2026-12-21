"""gz-tools: the read-only tool server. Agents reach devices, intel, evidence and logs only here.

It connects to Postgres as the read-only role in read-only transactions, and to CyFleet over HTTP.
No tool writes anything.
"""
from __future__ import annotations

import json
import os
from typing import Any

import requests
import uvicorn
from mcp.server.mcpserver import MCPServer

from groundzero import config, db
from groundzero.hunt import search as log_search

server = MCPServer(name="gz-tools", instructions="Read-only tools over the Ground Zero fleet, intel, evidence and logs.")


def _rows(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db.connect(reader=True, retries=10) as conn:
        return [json.loads(json.dumps(dict(r), default=str)) for r in conn.execute(sql, params).fetchall()]


@server.tool()
def fleet_list_devices(type: str | None = None, vendor: str | None = None) -> list[dict[str, Any]]:
    """Device summaries from the fleet API."""
    params = {k: v for k, v in {"type": type, "vendor": vendor}.items() if v}
    r = requests.get(f"{config.CYFLEET_URL}/devices", params=params, timeout=20)
    r.raise_for_status()
    return r.json()


@server.tool()
def fleet_get_device(device_id: str) -> dict[str, Any]:
    """Full profile of one device from the fleet API."""
    r = requests.get(f"{config.CYFLEET_URL}/devices/{device_id}", timeout=20)
    if r.status_code == 404:
        raise ValueError(f"unknown device {device_id}")
    r.raise_for_status()
    return r.json()


@server.tool()
def fleet_get_devices() -> list[dict[str, Any]]:
    """Full profiles of every device in the fleet, in one call (A25: code fetches all devices)."""
    r = requests.get(f"{config.CYFLEET_URL}/devices", timeout=20)
    r.raise_for_status()
    out = []
    with requests.Session() as s:
        for d in r.json():
            x = s.get(f"{config.CYFLEET_URL}/devices/{d['device_id']}", timeout=20)
            x.raise_for_status()
            out.append(x.json())
    return out


@server.tool()
def fleet_software_names() -> list[dict[str, Any]]:
    """The distinct software names and vendors in the fleet, with how many devices run each."""
    r = requests.get(f"{config.CYFLEET_URL}/devices", timeout=20)
    r.raise_for_status()
    names: dict[tuple[str, str], int] = {}
    with requests.Session() as s:
        for d in r.json():
            x = s.get(f"{config.CYFLEET_URL}/devices/{d['device_id']}", timeout=20).json()
            for sw in x.get("software", []):
                k = (sw.get("product") or "", sw.get("vendor") or "")
                names[k] = names.get(k, 0) + 1
            k = (x.get("os") or "", x.get("vendor") or "")
            names[k] = names.get(k, 0) + 1
    return [{"product": p, "vendor": v, "devices": n} for (p, v), n in sorted(names.items())]


@server.tool()
def fleet_links() -> list[dict[str, Any]]:
    """Network links between devices."""
    r = requests.get(f"{config.CYFLEET_URL}/links", timeout=20)
    r.raise_for_status()
    return r.json()


@server.tool()
def intel_get_sources(cve_id: str) -> list[dict[str, Any]]:
    """The stored source documents for a CVE, without their text."""
    return _rows("SELECT doc_id, cve_id, source, kind, url, simulated, sha256, fetched_at, read_at, entry_id "
                 "FROM source_docs WHERE cve_id = %s ORDER BY doc_id", (cve_id,))


@server.tool()
def intel_get_passage(doc_id: int, start: int = 0, end: int | None = None) -> dict[str, Any]:
    """The exact text of a source document, or of one passage of it."""
    rows = _rows("SELECT doc_id, cve_id, source, url, text FROM source_docs WHERE doc_id = %s", (doc_id,))
    if not rows:
        raise ValueError(f"unknown document {doc_id}")
    row = rows[0]
    text = row.pop("text")
    end = len(text) if end is None else min(end, len(text))
    row.update({"start": start, "end": end, "text": text[start:end], "length": len(text)})
    return row


@server.tool()
def intel_get_card(cve_id: str) -> dict[str, Any] | None:
    """The current version of a CVE's intel card: supported fields, field claims, changed fields."""
    with db.connect(reader=True, retries=10) as conn:
        has_view = conn.execute("SELECT to_regclass('public.intel_cards_current') IS NOT NULL AS ok").fetchone()["ok"]
    if not has_view:
        return None
    rows = _rows("SELECT * FROM intel_cards_current WHERE cve_id = %s", (cve_id,))
    return rows[0] if rows else None


@server.tool()
def intel_get_cve(cve_id: str) -> dict[str, Any] | None:
    """The stored CVE record: name, vendor, product, scores, dates. Intel facts come from the card."""
    rows = _rows("SELECT cve_id, name, title, description, vendor, product, cwe, cvss, epss, kev_added, "
                 "published, refs FROM cves WHERE cve_id = %s", (cve_id,))
    return rows[0] if rows else None


@server.tool()
def intel_get_entry(cve_id: str) -> dict[str, Any] | None:
    """The newest feed entry the Scout stored for a CVE."""
    rows = _rows("SELECT entry_id, cve_id, feed, scenario, entry, deep_look, reason, first_seen FROM feed_entries "
                 "WHERE cve_id = %s ORDER BY entry_id DESC LIMIT 1", (cve_id,))
    return rows[0] if rows else None


@server.tool()
def evidence_get_claims(cve_id: str, agent: str | None = None, run_id: int | None = None) -> list[dict[str, Any]]:
    """Claims about a CVE, with verdicts, optionally for one agent or one run."""
    sql = "SELECT * FROM claims WHERE subject->>'cve_id' = %s"
    params: list[Any] = [cve_id]
    if agent:
        sql += " AND agent = %s"
        params.append(agent)
    if run_id is not None:
        sql += " AND run_id = %s"
        params.append(run_id)
    return _rows(sql + " ORDER BY claim_id", tuple(params))


@server.tool()
def evidence_get_proof(proof_id: int) -> dict[str, Any]:
    """One proof row from the evidence ledger."""
    rows = _rows("SELECT * FROM proofs WHERE proof_id = %s", (proof_id,))
    if not rows:
        raise ValueError(f"unknown proof {proof_id}")
    return rows[0]


@server.tool()
def logs_search(indicators: dict[str, Any], device_ids: list[str] | None = None,
                backend: str | None = None) -> dict[str, Any]:
    """Search web logs by indicators: user_agent_contains[], upload_filename_regex, ips[]."""
    return log_search.search(indicators, device_ids=device_ids, backend=backend)


@server.tool()
def logs_get_lines(device_id: str, log_id: int, minutes: int = 15) -> list[dict[str, Any]]:
    """A device's stored web log lines within some minutes of one line (read-only)."""
    return log_search.lines_around(device_id, int(log_id), max(1, min(int(minutes), 120)))


def main() -> None:
    db.wait_until_seeded()
    app = server.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("GZ_TOOLS_PORT", "8200")), log_level="warning")


if __name__ == "__main__":
    main()
