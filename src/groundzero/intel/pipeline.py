"""Phase 1, intel: unread source documents of a CVE go through the Librarian, the Gatekeeper and
the Compactor, which inserts a new card version only when something changed. Reads go through the
read-only tools. Started by the heartbeat when it sees new source documents; never calls the Scout."""
from __future__ import annotations

from typing import Any

from groundzero.intel import compactor
from groundzero.intel.librarian import extract
from groundzero.tools import client as tools


def intel_job(cve_id: str, beat_id: int | None = None, run_id: int | None = None) -> dict[str, Any]:
    entry_row = tools.call("intel_get_entry", cve_id=cve_id) or {}
    entry = dict(entry_row.get("entry") or {}, cve_id=cve_id)
    bucket = entry_row.get("scenario") or "live"
    docs = tools.call("intel_get_sources", cve_id=cve_id) or []
    read = {"supported": 0, "unsupported": 0, "pending": 0, "docs": 0}
    for d in docs:
        if d.get("read_at"):
            continue
        full = tools.call("intel_get_passage", doc_id=d["doc_id"])
        doc = dict(d, text=full["text"])
        c = extract.read_doc(doc, entry, bucket, run_id=run_id)
        read["docs"] += 1
        for k in ("supported", "unsupported", "pending"):
            read[k] += c[k]
    # the newest document per address is the one the card rests on
    newest: dict[str, int] = {}
    for d in docs:
        newest[d["url"] or str(d["doc_id"])] = max(newest.get(d["url"] or str(d["doc_id"]), 0), d["doc_id"])
    current = set(newest.values())
    claims = [c for c in (tools.call("evidence_get_claims", cve_id=cve_id, agent="librarian") or [])
              if (c.get("subject") or {}).get("doc_id") in current]
    card = compactor.build(cve_id, entry, claims, sorted(current), bucket=bucket, beat_id=beat_id)
    return {"read": read, "card": card, "bucket": bucket}
