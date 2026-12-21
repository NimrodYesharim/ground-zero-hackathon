"""Librarian: reads every kept page for a CVE into claims with passage proofs.

1. Structured-record rules first (official CVE record configurations, catalog fields). Their facts
   are claims in the same form as the model's.
2. Then the parser role reads the page with the fixed card schema; every fact must quote the page.
Every fact is a claim checked by the Gatekeeper; a quote not in the page is rejected and logged
with its prompt. The intel reference is never a source and never in a prompt.
"""
from __future__ import annotations

import json
import re
from typing import Any

from groundzero import db, llm, runs
from groundzero.evidence import gatekeeper, ledger
from groundzero.intel.librarian import prompts

FIELDS = {"affected", "fixed", "eol_branches", "preconditions", "mitigations", "iocs", "deployment",
          "exploitation", "products", "backports"}

CPE_LINE = re.compile(
    r"^(?P<cpe>cpe:2\.3:[aoh]:(?P<vendor>[^:\s]+):(?P<product>[^:\s]+):[^\s]*)\s+"
    r"(?:from\s+(?P<from>[\w.\-]+)\s+\((?P<from_kind>including|excluding)\))?\s*"
    r"(?:up to\s+(?P<to>[\w.\-]+)\s+\((?P<to_kind>including|excluding)\))?", re.M)


def rule_facts(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Exact rules on structured records: CPE configuration lines of an official record."""
    facts: list[dict[str, Any]] = []
    if doc.get("kind") not in ("nvd",):
        return facts
    for m in CPE_LINE.finditer(doc["text"]):
        if not (m.group("from") or m.group("to")):
            continue
        line = doc["text"][m.start():doc["text"].find("\n", m.start()) if "\n" in doc["text"][m.start():] else len(doc["text"])].strip()
        value: dict[str, Any] = {"product": m.group("product"), "vendor": m.group("vendor")}
        if m.group("from"):
            value["from" if m.group("from_kind") == "including" else "from_excluding"] = m.group("from")
        if m.group("to"):
            value["to_excluding" if m.group("to_kind") == "excluding" else "to_including"] = m.group("to")
        facts.append({"field": "affected", "value": value, "quote": line, "rule": "cpe_range"})
        if m.group("to") and m.group("to_kind") == "excluding":
            facts.append({"field": "fixed", "value": {"version": m.group("to"), "product": m.group("product")},
                          "quote": line, "rule": "cpe_range_end"})
    return facts


def _parse(content: str | None) -> list[dict[str, Any]]:
    if not content:
        return []
    s = content.strip()
    s = re.sub(r"^```(?:json)?|```$", "", s, flags=re.M).strip()
    try:
        data = json.loads(s)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", s, re.S)
        if not m:
            return []
        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return []
    facts = data.get("facts") if isinstance(data, dict) else None
    return [f for f in (facts or []) if isinstance(f, dict) and f.get("field") in FIELDS and isinstance(f.get("value"), dict)]


def _statement(cve_id: str, f: dict[str, Any]) -> str:
    v = f["value"]
    if isinstance(f.get("statement"), str) and f["statement"].strip():
        return f"{cve_id} ({f['field']}): {f['statement'].strip()[:300]}" + (f" [scope: {f['scope']}]" if f.get("scope") else "")
    return f"{cve_id} {f['field']}: " + ", ".join(f"{k}={v[k]}" for k in sorted(v)) + (f" [scope: {f['scope']}]" if f.get("scope") else "")


def read_doc(doc: dict[str, Any], entry: dict[str, Any], bucket: str, run_id: int | None = None) -> dict[str, int]:
    """Read one source document. Returns counts of supported, unsupported and pending claims."""
    cve_id, name = doc["cve_id"], entry.get("name")
    counts = {"supported": 0, "unsupported": 0, "pending": 0, "model": "none"}
    facts = [dict(f, by="rule") for f in rule_facts(doc)]
    messages = [{"role": "system", "content": prompts.SYSTEM},
                {"role": "user", "content": prompts.user(cve_id, name, doc.get("kind") or doc["source"], doc["url"] or "", doc["text"])}]
    r = llm.chat("parser", messages, run_id=run_id, bucket=bucket, agent="librarian",
                 prompt_version=prompts.VERSION, json_mode=True, max_tokens=8000)
    counts["model"] = r.stop_reason
    if r.ok:
        facts += [dict(f, by="model") for f in _parse(r.content)]
    prompt_text = json.dumps(messages)[:20000]
    for i, f in enumerate(facts):
        quote = str(f.get("quote") or "")
        subject = {"cve_id": cve_id, "field": f["field"], "doc_id": doc["doc_id"], "source": doc.get("kind")}
        if f.get("scope"):
            subject["scope"] = f["scope"]
        pid = ledger.passage_proof(doc["doc_id"], doc["text"], quote, cve_id) if quote else None
        key = f"lib:{doc['doc_id']}:{f['by']}:{prompts.VERSION}:{i}:{json.dumps(f['value'], sort_keys=True)}"
        if pid is None:
            # the quote is not in the stored page: the fact cites no proof and stage 1 rejects it
            cid, verdict = gatekeeper.submit(
                agent="librarian", subject=dict(subject, quote_not_found=quote[:300]), statement=_statement(cve_id, f),
                value=f["value"], proof_ids=[], run_id=run_id, model=None if f["by"] == "rule" else r.model,
                call_id=None if f["by"] == "rule" else r.call_id, prompt=prompt_text, claim_key=key, bucket=bucket)
            if verdict == gatekeeper.UNSUPPORTED:
                with db.connect() as conn:
                    conn.execute("UPDATE claims SET reason = %s WHERE claim_id = %s AND reason = 'no proof cited'",
                                 ("quote not found in the stored page", cid))
                    conn.execute("UPDATE hallucinations SET missing = %s, reason = %s WHERE claim_id = %s",
                                 (f"quote not in page {doc['url']}: {quote[:400]}", "quote not found in the stored page", cid))
        else:
            cid, verdict = gatekeeper.submit(
                agent="librarian", subject=subject, statement=_statement(cve_id, f), value=f["value"], proof_ids=[pid],
                run_id=run_id, model=None if f["by"] == "rule" else r.model,
                call_id=None if f["by"] == "rule" else r.call_id, prompt=prompt_text, claim_key=key, bucket=bucket)
        counts[verdict] += 1
    with db.connect() as conn:
        conn.execute("UPDATE source_docs SET read_at = now() WHERE doc_id = %s", (doc["doc_id"],))
    if run_id:
        runs.message(run_id, "librarian", f"read {doc['url']}: {counts['supported']} supported, "
                     f"{counts['unsupported']} rejected, {counts['pending']} pending ({counts['model']})")
    return counts
