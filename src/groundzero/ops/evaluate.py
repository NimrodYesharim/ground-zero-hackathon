"""Evaluation (004 FR-005, A12): compares each finished current card with the golden record.

The golden record is read here only, from the read-only /eval mount. It is never a source and never
goes into a prompt. Output is counts per group, so no golden value is echoed into logs.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from groundzero import db, versions

EVAL_DIR = Path(os.environ.get("GZ_EVAL_DIR", "/eval"))


def _n(s) -> str:
    return re.sub(r"\s+", "", str(s or "")).lower()


def _words(s) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9][a-z0-9._+-]{2,}", str(s).lower())} - STOP


STOP = {"the", "and", "for", "with", "that", "this", "from", "are", "not", "must", "when", "any", "all", "has", "its"}


def _vals(x) -> list[str]:
    if isinstance(x, dict):
        return [str(v) for v in x.values()]
    if isinstance(x, list):
        return [str(v) for v in x]
    return [str(x)] if x not in (None, "") else []


def compare(gold: dict, card: dict) -> dict[str, list[bool]]:
    """Shape-tolerant: a golden field may be a list, a map per line or free text."""
    out: dict[str, list[bool]] = {"versions": [], "preconditions": [], "indicators": []}
    scoped = [x for x in card.get("scoped", [])]
    fixed = [str(v) for v in card.get("fixed", [])] + [str((x.get("value") or {}).get("version")) for x in scoped
                                                       if x.get("field") == "fixed" and (x.get("value") or {}).get("version")]
    for g in _vals(gold.get("fixed")):
        for v in versions.versions_in(g)[:1] or []:
            out["versions"].append(any(versions.same_version(str(v), f) for f in fixed))
    eol = {_n(b) for b in card.get("eol_branches", [])}
    for b in gold.get("eol_no_upstream_fix", []):
        out["versions"].append(_n(b) in eol)
    bounds = {_n(r.get(k)) for r in card.get("affected", []) for k in ("from", "to_including", "to_excluding") if r.get(k)}
    a = gold.get("affected")
    if isinstance(a, dict) and ("from" in a or "to_including" in a or "to_excluding" in a):
        for k in ("from", "to_including", "to_excluding"):
            if a.get(k):
                out["versions"].append(_n(a[k]) in bounds)
    else:
        for g in _vals(a):
            vs = versions.versions_in(g)
            if vs:
                out["versions"].append(all(_n(str(v)) in bounds for v in vs))
    pre_text = " ".join(f"{p.get('key')} {p.get('value')} {p.get('text', '')}" for p in card.get("preconditions", []))
    pre = {_n(p.get("key")): _n(p.get("value")) for p in card.get("preconditions", [])}
    for key in [k for k in gold if k.startswith("preconditions")]:
        g = gold[key]
        if not isinstance(g, dict):
            g = {x: None for x in g}
        for k, v in g.items():
            if _n(k) in pre:
                out["preconditions"].append(v is None or pre[_n(k)] == _n(v))
            else:  # free text: most of its distinctive words are on the card
                w = _words(v)
                out["preconditions"].append(bool(w) and len(w & _words(pre_text)) >= max(1, len(w) // 2))
    gi, ci = gold.get("iocs") or {}, card.get("iocs") or {}
    for k, v in gi.items():
        for x in (v if isinstance(v, list) else [v]):
            out["indicators"].append(_n(x) in {_n(y) for y in ci.get(k, [])})
    return out


def main() -> int:
    gold = json.loads((EVAL_DIR / "golden_record.json").read_text())
    with db.connect(reader=True) as conn:
        cards = {r["cve_id"]: r for r in conn.execute("SELECT cve_id, version, card FROM intel_cards_current").fetchall()}
    total, ok, worst = 0, 0, 100.0
    for g in gold:
        card = next((cards[c] for c in g.get("cve_ids", []) if c in cards), None)
        if not card:
            continue
        res = compare(g, card["card"])
        parts = []
        for grp, hits in res.items():
            if hits:
                parts.append(f"{grp} {sum(hits)}/{len(hits)}")
                total += len(hits)
                ok += sum(hits)
        pct = 100.0 * sum(sum(h) for h in res.values()) / max(1, sum(len(h) for h in res.values()))
        worst = min(worst, pct)
        print(f"{card['cve_id']} v{card['version']}: " + ", ".join(parts) + f" -> {pct:.0f}%")
    if not total:
        print("no finished card matches the golden record yet")
        return 1
    print(f"agreement {100.0 * ok / total:.0f}% overall ({ok}/{total}); lowest card {worst:.0f}%")
    return 0 if worst >= 90 else 2


if __name__ == "__main__":
    sys.exit(main())
