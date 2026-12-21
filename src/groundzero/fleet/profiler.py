"""Profiler: D1 triage, D6 which device facts the card's preconditions need, and device facts as proofs.

Everything is read through the read-only tools, by code (A25): no model reads the fleet. The name
match of D1 and D6 runs once, on the distinct software names. No product, CVE or scenario is named
here; what to look for comes from the card and the feed entry.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from groundzero import llm, questions, versions
from groundzero.evidence import decisions, gatekeeper, ledger
from groundzero.tools import client as tools

STOP = {"and", "or", "the", "se", "server", "software", "edition", "for", "of", "inc", "group", "project",
        "foundation", "corporation", "corp", "ltd", "llc", "builds", "build", "version", "versions"}
ON = {"on", "1", "true", "yes", "enabled", "enable"}
OFF = {"off", "0", "false", "no", "disabled", "disable", "none"}


def tokens(s: Any) -> set[str]:
    return {t for t in re.findall(r"[a-z][a-z0-9]+|[0-9]+[a-z]+[a-z0-9]*", str(s or "").lower()) if t not in STOP}


def _name_tokens(s: Any) -> set[str]:
    return {t for t in tokens(s) if not t.isdigit()}


# ---------------------------------------------------------------------------------------------
# D1 and D6: the name match, once, on the distinct software names
def product_names(card: dict[str, Any] | None, entry: dict[str, Any]) -> list[str]:
    names = [entry.get("product")] if entry.get("product") else []
    for p in (card or {}).get("products", []):
        if p.get("product"):
            names.append(p["product"])
    for r in (card or {}).get("affected", []):
        if r.get("product"):
            names.append(r["product"])
    return [n for n in dict.fromkeys(names) if _name_tokens(n)]


def match_names(wanted: list[str], fleet_names: list[dict[str, Any]], vendor: str | None = None) -> list[str]:
    """Software names in the fleet that are the wanted product: one name's words contain the other's.
    A one-word name that is only part of the other also needs the vendor to agree."""
    hits = []
    vt = _name_tokens(vendor)
    for f in fleet_names:
        ft = _name_tokens(f["product"])
        if not ft:
            continue
        for w in wanted:
            wt = _name_tokens(w)
            partial = wt != ft and (len(wt) == 1 or len(ft) == 1)
            if partial and vt and not (vt & (_name_tokens(f.get("vendor")) | ft)):
                continue
            if wt and (ft <= wt or wt <= ft):
                hits.append(f["product"])
                break
    return sorted(set(hits))


@dataclass
class Triage:
    relevant: bool
    reason: str
    names: list[str] = field(default_factory=list)
    decided_by: str = "rule"


_NAMES: dict[str, object] = {"at": 0.0, "names": None}


def fleet_names(max_age: float = 30.0) -> list[dict[str, Any]]:
    """The fleet's distinct software names, read through the tools at most once per beat."""
    import time
    if _NAMES["names"] is None or time.time() - float(_NAMES["at"]) > max_age:
        _NAMES["names"], _NAMES["at"] = tools.call("fleet_software_names") or [], time.time()
    return list(_NAMES["names"])  # type: ignore[arg-type]


def triage(entry: dict[str, Any], card: dict[str, Any] | None = None, beat_id: int | None = None,
           bucket: str = "live") -> Triage:
    """D1: does this CVE concern this fleet? Rule first; a vendor-only match goes to Jev."""
    cve_id = entry["cve_id"]
    fleet = fleet_names()
    wanted = product_names(card, entry)
    names = match_names(wanted, fleet, entry.get("vendor"))
    key = f"D1:{cve_id}:{'|'.join(sorted(wanted))}:{len(fleet)}:{'|'.join(names)}"
    subject = {"cve_id": cve_id, "products": wanted}
    if names:
        n = sum(f["devices"] for f in fleet if f["product"] in names)
        t = Triage(True, f"the fleet runs {', '.join(names)} on {n} device(s), matching {', '.join(wanted)}", names)
    elif not wanted:
        t = Triage(False, "the entry names no product to match against the fleet")
    else:
        vend = _name_tokens(entry.get("vendor"))
        cands = [f["product"] for f in fleet if vend and _name_tokens(f["vendor"]) & vend]
        t = Triage(False, f"no software in the fleet matches {', '.join(wanted)}")
        if cands:
            state, qs = questions.triage(entry.get("vendor") or "", ", ".join(wanted), cands[:20])
            r = llm.judge(state, qs, bucket=bucket, agent="profiler", prompt_version=questions.VERSION)
            p = llm.noul((r.content or {}).get("in_fleet")) if r.ok else None
            if r.ok and llm.decide_noul(p) == "yes":
                cid, gv, pids = gatekeeper.check_decision(
                    agent="profiler", subject={"cve_id": subject.get("cve_id"), "field": "fleet_match"},
                    statement=f"{', '.join(cands[:3])} in the fleet is the product {', '.join(wanted)} the entry names",
                    value=cands[0], model=r.model, call_id=r.call_id, bucket=bucket, key=f"D1:{key}",
                    evidence=[("source_passage", {"feed_entry": subject.get("cve_id"), "vendor": entry.get("vendor"),
                                                  "product": entry.get("product")},
                               f"feed entry {subject.get('cve_id')}: vendor {entry.get('vendor')}, product {entry.get('product')}"),
                              ("device_fact", {"fleet_software_vendor": entry.get("vendor"), "products": cands[:20]},
                               f"fleet software from vendor {entry.get('vendor')}: {', '.join(cands[:20])}")])
                if gv == gatekeeper.SUPPORTED:
                    t = Triage(True, f"model: software from the same vendor is the product ({p:.2f}); Gatekeeper "
                                     f"supported claim {cid}", cands, "jev")
                else:
                    t = Triage(False, f"model said the same-vendor software is the product ({p:.2f}), but the "
                                      f"Gatekeeper found it {gv}; rule path: record only", [], "rule")
            elif r.ok:
                t = Triage(False, f"no software matches {', '.join(wanted)}; model: same-vendor software is not it "
                                  f"({p if p is not None else 'unsettled'})", [], "jev")
    decisions.record(agent="profiler", kind="D1", subject=subject, beat_id=beat_id,
                     question="Does this CVE concern this fleet?", decided_by=t.decided_by,
                     answer=t.relevant, action="run" if t.relevant else "record only", reason=t.reason, key=key)
    return t


# ---------------------------------------------------------------------------------------------
# Device facts
def _setting(dev: dict[str, Any], key: str) -> tuple[str, str] | None:
    """A setting's value and where it was read: the config list first, then command outputs."""
    k = key.strip().lower()
    for c in dev.get("config", []):
        if (c.get("key") or "").strip().lower() == k:
            return str(c.get("value")), f"config {c['key']} = {c.get('value')}"
    for o in dev.get("command_outputs", []):
        for line in (o.get("output") or "").splitlines():
            m = re.match(rf"\s*{re.escape(key)}\s*(=>|=|:)\s*([^\s=>]+)", line, re.I)
            if m:
                return m.group(2), line.strip()
    return None


def _cpu(dev: dict[str, Any]) -> tuple[list[str], str | None]:
    flags = [f.lower() for f in (dev.get("cpu_flags") or [])]
    src = f"cpu_flags: {' '.join(flags)}" if flags else None
    for o in dev.get("command_outputs", []):
        m = re.search(r"Flags:\s*(.+)", o.get("output") or "")
        if m:
            more = m.group(1).split()
            flags = sorted(set(flags) | {f.lower() for f in more})
            src = f"{o['command']}: Flags: {m.group(1).strip()}"
    return flags, src


def _blob(dev: dict[str, Any]) -> list[tuple[str, str]]:
    """Every place a mitigation could show: config lines, process command lines, runtime flags."""
    out = [(f"{s.get('product')} runtime flags: {' '.join(s['details']['jvm_flags'])}", " ".join(s["details"]["jvm_flags"]))
           for s in dev.get("software", []) if (s.get("details") or {}).get("jvm_flags")]
    out += [(f"config {c['key']} = {c.get('value')}", f"{c['key']} {c.get('value')}") for c in dev.get("config", [])]
    out += [(f"process {p.get('cmdline')}", p.get("cmdline") or "") for p in dev.get("processes", [])]
    return out


# a mitigation that shows as a term on the device: a runtime flag or a rule name (setting names are compared by value)
MITIGATION_TERM = re.compile(r"(-XX:[-+]?\w+(?:=\w+)?|\b[A-Z][A-Z0-9]*_[A-Z0-9_]{3,}\b)")
ACTIVE = re.compile(r"\b(block|deny|drop|reject|enabled?|on|true|active)\b", re.I)


@dataclass
class Facts:
    device_id: str
    present: bool
    product: str | None = None
    version: str | None = None          # upstream number
    build: str | None = None            # the package's own version string
    packager: str | None = None         # whose build, when a distribution's
    hidden: bool = False
    bundled_in: str | None = None
    deployment: str | None = None
    app: str | None = None
    exposure: str | None = None
    settings: dict[str, str | None] = field(default_factory=dict)
    mitigations: dict[str, bool] = field(default_factory=dict)
    cpu_arch: str | None = None
    cpu_flags: list[str] | None = None
    proofs: dict[str, int] = field(default_factory=dict)  # fact name -> proof id
    collect: list[str] = field(default_factory=list)


def _proof(dev_id: str, fact: str, excerpt: str) -> int:
    return ledger.store_proof("device_fact", {"device": dev_id, "fact": fact, "excerpt": excerpt[:300]},
                              excerpt, device_id=dev_id)


def setting_keys(card: dict[str, Any]) -> list[str]:
    keys = []
    for p in card.get("preconditions", []):
        if p.get("kind") in ("setting", "config", "runtime_flag", "module") and p.get("key"):
            keys.append(p["key"])
    for m in card.get("mitigations", []):
        if m.get("key") and re.match(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$|^[a-z]+_[a-z_]+$", m["key"]):
            keys.append(m["key"])
    return list(dict.fromkeys(keys))


def mitigation_terms(card: dict[str, Any]) -> dict[str, str]:
    """Mitigations that show as a term on the device (a flag, a WAF rule name): term -> mitigation text."""
    out = {}
    for m in card.get("mitigations", []):
        for t in MITIGATION_TERM.findall(" ".join(str(m.get(k) or "") for k in ("key", "text"))):
            out[t] = m.get("text") or m.get("key")
    return out


def profile(dev: dict[str, Any], names: list[str], card: dict[str, Any], keys: list[str],
            terms: dict[str, str]) -> Facts:
    did = dev["device_id"]
    sw = [s for s in dev.get("software", []) if s.get("product") in names]
    f = Facts(did, bool(sw), exposure=dev.get("exposure"), cpu_arch=dev.get("cpu_arch"))
    if not sw:
        listed = ", ".join(sorted({s.get("product") or "" for s in dev.get("software", [])})) or "no software listed"
        f.proofs["software"] = _proof(did, "software", f"installed software: {listed}")
        return f
    s = sw[0]
    det = s.get("details") or {}
    f.product, f.bundled_in = s["product"], s.get("bundled_in") or None
    f.hidden = bool(det.get("version_hidden")) or not s.get("version")
    f.version = None if f.hidden else str(s.get("version"))
    f.deployment, f.app = det.get("sapi"), det.get("app")
    f.build = det.get("package_version") or det.get("vendor_build") or None
    f.proofs["product"] = _proof(did, "product", f"{s['product']} {s.get('version') or '(version hidden)'}"
                                 + (f", package {f.build}" if f.build else "")
                                 + (f", bundled in {f.bundled_in}" if f.bundled_in else ""))
    if f.deployment or f.app:
        f.proofs["deployment"] = _proof(did, "deployment", f"{s['product']} runs as {f.deployment or 'unknown'}"
                                        + (f" for {f.app}" if f.app else ""))
    f.proofs["exposure"] = _proof(did, "exposure", f"exposure {dev.get('exposure')}, internet_facing "
                                  f"{str(dev.get('internet_facing')).lower()}")
    os_words = tokens(dev.get("os"))
    for sc in card.get("scoped", []):
        pk = sc.get("value", {}).get("packager") or sc.get("scope")
        if f.build and f.version and f.build != f.version and os_words & tokens(pk):
            f.packager = sorted(os_words & tokens(pk))[0]
            f.proofs["build"] = _proof(did, "build", f"{dev.get('os')}: package {f.build}")
    # a build whose package string names the device's own distribution is that distribution's build,
    # even when the card says nothing about it (then a backport cannot be ruled out)
    if f.packager is None and f.build and f.version and f.build != f.version:
        own = sorted(w for w in os_words & tokens(f.build) if w.isalpha() and len(w) > 2 and w != "linux")
        if own:
            f.packager = own[0]
            f.proofs["build"] = _proof(did, "build", f"{dev.get('os')}: package {f.build}")
    for k in keys:
        got = _setting(dev, k)
        f.settings[k] = got[0] if got else None
        if got:
            f.proofs[f"setting:{k}"] = _proof(did, f"setting:{k}", got[1])
    blob = _blob(dev)
    for t, text in terms.items():
        hit = next((src for src, b in blob if t.lower() in b.lower()
                    and (t.startswith("-") or ACTIVE.search(b.lower().split(t.lower(), 1)[-1]))), None)
        f.mitigations[t] = bool(hit)
        if hit:
            f.proofs[f"mitigation:{t}"] = _proof(did, f"mitigation:{t}", hit)
    if any(p.get("kind") == "hardware" for p in card.get("preconditions", [])):
        flags, src = _cpu(dev)
        f.cpu_flags = flags or None
        if src:
            f.proofs["cpu"] = _proof(did, "cpu", f"cpu_arch {dev.get('cpu_arch')}; {src}")
        else:
            f.proofs["cpu"] = _proof(did, "cpu", f"cpu_arch {dev.get('cpu_arch')}; CPU flags not collected")
    return f


def collection_requests(card: dict[str, Any], keys: list[str], facts: list[Facts]) -> dict[str, str]:
    """D6: each precondition the fleet's collected facts cannot test becomes a collection request."""
    out = {}
    for p in card.get("preconditions", []):
        k = p.get("key")
        if p.get("kind") == "hardware":
            continue
        if k in keys and any(f.settings.get(k) is not None for f in facts if f.present):
            continue
        out[str(k or p.get("text"))] = (f"collect '{k or p.get('text')}' ({p.get('kind')}, needs "
                                        f"{p.get('value')}) on the devices that run the product")
    return out


def profile_fleet(cve_id: str, card: dict[str, Any], names: list[str], run_id: int | None = None,
                  beat_id: int | None = None) -> tuple[list[Facts], dict[str, str]]:
    devices = tools.call("fleet_get_devices") or []
    keys, terms = setting_keys(card), mitigation_terms(card)
    facts = [profile(d, names, card, keys, terms) for d in devices]
    requests = collection_requests(card, keys, facts)
    for k, why in requests.items():
        decisions.record(agent="profiler", kind="D6", subject={"cve_id": cve_id, "precondition": k},
                         question="Which device fact tests this precondition?", decided_by="rule",
                         answer=None, action="collection request", reason=why, run_id=run_id, beat_id=beat_id,
                         key=f"D6:{cve_id}:{k}:{run_id}")
    return facts, requests
