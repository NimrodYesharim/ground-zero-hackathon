"""Correlator: grades the fleet once per variant (A25), rules first, Jev only for undecided variants.

A device's fingerprint is every fact the card's preconditions test. Devices with the same
fingerprint form one variant; each variant's grade is copied to its devices as grades rows (one per
device, CVE and run, never overwritten) citing each device's own proof rows. Grades never go into
the intel card. Nothing here names a product, CVE or scenario: the card says what to test.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from groundzero import db, llm, questions, runs, versions
from groundzero.evidence import gatekeeper, ledger
from groundzero.fleet.profiler import OFF, ON, Facts, tokens

GRADES = ("confirmed", "likely", "mitigated", "unknown", "not_affected")
FLAG_VOCAB: set[str] = set()   # every CPU flag the fleet reports, normalised; filled by correlate()


@dataclass
class Grade:
    grade: str
    decided_by: str
    reason: str
    trace: list[str] = field(default_factory=list)
    uses: list[str] = field(default_factory=list)   # fact names cited
    collect: str | None = None
    claim_ids: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------------------------
def fingerprint(f: Facts) -> dict[str, Any]:
    if not f.present:
        return {"present": False}
    cpu = None if f.cpu_flags is None and "cpu" not in f.proofs else ("none" if not f.cpu_flags else " ".join(f.cpu_flags))
    return {"present": True, "product": f.product, "version": f.version, "hidden": f.hidden,
            "packager": f.packager, "build": f.build if f.packager else None, "bundled": bool(f.bundled_in),
            "deployment": f.deployment, "app": f.app, "exposure": f.exposure,
            "settings": f.settings, "mitigations": f.mitigations, "cpu_arch": f.cpu_arch if cpu else None, "cpu": cpu}


def variant_key(fp: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(fp, sort_keys=True).encode()).hexdigest()[:16]


def _base(v: str) -> str:
    return re.split(r"[+\s-]", v.strip())[0]


def _norm(v: Any) -> str:
    s = str(v or "").strip().lower()
    return "on" if s in ON else "off" if s in OFF else s


def _ranges(card: dict[str, Any], product: str | None) -> list[dict[str, Any]]:
    """Affected ranges that apply to the device's product. A bare line number ("21" to "21") is a
    vaguer statement: used only when the card has no range with a full version for that product."""
    pt = tokens(product)
    rs = [r for r in card.get("affected", []) if not r.get("product") or tokens(r.get("product")) & pt
          or not pt]
    full = [r for r in rs if "." in str(r.get("from") or "") or "." in str(r.get("to_including") or r.get("to_excluding") or "")]
    return full or rs


def _hardware(card: dict[str, Any], f: Facts) -> Grade | None:
    hw = [p for p in card.get("preconditions", []) if p.get("kind") == "hardware"]
    if not hw:
        return None
    text = " ".join(f"{p.get('key')} {p.get('value')}" for p in hw).lower()
    arch = (f.cpu_arch or "").lower()
    if ("x86" in text or "intel" in text or "amd64" in text) and arch and not re.search(r"x86|amd64|i[3-6]86", arch):
        return Grade("not_affected", "rule", f"the CPU is {f.cpu_arch}; the flaw needs an x86-64 processor",
                     ["hardware: architecture differs"], ["cpu"])
    if not f.cpu_flags:
        return Grade("unknown", "rule", "the CPU flags were not collected; the flaw needs a CPU feature",
                     ["hardware: flags not collected"], ["cpu"], collect="collect the CPU flags (lscpu)")
    flags = {re.sub(r"[^a-z0-9]", "", x) for x in f.cpu_flags}
    for p in hw:
        words = re.findall(r"[a-z0-9]+", f"{p.get('key')} {p.get('value')}".lower().replace("-", ""))
        # a word is a CPU feature when it has a digit or is part of a flag some device in the fleet reports;
        # architecture names are checked above, not as flags
        feats = [w for w in words if not re.match(r"^(x86|x8664|amd64|arm64|aarch64|i[3-6]86|64|32)$", w)
                 and len(w) > 2 and (re.search(r"[a-z]\d|\d[a-z]", w) or any(w in fl for fl in FLAG_VOCAB))]
        if not feats:
            continue
        need = "".join(feats)
        if not any(fl.startswith(need) for fl in flags):
            return Grade("not_affected", "rule", f"the CPU lacks {p.get('key')}, which the flaw needs",
                         [f"hardware: {need} absent from the CPU flags"], ["cpu"])
    return None


def _without_packager(f: Facts) -> Facts:
    from dataclasses import replace
    return replace(f, packager=None)


def _cap(rest: Grade | None, capped: Grade) -> Grade:
    """A grade that a backport could undo: confirmed becomes likely, and the reasons are kept together."""
    if rest is None:   # the judgment path decides, then the cap applies there
        capped.decided_by = "pending-cap"
        return capped
    if rest.grade in ("confirmed", "likely"):
        return Grade("likely", rest.decided_by, f"{capped.reason}; otherwise: {rest.reason}",
                     capped.trace + rest.trace, sorted(set(capped.uses + rest.uses)), collect=capped.collect,
                     claim_ids=rest.claim_ids)
    rest.collect = rest.collect or capped.collect
    return rest


def rules(card: dict[str, Any], f: Facts) -> Grade | None:
    """The rule chain. Returns a grade, or None when only a judgment can decide."""
    if not f.present:
        return Grade("not_affected", "rule", "the product is not installed", ["product absent"], ["software"])
    if f.hidden:
        return Grade("unknown", "rule", f"{f.product} runs but its version is hidden",
                     ["version hidden"], ["product"], collect=f"collect the {f.product} version")
    hw = _hardware(card, f)
    if hw and hw.grade == "not_affected":
        return hw
    v = _base(f.version or "")
    rs = _ranges(card, f.product)
    inside = [r for r in rs if versions.in_range(v, r.get("from"), r.get("to_including"), r.get("to_excluding"))]
    if rs and not inside:
        fixes = [x for x in card.get("fixed", []) if versions.parse(x).branch(2) == versions.parse(v).branch(2)]
        why = f"{f.product} {v} is at or above the fix {fixes[0]}" if fixes and not versions.parse(v) < versions.parse(fixes[0]) \
            else f"{f.product} {v} is outside every affected range"
        return Grade("not_affected", "rule", why, ["version not in an affected range"], ["product"])
    if not rs:
        return Grade("unknown", "rule", "the card gives no affected range for this product",
                     ["no affected range"], ["product"], collect="the card needs affected versions")
    fixes = [x for x in card.get("fixed", []) if versions.parse(x).branch(2) == versions.parse(v).branch(2)]
    if fixes and not versions.parse(v) < versions.parse(fixes[0]):
        return Grade("not_affected", "rule", f"{f.product} {v} is at or above the fix {fixes[0]}",
                     ["fixed release"], ["product"])
    trace = [f"{f.product} {v} in an affected range"]
    scoped_for_me = [sc for sc in card.get("scoped", []) if sc.get("field") == "fixed" and f.packager
                     and tokens(sc.get("scope") or (sc.get("value") or {}).get("packager")) & {f.packager}]
    if f.packager and not scoped_for_me:
        # the card states nothing for this distribution's builds: a backport cannot be ruled out
        capped = Grade("likely", "rule", f"{f.packager} build {f.build}: the card states no fix for this "
                       "distribution's builds, so a backport cannot be ruled out", trace + ["distribution build, "
                       "no stated fix: at most likely"], ["product", "build"],
                       collect=f"collect the {f.packager} package changelog for this CVE")
        return _cap(rules(card, _without_packager(f)), capped)
    for sc in scoped_for_me:
        val = sc.get("value") or {}
        if val.get("version"):
            if not versions.parse(v) < versions.parse(_base(val["version"])):
                return Grade("not_affected", "rule", f"{f.packager} build at or above its fix {val['version']}",
                             trace + ["packager's fixed release"], ["product", "build"])
        else:
            # a backport may have fixed it and the upstream number cannot tell: never confirmed (spec 005
            # story 2.2); the rest of the chain decides, capped at likely, and the changelog is requested
            capped = Grade("likely", "rule", f"{f.packager} build {f.build}: fixes may be backported, the upstream "
                           "number cannot tell", trace + ["backported build possible: at most likely"],
                           ["product", "build"], collect=val.get("check") or "collect the package changelog")
            rest = rules(card, _without_packager(f))
            return _cap(rest, capped)
    if hw:   # flags not collected
        return Grade(hw.grade, "rule", hw.reason, trace + hw.trace, ["product", "cpu"], collect=hw.collect)
    on = [t for t, present in f.mitigations.items() if present]
    if on:
        return Grade("mitigated", "rule", f"a mitigation from the card is in place: {', '.join(on)}",
                     trace + ["blocking mitigation present"], ["product"] + [f"mitigation:{t}" for t in on])
    if (f.exposure or "").lower() in ("isolated", "offline", "air_gapped", "airgapped"):
        return Grade("mitigated", "rule", f"the device is {f.exposure}: no network path reaches it",
                     trace + ["unreachable"], ["product", "exposure"])
    for d in card.get("deployment", []):
        mode, risk = d.get("mode") or "", (d.get("risk") or "").lower()
        dt = tokens(re.sub(r"\(.*?\)", "", f.deployment or ""))   # the mode, without the server in brackets
        if dt and dt <= tokens(mode) and "no precondition" in risk:
            return Grade("confirmed", "rule", f"{f.product} {v} runs as {f.deployment}; the card says: {d.get('risk')}",
                         trace + ["deployment needs no preconditions"], ["product", "deployment", "exposure"])
    allv = _all_verified(card, f, trace)
    if allv:
        return allv
    pre = [p for p in card.get("preconditions", []) if p.get("kind") in ("setting", "config") and p.get("key")
           and p.get("value") not in (None, "")]
    seen = [p for p in pre if f.settings.get(p["key"]) is not None]
    negated = [p for p in seen if _norm(f.settings[p["key"]]) != _norm(p["value"])]
    if pre and len(negated) == len(pre):
        return Grade("mitigated", "rule", "every setting the exploit paths need is switched off: "
                     + ", ".join(f"{p['key']} = {f.settings[p['key']]}" for p in negated),
                     trace + ["blocking settings"], ["product"] + [f"setting:{p['key']}" for p in negated])
    return None


OFF_WORDS = {"off", "0", "false", "disabled", "no", "none"}


def _all_verified(card: dict[str, Any], f: Facts, trace: list[str]) -> Grade | None:
    """Confirmed only when every precondition on the card is verified by a device fact. Kinds this can verify:
    hardware (the CPU check passed), deployment by network reach (the device is reachable), and runtime
    flags (the device's flags were read and none turns the flag off). Any other kind: not this rule."""
    pres = card.get("preconditions") or []
    if not pres:
        return None
    why, uses = [], ["product"]
    for p in pres:
        kind = (p.get("kind") or "").lower()
        if kind == "hardware":
            if not f.cpu_flags:
                return None
            why.append(f"the CPU has {p.get('key')}")
            uses.append("cpu")
        elif kind == "deployment" and "network" in tokens(f"{p.get('key')} {p.get('value')}"):
            if (f.exposure or "").lower() in ("", "isolated", "offline", "air_gapped", "airgapped"):
                return None
            why.append(f"reachable over the network ({f.exposure})")
            uses.append("exposure")
        elif kind == "runtime_flag":
            if not f.mitigations:            # the runtime flags were not read
                return None
            s = f.settings.get(p.get("key") or "")
            if s is not None and _norm(s) in OFF_WORDS:
                return None
            why.append(f"no flag turns off {p.get('key')}")
        else:
            return None
    return Grade("confirmed", "rule", f"{f.product} {f.version}: every precondition on the card is verified: "
                 + "; ".join(why), trace + ["all preconditions verified by device facts"], sorted(set(uses)))


# ---------------------------------------------------------------------------------------------
def _judge(card: dict[str, Any], f: Facts, cve_id: str, run_id: int, bucket: str, n: int) -> Grade:
    vuln = {"deployment_risk": card.get("deployment", []), "preconditions": card.get("preconditions", []),
            "mitigations": [m.get("text") or m.get("key") for m in card.get("mitigations", [])]}
    dev = {"product": f.product, "version": f.version, "deployment": f.deployment, "application": f.app,
           "exposure": f.exposure, "settings": {k: v for k, v in f.settings.items() if v is not None},
           "mitigations_in_place": [t for t, on in f.mitigations.items() if on]}
    state, qs = questions.variant_exposure(vuln, dev)
    r = llm.judge(state, qs, run_id=run_id, bucket=bucket, agent="correlator", prompt_version=questions.VERSION)
    trace = [f"{f.product} {f.version} in an affected range", "rules undecided: judgment asked once for this variant"]
    if not r.ok:
        return Grade("unknown", "pending", f"model answer pending ({r.stop_reason}); never guessed", trace,
                     ["product"])
    blocked = llm.decide_noul(llm.noul((r.content or {}).get("blocked")))
    high = llm.decide_noul(llm.noul((r.content or {}).get("high_risk")))
    if blocked == "yes":
        g, why = "mitigated", "model: a setting on the device switches off what every exploit path needs"
    elif high == "yes":
        g, why = "likely", ("model: the device fits the card's high-risk condition, which the collected facts "
                            "cannot verify")
    else:
        g, why = "likely", f"model: vulnerable version, no blocking setting (blocked {blocked}, high risk {high})"
    uses = ["product"] + (["deployment"] if "deployment" in f.proofs else []) + \
        [k for k in f.proofs if k.startswith("setting:")]
    # the judgment rests on device facts: those facts are the claim the Gatekeeper checks
    proof_ids = [f.proofs[u] for u in uses if u in f.proofs]
    proofs = ledger.get_proofs(proof_ids)
    value = {"version": _base(f.version or "")}
    if f.deployment:
        value["deployment"] = f.deployment
    cid, verdict = gatekeeper.submit_inline(
        agent="correlator", subject={"cve_id": cve_id, "device_id": f.device_id, "variant_devices": n},
        statement=f"{f.device_id} ({n} device(s) with the same facts): {why}", value=value, proofs=proofs,
        run_id=run_id, model=r.model, call_id=r.call_id, bucket=bucket,
        claim_key=f"grade:{run_id}:{cve_id}:{f.device_id}")
    if verdict != gatekeeper.SUPPORTED:
        return Grade("unknown", "model", f"the model's grade did not pass the Gatekeeper ({verdict}); stays unknown",
                     trace, uses, claim_ids=[cid])
    return Grade(g, "model", why, trace + [f"blocked={blocked}", f"high_risk={high}"], uses, claim_ids=[cid])


def correlate(cve_id: str, card: dict[str, Any], facts: list[Facts], run_id: int, bucket: str = "live",
              requests: dict[str, str] | None = None) -> dict[str, Any]:
    with db.connect() as conn:   # a live CVE may be new to the CVE table; cases refer to it
        conn.execute("INSERT INTO cves (cve_id) VALUES (%s) ON CONFLICT (cve_id) DO NOTHING", (cve_id,))
    FLAG_VOCAB.clear()
    FLAG_VOCAB.update(re.sub(r"[^a-z0-9]", "", x) for f in facts for x in (f.cpu_flags or []) if len(x) > 3)
    variants: dict[str, list[Facts]] = {}
    fps: dict[str, dict[str, Any]] = {}
    for f in facts:
        fp = fingerprint(f)
        k = variant_key(fp)
        variants.setdefault(k, []).append(f)
        fps[k] = fp
    from groundzero.correlation.unknown_kinds import Checker
    unknown = Checker(card, cve_id, run_id, bucket)
    model_variants = 0
    counts = {g: 0 for g in GRADES}
    by_model = 0
    for k, members in sorted(variants.items(), key=lambda kv: (not kv[1][0].present, kv[0])):
        rep = members[0]
        g = rules(card, rep)
        if g is None or g.decided_by == "pending-cap":
            model_variants += 1
            j = _judge(card, _without_packager(rep), cve_id, run_id, bucket, len(members))
            g = _cap(j, g) if g is not None else j
        if g.grade == "likely" and requests and g.decided_by == "rule":
            g.collect = g.collect or "; ".join(requests.values())
        g_variant = g
        for f in members:
            g = unknown.check(f.device_id, g_variant, f.proofs) if f.present else g_variant
            pids = sorted({f.proofs[u] for u in g.uses if u in f.proofs} or set(f.proofs.values()))
            with db.connect() as conn:
                conn.execute(
                    "INSERT INTO grades (run_id, device_id, cve_id, grade, variant, decided_by, reason, rule_trace, "
                    "proof_ids, claim_ids, collect) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                    "ON CONFLICT (run_id, device_id, cve_id) DO NOTHING",
                    (run_id, f.device_id, cve_id, g.grade, k, g.decided_by, g.reason, db.jsonb(g.trace), pids,
                     g.claim_ids, g.collect))
                _case(conn, f.device_id, cve_id, g, run_id, pids)
            counts[g.grade] += 1
            by_model += g.decided_by == "model"
        g = g_variant
        if rep.present:
            runs.event(run_id, "correlator", "grade", {"cve_id": cve_id, "variant": k, "devices": [m.device_id for m in members],
                                                       "grade": g.grade, "decided_by": g.decided_by, "reason": g.reason})
    with db.connect() as conn:
        conn.execute("UPDATE runs SET device_count = %s, variant_count = %s, model_variants = %s WHERE run_id = %s",
                     (len(facts), len(variants), model_variants, run_id))
    share = by_model / max(1, len(facts))
    runs.message(run_id, "correlator", f"graded {len(facts)} devices in {len(variants)} variants; "
                 f"{model_variants} variant(s) went to the model; {share:.0%} of devices model-decided; "
                 + ", ".join(f"{g} {n}" for g, n in counts.items() if n))
    return {"counts": counts, "variants": len(variants), "model_variants": model_variants, "model_share": share}


def _case(conn, device_id: str, cve_id: str, g: Grade, run_id: int, pids: list[int]) -> None:
    """The current case per device and CVE. An analyst decision stays while the grade is unchanged."""
    conn.execute(
        "INSERT INTO cases (device_id, cve_id, grade, run_id, decided_by, claim_ids, rule_trace, evidence) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (device_id, cve_id) DO UPDATE SET "
        "prev_grade = CASE WHEN cases.grade IS DISTINCT FROM EXCLUDED.grade THEN cases.grade ELSE cases.prev_grade END, "
        "approved = CASE WHEN cases.grade IS DISTINCT FROM EXCLUDED.grade THEN NULL ELSE cases.approved END, "
        "decided_by_analyst = CASE WHEN cases.grade IS DISTINCT FROM EXCLUDED.grade THEN NULL ELSE cases.decided_by_analyst END, "
        "decided_at = CASE WHEN cases.grade IS DISTINCT FROM EXCLUDED.grade THEN NULL ELSE cases.decided_at END, "
        "grade = EXCLUDED.grade, run_id = EXCLUDED.run_id, decided_by = EXCLUDED.decided_by, "
        "claim_ids = EXCLUDED.claim_ids, rule_trace = EXCLUDED.rule_trace, evidence = EXCLUDED.evidence",
        (device_id, cve_id, g.grade, run_id, "model" if g.decided_by == "model" else "rule", g.claim_ids,
         db.jsonb(g.trace), db.jsonb({"reason": g.reason, "proof_ids": pids, "collect": g.collect})))
