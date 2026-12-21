"""The run's steps, in order. Each reads through the read-only tools and commits its work as it goes."""
from __future__ import annotations

from groundzero import runs
from groundzero.correlation import correlator
from groundzero.evidence import planted
from groundzero.fleet import profiler
from groundzero.hunt import hunter
from groundzero.orchestrator import RunState, step
from groundzero.tools import client as tools


@step("profile")
def profile(state: RunState) -> RunState:
    data = state["data"]
    for cve in state["cve_ids"]:
        row = tools.call("intel_get_card", cve_id=cve)
        if not row:
            raise RuntimeError(f"no intel card for {cve}")
        entry = (tools.call("intel_get_entry", cve_id=cve) or {}).get("entry") or {}
        card = row["card"]
        names = profiler.match_names(profiler.product_names(card, dict(entry, cve_id=cve)),
                                     profiler.fleet_names(max_age=0), entry.get("vendor"))
        facts, requests = profiler.profile_fleet(cve, card, names, run_id=state["run_id"])
        n = sum(f.present for f in facts)
        runs.message(state["run_id"], "profiler", f"read {len(facts)} devices through the tools; {n} run "
                     f"{', '.join(names) or 'no matching product'}; {len(requests)} collection request(s)")
        data[cve] = {"card": card, "card_version": row["version"], "facts": facts, "requests": requests}
    return {"data": data}


@step("correlate")
def correlate(state: RunState) -> RunState:
    for cve in state["cve_ids"]:
        d = state["data"][cve]
        d["result"] = correlator.correlate(cve, d["card"], d["facts"], state["run_id"], state["bucket"], d["requests"])
    return {"data": state["data"]}


@step("hunt")
def hunt(state: RunState) -> RunState:
    for cve in state["cve_ids"]:
        d = state["data"][cve]
        d["hunt"] = hunter.hunt(state["run_id"], cve, d["card"], d["facts"], state["bucket"])
    return {"data": state["data"]}


@step("planted")
def plant(state: RunState) -> RunState:
    for cve in state["cve_ids"]:
        d = state["data"][cve]
        planted.plant(state["run_id"], cve, d["card"], d["facts"])
    return {"data": state["data"]}
