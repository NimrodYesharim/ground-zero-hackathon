"""Orchestrator: one fixed graph per run, a saved event per step, the failed step named on failure.

Steps are registered by the agents' slices. With no steps registered the graph is empty and a run
starts and finishes cleanly.
"""
from __future__ import annotations

import traceback
from typing import Any, Callable, TypedDict

from langgraph.graph import END, START, StateGraph

from groundzero import runs


class RunState(TypedDict, total=False):
    run_id: int
    scenario: str
    cve_ids: list[str]
    bucket: str
    data: dict[str, Any]


Step = Callable[[RunState], RunState | None]
STEPS: list[tuple[str, Step]] = []


def step(name: str) -> Callable[[Step], Step]:
    def reg(fn: Step) -> Step:
        STEPS.append((name, fn))
        return fn
    return reg


def _wrap(name: str, fn: Step) -> Callable[[RunState], RunState]:
    def node(state: RunState) -> RunState:
        runs.event(state["run_id"], "orchestrator", "node", {"step": name, "status": "start"})
        try:
            out = fn(state) or {}
        except Exception as exc:
            raise StepFailed(name, f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=4)}") from exc
        runs.event(state["run_id"], "orchestrator", "node", {"step": name, "status": "done"})
        return out
    return node


class StepFailed(RuntimeError):
    def __init__(self, step_name: str, error: str):
        super().__init__(error)
        self.step = step_name
        self.error = error


def build(steps: list[tuple[str, Step]] | None = None):
    steps = STEPS if steps is None else steps
    g = StateGraph(RunState)
    prev = START
    for name, fn in steps:
        g.add_node(name, _wrap(name, fn))
        g.add_edge(prev, name)
        prev = name
    g.add_edge(prev, END)
    return g.compile()


def run(scenario: str, cve_ids: list[str], trigger: dict[str, Any] | None = None,
        steps: list[tuple[str, Step]] | None = None, beat_id: int | None = None) -> int:
    """Start a run, execute the graph, finish or fail the run. Returns the run id."""
    run_id = runs.start_run(scenario, cve_ids, trigger, beat_id=beat_id)
    runs.message(run_id, "orchestrator", f"run {run_id} started for {scenario}", trigger=trigger or {})
    try:
        build(steps).invoke({"run_id": run_id, "scenario": scenario, "cve_ids": cve_ids,
                             "bucket": scenario, "data": {}})
    except StepFailed as exc:
        runs.fail_run(run_id, exc.step, exc.error)
        return run_id
    except Exception as exc:
        runs.fail_run(run_id, "orchestrator", f"{type(exc).__name__}: {exc}")
        return run_id
    runs.finish_run(run_id)
    runs.message(run_id, "orchestrator", f"run {run_id} finished")
    return run_id
