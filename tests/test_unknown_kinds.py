"""Preconditions of an unknown kind (spec 018 FR-008, D6): every device gets a cited reason or unknown."""
from __future__ import annotations

from groundzero import llm, runs
from groundzero.correlation.correlator import Grade
from groundzero.correlation.unknown_kinds import Checker

CARD = {"preconditions": [{"kind": "other", "key": "scheduled task", "value": "a nightly job runs the parser",
                           "text": "Only exploitable when a scheduled task feeds files to the parser"}]}


def _judge(field_choice, holds):
    def judge(state, qs, **kw):
        if "field" in qs:
            return llm.Result(status="ok", stop_reason="end_turn", model="fake",
                              content={"field": {"choice": field_choice, "probabilities": {field_choice: 0.9}}})
        return llm.Result(status="ok", stop_reason="end_turn", model="fake", content={"holds": {"noul": holds}})
    return judge


def test_unknown_kind_judged_from_the_picked_fact(conn, monkeypatch):
    monkeypatch.setattr(llm, "judge", _judge("tasks", 0.1))
    rid = runs.start_run("test-unknown", ["CVE-2099-0101"])
    try:
        c = Checker(CARD, "CVE-2099-0101", rid, "test")
        proofs: dict[str, int] = {}
        g = c.check("GZ-LNX-001", Grade("confirmed", "rule", "in range"), proofs)
    finally:
        runs.finish_run(rid)
    assert g.grade == "mitigated" and "tasks" in g.reason
    assert "precondition:0" in proofs and "precondition:0" in g.uses, "the grade cites the fact it was judged from"
    d6 = conn.execute("SELECT action FROM agent_decisions WHERE run_id = %s AND kind = 'D6'", (rid,)).fetchone()
    assert d6["action"] == "read tasks"
    v = conn.execute("SELECT verdict FROM claims WHERE run_id = %s AND agent = 'correlator'", (rid,)).fetchone()
    assert v["verdict"] == "supported"


def test_unknown_kind_without_a_fact_is_unknown_with_a_request(conn, monkeypatch):
    monkeypatch.setattr(llm, "judge", _judge("cannot_be_collected", 0.9))
    rid = runs.start_run("test-unknown", ["CVE-2099-0102"])
    try:
        g = Checker(CARD, "CVE-2099-0102", rid, "test").check("GZ-LNX-001", Grade("likely", "rule", "in range"), {})
    finally:
        runs.finish_run(rid)
    assert g.grade == "unknown" and g.collect


def test_not_affected_devices_are_not_asked(conn, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no question for a device the rules cleared")
    monkeypatch.setattr(llm, "judge", boom)
    g = Checker(CARD, "CVE-2099-0103", 0, "test").check("GZ-LNX-001", Grade("not_affected", "rule", "absent"), {})
    assert g.grade == "not_affected"
