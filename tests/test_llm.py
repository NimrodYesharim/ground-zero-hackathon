import json

import pytest

from groundzero import config, db, llm


@pytest.fixture
def recdir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RECORDINGS_DIR", tmp_path)
    llm.reset_degraded()
    return tmp_path


def _record(recdir, kind, payload, content, stop="end_turn"):
    h = llm._hash(kind, payload)
    p = recdir / "t" / kind / f"{h}.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"content": content, "model": "m", "stop_reason": stop,
                             "usage": {"input_tokens": 10, "output_tokens": 5}}))
    return h


def test_replayed_call_costs_nothing_and_returns_same_content(recdir, monkeypatch):
    msgs = [{"role": "user", "content": "hello"}]
    payload = {"role": "parser", "messages": msgs, "json_mode": False, "max_tokens": 2000}
    h = _record(recdir, "chat", payload, "recorded answer")
    monkeypatch.setattr(config, "OFFLINE", True)
    r = llm.chat("parser", msgs, bucket="t")
    assert r.ok and r.replayed and r.cost_usd == 0 and r.content == "recorded answer"
    with db.connect() as conn:
        row = conn.execute("SELECT replayed, cost_usd, stop_reason FROM llm_calls WHERE call_id = %s",
                           (r.call_id,)).fetchone()
    assert row["replayed"] and float(row["cost_usd"]) == 0 and row["stop_reason"] == "end_turn"
    assert r.request_hash == h


def test_offline_miss_is_pending(recdir, monkeypatch):
    monkeypatch.setattr(config, "OFFLINE", True)
    r = llm.chat("parser", [{"role": "user", "content": "never recorded"}], bucket="t")
    assert r.status == "pending" and r.stop_reason == "offline_miss"


def test_zero_budget_blocks_live_calls(recdir, monkeypatch):
    monkeypatch.setattr(config, "OFFLINE", False)
    monkeypatch.setattr(config, "DAILY_BUDGET_USD", 0.0)
    r = llm.judge({"x": 1}, {"q": {"type": "noul", "instructions": "Is x one?"}}, bucket="t")
    assert r.status == "pending" and r.stop_reason == "budget"


def test_recorded_refusal_stays_pending(recdir, monkeypatch):
    msgs = [{"role": "user", "content": "refuse me"}]
    payload = {"role": "parser", "messages": msgs, "json_mode": False, "max_tokens": 2000}
    _record(recdir, "chat", payload, None, stop="refusal")
    monkeypatch.setattr(config, "OFFLINE", True)
    r = llm.chat("parser", msgs, bucket="t")
    assert r.status == "pending" and r.stop_reason == "refusal"


def test_noul_thresholds():
    assert llm.decide_noul(0.9) == "yes" and llm.decide_noul(0.1) == "no"
    assert llm.decide_noul(0.5) == "unsettled" and llm.decide_noul(None) == "unsettled"


def test_model_service_drop_mid_run_switches_to_recordings(recdir, monkeypatch):
    """B-T078: the mode is not fixed at the start. A failed live call turns the rest of the run to recordings;
    a recorded answer still comes back, an unrecorded one is left pending, and the run says so."""
    from groundzero import runs
    monkeypatch.setattr(config, "OFFLINE", False)
    monkeypatch.setattr(config, "DAILY_BUDGET_USD", 5.0)
    qs = {"q": {"type": "noul", "instructions": "Is it?", "criteria": {"true": "yes", "false": "no"}}}
    rec_payload = {"model": llm.JEV_MODEL, "state": {"n": 2}, "questions": qs}
    _record(recdir, "judge", rec_payload, {"q": {"noul": 0.9}})

    def down(*a, **k):
        raise llm.requests.ConnectionError("connection refused")
    monkeypatch.setattr(llm.requests, "post", down)
    rid = runs.start_run("test-drop", ["CVE-2099-0201"])
    try:
        first = llm.judge({"n": 1}, qs, run_id=rid, bucket="t")           # live call fails
        assert first.status == "pending" and llm.degraded()["on"]
        second = llm.judge({"n": 2}, qs, run_id=rid, bucket="t")          # recorded: still answered
        assert second.ok and second.replayed
        third = llm.judge({"n": 3}, qs, run_id=rid, bucket="t")           # not recorded: pending, no live try
        assert third.status == "pending" and third.stop_reason == "offline_miss"
    finally:
        runs.finish_run(rid)
    run = runs.get_run(rid)
    assert run["mode"] == "offline" and "recorded answers" in run["mode_note"]
