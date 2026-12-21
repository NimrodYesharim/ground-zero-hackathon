"""Hunt: log search, Sigma draft, Hunter outcomes, follow-up cap, contradiction re-check (slice 4)."""
from __future__ import annotations

import time

from groundzero import config, llm, runs
from groundzero.hunt import hunter, search, sigma

IOCS = {"user_agent_contains": ["php2shell"], "upload_filename_regex": ["MARKER_[0-9a-f]{8}\\.txt"],
        "ips": ["206.188.197.105"]}


def _expected(conn) -> set[int]:
    rows = conn.execute("SELECT log_id FROM sim_logs WHERE user_agent ILIKE '%php2shell%' OR "
                        "upload_filename ~ '^(?:MARKER_[0-9a-f]{8}\\.txt)$' OR host(src_ip) = '206.188.197.105'").fetchall()
    return {r["log_id"] for r in rows}


def test_bad_indicators_are_skipped_and_named(conn):
    r = search.search({"user_agent_contains": ["php2shell"], "upload_filename_regex": ["(unclosed"], "ips": ["not-an-ip"]},
                      backend="stored")
    kinds = {s["kind"] for s in r["skipped"]}
    assert kinds == {"upload_filename_regex", "ip"}
    assert r["hits"], "the good indicator still searches"


def test_patterns_are_anchored_to_the_whole_name(conn):
    assert search.search({"upload_filename_regex": ["MARKER_"]}, backend="stored")["hits"] == []
    assert search.search({"upload_filename_regex": ["MARKER_[0-9a-f]{8}\\.txt"]}, backend="stored")["hits"]


def test_every_indicator_line_found_and_no_clean_line(conn):
    t = time.time()
    r = search.search(IOCS, backend="stored")
    assert {h["log_id"] for h in r["hits"]} == _expected(conn)
    assert time.time() - t < 10


def test_sigma_draft_is_stable(conn):
    a = sigma.draft("CVE-2099-0001", IOCS)
    b = sigma.draft("CVE-2099-0001", IOCS)
    assert a["rule_id"] == b["rule_id"] and a["spl"] == b["spl"]
    assert "index=gz_web" in a["spl"] and "php2shell" in a["spl"]


def _fake_judge(answers):
    def judge(state, qs, **kw):
        key = next(iter(qs))
        return llm.Result(status="ok", stop_reason="end_turn", content={key: answers[key]}, model="fake")
    return judge


def test_hunter_outcomes_are_claims_that_cite_their_lines(conn, monkeypatch):
    monkeypatch.setattr(config, "SPLUNK_ON", False)
    monkeypatch.setattr(llm, "judge", _fake_judge({"outcome": {"choice": "successful", "probabilities": {"successful": 0.9}},
                                                   "worth": {"noul": 0.9}}))
    rid = runs.start_run("test-hunt", ["CVE-2099-0002"])
    try:
        out = hunter.hunt(rid, "CVE-2099-0002", {"iocs": IOCS}, [], "test")
    finally:
        runs.finish_run(rid)
    assert out["hits"] == len(_expected(conn))
    rows = conn.execute("SELECT h.device_id, h.outcome, p.kind, p.ref FROM hunt_hits h JOIN proofs p USING (proof_id) "
                        "WHERE h.run_id = %s", (rid,)).fetchall()
    assert rows and all(r["kind"] == "log_hit" and r["ref"]["log_id"] for r in rows)
    refused = {r["device_id"]: r["outcome"] for r in rows if r["device_id"] == "GZ-FW-003"}
    assert refused.get("GZ-FW-003") == "attempt", "a refused request is an attempt, whatever the model says"
    claims = conn.execute("SELECT claim_id, proof_ids, verdict FROM claims WHERE run_id = %s AND agent = 'hunter'",
                          (rid,)).fetchall()
    assert claims and all(c["proof_ids"] and c["verdict"] == "supported" for c in claims)


def test_follow_up_cap_and_one_recheck(conn, monkeypatch):
    monkeypatch.setattr(config, "SPLUNK_ON", False)
    monkeypatch.setattr(llm, "judge", _fake_judge({"worth": {"noul": 0.95}}))
    rid = runs.start_run("test-hunt", ["CVE-2099-0003"])
    hits = [{"src_ip": ip, "log_id": i, "device_id": "GZ-LNX-001", "ts": "2026-10-24T03:17:00+00:00", "method": "GET",
             "path": "/", "status": 200, "user_agent": "x", "upload_filename": None}
            for i, ip in enumerate(["8.8.8.1", "8.8.8.2", "8.8.8.3", "8.8.8.4", "10.0.0.9"], start=1)]
    try:
        done = hunter._follow_ups(rid, "CVE-2099-0003", hits, {"ips": []}, "test")
    finally:
        runs.finish_run(rid)
    assert len(done) == 3
    acts = conn.execute("SELECT subject->>'indicator' AS ind, action FROM agent_decisions WHERE run_id = %s AND kind = 'D9' "
                        "ORDER BY decision_id", (rid,)).fetchall()
    assert [a["action"] for a in acts].count("refused") == 1
    assert {a["ind"]: a["action"] for a in acts}["10.0.0.9"] == "no search"


def test_model_decision_acts_only_when_the_gatekeeper_supports_it():
    from groundzero.evidence import gatekeeper
    ok = gatekeeper.check_decision(agent="hunter", subject={"cve_id": "CVE-2000-0001", "field": "follow_up"},
                                   statement="203.0.113.7 is specific to the attacker", value="203.0.113.7",
                                   evidence=[("log_hit", {"t": "ok"}, "GET /x from 203.0.113.7 status 200")], key="t-ok")
    bad = gatekeeper.check_decision(agent="hunter", subject={"cve_id": "CVE-2000-0001", "field": "follow_up"},
                                    statement="198.51.100.9 is specific to the attacker", value="198.51.100.9",
                                    evidence=[("log_hit", {"t": "bad"}, "GET /x from 203.0.113.7 status 200")], key="t-bad")
    assert ok[1] == gatekeeper.SUPPORTED and ok[2]
    assert bad[1] != gatekeeper.SUPPORTED
