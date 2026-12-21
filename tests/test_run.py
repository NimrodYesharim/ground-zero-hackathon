"""Slice 3: grades per variant, the hardware rule, re-run safety, the planted claim, one run at a time,
a failed step named, triage of unrelated entries, and autonomy off. All on the test database."""
import json
import uuid

import pytest

from groundzero import config, db, orchestrator, runs
from groundzero.correlation import correlator
from groundzero.fleet.profiler import Facts

CARD = {
    "affected": [{"from": "2.0.0", "to_excluding": "2.4.0"}],
    "fixed": ["2.4.0"],
    "preconditions": [{"kind": "setting", "key": "feature.upload", "value": "On", "applies_to": "all"}],
    "mitigations": [{"kind": "setting", "key": "feature.upload", "value": "Off", "text": "Set feature.upload = Off."}],
    "deployment": [{"mode": "module", "risk": "highest risk: no preconditions are needed"},
                   {"mode": "daemon", "risk": "high risk when sessions are used"}],
    "scoped": [],
}


def _facts(did, version="2.2.0", upload="On", deployment="daemon", **kw):
    f = Facts(did, True, product="Widget", version=version, deployment=deployment, exposure="user_networks",
              settings={"feature.upload": upload}, **kw)
    f.proofs = {"product": 1, "deployment": 2, "setting:feature.upload": 3}
    return f


def test_same_version_different_blocking_setting_different_grades():
    open_ = correlator.rules(CARD, _facts("A", upload="On"))
    shut = correlator.rules(CARD, _facts("B", upload="Off"))
    assert shut and shut.grade == "mitigated" and "feature.upload = Off" in shut.reason
    assert open_ is None or open_.grade != "mitigated"   # undecided by rules: goes to the model once per variant
    assert correlator.variant_key(correlator.fingerprint(_facts("A"))) != \
        correlator.variant_key(correlator.fingerprint(_facts("B", upload="Off")))
    assert correlator.variant_key(correlator.fingerprint(_facts("A"))) == \
        correlator.variant_key(correlator.fingerprint(_facts("C")))      # same facts, same variant


def test_rules_fixed_hidden_absent_no_precondition_mode():
    assert correlator.rules(CARD, Facts("X", False)).grade == "not_affected"
    assert correlator.rules(CARD, _facts("Y", version="2.4.1")).grade == "not_affected"
    h = correlator.rules(CARD, Facts("Z", True, product="Widget", hidden=True))
    assert h.grade == "unknown" and h.collect
    assert correlator.rules(CARD, _facts("M", deployment="module", upload="Off")).grade == "confirmed"


HW = dict(CARD, preconditions=[{"kind": "hardware", "key": "ZQ-9 (VXQ)", "value": "present", "applies_to": "all"}],
          deployment=[])


def test_hardware_rule_present_absent_not_collected():
    correlator.FLAG_VOCAB.clear()
    correlator.FLAG_VOCAB.update({"zq9vxq", "zq9", "sse42"})
    absent = correlator.rules(HW, _facts("H1", cpu_arch="x86_64", cpu_flags=["sse4_2", "zq9"]))
    assert absent.grade == "not_affected" and absent.uses == ["cpu"]           # cites the CPU fact
    none = correlator.rules(HW, _facts("H2", cpu_arch="x86_64", cpu_flags=None))
    assert none.grade == "unknown" and none.collect and "cpu" in none.uses    # collection request
    present = correlator.rules(HW, _facts("H3", cpu_arch="x86_64", cpu_flags=["zq9_vxq"]))
    assert present is None or present.grade != "not_affected"


def _finish_any_running(conn):
    conn.execute("UPDATE runs SET status = 'failed', error = 'test cleanup' WHERE status = 'running'")


def test_one_run_at_a_time_and_failed_step_named(conn):
    _finish_any_running(conn)
    rid = runs.start_run("test", ["CVE-TEST-1"])
    with pytest.raises(runs.RunBusy):
        runs.start_run("test", ["CVE-TEST-1"])
    runs.finish_run(rid)

    def boom(state):
        raise RuntimeError("forced")
    rid2 = orchestrator.run("test", ["CVE-TEST-1"], steps=[("ok", lambda s: None), ("explode", boom)])
    r = runs.get_run(rid2)
    assert r["status"] == "failed" and r["failed_step"] == "explode"


def test_rerun_keeps_old_grades_and_analyst_decision(conn, monkeypatch):
    monkeypatch.setattr(config, "OFFLINE", True)
    _finish_any_running(conn)
    cve = f"CVE-TEST-{uuid.uuid4().hex[:6]}"
    facts = [Facts("GZ-LNX-020", False), _facts("GZ-LNX-021", upload="Off")]
    for f in facts:
        f.proofs = {k: 1 for k in (f.proofs or {"software": 1})}
    r1 = runs.start_run("test", [cve])
    correlator.correlate(cve, CARD, facts, r1, "test")
    runs.finish_run(r1)
    conn.execute("UPDATE cases SET approved = true, decided_by_analyst = 'nimi', decided_at = now() "
                 "WHERE cve_id = %s", (cve,))
    r2 = runs.start_run("test", [cve])
    correlator.correlate(cve, CARD, facts, r2, "test")
    correlator.correlate(cve, CARD, facts, r2, "test")      # the same run twice: no duplicate rows
    runs.finish_run(r2)
    n = conn.execute("SELECT run_id, count(*) AS n FROM grades WHERE cve_id = %s GROUP BY 1 ORDER BY 1", (cve,)).fetchall()
    assert [(x["run_id"], x["n"]) for x in n] == [(r1, 2), (r2, 2)]   # the first run's grades are still there
    kept = conn.execute("SELECT count(*) AS n FROM cases WHERE cve_id = %s AND decided_by_analyst = 'nimi'", (cve,)).fetchone()
    assert kept["n"] == 2                                            # grades unchanged: decisions kept
    facts[1].settings = {"feature.upload": "On"}
    facts[1].deployment = "module"
    r3 = runs.start_run("test", [cve])
    correlator.correlate(cve, CARD, facts, r3, "test")
    runs.finish_run(r3)
    c = conn.execute("SELECT grade, prev_grade, decided_by_analyst FROM cases WHERE device_id = %s",
                     (facts[1].device_id,)).fetchone()
    assert c["grade"] == "confirmed" and c["prev_grade"] == "mitigated" and c["decided_by_analyst"] is None


def test_planted_claim_rejected_and_kept_apart(conn, monkeypatch):
    from groundzero.evidence import ledger, planted
    from groundzero.scoring import compute
    monkeypatch.setattr(config, "PLANTED_CLAIM", True)
    _finish_any_running(conn)
    rid = runs.start_run("test", ["CVE-TEST-P"])
    f = Facts("GZ-TEST-PLANT", False)
    f.proofs = {"software": ledger.store_proof("device_fact", {"t": uuid.uuid4().hex}, "installed software: Foo 1.0",
                                               device_id="GZ-TEST-PLANT")}
    cid, verdict = planted.plant(rid, "CVE-TEST-P", CARD, [f])
    assert verdict == "unsupported"
    h = conn.execute("SELECT planted FROM hallucinations WHERE claim_id = %s", (cid,)).fetchone()
    assert h["planted"] is True
    runs.finish_run(rid)
    out = compute.score(rid, None)
    sc = conn.execute("SELECT hallucination FROM scores WHERE run_id = %s", (rid,)).fetchone()["hallucination"]
    assert sc["planted"] == {"claims": 1, "rejected": 1} and "planted" not in sc["agents"]
    assert out["agreement"] is None


def test_unrelated_entries_turned_down_with_reason():
    from groundzero.fleet import profiler
    for p in sorted((config.DATA_DIR / "feed" / "unrelated").glob("*.json")):
        e = json.loads(p.read_text())
        t = profiler.triage(e, None, bucket="test")
        assert not t.relevant and t.reason


def test_autonomy_off_starts_nothing(conn, monkeypatch):
    from groundzero import beat
    monkeypatch.setattr(config, "AUTONOMY", False)
    out = beat.beat_once()
    assert out["started"] == []
    b = conn.execute("SELECT note, autonomy FROM beats WHERE beat_id = %s", (out["beat_id"],)).fetchone()
    assert b["autonomy"] is False and "autonomy is off" in b["note"]


HW_CARD = {"products": [{"product": "Gadget"}], "affected": [{"from": "4.0", "to_excluding": "4.9", "product": "Gadget"}],
           "fixed": ["4.9"], "deployment": [{"mode": "any", "risk": "network reach is enough"}],
           "preconditions": [{"kind": "hardware", "key": "AVX-512 (VBMI)", "value": "present"},
                             {"kind": "runtime_flag", "key": "JIT compilation", "value": "enabled"},
                             {"kind": "deployment", "key": "network access", "value": "attacker has network access"}],
           "mitigations": [{"kind": "config", "key": "-XX:-UseFeature", "value": "disabled"}],
           "scoped": [{"field": "fixed", "scope": "Red Hat builds", "value": {"version": "4.8"}}]}


def _hw(did, **kw):
    f = Facts(did, True, product="Gadget", version="4.5", exposure="user_networks", cpu_arch="x86_64",
              cpu_flags=["avx2", "avx512f", "avx512_vbmi"], mitigations={"-XX:-UseFeature": False})
    for k, v in kw.items():
        setattr(f, k, v)
    return f


def test_every_precondition_verified_gives_confirmed():
    g = correlator.rules(HW_CARD, _hw("A"))
    assert g.grade == "confirmed" and "cpu" in g.uses and "exposure" in g.uses


def test_distribution_build_without_a_stated_fix_is_at_most_likely():
    g = correlator.rules(HW_CARD, _hw("B", build="Ubuntu-1ubuntu1", packager="ubuntu"))
    assert g.grade == "likely" and g.collect and "backport" in g.reason


def test_distribution_with_its_own_stated_fix_is_compared_not_capped():
    below = correlator.rules(HW_CARD, _hw("C", build="Red_Hat-4.5-1", packager="hat"))
    assert below.grade == "confirmed"
    above = correlator.rules(HW_CARD, _hw("D", version="4.8.1", build="Red_Hat-4.8.1-1", packager="hat"))
    assert above.grade == "not_affected"


def test_unverifiable_precondition_kind_is_not_confirmed_by_this_rule():
    card = dict(HW_CARD, preconditions=HW_CARD["preconditions"] + [{"kind": "setting", "key": "x", "value": "On"}])
    g = correlator.rules(card, _hw("E"))
    assert g is None or g.grade != "confirmed"
