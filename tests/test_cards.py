import json
import uuid

import psycopg
import pytest


def test_card_versions_insert_only(conn):
    cve = f"CVE-TEST-{uuid.uuid4().hex[:6]}"
    card = {"fixed": ["8.2.35"], "affected": [{"from": "5.4.0"}], "iocs": {"ips": ["1.2.3.4"]}}
    ins = "INSERT INTO intel_cards (cve_id, version, card) VALUES (%s, 0, %s) RETURNING version, changed_fields"
    from groundzero import db
    conn.execute(f"LISTEN intel_card")
    r1 = conn.execute(ins, (cve, db.jsonb(card))).fetchone()
    r2 = conn.execute(ins, (cve, db.jsonb({"iocs": {"ips": ["1.2.3.4"]}, "affected": [{"from": "5.4.0"}],
                                            "fixed": [" 8.2.35 "]}))).fetchone()   # same card, other order and spacing
    r3 = conn.execute(ins, (cve, db.jsonb(dict(card, fixed=["8.2.35", "8.3.36"])))).fetchone()
    assert r1["version"] == 1 and r2 is None and r3["version"] == 2
    assert r3["changed_fields"] == ["fixed"]
    notes = [n for n in conn.notifies(timeout=1, stop_after=5) if cve in n.payload]
    assert len(notes) == 2
    with pytest.raises(psycopg.Error):
        conn.execute("UPDATE intel_cards SET card = '{}' WHERE cve_id = %s", (cve,))
    with pytest.raises(psycopg.Error):
        conn.execute("DELETE FROM intel_cards WHERE cve_id = %s", (cve,))
    cur = conn.execute("SELECT version FROM intel_cards_current WHERE cve_id = %s", (cve,)).fetchone()
    assert cur["version"] == 2


def _librarian_claims(cve, facts):
    """Supported Librarian claims as the Gatekeeper accepts them: each value quoted in its passage."""
    from groundzero.evidence import gatekeeper, ledger
    ids = []
    for field, value, source, quote, scope in facts:
        pid = ledger.store_proof("source_passage", {"t": uuid.uuid4().hex}, quote, cve_id=cve)
        subj = {"cve_id": cve, "field": field, "source": source, "doc_id": 0}
        if scope:
            subj["scope"] = scope
        cid, v = gatekeeper.submit(agent="librarian", subject=subj, statement=f"{cve} {field}", value=value,
                                   proof_ids=[pid], claim_key=f"t:{cve}:{field}:{source}:{json.dumps(value)}")
        assert v == "supported"
        ids.append(cid)
    return ids


def _claims(conn, cve):
    return [dict(r) for r in conn.execute("SELECT * FROM claims WHERE subject->>'cve_id' = %s AND agent = 'librarian'",
                                          (cve,)).fetchall()]


def _totals(conn, cve):
    q = lambda sql: conn.execute(sql, (cve,)).fetchone()["n"]  # noqa: E731
    return (q("SELECT count(*) AS n FROM intel_cards WHERE cve_id = %s"),
            q("SELECT count(*) AS n FROM claims WHERE subject->>'cve_id' = %s"),
            q("SELECT count(*) AS n FROM hallucinations h JOIN claims c USING (claim_id) WHERE c.subject->>'cve_id' = %s"),
            q("SELECT count(*) AS n FROM agent_decisions WHERE subject->>'cve_id' = %s"))


def test_compactor_rerun_and_conflict_classes(conn, monkeypatch):
    from groundzero import config
    from groundzero.intel import compactor
    monkeypatch.setattr(config, "OFFLINE", True)  # Jev pending: the rule path decides, the same way each time
    cve = f"CVE-TEST-{uuid.uuid4().hex[:6]}"
    _librarian_claims(cve, [
        ("fixed", {"version": "2.3.6"}, "vendor", "Fixed in 2.2.5, 2.3.6 and 2.4.1.", None),
        ("fixed", {"version": "2.3.5"}, "writeup", "the 2.3 branch was fixed in 2.3.5", None),
        ("fixed", {"version": "2.2.5"}, "vendor", "Fixed in 2.2.5, 2.3.6 and 2.4.1.", None),
        ("fixed", {"packager": "a distribution"}, "distro", "a distribution backports fixes", "distribution builds"),
        ("affected", {"from": "2.0.0", "to_including": "2.4.0"}, "vendor", "versions 2.0.0 through 2.4.0", None),
    ])
    first = compactor.build(cve, {"cve_id": cve}, _claims(conn, cve), [1, 2])
    assert first and first["version"] == 1
    before = _totals(conn, cve)
    again = compactor.build(cve, {"cve_id": cve}, _claims(conn, cve), [1, 2])
    assert again is None and _totals(conn, cve) == before        # same inputs: no new card, claim or decision
    card = conn.execute("SELECT * FROM intel_cards_current WHERE cve_id = %s", (cve,)).fetchone()
    kinds = sorted(c["kind"] for c in card["conflicts"])
    assert kinds == ["different_scope", "real_conflict"]
    assert "2.3.6" in card["card"]["fixed"] and "2.3.5" not in card["card"]["fixed"]   # source order settles it
    assert all(c["claim_ids"] for c in card["conflicts"])                             # each cites its claims


def test_emptied_group_published_with_gap(conn, monkeypatch):
    from groundzero import config
    from groundzero.intel import compactor
    monkeypatch.setattr(config, "OFFLINE", True)
    cve = f"CVE-TEST-{uuid.uuid4().hex[:6]}"
    _librarian_claims(cve, [("affected", {"from": "1.0", "to_including": "1.9"}, "nvd", "from 1.0 up to 1.9", None)])
    row = compactor.build(cve, {"cve_id": cve}, _claims(conn, cve), [1])
    assert row and row["version"] == 1
    card = conn.execute("SELECT * FROM intel_cards_current WHERE cve_id = %s", (cve,)).fetchone()
    assert "fixed" in card["gaps"]
    d = conn.execute("SELECT * FROM agent_decisions WHERE kind = 'D5' AND subject->>'cve_id' = %s", (cve,)).fetchone()
    assert d and d["decided_by"] == "rule"
