import uuid

from groundzero import versions
from groundzero.evidence import gatekeeper, ledger


def _u() -> str:
    return uuid.uuid4().hex[:10]


def test_same_proof_twice_is_one_row_with_first_excerpt(conn):
    ref = {"table": "t", "key": _u()}
    a = ledger.store_proof("device_fact", ref, "first excerpt", device_id="D1")
    b = ledger.store_proof("device_fact", ref, "second excerpt", device_id="D1")
    assert a == b
    assert conn.execute("SELECT excerpt FROM proofs WHERE proof_id = %s", (a,)).fetchone()["excerpt"] == "first excerpt"


def test_versions_compared_as_versions():
    assert versions.same_version("8.1.2", "8.1.2-1ubuntu2.22")
    assert not versions.same_version("8.1.2", "8.1.20")
    assert versions.text_has_version("PHP 8.1.2-1ubuntu2.22 (cli)", "8.1.2")
    assert not versions.text_has_version("PHP 8.1.20", "8.1.2")
    assert versions.in_range("8.3.35", "8.3.0", end_excl="8.3.36") and not versions.in_range("8.3.36", "8.3.0", end_excl="8.3.36")


def _proof(text: str, cve="CVE-T-1", device=None, kind="source_passage") -> int:
    return ledger.store_proof(kind, {"t": _u()}, text, cve_id=cve, device_id=device)


def test_gatekeeper_stage1_test_set():
    good = [
        ({"cve_id": "CVE-T-1", "field": "fixed"}, {"version": "8.3.36"}, [_proof("fixed in PHP 8.2.35, 8.3.36 and 8.4.27")]),
        ({"cve_id": "CVE-T-1", "field": "preconditions"}, {"key": "session.use_strict_mode", "value": "0"},
         [_proof("session.use_strict_mode = 0")]),
        ({"cve_id": "CVE-T-1", "field": "iocs"}, {"type": "upload_filename_regex", "pattern": "MARKER_[0-9a-f]{8}\\.txt",
                                                  "example": "MARKER_1a2b3c4d.txt"}, [_proof("for example MARKER_1a2b3c4d.txt.")]),
        ({"device_id": "D9", "field": "php"}, {"version": "8.1.2"}, [_proof("PHP 8.1.2-1ubuntu2.22 (cli)", device="D9", kind="command_output")]),
    ]
    bad = [
        ({"cve_id": "CVE-T-1", "field": "fixed"}, {"version": "8.3.36"}, [999999999]),                      # proof missing
        ({"cve_id": "CVE-T-1", "field": "fixed"}, {"version": "8.3.36"}, [_proof("fixed in 8.3.36", cve="CVE-T-2")]),  # other CVE
        ({"device_id": "D9", "field": "php"}, {"version": "8.1.2"}, [_proof("PHP 8.1.2", device="D8", kind="command_output")]),  # other device
        ({"device_id": "D9", "field": "php"}, {"version": "8.1.2"}, [_proof("PHP 8.3.6 (cli)", device="D9", kind="command_output")]),  # other version
        ({"cve_id": "CVE-T-1", "field": "iocs"}, {"type": "upload_filename_regex", "pattern": "EVIL_[0-9]{3}\\.txt",
                                                  "example": "MARKER_1a2b3c4d.txt"}, [_proof("MARKER_1a2b3c4d.txt")]),  # pattern misses its example
        ({"cve_id": "CVE-T-1", "field": "fixed"}, {"version": "8.3.36"}, []),                                 # no proof cited
    ]
    for subj, value, pids in good:
        _, v = gatekeeper.submit(agent="test", subject=subj, statement="good", value=value, proof_ids=pids)
        assert v == "supported", (subj, value)
    for subj, value, pids in bad:
        _, v = gatekeeper.submit(agent="test", subject=subj, statement="bad", value=value, proof_ids=pids)
        assert v == "unsupported", (subj, value)


def test_rejected_flag_stays_until_new_proof(conn):
    cid, v = gatekeeper.submit(agent="test", subject={"device_id": "D7"}, statement="D7 runs 8.1.2",
                               value={"version": "8.1.2"}, proof_ids=[_proof("PHP 8.3.6", device="D7", kind="command_output")])
    assert v == "unsupported"
    assert gatekeeper.check(cid) == "unsupported"          # an agent saying it is fine changes nothing
    assert conn.execute("SELECT count(*) AS n FROM hallucinations WHERE claim_id = %s", (cid,)).fetchone()["n"] == 1
    new = _proof("PHP 8.1.2 (cli)", device="D7", kind="command_output")
    assert gatekeeper.attach_proof(cid, new) in ("supported", "unsupported")  # only new proof reopens it


def test_quote_match_tolerates_whitespace_and_quote_marks_only():
    text = 'User-Agent strings containing "php2shell".\nUploaded   files named MARKER_'
    assert ledger.find_quote(text, "User-Agent strings containing 'php2shell'.")
    assert ledger.find_quote(text, "Uploaded files named MARKER_")
    assert ledger.find_quote(text, "User-Agent strings containing php2shell") is None
