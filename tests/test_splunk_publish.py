"""Sender and detection test (specs 015, 016): no answer-key field, safe to resend, rule matched in code."""
import json

from groundzero import db
from groundzero.ops.smoke import KEY_FIELDS
from groundzero.splunk import publish, setup


def _keys(x):
    if isinstance(x, dict):
        return set(x) | set().union(*(_keys(v) for v in x.values())) if x else set()
    if isinstance(x, list):
        return set().union(*(_keys(v) for v in x)) if x else set()
    return set()


def test_rows_carry_no_answer_key_field_and_have_stable_revs():
    with db.connect(reader=True) as conn:
        a = publish.build_rows(conn)
        b = publish.build_rows(conn)
    for st, key, _, fields in a:
        assert not (_keys(publish._plain(fields)) & KEY_FIELDS), (st, key)
        assert "url" not in fields or st in ("gz:decision", "gz:source")
        assert "poc" not in str(fields.get("url") or "").lower()
    revs = lambda rows: {k: publish._rev({x: y for x, y in publish._plain(f).items() if y not in (None, "")})
                         for st, k, _, f in rows if st not in ("gz:agent", "gz:next")}
    assert revs(a) == revs(b)
    assert len({k for _, k, _, _ in a}) == len(a), "every row has its own event_key"


def test_send_skips_rows_splunk_already_holds(monkeypatch):
    sent = []
    monkeypatch.setattr(publish.requests, "post", lambda *a, **k: sent.append(k["data"]) or type("R", (), {"raise_for_status": lambda s: None})())
    rows = [("gz:case", "case:1:X:CVE-1", 0.0, {"grade": "likely", "run_id": 1})]
    have: dict[str, str] = {}
    assert publish.send(rows, have) == 1
    assert publish.send(rows, have) == 0
    rows2 = [("gz:case", "case:1:X:CVE-1", 0.0, {"grade": "confirmed", "run_id": 1})]
    assert publish.send(rows2, have) == 1, "a changed row is a new row with the same key and a new rev"
    assert json.loads(sent[0])["event"]["event_key"] == json.loads(sent[1])["event"]["event_key"]


def test_rule_matches_in_code_like_the_sigma_detection():
    rule = {"detection": {"sel_ua": {"user_agent|contains": ["badtool"]},
                          "sel_file": {"upload_filename|re": ["^(?:MARK_[0-9a-f]{4}\\.txt)$"]},
                          "sel_ip": {"src_ip": ["203.0.113.9"]}, "condition": "sel_file or sel_ip or sel_ua"}}
    assert setup.matches(rule, {"user_agent": "Mozilla BadTool/1"})
    assert setup.matches(rule, {"upload_filename": "MARK_ab12.txt"})
    assert not setup.matches(rule, {"upload_filename": "xMARK_ab12.txt.php"})
    assert setup.matches(rule, {"src_ip": "203.0.113.9"})
    assert not setup.matches(rule, {"src_ip": "203.0.113.90", "user_agent": "curl/8"})


def test_model_name_is_the_real_model_behind_the_alias():
    import yaml
    from pathlib import Path
    conf = yaml.safe_load((Path(__file__).parents[1] / "deploy/litellm.yaml").read_text())
    real = {m["model_name"]: m["litellm_params"]["model"] for m in conf["model_list"]}
    for alias, model in real.items():
        assert publish.model_name(alias) == model.removeprefix("openrouter/")
    assert publish.model_name("jev-1.16.0") == "jev-1.16.0"
    assert publish.model_name(None) is None
