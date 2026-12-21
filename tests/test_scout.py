"""Scout tests. The reference of right decisions is read here only (T073), from the /eval mount."""
import ast
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from groundzero import config
from groundzero.intel.scout import fetch, live, service, state as scout_state

SRC = Path(service.__file__).resolve().parents[2]  # .../groundzero
EVAL = Path(os.environ.get("GZ_EVAL_DIR", "/eval"))


@pytest.fixture
def scout(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "OFFLINE", True)  # replay the recorded judgments; no outside call
    st = scout_state.State(tmp_path / "crawl.sqlite")
    return service.Scout(st)


def _scenarios():
    return sorted(p.parent.name for p in config.SOURCES_DIR.glob("*/manifest.json"))


def _match(item: str, url: str, files: dict[str, str]) -> bool:
    return item == url or url.endswith(item) or item == files.get(url, "") or Path(files.get(url, "")).name == item


@pytest.mark.parametrize("scenario", _scenarios())
def test_scout_decisions_against_reference(scout, scenario):
    ref = json.loads((EVAL / "scout_reference.json").read_text()).get(scenario)
    if not ref:
        pytest.fail(f"no reference for {scenario}")
    m = json.loads((config.SOURCES_DIR / scenario / "manifest.json").read_text())
    files = {d["url"]: d["file"] for d in m["docs"]}
    entry = dict(m["feed_entry"], scenario=scenario, feed="seeded")
    entry_id = scout.store_entry(entry, True, "test")
    scout.crawl(entry, entry_id, seeded=True)
    judged = {r[0]: r[1] for r in scout.state.db.execute("SELECT url, verdict FROM judged WHERE cve_id = ?",
                                                         (entry["cve_id"],)).fetchall()}
    fetched = {r[0] for r in scout.state.db.execute("SELECT url FROM fetches WHERE outcome = 'ok'").fetchall()}

    def verdict(item):
        return next((v for u, v in judged.items() if _match(item, u, files)), None)

    kept = sum(verdict(i) == "kept" for i in ref["keep"])
    down = sum(verdict(i) in ("turned down", "skipped") for i in ref["turn_down"])
    never = [i for i in ref["never_fetch"] if any(_match(i, u, files) for u in fetched)]
    assert kept == len(ref["keep"]), f"{scenario}: kept {kept} of {len(ref['keep'])} pages that must be kept"
    assert down >= len(ref["turn_down"]) - 1, f"{scenario}: turned down {down} of {len(ref['turn_down'])}"
    assert not never, f"{scenario}: {len(never)} denied address(es) were fetched"
    for u, v in judged.items():  # every turned-down page carries a reason
        if v != "kept":
            assert scout.state.judged(entry["cve_id"], u)[1]


def test_fetch_rules_order():
    pol = scout_state.State.policy()
    settings = scout_state.validate(json.loads((config.DATA_DIR / "intel" / "scout_settings.json").read_text()))
    assert not fetch.allowed(pol, settings, "ftp://www.cisa.gov/x", resolve=False).ok
    assert not fetch.allowed(pol, settings, "http://127.0.0.1/admin", resolve=False).ok
    assert not fetch.allowed(pol, settings, "http://10.1.2.3/", resolve=False).ok
    assert not fetch.allowed(pol, settings, "http://[::1]/", resolve=False).ok
    denied = next(iter(pol.get("deny", [])), None)
    if denied:
        assert not fetch.allowed(pol, settings, "https://" + denied.replace("*", "a").lstrip("/"), resolve=False).ok
    assert not fetch.allowed(pol, settings, "https://unknown-host.invalid/page", resolve=False).ok


def test_code_blocks_dropped():
    out = fetch.drop_code("Fix: upgrade.\n```\nrm -rf /\n```\nDone.")
    assert "rm -rf" not in out and "upgrade" in out and "Done." in out
    html = fetch.html_to_text("<p>Upgrade now.</p><pre>evil()</pre><p>Also <code>bad()</code> here.</p><script>x()</script>")
    assert "evil()" not in html and "bad()" not in html and "x()" not in html and "Upgrade now." in html


def test_settings_validated_and_logged(tmp_path):
    st = scout_state.State(tmp_path / "s.sqlite")
    with pytest.raises(scout_state.SettingsError):
        st.change_settings({"workers": 0}, who="test")
    with pytest.raises(scout_state.SettingsError):
        st.change_settings({"no_such_knob": 1}, who="test")
    st.change_settings({"publish_window_days": 3}, who="test")
    assert st.settings()["publish_window_days"] == 3
    log = st.settings_log()
    assert log[0]["who"] == "test" and log[0]["key"] == "publish_window_days" and log[0]["old"] != 3 and log[0]["new"] == 3


def test_publish_window_three_days(tmp_path, monkeypatch):
    st = scout_state.State(tmp_path / "w.sqlite")
    st.change_settings({"publish_window_days": 3, "feeds": {"kev": True, "nvd": False, "advisories": False}}, who="test")
    now = datetime.now(timezone.utc)
    kev = {"vulnerabilities": [
        {"cveID": f"CVE-TEST-{d}", "dateAdded": (now - timedelta(days=d)).date().isoformat(), "vendorProject": "v",
         "product": "p", "vulnerabilityName": "n", "shortDescription": ""} for d in (0, 2, 5, 10)]}
    monkeypatch.setattr(live, "_get_json", lambda fetcher, url: kev)
    got = {e["cve_id"] for e in live.read_feeds(st.settings(), st)}
    assert got == {"CVE-TEST-0", "CVE-TEST-2"}


FORBIDDEN_READS = re.compile(r"\b(FROM|JOIN)\s+(devices|device_\w+|intel_cards\w*|cases|grades|claims|agent_decisions|"
                             r"hallucinations|runs|run_events|proofs|scores)\b", re.I)


def test_scout_is_one_way():
    """The Scout reads no fleet, card, case, grade, claim or decision, and nothing calls it (A22)."""
    scout_files = sorted((SRC / "intel" / "scout").glob("*.py"))
    for f in scout_files:
        src = f.read_text()
        assert not FORBIDDEN_READS.search(src), f"{f.name} reads a table the Scout must not read"
        tree = ast.parse(src)
        mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module} | \
               {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not any(m and (m.startswith("groundzero.tools") or m.startswith("groundzero.fleet")
                              or m.startswith("groundzero.correlation") or m.startswith("groundzero.hunt"))
                       for m in mods), f"{f.name} imports a reader of the fleet or cases"
    # what the Scout writes through: no reads of claims or decisions in those paths either
    from groundzero.evidence import decisions, gatekeeper
    import inspect
    assert not FORBIDDEN_READS.search(inspect.getsource(decisions.record))
    assert not FORBIDDEN_READS.search(inspect.getsource(gatekeeper.submit_inline))
    # nothing outside the Scout imports it
    for f in SRC.rglob("*.py"):
        if "scout" in f.parts:
            continue
        assert "intel.scout" not in f.read_text(), f"{f.relative_to(SRC)} calls into the Scout"


def test_revisit_changed_page_makes_new_document(scout, tmp_path, conn):
    import uuid
    cve = f"CVE-TEST-{uuid.uuid4().hex[:8]}"
    url = f"https://example.org/{cve}"
    page = tmp_path / "page.txt"
    page.write_text(f"{cve} affects widget 1.0. Fixed in 1.1.")
    scout.web.pages[url] = {"file": page, "links": [], "source": "writeup"}
    eid = scout.store_entry({"cve_id": cve, "feed": "seeded"}, True, "test")
    scout.store_doc(cve, url, "writeup", page.read_text(), True, eid)
    import hashlib
    scout.state.add_revisit(url, cve, "writeup", hashlib.sha256(page.read_text().encode()).hexdigest(), True, 0, eid)
    scout.revisit()
    n1 = conn.execute("SELECT count(*) AS n FROM source_docs WHERE cve_id = %s", (cve,)).fetchone()["n"]
    page.write_text(f"{cve} affects widget 1.0. Fixed in 1.2.")
    scout.state.db.execute("UPDATE revisits SET next_at = 0 WHERE url = ?", (url,))
    scout.revisit()
    n2 = conn.execute("SELECT count(*) AS n FROM source_docs WHERE cve_id = %s", (cve,)).fetchone()["n"]
    assert n2 == n1 + 1  # the old version is kept, the changed one is a new document
