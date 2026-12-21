"""Static guards for the Splunk command view (gz_command): it loads our own script and style, names no
scenario or CVE, puts row text in as text and reads no answer-key field."""
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
APP = ROOT / "deploy/splunk/groundzero"


def test_view_loads_our_script_and_style():
    xml = (APP / "default/data/ui/views/gz_command.xml").read_text()
    assert 'script="gz_command.js"' in xml and 'stylesheet="gz_command.css"' in xml
    assert 'id="gz-command"' in xml


def test_command_view_names_no_scenario_or_cve():
    names = [p.name.lower() for p in (ROOT / "data/recordings").iterdir() if p.is_dir() and p.name != "live"]
    assert names
    for f in ("gz_command.js", "gz_command.css"):
        src = (APP / "appserver/static" / f).read_text().lower()
        assert not re.search(r"cve-\d", src)
        assert not any(n in src for n in names)


def test_command_view_inserts_row_text_as_text():
    js = (APP / "appserver/static/gz_command.js").read_text()
    assert ".html(" not in js and "innerHTML" not in js
    assert not re.search(r"expected|story|golden", js)
