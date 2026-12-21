"""Static guards for the Splunk command view (gz_command): it loads our own script and style, names no
scenario or CVE, puts row text in as text and reads no answer-key field."""
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
APP = ROOT / "deploy/splunk/groundzero"
VIEW = APP / "default/data/ui/views/gz_command.xml"


def _static(attr: str) -> Path:
    """The file the view loads; renamed with a version suffix when Splunk Web must not serve a cached copy."""
    return APP / "appserver/static" / re.search(attr + r'="([^"]+)"', VIEW.read_text()).group(1)


def test_view_loads_our_script_and_style():
    xml = VIEW.read_text()
    assert _static("script").exists() and _static("stylesheet").exists()
    assert 'id="gz-command"' in xml


def test_command_view_names_no_scenario_or_cve():
    names = [p.name.lower() for p in (ROOT / "data/recordings").iterdir() if p.is_dir() and p.name != "live"]
    assert names
    for f in (_static("script"), _static("stylesheet")):
        src = f.read_text().lower()
        assert not re.search(r"cve-\d", src)
        assert not any(n in src for n in names)


def test_command_view_inserts_row_text_as_text():
    js = _static("script").read_text()
    assert ".html(" not in js and "innerHTML" not in js
    assert not re.search(r"expected|story|golden", js)


def test_command_view_queries_have_no_leading_search_word():
    # SplunkJS's SearchManager adds "search" itself; a second one becomes a literal term and matches nothing
    js = _static("script").read_text()
    assert "search: 'search " not in js
    assert not re.search(r"search\('\w+', 'search ", js)


def test_command_view_clicks_stay_on_the_page():
    js = _static("script").read_text()
    assert not re.search(r"gz_(vulnerability|device|tiles|overview|fleet|live)\b", js)
    assert "window.location" not in js and "openDrawer" in js
