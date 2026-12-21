"""Static guards for the custom Splunk views (gz_command and its calm redesign gz_command_calm): each loads our own
script and style, names no scenario or CVE, puts row text in as text, reads no answer-key field, never doubles the
search word, and keeps every click on the page."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
APP = ROOT / "deploy/splunk/groundzero"
VIEWS = [("gz_command", "gz-command"), ("gz_command_calm", "gz-calm")]


def _static(view: str, attr: str) -> Path:
    """The file the view loads; renamed with a version suffix when Splunk Web must not serve a cached copy."""
    xml = (APP / f"default/data/ui/views/{view}.xml").read_text()
    return APP / "appserver/static" / re.search(attr + r'="([^"]+)"', xml).group(1)


@pytest.mark.parametrize("view,root", VIEWS)
def test_view_loads_our_script_and_style(view, root):
    xml = (APP / f"default/data/ui/views/{view}.xml").read_text()
    assert _static(view, "script").exists() and _static(view, "stylesheet").exists()
    assert f'id="{root}"' in xml and f"$('#{root}')" in _static(view, "script").read_text()


@pytest.mark.parametrize("view,root", VIEWS)
def test_view_names_no_scenario_or_cve(view, root):
    names = [p.name.lower() for p in (ROOT / "data/recordings").iterdir() if p.is_dir() and p.name != "live"]
    assert names
    for f in (_static(view, "script"), _static(view, "stylesheet")):
        src = f.read_text().lower()
        assert not re.search(r"cve-\d", src)
        assert not any(n in src for n in names)


@pytest.mark.parametrize("view,root", VIEWS)
def test_view_inserts_row_text_as_text(view, root):
    js = _static(view, "script").read_text()
    assert ".html(" not in js and "innerHTML" not in js
    assert not re.search(r"expected|story|golden", js)


@pytest.mark.parametrize("view,root", VIEWS)
def test_view_queries_have_no_leading_search_word(view, root):
    # SplunkJS's SearchManager adds "search" itself; a second one becomes a literal term and matches nothing
    js = _static(view, "script").read_text()
    assert "search: 'search " not in js
    assert not re.search(r"search\('\w+', 'search ", js)


@pytest.mark.parametrize("view,root", VIEWS)
def test_view_clicks_stay_on_the_page(view, root):
    js = _static(view, "script").read_text()
    assert not re.search(r"gz_(vulnerability|device|tiles|overview|fleet|live)\b", js)
    assert "window.location" not in js and "openDrawer" in js


def test_calm_view_has_no_count_up_and_follows_the_theme():
    js = _static("gz_command_calm", "script").read_text()
    css = _static("gz_command_calm", "stylesheet").read_text()
    assert "requestAnimationFrame(step)" not in js          # numbers are final on load, no count-up
    assert 'data-theme="dark"' in css and "prefers-reduced-motion" in css
    assert "gradient" not in css and "glow" not in css


@pytest.mark.parametrize("view,root", VIEWS)
def test_side_panel_can_be_stretched(view, root):
    js, css = _static(view, "script").read_text(), _static(view, "stylesheet").read_text()
    assert "gzc-grip" in js and "ew-resize" in css


def test_calm_view_shows_hallucinations_and_statistics_at_the_bottom():
    js = _static("gz_command_calm", "script").read_text()
    assert "renderQuality" in js and "Hallucinations" in js


@pytest.mark.parametrize("view,root", VIEWS)
def test_view_shows_what_the_scout_is_doing_now(view, root):
    js = _static(view, "script").read_text()
    assert "scoutNow(" in js and "activity doing cve_id url" in js


def test_calm_view_logo_follows_the_theme():
    js = _static("gz_command_calm", "script").read_text()
    assert "gz_logo_' + (t === 'dark' ? 'dark' : 'light')" in js
    for f in ("gz_logo_dark.png", "gz_logo_light.png"):
        assert (APP / "appserver/static" / f).exists()
