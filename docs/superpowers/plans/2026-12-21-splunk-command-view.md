# Splunk "Ground Zero command" view: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax
> for tracking.

**Goal:** A new Splunk view, `gz_command`, drawn by our own HTML, CSS and JS. It is the main frame of the
40-second video.

**Architecture:** A Simple XML view with one `<html>` panel loads `gz_command.js` and `gz_command.css`
from the app's `appserver/static`, the same way `gz_tiles` does. The JS runs SplunkJS `SearchManager`
searches over `index=gz_runs` every 5 s. It keeps the previous result in memory and redraws only what
changed. New or changed items get a CSS animation class.

**Tech stack:**
- Splunk 10.2 Simple XML;
- SplunkJS (`splunkjs/mvc`, `searchmanager`) and jQuery, as already used in `gz_tiles.js`;
- plain CSS;
- pytest for the static checks.

**Spec:** `docs/superpowers/specs/2026-12-21-splunk-command-view-design.md`

## Global constraints

- **Time box:** 15:55 to 16:30. If the view is not stable at 16:30, record the video on `gz_overview`.
- **No names:**
  - no scenario name, CVE id or product name in `gz_command.*`;
  - the scenario names are the folders of `data/recordings` other than `live`.
- **Text, never HTML:** row text goes into the page with `.text()` or `document.createTextNode`, never
  with `.html()` or `innerHTML` built from row values. Fixed SVG icons and markup with no row data are
  fine.
- **No answer key:** no field named `expected`, `story` or `golden` is read.
- **Grade colours:** `confirmed #E5484D`, `likely #F5A623`, `unknown #8B8D98`, `mitigated #3E8EF7`,
  `not_affected #30A46C`.
- **Worst grade:** the rank is confirmed 5, likely 4, unknown 3, mitigated 2, not_affected 1.
- **Latest run:** take the newest row per key with `| sort 0 - sent_at | dedup event_key`, then the
  latest run per CVE with `| eventstats max(run_id) AS lr by cve_id | where isnull(run_id) OR run_id=lr`.
- **Pipeline order:** scout, librarian, gatekeeper, compactor, profiler, correlator, hunter, scorer.
  Other agent values (`planted`, `orchestrator`) are not drawn.
- **Links:**
  - `/app/groundzero/gz_vulnerability?form.cve=<id>`;
  - `/app/groundzero/gz_device?form.device=<id>`;
  - `/app/groundzero/gz_tiles`;
  - `/app/groundzero/gz_overview`.

## Review focus

1. **Splunk down or a search fails:** that panel shows "Search failed: <panel>", and the other panels
   keep updating. This is covered by Task 2, step 3, and the browser check in Task 3.
2. **Empty index after a clean start:** every panel shows a quiet empty state ("Waiting for the first
   …") with no JS error. This is covered by Task 3's browser check, with the console read.
3. **A row text containing `<script>`:** it shows as text. This is covered by Task 1's test, which bans
   `.html(`, `innerHTML` and `.append('<'` on variables.
4. **A refresh with no change:** nothing animates again. The diff is keyed on `event_key`, or on `device`
   and `grade`. This is covered by Task 3's browser check, by watching two refresh cycles.
5. **A long name or reason:** text is cut with an ellipsis and never breaks the 1080 px screen. This is
   covered by the CSS (`text-overflow`) and Task 3's screenshot.

---

### Task 1: The view file and the static guard test

**Files:**
- Create: `deploy/splunk/groundzero/default/data/ui/views/gz_command.xml`
- Create: `deploy/splunk/groundzero/appserver/static/gz_command.js` (stub: `require([...], function(){})`)
- Create: `deploy/splunk/groundzero/appserver/static/gz_command.css` (empty)
- Test: `tests/test_splunk_command_view.py`

**Interfaces:**
- Produces:
  - the DOM root `<div id="gz-command">` inside the html panel;
  - the view name `gz_command`, label "Ground Zero command", `hideEdit="true"`,
    `script="gz_command.js" stylesheet="gz_command.css"`. Use `hideTitle="true"` and
    `hideFilters="true"` too, so our header owns the top.

- [ ] **Step 1: Write the failing tests**

```python
ROOT = Path(__file__).parents[1]
APP = ROOT / "deploy/splunk/groundzero"

def test_view_loads_our_script_and_style():
    xml = (APP / "default/data/ui/views/gz_command.xml").read_text()
    assert 'script="gz_command.js"' in xml and 'stylesheet="gz_command.css"' in xml
    assert 'id="gz-command"' in xml

def test_command_view_names_no_scenario_or_cve():
    names = [p.name.lower() for p in (ROOT / "data/recordings").iterdir() if p.is_dir() and p.name != "live"]
    for f in ("gz_command.js", "gz_command.css"):
        src = (APP / "appserver/static" / f).read_text().lower()
        assert not re.search(r"cve-\d", src)
        assert not any(n in src for n in names)

def test_command_view_inserts_row_text_as_text():
    js = (APP / "appserver/static/gz_command.js").read_text()
    assert ".html(" not in js and "innerHTML" not in js
    assert not re.search(r"expected|story|golden", js)
```

- [ ] **Step 2: Run the tests and check that they fail**

Run: `pytest tests/test_splunk_command_view.py -v`

Expected: FAIL (file not found).

- [ ] **Step 3: Create the three files.** The XML follows `gz_tiles.xml`. The stub JS and CSS are empty.

- [ ] **Step 4: Run the tests and check that they pass**

Run: `pytest tests/test_splunk_command_view.py -v`

Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add tests/test_splunk_command_view.py deploy/splunk/groundzero/default/data/ui/views/gz_command.xml deploy/splunk/groundzero/appserver/static/gz_command.*
git commit -m "Splunk command view: view file, static guard test"
```

### Task 2: Data layer and the drawing (`gz_command.js`, `gz_command.css`)

**Files:**
- Modify: `deploy/splunk/groundzero/appserver/static/gz_command.js`
- Modify: `deploy/splunk/groundzero/appserver/static/gz_command.css`

**Interfaces:**
- Consumes: `#gz-command` from Task 1.
- Produces, inside the JS module:
  - `search(key, spl)`: one `SearchManager` per key, rerun every 5 s with `sm.startSearch()` on a
    `setInterval`. It stores rows as objects in `data[key]`, then calls `render(key)`. On
    `search:error` or `search:fail` it sets `failed[key] = true`.
  - `prev[key]`: the last rendered state, for the diff.

**Searches.** Each search starts `search index=gz_runs sourcetype="<type>"`, then applies the latest-run
filter from Global constraints.

| key | sourcetype | ends with |
|---|---|---|
| `cases` | `gz:case` | `\| table cve_id device hostname device_type grade exposed internet_facing decided_by reason` |
| `hits` | `gz:hit` | `\| table _time cve_id device hostname outcome indicator src_ip` |
| `rules` | `gz:rule` | `\| table cve_id state` |
| `intel` | `gz:intel kind="entry" deep_look="true"` | `\| sort 0 - _time \| dedup cve_id \| head 6 \| table _time cve_id name product why card_action` |
| `agents` | `gz:agent` | `\| sort 0 - _time \| dedup agent \| table agent state` |
| `llm` | `gz:llm` | `\| stats sum(live_price_usd) AS live sum(cost_usd) AS paid` |

The `llm` and `intel` searches skip the latest-run filter: `llm` only dedups on `event_key`, and `intel`
applies the `dedup cve_id` shown above.

**Sections.** Each is one render function. Its container has a fixed height, so the page fits 1920 × 1080.

| Function | Draws | Animation |
|---|---|---|
| `renderHeader()` | "GROUND ZERO" wordmark, pulsing live dot, last refresh time, links to Tiles and Overview | the live dot pulses |
| `renderKpis()` | six numbers: exposed (dc device where `exposed=true`); internet-facing exposed; unknown (dc device, worst grade unknown); rule coverage `covered/exposed CVEs` (`state=enabled`); attacks `hits (n ok)`; cost `$live` with "paid $paid" under it | a number counts up over 600 ms when it changes; `.gz-bump` flash |
| `renderPipeline()` | 8 nodes with arrows, state classes `idle`, `working`, `done`, `rejected` (missing means idle) | `working` glows (box-shadow keyframes); the arrow into a working node moves |
| `renderIntel()` | cards: CVE (link), name, product, `why` chip, `card_action` | a card new by `cve_id` gets `.gz-enter` (slide in from the left, 400 ms) |
| `renderFleet()` | one 18 px square per device, by worst grade, sorted by grade rank then hostname; tooltip `hostname · grade` (`title` attribute); click opens the device view; legend with counts | a square whose grade changed gets `.gz-pulse` |
| `renderAlerts()` | the 10 newest of: cases with `exposed=true` and hits. Each row shows time, grade or "hit: success / attempt" chip, hostname (link), CVE (link), reason or indicator | a new row (by `cve_id + device + kind`) gets `.gz-enter`; `hit: success` gets `.gz-flash-red` |
| `renderVulns()` | one row per CVE with exposed or unknown devices, sorted by confirmed then likely: CVE link, product, stacked bar (confirmed, likely, unknown widths by count), rule chip (none, draft, enabled), hits count | bars grow with a width transition |

**Look.** The dashboard background is `#0B0F17` and panels are `#121826` with a 1 px `#1F2937` border and
12 px radius. Text is `#E5E7EB`, muted text `#9CA3AF`, and numbers are 56 px, weight 700, tabular. The
CSS hides Splunk's own panel chrome around the html panel.

- [ ] **Step 1: Write the searches and the render functions.** Use the tables above. Each render returns
  early with an empty-state line ("Waiting for the first …") when its data is `[]`.
- [ ] **Step 2: Write the CSS.** Use the look and animation classes above.
- [ ] **Step 3: Handle a failed search.** When `failed[key]` is set, that section shows
  "Search failed: <key>" and the others still render.
- [ ] **Step 4: Run the static guard**

Run: `pytest tests/test_splunk_command_view.py -v`

Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add deploy/splunk/groundzero/appserver/static/gz_command.*
git commit -m "Splunk command view: live sections, dark theme, animations"
```

### Task 3: Load it in Splunk and check it in the browser

**Files:**
- Modify, only if needed: `deploy/splunk/groundzero/appserver/static/gz_command.*`

- [ ] **Step 1: Make Splunk serve the new files without a restart.** The app folder is mounted, so call
  the `/en-US/_bump` page and `debug/refresh` through the existing `splunk.setup` client, or restart the
  container if that fails. Never print the password.
- [ ] **Step 2: Check it in the browser.** Open `http://127.0.0.1:<splunk web port>/app/groundzero/gz_command`
  in Chrome. Take a screenshot and read the console for errors. Wait two refresh cycles: nothing
  re-animates when nothing changed.
- [ ] **Step 3: Check that it updates.** Publish a feed entry with the demo command. A card slides in,
  the agents glow, squares change colour and alerts appear. Record a GIF (`gz_command_live.gif`).
- [ ] **Step 4: Run both checks.** Run the health check and the full `pytest`. Both must stay green.
- [ ] **Step 5: Commit, push, and update `STATUS.md`.** Add one line: "Splunk command view gz_command:
  video main screen".
