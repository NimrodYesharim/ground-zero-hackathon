# Splunk "Ground Zero command" view: design

Dec 21, 15:55. Approved by Nimi.

## Intent

The 40-second video is shot entirely in Splunk (`docs/12-30s-recording.md`), and managers and supervisors
know and trust Splunk. The current overview (`gz_overview`, Dashboard Studio) uses Splunk's stock panels
and looks generic. A new view in the same Splunk app shows the same data, drawn by our own HTML, CSS and
JavaScript, with the motion the storyboard needs: new vulnerabilities pop in, the agents work, alerts pop
up, figures update.

## Goals, non-goals, anti-goals

- **Goal:** one 1920×1080 Splunk screen, no scrolling, that is the main frame of the video.
- **Non-goal:** new data. Everything comes from the rows already in the `gz_runs` index.
- **Non-goal:** replacing the overview, tiles, device or vulnerability views. They stay, and the new view
  links to them.
- **Anti-goal:** anything that leaves Splunk (a separate web page). It must be a Splunk view.
- **Anti-goal:** a page that breaks the demo. Nothing reads back from Splunk into the system.

## Approaches

| Option | Trade-off | Picked? |
|---|---|---|
| A. New Simple XML view with our own JS and CSS, like `gz_tiles` | Full control and animation; known to work on our Splunk 10.2; new code | **Yes** |
| B. Restyle the overview in Dashboard Studio | Safer, but still stock panels and no animation | No |
| Our HTML inside a Studio dashboard | Studio in 10.2 cannot host it | Ruled out |

## Design

- **Files:**
  - `deploy/splunk/groundzero/default/data/ui/views/gz_command.xml`, an `<html>` panel, `hideEdit`;
  - `appserver/static/gz_command.js`;
  - `appserver/static/gz_command.css`.
- **Look:** a dark theme of its own, with the grade colours of `build_dashboards.py` `GRADE_COLORS`.
- **Layout, from top to bottom:**
  1. **Header:** "Ground Zero", a live dot, and the time of the last refresh.
  2. **Six headline numbers:**
     - devices exposed (confirmed or likely);
     - internet-facing exposed;
     - unknown;
     - rule coverage (exposed CVEs with an enabled rule, out of all exposed CVEs);
     - attacks seen (hits, and how many succeeded);
     - model cost (live price, and what was paid).

     A number counts up when it changes.
  3. **Agent pipeline:** Scout → Librarian → Gatekeeper → Compactor → Profiler → Correlator → Hunter →
     Scorer, from the latest `gz:agent` state per agent: idle, working (glows), done or rejected.
  4. **Three columns:**
     - **New intel:** the Scout's deep looks as cards, newest first, sliding in when new;
     - **Fleet:** one square per graded device, coloured by its worst grade, pulsing when its grade changes;
     - **Alerts:** exposed cases and hits, newest first, with a flash on a successful hit.
  5. **Vulnerabilities:** one stacked bar per CVE (confirmed, likely, unknown), its rule state and its hits.
- **Data:** SplunkJS `SearchManager` searches over `index=gz_runs`, with the newest row per `event_key`
  (`sort 0 - sent_at | dedup event_key`) and the latest run per scenario or CVE, as the existing views do.
  The searches rerun every 5 s. The JS compares each result with the previous one, so only new or changed
  items animate.
- **Clicks:**
  - a CVE opens `gz_vulnerability?form.cve=…`;
  - a device opens `gz_device?form.device=…`;
  - a header link opens `gz_tiles` and `gz_overview`.
- **Rules:**
  - text from the rows is inserted as text, never as HTML;
  - no scenario, CVE or product is named in the code;
  - no answer-key field is read;
  - a failed search shows a short message in its panel and never blocks anything.

## Left to the builder

The exact SPL per panel, the animation timings, the empty states, and the app navigation entry.

## Time box and fallback

About 35 minutes from 15:55, then a browser check on this Mac. If the view is not stable by 16:30, the
video is recorded on `gz_overview`.
