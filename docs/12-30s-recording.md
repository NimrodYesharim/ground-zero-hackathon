# The 40-second recording

Decided Dec 21 (Nimi):

- The demo is one screen recording of the system running, now 40 seconds (first planned as 30). There is no live demo.
- **The whole video is in Splunk.** Our analyst page does not appear.
- PHP2Shell and Java4Shell are shown together, in one continuous shot.
- Cost and time data must be collected and shown.

## Storyboard, all in one Splunk dashboard, 40 seconds

Nimi stretched the video to 40 s so that everything is readable. There is no time for a voice-over, so
every point is a caption of at most 8 words. Every number on screen comes from the run being recorded.

| Time | What happens in Splunk | Caption |
|---|---|---|
| 0:00 to 0:05 | New vulnerabilities pop into a "New intel" panel: the two exploits among real live CVEs, with when each arrived and its card version | New exploited CVEs, read from the live web |
| 0:05 to 0:12 | The run status panel shows "Correlating…" for each scenario, and the grade counts grow | 127 devices. Rules first, model only where needed. |
| 0:12 to 0:18 | Alerts pop: confirmed and likely devices appear in the alerts table. The figures update: time to alert, cost, share decided by rules | Alerts in seconds. Cost: $X. |
| 0:18 to 0:24 | Click a device: a detail panel opens with its facts, grade, reason and the proof behind each fact | Every grade traces to proof |
| 0:24 to 0:29 | Click the vulnerability: next steps, and the recommended detection rule as SPL with its saved search | Next steps and a ready detection rule |
| 0:29 to 0:34 | Same view, scrolled: recent exploit uses, in the wild and the hunt's hits on our own devices | Exploited in the wild, and here |
| 0:34 to 0:40 | Known exploits (count and first date) and the history timeline: disclosed, first PoC, KEV, our card versions and runs | From disclosure to detection rule |

Keep the vulnerability view in one screen if possible: next steps and SPL on top, exploit uses and
known exploits in the middle, the timeline at the bottom. If it does not fit, scroll once, slowly, at
0:29.

The full dashboard plan (panels, data, interactions, build order) is in `docs/13-splunk-dashboard.md`.

## Starting point: spec 015 (slice 7) already plans most of the data

- Rows sent to index `gz_runs` through the event collector, safe to repeat (`event_key` and `rev`):
  `gz:run`, `gz:case`, `gz:hit`, `gz:verdict`, `gz:score` (with cost and tokens) and `gz:rule`.
- The dashboard is built in code from `deploy/splunk/dashboard.json`, never by hand. No answer-key
  values are sent.

## What the storyboard needs beyond spec 015

This needs an amendment in `specs/AMENDMENTS.md`. The builder writes it.

1. **Live sending, not only after the run.** Spec 015 FR-008 sends rows after the scorer. The video
   needs rows while the run is going:
   - the run row with `status=running` and the current step;
   - each case as it is graded;
   - new feed entries and card versions.

   The dashboard refreshes by itself every few seconds (Dashboard Studio `refresh`). Splunk stays a
   sink: nothing reads back from it, and a failed send never blocks a run.
2. **New row types:**
   - `gz:intel`: one row per feed entry and per card version, with when it arrived and why the Scout
     took it;
   - `gz:metric`: per CVE and per agent, with time to card, time to first alert, step durations,
     calls, tokens, and cost live and replayed.
3. **Both scenarios at once.** Show the latest run of each scenario side by side instead of the run
   picker (0b), or set the picker to "all latest".
4. **Device drill-down.** A click on a device sets a token, and a detail panel shows its facts, grade,
   reason and proof excerpts. Each `gz:case` row needs `reason`, `rule_trace` and short proof excerpts.
   No answer-key field is ever sent.
5. **Vulnerability drill-down.** A click on the CVE shows:
   - **next steps**, built by code from the card and the grades, with no model: the fixed version per
     branch, the card's mitigations, the collection requests and the "collect" step of each unknown
     device, and approving the rule;
   - the **SPL** of the rule, with its saved search and state. Add `spl` to `gz:rule`.
6. **More in the vulnerability drill-down (Nimi): recent exploit uses, known exploits, history.**
   The data is mostly in the given table `exploit_events` (cve_id, stage, ts, source, note, url). Its
   stages are disclosed, poc, weaponized, itw, kev, ransomware and botnet. It covers about 345 CVEs,
   real ones included, so the live CVEs get a timeline too. Send the rows as a new row type
   `gz:timeline`.
   - **Recent exploit uses:**
     - in the wild: `itw`, `ransomware` and `botnet` rows, from CISA KEV;
     - in our fleet: the hunt's hits (`gz:hit`), successes and attempts per device with dates. This is
       the strongest shot: the exploit used against our own devices.
   - **Known exploits:** a count and first date only, for example "86 public PoC repos, first
     2026-11-17", from the `poc` rows (source `poc_github`). **Never links:** the system never fetches,
     stores or points to exploit code. The `url` of those rows is not sent to Splunk, and the Scout's
     deny list keeps those hosts out.
   - **History:** one timeline that merges the world's events (disclosed, first PoC, KEV, in the wild)
     with our own:
     - feed entry seen;
     - each card version and what changed;
     - each run;
     - grade changes per device (`cases.prev_grade`);
     - the rule switched on.
   - **Do not use rows with `source = 'golden'`.** They look like they come from
     `golden_record.json`, which is never a source (CLAUDE.md). For PHP2Shell that leaves the KEV
     rows and the PoC row.
   - **A data quirk to check:** PHP2Shell's `poc` row is dated 2023-10-27, three years before its
     2026 disclosure. On a timeline that looks wrong. It probably comes from the real CVE the scenario
     was modelled on. Leave out a PoC dated before disclosure, or mark it.
7. **Alerts.** For the video, the alerts are a dashboard table of confirmed and likely devices and hunt
   hits that refreshes every few seconds. A real Splunk alert (the saved search of spec 016) runs at
   most once a minute, too slow for a 40-second video. Show it only in the vulnerability view as
   "rule: enabled".
8. **Agent flow panel (Nimi asked for an "agentic flow" widget).** Dashboard Studio has no raw HTML
   panel. It does have a **Choropleth SVG** visualization: an SVG whose shapes are coloured by a search.
   - Draw the flow once as `deploy/splunk/agent-flow.svg`: Scout → Librarian → Gatekeeper →
     Compactor → Profiler → Correlator → Hunter → Scorer.
   - Give each agent's box a `<path>` with a unique `id` equal to the agent's name. Draw the arrows and
     labels as fixed parts of the SVG.
   - A search over the live agent events returns `agent, state` (idle, working, done, rejected), and
     each box takes the colour of its state. With the dashboard's refresh, the boxes light up as the
     run moves.
   - Clicking a box sets a token, and a panel below shows that agent's latest decisions, calls and cost.
   - It sits at the top of the dashboard from 0:05 to 0:18, behind "Correlating…".
   - It needs no custom code, so it stays inside the definition-file rule (spec 015 FR-001).
   - The other route, a Classic (Simple XML) dashboard with custom JavaScript, gives full HTML. But it
     means app files with JS, Splunk calls it a fallback, and custom visualizations in Classic dashboards
     are deprecated. Not for today.

## Risks

- **Splunk is the least stable part.** It runs under emulation, crashed in a restart loop once today,
  and takes about 150 s to become healthy. Record only when it is healthy, and record several takes.
- **Splunk's web pages are slow under emulation.** Check a 5-second refresh early. If it lags, use
  10 seconds and speed up that stretch in the edit, marked "2×".
- **The system must still run without Splunk** (project rule). Only the video depends on it.
- **Time.** Slice 7 has 35 minutes (15:30 to 16:05), and this is about 1.5 to 2 hours of work.
  Nimi decides at gate 4 (14:40). The likely trade is to move the Splunk dashboard work right after the
  Splunk search in slice 4, and cut the analyst page down to the minimum spec 009 needs.

## Timing in real life

The database allows only one running run at a time (`runs_one_running`), so the two scenarios run one
after the other.

| Run | Took | Started after its entry arrived |
|---|---|---|
| Each run | about 10 to 11 s | 3 to 7 s |
| Both together | about 30 s | |

8 seconds of each run is the Profiler opening a new database connection for each proof row. Reusing
one connection shortens it.

## Cost and time to show (required)

**Already recorded:** every model call (agent, tokens, cost, latency, live or replayed), every run
(start, finish, tokens, cost, devices, variants, variants sent to the model), each step's start and end,
when a feed entry arrived and when its card was made.

**Missing:**
1. **The live price of a replayed call.** A replayed call stores $0 cost and $0 list cost, so a
   replayed run shows only "$0.0000". Keep the cost of the original live call with its recording.
   Check that Jev calls are priced: the one live call shows $0.
2. **The cost of making the intel is not tied to a CVE.** The Scout, Librarian and Compactor calls
   carry no CVE. Add it to each call.
3. **End-to-end times are not computed:** entry → card → run → first alert. Measure from the run's
   publish time (`trigger.feed_entry.published_at`). A re-published entry keeps its first `first_seen`,
   so runs 3 and 4 would show about 650 s instead of a few seconds.
4. **The Scout's numbers** (fetched, kept, turned down, time per fetch) are in its own SQLite. The Scout
   may write a summary into Postgres, which keeps the stream one way.

## How to record

1. Start from a clean start and wait until Splunk is healthy. Let the stack run a while first, so the
   "New intel" panel has real CVEs.
2. Open the dashboard full screen at 1080p, zoomed for the projector, with notifications off.
3. Run `demo php2shell` and `demo java4shell` back to back and record continuously.
4. Click slowly and deliberately: a device first, then the vulnerability.
5. Keep the raw footage and two exports: the 40-second cut, and a 60-second cut.

| Time | Step |
|---|---|
| After the dashboard first fills | Rough take. It shows what is missing and doubles as a backup |
| 16:30 to 17:15 (freeze) | Final takes from a clean start |
| By 17:45 | 40-second cut finished and played once on the presentation machine |

Nothing on screen is faked. Every row in Splunk comes from a real run.
