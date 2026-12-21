# Splunk dashboard plan

Written Dec 21 for the 40-second video (`docs/12-30s-recording.md`). The whole video is in Splunk. This
plan extends spec 015. The builder writes the amendment.

## How it works

```
Postgres (run data, cards, grades, model calls)
   │  NOTIFY on new run events, card versions, grades, hits, verdicts
   ▼
sender (in the orchestrator, read-only database role)
   │  HTTP Event Collector, batches every 1 to 2 s, never blocks a run
   ▼
Splunk index gz_runs (results)          Splunk index gz_web (the 843 stored log lines, slice 4)
   ▼
Dashboard Studio: two dashboards built from files in deploy/splunk/, created through the REST API
at start, never by hand
   1. "Ground Zero live"   the main screen: what is happening now
   2. "Vulnerability"      opened by clicking a CVE: everything about one CVE
```

**Rules:**

- **Live:** the sender sends as things happen, not only after the run. Live panels refresh every
  5 seconds; the rest every 30 seconds or when a token changes.
- **Safe to repeat:** every row has `event_key` and `rev`, and every panel keeps only the newest row
  per `event_key` (`dedup event_key`). A resend adds nothing.
- **Splunk is a sink:** nothing reads back from it. If it is down the system runs on and the sender
  catches up when it returns.
- **No scenario, CVE or product is named** in the definition files or the sender. The pickers and
  tables read them from the rows.
- **Never sent:**
  - anything from the answer key: no expected grade, no `story` field, no per-device agreement;
  - `exploit_events` rows with `source = 'golden'`;
  - links to public exploit code (`poc_github` URLs).

  The health check searches `gz_runs` for answer-key field names.
- **Light on Splunk:** it runs under emulation. Each dashboard uses one base search per source type,
  and its panels are chain searches on it, so a refresh runs a few searches, not one per panel.

## The data sent (index gz_runs)

All rows carry `event_key`, `rev`, `run_id` (when there is one), `scenario` and `cve_id`. The first six
types are in spec 015; the rest are new.

| Source type | One row per | Main fields | New? |
|---|---|---|---|
| `gz:run` | run, sent at start and at each step | status (running, finished, failed), current step, mode, search backend, started, finished | live updates are new |
| `gz:case` | graded device | device, hostname, grade, decided_by, reason, rule trace, approved, plus **facts with short proof excerpts** | facts and reason are new |
| `gz:hit` | hunt hit | device, hostname, log line id, source IP, indicator, outcome (success, attempt), time of the log line | |
| `gz:verdict` | Gatekeeper decision | claim, agent, model, statement, verdict, stage, planted, reason | |
| `gz:score` | scored run | agreement, precision, recall, false confirmed, planted caught, model share, cost, tokens | |
| `gz:rule` | rule draft | rule id, saved search, state (draft, enabled, rejected), true and false positives on the recorded logs, **`spl`** | `spl` is new |
| `gz:intel` | feed entry and card version | CVE, name, product, arrived, why the Scout took it (KEV, CVSS, EPSS or Jev), CVSS, EPSS, KEV date, card version, changed fields, pages kept, facts quoted | new |
| `gz:agent` | agent step | agent, state (working, done, rejected), step, started, ms | new |
| `gz:decision` | agent decision (D1 to D12) | agent, kind, question, answer, decided_by (rule or model), action | new |
| `gz:llm` | model call | agent, model, tokens in and out, cost, live price if replayed, latency, replayed | new |
| `gz:metric` | CVE, computed by code | time entry → card, card → run, run → first alert, entry → first alert, run cost live and replayed, share decided by rules, devices, variants | new |
| `gz:timeline` | event in the CVE's life | stage (disclosed, poc, weaponized, itw, kev, ransomware, botnet, and ours: entry seen, card version, run, grade change, rule enabled), date, source, note | new |
| `gz:next` | next step for a CVE, built by code with no model | order, action, why, cites (card field or grade) | new |

**Where the new rows come from:**

| Rows | Source |
|---|---|
| `gz:timeline` | `exploit_events` without the golden rows, plus `feed_entries`, `intel_cards`, `runs`, `cases.prev_grade` |
| `gz:next` | The card: fixed versions per branch, mitigations. The grades: the "collect" step of unknown devices, the collection requests. The rule: approve it |
| `gz:metric` | `runs`, `run_events`, `llm_calls` (which needs `cve_id` on each call), `feed_entries`, and the run's publish time |

## Dashboard 1: "Ground Zero live"

One screen at 1920 × 1080, absolute layout, dark theme. No picker: it shows the latest run of every
scenario side by side, and a scenario filter defaults to "all".

```
┌──────────────────────────────────────────────────────────────────────────────────────────────┐
│ A  New CVEs 1h │ Cards │ Devices graded │ Alerts │ Time to first alert │ Cost today │ By rules │
├───────────────────────────────────┬──────────────────────────────────────────────────────────┤
│ B1 New intel (table)              │ B2 Agent flow (SVG, lights up)                            │
│                                   │    Scout → Librarian → Gatekeeper → Compactor →           │
│                                   │    Profiler → Correlator → Hunter → Scorer                │
│                                   │ B3 Now: PHP2Shell · correlating │ Java4Shell · queued     │
├───────────────────┬───────────────┴──────────────┬───────────────────────────────────────────┤
│ C1 Exposure by    │ C2 Alerts (table, newest top)│ C3 Funnel per scenario (bars)             │
│    grade (bars)   │                              │                                           │
├───────────────────┴──────────────────────────────┴───────────────────────────────────────────┤
│ D  Device detail (fills when a device is clicked)                                             │
├────────────────────────────────┬────────────────────────────────┬────────────────────────────┤
│ E1 Cost over time (line)       │ E2 Cost and calls per agent    │ E3 Step durations per run  │
├────────────────────────────────┴────────────────────────────────┴────────────────────────────┤
│ F1 Gatekeeper verdicts per agent (bars)        │ F2 Planted claim (table, red)                │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

The video uses rows A to D. Rows E and F sit below the first screen, for the 60-second cut and for
questions.

| Panel | Form | What it shows | Data | Refresh |
|---|---|---|---|---|
| A | 7 single values, with a trend where it means something | New CVEs in the last hour; cards built; devices graded; alerts (confirmed + likely + successful hits); time from entry to first alert, in seconds (latest run); model cost today, live and replayed side by side; share of devices decided by rules | `gz:intel`, `gz:case`, `gz:hit`, `gz:metric`, `gz:llm` | 5 s |
| B1 New intel | Table, newest first, 8 rows. A row under 1 minute old is highlighted | Arrived, CVE, name, product, why taken (KEV, CVSS ≥ 9, EPSS ≥ 0.5, Jev), card version, status (reading, card ready, graded) | `gz:intel`, `gz:run` | 5 s |
| B2 Agent flow | Choropleth SVG: `deploy/splunk/agent-flow.svg`, one `<path id="<agent>">` per agent box, arrows and labels fixed | Each box coloured by state: grey idle, blue working, green done, red rejected. Click → token `agent` → decisions in F1 | `gz:agent`, latest state per agent | 5 s |
| B3 Now | Single value or markdown with tokens, one per scenario | Scenario · current step ("correlating…", "hunting…", "scored") | `gz:run` | 5 s |
| C1 Exposure by grade | Stacked bar chart, one bar per scenario, fixed grade order and colours (confirmed red, likely orange, unknown grey, mitigated blue, not affected green) | Devices per grade, growing as grades land | `gz:case` | 5 s |
| C2 Alerts | Table, newest first. Grade cell coloured; a successful hit in bold red | Time, CVE, hostname, grade or "hit: success / attempt", short reason, decided by rule or model. Click a row → token `device` → D. Click the CVE → dashboard 2 | `gz:case` (confirmed, likely), `gz:hit` | 5 s |
| C3 Funnel | Horizontal bar chart per scenario | 127 devices → run the product → in an affected range → judged by the model → confirmed or likely | `gz:case` counts, `gz:run` variants | 5 s |
| D Device detail | Three panels side by side; "Click a device in Alerts" while empty | Left: device header (hostname, OS, exposure, grade, reason). Middle: facts table (fact, value, proof excerpt). Right: the Gatekeeper's verdicts on this device's claims, and its hunt hits | `gz:case`, `gz:verdict`, `gz:hit` with `device=$device$` | on token |
| E1 Cost over time | Line chart, cumulative, two lines | Live cost, and what the replayed calls would have cost live | `gz:llm` | 30 s |
| E2 Per agent | Bar chart: cost per agent, calls as a second series | Which agents spend, and how much goes to the model at all | `gz:llm` | 30 s |
| E3 Step durations | Stacked horizontal bar per run | Profile, correlate, hunt, score, in seconds | `gz:agent` | 30 s |
| F1 Gatekeeper | Stacked bar per agent: supported, unsupported, pending. Filtered to the agent token when a flow box is clicked | Claims checked and rejected per agent | `gz:verdict`, `gz:decision` | 30 s |
| F2 Planted claim | Table, red | The labelled made-up claim, the verdict "unsupported" and the reason | `gz:verdict planted=true` | 30 s |

## Dashboard 2: "Vulnerability" (opened with `form.cve=<id>`)

Opened from B1 or C2. One screen with three bands. A back link returns to dashboard 1.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────┐
│ V1 CVE · name · product │ CVSS │ EPSS │ In KEV since │ Card version │ Devices exposed │ Cost    │
├──────────────────────────────────────────────┬───────────────────────────────────────────────┤
│ V2 Next steps (table, numbered)              │ V3 Recommended detection rule (SPL + state)    │
├──────────────────────────┬───────────────────┴──────────────┬────────────────────────────────┤
│ V4 Exploited in the wild │ V5 Exploited here: hits on our   │ V6 Known exploits              │
│    (table)               │    devices (column chart + table)│    (single values)             │
├──────────────────────────┴──────────────────────────────────┴────────────────────────────────┤
│ V7 History (timeline: the world's events and ours, on one time axis)                          │
├──────────────────────────────────────────────┬───────────────────────────────────────────────┤
│ V8 Card versions (table)                     │ V9 Sources: pages kept and turned down        │
└──────────────────────────────────────────────┴───────────────────────────────────────────────┘
```

| Panel | Form | What it shows | Data |
|---|---|---|---|
| V1 Header | Markdown title and single values | CVE, name, product, CVSS, EPSS, date added to KEV, card version, devices confirmed + likely, cost of this CVE (intel + runs) | `gz:intel`, `gz:case`, `gz:metric` |
| V2 Next steps | Table, numbered, 4 to 8 rows | For example: 1. Upgrade the product to the fixed version on each affected branch (from the card). 2. Apply the card's mitigation on the likely devices until patched. 3. Collect the missing fact on the unknown devices (the D6 request). 4. Approve the detection rule. Each row says what it cites | `gz:next` |
| V3 Detection rule | Table with the SPL in one wide wrapped cell, plus single values | The SPL text, the saved search name, state (draft or enabled), true and false positives on the recorded logs, attack and clean lines tested | `gz:rule` |
| V4 Exploited in the wild | Table, newest first | Date, stage (itw, ransomware, botnet, kev), source, note | `gz:timeline` |
| V5 Exploited here | Column chart of hits over time, split by success or attempt; table of devices hit below it | The attack against our own fleet, from the hunt | `gz:hit` |
| V6 Known exploits | Single values | Public PoC repositories (count), first PoC date, weaponized (yes or no), used by ransomware (yes or no). **No links** | `gz:timeline` |
| V7 History | Scatter or column chart on a time axis, coloured by stage, with the same events as a table below it | Disclosed → first PoC → KEV → in the wild → our feed entry → card versions → runs → grade changes → rule enabled | `gz:timeline` |
| V8 Card versions | Table | Version, time, changed fields | `gz:intel` |
| V9 Sources | Table | Pages kept and turned down, with the domain, the reason and the number of facts quoted from each | `gz:intel` (Scout summary) |

## Alerts: what is a real Splunk alert and what is a table

| Alert | How | Shown where |
|---|---|---|
| Alerts in the video | The C2 table, refreshed every 5 s | Dashboard 1 |
| Detection rule (spec 016) | Saved search over `gz_web`, switched off while a draft and on when the analyst approves. Runs every minute over the last 15 minutes, and its only action is Splunk's own triggered-alerts list | V3 state, and Splunk's triggered alerts |
| New confirmed device (optional) | Saved search over `gz_runs` for new confirmed or likely cases, every minute, triggered-alerts list only. Nothing leaves the machine | Splunk's triggered alerts |

## Interactions

| Click | Sets | Result |
|---|---|---|
| A row in C2 Alerts | `device` | D fills with the device's facts, proof and verdicts |
| A CVE in B1 or C2 | link to dashboard 2 with `form.cve` | The vulnerability view opens |
| An agent box in B2 | `agent` | F1 filters to that agent's decisions and claims |
| The scenario filter | `scenario` | Every panel filters; the default is "all" |

## What to check first in Splunk 10.2 (the builder, 15 minutes)

1. Choropleth SVG with path ids, and its click interaction setting a token.
2. A 5-second refresh on a chain search, in a browser, under emulation. If it lags, use 10 s.
3. Linking from dashboard 1 to dashboard 2 with `form.cve`.
4. A time-axis chart that works for V7 (scatter or column). Otherwise the table only.
5. Show and hide: whether panel D can stay hidden until `device` is set. Otherwise show it with its
   placeholder text.

## Build order and estimate

| # | Piece | Estimate | Needed for the video |
|---|---|---|---|
| 1 | Sender: live rows for `gz:run`, `gz:agent`, `gz:case`, `gz:hit`, `gz:intel`, safe to repeat, never blocking | 40 min | yes |
| 2 | Dashboard 1 rows A to C (single values, new intel, exposure, alerts, funnel) | 30 min | yes |
| 3 | Device detail D and the click | 15 min | yes |
| 4 | Dashboard 2: V1 to V3 (`gz:next`, `spl` on `gz:rule`) | 25 min | yes |
| 5 | V4 to V7 (`gz:timeline`) | 20 min | yes |
| 6 | Agent flow SVG (B2) | 25 min. Tal can draw the SVG in parallel; the paths only need the right ids | yes |
| 7 | `gz:llm`, `gz:metric` and rows E and F | 30 min | A's cost and time values, yes; E and F, for the 60-second cut |
| 8 | V8, V9 | 10 min | no |

**Total:** about 3 hours, about 2 hours 15 minutes for the video pieces alone (1 to 6 and A's
values). Nimi decides at gate 4 how this fits; the analyst page is the natural place to take the time
from. Designing in Splunk's editor and exporting the JSON into `deploy/splunk/` is fine. The file in
the repo is what gets created at start.
