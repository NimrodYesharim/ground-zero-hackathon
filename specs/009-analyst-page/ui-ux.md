# UI/UX specification: Analyst page (F009)

**Status**: Draft for owner review · **Created**: 2026-12-17 · **Scope**: design only, no code
**Sources**: [spec](spec.md), [001 spec](../001-ground-zero-demo/spec.md) (US3–US5, FR-017, SC-008),
[events](../001-ground-zero-demo/contracts/events.md), [data model](../001-ground-zero-demo/data-model.md),
[quickstart](../001-ground-zero-demo/quickstart.md), [013](../013-narrator-approval/spec.md),
research R14, constitution I, IV, VIII.
**Rules cited** as `(key)` come from the UI/UX Behaves suite: `table.*`, `status.*`/`page.*`
(passive), `chart.*`, `dialog.*`, `action.*`, `tab.*`.

## 0. Who and where

One analyst presents on a projector at 1280×720, read from 5 m, about 5 minutes, possibly with
Wi-Fi off. The jury reads along; nobody else touches the page. One run at a time. The page is
read-only (F009 FR-006) except Approve/Reject (stretch). Consequences: big type, few words, no
hover-only information, every state named in text, keyboard shortcuts for the presenter.

Assumption to test cheaply: at 18 px the device table shows 10 rows. Check on the real projector
on Sunday morning before polishing anything else.

## 1. Screen layout, 1280×720

Nothing scrolls at page level; only the chat list, the tab panel and the detail panel scroll
inside themselves. No horizontal scrolling anywhere.

```
+------------------------------------------------------------------------------------------+
| Ground Zero   CVE-… PHP2Shell   [● Run 12 running]   [Mode: Online]   Cost $0.0312   [Live] |  48  header
+---------------------------+--------------------------------------------------------------+
| Agent conversation        | Agreement   | False confirmed | Rejected claims | Devices    |  84  key figures
|                           | 94%         | 0               | 1 of 42         | 127 of 127 |
| 14:02:11  Scout           | 119 of 127  | must be 0       | 1 planted test  | graded     |
| Collected 5 sources       +--------------------------------------------------------------+
|                           | [1 Intel card] [2 Devices 127] [3 Gatekeeper 1] [4 Hunt 3] [5 Score] | 48 tabs
| 14:02:19  Librarian       +--------------------------------------------------------------+
| Affected: 8.1.0–8.1.28    | [All] [Confirmed 9] [Likely 14] [Mitigated 6] [Unknown 11]    |  52  filters
|   [Supported]             | [Not affected 87]                        Showing 127 of 127 |      (one row)
|                           | Device ^      | Grade v        | Type          | Exposure | Hits |  44  table head
| 14:02:31  Gatekeeper      | web-014       | ▲ Confirmed    | linux_server  | internet |  2   |  44 × 10 rows
| [Planted test] Rejected:  | web-022       | ◆ Likely       | linux_server  | internet |  0   |
| proof 2231 shows 8.1.30   | db-003        | ? Unknown      | linux_server  | isolated |  0   |
|                           | ...                                           +---------------+
| 14:02:40  Correlator      |                                               | DETAIL PANEL  |
| Graded 127 devices        |                                               | 520 wide,     |
|                           |                                               | slides over   |
| [ 3 new messages  v ]     |                                               | the right side|
+---------------------------+-----------------------------------------------+---------------+
   340 wide                    940 wide
```

**Above the fold (always visible, stable frame):** header, chat, key figures, tabs. Only the tab
panel changes. The frame never moves or disappears on any tab (tabs: stable frame).

**Reading order = demo script.** Tabs are numbered and the keys `1`–`5` switch them:

| Minute | Script | Where the presenter looks |
|---|---|---|
| 0–1 | Problem | Page idle: empty states explain what will appear |
| 1–3 | PHP2Shell end to end (V1, V2, V8) | Chat fills; tab 1 Intel card, tab 2 Devices → row → proof, tab 4 Hunt |
| 3–4 | Gatekeeper catch (V3) | Chat shows the catch; tab 3 Gatekeeper; key figure "Rejected claims" |
| 4–5 | Score (V4) | Key figures fill; tab 5 Score for the breakdown |

Default tab: Intel card while no device is graded; the page never switches tabs by itself
(`status.live`: nothing jumps under the cursor). The active tab is kept in the URL hash
(`#devices?grade=confirmed`) so a reload lands on the same view `(tab.route, table.filtered)`.

## 2. Regions

Shared rules for every region `(page.loading, status.error, status.stale)`:

- **Before a run**: a sentence saying what will appear, never a blank box or a spinner.
- **Streaming**: content appears in place; the region's heading shows a small "updating" dot plus
  the word, never a spinner over the area.
- **Error**: message inside the region with "Reload"; other regions keep working.
- **Replay**: on connect the stream replays from event 1. Replayed events render at once, without
  animation; events are de-duplicated by `event_id` after a reconnect.

### 2.1 Header

Content, left to right: product name · CVE id and scenario name · run status tag · mode tag ·
cost · connection tag.

| Element | States and exact copy |
|---|---|
| Run status | `No run yet` (grey) · `Run 12 running` (blue, dot) · `Run 12 finished` (green, check) · `Run 12 failed` (red, cross) |
| Mode | `Mode: Online` · `Mode: Offline, recorded answers` (neutral blue tag, never red or yellow: offline is a designed mode, not a fault) |
| Cost | `Cost $0.0312` · offline: `Cost $0.00` · before a run: `Cost —` |
| Connection | `Live` · `Reconnecting…` · `Connection lost` + button `Reconnect` |

"Mode: Offline" (the run used recorded answers) and "Connection lost" (the page lost its stream)
are different things and use different words and places `(status.offline)`.

Banners, directly under the header, only when needed:

- Connection lost for more than 5 s: `Connection lost. Showing events up to 14:02:40. Retrying…` `[Reconnect]`
  `(status.stale)`. It goes away by itself on reconnect.
- Run failed: `Run 12 stopped before finishing. Results below are partial.` Stays; not dismissible.
- Page data failed to load: `Could not load the run. Check that the page service is up.` `[Reload]` `(page.error)`

### 2.2 Agent conversation (left, 340 px)

Content: one entry per `run_events` row in `event_id` order: time, agent name tag, text. Agent
names: Scout, Librarian, Gatekeeper, Profiler, Correlator, Hunter, Scorer, and `Planted test`.

| Event kind | Rendering |
|---|---|
| `message` | Agent tag + text |
| `claim` | Statement + `Pending` badge, which changes in place when the verdict arrives |
| `verdict` | Verdict badge + reason; Jev probability if stage 2 (see 4.3) |
| `grade` | Grouped: consecutive grade events become one entry with a running count: `Graded 64 of 127 devices` → `Graded 127 devices: 9 confirmed, 14 likely, 6 mitigated, 11 unknown, 87 not affected` (127 separate lines would bury the story) |
| `hit` | `Hit on web-014: POST /upload.php → 200` + outcome tag |
| `score` | `Score ready: agreement 94%, false confirmed 0` |

Behaviour: sticks to the newest entry while the list is at the bottom. If the presenter scrolled
up, it does not move; a button `3 new messages` appears at the bottom and jumps down
`(status.live)`. Entries about a device, claim or hit are buttons that open that item (cut-list
item, see 8).

| State | Copy |
|---|---|
| Empty | `No run yet. Start one with: docker compose run --rm demo php2shell` |
| Streaming | Heading `Agent conversation`, then the state word in 18 px: `· live` |
| Replayed | State word `· replayed` (first 3 s after load, then `· live` or `· finished`). The state is one word: the column is 340 px wide and a longer heading does not fit |
| Done | Last entry: `Run finished in 48 s` |
| Error | `Could not read the event stream.` `[Reconnect]` |

### 2.3 Key figures (top of main area) `(chart.kpi, chart.dashboard)`

Four figures only; each is a button that opens the tab behind it. Number 36 px, one-word label
above, reference line below. No chart: four numbers answer the questions; a chart adds nothing.

| Figure | Value | Reference line | Opens |
|---|---|---|---|
| Agreement | `94%` | `119 of 127 match` | Score |
| False confirmed | `0` | `must be 0` (if > 0: red cross icon + `not on the key as affected`) | Score |
| Rejected claims | `1 of 42` | `1 planted test` · or `none` | Gatekeeper |
| Devices | `127 of 127` | `graded` (counts up live) | Devices |

States: before the scorer writes, Agreement and False confirmed show `—` with the line
`after the run finishes` (reserved space, no layout jump `(chart.loading)`). When the score
arrives the numbers appear in place (the as-of time is on the Score tab; a 235 px figure has no room for it). Scorer silent 10 s after
the run finished: `No score yet. The scorer has not answered.` `[Reload]` `(chart.error)`.

### 2.4 Tab 1: Intel card

Content: one row per card field in fixed order: Affected versions, Fixed versions, Preconditions,
Mitigations, Indicators, Deployment. Row = label · value · verdict badge · button `Show source`.

`Show source` expands the passage under the row (button with open/closed state, `table.expanded`):
the exact `excerpt` in a quote block, then `Source: php_advisory · <url as text> · fetched 2026-12-17`,
a `Simulated source` tag when `simulated` is true, and the Jev line when stage 2 decided (4.3).
One click from field to passage (F009 US2-2). URLs are plain text, not links: the page must not
invite a click that fails with Wi-Fi off.

Fields the Gatekeeper refused are not in the card. A line under the card says so:
`2 fields were not kept: no supporting text.` `[Show in Gatekeeper]`

| State | Copy |
|---|---|
| Empty | `The intel card appears here when the Librarian has verified its fields.` |
| Streaming | Fields appear as their claims become supported; pending ones show `Checking…` |
| Error | `Could not load the intel card.` `[Reload]` |

### 2.5 Tab 2: Devices → section 3. Detail panel → section 4.

### 2.6 Tab 3: Gatekeeper

Top line (the trust moment in one sentence):
`Checked 42 claims: 40 supported, 1 rejected, 1 pending.`

Then **Rejected claims**, newest first, the planted one pinned first. Each entry:

```
[Planted test]  [✕ Rejected]  stage 1, rules                      14:02:31
"web-014 runs PHP 8.1.2 behind a WAF"            - agent: planted, model: none
Why: cited proof 2231 shows PHP 8.1.30, not 8.1.2.
This claim was planted on purpose to test the Gatekeeper.
```

The `Planted test` tag is purple with a striped left border and its own sentence: label, colour,
shape and text together, so it cannot be mistaken for a real model error `(status.tag)`.
Real rejections show `agent`, `model`, `missing` and `reason` from the hallucination log.

Then **Pending claims** (collapsed when 0): `Not decided: Jev was not sure (0.55, needs 0.80).
Left pending, not guessed.` or `Not decided: the judgment service did not answer. Left pending.`

Then **Rejected-claim rate** as a table (agent · model · claims · rejected · rate), with a note
`Includes 1 planted test` on the planted row. Supported claims are a count only, with
`[Show all 40]` (cut-list item).

| State | Copy |
|---|---|
| Empty before run | `Every claim is checked against stored proof. Rejected claims appear here.` |
| No rejections | `No claim was rejected in this run.` (Should not happen: the planted test is always rejected. If the run is finished and this shows, add the warning `The planted test claim is missing.`) |
| Error | `Could not load the Gatekeeper results.` `[Reload]` |

### 2.7 Tab 4: Hunt

Top: the search text in a monospace block with heading `Splunk search` and a tag:
`Ran on stored logs` (Splunk off) or `Ran in Splunk`. Button `Copy search`.

Then the hits table: Device · Time · Source address · Outcome · Log line (monospace, wraps, never
cut). Outcome tags: `▲ Success (2xx)` in the confirmed colour, `◇ Attempt (4xx/5xx)` outlined
neutral. A failed probe reads as an attempt, not a compromise (US5-2). Device is a button that
opens the detail panel. Summary line: `3 hits on 2 devices: 2 success, 1 attempt.`

| State | Copy |
|---|---|
| Empty before hunt | `The Hunter searches logs of confirmed and likely devices. Hits appear here.` |
| Done, nothing found | `No hits. The indicators were not found in the logs of 23 devices.` |
| Error | `Could not load the hunt results.` `[Reload]` |

### 2.8 Tab 5: Score

Heading: `How close are the grades to the hidden answer key?` (chart: the heading asks the question)
Sub-line: `Scored by a separate step. The agents cannot read the answer key.` · `as of 14:03:02`

1. Figures row: Agreement, Precision, Recall, False confirmed, Cost (`$0.0312 · 18,420 tokens in,
   2,130 out`), Mode.
2. Table **Our grade vs answer key** from `per_grade`: rows = our grade, columns = key grade,
   diagonal cells bold with a check icon, off-diagonal non-zero cells outlined. A table, not a
   heat map: exact numbers matter and colour alone would carry it `(chart.table)`.
3. Table **Rejected-claim rate** per agent and model (same data as Gatekeeper tab).

| State | Copy |
|---|---|
| Empty | `The score appears when the run finishes.` |
| Offline | Mode shows `Offline, recorded answers`; Cost `$0.00`; no warning styling |
| Error | `Could not load the score.` `[Reload]` |

## 3. Device table

**Columns** (priority order): Device (hostname, a real button in the first cell) · Grade (badge)
· Type · Exposure · Hits (count, blank when 0). At 1280 all five fit; with the detail panel open
only Device and Grade stay visible, which is enough to keep walking the list.

**Counts** `(table.scale)`: `Showing 23 of 127` right of the filters, always visible, announced
in a polite live region after each filter change.

**Filters** `(table.filtered)`: one row of grade chips with live counts: `All` (no count: the count line carries it, and the row must fit 940 px),
`Confirmed 9`, `Likely 14`, `Mitigated 6`, `Unknown 11`, `Not affected 87`. Chips are toggle
buttons (`aria-pressed`), multi-select; `All` clears the others. The selected chips are the
visible filter state, so no separate tag row. State lives in the URL hash. No text search: 127
rows and one presenter do not need it (cut list if wanted). Chips sit in the filter row, not a
flyout: the suite's toolbar rule is for dense office tools; here the filter is the main control
and must be one click on a projector.

**Sorting** `(table.sorted)`: default Grade by severity (Confirmed, Likely, Unknown, Mitigated,
Not affected), then Device A–Z. The sorted column shows an arrow and `aria-sort`. Device and
Grade headers are sort buttons; other columns do not sort.

**No pagination.** The suite says pages from 25 rows; here that is deliberately not done: the
fleet is a fixed 127 rows, one scroll with a fixed header reaches all of them, paging would add
clicks to the two-click proof path, and rows change grade live during a run. The count line
gives the scale.

**Live updates** `(status.live)`: rows exist from the start with grade `Not graded yet` (grey
dashed badge). A grade event changes the badge in place. Rows do not re-sort while the run is
running (the list would jump under the presenter's pointer); when the run finishes, a line
appears: `Grades are final.` `[Sort by grade]`. On replay everything is sorted at once.

**Row → detail**: click the row or press Enter on the Device button → detail panel (section 4).
From the Devices tab that is 1 click; from any other tab 2 clicks (tab, row). The open row is
marked (bold + left bar + `aria-current`).

| State | Copy |
|---|---|
| `table.loading` | 10 skeleton rows shaped like the table |
| `table.empty` | `No devices loaded. The fleet has 127 devices; check the seed step.` `[Reload]` |
| `table.noResults` | `No devices are graded Mitigated in this run.` `[Show all devices]` |
| `table.loadError` | `Could not load the devices.` `[Reload]` (filters stay) |

No selection, no bulk actions, no inline edit, no density or column settings: read-only page.

## 4. Detail side panel

Pattern: non-modal side panel `(dialog.sidePanel)`: the analyst looks something up and keeps
working next to the list. 520 px wide, slides over the right side of the table, starting below the filter row, never over
the header, key figures, chat, filter chips or the Device and Grade columns. Scrolls inside itself; the header
of the panel stays.

### 4.1 Layout: claim → proof

```
+--------------------------------------------------+
| web-014  [▲ Confirmed]         [Close details ✕] |
| Decided by rules · internet · site TLV-1         |
+--------------------------------------------------+
| Why this grade                                   |
|  1. PHP 8.1.2 is in the affected range 8.1.0–28  |
|  2. Upload module is enabled                     |
|  3. Reachable from the internet                  |
|                                                  |
| Claims and proof (3)                             |
|  [✓ Supported] stage 1, rules                    |
|  "PHP version 8.1.2 is installed"                |
|    Proof 412 · command output                    |
|    | $ php -v                                    |
|    | PHP 8.1.2 (cli) ...                         |
|    From: web-014 · collected 2026-12-17 13:55    |
|                                                  |
|  [… Pending] stage 2, Jev                        |
|  "The upload endpoint is reachable"              |
|    Jev: says nothing 0.55 (needs 0.80)           |
|    Not sure. Left pending, not guessed.          |
|                                                  |
| Hunt hits (2)                                    |
|  ▲ Success  14:01:07  203.0.113.9                |
|  | POST /upload.php 200 "shell.php"              |
+--------------------------------------------------+
```

- Order answers the jury's question top down: grade, why (rule trace), the claims behind it, the
  proof under each claim. Proof excerpts are shown in full, already expanded (US4-2: "in full");
  no third click.
- Each proof: id, kind in plain words (`source passage`, `device fact`, `command output`,
  `log line`, `rule test`), the exact excerpt in a monospace block, and where it came from.
- `Decided by rules` or `Decided by Jev judgment` from `cases.decided_by`.
- Grade without proof by design: `Not affected: the product is not installed. No proof needed.`
  with the rule trace. Unknown: `Unknown: the version is hidden. Not guessed.`
- A proof id that cannot be loaded: `Proof 412 could not be loaded.` `[Reload]`, inside the
  panel; the panel stays open `(dialog.error)`.

### 4.2 Verdict badges

`✓ Supported` · `✕ Rejected` (data value `unsupported`) · `… Pending` · plus `Planted test`
where `planted` is true. Always icon + word + colour. Next to it: `stage 1, rules` or
`stage 2, Jev`. The reason follows as a sentence starting `Why:`.

### 4.3 Jev probability display

Shown wherever a judgment decided or failed to decide (verdict in chat, card source, Gatekeeper
entry, detail panel). Always as text first; the bar is an extra.

```
Choice:  Jev: supports 0.91 (needs 0.80)        [#########|#]   → Supported
         Jev: says nothing 0.55 (needs 0.80)    [#####....|.]   → Pending
Noul:    Jev: yes 0.82                    no [---|.....|##-] yes
         Jev: not sure 0.55               no [---|..#..|---] yes   → Unknown
```

- The bar is 120×10 px with tick marks at the thresholds (0.80 for Choice; 0.30 and 0.70 for
  Noul). The middle zone of the Noul bar is labelled `not sure`.
- Copy for the uncertain cases, always neutral grey with the dashed badge, never red or yellow,
  never the word "error" or "failed":
  - `Not sure (0.55 is between 0.30 and 0.70). Graded Unknown, not guessed.`
  - `Not sure (0.55, needs 0.80). Left pending, not guessed.`
  - `No answer from the judgment service. Left pending, not guessed.`
- Rule-made verdicts show no probability: `Exact match in the proof text.`

### 4.4 Keyboard and focus `(dialog.open, dialog.close)`

- Open: focus moves to the panel heading (device name, `tabindex="-1"`). Role `region` with the
  heading as its name; not a modal, no focus trap, background stays usable.
- `Esc` or `Close details`: panel closes, focus returns to that device's button in the table. If
  the row is filtered out meanwhile, focus goes to the first row, or to the active filter chip
  when the list is empty.
- `↑` / `↓` on a table row while the panel is open: move to the neighbouring row and show its
  detail (the presenter walks the list without the mouse).
- `1`–`5` switch tabs.
  Tabs follow the tablist pattern: `←` `→` move, `Home`/`End`, `Tab` enters the panel.
- Switching tabs closes the detail panel; opening a device from Hunt or chat switches to Devices
  and opens it.

### 4.5 Approve / Reject (stretch, F013, FR-018)

Only shown when the approval endpoint exists `(action.hidden)`. Placed at the bottom of the
detail panel (case) under the heading `Analyst decision`: `Reject case` (secondary, first) and
`Approve case` (primary). Both are reversible until the run is replaced, so no confirmation
dialog: execute at once, then show in place `Approved by analyst at 14:04:10.` `[Undo]`
`(action.undo, action.success)`. While saving, the button shows `Saving…` and ignores a second
click `(action.pending)`. Failure: `Decision not saved. Nothing changed.` `[Try again]`
`(action.failed)`. Nothing is sent anywhere; a line says so: `Approval marks the draft only.
Nothing leaves the system.` Focus stays on the status line's Undo button after the action.

## 5. Visual language

Light theme: dark text on a light page survives a washed-out projector better than a dark theme.
All ratios below were calculated (WCAG relative luminance), not estimated.

**Every grade and verdict has four signals: word, icon shape, fill style, colour.** Any one of
them alone is enough to tell them apart; colour is the least important one `(status.tag, chart.color)`.

| Meaning | Word | Icon (inline SVG) | Fill style | Colours (text on fill) | Contrast |
|---|---|---|---|---|---|
| Grade | Confirmed | filled triangle | solid | `#FFFFFF` on `#A4161A` | 7.8 |
| Grade | Likely | half-filled diamond | light fill, 2 px border `#B45309` | `#7A3E00` on `#FFE8C2` | 7.0 |
| Grade | Mitigated | shield | solid | `#FFFFFF` on `#1F4E9C` | 8.0 |
| Grade | Unknown | question mark | grey fill, 2 px dashed border `#52606D` | `#1F2933` on `#E4E7EB` | 11.9 |
| Grade | Not affected | check in circle | white, 2 px border | `#0B5D3B` on `#FFFFFF` | 7.9 |
| Grade | Not graded yet | empty circle | white, 1 px dashed border | `#52606D` on `#FFFFFF` | 6.5 |
| Verdict | Supported | check | light fill | `#0B5D3B` on `#E3F4EC` | 7.0 |
| Verdict | Rejected | cross | light fill, 2 px border | `#A4161A` on `#FDE8E8` | 6.6 |
| Verdict | Pending | three dots | grey fill, dashed border | `#1F2933` on `#E4E7EB` | 11.9 |
| Label | Planted test | flask | solid, striped left border | `#FFFFFF` on `#5B2A9D` | 9.3 |

Unknown and Pending share one look on purpose: neutral grey and a dashed outline mean "not
decided yet / not knowable from the proof". Red is reserved for Confirmed, Rejected and real
faults; yellow is not used at all, so uncertainty never reads as a warning.

Page: background `#F5F7FA`, panels `#FFFFFF` with a 1 px `#CBD2D9` border, text `#1F2933` (13.7
on page, 14.8 on white), secondary text `#52606D` (6.0 / 6.5), focus ring 3 px `#1F4E9C` with a
2 px white gap (8.0).

**Type** (system font stack only, no web fonts: `system-ui, "Segoe UI", -apple-system, sans-serif`;
monospace `ui-monospace, Menlo, Consolas, monospace`):

| Role | Size / weight |
|---|---|
| Key figure number | 36 px / 700 |
| Panel and tab headings | 22 px / 600 |
| Body, table, badges, buttons, chat | 18 px / 400 (badges 600) |
| Proof excerpts, log lines, SPL | 18 px monospace |
| Smallest text anywhere | 18 px (SC-002) |

Line height 1.4 (1.2 for the key figure numbers). Numbers use tabular figures.

**Spacing**: 4 px base. Steps 4, 8, 12, 16, 24. Panel padding 16; gap between regions 12; table
row height 44; badge padding 4×10; click targets at least 44×44. Sentence case everywhere, no
full stop on labels and buttons, buttons are verb + noun.

**Motion**: new chat entries and changed badges get a 1 s background fade; nothing else moves.
With `prefers-reduced-motion` there is no fade and the panel appears without sliding.

## 6. Accessibility checklist (target WCAG 2.2 AA; not claimed until checked)

- [ ] Every badge has a text label; icons are `aria-hidden`; no information by colour alone.
- [ ] Contrast: text ≥ 4.5:1, badge borders and focus ring ≥ 3:1 (values in section 5).
- [ ] Focus always visible; order = header, chat, key figures, tabs, panel content, detail panel.
- [ ] Whole page usable with the keyboard alone, including filter chips, sort, row open, close.
- [ ] Device table is a real `<table>` with `<th scope>` and `aria-sort`; the first cell holds a `<button>`.
- [ ] Tabs: `tablist` / `tab` / `tabpanel`, `aria-selected`, `aria-controls`; counts in the name ("Devices, 127").
- [ ] Chat is `role="log"` (polite); the new-messages button is reachable by keyboard.
- [ ] One polite live region, present from page load, for: filter result count, "Score ready",
      connection lost/restored. Messages never take focus. Errors do not disappear by themselves.
- [ ] Streaming regions set `aria-busy` while loading skeletons show.
- [ ] Detail panel: focus set on open, returned on close; `Esc` closes.
- [ ] Filter chips expose `aria-pressed`; `Show source` exposes `aria-expanded`.
- [ ] Usable at 200 % browser zoom: chat moves below the main area, nothing scrolls sideways.
      (Narrow-screen layouts below 1024 px are out of scope: one projector, one laptop.)
- [ ] `prefers-reduced-motion` respected. `lang="en"` set. Page title names the CVE and run.
- [ ] Keyboard walkthrough of the 5-minute script done once on the demo Mac.

## 7. Acceptance criteria

Each is one test step. Ids: `FR-017`, `SC-008`, `SC-004` are from spec 001; `F9-…` from this
feature's spec.

**Page frame and stream**
1. Given a run in progress, when an event is stored, then it shows in the chat within 1 s without reload. (FR-017, F9-FR-001, F9-US1-1)
2. Given a finished or running run, when the page is opened or reloaded, then chat, card, grades, catches and score are rebuilt from event 1, with no duplicate entries. (F9-FR-001, F9-US1-2)
3. Given no run, then every region shows its empty-state sentence and no spinner. (FR-017)
4. Given the stream drops, then within 5 s the banner shows the time of the last event and a `Reconnect` button; on reconnect it disappears and no entry is duplicated. (F9-FR-001)
5. With the network cable out and Wi-Fi off, the browser's network log shows requests to `localhost` only. (F9-FR-005)
6. At 1280×720 and 100 % zoom there is no page-level scrollbar in either direction, and no computed font size is below 18 px. (F9-SC-002)
7. Given `mode = offline`, then the header shows `Mode: Offline, recorded answers` and `Cost $0.00`, with no error or warning styling. (FR-017, F9-US3)

**Chat**
8. Each entry shows time and agent name; grade events appear as one grouped entry whose count rises. (FR-017, F9-US1)
9. Given the chat is scrolled up, when new events arrive, then the list does not move and `N new messages` appears. (F9-US1-1)

**Intel card**
10. Given a card, when `Show source` is pressed on a field, then the exact passage and its source name show under it: 1 click. (FR-017, F9-FR-002, F9-US2-2)
11. A field from a simulated source shows the tag `Simulated source`. (F9-FR-002)

**Device table**
12. Given a finished run, then the table lists 127 devices, each with a grade badge made of icon + word, and the chip counts add up to 127. (FR-017, F9-FR-002)
13. When a grade chip is pressed, then only that grade shows, `Showing X of 127` updates, and reload keeps the filter. (F9-FR-002)
14. Given a filter with no matches, then the no-results sentence and `Show all devices` appear. (F9-FR-002)
15. With the keyboard alone, one can filter, move through rows, open a device and close it again. (F9-FR-002)

**Detail panel (two-click rule)**
16. From any tab, a device's full proof rows are on screen after at most 2 clicks (tab, row); from Devices, 1 click. (SC-008, F9-SC-001, F9-US2-1)
17. Every grade other than Not affected shows at least one proof with its full excerpt, kind and origin; rule trace is listed. (FR-017, SC-008)
18. `Esc` closes the panel and focus is on the device's button in the table. (F9-FR-002)
19. Given a claim decided at stage 2, then the Jev answer, its probability and the threshold are shown as text. (FR-017)
20. Given a pending claim or an unknown grade, then it shows the grey dashed badge and a sentence ending `not guessed`; the words "error" and "failed" do not appear. (FR-017, constitution II, VIII)

**Gatekeeper**
21. Given the planted claim is rejected, then within 1 s it shows on the Gatekeeper tab with `Planted test`, `Rejected` and its reason, and the key figure reads `1 of N`. (SC-004, FR-017, F9-US3-1)
22. The rejected-claim rate table shows one row per agent and model and marks the planted row. (FR-017, F9-US3)

**Hunt**
23. Each hit shows device, time, source address, outcome and the whole log line; a 4xx/5xx hit reads `Attempt`. (F9-FR-003)
24. The Splunk search text is shown as text with the tag `Ran on stored logs` when Splunk is off. (F9-FR-003)

**Score**
25. Given the scorer finished, then Agreement, False confirmed, precision, recall, mode and cost show without reload, with an as-of time. (FR-017, F9-US3-2)
26. Before the score exists, the figures show `—` and `after the run finishes`, and the layout does not shift when they fill. (F9-US3-2)

**Approval (stretch)**
27. Given the approval endpoint is absent, then no Approve or Reject control is rendered and no other control changes data. (F9-FR-006)
28. When `Approve case` is pressed, then the status line shows who and when, with `Undo`; if saving fails, the previous state stays and `Try again` is offered. (F9-FR-004, FR-018)

## 8. Cut list (drop from the top first; owner decides, constitution "cuts are chosen by Nimi")

1. Approve / Reject (4.5): already stretch.
2. Chat entries as buttons that open the device, claim or hit.
3. `[Show all 40]` supported claims in the Gatekeeper tab (keep the count).
4. Probability bars (keep the text `Jev: supports 0.91 (needs 0.80)`).
5. Column sorting by click (keep the default sort and the arrow).
6. URL hash for tab and filter (reload then lands on Intel card, all grades).
7. `↑`/`↓` row walking with the panel open and the `1`–`5` shortcuts.
8. Multi-select on grade chips (single select is enough).
9. `Copy search` button.
10. Precision/recall and the grade-vs-key table on the Score tab (keep the four key figures).
11. Fade on new entries; skeleton rows (use the empty-state sentence instead).
12. Type, Exposure and Hits columns (keep Device and Grade).

Never cut: text labels on every badge, the `Planted test` label and sentence, the "not guessed"
copy for pending/unknown, row → full proof in one click, replay from start, 18 px minimum, no
external resources.

## 9. Open questions for the owner

1. **Five grades, not four.** The schema and FR-006 include `mitigated`; this document designs
   for five. Confirm, or say that Mitigated should be folded into another label on the page.
2. **Where do the Jev probabilities live?** `claims` has `reason` (text) and `stage` but no
   probability or answer field. The page needs `{answer, probability, threshold}` per stage-2
   claim, in `run_events.body` or as claim columns. Without it, cut-list item 4 becomes "no
   probabilities at all".
3. **Which run?** The page needs a "current run" lookup (id, status, mode, cost, scenario, CVE).
   The events contract only has `/runs/{run_id}/events`; run status and cost are not event kinds.
4. **Word for the verdict.** The data says `unsupported`; this document shows `Rejected` (the
   word the spec uses for the trust moment) and `Rejected-claim rate` next to it. Should the
   page say "Hallucination rate" as FR-017 does? With a planted test in the count, "rejected
   claims" is the more honest label; your call.
5. **Approval target.** F013 approves drafts (write-up, rule); T059 writes `cases.approved`.
   Section 4.5 assumes per-case approval. Confirm.
6. **Event bodies.** The `body` shape per event kind is not specified; sections 2.2 and 4 assume
   ids for device, claim and proof are in it.
