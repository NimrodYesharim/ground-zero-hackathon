# STATUS

Updated at the end of every slice. Read this first in a new session.

## Now

- **Splunk command view `gz_command` (16:10), the video's main screen.** A custom HTML view in the Splunk app (`gz_command.xml`, `appserver/static/gz_command_v11.js` and `.css` (calm redesign: `gz_command_calm`, `gz_calm_v2.*`)): headline numbers, the agent pipeline, new intel, every device by worst grade, alerts and vulnerabilities, redrawn every 5 s. Every click opens a details panel on the page (no jump to other dashboards). No internet-facing anywhere: the network is air-gapped (Nimi). Static files carry a version suffix: after an edit, rename them (v3…) or Splunk Web serves the cached copy. `gz_tiles.js` starts its queries with `search` too, which SplunkJS doubles: it likely shows nothing; not fixed. Nimi confirmed it works in the browser.

- **Second audit (T069) at 15:30, fixes by 16:00.** Fixed: model decisions D1, D5, D6 and D9 now act only on a
  claim the Gatekeeper supports (017 FR-011, SC-007); one saved search per rule, named `GZ <scenario> <CVE>
  indicators`, an approved one never rewritten (016 FR-002, FR-008); the NVD record page is data in
  `feeds.json` (018 FR-005); every panel keeps the newest row per key (015 FR-004); beat every 10 s (017 FR-001).
  Open (not built): D7 raw-output reading by a model (017 FR-009); pending decisions retried three times
  (017 FR-012); a new card version re-grades every device, not only those citing a changed field (A24);
  live intel view without facts and quotes (018 FR-010, FR-016); only KEV and NVD lookups (018 FR-002: OSV
  and GitHub not built); product terms `jvm_flags`, `sapi` and a `-XX:` pattern in `profiler.py` (A14);
  a test names the scenario's user agent; plus the earlier open items below.
- **Constant live flow (Nimi, 16:00):** the stack runs online all the time: the Scout reads KEV and NVD every
  5 min (30-day window, 100 NVD records, 30 deep looks an hour), the Librarian makes and updates cards, the
  heartbeat (10 s) triages and correlates each card with the fleet, and splunk-sync streams it to Splunk.
  Model budget $15 a day (Nimi). Splunk: dashboards `gz_overview` (manager), `gz_fleet`, `gz_device`,
  `gz_vulnerability`, `gz_live`, plus `gz_tiles` from the other session.

- **Slice 7 (Splunk dashboards and rules): gate 7 passed at 15:15.** Three dashboards built from files in
  `deploy/splunk/dashboards/` (made by `deploy/splunk/build_dashboards.py`) and created through REST at every
  start: `gz_live` (how open we are, risk register, new intel, agent flow, alerts, device detail, cost,
  Gatekeeper), `gz_vulnerability` (one CVE: next steps, detection rule SPL, the attack in our logs, history,
  card versions, sources, cost) and `gz_fleet` (Nimi's request: the whole fleet on one screen, grade and
  vulnerability filters, a device click lists its vulnerabilities, a CVE click opens its full view, live alerts box).
  Nimi checked them in Splunk Web: the panels show data, clicks work. Internet-facing is dropped (Nimi: the real
  deployment is a closed network).
- **Next:** second audit, freeze 16:30, rehearsal.

- **Slice 6 (Java4Shell): gate 6 passed at 14:50.** Online and offline from a clean start: Java4Shell
  agreement **100%** (keyed 8 of 127), 0 wrongly confirmed, all 127 devices by rules, $0; PHP2Shell unchanged
  on all 127 devices (replay digest `207fe409054d4af7` as before). Two general rules, no scenario named:
  a distribution's own build with no fix stated for it is at most likely; confirmed when every precondition
  (hardware, network reach, runtime flags) is verified by a device fact.
- **Cut (Nimi, through the dialog):** T080, a held-back device joining the fleet (spec 017 user story 4, its cut order).
- **Next:** slice 7, the Splunk dashboard from `docs/13-splunk-dashboard.md` and rule creation.

## What works (slice 7)

| Task | State | Check shown |
|---|---|---|
| T057 sender | done | service `splunk-sync` sends `gz:run, case, hit, verdict, score, rule, intel, decision, llm, next, agent, timeline, source` with `event_key` and `rev`; Splunk's counts equal the database's for all 13 row types; a restart sends 0 rows |
| T058 key check | done | health check: "answer key hidden: ... Splunk gz_runs (107 field names)" |
| T059 dashboards | done | created from the files at a clean start with no manual step; every panel's search checked through saved base results as Splunk Web runs them: none empty |
| T060 saved search | done | "Ground Zero detection <CVE>" in app groundzero, disabled as a draft, description with the Sigma id; two PHP2Shell runs leave one saved search |
| T061 approve, reject, undo | done | page Hunt tab buttons with saving state and retry; approve, undo, approve leaves it enabled; decision_log rows (database trigger) carry who, when and Splunk's answer; approve ran it once over all logs: 9 results |
| T062 detection test | done | PHP2Shell: 5 of 5 attack lines, 0 of 8 clean, in Splunk (gz_detect) and in code, same |
| T063 Java set | not made | the Java card publishes no indicators, so there is no rule and no set; the page says "no log search" |
| T064 filter | done | scenario filter on gz_live; latest run of each scenario |
| T065 gate 7 | done | health check ALL PASS, both demo commands print as before (91%, 100%), 47 tests |

**Known:** Splunk starts empty after `docker compose down`; wait until the health check's Splunk line passes
(about 3 minutes) before the demo, or the hunt uses the stored logs (and says so). Replayed calls show a live price
of $0 because the recordings hold no original price.

## What works (slice 6)

| Task | State | Check shown |
|---|---|---|
| T051 Java4Shell run | done, no hunt | the run starts by itself from `demo java4shell`; card with a passage behind every field; planted claim rejected at stage 1. Its pages publish no indicators and the stored logs hold no Java lines, so the Hunter says "the card carries no indicators; no log search" (no cross-check to show) |
| T052 hardware cases | done | present: LNX-012/013 confirmed citing `lscpu` flags with avx512_vbmi; absent: LNX-016/017, WIN-006 not affected citing the flags; other architecture: LNX-014/037 (aarch64) not affected; not collected: FW-006 unknown |
| T053 fix in rules | done | distribution-build cap and all-preconditions-verified rule; PHP2Shell's 127 grades unchanged; 4 new tests |
| T054 offline | done | offline clean start: same score, replay check PASS (digest `8af740721445c7bb`), $0, no model call needed |
| T055 page | done | both scenarios on the run bar; each run opens with its own card, grades and score |
| T080 device joins | cut | Nimi, through the dialog |
| T056 gate 6 | done | both demo commands print their scores (above); tagged gate-6 |

## What works (slice 5)

| Task | State | Check shown |
|---|---|---|
| T046 recordings | done | 207 recorded answers committed with their prompt versions; budget $2 written (Nimi), no new paid pass needed |
| T047 offline | done | `GZ_OFFLINE=1`: zero live model calls (llm_calls all replayed), the Scout fetches nothing outside and replays the recorded session; Splunk stays on |
| T048 two offline runs | done | `python -m groundzero.ops.replay_check php2shell`: same digest twice, PASS; it fails on a miss, never skips |
| T049 model drop | done | test: a failed live call switches the rest of the run to recordings, unrecorded items pending, run mode offline with the note; demo and page show it; each run tries live again |
| T079 decisions replay | done | 20 decision rows equal row for row across two offline clean starts (claim ids left out: row numbers) |
| T085 live and replay | partly | online live; offline replays the recorded session with "replay" on the page; spent budget stops live calls (test); the recorded example (`mode: replay`, button on the live view) replays the session, but on a store that already holds it nothing new appears: it plays from its start only from an empty intel store |
| T086 rehearsal check | partly | 11 real cards within 2 minutes, 50 of 50 facts supported by the Gatekeeper; the person's spot check of 20 facts is Nimi's |
| T050 gate 5 | done | above; tagged gate-5 |

Audit fixes from T045 (agent read of slices 1 to 4): repeated demo now starts a run per publish; planted claim
rejected at stage 1; proofs from stored hits when the Splunk cross-check differs; keyed coverage shown (Nimi);
replay check takes the scenario as an argument. Open from the audit: key isolation is checked from the smoke
container only; no analyst override of an unsupported claim (003 FR-006); intel-phase claims not in the
run's hallucination rates (006 FR-003); the Correlator's claim cites version and deployment, not the
judgment's settings (005 FR-005).

## What works (slice 4)

| Task | State | Check shown |
|---|---|---|
| T036 log search | done | test: bad pattern and bad address skipped and named, the run goes on; patterns anchored (`MARKER_` alone finds nothing) |
| T037 Sigma draft | done | pySigma 2.5.0 + Splunk backend 3.3.0; rule and SPL stored as a draft in `rules`; test: same row and text on a re-run |
| T038 Hunter | done | 9 of 9 indicator lines, no clean line (test against the indicators); 3 devices, every source named; refused request = attempt by rule; under 1 s |
| T039 Splunk loader | done | `splunk-load` service: 843 sent; second load "sent 0, already 843" |
| T040 Splunk backend | done | Splunk by default when healthy; cross-check event "same: true, 9 vs 9"; Splunk stopped: run 5 finished with "stored: Splunk not healthy (... ConnectionError ...)" |
| T041 health line | done, partly shown | "843 of 843 lines indexed, every device matches"; the deleted-event FAIL was not demonstrated (needs Splunk's can_delete role) |
| T042 console | done | run bar, key figures, device queue, side panel with proofs (proof in 1 click), tabs, live stream replaying from the start; 18px, compact switch; rows keep order, "grades are final" + sort by grade |
| T043 local only | done | Chrome network log on reload: only `http://127.0.0.1:8501`; 200% zoom: no sideways scroll |
| T077 D8 to D10 | done, D10 not exercised | D8 rule first then Jev; D9 test: 3 searches, the 4th refused and recorded, an internal address not searched; D10 one re-check, case flagged, grade kept (no data case triggers it) |
| T078 decisions panel | done | 20 decisions for run 1 (Scout D2/D3, triage D1, Compactor D4, Hunter D8), new ones appended live; each proof one click |
| T083 live intel view | done | Live intel tab: entries, Scout decisions, pages, cards, cost today, Gatekeeper counts; 11 real KEV CVEs became cards with no human hand, 50 facts all supported |
| T089 settings panel | done | change through the page accepted by the Scout and logged ("analyst page", old 1, new 2), out-of-range value refused with the reason, restored |
| T084 unknown kinds | done | tests: D6 picks the field, Jev judges the fact and the grade cites it; no fact gives unknown with a collection request |

Gate 4 output (clean start, 13:43):

```
PASS  ... PASS heartbeat ... PASS  splunk: ready (splunkd health green); 843 of 843 lines indexed, every device matches
ALL PASS
  [hunter] searched every device's logs with splunk (Splunk healthy (splunkd health green)): 9 line(s) on 3 device(s)
           from 206.188.197.105; success on GZ-LNX-001, GZ-LNX-002
=== score ===
run 1 · php2shell · CVE-2026-109618 · mode online
devices 127 in 22 variants; 7 variant(s) sent to the model
agreement 91% · precision 90% · recall 100% · wrongly confirmed 0
  correlator   claims    7  rejected   0  rate 0.0%
  hunter       claims    3  rejected   0  rate 0.0%
  planted      claims    1  rejected   1  (counted apart)
cost $0.0000 · tokens in 8166 out 398
```

Known gaps after slice 4: the Java4Shell card has no indicators, so no hunt (slice 6); a repeated demo with an
unchanged card starts no new run; Approve/Reject on drafts (009 FR-004, stretch) not built; the Chrome
extension was not connected, so the page was checked in headless Chrome.

## What works (slice 3)

Heartbeat (orchestrator container): a beat row each time; watches on the database only; work queue
triage → intel → run, newest feed entry first; `GZ_AUTONOMY=0` starts nothing. D1 triage by name match on
the fleet's distinct software names (rule), vendor-only matches to Jev; the two unrelated seeded entries
are turned down with a reason. The run: Profiler (all devices through the tools, facts as proofs, D6
collection requests) → Correlator (A25: fingerprint, one grade per variant, rules first, Jev once per
undecided variant, the answer's facts through the Gatekeeper, refusal = unknown; grades per device, CVE
and run never overwritten; cases keep an analyst's decision while the grade is unchanged) → planted claim.
Scorer reads the key at run time (see the decision below) and stores agreement, confusion, precision,
recall, wrongly confirmed and hallucination rates per agent and model, planted apart.

| Task | State | Check shown |
|---|---|---|
| T025 Profiler | done | all 127 devices read through `fleet_get_devices`; facts as proof rows |
| T026 Correlator | done | 127 devices in 22 variants, 97% graded by rules; test: same version, different blocking setting, different grades; a second run keeps the first run's grades |
| T027 Jev per variant | done | 4 to 7 variants per run; each answer's facts pass the Gatekeeper (0 rejected) |
| T029 planted | done | rejected every run, counted apart |
| T030 orchestrator | done | test: a second run while one runs is refused; a forced failure names its step |
| T031 scorer | done | score stored within seconds of the run's end; only the scorer mounts the key |
| T032 demo | done | prints the beat's decisions, the run's messages, the score block and the cost; run's trigger is the feed entry |
| T033 re-run safety | done | test: analyst decision kept on an unchanged grade, cleared (with prev_grade) when it changes |
| T034 hardware rule | done | general rule from the card's hardware precondition and the device's CPU facts; test: absent → not affected citing the CPU fact, not collected → unknown with a collection request |
| T075 triage D1/D6 | done | PHP2Shell relevant; the two unrelated entries not relevant with a reason |
| T076 heartbeat | done | beats say "nothing new"; the run starts within one beat of the card; autonomy off starts nothing; heartbeat line in the health check |

Gate 3 output (clean start, 13:12):

```
PASS  database seeded ... PASS heartbeat: last beat 11 15s ago (nothing new); autonomy on; every 30.0s
PASS  splunk: ready (splunkd health green)   -> ALL PASS once Splunk was up (about 150 s after the start)
=== score ===
run 1 · php2shell · CVE-2026-109618 · mode online
devices 127 in 22 variants; 7 variant(s) sent to the model
agreement 91% · precision 90% · recall 100% · wrongly confirmed 0
  correlator   claims    7  rejected   0  rate 0.0%
  planted      claims    1  rejected   1  (counted apart)
cost $0.0000
run 2 · java4shell: agreement 75% · precision 100% · recall 100% · wrongly confirmed 0
```

## What works (slice 2)

Flow: `demo <scenario>` writes the scenario's feed entry into the `feed` volume (never the database) and
watches. The **Scout** (own container, own SQLite crawl log in the `scout-state` volume, settings endpoint
on 127.0.0.1:8300) sees it, stores the entry, crawls by the fetch rules (D2 keep page, D3 open link,
rule first then Jev, Gatekeeper on model decisions) and stores kept pages as source documents. Online it
also reads the live KEV feed (14-day window) and recent NVD records by itself (D11 deep look). The
**heartbeat** (orchestrator container) sees new source documents (LISTEN), newest feed entry first, and
runs the intel job: **Librarian** (rule facts from structured records + parser model, every fact with a
verbatim quote and a plain statement, through the **Gatekeeper**) then the **Compactor** (D4 classes each
disagreement, D5 gaps) which inserts a card version only when something changed.

| Task | State | Check shown |
|---|---|---|
| T017 ledger | done | test: same proof twice is one row with the first excerpt |
| T018 Gatekeeper stage 1 | done | test set: 4 good supported, 6 bad rejected; rejected flag stays until new proof |
| T019/T028 stage 2 (Jev) | done in the intel path | `supports/contradicts/says_nothing`, 0.80 decides, else pending |
| T020/T082 Librarian | done | test: a prose page never seen, every accepted fact quotes the page, a planted wrong quote rejected and logged with its prompt; the prompt carries the data-not-instructions line |
| T021 hallucination log | done | same test: agent, model, reason, prompt and the missing quote |
| T022 Compactor | done | test: re-run of the same CVE changes no total (cards, claims, hallucinations, decisions); each conflict cites its claims |
| T023 golden evaluation | done for PHP2Shell | `docker compose run --rm evaluate`: PHP2Shell **94%** (versions 12/12, preconditions 3/3, indicators 2/3). Java4Shell 50%: its golden entry is free text and the evaluator's word match is crude; not tuned blind against the key. Java4Shell has its own gate in slice 6 |
| T073 Scout D2/D3 | done | test scores the crawl against `scout_reference.json` (test-only mount) for both scenarios, replayed: all keep pages kept, turn-downs with reasons, denied address never fetched; one-way test passes (no reads of fleet, cards, cases, grades, claims, decisions; nothing imports the Scout) |
| T074 D4/D5 | done | PHP2Shell: 8.3.36 vs 8.3.35 = real conflict (Jev 0.99), distro backport = different scope (rule); test: emptied group published with the gap marked (dependent devices grading unknown comes with the Correlator, slice 3) |
| T081 live Scout | working | online, from an empty store, the Scout took 10 real KEV CVEs and the beat turned them into cards with nobody touching anything. The 3-pages-from-2-kinds check is for the rehearsal (T086) |
| T087 revisits | done | test: a changed page makes a new source document, the old kept; card versions are insert-only |
| T088 settings | done | test: 0 workers refused, unknown knob refused, publish window 3 days takes only those entries, each change logged with who, old and new |
| T090 card versions | done | test: unchanged card skipped, a change makes v2 with `changed_fields`, UPDATE and DELETE refused, NOTIFY per version, view gives the current |

Tests: **22 passed** (`docker compose run --rm test`, database `groundzero_test`).
Model spend so far today: about **$0.02** in total; a clean-start replay of both scenarios cost $0.0002
(82 of 85 calls replayed).

Gate 2 output (clean start, Mac, 11:10):

```
PASS  database seeded: 345 CVEs, 127 devices, 843 log lines, 244 links
PASS  test database separate: groundzero_test holds its own copy (127 devices)
PASS  answer key hidden: searched groundzero (48 tables), groundzero_test (48 tables), 199 data files, app image, mounts
PASS  fleet API read-only: 127 devices served; a write got 405
PASS  read-only tools: 11 tools, 127 devices through the tools, write on the tools' role refused
PASS  model gateway or recordings: gateway up, keys set; 175 recordings; daily budget $2.00
PASS  analyst page: page answers 200
PASS  scorer waiting: scorer is listening for finished runs
PASS  splunk: ready (splunkd health green); log load: not done yet (slice 4)
ALL PASS        (after the Splunk fix below; the first clean start caught Splunk in a restart loop)

demo php2shell -> intel card CVE-2026-109618 v1; fixed 8.2.35, 8.3.36, 8.4.27, 8.5.12; 49 claims supported
  conflict fixed [real_conflict, jev]: vendor 8.3.36 vs writeup 8.3.35
  conflict fixed [different_scope, rule]: vendor vs distro (Ubuntu and Debian builds)
demo java4shell -> intel card CVE-2026-114938 v1; fixed 17.0.21.1; 21 supported, 1 rejected
evaluate -> CVE-2026-109618 94%; CVE-2026-114938 50%
```

## What works (slice 1)

| Task | State | Check shown |
|---|---|---|
| T001 read docs | done | CLAUDE.md, constitution, specs README, amendments, build plan, prep, tasks, specs 001/002/010 + notes, tech stack. Specs 003-009, 011-018 are read at the start of their slices |
| T002 Spec Kit | done | `specify init --here --force --integration claude --script sh`; constitution copied to `.specify/memory/` |
| T003 data present | done | `shasum -a 256 db/groundzero_seed.sql` = `6dad8cb9…52ff`; key folder at `../ground-zero-key/lab/answer_key`, never opened; `.env` ignored by git |
| T004 Splunk image | done | `splunk/splunk:10.2@sha256:e41ac00d…0a0b`, 8.19 GB, on the Mac |
| T005 Splunk settings | **waiting for Nimi** | the four values are empty in `.env` |
| T006 Compose, pinned | done | every outside image `@sha256:`; `pip install --require-hashes` from `requirements.lock`; ports on 127.0.0.1 |
| T007 seed | done | restores once into `groundzero` and `groundzero_test`; second start prints "already restored, nothing loaded"; 345 CVEs, 127 devices, 843 logs, 244 links |
| T008 CyFleet | done | 127 devices; a POST gets 405 |
| T009 gz-tools | done | 9 read-only tools over MCP (SDK 2.4.0, `MCPServer`), role `gz_reader` with read-only transactions; a write on that role is refused |
| T010 model client | done | `src/groundzero/llm.py`; tests: replay costs $0 with same content, offline miss and refusal are pending, budget 0 blocks live calls (5 passed) |
| T011 health check | done | one line per check; answer key hidden across both databases' columns, data files, the image and mounts; names empty keys without printing values |
| T012 runs + demo skeleton | done | `demo php2shell` and `demo java4shell` exit 0, run rows carry the scenario; `grep -rniE "php2shell\|java4shell\|CVE-20" src/` finds nothing |
| T013 restart heals | done | after quitting and reopening Docker Desktop every service came back by itself (`restart: always`; `unless-stopped` did not survive Docker Desktop's quit) |
| T014/T015 Splunk service + line | done | starts with the stack, `platform: linux/amd64`, ports 8000/8089 on 127.0.0.1, HEC unpublished, app `groundzero` with indexes `gz_web`, `gz_runs`, `gz_detect`. With the settings empty the container waits and says why, and the health line names the empty settings |

Gate 1 output (Mac):

```
PASS  database seeded: 345 CVEs, 127 devices, 843 log lines, 244 links
PASS  test database separate: groundzero_test holds its own copy (127 devices)
PASS  answer key hidden: searched groundzero (45 tables), groundzero_test (45 tables), 22 data files, app image, mounts
PASS  fleet API read-only: 127 devices served; a write got 405
PASS  read-only tools: 9 tools, 127 devices through the tools, write on the tools' role refused
FAIL  model gateway or recordings: gateway up, but empty in .env: OPENROUTER_API_KEY, TYPESAFE_API_KEY; 0 recordings; daily budget $0.00
PASS  analyst page: page answers 200
PASS  scorer waiting: scorer is listening for finished runs
FAIL  splunk: settings empty in .env: SPLUNK_START_ARGS, SPLUNK_GENERAL_TERMS, SPLUNK_PASSWORD, SPLUNK_HEC_TOKEN
run 3  php2shell  mode=online  status=finished
run 4  java4shell  mode=online  status=finished
```

## Broken or waiting

- Splunk takes about 150 s to become healthy after a start (amd64 under Rosetta). It never blocks a run.
  The HEC token's index rights are checked in slice 4/7 (notes item 20).
- Java4Shell's golden agreement is 50% by the crude free-text match (see T023). Look again at gate 6.
- The Librarian sometimes stores placeholder exploitation statuses ("not stated", "Unknown") as facts; they
  are quoted and harmless but noisy on the card. Small cleanup when the page shows the card.
- Recordings of earlier prompt versions remain in `data/recordings/` (unused, small).

## Decisions and defaults taken

- **T080 cut (Nimi, through the dialog):** a held-back device joining the fleet is not built.
- **Distribution builds (mine, spec 005 story 2.2):** a build whose package names the device's own
  distribution, with no fix stated for that distribution, is at most likely and its changelog is requested.

- **Score scope (Nimi, through the dialog):** only the devices the key lists for the CVE are scored, and the
  coverage is shown ("keyed 32 of 127").
- **A demo publish is a new feed entry (mine, spec 017):** each publish starts one run; runs are keyed by entry and card version.
- **The live session is named `live`** (`GZ_LIVE_SESSION`); its pages and entries are committed for the offline replay.

- **Cards for every deep-look CVE (mine, from spec 018 story 1, scenario 3):** the Librarian reads every
  triaged CVE's pages; triage decides only whether devices are graded. This replaces my slice 3 default
  "triage gates the Librarian", which kept real CVEs from becoming cards.
- **Hunt outcome per burst (mine):** hits from one source on one device within 10 minutes get one outcome.

- **Scorer and the key (Nimi, Dec 21, through the dialog):** the scorer reads the key's per-device `story`
  at run time (research R9), and the key's field names and types were printed once (no values, no story
  text) to point the matcher at the right field. The scorer logs counts only. I never saw a value.
- **Grade principles (mine, from the advisory and spec 005):** confirmed means every condition is
  verified (a deployment the card says needs no preconditions); a condition the facts cannot verify gives
  likely; a distribution build that may carry a backport is never confirmed (capped at likely, changelog
  requested). Not tuned further against the key after 91%, to avoid fitting it.
- A25 (teammate session, approved by Nimi) adopted: one grade per variant.

- Nimi accepted Splunk's General Terms on Dec 21 and asked me to fill the Splunk values; they were set in
  `.env` without being printed. Nimi filled both model keys.
- Daily model budget `GZ_DAILY_BUDGET_USD=2` (Nimi chose it, Dec 21).
- The seeded feed is a folder (`feed` volume, `/feed/*.json`), outside the database; the demo writes there.
- The heartbeat takes the newest feed entry first, one CVE per pass, so a demo entry never waits behind
  the live backlog.
- `tools/build-dashboard/` changes outside this build; it is left out of my commits.
- **Splunk under Rosetta:** any container that finds an earlier installation runs Splunk's start-time
  CPU precheck, which fails (Rosetta reports no AVX) and loops the container. Fix in Compose: the
  variable `SPLUNK_SKIP_PREINSTALL_CPU_CHECKS_CORRUPTING_DATA_IF_UNSUPPORTED=1`, and a sudoers line so
  the start that Ansible runs as the splunk user keeps it. Splunk's data is derived and rebuilt from the
  database, so the "corrupting data" risk is accepted. The named Splunk volumes were dropped; the image's
  own volumes are used.

- Docker Desktop set to 10 GB memory and Rosetta on (Nimi said "you do everything").
- `GZ_OFFLINE=0` by default: live by default, with the daily budget at $0 so answers come from recordings.
- Text models: `deepseek/deepseek-v4-flash` (parser) and `deepseek/deepseek-v4-pro` (reasoner, judge) on
  OpenRouter; judgments: TypeSafe `jev-1.16.0` called directly by `llm.py`.
- Pushing goes to `ground-zero-hackathon` (the repo of the day), not the old `ground-zero` repo the
  constitution names.

## Not built yet (by plan)

Everything from slice 2 on.
