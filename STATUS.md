# STATUS

Updated at the end of every slice. Read this first in a new session.

## Now

- **Slice 3 (grades, score, heartbeat): gate 3 passed at 13:15** on a clean start. `demo php2shell`
  publishes the entry; the beat triages it, the Librarian builds the card, the beat starts the run; agreement
  **91%**, precision 90%, recall 100%, **0 wrongly confirmed**, $0 on replay. Java4Shell: 75% (its gate is slice 6).
- **Next:** slice 4, hunt, Splunk search and page (T036 to T043, T077, T078, T083, T089, T084).
- **Slice 2 (intel card): gate 2 passed at 11:45**, ahead of the 1:10 PM gate. Health check ALL PASS
  after a full `docker compose down` and `up` (Splunk healthy in about 150 s).
- **Next:** slice 3, the run (triage D1, Profiler, Correlator, Gatekeeper stage 2 in grades, planted
  claim, orchestrator graph, scorer, heartbeat beats and queue, demo prints the score). Tasks T025 to T035,
  T075, T076 in `specs/001-ground-zero-demo/tasks.md`.

## Commands

```
docker compose up -d --build          # start everything
docker compose run --rm smoke         # health check, one line per check
docker compose run --rm demo php2shell
docker compose run --rm demo java4shell
docker compose run --rm test          # pytest on the test database groundzero_test
```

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
