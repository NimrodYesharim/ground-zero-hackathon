# Tasks: Ground Zero hackathon rebuild

**Input**: `docs/05-build-plan.md` (slice order and S-numbers), the specs 002 to 017, `specs/AMENDMENTS.md`
(where it differs from a spec, it wins), `docs/constitution.md`.
**Written**: 2026-12-20, new for the rebuild. The test build's task list is not reused.
**Day**: Mon 2026-12-21, 10:00 AM to 8:45 PM, one Apple silicon Mac.

## Format

`- [ ] T### [P?] [S-number] What to build, in which file · spec and requirement · **Done when:** the check`

- **[P]**: can run alongside the task before it (different files, no dependency).
- **[S-number]**: the task in `docs/05-build-plan.md`. `Gate n` is a slice's gate, `Extra n` an item
  under "If a gate passes early", `Freeze` the last block of the day.
- T073 to T080 were added later on Dec 20 for spec 017, T081 to T089 for spec 018, and T090 for card versions (A24). They sit in their slices, out of number order.
- Amendment items are written `B-T061` and so on, so they are never mixed up with this list's ids.
- A task is ticked only when its done-when check has run on the Mac and its output has been shown.
  At every gate, run the health check and the demo commands, update `STATUS.md`, commit and push.
- File paths follow the layout in `plan.md`. Splunk code goes in `src/groundzero/splunk/`, Splunk
  configuration and the dashboard definition in `deploy/splunk/`.
- Nothing in code names a scenario, a CVE or a product (A14). Scenario facts are data under
  `data/sources/<scenario>/`, `data/recordings/<scenario>/` and `data/detection/`.

---

## Slice 0: Setup (10:00 to 10:20)

- [ ] T001 [S0.1] Read `CLAUDE.md`, `docs/constitution.md`, `specs/README.md`, `specs/AMENDMENTS.md`, `docs/05-build-plan.md`, specs 002 to 016 and `specs/010-splunk/notes-from-test-build.md` · all · **Done when:** Claude Code lists what it read and names the three hard rules it will check most: answer key, proof before claim, scenario as data
- [ ] T002 [S0.2] Initialise Spec Kit in the repo and adopt `docs/constitution.md` as `.specify/memory/constitution.md` · constitution · **Done when:** the Spec Kit commands are listed
- [ ] T003 [S0.3] Check what the pull brought: `db/groundzero_seed.sql` and `data/`. Fetch the answer key folder outside this repo without opening it, as the start prompt says. Create `.env` from `.env.example` · A4, C3 · **Done when:** `shasum -a 256 db/groundzero_seed.sql` prints `6dad8cb9…52ff`; the key folder's path is outside the repo; `git status` shows no `.env`
- [ ] T004 [P] [S0.3] Make sure the Splunk image `splunk/splunk:10.2` (8 GB, Intel only) is on the Mac, pulled by its digest · 010 assumptions · **Done when:** `docker images --digests splunk/splunk` shows digest `sha256:e41ac00d…0a0b`. Best done on Dec 20 on home Wi-Fi
- [ ] T005 [S0.4] Nimi fills Splunk's two acceptance settings, a Splunk password and the log-input token into `.env` after reading Splunk's terms. The builder does not see, set or print them · 010 FR-003, FR-004 · **Done when:** Nimi says the four values are set

## Slice 1: Platform skeleton (10:20 to 11:30) · specs 002, 010

- [ ] T006 [S1.1] `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.gitattributes`, `.env.example`: one app image, third-party images pinned by digest, Python packages from a hashed lock file, ports on `127.0.0.1`, `lab/` and the key kept out of every image, safe defaults with Splunk's settings empty · 002 FR-001, FR-007, FR-009; B-T065 · **Done when:** `docker compose up -d --build` starts with no error; every `image:` line has `@sha256:`; the install step uses `--require-hashes`
- [ ] T007 [S1.2] Seed step in a one-shot container: restore `db/groundzero_seed.sql` with `psql` into the empty `groundzero` database once, then make `groundzero_test` from it · 002 FR-002; A4; B-T067; C1 · **Done when:** after two starts, counts are 345 or more CVEs, 127 devices, 843 log lines, and no table has doubled
- [ ] T008 [P] [S1.3] Mock CyFleet API, read-only: list, detail, links, in `src/groundzero/fleet/cyfleet_api.py` · 002 FR-004 · **Done when:** list returns 127 devices; a POST, PUT or DELETE is refused
- [ ] T009 [S1.4] gz-tools server with read-only tools on the read-only role `gz_reader`, in `src/groundzero/tools/mcp_server.py`. No agent ever gets the full-rights role · 002 FR-006; B-T062; constitution III · **Done when:** each tool answers; a write through the tools' connection fails as a read-only transaction
- [ ] T010 [P] [S1.5] Model client `src/groundzero/llm.py` and gateway config `deploy/litellm.yaml`: call by role, log tokens, cost and stop reason per call, record and replay under `data/recordings/<scenario>/`, refusal and offline miss become "pending" · 002 FR-005; A5, A11 · **Done when:** a test replays a recorded call for $0 with the same content
- [ ] T011 [S1.6] Health check `src/groundzero/ops/smoke.py`, one PASS or FAIL line per check: seeded counts, answer key hidden across every runtime table, every shipped data file and every image, CyFleet, tools, gateway, page. When online, a missing gateway or model key is named · 002 FR-003; B-T063, B-T094, B-T093 · **Done when:** `docker compose run --rm smoke` prints one line per check and exits 0
- [ ] T012 [S1.7] Runs and run events in use, each run row carrying its scenario; demo command `src/groundzero/ops/demo.py` takes a scenario name, starts a run, runs an empty graph and exits · 007; A14 · **Done when:** `demo php2shell` and `demo java4shell` both exit 0 and the runs show their scenario; `grep -rniE "php2shell|java4shell|CVE-20" src/` finds nothing
- [ ] T013 [S1.8] Every service waits for a healthy database and retries its connection, the scorer included · C2 · **Done when:** after restarting Docker Desktop, every service is healthy again with no manual step
- [ ] T014 [P] [S1.9] Splunk service in `docker-compose.yml`: pinned digest, `platform: linux/amd64`, web and management ports on `127.0.0.1`, event collector unpublished, indexes `gz_web`, `gz_runs`, `gz_detect` and app `groundzero` from `deploy/splunk/`, settings from `.env`. No other service waits for its health · 010 FR-001 to FR-005 · **Done when:** `docker compose ps` shows Splunk healthy within 5 minutes of the start, or the next task's line fails with the reason while every other line passes
- [ ] T015 [S1.9] Splunk line in the health check: ready; or the names of the empty settings (never their values); or why it is not ready · 010 FR-012; B-T076 · **Done when:** with the settings empty the line fails and names them, and every other line is unchanged
- [ ] T016 [Gate 1] Run the health check and both demo commands on the Mac and show the output. If only the Splunk line fails, follow "If Splunk does not start on the Mac" in the plan and go on · 002 SC-001, SC-002 · **Done when:** all PASS, or all PASS but Splunk with the plan's step taken; `STATUS.md` updated; pushed

## Slice 2: Intel card (11:30 AM to 1:10 PM) · specs 003, 004, 017

- [ ] T017 [S2.1] Evidence ledger `src/groundzero/evidence/ledger.py`: proofs and claims, safe to repeat; storing a proof again never overwrites its excerpt; command-output proofs stored in full · 003 FR-001, FR-002; B-T089, B-T088 · **Done when:** a test stores the same proof twice and finds one row with the first excerpt
- [ ] T018 [S2.2] Gatekeeper stage 1 `src/groundzero/evidence/gatekeeper.py`: proof exists, same subject, value present, versions compared as versions; a rejected claim's flag stays until new proof arrives · 003 FR-003, FR-006; B-T092 · **Done when:** the test set's bad claims are all rejected and no good one is; a test shows the flag staying
- [ ] T019 [S2.3] Scout `src/groundzero/intel/scout/`, working on its own from the seeded feed (outside the database) and the seeded pages, reached only through the manifests and their links, using `data/intel/crawl_policy.json`; writes feed entries and source documents, reads nothing back; no live crawling; safe to repeat · 004 FR-001, FR-002; A7, A19, A22; 017 FR-005, FR-016, FR-024 · **Done when:** a published feed entry is stored with its start page; a second run adds nothing
- [ ] T020 [S2.4] Librarian `src/groundzero/intel/librarian/`: exact rule facts first, then model extraction with cited passages; the prompt says passage text is data and its instructions are ignored; the intel reference is never a source or in a prompt · 004 FR-003; B-T095; A12 · **Done when:** every proposed field cites a passage; the recorded prompt contains the data-not-instructions line and no reference content
- [ ] T021 [S2.5] Hallucination log with agent, model, reason and the prompt; its "missing" field holds the missing or contradicting proof · 003 FR-005; B-T090 · **Done when:** a rejected field appears there with its prompt and the proof it lacked
- [ ] T022 [S2.6] Compactor `src/groundzero/intel/compactor.py`: card from supported fields, each conflict citing its claims, card announced on the event stream; re-running the same CVE adds no duplicate card or hallucination row · 004 FR-004, FR-006; B-T096, B-T080 · **Done when:** the card is stored within 60 seconds; a test runs twice and the totals are unchanged
- [ ] T023 [S2.7] Evaluation of the finished card against `data/intel/golden_record.json`, never shown to a model · 004 FR-005; A12 · **Done when:** agreement 90% or more on versions, preconditions and indicators
- [ ] T073 [S2.8] Scout decisions D2 and D3 in `src/groundzero/intel/scout/decide.py`: is a page worth keeping, which links to open; crawl policy before any model; each decision in the decision log and, when a model made it, a claim through the Gatekeeper; scored against `data/intel/scout_reference.json` in a test only; a test that the Scout reads no fleet, card, case, grade, claim or decision and that nothing calls it · 017 FR-009 to FR-016, FR-021, FR-024, SC-003, SC-009; A17, A19, A22 · **Done when:** the five PHP2Shell pages are kept, at least two of the three others are turned down with a reason, the denied address is never opened, and the one-way test passes
- [ ] T074 [S2.9] Compactor decisions D4 and D5 in `src/groundzero/intel/compactor.py`: class each disagreement between sources, and decide whether the card is good enough or is published with a gap marked · 017 FR-009 to FR-012, SC-004; A22 · **Done when:** PHP2Shell's two disagreements are classed as one real conflict and one different scope; a test with an emptied group publishes the card with the gap marked, the dependent devices grade unknown, and nothing asks the Scout
- [ ] T081 [S2.10] Live Scout in `src/groundzero/intel/scout/`: on its own schedule reads live KEV (14-day backfill), recent NVD records and `data/intel/feeds.json`; D11 (deep look or record only, thresholds in the crawl policy) and D12 (which CVE a page is about); NVD, CVE.org, OSV and GitHub advisory lookups; reference links as candidates; fetch rules in the order of 018 FR-003, one hop to unlisted hosts from official records only, proposed hosts recorded; HTML to text with code dropped; every fetch recorded · 018 FR-001 to FR-005, FR-013, FR-014; 017 FR-024; A23 · **Done when:** online, for one real KEV CVE at least three pages from two kinds of source are kept that were nowhere in the repo; a private address, a denied host and a non-http address are never fetched
- [ ] T082 [S2.11] Librarian reads any page with the parser role into the fixed card schema, every fact with a verbatim quote; structured-record rules give claims in the same form; stage 1 rejects a quote not in the page; unknown precondition kinds kept with their quote · 018 FR-006 to FR-009 · **Done when:** on an article in prose it has never seen, every accepted field quotes the page and a planted wrong quote is rejected and logged with its prompt
- [ ] T090 [S2.12a] Card versions in the database: `intel_cards` keyed by CVE and version, insert-only (UPDATE and DELETE refused), version and `changed_fields` set by trigger against the previous version, an unchanged card skipped, NOTIFY `intel_card` with the changed fields, view `intel_cards_current`; the Compactor only inserts; tools and triage read the view · data-model.md intel_cards; A24; 018 FR-015, FR-016 · **Done when:** a test inserts a card, the same card again, then one with a new fixed version: two versions exist, the second names only `fixed`, one notice per version, and an UPDATE is refused
- [ ] T087 [S2.12] Revisits: the Scout's revisit list in its own crawl log, every feed, record and kept page fetched again on the crawl policy's schedule; a changed hash makes a new source document; the next beat sends it through the Librarian, Gatekeeper and Compactor; the card is versioned, never overwritten; only devices resting on a changed field are graded again; freshness strip on the page · 018 story 1b, FR-015, FR-016, SC-008; 017 story 4 scenario 2, FR-024 · **Done when:** a seeded page edited in a test reaches the card within one revisit, the old version is kept, and only the dependent devices change grade
- [ ] T088 [S2.13] Scraper settings: `data/intel/scout_settings.json` with the defaults of 018 story 2b (publish window, workers, host delay, feeds, intervals, deep-look thresholds, caps, `follow_official_refs` off, models per role, mode), validated on load and change, read by the Scout each cycle; the Scout's own settings endpoint; each change logged with who, when, old and new · 018 story 2b, FR-017, SC-009 · **Done when:** a test sets the publish window to 3 days and the next cycle takes only those entries; 0 workers is refused
- [ ] T024 [Gate 2] One PHP2Shell card with a source passage behind every field, built from pages the Scout chose; health check and both demo commands still pass · 004 SC-001, SC-002 · **Done when:** output shown; `STATUS.md` updated; pushed

## Slice 3: Grades, score and heartbeat (1:10 to 3:05 PM) · specs 005, 006, 007, 017

- [ ] T025 [S3.1] Profiler `src/groundzero/fleet/profiler.py` through the tools: device facts as proofs, facts that were not collected marked so · 005 FR-001 · **Done when:** every one of the 127 devices has its facts as proofs
- [ ] T026 [S3.2] Correlator rules `src/groundzero/correlation/correlator.py`: version in range, fixed release, backported build, blocking setting, missing module, unreachable, hidden version; devices grouped into variants by the fingerprint of A25 and graded once per variant, each grade copied to its devices as cases citing their own proof; rule trace stored; grades kept per device, CVE and run, never overwritten by the next run; the share of model-decided grades reported, with the device and variant counts · 005 FR-002, FR-003, FR-004, FR-006 to FR-009; A25; B-T081, B-T097 · **Done when:** 80% or more of devices graded by rules alone; a test shows two devices on the same version with different blocking settings getting different grades; after a second run, the first run's grades are still there
- [ ] T027 [S3.3] Jev judgment for unverified preconditions, asked once per undecided variant (A25); a "yes" and a "no" are both model claims that must pass the Gatekeeper before the grade is set; a refusal means unknown · 005 FR-005; B-T061 · **Done when:** every model-made grade has a supported claim, including "not affected" ones
- [ ] T028 [S3.4] Gatekeeper stage 2 as one typed Jev judgment: supports, contradicts or says nothing; 0.80 or more decides, otherwise pending. A grade whose fact claims were rejected does not stand unchanged · 003 FR-004 as amended; A9; B-T064, B-T087 · **Done when:** a paraphrased proof is decided, a refusal stays pending, and a test shows a grade changing when its fact claim is rejected
- [ ] T029 [S3.5] Planted claim `src/groundzero/evidence/planted.py`: labelled, one per run, on in every demo run (switch for checks only), counted once and apart from real agents in every rate · 003 FR-008; B-T100, B-T079 · **Done when:** rejected in every run, and the per-agent rates leave it out
- [ ] T030 [S3.6] Orchestrator graph `src/groundzero/orchestrator.py`: a saved event per step, each step's work committed as it goes, grade events emitted as they happen; a failed run records the step that failed; one run at a time · 007 FR-001, FR-002; B-T070, B-T072 · **Done when:** a second run while one is running is refused; a forced failure names its step on the run
- [ ] T031 [S3.7] Scorer service `src/groundzero/scoring/score.py`: the only container that mounts the key, read-only; waits for the database; listens for finished runs; precision and recall per grade; hallucination rates per agent and model with the planted claim apart; a score event · 006 FR-001 to FR-003; B-T091, B-T070 · **Done when:** the score is stored within 10 seconds of the run's end; no other container mounts the key (`docker compose config` shows it)
- [ ] T032 [S3.8] Demo command publishes the scenario's feed entry into the seeded feed, never into the database, and then only watches: it prints the beat's decision, agent messages while the run goes, then the score block and the cost. It calls no pipeline step · 006 FR-004, 007 FR-003; 017 FR-006; A18, A22; B-T071, B-T073 · **Done when:** one command prints messages live and ends with the score block, and the run row's trigger is the feed entry
- [ ] T033 [S3.9] Re-run safety: no duplicate rows; analyst decisions kept on cases whose grade did not change · 001; B-T068 · **Done when:** a test on the test database runs twice and keeps a decision on an unchanged grade
- [ ] T034 [S3.10] Hardware precondition rule from the device's CPU facts, written as a general rule: feature present, absent, flags not collected · 014 FR-002; A14 · **Done when:** absent gives not affected citing the CPU fact; not collected gives unknown with a collection request
- [ ] T075 [S3.11] Profiler decisions D1, D6 and D7 in `src/groundzero/fleet/profiler.py`: triage, after the Scout stored an entry and before the Librarian (does this CVE concern this fleet; a fleet change checks a stored "not relevant" entry again without the Scout); choose the facts the card's preconditions need; read raw output with the parser role when no pattern does, citing the excerpt · 017 FR-009 to FR-014; A22 · **Done when:** the PHP2Shell entry is relevant and the two unrelated entries are not, each with a reason; a precondition with no collectable fact becomes a collection request; a model-read value cites its excerpt and is supported
- [ ] T076 [S3.12] Heartbeat in `src/groundzero/beat.py`, run by the orchestrator service: a beat row every time, the watches on the database only (stored entries, new source documents for CVEs with a card, the fleet, pending items, contradictions), the work queue with its triggers, the decision log, `GZ_AUTONOMY`, `GZ_BEAT_SECONDS`, `GZ_DAILY_BUDGET_USD` (0 by default), the two unrelated feed entries as data in the seeded feed, and a heartbeat line in the health check. A beat never calls the Scout · 017 FR-001 to FR-008, FR-010, FR-017, FR-018, FR-023, FR-024, SC-001, SC-002; A18, A21, A22 · **Done when:** with nothing new, beats say so; after the feed entry is published and the Scout stored it, the run starts within one beat; the two unrelated entries are turned down by triage with a reason; with the switch off nothing starts
- [ ] T035 [Gate 3] `demo php2shell` publishes the feed entry, the run starts by itself and prints a score; health check and both demo commands pass · 005 SC-001, SC-002; 006 SC-001 · **Done when:** agreement 90% or more and 0 wrongly confirmed shown; `STATUS.md` updated; pushed

## Slice 4: Hunt, Splunk search and page (3:05 to 4:55 PM) · specs 008, 009, 010, 017

- [ ] T036 [S4.1] Log search tool on stored logs in `src/groundzero/hunt/search.py`: invalid patterns and addresses skipped and named in the run, patterns anchored to the whole file name, a search cap reported when it cuts results · 008 FR-001, FR-004; B-T069, B-T084 · **Done when:** a bad pattern does not crash a run and is named in it
- [ ] T037 [S4.2] Sigma rule from the card's indicators and its SPL text through pySigma, pinned, in `src/groundzero/hunt/sigma.py`; field names mapped to the stored column names; stored as a draft · 008 FR-003; 012 FR-001; notes 30, 31, 35 · **Done when:** the SPL text is stored as a draft and is the same on a re-run
- [ ] T038 [S4.3] Hunter `src/groundzero/hunt/hunter.py`: searches all devices; hits stored as proofs and claims through the Gatekeeper; success versus attempt decided by more than the status code; every source address named; hits on devices graded not affected flagged as contradictions; hit events as they happen · 008 FR-002; B-T086, B-T084, B-T085, B-T070 · **Done when:** every indicator line found, no clean line hit, under 10 seconds
- [ ] T039 [S4.4] Splunk log loader, one-shot `src/groundzero/splunk/load.py`: the 843 stored lines into `gz_web`, source type `gz:web`, same fields and `log_id`, only ids the index does not hold · 010 FR-005, FR-006; B-T067 · **Done when:** Splunk holds 843 lines; a second load prints that it added nothing
- [ ] T040 [S4.5] Splunk backend in the search interface: same row shape, all-time range, Splunk by default when healthy, stored logs when not, and a cross-check of every Splunk search against the stored-log search; proofs point at the stored line and record backend, search text and search id; the run records its backend and why · 010 FR-007 to FR-011, FR-013 · **Done when:** the run's cross-check event shows the same `log_id` set from both; with Splunk stopped, the run finishes and says "stored logs" with the reason
- [ ] T041 [S4.5] Health check's Splunk line also compares lines indexed with lines stored, per device · 010 FR-012 · **Done when:** PASS with "843 of 843"; a deleted Splunk event turns it to FAIL naming the device
- [ ] T042 [S4.6] Analyst page `src/groundzero/web/`, built as a console: run bar with scenario and search backend, key figures, device queue with side panel, intel card, Gatekeeper, hunt with the SPL text, score; live stream with replay from the start; switch between the latest run of each scenario; 18px by default with a compact switch; opens on the device queue; rows keep their order during a live run, and at the end it says the grades are final and offers a sort by grade · 009 FR-001 to FR-003, FR-006; A8; B-T077 · **Done when:** any proof is reached in two clicks or fewer
- [ ] T043 [S4.7] Page loads nothing from outside the machine; readable at projector size; the layout holds at 200% zoom; top exposed devices link to their proof · 009 FR-005, SC-002; B-T098 · **Done when:** the browser's network panel shows no outside request
- [ ] T077 [S4.8] Hunter decisions D8 to D10 in `src/groundzero/hunt/hunter.py`: the outcome of a hit from its line and the neighbouring lines, whether a new address or file name is worth a search on all devices (three at most), and a re-check when a successful hit contradicts a grade · 017 FR-009 to FR-012, FR-018; B-T086, B-T085 · **Done when:** each outcome is a claim that cites its lines; a fourth follow-up search is refused and recorded; a contradiction causes exactly one re-check
- [ ] T078 [S4.6] Page: the last beat on the run bar and a decisions panel that fills live, each row with agent, question, answer, rule or model, action and a link to the proof · 017 FR-020 · **Done when:** during a run the panel fills without a reload, and any decision's proof opens in one click
- [ ] T083 [S4.9] Live intel view on the page: each CVE the Scout took and why, its pages kept and turned down, each fact with quote and verdict, the card, the triage answer and any grades, filling live; "live" on the run bar, the cost so far, the Gatekeeper's counts in place of a score · 018 FR-010, FR-011 · **Done when:** online, with nobody touching anything, a real CVE goes from feed entry to card on the page
- [ ] T089 [S4.11] Settings panel on the page: every setting with its value, editable, refusals with the reason, the whitelist and the budget shown read-only, changes sent to the Scout's settings endpoint · 018 story 2b, FR-017 · **Done when:** a change on the panel shows in the Scout's next cycle and in the change log
- [ ] T084 [S4.10] Unknown precondition kinds graded: D6 picks the device fact, the Correlator decides with a Jev judgment citing it, unknown with a collection request when no fact exists · 018 FR-008; 017 D6 · **Done when:** a test card with an unknown kind grades every device with a cited reason or unknown
- [ ] T044 [Gate 4] Five-minute script end to end on the page, with the decisions shown live; the hunt's search gives the same hits in Splunk · 008 SC-001; 010 SC-001 · **Done when:** output shown; `STATUS.md` updated; pushed
- [ ] T045 [Checkpoint] Audit slices 1 to 4 against specs 002 to 010 and the amendments, requirement by requirement; fix gaps before anything new · C4 · **Done when:** a list of each requirement with met or fixed is in `STATUS.md`

## Slice 5: Offline and recordings (5:05 to 5:35 PM) · spec 007

- [ ] T046 [S5.1] Freeze the prompts. One recording pass for PHP2Shell, with Nimi's yes and a cost estimate unless a budget is written in `docs/08-prep-today.md` · 007 FR-005; constitution VI · **Done when:** recordings under `data/recordings/php2shell/` are committed with the prompt versions that made them
- [ ] T047 [S5.2] Offline mode blocks every outside call, in the model client and in the Scout; Splunk is local and stays on · 007 FR-004; constitution VII · **Done when:** a run with Wi-Fi off finishes
- [ ] T048 [S5.3] Two offline runs from a clean start. Tests for identical scores and zero offline misses fail, they never skip · 007 SC-002, SC-003; B-T074 · **Done when:** same score twice, $0, zero offline misses
- [ ] T049 [S5.4] If the model service drops mid-run, the run continues on recordings or leaves items pending, and the run and the page say so; the mode is not fixed at the start · 001; B-T078 · **Done when:** the test passes
- [ ] T079 [S5.3] The decisions replay: two offline runs make the same decisions, read from the decision log. A decision with no recording fails the test, it never skips · 017 FR-013, SC-006 · **Done when:** the two runs' decision logs are equal row for row
- [ ] T085 [S5.5] Live by default, offline as the net: online uses live feeds, pages and calls; offline replays the rehearsal's recorded live session with "replay" on the page; a spent budget stops live calls and says so ; a named recorded example the presenter can start from the page (`mode: replay` with the session's name), labelled "recorded example" with its date; the first one recorded at gate 4 · 018 story 4, FR-012, FR-014, SC-010 · **Done when:** with Wi-Fi off the live view replays and says "replay"; the recorded example plays end to end from the page at $0; both scored scenarios still score
- [ ] T086 [Freeze] Rehearsal check of live intel: from an empty intel store and no human action, three real CVEs have cards within 15 minutes; a person spot-checks 20 accepted facts against their pages · 018 SC-001, SC-004 · **Done when:** three cards, 19 or more of 20 facts correct, session recorded for the offline replay
- [ ] T050 [Gate 5] The definition of done for the day is met on PHP2Shell · CLAUDE.md · **Done when:** output shown; `STATUS.md` updated; pushed; commit tagged

## Slice 6: Second exploit, Java4Shell (5:35 to 6:05 PM) · specs 014, 017

- [ ] T051 [S6.1] Publish Java4Shell's feed entry with `demo java4shell`: the run starts by itself, online, on its seeded pages. Its hunt runs in Splunk like PHP2Shell's · 014 FR-001; 010 SC-001 · **Done when:** card stored with a passage behind every field, the planted claim rejected, and the run's cross-check event shows equal hit sets
- [ ] T052 [S6.2] Check the three hardware cases on real devices from the run · 014 FR-002 · **Done when:** present gives confirmed or likely with the CPU fact as proof; absent or another architecture gives not affected citing the CPU fact; not collected gives unknown
- [ ] T053 [S6.3] Fix what the run shows, in data and rules only. A code change must leave PHP2Shell's result unchanged · A14 · **Done when:** both demo commands pass and PHP2Shell's score is unchanged
- [ ] T054 [S6.4] One recording pass for Java4Shell, with Nimi's yes and a cost estimate, then an offline run · 007 FR-005 · **Done when:** the same score offline, $0
- [ ] T055 [S6.5] The page switches between the two runs · 009; A14 · **Done when:** both runs open, each with its own card, grades and score
- [ ] T080 [S6.6] A device that the mock CyFleet API held back joins the fleet, released as data; the next beats profile and grade it against every open card · 017 user story 4, SC-005 · **Done when:** it is graded within two beats and no other device's case changes
- [ ] T056 [Gate 6] `demo java4shell` and `demo php2shell` both print their scores · 014 SC-001 · **Done when:** Java4Shell agreement 90% or more with 0 wrongly confirmed, PHP2Shell unchanged; `STATUS.md` updated; pushed; commit tagged

## Slice 7: Splunk dashboard and rule creation (6:05 to 6:50 PM) · specs 015, 016

- [ ] T057 [S7.1] Sender `src/groundzero/splunk/publish.py`, a one-shot that reads through the read-only role and writes to `gz_runs` through the event collector: the rows `gz:run`, `gz:case`, `gz:hit`, `gz:verdict`, `gz:score`, `gz:rule` with run, scenario and CVE, each with `event_key` and `rev`; runs after the score is stored and after each decision; never blocks a run; sends no answer-key value · 015 FR-003 to FR-009; B-T099 · **Done when:** for the latest run, the counts in Splunk equal the database's; sending twice adds nothing
- [ ] T058 [S7.1] The health check's "answer key hidden" line also searches `gz_runs` for answer-key field names · 015 FR-006 · **Done when:** the line passes and lists `gz_runs` among what it searched
- [ ] T059 [S7.2] Dashboard definition `deploy/splunk/dashboard.json` with the panels of spec 015, created or replaced through REST by a one-shot at start, never by hand · 015 FR-001, FR-002 · **Done when:** it opens with exposure by grade, hunt hits by device, Gatekeeper decisions with the planted claim's rejection, and the score filled, matching the database
- [ ] T060 [S7.3] Saved search per scenario's CVE through REST in app `groundzero`, named from the run's data, disabled as a draft, description with the Sigma rule id; a re-run updates a draft and never touches an approved one · 016 FR-001 to FR-003, FR-008 · **Done when:** the saved search is in Splunk, disabled; two runs leave one saved search
- [ ] T061 [S7.4] Approve, reject and undo for rules on the page, with a saving state and a retry; decision log with who, when and Splunk's answer; a sync step makes Splunk's state follow the database at start, after each decision and after each new rule. Approve enables and runs the search once over all logs; reject and undo disable; nothing deletes · 016 FR-004 to FR-007, FR-012; 013 FR-003; A15; B-T075, B-T098 · **Done when:** approve, undo, approve leaves the saved search enabled within seconds and three rows in the decision log
- [ ] T062 [S7.5] Detection test on the recorded set: load `data/detection/<cve>.jsonl` into `gz_detect` once, run the rule there and on stored logs, compare with the labels, store both results · 016 FR-009, FR-010; 012 FR-002, SC-001 · **Done when:** PHP2Shell fires on 5 of 5 attack lines and 0 of 8 clean lines, in both
- [ ] T063 [S7.5] Java4Shell detection set as data, only if Nimi wants it: labelled lines made from its card's published indicators and checked by a person. Without it the test is skipped, the page says so and the rule cannot be approved · 016 edge cases; 014; B-T083 · **Done when:** either the set exists and T062's check passes for Java4Shell, or the page shows "no recorded set" on its rule
- [ ] T064 [S7.6] Dashboard scenario filter and the latest run of each exploit · 015 FR-005, FR-009 · **Done when:** switching the filter changes every panel to that scenario's run
- [ ] T065 [Gate 7] Dashboard shows the latest run of both exploits, an approved rule is enabled in Splunk, and the health check and both demo commands print what they printed before · 015 SC-001 to SC-004; 016 SC-001 to SC-004 · **Done when:** output and a screenshot shown; `STATUS.md` updated; pushed

## Extras: only when a gate passes early, in this order

- [ ] T066 [Extra 1] Devil's Advocate `src/groundzero/correlation/advocate.py` on three traps: backported fix, blocking setting, hardware. Rule checks first; a disproof claim with no value still passes the Gatekeeper, with no duplicate claim · 011 FR-001, FR-002; B-T082 · **Done when:** no trap device ends confirmed and agreement does not drop
- [ ] T067 [Extra 2] Narrator `src/groundzero/report/narrator.py`: write-up and VEX for the run; every statement line cites supported claims; the report shown belongs to its run; approve, reject and undo logged · 013 FR-001 to FR-003; B-T066, B-T101 · **Done when:** a test checks every line of the write-up for supported citations
- [ ] T068 [Extra 3] Money and hallucination figures on the score view · 006 FR-003 · **Done when:** the figures match the database

## Freeze and finish (6:50 to 8:45 PM)

- [ ] T069 [Freeze] Second audit against all specs and the amendments, requirement by requirement; fix gaps; page polish at projector size · C4 · **Done when:** the list of requirements with their state is in `STATUS.md`
- [ ] T070 [Freeze] Feature freeze at 7:15 PM. Fixes only from here · plan · **Done when:** the freeze commit is tagged
- [ ] T071 [Freeze] Rehearsal 1 online from a clean start; rehearsal 2 with Wi-Fi off; record the backup video · CLAUDE.md definition of done · **Done when:** both rehearsals give the same scores, the offline one at $0
- [ ] T072 [Freeze] Final clean start, health check, both demo commands, dashboard opened; update `STATUS.md`; push and tag · all · **Done when:** output shown and the tag is on GitHub

---

## Dependencies

- Slice order is fixed: 0, 1, 2, 3, 4, checkpoint, 5, 6, 7, extras, freeze. A slice starts after its gate's predecessor is green, except that a failing Splunk line never blocks: follow "If Splunk does not start on the Mac" in the plan.
- T039 to T041 need T014. T057 to T065 need T039 and T040. T061 needs T042's page.
- T054 needs T046's frozen prompts. T062 needs T037's rule.
- T076 (heartbeat) needs T030 (orchestrator) and T012 (runs). T076 also needs T075 (triage, D1). T073 needs T019. T074 needs T022. T075 needs T019 and T025. T077 needs T038. T078 needs T042 and T076. T079 needs T046. T080 needs T076. T081 needs T019 and T073. T082 needs T020 and T018. T083 needs T042 and T081. T084 needs T075 and T026. T085 needs T047 and T081. T086 needs T085. T087 needs T081, T082, T076 and T090. T090 needs T022 (Compactor). T088 needs T081. T089 needs T042 and T088.
- Cuts follow the plan's cut list, each Nimi's call. Never cut: proof behind every claim, the planted claim's rejection, the isolated scorer, the offline run, the one-way stream.

## Parallel work

- Slice 1: T008, T010 and T014 touch different files and can be built alongside T007.
- Slice 4: T039 (Splunk load) can be built alongside T036 to T038 (stored-log hunt).
- Slice 7: T059 (dashboard file) can be written alongside T057 (sender), once the row fields of spec 015 are fixed.

## Coverage of amendment section B

| Item | Task | Item | Task | Item | Task |
|---|---|---|---|---|---|
| B-T061 | T027 | B-T075 | T061 | B-T089 | T017 |
| B-T062 | T009 | B-T076 | T015 | B-T090 | T021 |
| B-T063 | T011 | B-T077 | T042 | B-T091 | T031 |
| B-T064 | T028 | B-T078 | T049 | B-T092 | T018 |
| B-T065 | T006 | B-T079 | T029 | B-T093 | T011 |
| B-T066 | T067 | B-T080 | T022 | B-T094 | T011 |
| B-T067 | T007, T039 | B-T081 | T026 | B-T095 | T020 |
| B-T068 | T033, T060 | B-T082 | T066 | B-T096 | T022 |
| B-T069 | T036 | B-T083 | T063 | B-T097 | T026 |
| B-T070 | T030, T031, T038 | B-T084 | T036, T038 | B-T098 | T043, T061 |
| B-T071 | T032 | B-T085 | T038 | B-T099 | T057 |
| B-T072 | T030 | B-T086 | T038 | B-T100 | T029 |
| B-T073 | T032 | B-T087 | T028 | B-T101 | T067 |
| B-T074 | T048 | B-T088 | T017 | | |

Items in the extras (B-T066, B-T082, B-T101) are built only if their extra is taken. If it is not, they
are listed as not built in `STATUS.md`, never dropped silently.
