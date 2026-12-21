# Build plan: seven slices, each with a gate

Total build time: 10:00 AM to 8:45 PM, 10 hours 45 minutes. The core is slices 1 to 5, built and proven on PHP2Shell, with Splunk started in slice 1 and searched in slice 4. The agents' own decisions and the heartbeat that starts the work are part of that core, in slices 2, 3 and 4. Slice 6 adds the second exploit, Java4Shell, on the same code. Slice 7 adds the Splunk dashboard and rule creation. There is no stretch slot left: the extra items are taken only when a gate passes early. Every task has a "done when" check, and a slice is done only when its gate has been run on the Mac and its output shown.

Two commands must work from slice 1 on and are run at every gate:

```
docker compose run --rm smoke
docker compose run --rm demo php2shell
```

From slice 6 on, a third one joins them:

```
docker compose run --rm demo java4shell
```

## The headline: autonomous OSINT

Plan change, Dec 20 evening (Nimi). The main idea is auto-scraping that keeps the intel database up to date, from the internet to intel with no human hand. Online, the Scout reads live CISA KEV, recent NVD records and the listed advisory feeds by itself, decides what deserves a deep look, digs into a whitelist of sites for the pages, and goes back to them on a schedule. The Librarian reads any page with AI, every fact quoting its page, and the Gatekeeper checks each quote. Cards are versioned as sources change, and only the affected devices are graded again. Spec 018 holds the details, amendment A23 the change.

- **Live is the way intel is made; seeded pages are the safety net.** PHP2Shell and Java4Shell are fictional CVEs, so they stay as the two scored scenarios on seeded pages. The live part runs on real CVEs, with no answer key: it shows the Gatekeeper's counts instead of a score.
- **The analyst controls the scraper.** Publish window, workers, feeds, intervals, thresholds, caps and the model per role are settings, shown and changed on the page.
- **A recorded example is always ready.** The first live session is recorded as soon as the live loop works, and the presenter can play a recorded example from the page at any time, online or offline, at $0.
- **A live budget is needed.** Live model calls need `GZ_DAILY_BUDGET_USD` above 0. Nimi sets it before rehearsal 1.
- **Time.** S2.10 to S2.13, S4.9 to S4.11 and S5.5 add about 2 hours. Nothing is cut before the start: Nimi decided on Dec 21 that the cuts are made at gate 4, by the rule at the top of the cut list.

## It runs by itself

Nobody presses run. A heartbeat wakes the system every few seconds, looks at what changed, decides what to do and does it. Spec 017 has the details. Four things follow for the build:

- **The stream is one way.** Data goes from the Scout into the database, never back. The Scout works on its own from the intel feed and its own revisit list. It reads no fleet, card, case or grade, and nothing calls it or asks it for anything. Everything after the Scout watches the database.
- **The demo command only publishes and watches.** `demo php2shell` puts that exploit's entry into the seeded intel feed, which sits outside the database. The Scout picks it up and stores it with its pages. The next beat sees the stored entry, the Profiler decides whether it concerns this fleet, and the run starts by itself. The command prints what happens and the score. It never calls a pipeline step.
- **Every agent makes the decisions its work needs.** Rules run first. Where no rule can decide, a model answers a closed question and code acts on the answer. The Scout decides which pages to open and keep, the Compactor whether two sources really conflict and whether the card is good enough (a gap is published marked, never sent back to the Scout), the Profiler whether a CVE concerns this fleet, what to collect and what a raw output says, the Hunter whether a hit succeeded and whether to widen the search. Each decision is recorded, and a model's decision passes the Gatekeeper before anything is done on it.
- **It stays inside limits.** The model budget is 0 by default, so answers come from recordings until Nimi sets a budget. Every loop has a cap. Nothing an agent decides takes effect outside the system without the analyst's approval.

## Two exploits, one pipeline

The demo plays two exploits: PHP2Shell, then Java4Shell. That only works in one day if a scenario is data and never code:

- The demo command takes the scenario's name. Nothing else in the code names a scenario, a CVE or a product.
- Everything that belongs to one scenario is data: its seeded source pages, its exact rule facts, its recordings, its log set.
- Rules read their conditions from the intel card and the device facts. A rule that only one scenario needs, such as the CPU rule, is still a general rule.
- Every run row carries its scenario, and the page shows it.

Built this way, slice 6 is a run and a few fixes, not a second build. In the test build Java4Shell ran on the same code and scored 98% agreement with no device wrongly confirmed.

## Splunk in the demo

Splunk is part of the demo: the hunt runs in it, a dashboard shows the run, and the detection rule is created in it. Three specs cover it: 010 (Splunk itself), 015 (dashboard) and 016 (rule creation). It is spread over the day so that a problem shows early:

- **Slice 1:** the Splunk container starts with the stack and has a health check line. Its image is Intel only, so on the Mac it runs under emulation. This has never been run on the Mac. The image takes about 8 GB, so it has to be on the Mac before the venue.
- **Slice 4:** the 843 log lines are loaded into Splunk once, and the Hunter's search runs there and returns the same hits as the stored logs.
- **Slice 7:** each run's rows go to Splunk, the dashboard is created from a definition file, and the detection rule becomes a saved search that the analyst's approval switches on.

Two rules keep Splunk from sinking the day:

- **The demo never depends on Splunk being up.** When Splunk is not healthy, the Hunter searches the stored logs, the page shows the SPL as text, and the run says so.
- **Splunk's terms are Nimi's.** Its two acceptance settings and its password are empty in the example file. Nimi fills them into `.env` after reading Splunk's terms. The builder never sets them.

## Slice 0. Setup (10:00 to 10:20)

| Task | Done when |
|---|---|
| S0.1 Clone `ground-zero-hackathon`, open Claude Code, paste the start prompt | Claude Code has read `CLAUDE.md`, the constitution, the specs, the amendments and this plan, and says so |
| S0.2 Initialise Spec Kit in the repo and adopt `docs/constitution.md` | The Spec Kit commands are available |
| S0.3 Check what the pull brought: `db/groundzero_seed.sql` and the `data/` folders with the seeded pages of both scenarios. Fetch the answer key folder to a place outside this repo, without opening it, as the start prompt says | Files present, key folder outside the repo, `.env` created from the example, nothing secret committed |
| S0.4 Nimi fills Splunk's two acceptance settings, a Splunk password and a token for the log input into `.env`, after reading Splunk's terms | The four values are set. The builder has not seen or set them |

## Slice 1. Platform skeleton (10:20 to 11:30) · spec 002

| Task | Done when |
|---|---|
| S1.1 Compose file with pinned images, ports on 127.0.0.1, one app image | `docker compose up -d --build` starts with no error |
| S1.2 Seed step: restore the dump once, create the read-only role and the separate test database | Second start duplicates nothing. 345 or more CVEs, 127 devices |
| S1.3 Mock CyFleet API: list, detail, links, read-only | A write is refused |
| S1.4 gz-tools server with the read-only tools, using the read-only role | Each tool answers. A write is impossible |
| S1.5 Model client and gateway: call by role, log tokens and cost, record and replay, refusal and offline miss become "pending" | A replayed call costs $0 and returns the same answer |
| S1.6 Health check, including "answer key hidden" across tables, data files and images | One PASS or FAIL line per check |
| S1.7 Runs and run events tables in use, demo command skeleton that takes a scenario name, starts a run and exits cleanly | Demo command runs an empty graph for either name |
| S1.8 Every service waits for a healthy database and retries its connection | Restart Docker, everything comes back by itself |
| S1.9 Splunk service: the pinned Intel image under emulation, ports on 127.0.0.1, its index created, started with the stack. The health check has a Splunk line that gives the reason when it fails | The Splunk line is PASS within 5 minutes of the start, or FAIL with the reason while every other line is unaffected |

**Gate 1, 11:30 AM:** health check prints all PASS on the Mac. If only the Splunk line fails, go on with slice 2 and follow "If Splunk does not start on the Mac" below.

## Slice 2. Intel card (11:30 AM to 1:10 PM) · specs 003, 004 and 017

| Task | Done when |
|---|---|
| S2.1 Evidence ledger: proofs and claims, safe to repeat | Same proof stored twice gives one row |
| S2.2 Gatekeeper stage 1: proof exists, same subject, value present, versions compared as versions | Test set: all bad claims rejected, no good one rejected |
| S2.3 Scout on the seeded pages of the scenario it is given, reached only through the manifest and its links, safe to repeat | The feed entry's start page is fetched, a second run adds nothing |
| S2.4 Librarian: exact rule facts first, then model extraction with cited passages | Every proposed field cites a passage |
| S2.5 Hallucination log with agent, model, reason and the prompt | A rejected field appears there |
| S2.6 Compactor: card from supported fields, conflicts recorded, card announced | Card stored within 60 seconds |
| S2.7 Test: card compared with the reference, never shown to the model | Agreement 90% or more on versions, preconditions, indicators |
| S2.8 Scout decisions D2 and D3: is a page worth keeping, which links to open. Crawl policy before any model. The Scout reads nothing back from the database and nothing calls it | The five PHP2Shell pages are kept, at least two of the three others are turned down with a reason, the denied address is never opened, the one-way test passes |
| S2.10 Live Scout: live KEV with a 14-day backfill, recent NVD records and the listed feeds, on its own schedule. D11 deep look or record only, D12 which CVE a page is about. Official records' references as candidates. Fetch rules: http or https, no private address, deny list, allow list or one hop from an official record, caps. Code dropped from pages | Online, for one real KEV CVE at least three pages from two kinds of source are kept that were nowhere in the repo. A private address, a denied host and a non-http address are never fetched |
| S2.11 Librarian reads any page with AI into the fixed card schema, each fact with a verbatim quote. Structured-record rules give claims in the same form | On an unseen article every accepted field quotes the page, and a planted wrong quote is rejected and logged |
| S2.12 Revisits: the Scout fetches feeds, records and kept pages again on the crawl policy's schedule. A changed page becomes a new source document, the card gets a new version, only dependent devices are graded again | An edited seeded page reaches the card within one revisit, the old version is kept |
| S2.13 Scraper settings in `data/intel/scout_settings.json`: publish window, workers, host delay, feeds, intervals, deep-look thresholds, caps, models per role, mode. Validated, read each cycle, changes logged. The demo crawls the whitelist only | Publish window set to 3 days gives only those entries next cycle; an out-of-range value is refused |
| S2.9 Compactor decisions D4 and D5: is a disagreement a real conflict, is the card good enough | PHP2Shell's two disagreements are classed as one real conflict and one different scope. A card with an empty group is published with the gap marked, and nothing asks the Scout |

**Gate 2, 1:10 PM:** one PHP2Shell card with a source passage behind every field, built from pages the Scout chose by itself.

## Slice 3. Grades, score and heartbeat (1:10 to 3:05 PM) · specs 005, 006, 007 and 017

| Task | Done when |
|---|---|
| S3.1 Profiler through the tools: device facts as proofs, "not collected" facts | Every device has its facts |
| S3.2 Correlator rules: version in range, fixed release, backported build, blocking setting, missing module, unreachable, hidden version | 80% or more of devices graded by rules alone |
| S3.3 Jev judgment for unverified preconditions; a yes and a no both pass the Gatekeeper; refusal means unknown | Model-made grades all have a supported claim |
| S3.4 Gatekeeper stage 2 with the typed judgment, 0.80 or pending | Paraphrased proof is decided, refusal stays pending |
| S3.5 Planted claim, labelled, one per run, counted apart | Rejected in every run |
| S3.6 Orchestrator graph with a saved event per step; a failed run names its step; one run at a time | Second run while one is running is refused |
| S3.7 Scorer service: waits for the database, listens for finished runs, the only mount of the key | Score within 10 seconds of the run's end |
| S3.8 Demo command publishes the scenario's feed entry, then only watches: it prints the beat's decision, the run's messages, the score and the cost | Score block prints by itself, and the command called no pipeline step |
| S3.9 Re-run safety: no duplicate rows, analyst decisions kept when the grade is unchanged | Test passes |
| S3.10 Hardware precondition rule from the device's CPU facts: feature present, feature absent, flags not collected | Absent gives not affected and cites the CPU fact. Not collected gives unknown with a collection request |
| S3.11 Profiler decisions D1, D6 and D7: does a CVE the Scout stored concern this fleet (after the Scout, before the Librarian), which facts the card needs, and what a raw output says when no pattern reads it | The PHP2Shell entry is relevant and the two unrelated entries are not, each with a reason. A precondition with no collectable fact becomes a collection request. A value read by the model cites its excerpt and is supported |
| S3.12 Heartbeat: one loop that watches the database only, a beat row every time, the work queue with its triggers, the decision log, the autonomy switch and the budget of 0 by default. A heartbeat line in the health check. A beat never calls the Scout | With nothing new, beats say so. After the feed entry is published and the Scout stored it, the run starts within one beat. The two unrelated entries are turned down by triage |

**Gate 3, 3:05 PM:** `demo php2shell` publishes the feed entry, the run starts by itself, and the score prints with agreement 90% or more and 0 wrongly confirmed.

## Slice 4. Hunt, Splunk search and page (3:05 to 4:55 PM) · specs 008, 009, 010 and 017

| Task | Done when |
|---|---|
| S4.1 Log search tool on stored logs; invalid indicators skipped and named; patterns anchored | Bad pattern does not crash a run |
| S4.2 Sigma rule from the indicators and its SPL text | SPL text stored as a draft |
| S4.3 Hunter: hits as proofs and claims, split into success and attempt, hit events | Every indicator line found, no clean line hit, under 10 seconds |
| S4.4 Load the 843 log lines into Splunk once, with the same field names and line ids as the stored logs | A second load adds nothing. Splunk holds 843 lines |
| S4.5 The Hunter's search runs in Splunk when Splunk is healthy and on the stored logs when it is not, and the run says which | Same set of hits from both |
| S4.6 Analyst page as a console: run bar with the scenario's name and the last beat, a decisions panel that fills live, key figures, device queue with side panel, intel card, Gatekeeper, hunt, score; live stream with replay from the start; a switch between the latest run of each scenario | Any proof within two clicks |
| S4.7 Page loads nothing from outside the machine; readable at projector size | No outside request in the browser's network panel |
| S4.8 Hunter decisions D8 to D10: did a hit succeed, is a new address worth a search on all devices, does a hit contradict a grade | Each outcome is a claim that cites its lines. At most three follow-up searches. A contradiction causes one re-check |
| S4.9 Live intel view: each CVE the Scout took and why, pages kept and turned down, facts with quotes and verdicts, the card and its versions, triage, any grades. Freshness strip: CVEs, pages, cards, changes in the last hour, last fetch, last change | Online, with nobody touching anything, a real CVE goes from feed entry to card on the page |
| S4.10 Unknown precondition kinds: D6 picks the device fact, the Correlator decides with a Jev judgment citing it | A card with an unknown kind grades every device with a cited reason or unknown |
| S4.11 Settings panel: every scraper setting editable, sent to the Scout's own settings endpoint, never through the database; whitelist and budget read-only | A change on the panel shows in the next cycle and in the change log |

**Gate 4, 4:55 PM:** the five-minute script runs end to end on the page with the decisions shown live, and the hunt's search returns the same hits in Splunk.

**Checkpoint, 4:55 to 5:05 PM:** audit slices 1 to 4 against the specs and the amendments. Fix gaps before anything new. This is also where the day's cuts are decided, by the rule at the top of the cut list: tell Nimi the time left before 7:15 PM and what fits.

## Slice 5. Offline and recordings (5:05 to 5:35 PM) · spec 007

| Task | Done when |
|---|---|
| S5.1 Freeze the prompts. One recording pass, with Nimi's yes and a cost estimate | Recordings committed |
| S5.2 Offline mode blocks every outside call, in the model client and in the Scout. Splunk runs on the Mac, so it stays on | Run with Wi-Fi off finishes |
| S5.3 Two offline runs from a clean start | Same decisions and same score twice, $0, zero offline misses |
| S5.4 If the model service drops mid-run, the run switches to offline and says so | Test passes |
| S5.5 Live by default, offline as the net: live sessions are recorded as named examples (the first at gate 4) and replay with Wi-Fi off, saying "replay". The presenter can start a recorded example from the page, labelled with its date. A spent budget stops live calls and says so | With Wi-Fi off the live view replays, and both scored scenarios still score |

**Gate 5, 5:35 PM:** the definition of done for the day is met on PHP2Shell. Tag the commit.

## Slice 6. Second exploit: Java4Shell (5:35 to 6:05 PM) · specs 014 and 017

Exposure to Java4Shell depends on the Java release line, on a CPU feature and on whether a workaround flag is set. Two devices with the same Java version can get different grades.

| Task | Done when |
|---|---|
| S6.1 Publish Java4Shell's feed entry with `demo java4shell`: the run starts by itself, online, on its seeded pages | Card stored, a passage behind every field, the planted claim rejected |
| S6.2 Check the three hardware cases on real devices from the run | Feature present: confirmed or likely with the CPU fact as proof. Feature absent or another architecture: not affected, citing the CPU fact. Flags not collected: unknown |
| S6.3 Fix what the run shows, in data and rules. Any code change must leave PHP2Shell's result unchanged | Both demo commands pass |
| S6.4 One recording pass for Java4Shell, with Nimi's yes and a cost estimate, then an offline run | Same score offline, $0 |
| S6.5 The page switches between the two runs | Both runs open, each with its own card, grades and score |
| S6.6 A device that was held back joins the fleet | Within two beats it is profiled and graded, and no other device's case changes |

**Gate 6, 6:05 PM:** `demo java4shell` prints agreement of 90% or more with 0 wrongly confirmed, and `demo php2shell` still prints its score. Tag the commit.

Known from the test build: Java4Shell's card matched its reference on 80%, because its seeded pages leave out one disputed detail of the fix. The pages go in as they are. Say it in the demo instead of hiding it.

If gate 5 is not green by 5:50 PM, Java4Shell is cut and the demo shows PHP2Shell alone. Nimi's call.

## Slice 7. Splunk dashboard and rule creation (6:05 to 6:50 PM) · specs 015 and 016

| Task | Done when |
|---|---|
| S7.1 Send each finished run's rows to Splunk: grades, cases, hunt hits, Gatekeeper decisions and the score, each with its run and scenario | The counts in Splunk equal the database's for that run. Sending twice adds nothing |
| S7.2 Create the dashboard of spec 015 from its definition file when the stack starts, never by hand. Every panel searches all time, because the log lines are dated in the past | It opens with at least these four panels filled: exposure by grade, hunt hits by device, Gatekeeper decisions with the planted claim's rejection, and the score |
| S7.3 Create the run's detection rule in Splunk as a saved search, switched off while it is a draft | The saved search is in Splunk, switched off |
| S7.4 Approve on the page switches the saved search on. Reject or undo switches it off. Each decision is logged | Splunk's state follows the page within seconds |
| S7.5 Test the rule on the recorded log set, on the stored logs and in Splunk | It fires on every recorded attack line and on no clean line, in both |
| S7.6 The dashboard has a scenario filter and shows the latest run of each exploit | Switching the filter changes all four panels |

**Gate 7, 6:50 PM:** the dashboard shows the latest run of both exploits, an approved rule is switched on in Splunk, and the three commands print what they printed before.

Only PHP2Shell has a recorded log set today. For Java4Shell, S7.5 is skipped and the rule stays an untested draft, unless a set is made as data first, as spec 016 describes.

The task list in `specs/001-ground-zero-demo/tasks.md` follows this plan task by task, with the same S-numbers.

## If Splunk does not start on the Mac

Splunk does not support Apple silicon, and its Intel image may fail under emulation: the known sign is that the service answers on its management port but its web page never opens.

| When | Do |
|---|---|
| 11:30 AM, the Splunk line is FAIL | In Docker Desktop's settings, choose the Apple Virtualization framework and switch on Rosetta for Intel images. Give Docker 8 GB of memory or more. Restart Docker and start the stack again. That setting is Nimi's to change |
| 1:10 PM, still FAIL | Stop trying on the Mac. The Hunter stays on the stored logs. Decide whether a second machine with an Intel chip will run Splunk for the demo |
| 4:55 PM, still no Splunk | Slice 7 is cut. The demo shows the hunt on the stored logs and the SPL as text, and the slides say Splunk ran in the plan but not on this Mac |

## If a gate passes early

Take one of these, in this order, only while every gate so far is green:

| Order | Item | Spec | Done when |
|---|---|---|---|
| 1 | Devil's Advocate on three traps: backported fix, blocking setting, hardware | 011 | No trap device ends confirmed, agreement does not drop |
| 2 | Narrator write-up with the approval log | 013 | Every write-up line cites supported claims |
| 3 | Money and hallucination figures on the score view | | Figures match the database |

## Freeze and finish (6:50 to 8:45 PM)

| Time | What |
|---|---|
| 6:50 to 7:15 PM | Second audit against the specs. Fix gaps. Page polish at projector size |
| 7:15 PM | Feature freeze. Fixes only from here |
| 7:15 to 8:00 PM | Rehearsal 1 online from a clean start with an empty intel store: three real CVEs get cards with no human action, a person spot-checks 20 facts, and the live session is recorded. Then rehearsal 2 with Wi-Fi off. Record the backup video |
| 8:00 to 8:30 PM | Final clean start, health check, demo. Update `STATUS.md`. Push and tag |
| 8:30 to 8:45 PM | Buffer. Hands off the keyboard |

## Cut list, in order, each one Nimi's call

Nothing is cut before the start (Nimi, Dec 21 morning). The day starts with everything in, and the cuts are decided at gate 4, at the checkpoint. Count the time left before the 7:15 PM freeze. The checkpoint, slice 5 and the second audit need 65 minutes and are fixed. If Java4Shell (30 minutes) and slice 7 (45 minutes) no longer fit in the rest, Java4Shell (item 5) and rule approval (item 1) go first, the smaller one alone if that is enough, then the list in order. The 7:15 PM freeze and the two rehearsals do not move.

Inside the live work, cut in the order of spec 018's assumptions: the paste box, then OSV and GitHub lookups, then the advisory feeds.

1. Rule approval in Splunk: the saved search stays a switched-off draft.
2. Dashboard down to two panels: exposure by grade and hunt hits by device.
3. The Hunter's follow-up searches (D9) and the Profiler's choice of facts by model (D6): rules only there.
4. The reactions after a run: a device that joins later (S6.6), a new page for a known CVE.
5. Java4Shell: the demo shows PHP2Shell alone, and the slides say the second exploit ran in the test build.
6. The whole of slice 7: the hunt still runs in Splunk, and the dashboard is shown as a plan.
7. Splunk altogether: stored logs, the SPL as text.
8. Page polish: keep the device queue, card, Gatekeeper panel, decisions panel and score, drop the rest.

Never cut: the autonomous OSINT loop (live feeds to cards with no human hand), the revisits that keep the database up to date, the AI-first Librarian with its quote check, the fetch safety rules, proof behind every claim, the planted claim's rejection, the isolated scorer, the offline run, the heartbeat that starts the run by itself, the decision log, the one-way stream from the Scout into the database, triage (D1), the decisions of the Scout and the Compactor (D2 to D5), the Profiler's reading of raw output (D7) and the Hunter's outcome (D8).

## If a gate is missed

| Gate missed by | Do |
|---|---|
| 15 minutes | Keep going, tell the team |
| 30 minutes | Drop the next stretch item now |
| 60 minutes | Stop new work. Cut from the list until the remaining core fits before 7:15 PM |
