# Build plan: seven slices, each with a gate

Total build time: 10:00 AM to 8:45 PM, 10 hours 45 minutes. The core is slices 1 to 5, built and proven on PHP2Shell. Slice 6 adds the second exploit, Java4Shell, on the same code. Stretch items come only after slice 6 is green. Every task has a "done when" check, and a slice is done only when its gate has been run on the Mac and its output shown.

Two commands must work from slice 1 on and are run at every gate:

```
docker compose run --rm smoke
docker compose run --rm demo php2shell
```

From slice 6 on, a third one joins them:

```
docker compose run --rm demo java4shell
```

## Two exploits, one pipeline

The demo plays two exploits: PHP2Shell, then Java4Shell. That only works in one day if a scenario is data and never code:

- The demo command takes the scenario's name. Nothing else in the code names a scenario, a CVE or a product.
- Everything that belongs to one scenario is data: its seeded source pages, its exact rule facts, its recordings, its log set.
- Rules read their conditions from the intel card and the device facts. A rule that only one scenario needs, such as the CPU rule, is still a general rule.
- Every run row carries its scenario, and the page shows it.

Built this way, slice 6 is a run and a few fixes, not a second build. In the test build Java4Shell ran on the same code and scored 98% agreement with no device wrongly confirmed.

## Slice 0. Setup (10:00 to 10:20)

| Task | Done when |
|---|---|
| S0.1 Clone `ground-zero-hackathon`, open Claude Code, paste the start prompt | Claude Code has read `CLAUDE.md`, the constitution, the specs, the amendments and this plan, and says so |
| S0.2 Initialise Spec Kit in the repo and adopt `docs/constitution.md` | The Spec Kit commands are available |
| S0.3 Put the database dump, data files and answer key in place, key folder excluded from every image. The seeded pages of both scenarios are there | Files present, `.env` created from the example, nothing secret committed |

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

**Gate 1, 11:30 AM:** health check prints all PASS on the Mac.

## Slice 2. Intel card (11:30 AM to 1:00 PM) · specs 003 and 004

| Task | Done when |
|---|---|
| S2.1 Evidence ledger: proofs and claims, safe to repeat | Same proof stored twice gives one row |
| S2.2 Gatekeeper stage 1: proof exists, same subject, value present, versions compared as versions | Test set: all bad claims rejected, no good one rejected |
| S2.3 Scout on the seeded pages of the scenario it is given, safe to repeat | 5 to 8 PHP2Shell documents, second run adds none |
| S2.4 Librarian: exact rule facts first, then model extraction with cited passages | Every proposed field cites a passage |
| S2.5 Hallucination log with agent, model, reason and the prompt | A rejected field appears there |
| S2.6 Compactor: card from supported fields, conflicts recorded, card announced | Card stored within 60 seconds |
| S2.7 Test: card compared with the reference, never shown to the model | Agreement 90% or more on versions, preconditions, indicators |

**Gate 2, 1:00 PM:** one PHP2Shell card with a source passage behind every field.

## Slice 3. Grades and score (1:00 to 2:45 PM) · specs 005, 006, 007

| Task | Done when |
|---|---|
| S3.1 Profiler through the tools: device facts as proofs, "not collected" facts | Every device has its facts |
| S3.2 Correlator rules: version in range, fixed release, backported build, blocking setting, missing module, unreachable, hidden version | 80% or more of devices graded by rules alone |
| S3.3 Jev judgment for unverified preconditions; a yes and a no both pass the Gatekeeper; refusal means unknown | Model-made grades all have a supported claim |
| S3.4 Gatekeeper stage 2 with the typed judgment, 0.80 or pending | Paraphrased proof is decided, refusal stays pending |
| S3.5 Planted claim, labelled, one per run, counted apart | Rejected in every run |
| S3.6 Orchestrator graph with a saved event per step; a failed run names its step; one run at a time | Second run while one is running is refused |
| S3.7 Scorer service: waits for the database, listens for finished runs, the only mount of the key | Score within 10 seconds of the run's end |
| S3.8 Demo command streams messages, waits for the scorer, prints score and cost | Score block prints by itself |
| S3.9 Re-run safety: no duplicate rows, analyst decisions kept when the grade is unchanged | Test passes |
| S3.10 Hardware precondition rule from the device's CPU facts: feature present, feature absent, flags not collected | Absent gives not affected and cites the CPU fact. Not collected gives unknown with a collection request |

**Gate 3, 2:45 PM:** `demo php2shell` prints a score with agreement 90% or more and 0 wrongly confirmed.

## Slice 4. Hunt and page (2:45 to 4:15 PM) · specs 008 and 009

| Task | Done when |
|---|---|
| S4.1 Log search tool on stored logs; invalid indicators skipped and named; patterns anchored | Bad pattern does not crash a run |
| S4.2 Sigma rule from the indicators and its SPL text | SPL text stored as a draft |
| S4.3 Hunter: hits as proofs and claims, split into success and attempt, hit events | Every indicator line found, no clean line hit, under 10 seconds |
| S4.4 Analyst page as a console: run bar with the scenario's name, key figures, device queue with side panel, intel card, Gatekeeper, hunt, score; live stream with replay from the start; a switch between the latest run of each scenario | Any proof within two clicks |
| S4.5 Page loads nothing from outside the machine; readable at projector size | No outside request in the browser's network panel |

**Gate 4, 4:15 PM:** the five-minute script runs end to end on the page.

**Checkpoint, 4:15 to 4:30 PM:** audit slices 1 to 4 against the specs and the amendments. Fix gaps before anything new.

## Slice 5. Offline and recordings (4:30 to 5:15 PM) · spec 007

| Task | Done when |
|---|---|
| S5.1 Freeze the prompts. One recording pass, with Nimi's yes and a cost estimate | Recordings committed |
| S5.2 Offline mode blocks every outside call, in the model client and in the Scout | Run with Wi-Fi off finishes |
| S5.3 Two offline runs from a clean start | Same score twice, $0, zero offline misses |
| S5.4 If the model service drops mid-run, the run switches to offline and says so | Test passes |

**Gate 5, 5:15 PM:** the definition of done for the day is met on PHP2Shell. Tag the commit.

## Slice 6. Second exploit: Java4Shell (5:15 to 6:00 PM) · spec 014

Exposure to Java4Shell depends on the Java release line, on a CPU feature and on whether a workaround flag is set. Two devices with the same Java version can get different grades.

| Task | Done when |
|---|---|
| S6.1 Run `demo java4shell` online on its seeded pages | Card stored, a passage behind every field, the planted claim rejected |
| S6.2 Check the three hardware cases on real devices from the run | Feature present: confirmed or likely with the CPU fact as proof. Feature absent or another architecture: not affected, citing the CPU fact. Flags not collected: unknown |
| S6.3 Fix what the run shows, in data and rules. Any code change must leave PHP2Shell's result unchanged | Both demo commands pass |
| S6.4 One recording pass for Java4Shell, with Nimi's yes and a cost estimate, then an offline run | Same score offline, $0 |
| S6.5 The page switches between the two runs | Both runs open, each with its own card, grades and score |

**Gate 6, 6:00 PM:** `demo java4shell` prints agreement of 90% or more with 0 wrongly confirmed, and `demo php2shell` still prints its score. Tag the commit.

Known from the test build: Java4Shell's card matched its reference on 80%, because its seeded pages leave out one disputed detail of the fix. The pages go in as they are. Say it in the demo instead of hiding it.

If gate 5 is not green by 5:45 PM, Java4Shell is cut and the demo shows PHP2Shell alone. Nimi's call.

## Slice 7. Stretch, in this order (6:00 to 6:45 PM)

Take the next one only if the one before is green and all three commands still pass.

| Order | Item | Spec | Done when |
|---|---|---|---|
| 1 | Devil's Advocate on three traps: backported fix, blocking setting, hardware | 011 | No trap device ends confirmed, agreement does not drop |
| 2 | Detection test on recorded logs | 012 | Every attack line fires, no clean line does |
| 3 | Narrator and analyst approval with a decision log | 013 | Every write-up line cites supported claims; approve, reject and undo are logged |
| 4 | Money and hallucination figures on the score view | | Figures match the database |

## Freeze and finish (6:45 to 8:45 PM)

| Time | What |
|---|---|
| 6:45 to 7:15 PM | Second audit against the specs. Fix gaps. Page polish at projector size |
| 7:15 PM | Feature freeze. Fixes only from here |
| 7:15 to 8:00 PM | Rehearsal 1 online from a clean start, rehearsal 2 with Wi-Fi off. Record the backup video |
| 8:00 to 8:30 PM | Final clean start, health check, demo. Update `STATUS.md`. Push and tag |
| 8:30 to 8:45 PM | Buffer. Hands off the keyboard |

## Cut list, in order, each one Nimi's call

1. Narrator and approval.
2. Detection test.
3. Devil's Advocate limited to the three named traps, then dropped.
4. Java4Shell: the demo shows PHP2Shell alone, and the slides say the second exploit ran in the test build.
5. Live crawling: seeded pages only.
6. Page polish: keep the device queue, card, Gatekeeper panel and score, drop the rest.

Never cut: proof behind every claim, the planted claim's rejection, the isolated scorer, the offline run.

## If a gate is missed

| Gate missed by | Do |
|---|---|
| 15 minutes | Keep going, tell the team |
| 30 minutes | Drop the next stretch item now |
| 60 minutes | Stop new work. Cut from the list until the remaining core fits before 7:15 PM |
