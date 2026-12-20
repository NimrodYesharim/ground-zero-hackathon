# Build plan: six slices, each with a gate

Total build time: 10:00 AM to 8:45 PM, 10 hours 45 minutes. The core is slices 1 to 5. Stretch items come only after slice 5 is green. Every task has a "done when" check, and a slice is done only when its gate has been run on the Mac and its output shown.

Two commands must work from slice 1 on and are run at every gate:

```
docker compose run --rm smoke
docker compose run --rm demo php2shell
```

## Slice 0. Setup (10:00 to 10:20)

| Task | Done when |
|---|---|
| S0.1 Clone `ground-zero-hackathon`, open Claude Code, paste the start prompt | Claude Code has read `CLAUDE.md`, the constitution, the specs, the amendments and this plan, and says so |
| S0.2 Initialise Spec Kit in the repo and adopt `docs/constitution.md` | The Spec Kit commands are available |
| S0.3 Put the database dump, data files and answer key in place, key folder excluded from every image | Files present, `.env` created from the example, nothing secret committed |

## Slice 1. Platform skeleton (10:20 to 11:30) · spec 002

| Task | Done when |
|---|---|
| S1.1 Compose file with pinned images, ports on 127.0.0.1, one app image | `docker compose up -d --build` starts with no error |
| S1.2 Seed step: restore the dump once, create the read-only role and the separate test database | Second start duplicates nothing. 345 or more CVEs, 127 devices |
| S1.3 Mock CyFleet API: list, detail, links, read-only | A write is refused |
| S1.4 gz-tools server with the read-only tools, using the read-only role | Each tool answers. A write is impossible |
| S1.5 Model client and gateway: call by role, log tokens and cost, record and replay, refusal and offline miss become "pending" | A replayed call costs $0 and returns the same answer |
| S1.6 Health check, including "answer key hidden" across tables, data files and images | One PASS or FAIL line per check |
| S1.7 Runs and run events tables in use, demo command skeleton that starts a run and exits cleanly | Demo command runs an empty graph |
| S1.8 Every service waits for a healthy database and retries its connection | Restart Docker, everything comes back by itself |

**Gate 1, 11:30 AM:** health check prints all PASS on the Mac.

## Slice 2. Intel card (11:30 AM to 1:00 PM) · specs 003 and 004

| Task | Done when |
|---|---|
| S2.1 Evidence ledger: proofs and claims, safe to repeat | Same proof stored twice gives one row |
| S2.2 Gatekeeper stage 1: proof exists, same subject, value present, versions compared as versions | Test set: all bad claims rejected, no good one rejected |
| S2.3 Scout on seeded pages, safe to repeat | 5 to 8 PHP2Shell documents, second run adds none |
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

**Gate 3, 2:45 PM:** `demo php2shell` prints a score with agreement 90% or more and 0 wrongly confirmed.

## Slice 4. Hunt and page (2:45 to 4:15 PM) · specs 008 and 009

| Task | Done when |
|---|---|
| S4.1 Log search tool on stored logs; invalid indicators skipped and named; patterns anchored | Bad pattern does not crash a run |
| S4.2 Sigma rule from the indicators and its SPL text | SPL text stored as a draft |
| S4.3 Hunter: hits as proofs and claims, split into success and attempt, hit events | Every indicator line found, no clean line hit, under 10 seconds |
| S4.4 Analyst page as a console: run bar, key figures, device queue with side panel, intel card, Gatekeeper, hunt, score; live stream with replay from the start | Any proof within two clicks |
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

**Gate 5, 5:15 PM:** the definition of done for the day is met. Tag the commit.

## Slice 6. Stretch, in this order (5:15 to 6:45 PM)

Take the next one only if the one before is green and both commands still pass.

| Order | Item | Spec | Done when |
|---|---|---|---|
| 1 | Devil's Advocate on three traps: backported fix, blocking setting, hardware | 011 | No trap device ends confirmed, agreement does not drop |
| 2 | Detection test on recorded logs | 012 | Every attack line fires, no clean line does |
| 3 | Narrator and analyst approval with a decision log | 013 | Every write-up line cites supported claims; approve, reject and undo are logged |
| 4 | Java4Shell scenario | 014 | Score prints; hardware-based grades cite the CPU fact |
| 5 | Money and hallucination figures on the score view | | Figures match the database |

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
2. Java4Shell.
3. Detection test.
4. Devil's Advocate limited to the three named traps, then dropped.
5. Live crawling: seeded pages only.
6. Page polish: keep the device queue, card, Gatekeeper panel and score, drop the rest.

Never cut: proof behind every claim, the planted claim's rejection, the isolated scorer, the offline run.

## If a gate is missed

| Gate missed by | Do |
|---|---|
| 15 minutes | Keep going, tell the team |
| 30 minutes | Drop the next stretch item now |
| 60 minutes | Stop new work. Cut from the list until the remaining core fits before 7:15 PM |
