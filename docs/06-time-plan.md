# Time plan for Mon Dec 21, 10:00 AM to 8:45 PM

![Time plan](diagrams/time-plan.png)

One build machine: Nimi's Mac. Three people. The builder is Claude Code on the Mac, driven by Nimi.

## Before 10:00 AM

| When | What | Who |
|---|---|---|
| Sunday | Everything in `docs/08-prep-today.md` | Nimi |
| 9:30 AM | Mac on power, Docker Desktop running, repo pulled, venue Wi-Fi joined. The database and data come with the pull | Nimi |
| 9:45 AM | Team reads this plan and `docs/07-team-tasks.md`. Agree who answers the builder's questions | All |

## The day

| Time | Build on the Mac | Gate at the end |
|---|---|---|
| 10:00 to 10:20 | Slice 0: start prompt, Mac check, answer key fetched, Spec Kit, Splunk's settings filled in by Nimi | Builder confirms what it read and what the Mac check printed |
| 10:20 to 11:30 | Slice 1: platform skeleton, Splunk container started | 11:30 health check all PASS, Splunk line included |
| 11:30 to 1:10 | Slice 2: intel card, with the Scout's and the Compactor's decisions | 1:10 card with a passage behind every field, from pages the Scout chose |
| 1:10 to 1:40 | Lunch in turns. The builder keeps working on slice 3 with one person watching | |
| 1:10 to 3:05 | Slice 3: grades, score, the Profiler's decisions and the heartbeat | 3:05 the feed entry is published, the run starts by itself, score 90% or more, 0 wrongly confirmed |
| 3:05 to 4:55 | Slice 4: hunt with the Hunter's decisions, the search in Splunk, analyst page | 4:55 five-minute script runs on the page with decisions shown live, same hits in Splunk |
| 4:55 to 5:05 | Checkpoint: audit against specs, short break. The day's cuts are decided here | Gaps listed and fixed or cut. Cuts named, from the time left before 7:15 |
| 5:05 to 5:35 | Slice 5: recordings and offline runs | 5:35 two offline runs with the same decisions and score, $0. Tag |
| 5:35 to 6:05 | Slice 6: second exploit, Java4Shell, started by its feed entry, and a device that joins | 6:05 score prints, 90% or more, 0 wrongly confirmed, PHP2Shell unchanged. Tag |
| 6:05 to 6:50 | Slice 7: Splunk dashboard and rule creation | 6:50 dashboard shows both exploits, an approved rule is on in Splunk |
| 6:50 to 7:15 | Second audit, fixes, page polish | |
| 7:15 | Feature freeze | |
| 7:15 to 8:00 | Two rehearsals, one with Wi-Fi off. Backup video | Demo runs twice |
| 8:00 to 8:30 | Final clean start, push, tag | Repo matches what was shown |
| 8:30 to 8:45 | Buffer | |

## Rules of the day

1. **Gates decide, not feelings.** A slice is done when its check passes on the Mac.
2. **Five-minute answers.** When the builder asks, someone answers within five minutes. If not, it takes its stated default and writes it down.
3. **Core before the rest.** Java4Shell starts only when the 5:35 PM gate is green, and the Splunk dashboard only when the 6:05 PM gate is green. There is no stretch slot: an extra item is taken only when a gate passes early. Nothing is cut before the start. The cuts are decided at the 4:55 PM gate, from the time left before the 7:15 PM freeze, and Java4Shell and rule approval go first.
4. **Splunk never blocks.** If Splunk is not healthy, the run uses the stored logs and says so. The steps for a Splunk that will not start are in `docs/05-build-plan.md`.
5. **Nobody presses run.** From the 3:05 PM gate on, work starts only through the heartbeat. If something has to be started by hand, that is a bug to fix, not a shortcut to take.
6. **A scenario is data.** If Java4Shell needs a line of code that names it, the design is wrong. Fix the design, not the scenario.
7. **Cuts are called out loud.** The cut list is in `docs/05-build-plan.md`. Nimi decides, the timekeeper raises it.
8. **Freeze at 7:15 PM.** After that, only fixes for things the rehearsal breaks.
9. **Commit often.** After each task. Push at each gate.

## Where the time went in the test build

- The first working version took about seven hours of builder time on Dec 17, planning included.
- The audit after the build found 41 gaps, and fixing the important ones took about five more hours on Dec 18. Tomorrow those gaps are requirements from the start, and the audits are at 4:55 and 6:50 PM.
- The longest delays were waits for answers, not coding.

## What is not known yet

- When the presentation is. If it is right after 8:45 PM, the slides must be final by 7:15 PM.
- Whether the venue network blocks the model services. If it does, the recording pass at 5:05 PM needs a phone hotspot.
- Whether Splunk starts on the Mac. Its image is for Intel chips and has never been run on this Mac. The 11:30 AM gate shows it, and the plan holds without it.
- Whether the day holds two exploits, Splunk and a system that runs by itself. The test build's first version took about seven hours without any of the three. The plan gives the agents' decisions and the heartbeat 45 minutes, taken from the last three slices. The cut list is the answer if that is not enough, and it keeps the heartbeat and the main decisions.
