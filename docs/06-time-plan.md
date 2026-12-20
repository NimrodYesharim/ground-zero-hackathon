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
| 11:30 to 1:00 | Slice 2: intel card | 1:00 card with a passage behind every field |
| 1:00 to 1:30 | Lunch in turns. The builder keeps working on slice 3 with one person watching | |
| 1:00 to 2:45 | Slice 3: grades and score | 2:45 score prints, 90% or more, 0 wrongly confirmed |
| 2:45 to 4:30 | Slice 4: hunt, the search in Splunk, analyst page | 4:30 five-minute script runs on the page, same hits in Splunk |
| 4:30 to 4:40 | Checkpoint: audit against specs, short break | Gaps listed and fixed or cut |
| 4:40 to 5:15 | Slice 5: recordings and offline runs | 5:15 two identical offline runs, $0. Tag |
| 5:15 to 5:50 | Slice 6: second exploit, Java4Shell, on the same code | 5:50 score prints, 90% or more, 0 wrongly confirmed, PHP2Shell unchanged. Tag |
| 5:50 to 6:50 | Slice 7: Splunk dashboard and rule creation | 6:50 dashboard shows both exploits, an approved rule is on in Splunk |
| 6:50 to 7:15 | Second audit, fixes, page polish | |
| 7:15 | Feature freeze | |
| 7:15 to 8:00 | Two rehearsals, one with Wi-Fi off. Backup video | Demo runs twice |
| 8:00 to 8:30 | Final clean start, push, tag | Repo matches what was shown |
| 8:30 to 8:45 | Buffer | |

## Rules of the day

1. **Gates decide, not feelings.** A slice is done when its check passes on the Mac.
2. **Five-minute answers.** When the builder asks, someone answers within five minutes. If not, it takes its stated default and writes it down.
3. **Core before the rest.** Java4Shell starts only when the 5:15 PM gate is green, and the Splunk dashboard only when the 5:50 PM gate is green. There is no stretch slot: an extra item is taken only when a gate passes early.
4. **Splunk never blocks.** If Splunk is not healthy, the run uses the stored logs and says so. The steps for a Splunk that will not start are in `docs/05-build-plan.md`.
5. **A scenario is data.** If Java4Shell needs a line of code that names it, the design is wrong. Fix the design, not the scenario.
6. **Cuts are called out loud.** The cut list is in `docs/05-build-plan.md`. Nimi decides, the timekeeper raises it.
7. **Freeze at 7:15 PM.** After that, only fixes for things the rehearsal breaks.
8. **Commit often.** After each task. Push at each gate.

## Where the time went in the test build

- The first working version took about seven hours of builder time on Dec 17, planning included.
- The audit after the build found 41 gaps, and fixing the important ones took about five more hours on Dec 18. Tomorrow those gaps are requirements from the start, and the audits are at 4:30 and 6:50 PM.
- The longest delays were waits for answers, not coding.

## What is not known yet

- When the presentation is. If it is right after 8:45 PM, the slides must be final by 7:15 PM.
- Whether the venue network blocks the model services. If it does, the recording pass at 4:40 PM needs a phone hotspot.
- Whether Splunk starts on the Mac. Its image is for Intel chips and has never been run on this Mac. The 11:30 AM gate shows it, and the plan holds without it.
- Whether the day holds two exploits and Splunk. The test build's first version took about seven hours without either running on the Mac. The cut list is the answer if it does not.
