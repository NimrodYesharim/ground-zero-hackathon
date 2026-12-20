# Time plan for Mon Dec 21, 10:00 AM to 8:45 PM

![Time plan](diagrams/time-plan.png)

One build machine: Nimi's Mac. Three people. The builder is Claude Code on the Mac, driven by Nimi.

## Before 10:00 AM

| When | What | Who |
|---|---|---|
| Sunday | Everything in `docs/08-prep-today.md` | Nimi |
| 9:30 AM | Mac on power, Docker Desktop running, repo cloned, database dump on the Mac, `.env` keys ready, venue Wi-Fi joined | Nimi |
| 9:45 AM | Team reads this plan and `docs/07-team-tasks.md`. Agree who answers the builder's questions | All |

## The day

| Time | Build on the Mac | Gate at the end |
|---|---|---|
| 10:00 to 10:20 | Slice 0: start prompt, Spec Kit, data in place | Builder confirms what it read |
| 10:20 to 11:30 | Slice 1: platform skeleton | 11:30 health check all PASS |
| 11:30 to 1:00 | Slice 2: intel card | 1:00 card with a passage behind every field |
| 1:00 to 1:30 | Lunch in turns. The builder keeps working on slice 3 with one person watching | |
| 1:00 to 2:45 | Slice 3: grades and score | 2:45 score prints, 90% or more, 0 wrongly confirmed |
| 2:45 to 4:15 | Slice 4: hunt and analyst page | 4:15 five-minute script runs on the page |
| 4:15 to 4:30 | Checkpoint: audit against specs, short break | Gaps listed and fixed or cut |
| 4:30 to 5:15 | Slice 5: recordings and offline runs | 5:15 two identical offline runs, $0. Tag |
| 5:15 to 6:00 | Slice 6: second exploit, Java4Shell, on the same code | 6:00 score prints, 90% or more, 0 wrongly confirmed, PHP2Shell unchanged. Tag |
| 6:00 to 6:45 | Slice 7: stretch items in order | Each one green before the next |
| 6:45 to 7:15 | Second audit, fixes, page polish | |
| 7:15 | Feature freeze | |
| 7:15 to 8:00 | Two rehearsals, one with Wi-Fi off. Backup video | Demo runs twice |
| 8:00 to 8:30 | Final clean start, push, tag | Repo matches what was shown |
| 8:30 to 8:45 | Buffer | |

## Rules of the day

1. **Gates decide, not feelings.** A slice is done when its check passes on the Mac.
2. **Five-minute answers.** When the builder asks, someone answers within five minutes. If not, it takes its stated default and writes it down.
3. **Core before the rest.** Java4Shell starts only when the 5:15 PM gate is green. No stretch item before the 6:00 PM gate is green.
4. **A scenario is data.** If Java4Shell needs a line of code that names it, the design is wrong. Fix the design, not the scenario.
5. **Cuts are called out loud.** The cut list is in `docs/05-build-plan.md`. Nimi decides, the timekeeper raises it.
6. **Freeze at 7:15 PM.** After that, only fixes for things the rehearsal breaks.
7. **Commit often.** After each task. Push at each gate.

## Where the time went in the test build

- The first working version took about seven hours of builder time on Dec 17, planning included.
- The audit after the build found 41 gaps, and fixing the important ones took about five more hours on Dec 18. Tomorrow those gaps are requirements from the start, and the audits are at 4:15 and 6:45 PM.
- The longest delays were waits for answers, not coding.

## What is not known yet

- When the presentation is. If it is right after 8:45 PM, the slides must be final by 7:15 PM.
- Whether the venue network blocks the model services. If it does, the recording pass at 4:30 PM needs a phone hotspot.
