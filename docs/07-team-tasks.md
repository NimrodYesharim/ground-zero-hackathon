# Team tasks for three people and one build machine

![Team tasks](diagrams/team-tasks.png)

The build runs on Nimi's Mac. Two teammates have no build to do, so they own everything that makes the demo win: checking, timing, the story and the slides. Names are left open: put a name on each role.

## Roles

| Role | Who | Owns |
|---|---|---|
| Builder | Nimi | The Mac and Claude Code. Runs the gates. Says yes to paid runs. Decides cuts |
| Demo and quality lead | Teammate 2 | Checks each gate with their own eyes, keeps time, answers the builder's questions with Nimi, writes and rehearses the five-minute demo script, records the backup video |
| Presentation lead | Teammate 3 | The slides, the story, the numbers, the questions the judges will ask |

## Builder (Nimi)

| Time | Task |
|---|---|
| 10:00 | Paste the start prompt. Confirm the builder read the package |
| All day | Keep the builder moving. Read its end-of-slice report. Run the two commands at each gate |
| 4:30 | Approve the one recording pass after seeing its cost estimate |
| 7:15 | Call the freeze |
| 8:00 | Final clean start, push, tag |

## Demo and quality lead (Teammate 2)

| Time | Task | Output |
|---|---|---|
| 10:00 to 10:30 | Read `docs/03-steps.md` and `docs/01-lessons-from-test-build.md`. Start a decisions log: time, question, answer, who | Decisions log |
| 10:30 to 11:30 | Write the five-minute demo script from the outline below | Script, first draft |
| Each gate | Check the gate by eye, not by the builder's word: 11:30 all lines PASS; 1:00 open three card fields and read their source passage; 2:45 open five graded devices and read the proof; 4:15 walk the page with the script | A tick or a named problem per gate |
| 1:00 to 2:45 | List what the page must show for each line of the script. Hand it to Nimi before slice 4 starts | Page checklist |
| 2:45 to 4:15 | Test the page as it appears: text size from the back of the room, every click in the script, no dead ends | Problem list, most important first |
| 4:15 | At the checkpoint, read the audit result with Nimi and propose cuts if a gate slipped | Cut proposal |
| 5:15 to 6:45 | Time the demo with a stopwatch. Collect the run's numbers for the slides: agreement, wrongly confirmed, cost, hallucination rate, how many devices rules graded alone | Numbers sheet |
| 7:15 to 8:00 | Run both rehearsals as the presenter's partner. Record the screen during rehearsal 1 as the backup | Backup video |
| All day | Timekeeper. Raise a missed gate at 15, 30 and 60 minutes, as in the build plan | |

## Presentation lead (Teammate 3)

| Time | Task | Output |
|---|---|---|
| 10:00 to 11:00 | Read `README.md` and `docs/02-architecture.md`. Draft the story in ten sentences | Story |
| 11:00 to 1:00 | Build the slide skeleton from the outline below, using the diagrams in `docs/diagrams/` | Slides, first draft |
| 1:30 to 3:00 | Write the speaker notes. One idea per slide, plain words | Notes |
| 3:00 to 4:15 | Prepare answers to the likely questions below | Question sheet |
| 4:30 to 6:00 | Put the real numbers and real screenshots into the slides as gates pass | Slides, second draft |
| 6:00 to 7:15 | Dry run of the talk alone, with a timer. Cut to time | Final slides at 7:15 |
| 7:15 to 8:00 | Present in both rehearsals | |

## The five-minute demo script, outline

| Minute | What the audience sees | The point |
|---|---|---|
| 0 to 1 | The problem: a new exploited CVE, 127 devices, version matching is wrong in both directions | Why this is hard |
| 1 to 3 | One command. Agents talk live. The intel card appears with a source behind each field. The device queue fills with grades. Open one confirmed device and show its proof. Show the hunt hits | Every answer can be traced |
| 3 to 4 | The Gatekeeper rejects the planted made-up claim, live, with its reason | The system catches its own models |
| 4 to 5 | The score against a hidden answer key, the cost of the run, the hallucination rate per agent | Measured honesty |

## Slide outline

1. Title and team.
2. The gap: a SOC gets a CVE and a device list, and version matching alone misleads.
3. The idea: proof before claim, rules before models.
4. The architecture: the full-flow diagram.
5. The trust design: Gatekeeper, read-only agents, isolated scorer.
6. Live demo.
7. Results: agreement, wrongly confirmed, cost per run, share graded by rules alone.
8. What the test build taught us and what we changed.
9. What is next: scans that start themselves, Splunk, more scenarios.
10. Close.

## Likely questions from the judges

1. How do you know the agents are not making things up?
2. What does a run cost, and what would 10,000 devices cost?
3. Where exactly is a model used, and why not everywhere?
4. What happens when the model refuses or the internet is down?
5. Could an agent have seen the answer key?
6. Is the data real? Which parts are simulated?
7. How is this different from a vulnerability scanner?
8. What does the analyst still decide?
9. What did you build today, and what did you bring?
10. What would it take to run this on a real fleet?

## If a teammate has a laptop with Docker

Clone the repo after each gate and run the offline demo there. A second machine that works is strong proof and a live backup for the presentation.
