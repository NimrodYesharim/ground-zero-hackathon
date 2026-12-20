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
| 10:00 | Paste the start prompt. Confirm the builder read the package. Read Splunk's terms and fill its settings into `.env` |
| All day | Keep the builder moving. Read its end-of-slice report. Run the two commands at each gate |
| 5:05 | Approve the recording pass for PHP2Shell after seeing its cost estimate |
| 5:35 | Publish Java4Shell's feed entry if the gate is green. Approve its recording pass |
| 7:15 | Call the freeze |
| 8:00 | Final clean start, push, tag |

## Demo and quality lead (Teammate 2)

| Time | Task | Output |
|---|---|---|
| 10:00 to 10:30 | Read `docs/03-steps.md` and `docs/01-lessons-from-test-build.md`. Start a decisions log: time, question, answer, who | Decisions log |
| 10:30 to 11:30 | Write the five-minute demo script from the outline below | Script, first draft |
| Each gate | Check the gate by eye, not by the builder's word: 11:30 all lines PASS, Splunk's too; 1:10 open three card fields and read their source passage, and read why the Scout turned each page down; 3:05 watch the run start by itself, then open five graded devices and read the proof; 4:55 walk the page with the script and read five decisions | A tick or a named problem per gate |
| 1:10 to 3:05 | List what the page must show for each line of the script. Hand it to Nimi before slice 4 starts | Page checklist |
| 3:05 to 4:55 | Test the page as it appears: text size from the back of the room, every click in the script, no dead ends | Problem list, most important first |
| 4:55 | At the checkpoint, read the audit result with Nimi and propose cuts if a gate slipped. Open Splunk and run the hunt's search by hand: same hits as the page | Cut proposal |
| 5:35 to 6:05 | Check Java4Shell by eye: find two devices with the same Java version and different grades, and read the CPU fact behind each | The pair to show in the demo |
| 6:05 to 6:50 | Check the Splunk dashboard against the page: same counts per grade, same hunt hits, the planted claim shown as rejected. Approve the rule on the page and see it switch on in Splunk | A tick or a named problem per panel |
| 6:50 to 7:15 | Time the demo with a stopwatch. Collect both runs' numbers for the slides: agreement, wrongly confirmed, cost, hallucination rate, how many devices rules graded alone | Numbers sheet |
| 7:15 to 8:00 | Run both rehearsals as the presenter's partner. Record the screen during rehearsal 1 as the backup | Backup video |
| All day | Timekeeper. Raise a missed gate at 15, 30 and 60 minutes, as in the build plan | |

## Presentation lead (Teammate 3)

| Time | Task | Output |
|---|---|---|
| 10:00 to 11:00 | Read `README.md` and `docs/02-architecture.md`. Draft the story in ten sentences | Story |
| 11:00 to 1:10 | Build the slide skeleton from the outline below, using the diagrams in `docs/diagrams/` | Slides, first draft |
| 1:30 to 3:00 | Write the speaker notes. One idea per slide, plain words | Notes |
| 3:00 to 4:55 | Prepare answers to the likely questions below | Question sheet |
| 5:05 to 6:15 | Put the real numbers and real screenshots into the slides as gates pass | Slides, second draft |
| 6:15 to 7:15 | Dry run of the talk alone, with a timer. Add the dashboard screenshot at 6:50. Cut to time | Final slides at 7:15 |
| 7:15 to 8:00 | Present in both rehearsals | |

## The five-minute demo script, outline

| Minute | What the audience sees | The point |
|---|---|---|
| 0:00 to 0:30 | The problem: a new exploited CVE every day, an analyst reading advisories by hand, 127 devices, version matching wrong in both directions | Why this is hard |
| 0:30 to 1:45 | Autonomous OSINT, live. The stack has been running since before the talk and nobody touched it. The freshness strip shows the intel database filling itself from the live web. Open one real CVE from the last days: why the Scout took it, the pages it found by itself, each fact with its quote, the card, triage's answer | From the internet to intel with no human hand |
| 1:45 to 2:45 | Exploit 1, PHP2Shell, scored. Its entry lands in the feed and the run starts by itself. The intel card, the device queue filling with grades, one confirmed device with its proof, the hunt hits | Every answer can be traced |
| 2:45 to 3:15 | The Gatekeeper rejects the planted made-up claim, live, with its reason | The system catches its own models |
| 3:15 to 3:45 | Exploit 2, Java4Shell: same code, the CPU decides; two devices with one Java version get different grades | A scenario is data |
| 3:45 to 4:25 | Splunk: the dashboard for both exploits, and the detection rule switched on by the analyst's approval | It lands in the SOC's own tool |
| 4:25 to 5:00 | Both scores against a hidden answer key, the live session's Gatekeeper counts, the cost, the hallucination rate per agent | Measured honesty |

If Java4Shell or Splunk is cut, give its time to the live OSINT part and the score. Offline, or if the live feeds have nothing worth showing, play the recorded example from the page instead: it is labelled "recorded example" with its date, so say that out loud. With both cut, the split is: PHP2Shell from minute 1 to 3, the Gatekeeper from 3 to 4, the score from 4 to 5.

## Slide outline

1. Title and team.
2. The gap: a SOC gets a CVE and a device list, and version matching alone misleads.
3. The idea: autonomous OSINT, from the internet to intel with no human hand, with a database that keeps itself up to date, proof before claim and rules before models. Use the heartbeat slide (`docs/diagrams/autonomy.png`).
4. The architecture: the full-flow diagram, then the agents slide (`docs/diagrams/agents-deck.png`).
5. The trust design: Gatekeeper, read-only agents, isolated scorer.
6. Live demo: two exploits, PHP2Shell and Java4Shell, then the Splunk dashboard and the rule.
7. Results for both: agreement, wrongly confirmed, cost per run, share graded by rules alone.
8. What the test build taught us and what we changed.
9. What is next: live feeds instead of seeded ones, more scenarios, alerts from the approved rules.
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
11. What did you change in the code for the second exploit?
12. Why does the Java4Shell card match its reference less well than PHP2Shell's?
13. What does Splunk add, and what happens when Splunk is down?
14. Who switches a detection rule on?
15. What does the system do when nobody is watching, and what can it not do without a person?
16. Where does a model decide, and what stops a wrong decision?

## If a teammate has a laptop with Docker

Clone the repo after each gate and run the offline demo there. A second machine that works is strong proof and a live backup for the presentation.
