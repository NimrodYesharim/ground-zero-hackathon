# Lessons from the test build

Sources: the Ground-Zero-General Claude Code session (its own summaries of Dec 18 and its messages through Dec 20, 8:06 AM), and the test repo's status file, specs and task list as of its Dec 19 commit. The session's early pages from Dec 17 were read through its summaries, not message by message.

## The short version

The test build got a working demo: 98% agreement with the answer key, no device wrongly confirmed, $0 on replay. It also showed where a one-day build loses time. Five things cost the most:

1. **"Done" was not done.** With 57 of 61 tasks ticked and 447 tests passing, a spec audit still found 41 gaps. Three were critical.
2. **The builder waited for answers.** It sat idle overnight on five questions, then again from Dec 18, 2:58 PM to Dec 19, 9:43 PM.
3. **Re-runs were not safe.** Tests overwrote the demo's results, re-runs erased approvals and doubled counts.
4. **The Mac was never tested.** The Mac checks stayed open the whole time.
5. **The page was built last and rebuilt once.** The first version looked unfinished and was redone as a console.

## Problems and what to do tomorrow

### Process

| # | What happened | What to do tomorrow |
|---|---|---|
| 1 | Specs were audited only at the end. 41 gaps, numbered T061 to T101, turned up after the build looked finished | Audit each slice against its spec at the slice gate. The gaps are already written as requirements in `specs/AMENDMENTS.md` |
| 2 | Open questions stopped the builder for hours | Decide today (`docs/08-prep-today.md`). Tomorrow one teammate answers within five minutes, or the builder takes its stated default |
| 3 | The builder ran out of context several times and continued from summaries | One session per slice. `STATUS.md` updated at each gate. Commit after each task |
| 4 | Two rules of the project's own constitution were bent without a decision: agents read the database directly with the full-rights role, and the Gatekeeper's second stage did not check a quote | Build reads through the read-only tools from the first task. Settle the stage 2 wording today |
| 5 | Paid model runs needed a yes each time, and the yes came late | Set a budget for the day in advance. The whole test build spent under one cent on models |
| 6 | Files changed outside the builder (a schema line, editor settings, diagrams) sat uncommitted for two days | Start from a clean repo. One person edits at a time |
| 7 | A new feature (scans that start themselves when intel or a device changes) was asked for mid-build and never specified. Tomorrow it is spec 017 and part of the core | Out of scope for tomorrow unless the core is green by 5:15 PM |

### Data and honesty

| # | What happened | What to do tomorrow |
|---|---|---|
| 8 | An answer-key field was found inside a data file that ships with the app | The health check scans every table and every data file for answer-key fields from slice 1 |
| 9 | A search once showed part of the answer-key text to the builder, and the old README named which devices carry attack traces | The key folder is off limits to the builder. No document describes the answers |
| 10 | The test suite ran on the demo database and replaced the demo's results, so cost per device showed as zero | Tests get their own database in slice 1 |
| 11 | The planted test claim was counted twice in the hallucination rate | Planted claims are reported apart from real agents from the start |
| 12 | Re-runs duplicated hallucination rows and reset analyst approvals, and deleted approved rules | Every write is safe to repeat. A re-run keeps a decision when the grade did not change. A test proves it |
| 13 | The second scenario's seeded pages were written from the reference answer and its card reached only 80% | Say so openly in the demo. Java4Shell is the second exploit of the demo, built in slice 6 on the same code |

### Runtime faults

| # | What happened | What to do tomorrow |
|---|---|---|
| 14 | After a Docker restart the scorer started before the database and got stuck restarting | Every service waits for the database to be healthy and retries its connection |
| 15 | The seed step loaded an old schema because the app image was stale | Tomorrow the database comes from a dump, restored once. Schema changes go through one migration file |
| 16 | An invalid search pattern in the intel crashed a whole run | Bad indicators are skipped and named in the run |
| 17 | A file-name pattern without anchors matched a harmless backup file | Anchor patterns. The detection test caught this, so keep that test |
| 18 | A failed run did not say which step failed, and the demo did not print the score by itself | Each step saves its work and names itself on failure. The demo command waits for the scorer |
| 19 | When the model service dropped mid-run, the run still said "online" | The run switches to offline, says so, and leaves open items pending |
| 20 | The write-up contained a line with no claim behind it | The Narrator writes only lines that cite supported claims |
| 21 | Loading the logs into Splunk twice doubled them | Every load into Splunk skips what is already there: log lines in slice 4, run rows in slice 7 |
| 22 | Recorded model answers are tied to the exact prompt text | Tomorrow's prompts will differ, so the old recordings will not replay. Plan one recording pass after the prompts are final |

### The analyst page

| # | What happened | What to do tomorrow |
|---|---|---|
| 23 | The first page did not look like a professional product and was rebuilt as a console with a device queue, a side panel and a live activity feed | Build the console layout from the start, from the UI spec and the mockups |
| 24 | The rebuilt page used 14px text by default, under the spec's 18px for a projector, and opened on the device queue, not the intel card | Decide both today |
| 25 | Device rows moved while a run was live, and probabilities showed as plain text | Small polish, after the core |

### Machines and network

| # | What happened | What to do tomorrow |
|---|---|---|
| 26 | The Mac checks never ran. Only an emulated check on Windows showed the images build for Apple silicon | Check Docker on the Mac today. Tomorrow every gate runs on the Mac, because the Mac is the build machine |
| 27 | Splunk's image is Intel only and its terms were never accepted, so Splunk never ran | Splunk is in the demo, by your decision on Dec 20. It starts in slice 1 so a failure on the Mac shows at 11:30 AM, the run falls back to stored logs without it, and the terms are yours to accept |
| 28 | Three public sources were blocked from the build machine's network | The demo uses seeded pages. Check the venue network once in the morning if a live run is wanted |
| 29 | Pinning images and packages to exact versions was done late, as its own task | Pin in the first commit |
| 30 | On Windows the builder hit shell quirks: Docker not on the path, "localhost" not resolving as expected, blocked multi-line commands | Not expected on the Mac. Use 127.0.0.1 in every address anyway |

## What worked and should be kept

- Rules before models. Most devices were graded with no model call, and the model's answers still had to pass the Gatekeeper.
- One model client that records and replays. Repeat runs cost nothing and the demo runs with Wi-Fi off.
- The planted claim. The Gatekeeper rejecting a labelled made-up claim on stage is the trust moment of the demo.
- An isolated scorer. The score is believable because no agent could see the key.
- Two commands, health check and demo, kept working from the first slice.
- Money and hallucination numbers stored in the database. They make good slides.

## Numbers from the test build, for planning and for slides

- PHP2Shell: 98% agreement, 90% precision, 100% recall, 0 wrongly confirmed, 2 devices confirmed. Card matched the reference 100%.
- Hunt: 9 indicator lines on 3 devices, all found, no clean line hit. Detection test 5 of 5 attack lines, 0 of 8 clean lines.
- One offline run takes about 14 seconds. A fresh online run cost about one cent or less.
- 455 tests at the end. The whole test build's model spend was under one cent.
