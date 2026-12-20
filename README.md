# Ground Zero: hackathon build package

Prepared on Sun Dec 20, 2026 for the Sapir AI agents hackathon on Mon Dec 21, 10:00 AM to 8:45 PM.

Ground Zero is a vulnerability exposure and hunting system for a SOC. When a new exploited CVE arrives, it says which of 127 devices are really exposed, with proof for every claim, hunts for signs of exploitation, catches made-up claims and scores itself against a hidden answer key.

## How tomorrow works

![What we bring](docs/diagrams/what-we-bring.png)

The Dec 17 to 19 build on Windows was a test run. Tomorrow the code is written again from zero on one Apple silicon Mac, in this repo. The database and data are reused. Everything in this package exists so the rebuild starts with the decisions already made and the test run's mistakes already known.

What this package assumes, and what to confirm with the organizers:

- **Allowed to bring:** specs, plans, diagrams, instructions, the database and its data files.
- **Not brought:** any code file from the test repo. No Python, no Compose file, no Dockerfile, no page files, no tests. The answer key also stays outside this repo.
- **To confirm:** whether the recorded model answers, the seeded source pages and the answer key count as "the DB". This package assumes yes for data and treats anything that runs as code.

## What is in here

| File | What it is |
|---|---|
| `CLAUDE.md` | Standing rules for Claude Code in this repo |
| `docs/01-lessons-from-test-build.md` | Every problem and fault from the test build, and what to do instead |
| `docs/02-architecture.md` | The architecture and the data flow, with diagrams |
| `docs/03-steps.md` | Each step: what it is (agent, script or service), its exact purpose, what it reads and writes |
| `docs/04-tech-stack.md` | The tech stack with versions, and why each piece is there |
| `docs/05-build-plan.md` | Build order in seven slices, every task with a "done when" check, and the cut list |
| `docs/06-time-plan.md` | Hour by hour, 10:00 AM to 8:45 PM |
| `docs/07-team-tasks.md` | Who does what, for a team of three with one build machine |
| `docs/08-prep-today.md` | What to do on Sunday: export the database, check the Mac, settle the open decisions |
| `docs/09-start-prompt.md` | The first message to paste into Claude Code tomorrow |
| `docs/constitution.md` | The nine project principles, as ratified Dec 17 |
| `docs/diagrams/` | 30 diagrams in one style, each as an image and an editable draw.io file: architecture, data flow, run order, life of a claim, trust design, the agents on one slide, how it runs by itself, the two demo exploits, Splunk in the demo, what we bring, time plan, team tasks and one per step |
| `specs/` | The feature specs with data model and contracts: 14 copied from the test repo, the Splunk spec rewritten and two new Splunk specs added on Dec 20 |
| `db/groundzero_seed.sql` | The seeded database, loaded once into an empty database |
| `data/` | Seeded source pages for both exploits, the detection log set, the crawl policy and the intel reference |
| `specs/001-ground-zero-demo/tasks.md` | The task list for the whole rebuild, 80 tasks in the plan's slice order, each with its check |
| `specs/017-autonomy/spec.md` | How the system starts and keeps going by itself, and the ten decisions the agents make |
| `specs/AMENDMENTS.md` | What the test build showed the specs need, as requirements to build in from the start |

## The demo in one paragraph

![Two phases](docs/diagrams/two-phases.png)

The headline is autonomous OSINT: from the internet to intel with no human hand. The Scout scrapes live CISA KEV, recent NVD records and advisory feeds on its own, digs into a whitelist of sites for each CVE's pages and goes back to them on a schedule, so the intel database keeps itself up to date. The Librarian reads any page with AI, and every fact must quote its page to pass the Gatekeeper. Spec 018.

Two scored exploits show the rest of the pipeline, on seeded pages, because they are fictional CVEs with a hidden answer key. One command starts the system, and from then on nobody presses run. A heartbeat watches the intel feed and the fleet. When PHP2Shell's entry lands in the feed, the Scout picks it up and stores it with the source pages it chose to open and keep, and data only ever flows on from there. The system decides that the CVE concerns this fleet and starts by itself: the Librarian extracts the exploit conditions with a cited passage for each, the Gatekeeper checks every claim against its proof, the Correlator grades all 127 devices by rules first, the Hunter searches 843 log lines for the indicators, and an isolated scorer compares the grades with a hidden answer key. The analyst page shows it live. In the test build this run scored 98% agreement with no device wrongly confirmed, at $0 on replay.

![It runs by itself](docs/diagrams/autonomy.png)

Then a second exploit arrives, Java4Shell, and the system starts again on the same code. There the answer depends on the CPU as well as the Java version, so two devices with the same version get different grades. In the test build it also scored 98% with no device wrongly confirmed.

![The two demo exploits](docs/diagrams/demo-scenarios.png)

The demo ends in Splunk: the hunt's search runs there, one dashboard shows both exploits, and the detection rule that the analyst approves on the page is switched on there.

![Splunk in the demo](docs/diagrams/splunk.png)

## Order of reading for tomorrow

1. `docs/06-time-plan.md` and `docs/07-team-tasks.md`, for the whole team.
2. `docs/09-start-prompt.md`, pasted into Claude Code at 10:00 AM.
3. Claude Code reads `CLAUDE.md`, `docs/constitution.md`, `specs/`, `specs/AMENDMENTS.md` and `docs/05-build-plan.md` before writing anything.
