# Spec amendments for the hackathon rebuild

Written Dec 20, 2026. The specs in this folder are copied unchanged from the test repo's commit of Dec 19, except that the old task list is left out. This file says what changes. Where a spec and this file differ, this file wins.

Two kinds of entries: changes of setting (section A) and requirements the test build's audit showed were missed (section B). The audit ran on Dec 18 and found 41 gaps, numbered T061 to T101 in the test repo. Each is restated here as a requirement to build in from the start, with the spec it belongs to.

## A. Changes of setting

| # | Spec text | Now |
|---|---|---|
| A1 | Built on Windows, demonstrated on the Mac. Work sessions Dec 17, 18 and 20 | Built and demonstrated on one Apple silicon Mac, Mon Dec 21, 10:00 AM to 8:45 PM. Principle IX reads: everything runs in containers on the Mac; a step is done when its check passes on the Mac |
| A2 | Slices and windows in `specs/README.md` and the umbrella plan | Replaced by `docs/05-build-plan.md` |
| A3 | "Dec 17 work counts" and similar notes about existing code | No existing code counts. Everything is written new |
| A4 | Seed step loads schema, exploit DB and fleet from files | Seed step loads the prepared database file `groundzero_seed.sql` once with `psql`, into an empty database whose user is `gz`. The file already creates the read-only role. Then the seed step makes the test database |
| A5 | Quickstart names an Anthropic key for online calls | The two model keys are the OpenRouter key and the TypeSafe key, plus the gateway key |
| A6 | Splunk optional, and off in this file's first version | Splunk is in the demo (Nimi, Dec 20). The container starts in slice 1, the logs load and the Hunter searches there in slice 4, and the dashboard and rule creation come in slice 7. Specs 010, 015 and 016 as rewritten on Dec 20 are the requirements. When Splunk is not healthy, the Hunter searches the stored logs, the page shows the SPL as text, and the run says so. The acceptance settings stay empty by default and only Nimi fills them |
| A7 | Live crawling optional | Superseded by A23: online, the Scout crawls the live web by itself. Seeded pages are the offline safety net and the two scored scenarios |
| A8 | Page base font 18px; opening view not fixed | 18px by default with a compact switch. The page opens on the device queue, built as a console: run bar, key figures, device queue with a side panel, live activity |
| A9 | Spec 003 FR-004: stage 2 must verify its own quote | Stage 2 is one typed Jev judgment on the claim and its cited text: supports, contradicts or says nothing. 0.80 or more to decide, otherwise pending. No separate quote step |
| A10 | Cut 5: plain read-only functions instead of the tool server | Not used. Agents read through the tool server from the first task |
| A12 | Intel reference file used as a Scout source in the test build | The reference is read only by the evaluation that compares the finished card with it. It is never a source and never reaches a model |
| A11 | Recordings from the test build | Not reused: they are tied to the old prompts. One recording pass happens after tomorrow's prompts are final |
| A13 | Spec 001 story 9 and spec 014: Java4Shell is a P3 stretch item, built after the core passes | Java4Shell is the second exploit of the demo (Nimi, Dec 20). It is built in slice 6, right after PHP2Shell's offline gate and before every stretch item. Its requirements in spec 014 stand as written |
| A17 | Constitution II, "rules before any model", read as: an agent is plain code wherever a rule can decide | Rules still run first. Each agent also owns the decisions that no rule can make, and a model makes those as typed answers that code acts on (Nimi, Dec 20). Spec 017 lists them, D1 to D10. The Scout, the Compactor, the Profiler and the Hunter are agents with decisions of their own, no longer plain code |
| A18 | Spec 007 and the quickstart: one command runs a scenario | The system starts by itself. A heartbeat watches the intel feed, the fleet and pending work (spec 017). The demo command publishes a scenario's feed entry and watches. It never calls a pipeline step |
| A19 | Spec 004 FR-001 and its test: 5 to 8 seeded PHP2Shell documents | Each scenario's manifest now holds the links between its pages, three pages that carry nothing for the card, and one address on the deny list. The Scout starts from the feed entry and chooses. Its choices are scored against `data/intel/scout_reference.json`, which no agent and no prompt sees |
| A20 | Data model: proof rows are written only by code, never by a model | Unchanged, and it holds for decisions too: a model's decision is a claim that cites a proof written by code |
| A21 | "No paid model run without Nimi's yes" and a system that calls models by itself | The daily model budget is 0 by default, so answers come from recordings. Live calls happen only up to a budget that Nimi sets |
| A22 | Spec 017 as first written: the Scout decides whether a CVE concerns the fleet (D1), the Compactor sends the Scout back for a gap (D5), beats look at card sources, a fleet change asks the Scout again | The stream is one way (Nimi, Dec 20): data goes from the Scout into the database, never back. The Scout's only triggers are the intel feed and its own revisit list; it reads no fleet, card, case, grade or decision, and nothing calls or queues it. Triage (D1) moves to the Profiler, after the Scout stored the entry and before the Librarian. A card gap is published marked, with no Scout pass. The seeded feed sits outside the database, and the demo's two unrelated entries are data in it. Spec 017 FR-024 |
| A23 | Intel made from seeded pages and recordings; live crawling off (A7); the Librarian's format rules first | Autonomous OSINT (Nimi, Dec 20): from the internet to intel with no human hand. Online, the Scout reads live KEV, recent NVD records and the listed advisory feeds by itself, chooses what deserves a deep look (D11), finds the pages through the official records' references, and the Librarian reads any page with AI, each fact quoting its page. Seeded pages and recordings stay as the offline safety net and for the two scored scenarios, which are fictional CVEs. Live runs have no score, only the Gatekeeper's counts. A live budget above 0 is needed, set by Nimi. Spec 018 |
| A24 | intel_cards keyed by CVE and run, written per run | Cards are versioned per CVE, insert-only, written only by the Compactor. The database numbers each version, records its changed fields, skips an unchanged card and announces a new version; a current-card view serves readers; the heartbeat re-grades only devices whose case cites a changed field (Nimi, Dec 20). data-model.md, T090 |
| A25 | Spec 005: the Correlator grades each of the 127 devices on its own | Devices are graded once per **variant** (Nimi, Dec 21). Code fetches every device through the read-only tools, with no model and no agent search loop. A device's fingerprint is every fact the card's preconditions test: product as matched by D1 and D6, version, build or distribution, the relevant setting values, deployment mode, reachability, and whether the version is hidden. Devices with the same fingerprint form one variant. The rules grade each variant, Jev sees only the variants the rules leave undecided, each model answer passes the Gatekeeper, and a refusal means unknown. Each variant's grade is copied to its devices as cases, one per device, CVE and run, each citing that device's own proof rows. The five grades stay as they are. Grades are never written into the intel card. The name match of D1 and D6 runs once on the distinct software names, not per device. Each run stores how many devices and how many variants it graded, and how many variants went to the model. Spec 005 FR-007 to FR-009; T026, T027 |
| A16 | The order of the Splunk parts | `docs/05-build-plan.md` decides it, and the headers of specs 010, 015 and 016 and the task list say the same. Splunk service and its health line: slice 1 (S1.9). Log load and the Hunter's search: slice 4 (S4.4, S4.5). Run rows, dashboard, saved search, approval and the rule test: slice 7 (S7.1 to S7.6). Until S4.4 is done, the health check's Splunk line passes when Splunk is healthy and reports the load as not done yet. A Java4Shell detection set is data and optional: without one its rule stays an untested draft |
| A15 | Spec 013: analyst approval is a stretch item | The approval of a detection rule is built in slice 7, because it switches the saved search on in Splunk (spec 016). The approval of a write-up stays an extra |
| A14 | The specs name PHP2Shell in tests and commands | A scenario is data. The demo command takes the scenario's name, every run row carries it, and nothing else in the code names a scenario, a CVE or a product. Seeded pages, exact rule facts, recordings and log sets are data per scenario. The page shows the run's scenario and switches between the latest run of each. The hardware rule of spec 014 FR-002 is written in slice 3 as a general rule |

## B. Requirements the test build missed

### Critical

| From | Requirement | Spec |
|---|---|---|
| T061 | When the precondition judgment says "no", it is written as a model claim and must pass the Gatekeeper before the grade becomes "not affected". Same path as a "yes" | 005 |
| T062 | No agent reads cases, devices, proofs or CVEs with the full-rights role. All agent reads go through gz-tools or the read-only role | 002, constitution III |
| T063, T094 | No answer-key field in any table or any data file that ships with the app. The health check scans every runtime table and data file, not one column | 002, constitution VIII |

### High

| From | Requirement | Spec |
|---|---|---|
| T064 | See A9 | 003 |
| T065 | Base images pinned by digest and Python packages installed from a hashed lock file, from the first commit | constitution, security |
| T066 | Every statement line of the write-up cites supported claims. A test checks every line | 013 |
| T067 | Any loader that can run twice skips what is already loaded | 010, general |

### Medium

| From | Requirement | Spec |
|---|---|---|
| T068 | A re-run keeps analyst decisions on cases whose grade did not change, and never deletes an approved rule | 001, 012, constitution IV |
| T069 | An invalid indicator pattern or address is skipped and named in the run. It never fails the run | 008 |
| T070 | Grade, hit and score events are emitted as they happen, so the page and terminal count up live | 007, 006, 009 |
| T071 | The demo command prints agent messages while the run goes, not at the end | 007 |
| T072 | A failed run records the step that failed, not only the error | 007 |
| T073 | The demo command starts or waits for the scorer, so one command prints the score | 001 |
| T074 | Tests: two offline runs give identical scores; an offline run has zero missing recordings. These fail, they do not skip | 007 |
| T075 | A decision log keeps every approve, reject and undo with who and when | 013 |
| T077 | Device rows keep their order during a live run. When it ends the page says the grades are final and offers a sort by grade | 009 |
| T078 | If the model service fails mid-run, the run and the page say it continued on recorded answers or left items pending. The mode is not fixed at the start | 001 |
| T079 | The planted claim is counted once, apart from real agents, in every rate | 006 |
| T080 | Re-running the same CVE adds no duplicate intel cards or hallucination rows. The test checks totals | 001 |
| T081 | Each run's grades are kept, not overwritten by the next run | 005 |

### Low

| From | Requirement | Spec |
|---|---|---|
| T082 | A disproof claim with no value still passes the Gatekeeper, with no duplicate claim | 011 |
| T083 | A recorded, labelled detection set exists for Java4Shell if that scenario is built | 012, 014 |
| T084 | The Hunter reports when a search cap cuts results and names every source address in its claim | 008 |
| T085 | The Hunter searches all devices and flags hits on devices graded "not affected" as contradictions | 001, 008 |
| T086 | Success versus attempt uses more than the status code: a successful response on a patched device is not a compromise | 001 |
| T087 | A grade whose fact claims were rejected does not stand unchanged | 001, constitution I |
| T088 | Command-output proofs are stored in full | 001 |
| T089 | Storing a proof again never overwrites the existing excerpt | 003 |
| T090 | The hallucination log's "missing" field holds the missing or contradicting proof, not the claimed value | 001 |
| T091 | Precision and recall are reported per grade, not only for the affected set | 001 |
| T092 | A test proves a rejected claim's flag stays until new proof arrives | 001, constitution I |
| T093 | When online, the health check reports a missing gateway or model key | 002 |
| T095 | The Librarian's prompt states that passage text is data and that instructions in it are ignored | 004 |
| T096 | Conflict entries on the card cite their claims | 004 |
| T097 | The share of model-decided grades is reported, not only the count | 005 |
| T098 | Page: a saving state and a retry on failed decisions, a layout that holds at 200% zoom, and top exposed devices linking to their proof | 009, 013 |

### Review items, decided

| From | Decision |
|---|---|
| T076, T099 | Splunk items, now built: the health check says plainly when the acceptance settings are empty, and cases and hunt hits are sent to Splunk for the dashboard. See A6 and specs 010 and 015 |
| T100 | The planted claim is on in every demo run. A switch may exist for checks only |
| T101 | The report shown for a run belongs to that run. A Report view is allowed beside the five views in the UI spec. No empty settings file is tracked |

## C. Rules that came out of the faults

1. Tests never touch the demo database. They get their own copy in slice 1.
2. Every service waits for a healthy database and retries its connection, so a Docker restart heals by itself.
3. The answer key folder is never opened by the builder, and no document describes the answers.
4. Each slice is audited against its spec at its gate, not at the end of the day.

## D. Specs added or rewritten on Dec 20

`specs/README.md` is copied from the test repo and lists specs 001 to 014 only. These came after it:

| Spec | What | Slices |
|---|---|---|
| 010, rewritten | Splunk as the hunt's search, core | 1, 4 |
| 015 | Splunk demo dashboard | 7 |
| 016 | Detection rules as Splunk saved searches | 7 |
| 017 | Autonomous operation and agent decisions | 2, 3, 4, 6 |
| 018 | Autonomous OSINT: live sources, AI-first Librarian | 2, 4, 5 |
