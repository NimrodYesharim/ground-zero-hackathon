# Architecture and data flow

## Two phases

![Two phases](diagrams/two-phases.png)

Ground Zero works in two phases with the intel database between them. The stream is one way: phase 1 only writes into the database, phase 2 only reads it, and nothing flows back to the Scout.

**Phase 1, autonomous OSINT: from the internet to the database.** The Scout scrapes on its own: new CVEs from live CISA KEV, recent NVD records and the listed feeds, inside a publish window. It decides which deserve a deep look (D11) and digs into a whitelist of sites for their pages. It goes back to every feed, record and page on a schedule, so the database keeps itself up to date. The Librarian reads any page with AI into a fixed card schema, and every fact quotes its page. The Gatekeeper rejects any quote that is not on the page, then judges the rest. The Compactor settles conflicts and writes a new card version. Nobody pastes, picks or presses anything. The analyst controls the scraper through settings (publish window, workers, feeds, intervals, thresholds, caps, the model per role), on the page's settings panel. Spec 018.

![Phase 1](diagrams/phase-1-osint.png)

**Phase 2, exposure, hunt and Splunk: from the database to the SOC.** A heartbeat watches the database. A new entry goes to triage: does this CVE concern our fleet (D1, the Profiler)? If it does, the Profiler collects the device facts the card needs, the Correlator grades all 127 devices rules first, the Hunter searches the web logs in Splunk, and the detection rule becomes a saved search that stays off until the analyst approves it. A new card version re-grades only the devices that rest on a changed field. Live CVEs show the Gatekeeper's counts. PHP2Shell and Java4Shell, the two fictional scored scenarios, also show a score against the hidden answer key. Specs 005 to 010, 015 to 017.

![Phase 2](diagrams/phase-2-exposure.png)

Offline, phase 1 reads the seeded pages and the models replay recordings, so the demo runs with Wi-Fi off.

## The whole system on one page

![Full flow](diagrams/full-flow.png)

![Tech stack](diagrams/tech-stack.png)

One Docker Compose stack on one Apple silicon Mac. Everything listens on 127.0.0.1 only. The only things outside the Mac are the live web, which the Scout reads by itself (seeded copies when offline), and the two model services (not needed when replaying).

The system has seven groups, numbered as on the diagram:

| # | Group | What lives there | Job |
|---|---|---|---|
| 0 | Seed and data | Seed step, data files, recordings | Put the database and data in place once |
| 1 | Collect and verify intel | Scout, Librarian, source check, Compactor | Turn public pages about a CVE into a short intel card where every field has a cited passage |
| 2 | Proof store | Postgres, evidence ledger, hallucination log, read-only role, mock CyFleet API, gz-tools | Hold everything, and give agents read-only doors |
| 3 | Match devices | Profiler, rules engine, Jev judgments, Devil's Advocate | Grade each of 127 devices for the CVE, with proof |
| 4 | Hunt and act | Hunter, Sigma to SPL, detection test, Narrator | Look for signs of exploitation and draft a detection and a write-up |
| 5 | Analyst view | Analyst page, approval, Splunk | Show the run live, let the analyst approve drafts, and show the hunt, a dashboard and the approved rule in Splunk |
| 6 | Score, isolated | Answer key, scorer, scores | Score the run against a key no agent can see |

Three parts cut across all groups:

- **Heartbeat and LangGraph orchestrator.** The heartbeat notices what changed and queues the work. The orchestrator runs the steps in a fixed order, one run at a time, and saves an event per step.
- **Gatekeeper.** Checks every claim against its proof. Stage 1 is rules. Stage 2 is a typed judgment, used only when stage 1 cannot decide.
- **groundzero.llm.** The one door for every model call. It records, replays, logs cost and blocks outside calls when offline.

## The agents

![The agents](diagrams/agents-deck.png)

Nine agents, in run order. Each one owns decisions that rules cannot make, as it will in the real system. The pattern is the same everywhere: a rule decides when it can, a model answers when it cannot, code acts on the answer, and the Gatekeeper checks it before it counts.

| Agent | What it decides | Model type | Tools |
|---|---|---|---|
| Scout | Which new CVEs deserve a deep look? Which CVE is a page about? Which links to open, which pages to keep, when to look again? It scrapes the live web on its own and reads nothing back from the database | Jev, yes or no or one pick, where the crawl policy and its thresholds cannot decide | Live KEV, NVD, CVE.org, OSV, GitHub advisories, the listed feeds, crawl policy, its own crawl log and revisit list, Jev. Seeded copies offline |
| Librarian | Which facts does this page state, and which exact words say so? It reads any page, live or seeded | LLM, parser role, on every page; record rules (NVD, KEV) alongside | `intel_get_sources`, `intel_get_passage`, the model client |
| Gatekeeper | Does the passage support the claim, contradict it or say nothing? | Jev, one pick at stage 2, after the stage 1 rules | `evidence_get_proof`, `intel_get_passage`, Jev |
| Compactor | Do two sources really conflict? Is the card good enough to grade on? When a source changes, what is the new card version? | Jev, one pick per conflict, yes or no for a vague field | Supported claims, the source order, Jev |
| Profiler | Does a CVE the Scout stored concern our fleet? Which facts does this card need? What does this raw output say? | Jev pick for a precondition of an unknown kind, LLM parser role for raw output | `fleet_list_devices`, `fleet_get_device`, `intel_get_card`, the model client |
| Correlator | Does this device meet a precondition the rules cannot verify, including a kind no rule knows? | Jev, yes or no per unverified precondition | `intel_get_card`, `evidence_get_proof`, the rules engine, Jev |
| Devil's Advocate, extra | Is there proof that this grade is wrong? | Jev, yes or no, after the trap rules | `fleet_get_device`, `evidence_get_proof`, trap rules, Jev |
| Hunter | Did this hit succeed? Is a new address worth a search on all devices? | Jev pick per unsettled hit, yes or no before a follow-up search | `intel_get_card`, `logs_search`, pySigma, Jev |
| Narrator, extra | How to word what the supported claims say? | LLM, reasoner role, for wording only | `intel_get_card`, `evidence_get_proof`, the model client |

LLM means a text model reached through OpenRouter, used to read prose. Jev means TypeSafe's typed judgment: it answers yes, no or one pick with a probability, and code acts on it. The ten decisions, each with its rule, its model question and what follows, are in `specs/017-autonomy/spec.md`. The tools per agent follow the tool contract in `specs/001-ground-zero-demo/contracts/mcp-tools.md` and each agent's spec.

Three things stay with code on purpose: proof rows are written only by code, grades are set only by the rules engine from the answers, and nothing takes effect outside the system without the analyst.

## Autonomous OSINT

From the internet to intel with no human hand (spec 018). The Scout reads live CISA KEV, recent NVD records and the advisory feeds in `data/intel/feeds.json` on its own schedule. For each new CVE a rule, then Jev, decides whether it deserves a deep look (D11). The Scout then looks up the CVE's official records and digs into the whitelist of sites in the crawl policy, following references and links within those sites, under the fetch rules: http or https, no private address, the deny list, the whitelist, and caps. Every knob (publish window, workers, feeds, intervals, thresholds, caps, the model per role) is a setting in `data/intel/scout_settings.json`, changed on the page's settings panel and logged. It keeps a revisit list and fetches feeds, records and pages again on a schedule, so the intel database keeps itself up to date. A changed page becomes a new source document, the card gets a new version, and only the devices that depend on the changed field are graded again.

The Librarian reads every page with AI into a fixed card schema, and every fact quotes its page. Stage 1 of the Gatekeeper rejects any quote that is not on the page. Live CVEs have no answer key, so a live run shows the Gatekeeper's counts instead of a score. PHP2Shell and Java4Shell are fictional, so they stay as the two scored scenarios on seeded pages, and the rehearsal's live session is recorded so it replays offline.

## It runs by itself

![It runs by itself](diagrams/autonomy.png)

Nobody presses run. The stream is one way: the Scout reads the intel feed on its own and stores entries and pages in the database, and nothing flows back to it. A heartbeat wakes the rest of the system every 30 seconds, 10 in the demo, and each beat looks at five things in the database:

| The beat sees | It decides | What follows |
|---|---|---|
| A newly exploited CVE the Scout stored | The Profiler: does it concern this fleet? | A run starts by itself, or the entry is recorded as not relevant with the reason. A fleet change checks it again, without the Scout |
| A new source page the Scout stored, on its own revisit, for a CVE with a card | Which card fields the page touches | The page goes through the Librarian, the Gatekeeper and the Compactor, and only the grades it affects change |
| A device that joined or changed | Which open cards the device needs, by rule | The device is graded within two beats, and no other case changes |
| A hunt hit that contradicts a grade | Re-check that device, once | The page shows the contradiction until it is settled |
| A decision a model left open | Try again, three times at most | The rule path is used meanwhile, then the analyst is asked |

Every beat is recorded, also when nothing is new, and every decision is stored with what triggered it, whether a rule or a model made it, and why. The limits: one run at a time, a cap on every loop, and a daily model budget that is 0 until Nimi sets one, so until then answers come from recordings. With the autonomy switch off, beats are still recorded and nothing starts by itself. Spec 017 holds the details.

## Two exploits, one pipeline

![The two demo exploits](diagrams/demo-scenarios.png)

A scenario is one exploited CVE with everything the pipeline needs to work on it: seeded source pages, exact rule facts, recordings and a log set. The demo plays two.

- **PHP2Shell:** the main scenario. Slices 1 to 5 are built and proven on it. Exposure depends on the installed version, settings, modules and reachability.
- **Java4Shell:** the second scenario, added in slice 6. Exposure depends on the Java release line, a CPU feature and a workaround flag, so two devices with the same Java version can get different grades.

The demo command takes the scenario's name and only publishes its feed entry. Nothing else in the code names a scenario, a CVE or a product, so the second exploit needs data and no new code.

## Splunk

![Splunk in the demo](diagrams/splunk.png)

Splunk is the SOC's own tool, so the demo ends there. Three things happen in it:

1. **The hunt.** The 843 log lines are loaded once. The Hunter's search runs in Splunk and returns the same hits as the stored logs.
2. **The dashboard.** Each finished run sends its grades, cases, hunt hits, Gatekeeper decisions and score. One dashboard, made from a definition file, shows them for both exploits.
3. **The rule.** The detection rule made from the card's indicators is created as a saved search, switched off. The analyst's approval on the page switches it on.

Splunk never blocks a run. Without a healthy Splunk the Hunter searches the stored logs, the page shows the SPL as text, and the run says so. Specs 010, 015 and 016 hold the details.

## The order of one run

![Run order](diagrams/run-order.png)

0. The Scout, on its own, sees the CVE's entry in the intel feed, chooses which source pages to open and keep, and stores them. It reads nothing back.
1. The heartbeat sees the stored entry, the Profiler decides that it concerns this fleet, and the run starts.
2. Librarian proposes facts, each citing a passage.
3. Gatekeeper checks each fact.
4. Compactor judges the source conflicts, builds the intel card from the supported facts, and marks any gap so the devices that depend on it grade unknown.
5. Profiler decides which device facts the card needs and records them.
6. Correlator grades all 127 devices, rules first. One labelled made-up claim is planted here for the Gatekeeper to catch.
7. Devil's Advocate tries to disprove the confirmed and likely grades (extra).
8. Hunter searches the logs for the card's indicators, judges each hit, widens the search when a new address is worth it, and builds the Sigma rule and its SPL.
9. Narrator writes the draft write-up and the status per device (extra).
10. The run finishes. The scorer wakes up, reads the answer key, and stores the score.

The page shows all of it live, from the run's events, with the last beat and the list of decisions.

## Data flow

![Data flow](diagrams/data-flow.png)

Everything is rows in one Postgres database. Steps never hand data to each other directly: a step writes rows, the next step reads them.

| From | Through | To | What moves |
|---|---|---|---|
| Seeded pages, public feeds | Scout | source_docs | Page text with origin, time, hash and a "simulated" flag |
| source_docs | Librarian | proofs, claims | One proof per cited passage, one claim per proposed field |
| claims, proofs | Gatekeeper | claim verdicts, hallucinations | Supported, unsupported or pending, with the reason |
| Supported claims | Compactor | intel_cards | A new card version, insert-only: only supported fields, each mapped to its claim; the database numbers it, records the changed fields, skips an unchanged card and announces it |
| Fleet, through the CyFleet API and gz-tools | Profiler | proofs | Device facts: versions, settings, CPU, reachability, command outputs |
| intel_cards, device proofs | Correlator | cases, claims | One grade per device and CVE, with a rule trace |
| intel_cards indicators, web logs | Hunter | hunt_hits, proofs, claims, rules | Hits split into success and attempt, plus the Sigma and SPL text |
| Supported claims, cases, hunt_hits | Narrator | reports | Draft write-up and status per device |
| Every model call | groundzero.llm | llm_calls, recordings | Tokens, cost, stop reason, request and answer |
| Every step | Orchestrator | runs, run_events | Status, mode, cost, and one event per step |
| run_events | Page | The analyst's screen | The live conversation, grades, hits and score |
| cases, answer key | Scorer | scores | Agreement, precision, recall, wrongly confirmed, hallucination rate |
| The analyst's clicks | Page | Decisions on cases, reports and rules | Approve, reject, undo, each logged |

## The database signals

The database announces changes, so nothing has to poll:

| Signal | Fired when | Who listens |
|---|---|---|
| Intel card ready | A card is stored | Orchestrator, page |
| Run event | Any step emits an event | Page, which streams it to the browser |
| Run finished | A run's status becomes finished | Scorer |
| New intel, device changed | The exploit DB or a device row changes | Nothing tomorrow. Reserved for scans that start themselves |

## Who may read and write what

![Trust design](diagrams/trust-design.png)

| Part | Reads | Writes |
|---|---|---|
| Agents (Librarian, Correlator, Advocate, Hunter, Narrator) | Only through gz-tools and the CyFleet API | Claims and drafts, through the evidence code |
| Deterministic code (Scout, Profiler, Hunter's search, Compactor) | Tools and tables | Proofs, source_docs, cards |
| Gatekeeper | Claims and proofs | Verdicts and hallucinations |
| Page | Everything, with the read-only role | Only analyst decisions |
| Scorer | Cases and the answer key | Scores |
| No one else | The answer key | |

## The trust design in four lines

![Life of a claim](diagrams/claim-lifecycle.png)

1. Proof before claim: every statement points to stored proof rows.
2. Rules before models: a model is used only for what rules cannot decide, and its answer is checked like any other claim.
3. Read-only agents: an agent that can only read cannot break what it assesses.
4. Honest score: the key is outside every agent's reach, and the health check proves it on every start.

## One diagram per step

See `docs/03-steps.md`. The diagrams are in `docs/diagrams/`, each as a PNG and as a draw.io file in the same style as the full-flow diagram.
