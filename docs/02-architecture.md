# Architecture and data flow

## The whole system on one page

![Full flow](diagrams/full-flow.png)

One Docker Compose stack on one Apple silicon Mac. Everything listens on 127.0.0.1 only. The only things outside the Mac are the public sources (optional) and the two model services (not needed when replaying).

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

- **LangGraph orchestrator.** Runs the steps in a fixed order, one run at a time, and saves an event per step.
- **Gatekeeper.** Checks every claim against its proof. Stage 1 is rules. Stage 2 is a typed judgment, used only when stage 1 cannot decide.
- **groundzero.llm.** The one door for every model call. It records, replays, logs cost and blocks outside calls when offline.

## The agents

![The agents](diagrams/agents-deck.png)

Nine agents, in run order. Three use a model, and only where rules cannot decide:

| Agent | Model type | Tools | What it is for |
|---|---|---|---|
| Scout | No model | Seeded source pages, crawl policy | Gathers the source text about one CVE |
| Librarian | LLM, parser role | `intel_get_sources`, `intel_get_passage`, the model client | Turns pages into facts, each citing its passage |
| Gatekeeper | Jev, one Choice at stage 2 | `evidence_get_proof`, `intel_get_passage`, Jev | Decides whether a claim is backed by its proof |
| Compactor | No model | Supported claims, the source order | Builds the intel card |
| Profiler | No model | `fleet_list_devices`, `fleet_get_device`, `intel_get_card` | Records each device's facts as proofs |
| Correlator | Jev, yes or no per unverified precondition | `intel_get_card`, `evidence_get_proof`, the rules engine, Jev | Grades all 127 devices |
| Devil's Advocate, extra | Jev, yes or no | `fleet_get_device`, `evidence_get_proof`, trap rules, Jev | Tries to disprove confirmed and likely grades |
| Hunter | No model | `intel_get_card`, `logs_search`, pySigma | Finds the indicators in the logs and writes the detection rule |
| Narrator, extra | LLM, reasoner role | `intel_get_card`, `evidence_get_proof`, the model client | Writes the draft write-up and status |

LLM means a text model reached through OpenRouter. Jev means TypeSafe's typed judgment: it answers yes, no or one pick with a probability, and code makes the decision. The tools per agent follow the tool contract in `specs/001-ground-zero-demo/contracts/mcp-tools.md` and each agent's spec.

## Two exploits, one pipeline

![The two demo exploits](diagrams/demo-scenarios.png)

A scenario is one exploited CVE with everything the pipeline needs to work on it: seeded source pages, exact rule facts, recordings and a log set. The demo plays two.

- **PHP2Shell:** the main scenario. Slices 1 to 5 are built and proven on it. Exposure depends on the installed version, settings, modules and reachability.
- **Java4Shell:** the second scenario, added in slice 6. Exposure depends on the Java release line, a CPU feature and a workaround flag, so two devices with the same Java version can get different grades.

The demo command takes the scenario's name. Nothing else in the code names a scenario, a CVE or a product, so the second exploit needs data and no new code.

## Splunk

![Splunk in the demo](diagrams/splunk.png)

Splunk is the SOC's own tool, so the demo ends there. Three things happen in it:

1. **The hunt.** The 843 log lines are loaded once. The Hunter's search runs in Splunk and returns the same hits as the stored logs.
2. **The dashboard.** Each finished run sends its grades, cases, hunt hits, Gatekeeper decisions and score. One dashboard, made from a definition file, shows them for both exploits.
3. **The rule.** The detection rule made from the card's indicators is created as a saved search, switched off. The analyst's approval on the page switches it on.

Splunk never blocks a run. Without a healthy Splunk the Hunter searches the stored logs, the page shows the SPL as text, and the run says so. Specs 010, 015 and 016 hold the details.

## The order of one run

![Run order](diagrams/run-order.png)

1. Scout collects the source pages for the CVE.
2. Librarian proposes facts, each citing a passage.
3. Gatekeeper checks each fact.
4. Compactor builds the intel card from the supported facts.
5. Profiler records the device facts the card needs.
6. Correlator grades all 127 devices, rules first. One labelled made-up claim is planted here for the Gatekeeper to catch.
7. Devil's Advocate tries to disprove the confirmed and likely grades (stretch).
8. Hunter searches the logs for the card's indicators and builds the Sigma rule and its SPL.
9. Narrator writes the draft write-up and the status per device (stretch).
10. The run finishes. The scorer wakes up, reads the answer key, and stores the score.

The page shows all of it live, from the run's events.

## Data flow

![Data flow](diagrams/data-flow.png)

Everything is rows in one Postgres database. Steps never hand data to each other directly: a step writes rows, the next step reads them.

| From | Through | To | What moves |
|---|---|---|---|
| Seeded pages, public feeds | Scout | source_docs | Page text with origin, time, hash and a "simulated" flag |
| source_docs | Librarian | proofs, claims | One proof per cited passage, one claim per proposed field |
| claims, proofs | Gatekeeper | claim verdicts, hallucinations | Supported, unsupported or pending, with the reason |
| Supported claims | Compactor | intel_cards | Only supported fields, each mapped to its claim |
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
