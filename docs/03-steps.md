# The steps, one by one

Each step has a diagram in `docs/diagrams/`, as an image and as an editable draw.io file, in the same style as the full-flow diagram.

| # | Step | What it is | Core or extra | Uses a model |
|---|---|---|---|---|
| 0 | Seed and data | one-shot script, no model | Core | No |
| 1 | Scout | agent, crawl policy and rules first, typed judgment for the rest | Core | Yes |
| 2 | Librarian | agent, AI on every page, record rules alongside | Core | Yes |
| 3 | Gatekeeper | checker, stage 1 rules, stage 2 typed judgment | Core | Yes |
| 4 | Compactor | agent, rules first, typed judgment for conflicts | Core | Yes |
| 5 | Read-only doors | two services, no model | Core | No |
| 6 | Profiler | agent, known kinds by table, a model for the rest | Core | Yes |
| 7 | Correlator | agent, rules first, typed judgment only when undecided | Core | Yes |
| 8 | Devil's Advocate | agent, extra | Extra | Yes |
| 9 | Hunter and Sigma to SPL | agent, fixed search, typed judgment for outcomes | Core | Yes |
| 10 | Detection test | script, slice 7 | Core, slice 7 | No |
| 11 | Narrator | agent, extra | Extra | Yes |
| 12 | Orchestrator and heartbeat | LangGraph graph and a loop, no model of its own | Core | No |
| 13 | Model gateway | client module and gateway service | Core | Yes |
| 14 | Analyst page | web page, no model | Core | No |
| 15 | Scorer | isolated service, no model | Core | No |
| 16 | Splunk | service, the SOC's own tool | Core, slices 1, 4 and 7 | No |
| 17 | Health check and demo command | two commands, kept working from the first slice | Core | No |

## Step 0: Seed and data

![Step 0](diagrams/step-00-seed-and-data.png)

- **What it is:** one-shot script, no model.
- **Purpose:** Loads the prepared database and data files once, so every other step starts from the same 345 CVEs, 127 devices and 843 log lines.
- **Reads:** Database dump (schema, exploit DB, fleet, logs); Source pages (seeded pages for each scenario); Recordings (recorded model answers, replay costs $0).
- **Parts:** Seed (one-shot, skips if already seeded).
- **Writes:** Postgres 16 (345 CVEs · 127 devices · 843 log lines); gz_reader role (read-only role for the tools and the page); Test database (a separate copy, used only by the tests).
- **Model use:** None. A plain script.
- **Done when:** Starting twice duplicates nothing, and the health check counts 345 or more CVEs and 127 devices.
- **Spec:** 002 Platform skeleton. **Priority:** Core.
- **From the test build:** Tomorrow the seed is a restore of the database dump. Keep it safe to run twice. Make the test database here, not later.

## Step 1: Scout

![Step 1](diagrams/step-01-scout.png)

- **What it is:** agent, crawl policy and rules first, typed judgment for the rest.
- **Purpose:** Works on its own from the intel feed and gathers each CVE's source text: it chooses which links to open and which pages to keep. Data flows only from the Scout into the database, never back.
- **Reads:** Live feeds (KEV, recent NVD, feeds.json; seeded offline); Whitelisted sites (records, vendors, distros, write-ups); Settings and revisit list (window, workers, caps; its crawl log).
- **Parts:** Deep look (D11: KEV or thresholds, else Jev; D12 which CVE); Link choice (which unseen links to open, 12 pages at most); Page choice (keep it or turn it down, with the reason).
- **Writes:** source_docs (text, origin, time, hash, simulated flag); Decisions (each choice, by rule or by model); Run events (messages the page shows live).
- **Gatekeeper:** A model's choice is a claim that cites the page text, checked before the page is kept.
- **Model use:** Jev yes or no for links and pages, only where the rules cannot decide. Page text is data, never instructions. No exploit code is fetched or stored.
- **Done when:** The five PHP2Shell pages are kept, at least two of the three others are turned down, and the denied address is never opened.
- **Spec:** 004 Intel card and 017 decisions D1 to D3. **Priority:** Core.
- **From the test build:** In the test build it only downloaded. Tomorrow it chooses, on seeded pages and their links. Live crawling stays behind a switch: three public sources were blocked on the test network.

## Step 2: Librarian

![Step 2](diagrams/step-02-librarian.png)

- **What it is:** agent, AI on every page, record rules alongside.
- **Purpose:** Reads every page the Scout kept, live or seeded, whatever its layout, into the fixed card schema. Each fact quotes its page. It proposes; it never decides.
- **Reads:** Source passages (numbered lines of each page, through gz-tools); Golden record (never shown to it: the test reference only).
- **Parts:** Model extraction (any page: field, value, verbatim quote); Record rules (NVD configurations, KEV fields, as claims).
- **Writes:** Proofs (one row per cited passage); Claims (one per proposed field, waiting for a verdict).
- **Gatekeeper:** Checks every proposed field against its cited passage. A field that cites a missing passage is rejected and logged.
- **Model use:** Parser role through groundzero.llm, recorded and replayed. A refusal leaves the field pending.
- **Done when:** On a page layout it has never seen, every accepted field quotes the page, and a wrong quote is rejected where you can see it.
- **Spec:** 004 Intel card. **Priority:** Core.
- **From the test build:** The reference answer for the card must never reach the model. Compare against it only in a test.

## Step 3: Gatekeeper

![Step 3](diagrams/step-03-gatekeeper.png)

- **What it is:** checker, stage 1 rules, stage 2 typed judgment.
- **Purpose:** Decides whether a claim is backed by its proof. Nothing becomes a card field, a grade or a hit without passing here.
- **Reads:** Claims (pending, from any agent); Proofs (the rows each claim cites); Planted claim (one labelled made-up claim per run).
- **Parts:** Stage 1 rules (proof exists, same subject, value present); Stage 2 judgment (Jev Choice on the cited text, 0.80 or pending).
- **Writes:** Verdicts (supported, unsupported or pending); Hallucinations (agent, model, reason and prompt); Run events (each verdict, shown on the page).
- **Model use:** Only at stage 2, as a typed Jev judgment. A refusal or an offline miss leaves the claim pending.
- **Done when:** Every bad claim in the test set is rejected, no good one is, and the planted claim is rejected in every run.
- **Spec:** 003 Evidence ledger and Gatekeeper. **Priority:** Core.
- **From the test build:** Count the planted claim apart from real agents. Decide today whether stage 2 must quote the text or whether the typed judgment is enough.

## Step 4: Compactor

![Step 4](diagrams/step-04-compactor.png)

- **What it is:** agent, rules first, typed judgment for conflicts.
- **Purpose:** Builds the card from supported fields, settles real conflicts, and inserts a new version when a source changes.
- **Reads:** Supported claims (fields that passed the Gatekeeper); Source precedence (vendor, NVD, distro, KEV, write-up).
- **Parts:** Conflict kind (same value, different scope, or real conflict); Good enough (publish, or publish with the gap marked); Compactor (builds the card, records each conflict).
- **Writes:** intel_cards (a new version, insert-only, supported fields only, each mapped to its claim); Decisions (each conflict and how it was settled); Card announcement (database notice naming the version and its changed fields).
- **Gatekeeper:** A conflict judgment is a claim that cites both passages.
- **Model use:** Jev pick for the kind of conflict, Jev yes or no for a field too vague to test. A real conflict is settled by the source order.
- **Done when:** PHP2Shell's two disagreements are classed as one real conflict and one different scope, and every field resolves to a source passage.
- **Spec:** 004 Intel card and 017 decisions D4 and D5. **Priority:** Core.
- **From the test build:** In the test build the higher source always won. Tomorrow it first judges whether the two really conflict, and the card records which it was.

## Step 5: Read-only doors

![Step 5](diagrams/step-05-read-only-doors.png)

- **What it is:** two services, no model.
- **Purpose:** The only way agents reach devices, intel, evidence and logs. Both doors can read and cannot write.
- **Reads:** Fleet tables (devices, software, settings, command outputs); Intel and evidence (source pages, cards, proofs); Web logs (843 simulated log lines).
- **Parts:** Mock CyFleet API (:8100 · device list, detail and links); gz-tools (MCP) (:8200 · seven read-only tools).
- **Serves:** Librarian (reads source passages); Profiler (reads device profiles); Hunter (searches the logs).
- **Model use:** None.
- **Done when:** Any write is refused, and the health check gets an answer from both services.
- **Spec:** 002 Platform skeleton. **Priority:** Core.
- **From the test build:** In the test build agents read the database directly with the full-rights role. Route every agent read through these doors from the first task.

## Step 6: Profiler

![Step 6](diagrams/step-06-profiler.png)

- **What it is:** agent, known kinds by table, a model for the rest.
- **Purpose:** Decides whether a CVE the Scout stored concerns this fleet and which device facts the intel card needs, reads them through the read-only tools, and reads raw output that no pattern can.
- **Reads:** Intel card (which product and preconditions matter); Device profile (through gz-tools and the CyFleet API).
- **Parts:** Triage (does the stored CVE concern this fleet); Collection plan (which facts this card needs, as proofs); Raw output (read by pattern, else by the parser).
- **Writes:** Proofs (versions, settings, CPU, reachability, outputs); Fact claims (a model-read value cites its excerpt); Collection requests (what could not be read, said plainly).
- **Gatekeeper:** A value the model read counts only after its claim passes against the excerpt.
- **Model use:** Jev yes or no for triage, Jev pick for a precondition of an unknown kind, parser role for raw output. Proof rows are written by code only.
- **Done when:** Every device has proof rows for the card's facts, or a collection request.
- **Spec:** 005 Exposure correlation and 017 decisions D6 and D7. **Priority:** Core.
- **From the test build:** A fact that could not be read is recorded as "not collected". It later becomes an "unknown" grade with a collection request.

## Step 7: Correlator

![Step 7](diagrams/step-07-correlator.png)

- **What it is:** agent, rules first, typed judgment only when undecided.
- **Purpose:** Grades all 127 devices for the CVE: confirmed, likely, mitigated, unknown or not affected, each with a rule trace and proof. A precondition of a new kind is decided by a Jev judgment citing the device fact.
- **Reads:** Intel card (affected and fixed versions, preconditions); Device proofs (the facts the Profiler recorded).
- **Parts:** Variants (devices with the same fingerprint of tested facts are graded once, A25); Rules engine (version, backport, setting, module, reachability); Jev judgments (yes or no for each unverified precondition, once per undecided variant).
- **Writes:** Cases (one grade per device, with its rule trace); Claims (every grade but "not affected" cites proof); Grade events (progress the page shows live).
- **Gatekeeper:** A model-made grade counts only after its claim passes, for a yes and for a no.
- **Model use:** Jev Noul judgment; code makes the decision from the answer. A refusal means unknown, never a guess.
- **Done when:** All 127 devices have a grade, 80% or more by rules alone, and no device is wrongly confirmed.
- **Spec:** 005 Exposure correlation. **Priority:** Core.
- **From the test build:** A "no" from the model must pass the Gatekeeper just like a "yes". A re-run keeps the analyst's decision when the grade did not change.

## Step 8: Devil's Advocate

![Step 8](diagrams/step-08-devil-s-advocate.png)

- **What it is:** agent, extra.
- **Purpose:** Tries to disprove each confirmed or likely grade before it is final, using the known traps.
- **Reads:** Cases (devices graded confirmed or likely); Device proofs (changelog, settings, CPU and runtime facts).
- **Parts:** Trap rules (backported fix, blocking setting, hardware); Jev judgment (only what the rules cannot decide).
- **Writes:** Challenge outcome (grade stands, is downgraded or is rejected); Claims (the reason, citing proof).
- **Gatekeeper:** Every outcome is a claim and passes here, including "no disproof found".
- **Model use:** Jev Noul judgment, recorded and replayed.
- **Done when:** No trap device ends confirmed, and agreement with the answer key does not drop.
- **Spec:** 011 Devil's Advocate. **Priority:** Extra.
- **From the test build:** Every outcome goes through the Gatekeeper, including the ones with no value attached.

## Step 9: Hunter and Sigma to SPL

![Step 9](diagrams/step-09-hunter-and-sigma-to-spl.png)

- **What it is:** agent, fixed search, typed judgment for outcomes.
- **Purpose:** Searches the web logs for the card's indicators, judges whether each hit succeeded, and decides whether a new address is worth a search on all devices.
- **Reads:** Indicators (user agent, file name pattern, addresses); Web logs (843 lines, through the logs_search tool); Cases (grades, to flag hits on unaffected devices).
- **Parts:** Sigma rule (built from the indicators, bad ones skipped); Log search (in Splunk, stored logs as fallback); Hunter (judges outcomes, widens the search, three times at most).
- **Writes:** hunt_hits (device, time, source address, outcome); Proofs and claims (each hit cites its log line); Rules (Sigma and SPL text, kept as drafts).
- **Gatekeeper:** Every hit and every outcome is a claim that cites its log lines.
- **Model use:** Jev pick for a hit the rules cannot settle, Jev yes or no before a follow-up search. The search and the rule are built by code.
- **Done when:** Every indicator line is found, no clean line is hit, and the hunt takes under 10 seconds.
- **Spec:** 008 Hunter and 017 decisions D8 to D10. **Priority:** Core.
- **From the test build:** Skip and name an invalid pattern instead of crashing. Anchor file-name patterns. Report hits on a device graded "not affected" as a contradiction.

## Step 10: Detection test

![Step 10](diagrams/step-10-detection-test.png)

- **What it is:** script, slice 7.
- **Purpose:** Replays recorded attack and clean logs against the Sigma rule, so the rule is measured before anyone trusts it.
- **Reads:** Sigma rule (the draft from the Hunter step); Recorded logs (labelled attack and clean lines).
- **Parts:** Detection test (replays recorded logs only).
- **Writes:** Test result (hits, misses and false positives); Rule stays a draft (until an analyst approves it).
- **Model use:** None. No exploit traffic is ever generated.
- **Done when:** Every recorded attack line fires and no clean line does.
- **Spec:** 012 Detection engineering and 016 Splunk rules. **Priority:** Core, slice 7.
- **From the test build:** This test found a real false positive in the test build. In slice 7 the rule is tested on the recorded logs, on the stored logs and in Splunk.

## Step 11: Narrator

![Step 11](diagrams/step-11-narrator.png)

- **What it is:** agent, extra.
- **Purpose:** Writes the short case write-up and an exploitability status for each device, using supported claims only.
- **Reads:** Supported claims (with their proof links); Cases and hunt hits (grades and signs of exploitation); Intel card (fixes and mitigations).
- **Parts:** Narrator (every line cites a supported claim).
- **Writes:** Report (draft write-up for the CVE); OpenVEX (status per device).
- **Gatekeeper:** A line whose claims are not all supported is left out of the write-up.
- **Model use:** Reasoner role, only if used for wording. Counts come from the database.
- **Done when:** Every statement line in the write-up cites supported claims.
- **Spec:** 013 Narrator and approval. **Priority:** Extra.
- **From the test build:** The approval of a detection rule is built in slice 7. The write-up is taken only if a gate passes early. No line without a claim behind it.

## Step 12: Orchestrator and heartbeat

![Step 12](diagrams/step-12-orchestrator-and-heartbeat.png)

- **What it is:** LangGraph graph and a loop, no model of its own.
- **Purpose:** Wakes every few seconds, looks at what changed in the database, never at the Scout, queues the work and runs the steps in order. Nobody presses run.
- **Reads:** Stored entries and fleet (new CVE or page the Scout stored, new or changed device); Pending work (decisions left open, contradictions); Database state (cards, cases and claims so far).
- **Parts:** Heartbeat (a beat row every time, also for nothing new); Work queue (each item names its trigger); LangGraph orchestrator (fixed graph, one run at a time).
- **Writes:** beats and decisions (what was seen, decided and why); runs and run_events (one event per step, saved as it happens); Run finished signal (wakes the scorer).
- **Model use:** None itself. It calls the steps, and they call groundzero.llm.
- **Done when:** A published feed entry leads to a scored run with no further command, and a failed run names the step that failed.
- **Spec:** 007 Demo run and offline mode, 017 heartbeat. **Priority:** Core.
- **From the test build:** Scans that start themselves were asked for during the test build and never specified. Tomorrow the heartbeat is core. Save after each step so progress shows live, and name the failed step on the run.

## Step 13: Model gateway

![Step 13](diagrams/step-13-model-gateway.png)

- **What it is:** client module and gateway service.
- **Purpose:** The single door for every model call: it records, replays, logs cost and blocks all outside calls when offline.
- **Reads:** Role call (parser, reasoner, judge, or a Jev question); Recordings (answers keyed by the request).
- **Parts:** groundzero.llm (record, replay, cost log, offline switch); LiteLLM gateway (:4000 · one file maps roles to models).
- **Calls and writes:** OpenRouter (text models: DeepSeek V4 Flash and Pro); TypeSafe Jev 1.16 (typed judgments); llm_calls (tokens, cost, stop reason, request, answer).
- **Model use:** This step is the model use. No paid run without your approval.
- **Done when:** A replayed call costs $0 and returns the same answer, and offline mode makes zero outside calls.
- **Spec:** 002 Platform skeleton. **Priority:** Core.
- **From the test build:** Recordings are tied to the exact prompt. Record once, after the prompts are final. If the service drops mid-run, switch the run to offline and say so.

## Step 14: Analyst page

![Step 14](diagrams/step-14-analyst-page.png)

- **What it is:** web page, no model.
- **Purpose:** Shows the run live: the agent conversation, the card, the 127 devices, the Gatekeeper's catches, the hunt and the score.
- **Reads:** run_events (streamed live, replayed from the start); Cards, cases, proofs (read with the read-only role); Scores (from the scorer).
- **Parts:** Page :8501 (any proof within two clicks); Analyst approval (stretch: approve, reject, undo).
- **Writes:** Decisions (the only thing the page writes); Decision log (every approve, reject and undo).
- **Model use:** None. The page loads nothing from outside the machine.
- **Done when:** Any proof is two clicks away, and the page reads well on a projector at 18px text.
- **Spec:** 009 Analyst page. **Priority:** Core.
- **From the test build:** Build the console layout from the start. Decide the default text size and the opening view today.

## Step 15: Scorer

![Step 15](diagrams/step-15-scorer.png)

- **What it is:** isolated service, no model.
- **Purpose:** Scores each finished run against the hidden answer key. It is the only part of the system that can read the key.
- **Reads:** Run finished signal (from the database); Cases (the run's grades); Answer key (mounted read-only, in no image).
- **Parts:** Scorer (the only service that mounts the key).
- **Writes:** scores (agreement, precision, recall, false confirmed); Hallucination rate (per agent and model, planted kept apart); Score event (fills the score panel on the page).
- **Model use:** None.
- **Done when:** A score appears within 10 seconds of the run ending, and the health check shows the key hidden.
- **Spec:** 006 Scoring. **Priority:** Core.
- **From the test build:** Wait for the database before starting, and retry. The demo command waits for the score and prints it.

## Step 16: Splunk

![Step 16](diagrams/step-16-splunk.png)

- **What it is:** service, the SOC's own tool.
- **Purpose:** Shows the hunt, one dashboard and the approved detection rule in the SOC's own tool. A run never depends on it.
- **Reads:** Web logs (843 simulated lines); Run rows (grades, cases, hits, decisions, score); SPL text (from the Sigma rule).
- **Parts:** Splunk loader (loads each line and row once); Splunk 10.2 (Intel image, emulated on the Mac); Dashboard and saved search (made from definition files).
- **Writes:** Same hits (as the stored-log search); Dashboard (exposure, hunt hits, Gatekeeper, score); Saved search (switched on only after approval).
- **Model use:** None.
- **Done when:** Splunk returns the same hits as the stored logs, the dashboard shows both exploits, and an approved rule is switched on.
- **Spec:** 010 Splunk, 015 dashboard, 016 rules. **Priority:** Core, slices 1, 4 and 7.
- **From the test build:** Never run in the test build. Start it in slice 1 so a failure on the Mac shows early, make every load skip what is already there, and leave its terms to Nimi.

## Step 17: Health check and demo command

![Step 17](diagrams/step-17-health-check-and-demo-command.png)

- **What it is:** two commands, kept working from the first slice.
- **Purpose:** The two commands that prove the system works: one checks every service, one runs a scenario and prints its score.
- **Reads:** Every service (database, fleet, tools, gateway, page); Scenario name (php2shell or java4shell).
- **Parts:** Health check (one PASS or FAIL line per check); Demo command (runs the scenario, streams the messages).
- **Writes:** Exit code (0 only if everything passed); Score block (agreement, false confirmed, cost).
- **Model use:** None.
- **Done when:** Both commands pass on the Mac after every slice, and the demo prints the score by itself.
- **Spec:** 002 and 007. **Priority:** Core.
- **From the test build:** The health check also proves the answer key is hidden: no key fields in any table or data file, no key files in any image.
