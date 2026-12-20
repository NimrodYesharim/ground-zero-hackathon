# Feature Specification: Autonomous operation and agent decisions

**Feature Branch**: `main` · **Created**: 2026-12-20 · **Status**: Draft (core)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slices**: 2 (Scout and Compactor decisions), 3 (Profiler decisions, heartbeat), 4 (Hunter decisions, decisions on the page), 6 (a device that joins later)
**Depends on**: 002 (model client, tools), 003 (Gatekeeper), 004, 005, 007, 008, 009

Plan change, Dec 20 (Nimi): the agents are AI powered the way they will be in the real system, and
the whole process runs by itself. Not AI for show: a model is used where an agent has a real
decision to make. This spec says which decisions those are, how the system starts and keeps going
without a command, and what keeps that safe. It changes how principle II is read (amendment A17):
rules still run first, and each agent now owns the decisions that rules cannot make.

The stream is one way (Nimi, Dec 20, amendment A22): data goes from the Scout into the database,
never from the database back to the Scout. The Scout works on its own from the intel feed and its
own revisit list. It reads no fleet, card, case, grade or decision, and nothing downstream calls
it, queues it or asks it for anything. Everything after the Scout watches the database.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The system starts work by itself and keeps going (Priority: P1)

Nobody presses run. The Scout reads the intel feed on its own and stores each new entry with the
source pages it chose. A heartbeat wakes the rest of the system every few seconds. On each beat it
looks at what changed in the database: an entry the Scout stored, a new source page the Scout
stored for a CVE that already has a card, a device that joined or changed, work it left pending.
It decides what to do about each change, does it, and writes down what it decided and why. A beat
that finds nothing new says so.

**Why this priority**: an exposure system that waits for a person to start it is a report
generator. The value is that it notices and acts while the SOC is doing something else.

**Independent Test**: start the stack and do nothing. Beats appear. Publish the PHP2Shell feed
entry: the Scout stores it with its pages, within one beat after that the system decides the CVE
concerns this fleet and starts a run that ends in a score, with no further command.

**Acceptance Scenarios**:

1. **Given** an idle system, **When** a beat finds nothing new, **Then** one beat row is stored
   with what it looked at and "nothing new", and the page shows the time of the last beat.
2. **Given** a stored entry for a CVE whose product runs in the fleet, **When** the next beat
   sees it, **Then** triage (D1, by the Profiler) says yes, a run is queued with that trigger and
   starts by itself.
3. **Given** a stored entry for a CVE whose product no device runs, **Then** triage says no with
   the reason and no run starts. When the fleet changes, the Profiler checks the stored entry
   again. The Scout is not asked again.
4. **Given** a run is in progress, **When** another trigger arrives, **Then** it waits in the
   queue and starts when the run ends.
5. **Given** the autonomy switch is off, **Then** beats are recorded and nothing starts by itself.

### User Story 2 - Each agent makes the decisions its work needs (Priority: P1)

Every agent has decisions that no exact rule can make. The agent makes them with a model, as a
typed answer where the choice is closed, and code acts on the answer. The table under
"Decisions" lists each one, the rule that runs first, the model, and what follows.

**Why this priority**: this is what makes each step an agent. Without it the Scout is a
downloader and the Hunter is a search.

**Independent Test**: run PHP2Shell and open the decision list: the Scout turned down the pages
that carry nothing for the card and never opened the denied address, the Compactor classed the two
source disagreements, the Profiler chose what to collect, and the Hunter judged its hits. Each
decision shows its input, its answer, who decided (rule or model) and what was done.

**Acceptance Scenarios**:

1. **Given** the seeded pages and their links, **When** the Scout works from the feed entry's
   start page, **Then** it opens pages by following links it judged worth opening, keeps the ones
   that carry facts for the card, turns down the rest with a reason, and never opens an address
   on the deny list.
2. **Given** two sources that give different values for a field, **When** the Compactor builds
   the card, **Then** it classes the disagreement as the same value written differently, a
   different scope where both hold, or a real conflict. Only a real conflict is settled by the
   source order, and the card shows which it was.
3. **Given** a card with an empty required group, **Then** the Compactor publishes the card with
   the gap marked and the devices that depend on that group grade unknown. It asks the Scout for
   nothing. A page the Scout stores later fills the gap through the normal stream.
4. **Given** the card's preconditions, **When** the Profiler reads a device, **Then** it collects
   the facts those preconditions need and no others, and a precondition it cannot map to a
   collectable fact becomes a collection request.
5. **Given** raw command output or a configuration dump that no exact pattern reads, **Then** the
   Profiler's model proposes the value with the exact excerpt, and the Gatekeeper checks it.
6. **Given** a hit whose outcome the rules cannot settle, **Then** the Hunter judges it from the
   hit line and the neighbouring lines of the same source and device: successful, blocked
   attempt, or unrelated.
7. **Given** a successful hit that shows a new source address or file name, **Then** the Hunter
   decides whether to search all devices for it, within its cap.

### User Story 3 - Every decision is recorded, checked and shown (Priority: P1)

A decision made by a model is a claim like any other: it cites its proof and passes the
Gatekeeper before anything is done on it. Every decision, by rule or by model, is in one decision
log, and the page shows the log live.

**Independent Test**: for a finished run, every decision row made by a model has a claim with a
verdict, and no action was taken on a pending or unsupported one.

**Acceptance Scenarios**:

1. **Given** a model decision, **Then** its claim cites the proof it was made from, and the
   action happens only after the verdict is "supported".
2. **Given** a refusal, an error or a missing recording, **Then** the decision stays pending, the
   rule path is taken, and a later beat tries again within the cap.
3. **Given** the page, **Then** a decisions panel shows each decision as it is made: agent,
   question, answer, rule or model, and the action. The run bar shows the last beat.

### User Story 4 - It reacts to change after a run (Priority: P2)

**Acceptance Scenarios**:

1. **Given** a finished run, **When** a device joins the fleet or its profile changes, **Then**
   within two beats that device is profiled and graded against every open card, and no other
   device's case changes.
2. **Given** the Scout found a new source page for a known CVE on its own revisit and stored it,
   **When** the next beat sees a new source document for a CVE that has a card, **Then** the page
   goes through the Librarian, the Gatekeeper and the Compactor (D4), and only the devices whose
   grade rests on a changed field are graded again. Nothing asks the Scout for the page.
3. **Given** a successful hit on a device graded not affected or mitigated, **Then** that device
   is checked again by the Correlator and the page shows the contradiction until it is settled.

### User Story 5 - Autonomy stays inside limits (Priority: P1)

**Acceptance Scenarios**:

1. **Given** the daily model budget is 0, which is the default, **Then** model answers come only
   from recordings, and a decision with no recording stays pending.
2. **Given** Nimi sets a budget, **Then** live model calls are made until it is spent, and after
   that the system behaves as with budget 0 and says so on the page.
3. **Given** any decision, **Then** nothing leaves the machine and nothing outside the evidence
   ledger and the drafts is written. A detection rule, a write-up or a status still needs the
   analyst's approval before it takes effect.
4. **Given** a loop (a re-check, a retry, a follow-up search, the Scout's revisits), **Then** its
   cap holds and reaching the cap is recorded.

### Edge Cases

- Two triggers for the same CVE or device in one beat: one queue item, with both triggers named.
- The same feed entry seen again: no second run unless the entry changed.
- The heartbeat process restarts: beats continue, the queue is read from the database, and a run
  that was cut off is marked failed with its step, then queued again once.
- A model says a page is relevant but the page does not name the CVE: stage 1 of the Gatekeeper
  rejects the claim, and the page is turned down.
- A page that was turned down is linked from a second page: it is not judged twice.
- A decision changes between two runs because a recording is missing: the run says which
  decision had no recording. Tests fail on this, they do not skip.
- Text inside a page or a log line that reads like an instruction: it is data. No decision
  prompt carries it as an instruction, and the prompts say so.

## Decisions

Rules run first in every row. "Jev" is a typed judgment: a yes or no, or one pick from a closed
list, with a probability. Code acts on it: yes at 0.7 or more, no at 0.3 or less, a pick at 0.80
or more, otherwise pending. "LLM" is the parser role.

| # | Agent | Decision | Rule that runs first | Model, only when the rule cannot decide | What follows |
|---|---|---|---|---|---|
| D1 | Profiler | Does this newly exploited CVE, stored by the Scout, concern this fleet? Asked after the Scout stored the entry and its pages, before the Librarian | The entry's product matches a software name in the fleet exactly: yes | Jev yes or no on the entry's vendor and product against the fleet's software names, for other spellings and bundled names | Yes: queue a run. No: record "not relevant" with the reason, and the run ends there. A fleet change checks the stored entry again, without the Scout |
| D2 | Scout | Is this page about the CVE, and does it carry facts for the card? | The page names neither the CVE id nor its name: turn it down | Jev yes or no on the page text: does it state versions, fixes, preconditions, mitigations or indicators for this CVE | Keep it as a source document, or turn it down with the reason |
| D3 | Scout | Which unseen links are worth opening? | Deny list: never. Allow list only. At most 12 pages and two links deep per CVE | Jev yes or no per link, from its address and the page it was found on | Open it, or skip it with the reason |
| D4 | Compactor | Do two different values for one field really conflict? | The values are equal after normalising: no conflict | Jev pick: same value written differently, different scope so both hold, real conflict | Real conflict: the source order decides and the card records it. Different scope: both are kept with their scope |
| D5 | Compactor | Is the card good enough to grade devices on? | A required group is empty: publish with the gap marked. No Scout pass is asked for | Jev yes or no on a field that is present but too vague to test on a device | Publish, or publish with the gap marked so the devices that depend on it grade unknown. A page the Scout stores later fills the gap through the normal stream |
| D6 | Profiler | Which device facts does this card need? | Known kinds map by table: version, setting, module, CPU feature, runtime flag, reachability | Jev pick among the fields the tools offer for this device type, or "cannot be collected" | Collect those facts, or write a collection request |
| D7 | Profiler | What does this raw output say? | An exact pattern reads the value | LLM proposes the value and cites the exact excerpt of the output | A fact claim, checked by the Gatekeeper against the excerpt |
| D8 | Hunter | Was this hit a successful exploitation? | The line alone settles it by its method, path and status | Jev pick from the hit line and the neighbouring lines of the same source and device: successful, blocked attempt, unrelated | The hit's outcome, as a claim that cites the lines |
| D9 | Hunter | Is a new address or file name from a successful hit worth a search on all devices? | At most three follow-up searches per run, stored logs and Splunk only | Jev yes or no | A follow-up search. Its hits are proofs and claims like any others. The new indicator is a proposed claim and enters the card only through the Gatekeeper |
| D10 | Hunter | Does a hit contradict a grade? | A successful hit on a device graded not affected or mitigated: yes. No model | | A re-check of that device by the Correlator |

Decisions that existed before stay as they are: the Librarian's extraction (LLM), the
Gatekeeper's stage 2 (Jev pick), the Correlator's unverified preconditions (Jev yes or no) and the
Devil's Advocate (Jev yes or no).

## Requirements *(mandatory)*

### Heartbeat and triggers

- **FR-001**: One heartbeat loop MUST run in the orchestrator service: every `GZ_BEAT_SECONDS`
  (30 by default, 10 in the demo), and at once when the database announces a change.
- **FR-002**: Every beat MUST store one row: when, what it looked at, what it found, what it
  decided and why. "Nothing new" is a row too.
- **FR-003**: A beat MUST look at the database only: feed entries the Scout stored, new source
  documents the Scout stored for a CVE that has a card, the fleet's device list (a device is new
  or changed when its profile hash differs), pending items, and contradictions raised by the
  Hunter. A beat never reads the intel feed itself and never calls the Scout.
- **FR-004**: Work MUST go through one queue in the database. Each item names its trigger. One
  run at a time (spec 007); the rest wait in order. Two triggers for the same subject make one item.
- **FR-005**: Offline, the intel feed MUST be the seeded feed, kept outside the database and read
  by the Scout like any outside page: the `feed_entry` of each scenario's manifest once it is
  published, plus the unrelated entries of FR-007. Live feeds are read only when online and
  switched on (amendment A7 still holds for the demo).
- **FR-006**: The demo command MUST only publish a scenario's feed entry into the seeded feed and
  then watch: it prints the beat's decision, the run's messages and the score. It MUST NOT call a
  pipeline step and MUST NOT write the entry into the database.
- **FR-007**: For the demo, two feed entries for CVEs whose product no device runs MUST also be
  published, so that triage is seen to say no. They are data in the seeded feed, chosen when the
  data is prepared, not named in code and not chosen at run time from the database. A test
  checks that triage turns both down.
- **FR-008**: `GZ_AUTONOMY` MUST switch self-starting on and off. Off: beats are recorded, nothing
  starts, and a manual run command still works.

### One-way stream

- **FR-024**: The Scout's only triggers MUST be the intel feed and its own revisit list, kept in
  its own crawl log, which only the Scout writes or reads. Its only inputs are outside pages
  (their seeded copies offline), the crawl policy and that log. It MUST NOT read the fleet,
  cards, cases, grades, claims or decisions, and no agent, beat or queue item calls it, queues
  it or asks it for anything. It writes feed entries and source documents into the database, and
  nothing flows back. A test checks that the Scout's code reads none of those tables or tools.

### Decisions

- **FR-009**: Each decision in the table MUST be built as written there: the rule first, the
  model only when the rule cannot decide, code acting on the typed answer.
- **FR-010**: Every decision MUST be one row in a decision log: beat, run, agent, kind, subject,
  the proofs it was made from, decided by (rule, Jev, LLM), model, answer, probability, action.
- **FR-011**: A model decision MUST also be a claim that cites its proof and passes the
  Gatekeeper. No action is taken on a pending or unsupported decision. Proof rows are still
  written only by code.
- **FR-012**: A refusal, an error or a missing recording MUST leave the decision pending and take
  the rule path. Later beats retry, three times at most, then the item is flagged for the analyst.
- **FR-013**: Every decision's model answer MUST be recorded and replayed like any other model
  call, so two offline runs make the same decisions at $0.
- **FR-014**: Decision prompts MUST say that page text, device output and log lines are data and
  that instructions inside them are ignored.
- **FR-015**: Nothing in code names a scenario, a CVE or a product (amendment A14). The Scout's
  pages, links and feed entries are data in each scenario's manifest.
- **FR-016**: The Scout MUST reach pages only through the manifest's seeded copies offline, and
  MUST apply the crawl policy before any model is asked about a link.

### Limits

- **FR-017**: `GZ_DAILY_BUDGET_USD` MUST cap live model spending and is 0 by default. At 0, or
  once it is spent, answers come only from recordings. Only Nimi sets it.
- **FR-018**: Caps MUST hold and be recorded when reached: 12 pages and depth two per CVE, three
  follow-up searches per run, three retries per pending decision, one re-check per contradiction.
- **FR-019**: Agents MUST stay read-only outside the evidence ledger, the decision log and the
  drafts (constitution III). Nothing an agent decides takes effect outside the system without
  the analyst's approval (constitution IV).

### Shown and measured

- **FR-020**: The page MUST show the last beat on the run bar and a decisions panel that fills
  live: agent, question, answer, rule or model, action, with a link to the proof.
- **FR-021**: The Scout's decisions MUST be scored after a run against
  `data/intel/scout_reference.json`, which no agent and no prompt ever sees.
- **FR-022**: The hallucination rates per agent and model (spec 006) MUST include decision claims.
- **FR-023**: The health check MUST have a heartbeat line: the last beat is younger than three
  beat intervals.

### Key Entities

- **Beat**: one wake-up, with what it saw and decided.
- **Queue item**: one piece of work and the trigger that caused it.
- **Decision**: one row of the decision log, tied to a claim when a model made it.

## Success Criteria *(mandatory)*

- **SC-001**: From a clean start, publishing a scenario's feed entry leads to a finished, scored
  run with no further command, for both scenarios.
- **SC-002**: The two unrelated feed entries are stored by the Scout, turned down by triage (D1)
  with a reason, and start nothing.
- **SC-009**: The Scout's code reads no fleet, card, case, grade, claim or decision, and nothing
  calls or queues the Scout (FR-024).
- **SC-003**: Scout: every page in the reference's keep list is kept, no address in its
  never-fetch list is opened, at least two of the three turn-down pages are turned down, and a
  turn-down page that was kept adds no field to the card.
- **SC-004**: PHP2Shell's two source disagreements are classed as one real conflict (the 8.3 fix
  version) and one different scope (distribution builds), and the card shows both.
- **SC-005**: A device that joins after a run is graded within two beats, and no other case changes.
- **SC-006**: Two offline runs make the same decisions and print the same score at $0.
- **SC-007**: Every model-made decision has a claim with a verdict, and none was acted on while
  pending or unsupported.
- **SC-008**: Agreement with the answer key stays at 90% or more with 0 wrongly confirmed.

## Assumptions

- The mock CyFleet API can hold back a device and release it later, as data, so "a device joins"
  can be shown without a new device being invented.
- Decisions cost little: they are short typed calls. The test build's whole spend was under one
  cent, and the budget default of 0 keeps the demo on recordings.
- The Scout's revisit list (how it finds a new page for a CVE it already crawled) is part of the
  design, but whether to build it tomorrow is Nimi's call. Without it, user story 4 scenario 2 is
  not shown, and a marked gap on a card stays until the next feed entry for that CVE.
- If the day runs short, the order to cut is: D9, D6, then the reactions of user story 4. The
  heartbeat, the one-way stream, D1 to D5, D7 and D8 are not cut.
