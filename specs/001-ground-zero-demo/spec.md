# Feature Specification: Ground Zero hackathon demo

**Feature Branch**: `main` (single-owner repo; no feature branch)

**Created**: 2026-12-17

**Status**: Draft

**Input**: User description: "Build the hackathon demo of Ground Zero, running as one pipeline on a
single Mac. Scout, Librarian, Gatekeeper and Compactor build an intel card for a CVE; an
Orchestrator runs Profiler, Correlator, Devil's Advocate, Hunter, Detection Engineer and Narrator
over a 127-device fleet; every claim needs proof; Splunk plus a small page show the results;
success is PHP2Shell matched to the hidden answer key with a visible Gatekeeper catch; it must
also run offline." (Full text: docs/handoff/2026-12-17-handoff.md, Part 5.)

## Context

A SOC analyst learns that a new CVE is being exploited. Version matching alone answers "which of
our devices are exposed?" wrongly in both directions: a distro may have backported the fix, a
setting may block the exploit, or the hardware may be unable to run it. Ground Zero gathers the
exploit conditions from public sources, checks every device against them with proof, hunts for
signs of exploitation, and shows the analyst only what it can prove.

The audience is a hackathon jury, Mon 2026-12-21, 5 to 10 minutes, on one Apple silicon Mac.
The build ends Sun 2026-12-20 13:30. One person, Nimi, owns and presents it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Intel card for a new exploited CVE (Priority: P1)

The analyst names a CVE (PHP2Shell for the demo). The system collects what public sources say
about it, extracts the exploit conditions (affected and fixed versions, required settings and
modules, deployment factors) and the indicators of compromise, checks every extracted field
against the source text it came from, and stores a short intel card. Each field on the card links
back to the source sentence that supports it.

**Why this priority**: every later step reads the card. Without it there is nothing to correlate.

**Independent Test**: start the system from a clean state, ask for PHP2Shell, and open the card:
every field shows its source, and no field lacks one.

**Acceptance Scenarios**:

1. **Given** the seeded source pages for PHP2Shell, **When** the analyst requests the CVE,
   **Then** an intel card appears within 60 seconds with affected versions, fixed versions,
   preconditions, mitigations and indicators, each linked to source text.
2. **Given** a field whose value does not appear in any source text, **When** the card is
   built, **Then** that field is rejected, kept off the card, and logged as unsupported with the
   reason.
3. **Given** two sources that disagree on a value, **When** the card is built, **Then** the card
   shows the value from the higher-precedence source and records the disagreement.

---

### User Story 2 - Which devices are really exposed, with proof (Priority: P1)

For the CVE on the card, the system checks all 127 devices and grades each one: confirmed,
likely, mitigated, unknown, or not affected. Clear-cut cases are decided by rules. Only cases the
rules cannot decide go to a model. Every grade cites the device evidence behind it (installed
version, configuration value, command output, reachability).

**Why this priority**: this is the core answer the SOC needs and the main thing the jury scores.

**Independent Test**: run the PHP2Shell scenario and compare the grades with the hidden answer
key in a separate scoring step; the score prints.

**Acceptance Scenarios**:

1. **Given** the intel card and the fleet, **When** correlation runs, **Then** every device has
   a grade and every non-"not affected" grade lists at least one evidence item.
2. **Given** a device whose version string looks vulnerable but whose distribution backported
   the fix, **When** correlation runs, **Then** it is not graded confirmed.
3. **Given** a device with the vulnerable version but a blocking setting, **When** correlation
   runs, **Then** it is graded mitigated and cites the setting.
4. **Given** a device whose version is hidden, **When** correlation runs, **Then** it is graded
   unknown, not guessed.

---

### User Story 3 - The Gatekeeper catches a made-up claim (Priority: P1)

During the run, at least one claim without proof is submitted (a planted test claim, labelled as
such). The Gatekeeper rejects it on screen, shows why (which proof was missing), and adds it to
the hallucination log. The hallucination rate per agent and per model is shown next to the score.

**Why this priority**: it is the demo's trust moment (minute 3 to 4 of the 5-minute script).

**Independent Test**: run the scenario and check that the planted claim is marked unsupported,
its reason is stored, and the rate counts it.

**Acceptance Scenarios**:

1. **Given** a claim citing proof that does not exist, **When** it reaches the Gatekeeper,
   **Then** it is marked unsupported and logged with the reason.
2. **Given** a claim whose cited proof exists but does not contain the claimed value, **When** it
   reaches the Gatekeeper, **Then** it is marked unsupported.
3. **Given** an agent that later asserts an unsupported claim is fine, **When** no new proof is
   attached, **Then** the flag stays.

---

### User Story 4 - The analyst sees it all on one page (Priority: P1)

A small page shows the agents' conversation as it happens, the intel card, each device grade with
its proof, the Gatekeeper's catches, the score against the answer key and the hallucination rate.

**Why this priority**: the jury sees the page, not the database.

**Independent Test**: open the page during a run and follow a device from grade to proof in two
clicks or fewer.

**Acceptance Scenarios**:

1. **Given** a run in progress, **When** the analyst watches the page, **Then** new agent
   messages and claims appear without a manual reload.
2. **Given** a graded device, **When** the analyst opens it, **Then** the proof rows behind the
   grade are shown in full.

---

### User Story 5 - Hunt for signs of exploitation (Priority: P2)

For devices graded confirmed or likely, the Hunter searches web logs for the card's indicators
and reports hits per device, each hit citing the log line. With Splunk on, the hunt runs in
Splunk and the results are visible there too. With Splunk off, the hunt runs on the stored logs
and the page shows the search text that Splunk would run.

**Why this priority**: it turns "exposed" into "possibly compromised", but the core story stands
without it.

**Independent Test**: run the hunt with Splunk off and check that the log hits are found on the
expected devices and no others.

**Acceptance Scenarios**:

1. **Given** indicators on the card, **When** the hunt runs, **Then** each hit lists device,
   time, source address and the matching log line.
2. **Given** a probe that failed against a patched device, **When** the hunt runs, **Then** it is
   reported as an attempt, not a compromise.

---

### User Story 6 - Devil's Advocate challenges each match (Priority: P3, stretch)

Before a grade is final, a challenger tries to disprove it with the known trap types (backported
fix, blocking setting, incompatible hardware) and records why the grade stands or changes.

**Independent Test**: on the trap devices, the challenge record shows the trap and its effect.

---

### User Story 7 - Detection rule tested on replayed logs (Priority: P3, stretch)

The system drafts a detection rule from the indicators, converts it to the SOC's search
language, and tests it against recorded attack and clean logs, reporting hits and false
positives. The rule stays a draft until the analyst approves it.

**Independent Test**: the rule fires on the recorded attack lines and not on the clean ones.

---

### User Story 8 - Case write-up and analyst approval (Priority: P3, stretch)

The system writes a short case summary with an exploitability status per device. The analyst
approves or rejects each draft (case, rule) on the page, and the decision is recorded.

**Independent Test**: reject a draft; it does not leave the system, and the rejection is logged.

---

### User Story 9 - Second scenario: Java4Shell (Priority: P3, stretch)

The same pipeline runs for Java4Shell, where exposure depends on the CPU's instruction set and
the Java version, and is scored against the answer key.

---

### Edge Cases

- No internet or the model service fails mid-demo: the run continues from seeded pages and
  recorded model answers, and the page says it is running offline.
- A model refuses or errors on security content: the item stays pending and goes to the
  rule-based path; the run does not stop.
- A source is unreachable: it is marked down, the other sources carry on.
- A device has no version data: graded unknown with a request for collection, never guessed.
- A claim cites a proof row of another device: rejected.
- Splunk is off or not ready: hunts and the rule text still show on the page.
- The same scenario runs twice: no duplicate cards, grades or log entries; the second run
  costs nothing in model calls.
- An agent tries to read the answer key: it is not reachable from where agents run.

## Requirements *(mandatory)*

### Functional Requirements

**Intel**

- **FR-001**: The system MUST collect source text for a named CVE from the configured public
  sources, or from seeded copies of them when offline.
- **FR-002**: The system MUST extract affected versions, fixed versions, preconditions
  (settings, modules, deployment modes, hardware), mitigations and indicators of compromise.
- **FR-003**: Every extracted field MUST be checked against the stored source text before it is
  kept; a field with no supporting text MUST be rejected and logged.
- **FR-004**: The system MUST store a short intel card per CVE and announce it to the rest of the
  pipeline as soon as it is stored.

**Exposure**

- **FR-005**: The system MUST read device profiles only through the read-only fleet interface.
- **FR-006**: The system MUST grade every device for the CVE as confirmed, likely, mitigated,
  unknown or not affected.
- **FR-007**: Rules (version ranges, configuration checks, hardware checks, reachability) MUST
  decide every case they can; only undecided cases MAY go to a model.
- **FR-008**: Every grade other than not affected MUST cite at least one stored evidence item.

**Proof and honesty**

- **FR-009**: Every agent claim MUST carry references to stored proof rows; the Gatekeeper MUST
  mark each claim supported, unsupported or pending.
- **FR-010**: Unsupported claims MUST be written to a hallucination log with agent, model, claim,
  missing proof and reason.
- **FR-011**: The run MUST include at least one planted, clearly labelled unsupported claim that
  the Gatekeeper rejects.
- **FR-012**: A separate scoring step MUST compare grades with the hidden answer key and report
  per-grade agreement, precision and recall, and the hallucination rate per agent and per model.
- **FR-013**: The answer key MUST NOT be readable from where agents run.

**Hunt and detection**

- **FR-014**: The Hunter MUST search logs for the card's indicators through one search interface
  with two backends: the stored simulated logs (always available) and Splunk (optional).
- **FR-015**: Each hunt hit MUST cite the log line it came from.
- **FR-016** (stretch): The system MUST draft a detection rule, convert it to Splunk's search
  language and test it against recorded attack and clean logs only.

**Analyst view**

- **FR-017**: A page MUST show the agent conversation, the intel card, grades with proof, the
  Gatekeeper's catches, the score and the hallucination rate, updating during a run.
- **FR-018** (stretch): The page MUST offer Approve and Reject on drafts; nothing leaves the
  system without approval, and each decision is recorded.

**Operation**

- **FR-019**: One command MUST start the whole system from a clean machine with the container
  runtime installed; one command MUST check its health; one command MUST run the PHP2Shell
  scenario end to end and print the score.
- **FR-020**: An offline switch MUST make the full scenario run with no internet, using seeded
  source pages and recorded model answers.
- **FR-021**: Token use and cost MUST be logged for every run.
- **FR-022**: Repeat runs MUST NOT create duplicates.
- **FR-023**: The system MUST never write, fetch, store or run exploit code.

### Key Entities

- **Source document**: text collected for a CVE, with origin, fetch time and content hash.
- **Intel card**: the CVE's exploit conditions and indicators; every field links to a source
  document passage.
- **Device profile**: a fleet device with software, configuration, services, hardware, reachability
  and raw command outputs (the existing 127 simulated devices).
- **Proof row**: one stored piece of evidence (source passage, device fact, command output, log
  hit) that claims point to.
- **Claim**: a statement by an agent, its proof references and its Gatekeeper verdict.
- **Case (exposure grade)**: device × CVE verdict with its claims; the latest run's grade is kept.
- **Hallucination entry**: an unsupported claim with agent, model and reason.
- **Hunt hit**: a log line matching an indicator on a device.
- **Draft**: a case, detection rule or report awaiting analyst approval.
- **Run**: one scenario execution, with its score, cost and mode (online or offline).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: The PHP2Shell scenario runs end to end in under 3 minutes, so it fits minutes 1 to 3
  of the demo.
- **SC-002**: PHP2Shell grades agree with the hidden answer key on at least 90% of the 127
  devices, and no device the key marks not affected is graded confirmed.
- **SC-003**: 100% of grades other than not affected, and 100% of intel card fields, have at
  least one proof reference that resolves.
- **SC-004**: The planted claim is rejected in 100% of runs, with its reason visible on the page.
- **SC-005**: The full scenario completes with the internet disconnected, twice in a row from a
  clean start.
- **SC-006**: The health check reports pass on both the build machine and the demo Mac before
  each slice is called done.
- **SC-007**: A repeat run in recorded mode makes zero paid model calls.
- **SC-008**: The analyst reaches the proof behind any grade in two clicks or fewer.

## Assumptions

- The 127 simulated devices and the 843 simulated web log lines in the repo stand in for real
  fleet and log data; this is said openly in the demo.
- PHP2Shell is the core scenario; Java4Shell, the Devil's Advocate, the detection test, the
  Narrator and the approval flow are stretch, built only after the core passes on the Mac.
- The planted unsupported claim is a deliberate test, labelled as such on the page.
- Seeded source pages are used on stage; live collection is available but not relied on.
- Splunk is an extra: the demo is complete with it off.
- Model choice and the paid budget are Nimi's decision, made before the first paid call.
- The deterministic layers already in the repo (Scout feeds, source merge, version matching,
  fleet loader) are extended, not rebuilt.
- One analyst uses the system; no login or multi-user access is needed for the demo.
