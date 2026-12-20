# Feature Specification: Splunk as the hunt backend

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Rewritten**: 2026-12-20 · **Status**: Draft (core)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slices**: 1 (service, load, health line), 4 (Hunter search)
**Related**: [notes from the test build](notes-from-test-build.md) · [015 dashboard](../015-splunk-dashboard/spec.md) · [016 rules](../016-splunk-rules/spec.md)

Plan change, Dec 20: Splunk is in the demo. This spec replaces the optional Splunk spec and amendment
A6's "Splunk off" for this feature. Until `specs/AMENDMENTS.md` says so, raise the conflict at slice 1.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The SOC's own tool runs the hunt (Priority: P1)

The analyst starts the stack with the one Compose command. Splunk starts with it, the stored web
logs are loaded into Splunk once, and the Hunter's search runs in Splunk. The hits are the same lines
the stored-log search finds, so the grades, proofs and score do not depend on which one ran.

**Why this priority**: the audience works in Splunk. A hunt that runs there, with the same answer as
the built-in search, shows the system fits a real SOC.

**Independent Test**: start the stack, run `demo php2shell`, then `demo java4shell`. For each run,
the set of `log_id` values the Hunter found in Splunk equals the set the stored-log search finds for
the same indicators, and the run says which backend it used.

**Acceptance Scenarios**:

1. **Given** a clean start with the acceptance variables filled, **When** the stack starts,
   **Then** Splunk becomes healthy and the loader puts all stored log lines into the log index once.
2. **Given** the stack is started a second time, **When** the loader runs, **Then** it adds no line
   and says so.
3. **Given** a run, **When** the Hunter searches, **Then** the search runs in Splunk, its hits match
   the stored-log hits line for line, and every hit is stored as a proof that points at the stored line.
4. **Given** Splunk is not ready, unreachable or fails mid-search, **When** the Hunter searches,
   **Then** it uses the stored logs, the run continues, and the run and the page say "stored logs"
   with the reason.
5. **Given** the health check, **Then** it prints one Splunk line: PASS with indexed and stored
   counts, or FAIL with the reason (variables empty, not ready, counts differ).

### User Story 2 - Nimi stays in charge of Splunk's terms (Priority: P1)

**Acceptance Scenarios**:

1. **Given** `.env.example`, **Then** the two acceptance variables are present and empty.
2. **Given** the acceptance variables are empty in `.env`, **When** the stack starts, **Then**
   everything except Splunk runs, the Hunter uses stored logs, and the health check's Splunk line
   names the empty variables.

### Edge Cases

- Splunk takes longer than 5 minutes to become healthy under emulation: the demo uses stored logs,
  and the run and the page say so. Nothing waits for Splunk except Splunk's own one-shot steps.
- A second load, or a load interrupted half way: the next load sends only the missing lines.
- The event collector cannot write to the log index: the loader fails loudly with the reason, and
  the health line fails on the count.
- Splunk returns more lines than the search cap: the Hunter reports the cut (amendment T084), the
  same way as with stored logs.
- An invalid indicator pattern or address: skipped and named before either backend runs (T069).
- Wi-Fi off: Splunk is on the local machine and still starts and searches (constitution VII).

## Requirements *(mandatory)*

- **FR-001**: Splunk MUST start with the stack from the one Compose command, as a service pinned by
  digest, `platform: linux/amd64`, with its web and management ports bound to `127.0.0.1` only and
  the event collector port unpublished.
- **FR-002**: No service other than Splunk's own one-shot steps MAY wait for Splunk's health.
- **FR-003**: The acceptance variables MUST come from `.env`, empty in `.env.example`, filled only by
  Nimi. The build never sets them.
- **FR-004**: The Splunk admin password and event collector token MUST live only in `.env` and never
  appear in logs, run events, the page or commits.
- **FR-005**: The indexes MUST be created at start from configuration: `gz_web` (stored logs, source
  type `gz:web`), `gz_runs` (run results, spec 015) and `gz_detect` (recorded detection sets, spec
  016), plus the `groundzero` app namespace. Each stored log line MUST become one event with the
  stored columns as fields and the stored `log_id`.
- **FR-006**: The log load MUST be a one-shot step that runs once per start and sends only lines whose
  `log_id` the index does not hold (amendment T067).
- **FR-007**: The Hunter MUST search through one interface with two backends, Splunk and stored logs,
  returning the same row shape. Splunk is the default when it is healthy.
- **FR-008**: The Splunk search text MUST be produced deterministically from the card's indicators,
  through the Sigma rule (spec 008 FR-003). Nothing in it names a scenario, a CVE or a product.
- **FR-009**: The Hunter MUST cross-check every Splunk search against the stored-log search for the
  same indicators and devices. A difference is stored as a run event with both counts, and the
  stored-log hits are used for proofs.
- **FR-010**: Proofs MUST stay in the evidence ledger and point at the stored log line. The proof also
  records the backend, the search text and Splunk's search id.
- **FR-011**: The run MUST record which backend it used and why. The page and the demo command show it.
- **FR-012**: The health check MUST print one Splunk line: lines indexed versus stored, per device;
  or the empty variables; or why Splunk is not ready. It never names a scenario.
- **FR-013**: All searches MUST set an explicit all-time range, because the stored lines are dated in
  the past.
- **FR-014**: Searches are read-only. Only the steps of specs 015 and 016 write to Splunk.

## Success Criteria *(mandatory)*

- **SC-001**: For both scenarios, the Splunk hit set equals the stored-log hit set (same `log_id`
  values), shown by the run's cross-check event.
- **SC-002**: Splunk is healthy within 5 minutes of the start on the Mac, or the demo runs on stored
  logs and says so.
- **SC-003**: All 843 lines are indexed after the first start; a second start adds 0.
- **SC-004**: The Splunk hunt over all lines answers within 10 seconds.
- **SC-005**: With the acceptance variables empty, the health check prints every other line as
  before and the demo still finishes with the same score.

## Assumptions

- Splunk Enterprise trial, image `splunk/splunk:10.2` pinned by digest. Its index has an amd64 build
  only, so the Mac runs it under Docker Desktop's Rosetta emulation.
- The image is pulled on the Mac before the venue (8.19 GB on disk on Windows).
- The trial licence covers the demo's daily volume.
- Splunk on the local machine is part of the system. Searching it sends nothing outside.
