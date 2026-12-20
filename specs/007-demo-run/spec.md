# Feature Specification: Demo run and offline mode (Orchestrator)

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 2 (run), 3 Sun (offline complete)

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One command runs the scenario (Priority: P1)

Nimi types one command; the orchestrator runs Scout → Librarian → Gatekeeper → Compactor →
Profiler → Correlator → Gatekeeper → Hunter (when built) → finish; agent messages stream to the
terminal and the page; the score prints at the end.

**Acceptance Scenarios**:

1. **Given** a healthy system, **When** the demo command runs, **Then** it finishes in < 3 min
   and prints the score block and the run's cost.
2. **Given** one step fails, **Then** the run is marked failed with the step and reason.

### User Story 2 - It works with no internet (Priority: P1)

With the offline switch on, the run uses seeded pages and recorded model answers only.

**Acceptance Scenarios**:

1. **Given** network off and offline on, **When** the demo runs twice from a clean start, **Then**
   both runs finish with the same score at $0.00.
2. **Given** a model answer was never recorded, **Then** that item is pending and the run still
   finishes.

### User Story 3 - Recordings are complete before Sunday 13:30 (Priority: P1)

A recording pass captures every model answer the PHP2Shell run needs, committed to the repo.

**Acceptance Scenarios**:

1. **Given** the committed recordings, **When** the offline run starts on the Mac, **Then** zero
   calls are offline misses.

### Edge Cases

- A second run while one is running: refused with a message.
- Clock skew between machines: recordings keyed by content, not time.

## Requirements *(mandatory)*

- **FR-001**: The orchestrator MUST run the agents in a fixed graph and persist all state in the
  database.
- **FR-002**: Every step MUST emit run events (message, claim, verdict, grade, hit).
- **FR-003**: The demo command MUST print streamed messages, the score block and the cost.
- **FR-004**: Offline mode MUST make zero network calls outside the local machine.
- **FR-005**: Recorded answers MUST be committed and versioned with the prompts that made them.

### Key Entities

Run, run event, model call record, recording.

## Success Criteria *(mandatory)*

- **SC-001**: End to end < 3 min; offline < 90 s.
- **SC-002**: Two consecutive offline runs from a clean start on the Mac, identical scores.
- **SC-003**: Offline misses = 0 for PHP2Shell.

## Assumptions

- A prompt change invalidates its recordings; a re-record pass is a paid run (Nimi approves).
