# Feature Specification: Scoring against the hidden answer key

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 2, Fri 12-18

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Each run gets an honest score (Priority: P1)

When a run finishes, a separate scorer — the only part of the system that can read the answer
key — compares the run's grades with the key and stores the score: agreement, per-grade
confusion, precision and recall for "exposed", false-confirmed count, and the hallucination rate
per agent and per model.

**Independent Test**: finish a run; a score appears within 10 s; the scorer is the only service
with the key.

**Acceptance Scenarios**:

1. **Given** a finished run, **Then** a score row exists and is announced.
2. **Given** any agent service, **When** it looks for the key, **Then** it is not there.
3. **Given** a run with the planted claim, **Then** the hallucination rate counts it under
   "planted", separate from real agents.

### Edge Cases

- A run fails midway: no score, run marked failed.
- Devices missing a grade count as disagreement.

## Requirements *(mandatory)*

- **FR-001**: Only the scorer MAY mount the answer key, read-only.
- **FR-002**: The score MUST be computed per run and per CVE and stored.
- **FR-003**: The hallucination rate MUST be reported per agent and per model, planted separate.
- **FR-004**: The demo command MUST print the score block.

### Key Entities

Run, score, hallucination entry.

## Success Criteria *(mandatory)*

- **SC-001**: Score available ≤ 10 s after the run finishes.
- **SC-002**: The isolation check passes on both machines.

## Assumptions

- The key's per-device story for the golden CVEs supplies the expected grade; its version-matching
  entries for other CVEs are a secondary score, not shown on stage.
