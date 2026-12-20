# Feature Specification: Evidence ledger and Gatekeeper

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 1 (ledger + stage 1), 2 (stage 2 + planted claim)

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Every claim carries proof (Priority: P1)

Any agent statement (a field on an intel card, a device grade, a hunt finding) is stored as a
claim with references to stored proof rows: a source passage, a device fact, a command output,
a log line. Proof rows are written only by deterministic code.

**Independent Test**: submit claims with valid, missing, foreign and mismatching proof; check
each verdict.

**Acceptance Scenarios**:

1. **Given** a claim citing a proof whose text contains the claimed value, **When** checked,
   **Then** it is supported at stage 1 with no model call.
2. **Given** a claim citing a proof id that does not exist, or belongs to another device or CVE,
   **Then** it is unsupported with that reason.
3. **Given** a claim whose proof paraphrases the value, **When** stage 1 is inconclusive,
   **Then** the judge decides and must quote the supporting text; a quote not found in the proof
   makes the claim unsupported.
4. **Given** the judge refuses or is unavailable offline, **Then** the claim stays pending.

### User Story 2 - Made-up claims are caught and counted (Priority: P1)

Unsupported claims go to a hallucination log with agent, model and reason; rates per agent and
per model are available for the page and the score.

**Acceptance Scenarios**:

1. **Given** an unsupported claim, **Then** a hallucination entry exists with the missing proof
   and the reason.
2. **Given** an agent later says the flagged claim is fine, **When** no new proof is attached,
   **Then** the flag stays.

### User Story 3 - A planted test claim is rejected on stage (Priority: P1)

Each demo run submits one clearly labelled made-up claim (for example "device X runs PHP 8.1"
citing a command output that shows another version). The Gatekeeper rejects it visibly.

**Acceptance Scenarios**:

1. **Given** a run with planting on, **Then** exactly one planted claim exists, it is unsupported,
   and it is labelled planted on the page and in the log.
2. **Given** planting off, **Then** no planted claim exists.

### Edge Cases

- A claim cites several proofs, one bad: unsupported, naming the bad one.
- Version values: "8.1.2" vs "8.1.2-1ubuntu2.22" compared as versions, not substrings.
- Very long proof text: the judge sees only the cited passage, not the whole document.

## Requirements *(mandatory)*

- **FR-001**: The ledger MUST store proofs (kind, subject, reference, excerpt, hash) idempotently.
- **FR-002**: Claims MUST store agent, model, subject, statement, value, proof ids, verdict, stage,
  reason, planted flag.
- **FR-003**: Stage 1 MUST check existence, subject match and value presence (version-aware).
- **FR-004**: Stage 2 MUST run only for stage-1-inconclusive claims and MUST verify its own quote.
- **FR-005**: Unsupported claims MUST be logged to the hallucination log.
- **FR-006**: Only new proof or a recorded analyst override MAY change an unsupported verdict.
- **FR-007**: Every verdict MUST emit a run event for the page.
- **FR-008**: The planted claim MUST be switchable and labelled.

### Key Entities

Proof, claim, hallucination entry, run event ([data model](../001-ground-zero-demo/data-model.md)).

## Success Criteria *(mandatory)*

- **SC-001**: 100% of the test set's unsupported claims are rejected; 0 supported claims rejected
  at stage 1.
- **SC-002**: At least 80% of claims are decided at stage 1 (no model cost).
- **SC-003**: The planted claim is rejected in 100% of runs.

## Assumptions

- The planted claim is honest theatre: the page says it is a test.
- The judge uses the gateway's `judge` role.
