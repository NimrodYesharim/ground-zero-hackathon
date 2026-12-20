# Feature Specification: Hunter (signs of exploitation)

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 3, Sun 12-20

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Search logs for the card's indicators (Priority: P2)

For devices graded confirmed or likely (and, on request, all devices), the Hunter searches web
logs for the card's indicators and records hits, each citing its log line, split into successful
requests and failed attempts.

**Independent Test**: run with Splunk off; hits only on the devices whose logs carry the
indicators; the failed probe on a patched device shows as an attempt.

**Acceptance Scenarios**:

1. **Given** indicators and logs, **Then** each hit lists device, time, source address, request
   and outcome, with the log line as proof.
2. **Given** Splunk off, **Then** the search runs on stored logs and the Splunk search text is
   shown.
3. **Given** Splunk on (010), **Then** the same results come from Splunk.

### Edge Cases

- Indicator regex invalid: hunt for that indicator skipped and reported.
- Hits on a device graded not affected: reported as a contradiction for the analyst.

## Requirements *(mandatory)*

- **FR-001**: One search interface MUST serve both backends; stored logs always available.
- **FR-002**: Hits MUST be stored as proofs and claims and pass the Gatekeeper.
- **FR-003**: The search text for Splunk MUST be produced from the indicators deterministically
  (Sigma rule converted to Splunk's language).
- **FR-004**: Hunts MUST be read-only.

### Key Entities

Hunt hit, proof (log line), claim.

## Success Criteria *(mandatory)*

- **SC-001**: 100% of indicator-bearing log lines found; 0 hits on clean lines.
- **SC-002**: Hunt over all logs completes in < 10 s.

## Assumptions

- The 843 simulated log lines stand in for real web logs; said openly.
