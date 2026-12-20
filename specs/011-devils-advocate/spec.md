# Feature Specification: Devil's Advocate

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft (stretch)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: after the core passes on the Mac

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Try to disprove each match (Priority: P3)

Before a confirmed or likely grade is final, the Advocate tries to disprove it with the trap
types — backported fix, blocking setting, incompatible hardware or runtime — and records whether
the grade stands, is downgraded or is rejected, with proof.

**Independent Test**: on devices built as traps, the challenge record shows the trap and the
grade change.

**Acceptance Scenarios**:

1. **Given** a grade that a trap disproves, **Then** the grade changes and the reason cites proof.
2. **Given** a sound grade, **Then** it stands with "no disproof found" and what was checked.

## Requirements *(mandatory)*

- **FR-001**: Challenges MUST run rule checks per trap type first; the model only for what rules
  cannot decide.
- **FR-002**: Outcomes MUST be stored on the case (verdict + reason) and pass the Gatekeeper.
- **FR-003**: Cut 4 limits it to the three named traps.

## Success Criteria *(mandatory)*

- **SC-001**: No trap device ends confirmed.
- **SC-002**: Agreement with the key does not drop after challenges.

## Assumptions

- The Correlator's rules already cover part of this; the Advocate makes it visible as a step.
