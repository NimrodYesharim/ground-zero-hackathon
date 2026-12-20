# Feature Specification: Narrator and analyst approval

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft (stretch, first cut)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: after the core passes on the Mac

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A case write-up with exploitability status (Priority: P3)

The Narrator writes a short case summary per CVE: scale (how many devices per grade), the top
exposed devices with proof links, hunt findings, remediation steps from the card's fixes and
mitigations, and an exploitability status per device in VEX terms (affected, not affected with
justification, under investigation, fixed).

**Acceptance Scenarios**:

1. **Given** a finished run, **Then** a draft write-up exists and every statement in it maps to a
   supported claim.

### User Story 2 - Nothing leaves without a yes (Priority: P3)

The analyst approves or rejects each draft (write-up, rule) on the page; the decision and its time
are recorded; rejected drafts never leave.

**Acceptance Scenarios**:

1. **Given** a draft, **When** rejected, **Then** it stays internal and the decision is logged.
2. **Given** approval, **Then** the draft is marked approved; nothing is sent anywhere in the demo.

## Requirements *(mandatory)*

- **FR-001**: Write-up statements MUST cite supported claims; unsupported text is removed.
- **FR-002**: VEX status values MUST follow the standard set with justification codes.
- **FR-003**: Approval decisions MUST be recorded with who and when.

## Success Criteria *(mandatory)*

- **SC-001**: 0 unsupported statements in an approved write-up.

## Assumptions

- "Leaves the system" is simulated: approval marks the draft; no export is built.
