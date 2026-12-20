# Feature Specification: Detection engineering

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft (stretch)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: after the core passes on the Mac

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A tested detection rule as a draft (Priority: P3)

From the card's indicators the system writes a detection rule in a vendor-neutral format,
converts it to Splunk's search language, and tests it on recorded attack and clean logs,
reporting true hits, misses and false positives. The rule is a draft until approved.

**Independent Test**: the rule fires on every recorded attack line and on no clean line.

**Acceptance Scenarios**:

1. **Given** indicators, **Then** a rule and its converted search are stored as a draft.
2. **Given** recorded logs, **When** tested, **Then** the result is stored with counts and examples.
3. **Given** Splunk on, **Then** the search also runs in Splunk with the same result.

## Requirements *(mandatory)*

- **FR-001**: Rule generation MUST be deterministic from indicators; a model may only add the
  description.
- **FR-002**: Tests MUST replay recorded logs only (no exploit traffic).
- **FR-003**: Rules MUST stay drafts until an analyst approves (013).

## Success Criteria *(mandatory)*

- **SC-001**: Recall 100%, false positives 0 on the recorded set.

## Assumptions

- The rule text is shown on the page even when this feature's test step is cut.
