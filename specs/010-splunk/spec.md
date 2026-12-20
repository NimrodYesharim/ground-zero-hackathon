# Feature Specification: Splunk integration (optional)

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 3, Sun, only if the Mac test passes

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The SOC's own tool shows the hunt (Priority: P3)

With Splunk switched on, the simulated web logs are loaded into Splunk, the Hunter's searches
run there, and Splunk shows correlated events (cases), hunts and detections.

**Independent Test**: switch on, run the demo, open Splunk: the hunt search returns the same hits
as the stored-log backend.

**Acceptance Scenarios**:

1. **Given** the Splunk switch on, **When** the system starts, **Then** Splunk becomes ready and
   the logs are loaded once.
2. **Given** the Splunk switch off, **Then** no Splunk container runs and nothing else changes.
3. **Given** Splunk is not ready, **Then** the health check fails its Splunk line with the reason.

### Edge Cases

- Apple silicon: Splunk runs under emulation; if the five-check Mac test fails, Splunk stays off.
- License/terms flags empty: Splunk does not start; health check says so.

## Requirements *(mandatory)*

- **FR-001**: Splunk MUST start only under its profile and switch.
- **FR-002**: Acceptance flags MUST come from `.env`, empty by default, set by Nimi.
- **FR-003**: Logs MUST be loaded idempotently.
- **FR-004**: Cases and hunt hits MAY be sent to Splunk for dashboards (cut 2 drops dashboards).

## Success Criteria *(mandatory)*

- **SC-001**: Same hit set from Splunk and from stored logs.
- **SC-002**: Splunk ready ≤ 5 min after start on the Mac, or it stays off for the demo.

## Assumptions

- Splunk Enterprise trial; Nimi reads and accepts its terms.
