# Feature Specification: Analyst page

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 3, Sun 12-20

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Watch the agents work (Priority: P1)

The page shows the agent conversation live during a run, in order, with each agent named.

**Acceptance Scenarios**:

1. **Given** a run, **Then** new messages appear within 1 s without reloading.
2. **Given** the page is opened mid-run or after, **Then** it replays the run from the start.

### User Story 2 - From grade to proof in two clicks (Priority: P1)

The page lists the intel card (each field → its source passage), the 127 devices with grades and
filters, and for any device the rule trace, claims and proof rows.

**Acceptance Scenarios**:

1. **Given** a graded device, **When** opened, **Then** the full proof rows show.
2. **Given** a card field, **When** opened, **Then** the source passage shows with its source.

### User Story 3 - The trust moment and the score (Priority: P1)

A Gatekeeper panel shows rejected claims with reasons (the planted one labelled), and a score
panel shows agreement, precision/recall, false-confirmed, hallucination rate per agent/model,
mode (online/offline) and cost.

**Acceptance Scenarios**:

1. **Given** the planted claim is rejected, **Then** it appears in the panel within 1 s.
2. **Given** the scorer finished, **Then** the score panel fills.

### Edge Cases

- Projector resolution 1280×720: everything readable without horizontal scrolling.
- Offline: the page uses no external fonts, scripts or images.

## Requirements *(mandatory)*

- **FR-001**: Live stream of run events; replay from start on connect.
- **FR-002**: Card, device list, device detail, Gatekeeper panel, score panel.
- **FR-003**: Hunt panel with hits and the Splunk search text (008).
- **FR-004**: Approve/Reject on drafts (013, stretch).
- **FR-005**: No external network resources.
- **FR-006**: Read-only except approval actions.

### Key Entities

Run event, card, case, claim, proof, score.

## Success Criteria *(mandatory)*

- **SC-001**: Any proof reachable in ≤ 2 clicks.
- **SC-002**: Readable on a 1280×720 projector from 5 m (base font ≥ 18 px).

## Assumptions

- English UI; Hebrew stays in the deck.
