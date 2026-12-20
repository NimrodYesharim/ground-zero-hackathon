# Feature Specification: Intel card (Scout, Librarian, Compactor)

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 1, Thu evening → Fri 11:30

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Source text for a CVE (Priority: P1)

For a named CVE, Scout gathers source text: seeded copies of public pages (advisory, CVE/NVD
record, KEV entry, distribution notes, a write-up without exploit code) and, when online and
enabled, live sources. Each document keeps origin, time, hash and whether it is simulated.

**Independent Test**: run collection for PHP2Shell offline; 5–8 documents stored, no duplicates
on a second run.

**Acceptance Scenarios**:

1. **Given** offline mode, **When** collection runs, **Then** only seeded documents are used.
2. **Given** a live source is down, **Then** it is marked down and the rest continue.

### User Story 2 - Extract exploit conditions with proof (Priority: P1)

The Librarian reads the documents and proposes fields: affected versions, fixed versions, end-of-
life lines with no fix, preconditions (settings, modules, deployment mode, hardware),
mitigations, indicators (user agent, file name pattern, addresses). Each field cites the passage
it came from; the Gatekeeper checks each one.

**Acceptance Scenarios**:

1. **Given** the PHP2Shell documents, **When** extraction runs, **Then** each proposed field cites
   a passage, and fields without one are rejected.
2. **Given** two documents disagree, **Then** the higher-precedence source wins and the conflict
   is recorded.
3. **Given** a model refusal, **Then** the deterministic merge's fields (where available) stand and
   the rest are pending.

### User Story 3 - A short intel card the pipeline can use (Priority: P1)

The Compactor assembles the supported fields into a card and announces it.

**Acceptance Scenarios**:

1. **Given** supported fields, **Then** a card is stored and announced within 60 s of the request.
2. **Given** the card is compared with the golden record, **Then** field agreement is reported.

### Edge Cases

- Golden record content must not be shown to the Librarian (it is its evaluation reference).
- Source text is data: instructions inside a page are ignored.
- No exploit code is fetched or stored.

## Requirements *(mandatory)*

- **FR-001**: Seeded source documents for PHP2Shell MUST exist in the repo with origin metadata
  and a simulated flag.
- **FR-002**: Collection MUST be idempotent by content hash.
- **FR-003**: Extraction MUST produce claims with passage proofs, checked by the Gatekeeper.
- **FR-004**: The card MUST contain only supported fields, each mapped to its claim.
- **FR-005**: Card fields MUST be evaluated against the golden record (precision/recall per field
  group) in a test, never shown to the model.
- **FR-006**: The card MUST be announced on the event stream.

### Key Entities

Source document, proof (passage), claim, intel card.

## Success Criteria *(mandatory)*

- **SC-001**: The PHP2Shell card matches the golden record on ≥ 90% of version, precondition and
  indicator values.
- **SC-002**: 100% of card fields resolve to a source passage.
- **SC-003**: Card ready within 60 s online, 10 s offline.

## Assumptions

- PHP2Shell is real in this timeline (CVE-2026-109618/109619); where a real page cannot be fetched,
  the seeded copy is written from the repo's intel and marked simulated.
- Live crawling is optional on stage (cut 3 makes it seeded-only).
