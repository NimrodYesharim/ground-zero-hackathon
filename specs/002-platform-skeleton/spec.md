# Feature Specification: Platform skeleton

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: In progress (code written Dec 17, not yet run)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 1, Thu 12-17 evening

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One command brings the system up (Priority: P1)

Nimi starts the whole system on Windows or on the Mac with one command and checks it with a
second. Nothing has to be installed on the machine except the container runtime.

**Why this priority**: every other feature runs inside this; the Mac is what the jury sees.

**Independent Test**: on a clean clone, run start then health check; every line passes.

**Acceptance Scenarios**:

1. **Given** a fresh clone and an empty database volume, **When** the start command runs,
   **Then** the database is seeded (345+ CVEs, 127 devices) within 2 minutes and every service
   reports healthy.
2. **Given** a running system, **When** the health check runs, **Then** it prints one pass/fail
   line per check and exits 0 only if all pass.
3. **Given** the start command runs a second time, **Then** nothing is duplicated.

### User Story 2 - The answer key cannot leak to agents (Priority: P1)

**Independent Test**: the health check's "answer key hidden" line passes: no story data in the
database, no key files in agent images.

**Acceptance Scenarios**:

1. **Given** a built agent image, **When** its files are listed, **Then** neither the answer key
   nor the generator's catalog is present.
2. **Given** the database, **When** the devices are read, **Then** no field holds the demo story.

### User Story 3 - Device profiles and models behind fixed doors (Priority: P1)

Device profiles are served by a read-only fleet interface; model calls go through one gateway
by role name; read-only tools are exposed from one tool server.

**Acceptance Scenarios**:

1. **Given** the fleet interface, **When** any write is attempted, **Then** it is refused.
2. **Given** a model call by role, **When** it completes, **Then** tokens and cost are logged,
   and the answer is recorded for replay.
3. **Given** offline mode and a recorded answer, **When** the same call is made, **Then** it is
   served from the recording at zero cost; without a recording, the result is "pending".
4. **Given** a model refusal, **When** it returns, **Then** the call is logged as a refusal and the
   result is "pending".

### Edge Cases

- Database slow to start: dependent services wait for its health, then for the seed to finish.
- `.env` missing: safe defaults apply (no Splunk, online, no keys); the gateway check reports it.
- Venue Wi-Fi: nothing listens on anything but the local machine.

## Requirements *(mandatory)*

- **FR-001**: One command MUST start database, seed step, fleet interface, model gateway, tool
  server, page and scorer; live crawling and Splunk MUST be opt-in.
- **FR-002**: The seed step MUST load schema, exploit DB and fleet idempotently.
- **FR-003**: The health check MUST cover: seeded counts, key hidden, fleet interface, gateway or
  recordings, tool server, page, and Splunk when enabled.
- **FR-004**: The fleet interface MUST be read-only and expose list, detail and links.
- **FR-005**: The model client MUST call by role, log tokens/cost/stop reason per call, record and
  replay answers, and turn refusals and offline misses into "pending".
- **FR-006**: The tool server MUST expose only read-only tools, backed by a database role without
  write rights.
- **FR-007**: All published ports MUST bind to the local machine only.
- **FR-008**: Every image MUST build on amd64 and arm64.
- **FR-009**: `.gitattributes` MUST keep LF endings; `.env.example` MUST hold safe defaults and no
  secrets.

### Key Entities

Run, model call record, recording (see [data model](../001-ground-zero-demo/data-model.md)).

## Success Criteria *(mandatory)*

- **SC-001**: From a clean clone, start + health check pass on Windows and on the Mac in under
  5 minutes (first build excluded).
- **SC-002**: The health check reports "answer key hidden" PASS on both machines.
- **SC-003**: A replayed model call costs $0.00 and returns the same content as when recorded.

## Assumptions

- Dec 17 work counts: seed service, mock fleet API, gateway config, health check, key isolation,
  local-only ports, `.gitattributes` (all written; Docker run pending).
- The gateway image is pinned to an exact, advisory-checked release (see umbrella research R1).
