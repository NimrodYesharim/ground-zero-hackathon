# Feature Specification: Exposure correlation (Profiler, Correlator)

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 2, Fri 12-18

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Device facts become proof (Priority: P1)

The Profiler reads each device through the read-only tools and records the facts the card needs
(installed versions, relevant settings, deployment mode, CPU architecture and flags,
reachability, command outputs) as proof rows.

**Acceptance Scenarios**:

1. **Given** the card's product and preconditions, **When** profiling runs, **Then** each device
   has proof rows for the relevant facts, or a "not collected" fact.

### User Story 2 - Grade every device, rules first (Priority: P1)

The Correlator grades all 127 devices: confirmed, likely, mitigated, unknown, not affected. Rules
decide what they can (version in range, fixed release, backported distribution build, blocking
setting, missing module, unreachable, hidden version). Only undecided devices go to the model,
which must cite proof like any agent.

**Independent Test**: run on PHP2Shell; every device has a grade, a rule trace or model claim,
and proof.

**Acceptance Scenarios**:

1. **Given** a vulnerable version, reachable, no blocking setting, **Then** confirmed or likely
   per deployment mode, with proof.
2. **Given** a distribution build with a backported fix, **Then** not confirmed.
3. **Given** a blocking setting, **Then** mitigated, citing it.
4. **Given** a hidden version, **Then** unknown, with a collection request.
5. **Given** no affected product, **Then** not affected (no model call).
6. **Given** a model refusal, **Then** the device stays unknown/pending, never guessed.

### Edge Cases

- Products bundled inside other software; several entries per CVE; end-of-life lines with no fix.
- A device appears twice in sources: one grade per device per CVE per run.
- Two devices on the same version but with different setting values, builds or reachability are
  different variants and may get different grades (A25).

## Requirements *(mandatory)*

- **FR-001**: Profiling MUST go through the read-only tools only.
- **FR-002**: Rules MUST run before any model call; the rule trace MUST be stored.
- **FR-003**: Grades MUST use the five values and be stored per device × CVE × run.
- **FR-004**: Every grade other than not affected MUST cite at least one proof.
- **FR-005**: Model-decided grades MUST pass the Gatekeeper.
- **FR-006**: The share of model-decided grades MUST be reported per run.
- **FR-007** (A25): Devices MUST be grouped into variants by a fingerprint of every fact the card's
  preconditions test (matched product, version, build or distribution, relevant setting values,
  deployment mode, reachability, hidden version). Rules and the model grade a variant once; its
  grade is copied to each of its devices as a case citing that device's own proof.
- **FR-008** (A25): Device facts MUST be fetched by code through the read-only tools, with no model
  call and no agent search loop. The product name match (D1, D6) runs once on the distinct
  software names.
- **FR-009** (A25): Grades MUST NOT be written into the intel card. Each run MUST record its device
  count, its variant count and the number of variants sent to the model.

### Key Entities

Proof (device fact), claim, variant (devices sharing one fingerprint), case (grade).

## Success Criteria *(mandatory)*

- **SC-001**: ≥ 80% of the 127 devices graded by rules alone.
- **SC-002**: With 006, agreement ≥ 90% and zero false-confirmed.
- **SC-003**: Correlation of 127 devices completes in under 90 s online.

## Assumptions

- Version logic reuses the existing comparison code and its tests.
- The Correlator never reads the answer key, the generator or golden-record grades.
