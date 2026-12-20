# Feature Specification: Java4Shell scenario

**Feature Branch**: `main` · **Created**: 2026-12-17 · **Status**: Draft (stretch)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: after the core passes on the Mac

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Second scenario, hardware-dependent (Priority: P3)

The same pipeline runs for Java4Shell (CVE-2026-114938), where exposure depends on the Java
release line and on the CPU's instruction set, and on whether the workaround flag is set. It is
scored like PHP2Shell.

**Independent Test**: run the scenario; score prints; hardware-based not-affected grades cite the
CPU facts.

**Acceptance Scenarios**:

1. **Given** a device on an affected Java build with the required CPU feature, **Then** confirmed
   or likely with CPU proof.
2. **Given** an affected build on a CPU without the feature or on another architecture, **Then**
   not affected, citing the CPU fact.
3. **Given** CPU flags not collected, **Then** unknown with a collection request.

## Requirements *(mandatory)*

- **FR-001**: Seeded sources, recordings and a demo command for Java4Shell MUST exist.
- **FR-002**: Hardware preconditions MUST be checked by rules from CPU facts.

## Success Criteria *(mandatory)*

- **SC-001**: Agreement ≥ 90%, zero false-confirmed.

## Assumptions

- Reuses 004–007 unchanged except new seeded pages and a hardware rule.
