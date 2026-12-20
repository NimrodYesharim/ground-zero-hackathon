# Feature Specification: Detection rules as Splunk saved searches

**Feature Branch**: `main` · **Created**: 2026-12-20 · **Status**: Draft (core)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 7 (S7.3, S7.4, S7.5), for both scenarios
**Depends on**: [010](../010-splunk/spec.md), [012](../012-detection-engineering/spec.md), [013](../013-narrator-approval/spec.md) (approval and decision log)

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The rule lands in Splunk as a draft and goes live on approval (Priority: P1)

From the card's indicators the system writes a Sigma rule, converts it to Splunk's search language and
tests it on the recorded attack and clean lines. It then creates a Splunk saved search from it,
**disabled**, as a draft. The analyst approves the rule on the page, and the saved search is enabled.
A reject or an undo disables it again. Each step is in the decision log.

**Why this priority**: a tested detection that a person switches on, in the SOC's own tool, is the
end of the story the demo tells. Nothing goes live without a person's yes (constitution IV).

**Independent Test**: run `demo php2shell`. In Splunk, the saved search exists and is disabled, and
its test result is on the page. Approve it on the page: it is enabled. Undo: it is disabled.
Repeat with `demo java4shell`.

**Acceptance Scenarios**:

1. **Given** a card with indicators, **When** the run ends, **Then** one saved search exists for
   that scenario's CVE, disabled, holding the converted search and the rule's identity.
2. **Given** the recorded detection set for that CVE, **When** the rule is tested, **Then** the test
   runs both on stored logs and in Splunk, and both report the same hits: every attack line, no clean
   line.
3. **Given** a draft, **When** the analyst approves it, **Then** the saved search is enabled and
   runs once over all logs, and the decision log has who, when and Splunk's answer.
4. **Given** an enabled rule, **When** the analyst rejects it or undoes the approval, **Then** the
   saved search is disabled and the decision is logged. It is never deleted.
5. **Given** a re-run of the same scenario, **Then** a draft's search text is updated, an approved
   saved search is left as it is, and a changed rule appears as a new draft on the page with
   "differs from the enabled search".
6. **Given** a rule that fails its test (a missed attack line or a hit on a clean line), **Then** it
   is stored and shown with the failure, and approval needs the analyst to confirm the failure first.

### Edge Cases

- Splunk is down when the analyst decides: the decision is stored and is the truth. Splunk is brought
  in line by the next sync, and the page shows "Splunk not updated yet".
- Someone enables or disables the saved search by hand in Splunk: the next sync puts it back to
  what the decision log says, and logs that it did.
- No indicators on the card: no rule, no saved search, a run event says why.
- Java4Shell has no recorded detection set yet (amendment T083). If one is made first, as labelled
  data from the card's published indicators and checked by a person, its rule is tested like
  PHP2Shell's. If not, its test is skipped, the page says so, and its rule stays a draft that cannot
  be approved (build plan S7.5).

## Requirements *(mandatory)*

- **FR-001**: Rule generation MUST be deterministic from the card's indicators (spec 012 FR-001);
  the Splunk search text comes from the Sigma rule by conversion, never written by a model.
- **FR-002**: The saved search MUST be created through Splunk's REST API in one app namespace
  (`groundzero`), with a stable name made from the scenario and CVE in the run's data
  (`GZ <scenario> <cve_id> indicators`), `disabled=1`, and a description holding the Sigma rule id
  and "draft: awaiting analyst approval".
- **FR-003**: The saved search MUST search the log index with an all-time range on demand, and when
  enabled run on a schedule over the last 15 minutes. Its only alert action is Splunk's own list of
  triggered alerts. No email, webhook or other action that leaves the machine.
- **FR-004**: Splunk's state MUST follow the database: enabled if and only if the rule's latest
  decision is approve. One sync step makes it so, and running it again changes nothing.
- **FR-005**: The sync MUST run after a rule is stored and after every rule decision, and once at
  start.
- **FR-006**: Approve MUST enable and dispatch the search once over all logs; reject and undo MUST
  disable it. Nothing deletes a saved search.
- **FR-007**: Every decision MUST be in the decision log (amendment T075) with who, when, the rule
  id, the saved search name and Splunk's answer or "pending sync".
- **FR-008**: A re-run MUST never change or disable an approved saved search (amendment T068). New
  rule text is a new draft.
- **FR-009**: The detection test MUST replay recorded lines only (constitution V). The recorded set
  for each CVE is loaded once into a detection index (`gz_detect`, source type `gz:web`, plus `label`
  and a line id). The test runs the saved search's text with the log index swapped for the detection
  index and compares the returned line ids with the labels. The search text never reads `label`.
- **FR-010**: The Splunk test result MUST equal the stored-log test result (spec 012); a difference
  is stored and shown.
- **FR-011**: Nothing in code names a scenario, a CVE or a product. Both scenarios use the same steps,
  with their own indicators and detection set as data.
- **FR-012**: Agents create drafts only. Only the analyst's decision, through the page, enables a
  saved search (constitution III and IV). The Splunk credentials stay in `.env` (spec 010 FR-004).

## Success Criteria *(mandatory)*

- **SC-001**: For every scenario with a recorded detection set, the rule fires on every recorded
  attack line and on no clean line, in Splunk and on stored logs. PHP2Shell has one today.
- **SC-002**: After approve, undo and approve again, Splunk shows the saved search enabled, and the
  decision log has three entries.
- **SC-003**: Two runs of the same scenario leave one saved search per CVE, and an approved one
  untouched.
- **SC-004**: A clean start followed by both demo runs leaves exactly two saved searches, both
  disabled until approved.

## Assumptions

- The approval buttons and decision log of spec 013 are built for rules in slice 7 (amendment A15),
  even if the write-up part of 013 is cut.
- The `groundzero` app namespace is created at start by configuration, like the indexes.
- Scheduling is shown, not relied on: the stored lines are in the past, so the demo shows hits
  through the one-off run on approval.
