# Feature Specification: Splunk demo dashboard

**Feature Branch**: `main` · **Created**: 2026-12-20 · **Status**: Draft (core)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slice**: 7 (S7.1, S7.2, S7.6) · **Depends on**: [010](../010-splunk/spec.md), 005, 006, 008

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One Splunk dashboard tells the run's story (Priority: P1)

After a run, the analyst opens one dashboard in Splunk. They pick the scenario and the run (the
latest is chosen by default) and see the exposure by grade, the hunt hits by device with the log
lines behind them, the Gatekeeper's decisions with the planted claim caught, the rule drafts, and the
run's score. The dashboard is built from a definition file in the repo, so a clean start rebuilds it.

**Why this priority**: it shows the same results in the tool a SOC already uses, next to the page.

**Independent Test**: from a clean start, run both scenarios. Open the dashboard: for each run, every
panel's numbers match the database for that run.

**Acceptance Scenarios**:

1. **Given** a clean start, **When** the stack is up, **Then** the dashboard exists in Splunk,
   loaded from its definition file.
2. **Given** a finished and scored run, **Then** its rows are in Splunk within 30 seconds and the
   dashboard shows them when that run is picked.
3. **Given** the same run sent twice, **Then** no panel's number changes.
4. **Given** an analyst approves or rejects a case or rule, **Then** the dashboard shows the new
   state after a refresh, and older runs are unchanged.
5. **Given** the scenario picker, **Then** switching between PHP2Shell and Java4Shell shows that
   scenario's runs only.

### Edge Cases

- Splunk is not ready when a run ends: the rows wait and are sent when it is; the page says
  "not yet in Splunk".
- A run that failed: its run row is sent with the failed step; panels show what exists.
- Old rows from before a database reset: run ids may repeat. Each row carries the run's start time,
  and the run picker shows only runs present in the database (see FR-009).
- The dashboard is edited by hand in Splunk: the next start replaces it from the definition file.

## Requirements *(mandatory)*

- **FR-001**: The dashboard MUST be defined in one file in the repo
  (`deploy/splunk/dashboard.json`, Splunk Dashboard Studio) and created or replaced through Splunk's
  REST API by a one-shot step at start. Nothing is clicked together by hand.
- **FR-002**: Every panel MUST use a fixed all-time range (spec 010 FR-013).
- **FR-003**: Run results MUST be sent to Splunk as the rows below, by a step that reads the database
  through the read-only role and writes to Splunk through the event collector.
- **FR-004**: Sending MUST be safe to repeat: every row has a stable `event_key` and a `rev` (a hash
  of its content). A row whose `event_key` and `rev` are already in the index is not sent again.
  Every panel also keeps only the newest row per `event_key`.
- **FR-005**: Rows MUST carry `run_id`, `scenario` and `cve_id`. Nothing in the definition file or in
  the sender names a scenario, a CVE or a product: pickers read them from the rows.
- **FR-006**: No answer-key value MAY be sent: no expected grade, no `story` field, no per-device
  agreement. The score row holds aggregates only. The health check's "answer key hidden" line also
  searches the results index for answer-key field names.
- **FR-007**: A changed analyst decision MUST be sent as a new row with the same `event_key` and a
  new `rev`.
- **FR-008**: The sender MUST run after the scorer stores the score, and again after each decision.
  It never blocks the run or the demo command.
- **FR-009**: The run picker MUST list runs that exist in the database. The sender also sends a run
  row for each run, and a reset sends nothing for runs that no longer exist.

### Rows sent to Splunk

Index `gz_runs` (results), created at start like the log index. Times are the moment the row was
made. All rows carry `event_key`, `rev`, `run_id`, `scenario`, `cve_id`.

| Source type | One row per | Fields besides the common ones | `event_key` |
|---|---|---|---|
| `gz:run` | run | `status` (running, finished, failed), `failed_step`, `mode` (online, offline, switched), `search_backend` (splunk, stored logs) with reason, `started_at`, `finished_at` | `run_id` |
| `gz:case` | device graded in the run | `device_id`, `hostname`, `grade` (five values), `decided_by` (rule, model, advocate), `claim_ids`, `approved` (yes, no, none) | `run_id:device_id` |
| `gz:hit` | hunt hit | `device_id`, `hostname`, `log_id`, `src_ip`, `indicator`, `outcome` (success, attempt), `claim_id`, `contradiction` (hit on a device graded not affected, T085) | `run_id:log_id:indicator` |
| `gz:verdict` | Gatekeeper decision | `claim_id`, `agent`, `model`, `field`, `statement`, `verdict` (supported, unsupported, pending), `stage` (1, 2), `planted` (true, false), `reason` | `run_id:claim_id` |
| `gz:score` | scored run | `agreement`, `precision`, `recall`, `false_confirmed`, `planted_caught`, `model_share`, `cost_usd`, `tokens_in`, `tokens_out` | `run_id` |
| `gz:rule` | rule draft | `rule_id`, `saved_search` (spec 016), `state` (draft, enabled, rejected), `tp`, `fp`, `attack_lines`, `clean_lines` | `run_id:rule_id` |

### Panels

`$scenario$` and `$run$` are the two pickers. Each search ends in the shown table or chart.

| # | Panel | What it shows | Search |
|---|---|---|---|
| 0a | Picker: scenario | Scenarios that have runs | `index=gz_runs sourcetype=gz:run \| dedup scenario \| table scenario` |
| 0b | Picker: run | That scenario's finished runs, newest first; default the first | `index=gz_runs sourcetype=gz:run scenario="$scenario$" status=finished \| dedup event_key \| sort - run_id \| table run_id` |
| 1 | Exposure by grade | Devices per grade, in fixed grade order, as a bar chart with counts | `index=gz_runs sourcetype=gz:case run_id=$run$ \| dedup event_key \| stats count by grade \| eval order=case(grade="confirmed",1,grade="likely",2,grade="unknown",3,grade="mitigated",4,grade="not_affected",5) \| sort order \| fields grade count` |
| 2 | Exposed devices | Confirmed and likely devices, who decided, approval state | `index=gz_runs sourcetype=gz:case run_id=$run$ grade IN ("confirmed","likely") \| dedup event_key \| table hostname device_id grade decided_by approved` |
| 3 | Hunt hits by device | Hits and successful hits per device, source addresses, contradictions first | `index=gz_runs sourcetype=gz:hit run_id=$run$ \| dedup event_key \| stats count AS hits count(eval(outcome="success")) AS successful values(src_ip) AS source_ips max(contradiction) AS contradiction by hostname device_id \| sort - contradiction - successful - hits` |
| 4 | Log lines behind the hits | The stored web log lines the hunt found, from the log index | `index=gz_web sourcetype=gz:web [search index=gz_runs sourcetype=gz:hit run_id=$run$ \| dedup event_key \| fields log_id] \| sort _time \| table _time device_id src_ip method path status user_agent upload_filename` |
| 5 | Gatekeeper decisions | Claims per agent and verdict | `index=gz_runs sourcetype=gz:verdict run_id=$run$ \| dedup event_key \| chart count over agent by verdict` |
| 6 | Planted claim | The labelled made-up claim and how it was rejected | `index=gz_runs sourcetype=gz:verdict run_id=$run$ planted=true \| dedup event_key \| table claim_id field statement verdict reason` |
| 7 | Run score | Agreement, precision, recall, false confirmed, planted caught, model share, cost, as single values | `index=gz_runs sourcetype=gz:score run_id=$run$ \| dedup event_key \| table agreement precision recall false_confirmed planted_caught model_share cost_usd` |
| 8 | Scores across runs | The scenario's runs: agreement, false confirmed and cost per run | `index=gz_runs sourcetype=gz:score scenario="$scenario$" \| dedup event_key \| sort run_id \| table run_id agreement false_confirmed cost_usd` |
| 9 | Detection rules | The run's rule drafts and their saved searches' state (spec 016) | `index=gz_runs sourcetype=gz:rule run_id=$run$ \| dedup event_key \| table saved_search state tp fp attack_lines clean_lines` |
| 10 | Run facts | Mode, search backend and reason, failed step if any | `index=gz_runs sourcetype=gz:run run_id=$run$ \| dedup event_key \| table status mode search_backend failed_step started_at finished_at` |

## Success Criteria *(mandatory)*

- **SC-001**: For each of the two scenarios' latest runs, panels 1, 3, 5, 6 and 7 match the database
  exactly.
- **SC-002**: Sending a run twice changes no panel.
- **SC-003**: A clean start rebuilds the dashboard from the file with no manual step.
- **SC-004**: The health check finds no answer-key field name in the results index.

## Assumptions

- Dashboard Studio's definition can be created through the REST API (`data/ui/views`) in Splunk 10.2.
  If that fails on the Mac, a classic dashboard definition in the same file is acceptable. The
  panels and searches above stay the same either way.
- The page (spec 009) stays the primary screen. The dashboard is the second screen.
