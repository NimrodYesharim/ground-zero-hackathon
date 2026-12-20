# Data Model: Ground Zero hackathon demo

Shared by every feature (002–012). Existing tables in `db/schema.sql` stay; this adds the
evidence layer and extends `cases`. All new tables live in the same database; access is split by
Postgres role, not by schema.

## Roles

| Role | Used by | Rights |
|------|---------|--------|
| `gz` | seed, orchestrator writers, scorer | owner |
| `gz_reader` | MCP tool server (`gz-tools`), page reads | SELECT on every table above (scores hold no answer-key data; the key itself is never in the DB) |

The answer key is not in the database (removed 2026-12-17).

## Existing tables reused

- `cves`, `exploit_events`, `intel_items`, `source_state`: Scout + deterministic Librarian.
  Golden-record fields in `cves` (preconditions, iocs, mitigations) are NOT given to the model
  Librarian; they are its evaluation reference.
- `devices` + `device_*`, `device_links`, `sim_logs`: the fleet (no `story`).
- `cases`: one row per device × CVE = the exposure grade. Extended below.
- `campaigns`, `rules`, `reports`: detection rules and write-ups (stretch features).

## New tables

### runs
| Field | Type | Notes |
|-------|------|-------|
| run_id | bigserial PK | |
| scenario | text | `php2shell`, `java4shell` |
| cve_ids | text[] | |
| mode | text | `online` / `offline` |
| status | text | `running` → `finished` / `failed` |
| started_at, finished_at | timestamptz | |
| tokens_in, tokens_out | int | summed from `llm_calls` |
| cost_usd | numeric(10,4) | |

### source_docs
Collected source text per CVE. `doc_id` PK, `cve_id`, `source` (e.g. `php_advisory`, `nvd`,
`kev`, `distro_ubuntu`, `writeup`), `url`, `fetched_at`, `sha256` UNIQUE, `simulated` bool, `text`.

### proofs (evidence ledger)
| Field | Type | Notes |
|-------|------|-------|
| proof_id | bigserial PK | |
| kind | text | `source_passage`, `device_fact`, `command_output`, `log_hit`, `rule_test` |
| cve_id | text | nullable |
| device_id | text | nullable |
| ref | jsonb | where it came from: `{doc_id, start, end}`, `{table, key}`, `{log_id}` |
| excerpt | text | the exact text shown to the analyst |
| sha256 | text | of excerpt; UNIQUE (kind, ref) for idempotency |
| created_at | timestamptz | |

Proof rows are written only by deterministic code (tools, Profiler, Hunter), never by a model.

### claims
| Field | Type | Notes |
|-------|------|-------|
| claim_id | bigserial PK | |
| run_id | FK runs | |
| agent | text | `librarian`, `correlator`, `hunter`, `planted`, … |
| model | text | null for rule-made claims |
| subject | jsonb | `{cve_id, device_id?, field?}` |
| statement | text | human-readable |
| value | jsonb | the claimed value |
| proof_ids | bigint[] | cited proofs |
| verdict | text | `pending` → `supported` / `unsupported` |
| stage | smallint | 1 = rules, 2 = judge |
| reason | text | why the verdict |
| planted | bool | true only for the labelled test claim |
| created_at, decided_at | timestamptz | |

State: `pending` → `supported` | `unsupported`. `unsupported` → `supported` only when a new proof id
is attached and re-checked, or an analyst overrides (recorded). Agents cannot clear it.

### hallucinations
`claim_id` PK/FK, `run_id`, `agent`, `model`, `missing` (what proof was missing or wrong),
`reason`, `created_at`. One row per unsupported claim. View `v_hallucination_rate` groups by
run, agent, model.

### intel_cards (versioned, insert-only; A24)
`cve_id` + `version` PK (version counts from 1 per CVE), `card` jsonb (affected, fixed,
preconditions, mitigations, iocs, deployment), `field_claims` jsonb (field → claim_id),
`source_doc_ids` (the source documents this version rests on), `changed_fields` text[] (the fields
whose value differs from the previous version; every field on version 1), `created_at`. Only
supported fields enter `card`. Written only by the Compactor in phase 1, never by a run.

- Insert-only: a trigger refuses UPDATE and DELETE, so an old version is never lost.
- A BEFORE INSERT trigger sets `version` to the previous version + 1 and computes
  `changed_fields` against it. An insert whose card equals the previous version's is skipped, so
  an unchanged revisit makes no new version.
- Two cards are compared field by field in a fixed form: list fields sorted, text trimmed. A
  revisit that only reorders a list makes no new version.
- An AFTER INSERT trigger fires NOTIFY `intel_card` with `{cve_id, version, changed_fields}`.
- View `intel_cards_current`: the highest version per CVE. The tools, triage and the page read
  this view; the scorer and the page's history read the table.
- Re-grading: the heartbeat takes `changed_fields` from the notice and queues only the devices
  whose case cites a claim on one of those fields (`cases.field_claims`). Version 1 queues triage.

### cases (extended)
Add: `run_id`, `decided_by` (`rule` / `model`), `claim_ids` bigint[], `rule_trace` jsonb (which
rules fired), `approved` (null / true / false), `decided_by_analyst`, `decided_at`. `evidence`
keeps proof ids for the ES-style view. Unique stays `(device_id, cve_id)`; a new run replaces it, so the page and scorer show the latest run only (one run at a time, T033). Older runs keep their `claims`, `run_events` and `scores`.

### hunt_hits
`run_id`, `device_id`, `log_id` FK sim_logs, `indicator`, `outcome` (`success` = 2xx /
`attempt` = 4xx/5xx), `proof_id`. PK (run_id, log_id, indicator).

### llm_calls
`call_id`, `run_id`, `role`, `model`, `request_hash`, `replayed` bool, `stop_reason`
(`end_turn`, `refusal`, `error`, `offline_miss`), `tokens_in`, `tokens_out`, `cost_usd`,
`latency_ms`, `created_at`.

### run_events
`event_id`, `run_id`, `ts`, `agent`, `kind` (`message`, `claim`, `verdict`, `grade`, `hit`,
`score`), `body` jsonb. Insert fires NOTIFY `run_event` with `{run_id, event_id}`; the page
streams these as the agent chat.

### scores (written only by the scorer)
`run_id` PK, `cve_id`, `agreement` (share of devices whose grade equals the key), `per_grade`
jsonb (confusion matrix), `precision`, `recall` (affected = confirmed+likely vs key),
`false_confirmed` (key says not affected, we said confirmed), `hallucination` jsonb (per agent,
per model), `created_at`. NOTIFY `run_event` kind `score`.

## Validation rules (from spec FRs)

- FR-003/008/009: a claim is `supported` only if every cited proof exists, matches its subject,
  and passes stage 1 or stage 2.
- FR-006: grade ∈ {confirmed, likely, mitigated, unknown, not_affected} (existing CHECK).
- FR-013: no table holds the story or truth.
- FR-022: idempotency through UNIQUE constraints above; a re-run replaces its own run's rows.
