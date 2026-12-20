# Contract: event stream (Postgres LISTEN/NOTIFY)

Payloads are small JSON; listeners re-read the row.

| Channel | Fired by | Payload | Listeners |
|---------|----------|---------|-----------|
| `intel_new` | existing trigger on `cves`, `exploit_events` | `{table, op, cve_id}` | (orchestrator, optional auto-run) |
| `profile_changed` | existing trigger on `devices` | `{device_id, op}` | (Profiler refresh, optional) |
| `intel_card` | insert of a new card version on `intel_cards` (A24) | `{cve_id, version, changed_fields}` | heartbeat, page |
| `run_event` | insert on `run_events` | `{run_id, event_id}` | page (SSE) |
| `run_finished` | `runs.status` → finished | `{run_id}` | scorer |

Page SSE endpoint: `GET /runs/{run_id}/events` (text/event-stream), one `data:` line per
`run_events` row, ordered by `event_id`, replaying from the start on connect.
