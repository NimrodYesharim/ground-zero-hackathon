# Contract: `gz-tools` MCP server (read-only, streamable HTTP, port 8200)

Connects to Postgres as `gz_reader` and to CyFleet over HTTP. No tool writes anything.
Tools that return evidence also return the `proof_id` of an existing proof row, or the
deterministic key the caller uses to create one through `groundzero.evidence` (orchestrator side).

| Tool | Input | Output |
|------|-------|--------|
| `fleet_list_devices` | `{type?, vendor?}` | device summaries |
| `fleet_get_device` | `{device_id}` | full profile (CyFleet `/devices/{id}`) |
| `intel_get_sources` | `{cve_id}` | `[{doc_id, source, url, simulated, sha256}]` |
| `intel_get_passage` | `{doc_id, start, end}` | exact text |
| `intel_get_card` | `{cve_id}` | the current version from `intel_cards_current` (A24): version, supported card, field → claim ids, changed fields |
| `evidence_get_proof` | `{proof_id}` | proof row |
| `logs_search` | `{indicators: {user_agent_contains[], upload_filename_regex?, ips[]}, device_ids?}` | hits `[{log_id, device_id, ts, src_ip, method, path, status, user_agent}]`; backend per `GZ_SPLUNK` |
| `logs_replay` (stretch) | `{rule_id}` | rule evaluated on recorded attack + clean logs |

Errors: unknown id → MCP error with message; never partial writes (there are none).
