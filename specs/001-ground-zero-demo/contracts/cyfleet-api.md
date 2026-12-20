# Contract: Mock CyFleet API (read-only, port 8100)

Implemented 2026-12-17 in `src/groundzero/fleet/cyfleet_api.py`. Every request runs in a read-only transaction.

| Method | Path | Returns |
|--------|------|---------|
| GET | `/health` | `{"status": "ok", "devices": 127}` |
| GET | `/devices?type=&vendor=` | list of device rows (all `devices` columns; no `story`) |
| GET | `/devices/{device_id}` | device row + `software`, `config`, `services`, `processes`, `units`, `protocols`, `accounts`, `tasks`, `command_outputs` arrays; 404 if unknown |
| GET | `/links` | `[{src_device, dst_device}]` |

No write methods exist. Field names follow the `device_*` tables.
