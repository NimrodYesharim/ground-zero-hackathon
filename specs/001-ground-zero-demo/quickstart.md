# Quickstart and validation: Ground Zero hackathon demo

## Prerequisites

- Docker Desktop running (Windows: WSL 2 backend; Mac: Apple silicon build, Rosetta on for Splunk).
- Repo cloned; `cp .env.example .env`. For online model calls put `ANTHROPIC_API_KEY` in `.env`
  (after Nimi approves paid runs). For the offline demo leave it empty and set `GZ_OFFLINE=1`.

## Bring it up and check health

```bash
docker compose up -d --build
docker compose ps                 # every service healthy, seed exited 0
docker compose run --rm smoke     # ends with ALL PASS, exit 0
```

## Validation scenarios

| # | Scenario | Command / action | Expected |
|---|----------|------------------|----------|
| V1 | Intel card (US1) | `docker compose run --rm demo php2shell`, then open http://localhost:8501 | card shows affected/fixed/preconditions/mitigations/IOCs, each with a source passage |
| V2 | Grades with proof (US2) | same run, open any non-"not affected" device | grade + rule trace + proof rows |
| V3 | Gatekeeper catch (US3) | same run | planted claim shown as rejected with reason; hallucination rate counts it |
| V4 | Score (FR-012) | demo stdout | score block printed; agreement ≥ 0.90; false-confirmed 0 |
| V5 | Offline (SC-005) | disconnect network, `GZ_OFFLINE=1`, `docker compose down -v && docker compose up -d --build`, run demo twice | both runs finish, cost $0.00, same score |
| V6 | Idempotency (FR-022) | run demo twice online | second run: all calls replayed, no duplicate cards/cases |
| V7 | Key isolation (FR-013) | `smoke` | "answer key hidden" PASS |
| V8 | Hunt (US5) | page, Hunt panel | hits only on expected devices; failed probe shown as attempt |
| V9 | Splunk (optional) | `COMPOSE_PROFILES=splunk`, `GZ_SPLUNK=on`, re-run | smoke Splunk line PASS; hunt visible in Splunk |

## The 5-minute script (HANDOFF-DEC17 6.4)

0–1 problem · 1–3 PHP2Shell end to end (V1, V2, V8) · 3–4 Gatekeeper catch (V3) · 4–5 score and
hallucination rate (V4).
