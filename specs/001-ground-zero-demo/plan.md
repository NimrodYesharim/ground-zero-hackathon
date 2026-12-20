# Implementation Plan: Ground Zero hackathon demo

**Branch**: `main` | **Date**: 2026-12-17 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/001-ground-zero-demo/spec.md`

## Summary

Turn the existing data layer (exploit DB, Scout, deterministic Librarian, 127-device fleet,
simulated logs) into a proof-carrying pipeline: a model-assisted Librarian extracts PHP2Shell's
exploit conditions from seeded source pages, a two-stage Gatekeeper checks every field and every
claim against stored proof rows, a rules-first Correlator grades all 127 devices, the Hunter
searches logs, and a small live page shows the conversation, the proof, the Gatekeeper's catch
and a score computed by an isolated scorer that alone can read the answer key. Everything runs
from one `docker compose up`, offline-capable through recorded model answers.

## Technical Context

**Language/Version**: Python 3.12 (all app services); SQL (Postgres 16)

**Primary Dependencies**: psycopg 3, FastAPI + uvicorn (mock CyFleet, page, MCP transport),
LangGraph (orchestrator), official `mcp` SDK / FastMCP (read-only tool server), LiteLLM proxy
v1.108.32 (model gateway, separate container), pySigma + Splunk backend (SPL text core, replay test stretch), requests

**Storage**: Postgres 16 in a named volume; LISTEN/NOTIFY as the event stream; JSON files in
`data/` for seeds, recorded model answers and source pages

**Testing**: pytest (307 offline tests today) plus the `smoke` and `demo` Compose services as the
end-to-end checks; Librarian evaluated against `data/intel/golden_record.json`

**Target Platform**: Docker Compose on Docker Desktop: Windows 11 x64 (WSL 2) for build, macOS
Apple silicon for the demo. Images multi-arch; Splunk alone `linux/amd64`

**Project Type**: multi-service backend + one small web page (single repo, single Python package)

**Performance Goals**: PHP2Shell end to end < 3 min (SC-001); page updates within 1 s of an event

**Constraints**: offline mode with zero network; no paid call without approval; model refusals
must not stop a run; answer key unreachable from agent containers; build ends Sun 2026-12-20 13:30

**Scale/Scope**: 1 analyst, 127 devices, 345 CVEs, 843 log lines, 2 scenarios (1 core, 1 stretch)

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design (below).*

| Principle | How the design satisfies it | Status |
|-----------|-----------------------------|--------|
| I Proof before claim | Every claim row carries `proof_ids`; Gatekeeper stage 1 (deterministic: proof exists, same subject, value present) and stage 2 (judge model, only when stage 1 is inconclusive); unsupported → `hallucinations`; verdicts change only on new proof or analyst action | PASS |
| II Deterministic first | Version ranges (`src/groundzero/versions.py`), config and CPU checks, IOC matching and Sigma generation are rules; models only for extraction from prose, undecided grades and the stage-2 judge; refusal → `pending` → rule path | PASS |
| III Read-only tools | One MCP server (`gz-tools`) is the only way the pipeline reads fleet, intel, evidence and logs; its DB role is SELECT-only; drafts go to tables with `status='draft'` | PASS (cut 5 available) |
| IV Human approval | Approve/Reject on the page writes `decided_by/decided_at`; nothing exports | PASS (stretch UI) |
| V No exploit code | No PoC content is fetched (metadata only, existing Scout rule); detection tests replay `sim_logs` | PASS |
| VI Cost-aware models | All calls via LiteLLM roles; `llm_calls` logs tokens, cost, stop reason; record/replay by request hash | PASS |
| VII Demo reliability | `GZ_OFFLINE=1` reads seeded pages + recordings only; Splunk behind a profile and a switch | PASS |
| VIII Measured honesty | `scorer` is the only container mounting `./scoring:ro`; images built without key files; no `story` column; scores per run, hallucination rate per agent and model | PASS |
| IX Two machines | Compose only; multi-arch images; `.gitattributes`; smoke on both machines per slice | PASS |

## Project Structure

### Documentation (this feature)

```text
specs/001-ground-zero-demo/
├── plan.md              # This file
├── research.md          # Phase 0: decisions and their reasons
├── data-model.md        # Phase 1: new tables and states
├── quickstart.md        # Phase 1: run and validation guide
├── contracts/           # Phase 1: HTTP, MCP, event and CLI contracts
│   ├── cyfleet-api.md
│   ├── mcp-tools.md
│   ├── events.md
│   └── cli.md
├── checklists/requirements.md
└── tasks.md             # Phase 2 (/speckit-tasks)
```

### Source Code (repository root)

Refactored 2026-12-17 (Nimi asked for a clearer layout). Rules behind it:

1. **What ships vs. what knows the answers.** Everything an agent container may contain lives in
   `src/groundzero/`. Everything that encodes the answer key (fleet generator, catalog, the key
   itself) lives in `lab/`, which `.dockerignore` keeps out of every image.
2. **Code is grouped by the architecture's parts**, not by file type: intel (Part A), fleet
   (Part B), correlation and hunt (Part C), plus the cross-cutting evidence layer.
3. **Data by kind, docs by audience**, and the repo root holds only what a newcomer needs first.

```text
ground-zero/
├── README.md  STATUS.md  pyproject.toml  Dockerfile  docker-compose.yml  .env.example
├── src/groundzero/                  # runtime package (was gz/)
│   ├── config.py  db.py  versions.py
│   ├── intel/                       # Part A
│   │   ├── scout/                   # collector (was gz/scout) + sources/ (seeded.py new)
│   │   ├── librarian/               # normalize.py (deterministic); extract.py (model, new)
│   │   └── compactor.py      (new)
│   ├── fleet/                       # Part B
│   │   ├── loader.py                # data/fleet → device tables (was src/groundzero/fleet/loader.py)
│   │   ├── cyfleet_api.py           # mock CyFleet API (was src/groundzero/fleet/cyfleet_api.py)
│   │   └── profiler.py       (new)
│   ├── evidence/             (new)  # ledger.py, gatekeeper.py, planted.py
│   ├── correlation/          (new)  # correlator.py, advocate.py
│   ├── hunt/                 (new)  # search.py, hunter.py, sigma.py, detection.py
│   ├── report/               (new)  # narrator.py
│   ├── llm.py                (new)  # gateway client: roles, record/replay, cost log
│   ├── tools/                (new)  # mcp_server.py (read-only gz-tools)
│   ├── orchestrator.py       (new)
│   ├── scoring/              (new)  # score.py: reads the key only from its mounted path
│   ├── web/                  (new)  # analyst page: app.py + static/
│   └── ops/                         # smoke.py (was src/groundzero/ops/smoke.py), demo.py (new)
├── lab/                             # answer-aware, offline; never in images or agent reach
│   ├── fleetgen/                    # generator.py, catalog.py, sampling.py, baselines/ (was gz/fleet/*)
│   └── answer_key/fleet_truth.json  # (was lab/answer_key/fleet_truth.json)
├── data/
│   ├── fleet/                       # fleet.json, fleet_format.json, fleet_inventory.csv
│   ├── intel/                       # golden_record.json, exploit_db.sql.gz (was db/seed/)
│   ├── sources/<scenario>/   (new)  # seeded source pages
│   └── recordings/           (new)  # recorded model answers
├── db/schema.sql
├── deploy/                          # seed.sh (was deploy/seed.sh), litellm.yaml (was deploy/litellm.yaml)
├── docs/
│   ├── handoff/                     # 2026-12-06-handoff.md, 2026-12-06-start-prompt.md, 2026-12-17-handoff.md
│   ├── architecture/agents.md
│   ├── committee/answers.he.md
│   └── deck/                        # deck.json, deck.css, slides/ (was deck-source/project/)
├── specs/  .specify/  .claude/      # Spec Kit
└── tests/                           # test_versions, test_scout, test_fleet_data, test_fleetgen_baselines, …
```

**Structure Decision**: one Python package (`groundzero`, src layout) and one app image reused by
every app service, plus separately-pulled `postgres`, `litellm` and (optional) `splunk` images.
`lab/` is excluded from the image; the scorer is the only service that mounts
`lab/answer_key` (read-only). Environment variables keep the short `GZ_` prefix.

## Build Order (maps to HANDOFF-DEC17 Part 6)

| Slice | Window | Content | Done when |
|-------|--------|---------|-----------|
| 1 Skeleton + intel | Thu evening → Fri 11:30 | verify Compose skeleton; seeded PHP2Shell pages; `llm.py` with record/replay; Librarian extraction; Gatekeeper stage 1 on fields; Compactor → intel card | `up` healthy + `smoke` pass on Windows and Mac; one PHP2Shell card with a proof per field |
| 2 Proof + correlation | Fri 11:30 → 13:30 | evidence/claims tables; Profiler via tools; Correlator rules + model fallback; Gatekeeper stage 2; planted claim; scorer; `demo php2shell` | grades with proof rows, planted claim rejected and logged, score prints, on the Mac |
| 3 Hunt + page + offline | Sun 10:30 → 13:30 | LogSearch (Postgres; Splunk behind switch); Sigma→SPL text; page with SSE; offline recordings complete | 5-minute script twice in a row on the Mac from clean, once with `GZ_OFFLINE=1` |
| Stretch | only after slice 3 passes on the Mac | Devil's Advocate, detection test, Narrator + approval, Java4Shell, Splunk dashboards | per story |

Cuts, in order, each Nimi's call: Narrator/approval → Splunk dashboards → live crawling →
Advocate limited to three traps → plain read-only functions instead of MCP (bends principle III).

## Cost Estimate (OpenRouter and TypeSafe prices read 2026-12-17)

Per PHP2Shell run, before recordings make repeats free (OpenRouter adds ≈ 5.5 % on credits):

| Role | Model | Est. tokens in / out | Est. cost |
|------|-------|----------------------|-----------|
| parser (Librarian, 6–8 pages) | DeepSeek V4 Flash via OpenRouter ($0.09 / $0.18 per MTok) | 40k / 4k | ≈ $0.004 |
| Correlator judgments (≈ 20 devices) | Jev 1.16 ($0.021 per MTok input until 2026-12-31, then $0.042; output free) | 60k / – | ≈ $0.002 |
| Gatekeeper stage 2 (≈ 40 claims) | Jev 1.16 | 60k / – | ≈ $0.002 |
| reasoner (spare: Devil's Advocate, Narrator) | DeepSeek V4 Pro ($0.84 / $1.54) | only if stretch runs | ≈ $0.07 |
| **Total per fresh core run** | | | **≈ $0.01** |

OpenRouter key limit set by Nimi: $15. Model choice accepted by Nimi 2026-12-17.

## Complexity Tracking

| Deviation | Why needed | Simpler alternative rejected because |
|-----------|------------|-------------------------------------|
| promptfoo dropped (stated in the input stack) | Librarian eval vs golden record and the answer-key score are a few dozen lines of Python with the existing pytest | promptfoo adds a Node runtime and image for two checks that Python already covers; can be added later without changing data |
| Ollama not wired | Not needed for the demo | a role→model edit in `deploy/litellm.yaml` adds it when wanted |
| Separate `scorer` service | Principle VIII needs the key out of every agent container | scoring inside `demo` would mount the key next to agent code |
| Agents get context from the orchestrator, not free tool loops | One-shot structured prompts are cheaper, recordable and deterministic to replay | autonomous tool-calling loops cost more per run and make offline replay fragile; tools still go through MCP |
