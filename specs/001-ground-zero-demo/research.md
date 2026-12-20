# Research: Ground Zero hackathon demo

Phase 0 decisions. Each: Decision / Rationale / Alternatives considered.

## R1. Model gateway version (LiteLLM)

- **Decision**: LiteLLM proxy image `ghcr.io/berriai/litellm:v1.108.32` (stable patch line,
  2026-12-16), pinned by digest once pulled; ports on 127.0.0.1; one master key; no DB, no UI
  users, no teams.
- **Rationale**: CVE-2026-40217 (guardrail sandbox escape, CISA KEV 2026-11-18) is fixed from
  1.83.14; the 2026-12-16 advisory batch is fixed in 1.108.32 / 1.114.0. LiteLLM had poisoned
  PyPI releases in March 2026 (1.82.7–1.82.8) and October 2026 (1.107.0, Docker images included),
  so an exact pin beats a floating tag. None of the open advisories touch a single-user,
  single-key local proxy.
- **Alternatives**: `main-stable` / `lts` floating tags (supply-chain risk); calling the Anthropic
  SDK directly (breaks principle VI's single gateway).

## R2. Models and refusals

- **Decision**: roles `parser` → Claude Haiku 5.5, `reasoner` and `judge` → Claude Sonnet 5.5 as
  placeholders; final choice is Nimi's. No `temperature`/`top_p`/`top_k` (LiteLLM `drop_params`).
  A response with `stop_reason: "refusal"` (category often `cyber`) is recorded, the item goes
  `pending` and to the rule path. Test the PHP2Shell prompts on the chosen model in slice 1.
- **Rationale**: Claude docs (read 2026-12-17): refusals return HTTP 200 with `stop_reason:
  "refusal"`; `cyber` refusals before output are not billed; Haiku 5.5 has no server-side
  fallback. Prompts ask for extraction and grading, not exploitation, so refusals should be rare,
  but the path must exist.
- **Open check**: confirm how LiteLLM surfaces Anthropic's `refusal` stop reason in the
  OpenAI-shaped response (expected `finish_reason` mapping); `llm.py` treats an empty content with
  a non-`stop` finish reason as a refusal either way.
- **Alternatives**: server-side `fallbacks` beta (not reachable through LiteLLM's OpenAI shape
  reliably; adds cost on stage).

## R3. Record and replay

- **Decision**: `groundzero.llm.call(role, messages, schema)` hashes (role, model, messages, schema) and
  stores the full response JSON in `data/recordings/<hash>.json`. Online: replay if present,
  else call and record. Offline: replay or return `pending`. Every call, replayed or not, writes
  an `llm_calls` row with tokens and cost.
- **Rationale**: repeat runs cost nothing (SC-007) and the offline demo is byte-identical to the
  recorded one.
- **Alternatives**: LiteLLM's own cache (keyed in Redis/memory, not committed to git, so the Mac
  would not have it).

## R4. Structured output

- **Decision**: ask for JSON matching a small schema per role and validate it in Python; one retry
  on invalid JSON, then `pending`.
- **Rationale**: works through LiteLLM's OpenAI-compatible API for every provider; validation is
  ours either way.
- **Alternatives**: provider-specific structured-output features (tie the code to one provider).

## R5. Orchestrator

- **Decision**: LangGraph `StateGraph` with one node per agent; graph state holds only ids
  (run_id, cve_id, counts); agents read and write the database. Linear graph with a conditional
  edge for the stage-2 judge.
- **Rationale**: matches the stated stack and keeps state in Postgres, where the page and scorer
  read it.
- **Alternatives**: a plain Python function chain (simpler; acceptable fallback if LangGraph costs
  time).

## R6. Read-only tools (principle III)

- **Decision**: one FastMCP server `gz-tools` on port 8200 (streamable HTTP) exposing read-only
  tools (see contracts/mcp-tools.md). It connects as Postgres role `gz_reader` (SELECT on
  agent-visible tables only; no access to `scores`). The orchestrator is its MCP client and passes
  tool results to models as context.
- **Rationale**: the read-only guarantee comes from the DB role, MCP gives the uniform boundary
  the constitution names. One server instead of five keeps it to one container.
- **Alternatives**: five MCP servers (per the input list): more containers, same guarantee. Cut 5
  (plain functions) stays available.

## R7. Gatekeeper

- **Decision**: stage 1 (rules): every cited proof exists, belongs to the same CVE/device, and
  contains the claimed value (normalised text; versions compared with `groundzero.versions`). Pass →
  supported; missing/foreign proof → unsupported; value not literally present → stage 2.
  Stage 2 (judge model): "does this passage support this claim, yes/no + quote"; the quote must
  appear in the passage or the verdict is unsupported. Refusal/offline-miss → pending.
- **Rationale**: most checks are free and exact; the judge only handles paraphrase, and its own
  answer is checked by the quote rule (principle II).

## R8. Seeded source pages

- **Decision**: store the PHP2Shell public sources as plain text + metadata JSON in
  `data/sources/php2shell/` (advisory, NVD/CVE record, KEV entry, vendor/distro notes, a write-up
  without exploit code). Fetched once with live sources where reachable; otherwise written from
  the repo's existing intel and labelled simulated. Scout's `seeded` source loads them into
  `source_docs` offline and online alike.
- **Rationale**: the Librarian and Gatekeeper need real passages to cite; the demo must not depend
  on venue Wi-Fi.
- **Alternatives**: extracting from the golden record (it is the Librarian's answer key, so the
  extraction would prove nothing).

## R9. Answer-key isolation and scoring

- **Decision**: the `scorer` service alone mounts `./lab/answer_key:ro`; it LISTENs for `run_finished`,
  reads the run's cases (exposure grades), compares grades with the key's per-device story for the CVE, and
  writes `scores`. `demo` waits for the score row and prints it. Golden record fields stay out of
  the Librarian's context.
- **Rationale**: principle VIII; done Dec 17 for images and DB, this closes the run-time path.

## R10. Log search and Splunk

- **Decision**: `LogSearch` interface with `PostgresBackend` (over `sim_logs`, always on) and
  `SplunkBackend` (REST search on 8089, `GZ_SPLUNK=on`). Splunk image pinned, `platform:
  linux/amd64`, profile `splunk`, logs loaded by HEC from a one-shot service. Acceptance variables
  come from `.env`, empty by default.
- **Rationale**: demo is complete without Splunk; Splunk on the M1 is untested (Rosetta).

## R11. Sigma to SPL (stretch for testing, core for text)

- **Decision**: build the Sigma rule deterministically from the card's indicators; convert with
  pySigma + the Splunk backend; evaluate the rule on recorded logs in Python (field contains /
  regex) when Splunk is off.
- **Rationale**: deterministic first; pySigma packages are pure Python (multi-arch).

## R12. Page

- **Decision**: FastAPI app (port 8501) serving one HTML file with vanilla JS; Server-Sent Events
  fed by Postgres LISTEN on `run_event`; device → proof drill-down by fetch.
- **Rationale**: no build tooling, live updates, two clicks to proof (SC-008).
- **Alternatives**: Streamlit (heavier, rerun model fights live streams).

## R13. promptfoo

- **Decision**: not used. Librarian accuracy vs golden record and the answer-key score are pytest
  checks and the scorer.
- **Rationale**: avoids a Node runtime for two checks. Reversible.

## R14. Typed judgments with TypeSafe Jev (decided 2026-12-17)

- **Decision**: the Gatekeeper's second stage and the Correlator's fallback ask TypeSafe Jev
  (`jev-1.16.0`, pinned, 24-month support) typed questions instead of asking a chat model for a
  verdict. Stage 2 follows TypeSafe's citation-check recipe: string match first (stage 1), then
  one Choice per claim (`supports` / `contradicts` / `says_nothing`). The Correlator asks one Noul
  per precondition; the grade comes from a truth table in code. Thresholds: Noul 0.7 / 0.3, Choice
  0.8; anything between or any API error is `pending`/`unknown`, never a "no".
- **Rationale**: calibrated probabilities give an honest "not sure" (constitution IV) and keep the
  decision in visible code (II); about 50× cheaper than a chat judge; answers are typed, so no JSON
  parsing or refusals in prose.
- **Alternatives**: DeepSeek V4 Pro as judge (kept as the `reasoner` role for stretch agents);
  Claude (dropped by Nimi for cost and provider choice).
- **Integration**: plain HTTPS `POST https://api.typesafe.ai/v1/systemone` with `requests` (no SDK
  dependency), through the same record/replay layer as LiteLLM calls. Question wording lives in
  `src/groundzero/questions.py`.
