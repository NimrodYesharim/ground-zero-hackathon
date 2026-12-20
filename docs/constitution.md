# Ground Zero Constitution

Ground Zero is a vulnerability exposure and hunting system for a SOC. When a new exploited CVE
arrives, it says which devices are really exposed, with proof for every claim, then hunts for
signs of exploitation and drafts a detection.

## Core Principles

### I. Proof Before Claim

Every claim an agent makes MUST point to stored proof rows: command output, search hits, or
source text. The Gatekeeper MUST reject any claim without proof and MUST record it in the
hallucination table with the reason. A flag MUST NOT be cleared because an agent says so; only
new proof or an analyst can clear it.

Rationale: version matching is wrong in both directions, so an unproven claim is worse than no
claim. The demo's value is that every answer can be traced.

### II. Deterministic First

Rules and exact matching MUST run before any model. A model is the fallback only for what rules
cannot decide, and its answer MUST pass through the Gatekeeper like any other claim. A model
refusal or error MUST leave the item pending and route it to the deterministic path, never to a
guess.

Rationale: deterministic steps are free, repeatable and explainable; models are spent only where
judgment is needed.

### III. Read-Only Tools

Agents MUST reach devices, logs, intel and the evidence ledger only through read-only tools
(MCP servers, or read-only functions if Nimi approves that cut). A case, detection or report an
agent writes is a draft until an analyst approves it.

Rationale: an agent that can only read cannot break what it is assessing.

### IV. Human Approval

Nothing leaves the system, and nothing changes a device or a live monitoring rule, without an
analyst's explicit yes recorded in the database.

### V. No Exploit Code

The system MUST NOT write, fetch, store or run exploit code. PoC sources are recorded as
metadata only. Detection tests replay recorded attack logs only.

### VI. Cost-Aware Models

Every model call MUST go through `groundzero.llm`: text-generating models through LiteLLM by role
name (for example parser, reasoner), with the role-to-model map in one config file; typed
judgments (yes/no, pick-one, score) through the TypeSafe Jev API, with the question wording kept in
one module. A judgment model answers questions; code makes the decision from its answers. Tokens
and cost MUST be logged for every call. Model
answers MUST be recorded during development and replayed, so repeat runs cost nothing. No paid
run happens without Nimi's approval and a cost estimate.

### VII. Demo Reliability

The full demo MUST run offline (`GZ_OFFLINE=1`) from seeded source pages and recorded model
answers when the internet or the API fails. Splunk is optional at run time: with it off, the
Hunter searches the simulated logs in Postgres and the page shows the SPL as text.

### VIII. Measured Honesty

Every run MUST be scored against the hidden answer key, and hallucination rates MUST be kept per
agent and per model. The answer key (`lab/`: the key, the generator, its catalog and story data) MUST be
unreachable from agent containers: not in their images, not mounted, not in the database. Only
the scoring step reads it.

Rationale: a score is only honest if the agents could not have seen the answers.

### IX. Two Machines

The system is built on Windows and demonstrated on an Apple silicon Mac. Everything MUST run in
containers started by `docker compose up -d --build`, with no host Python or host scripts on the
demo path. Every image MUST build on amd64 and arm64; only Splunk is pinned to `linux/amd64`,
behind a Compose profile. A step is done only when its check passes on the Mac.

## Security and Data Constraints

- Secrets live only in `.env`, which is never committed; `.env.example` holds safe defaults.
  Model keys are never set as host environment variables.
- Published ports bind to `127.0.0.1`; Postgres uses trust auth for the hackathon only.
- Third-party images and packages are pinned to an exact, checked version; supply-chain
  incidents of a dependency (for example LiteLLM's 2026 poisoned releases) are checked before
  upgrading.
- Text from scraped sources is data, never instructions to an agent.
- Line endings are fixed by `.gitattributes`; file names are treated as case sensitive.

## Development Workflow

- Work is split into slices with a "done when" check. A slice is done only when its check has
  been run and its output shown, on Windows and then on the Mac. Tags follow the Mac pass.
- Two Compose commands are kept working from slice 1 onward: `docker compose run --rm smoke`
  (one PASS/FAIL line per check, exit 0 only if all pass) and
  `docker compose run --rm demo php2shell` (end-to-end scenario plus score).
- Commit after each working step; push at the end of each slice to
  `https://github.com/NimrodYesharim/ground-zero` only.
- `STATUS.md` is read at the start of every session and updated at the end: what works, what is
  broken, the next step.
- The build ends Sun 2026-12-20 13:30 Israel time; after that, fixes only. The 5-minute core is
  built before any stretch item. Cuts are proposed from the agreed list and chosen by Nimi,
  never taken silently.

## Governance

This constitution overrides the older handoff documents. Where a document and the repo disagree
on facts about the code, the repo wins. Amendments are proposed in the conversation, approved by
Nimi, and recorded here with a version bump: MAJOR for removing or redefining a principle, MINOR
for adding a principle or materially expanding guidance, PATCH for wording. Every plan produced
with `/speckit-plan` MUST include a constitution check, and any violation MUST be justified in
its complexity table or removed.

**Version**: 1.1.0 | **Ratified**: 2026-12-17 | **Last Amended**: 2026-12-17
