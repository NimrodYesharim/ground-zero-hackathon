# Ground Zero specs: feature map

`001-ground-zero-demo` is the umbrella: the whole-demo spec, the shared architecture
([plan](001-ground-zero-demo/plan.md)), [data model](001-ground-zero-demo/data-model.md),
[contracts](001-ground-zero-demo/contracts/) and [quickstart](001-ground-zero-demo/quickstart.md).
Each feature below has its own spec and, when its slice starts, its own plan and tasks.
Numbers follow build order.

## Goal

For a new exploited CVE, say which of 127 devices are really exposed, with proof for every
claim; hunt for signs of exploitation; catch made-up claims; score the result against a hidden
answer key. Demo: Mon 2026-12-21, 5–10 min, Apple silicon Mac, PHP2Shell.

## Architecture in one picture

```
 seeded / live sources ─► Scout ─► source_docs ─► Librarian (model) ─► claims ─► Gatekeeper ─► intel card
                                                                                     ▲   │
 mock CyFleet API ◄─ gz-tools (MCP, read-only) ─► Profiler ─► proofs ──────────────┘   ▼
                                     ▲            Correlator (rules → model) ─► claims ─► Gatekeeper ─► cases
                                     │            Hunter ─► LogSearch (Postgres | Splunk) ─► hunt hits
 LiteLLM gateway (roles) ◄─ llm.py (record/replay, cost log)          Orchestrator (LangGraph) ties the nodes
 Postgres: everything above + run_events ─NOTIFY─► page (SSE)          scorer (only reader of lab/answer_key) ─► scores
```

## Features and time frame

Work sessions: Thu 12-17 evening · Fri 12-18 10:30–13:30 · Sun 12-20 10:30–13:30 (build ends).
Mon 12-21: checks and presentation only. A slice is done when its check passes on the Mac.

| # | Feature | Priority | Slice / window | Depends on |
|---|---------|----------|----------------|------------|
| 002 | [Platform skeleton](002-platform-skeleton/spec.md) | P1 core | 1 · Thu eve | — |
| 003 | [Evidence ledger and Gatekeeper](003-evidence-gatekeeper/spec.md) | P1 core | 1 (stage 1) · 2 (stage 2, planted) | 002 |
| 004 | [Intel card](004-intel-card/spec.md) | P1 core | 1 · Thu eve → Fri 11:30 | 002, 003 |
| 005 | [Exposure correlation](005-exposure-correlation/spec.md) | P1 core | 2 · Fri | 003, 004 |
| 006 | [Scoring](006-scoring/spec.md) | P1 core | 2 · Fri | 005 |
| 007 | [Demo run and offline mode](007-demo-run/spec.md) | P1 core | 2 · Fri (run) · 3 · Sun (offline complete) | 004–006 |
| 008 | [Hunter](008-hunter/spec.md) | P2 core | 3 · Sun | 004, 005 |
| 009 | [Analyst page](009-analyst-page/spec.md) | P1 core | 3 · Sun | 003–008 |
| 010 | [Splunk integration](010-splunk/spec.md) | P3 optional | 3 · Sun, only if Mac test passes | 008 |
| 011 | [Devil's Advocate](011-devils-advocate/spec.md) | P3 stretch | after core on Mac | 005 |
| 012 | [Detection engineering](012-detection-engineering/spec.md) | P3 stretch | after core | 008 |
| 013 | [Narrator and approval](013-narrator-approval/spec.md) | P3 stretch | after core | 005, 009 |
| 014 | [Java4Shell scenario](014-java4shell/spec.md) | P3 stretch | after core | 004–007 |

Cuts, in order, each Nimi's call: 013 → 010 dashboards → live crawling (004 seeded only) →
011 limited to three traps → MCP replaced by read-only functions (bends principle III).
