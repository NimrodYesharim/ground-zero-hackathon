# Handoff, Dec 20 evening: what changed for tomorrow

Written for the other session (Duet). Pull `main` and `diagram-tools`.

## Nimi's decisions today

1. **The stream is one way.** The Scout writes into the database and nothing flows back to it. Triage (D1) moved to the Profiler. A card gap is published marked, never sent back to the Scout. Amendment A22, spec 017 FR-024.
2. **The headline is autonomous OSINT:** auto-scraping that keeps the intel database up to date, from the internet to intel with no human hand. Amendment A23, spec 018.
3. **The demo crawls a whitelist of sites** that the Scout digs into. One hop to unlisted hosts is a setting, off.
4. **Scraper settings are controllable:** publish window, workers, host delay, feeds, intervals, deep-look thresholds, caps, the model per role, mode. One file, `data/intel/scout_settings.json`, and a settings panel on the page. Changes go to the Scout's own endpoint, never through the database, and are logged.
5. **Two phases** explain the system: phase 1 scraping into the database, phase 2 correlation, hunt and Splunk. `docs/02-architecture.md` opens with them.

## What is where

| Item | Where |
|---|---|
| Spec | `specs/018-dynamic-intel/spec.md` (new), `specs/017-autonomy/spec.md` (one-way, revisits now P1) |
| Amendments | A7 superseded, A22, A23 in `specs/AMENDMENTS.md` |
| Tasks | T081 to T089 in `specs/001-ground-zero-demo/tasks.md`; T019, T032, T073 to T076 changed |
| Plan | `docs/05-build-plan.md`: "The headline: autonomous OSINT", S2.10 to S2.13, S4.9 to S4.11, S5.5, rehearsal 1, cut list, never-cut |
| Demo script | `docs/07-team-tasks.md`: minute 0:30 to 1:45 is live OSINT |
| Diagrams | new `two-phases`, `phase-1-osint`, `phase-2-exposure`; redrawn agents-deck, autonomy, run-order, steps 1, 4, 6, 12. Scripts on `diagram-tools`, new `tools/diagrams/phases.py` |

- **Card versions (A24):** `intel_cards` is versioned per CVE and insert-only. The database numbers each version, records its changed fields, skips an unchanged card, and announces each version; readers use `intel_cards_current`. Task T090, before T087.

## Open, for Nimi

- **Time:** the live work adds about 2 hours to a full day. Decided by Nimi on Dec 21 morning: nothing is cut before the start, and the cuts are made at gate 4 from the time left before the 7:15 PM freeze, Java4Shell and Splunk rule approval first (`docs/05-build-plan.md`, cut list).
- **Budget:** live model calls need `GZ_DAILY_BUDGET_USD` above 0, set by Nimi before rehearsal 1.
- **Data:** `data/intel/feeds.json` and `data/intel/scout_settings.json` do not exist yet (tasks T081, T088). The whitelist is the crawl policy's allow list; check at rehearsal that it covers the real CVEs of the window.
- **Fleet:** checked against live KEV (catalog 2026.12.18): of 50 entries in the last 14 days, 21 share a vendor or product with the fleet's 80 products, and Drupal Core (CVE-2026-154269) matches exactly. No fleet change needed.
- **Recorded example:** a named recorded live session, playable from the page online or offline at $0 (018 story 4, SC-010, T085). The first is recorded at gate 4.
- **Redrawn on Dec 20 evening:** full-flow and data-flow now show the two phases and the one-way stream (`tools/diagrams/flows.py` on `diagram-tools`). A tech stack diagram is new: `docs/diagrams/tech-stack.png`.
