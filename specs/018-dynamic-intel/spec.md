# Feature Specification: Autonomous OSINT, from the internet to intel with no human hand

**Feature Branch**: `main` · **Created**: 2026-12-20 · **Status**: Draft (core)
**Parent**: [001 umbrella](../001-ground-zero-demo/spec.md) · **Slices**: 2 (live Scout, Librarian reads any page), 4 (live intel on the page), 5 (live and offline together), demo script
**Depends on**: 003 (Gatekeeper), 004 (intel card), 017 (autonomy, one-way stream)

Plan change, Dec 20 (Nimi): what the demo shows is autonomous OSINT. From the internet to intel
with no human hand: the system watches live public feeds, decides by itself what is worth
reading, finds the pages, reads any kind of page with AI, checks every fact against its quote,
builds the intel card and grades the fleet. Nobody pastes, picks or presses anything.

The main idea is continuous: auto-scraping that keeps the intel database up to date. The Scout
never stops. It takes new entries as the feeds publish them and goes back to what it already
knows, so a fixed version, a new mitigation or a new indicator published tomorrow reaches the card
and the grades without anyone asking. Seeded pages
and recordings stay only as the safety net. Amendment A23.

Why the seeded scenarios stay: PHP2Shell and Java4Shell are fictional CVEs with simulated pages,
so the live web knows nothing about them. They stay as the two scored scenarios, because only
they have an answer key. The live part runs on real CVEs, where no answer key exists, and is
measured by the Gatekeeper's verdicts instead.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Internet to intel with no human hand (Priority: P1)

The stack starts and nobody touches it. The Scout reads the live feeds on its own (CISA KEV,
recent NVD records, the advisory feeds listed in the data), decides which new vulnerabilities are
worth a deep look, finds their pages by following references, and stores what it kept. Each beat
sees the new entries and pages in the database. The Librarian reads every page with the model,
the Gatekeeper checks every fact against its quote, the Compactor builds the card, triage decides
whether the CVE concerns this fleet, and the devices are graded. The page shows real CVEs from
the last days turning into cards while the room watches.

**Why this priority**: this is the product. A SOC analyst does this by hand today, for every new
exploited CVE.

**Independent Test**: online, start from an empty intel store and touch nothing. Within 15 minutes
at least three real CVEs have a card, every field quotes a passage from a page fetched that
session, and the run log holds no human action.

**Acceptance Scenarios**:

1. **Given** a clean start online, **Then** the Scout takes the KEV entries of the last 14 days
   that it has not seen, so there is always real work to show, and newer entries as they appear.
2. **Given** a recent NVD record that is not in KEV, **Then** the rule decides first (exploited,
   or CVSS 9.0 or more, or EPSS 0.5 or more: deep look; otherwise store the record only), and Jev
   decides the rest (D11). The thresholds are in the crawl policy file, not in code.
3. **Given** a CVE whose product no device runs, **Then** its card is still built and stored,
   triage says "not relevant" with the reason, and nothing is graded. This is shown, not hidden.
4. **Given** a CVE whose product the fleet runs, **Then** the devices are graded as in spec 005,
   and the run shows no score (no answer key), with the Gatekeeper's supported and rejected counts
   in its place.

### User Story 1b - The database keeps itself up to date (Priority: P1)

The Scout keeps a revisit list in its own crawl log: every feed it reads and every page and record
it kept, each with when to look again. It fetches them again on that schedule. A page whose hash
changed is stored as a new source document (the old one stays). Downstream, the next beat sees a
new source document for a CVE that has a card: the Librarian reads it, the Gatekeeper checks it,
the Compactor updates the card (D4 for any disagreement), and only the devices whose grade rests on
a changed field are graded again (spec 017 story 4, scenario 2, now P1). Nothing downstream asks
the Scout for anything: the revisit is the Scout's own decision.

**Independent Test**: change a seeded page's text (for example add a fixed version), and within
one revisit the card shows the new field with its quote, the card's history shows the change and
its source, and only the devices that depend on it changed grade.

**Acceptance Scenarios**:

1. **Given** the schedule in the crawl policy (feeds every 15 minutes, records and pages of a CVE
   with a card every 6 hours, every 2 minutes in the demo), **Then** the Scout fetches them again
   and records each fetch, changed or not.
2. **Given** an unchanged page, **Then** nothing downstream happens.
3. **Given** a changed page, **Then** the card gains a new version, the old one is kept, and the
   page shows what changed, from which source, and when.
4. **Given** the page, **Then** a freshness strip shows how many CVEs, pages and cards the database
   holds, how many changed in the last hour, and the time of the last fetch and the last change.

### User Story 2 - The Scout finds the sources by itself (Priority: P1)

In the demo the Scout works inside a whitelist of sites and digs into them: it follows links
within a whitelisted site as well as references between them. For each CVE it chose, the Scout looks up its NVD, CVE.org, OSV and GitHub advisory records and
follows their reference links: vendor advisories, distro trackers, mailing lists, researchers'
articles. Rules first (deny list, allow list, caps), Jev for the rest (D2, D3 of spec 017).

**Independent Test**: online, for one real KEV CVE the Scout keeps at least three pages from at
least two kinds of source, none of which was named anywhere in the repo.

**Acceptance Scenarios**:

1. **Given** a reference on a host in the allow list, **Then** D3 decides whether to open it.
2. **Given** a link inside a whitelisted site, **Then** D3 decides whether to open it, within the
   depth and page caps.
3. **Given** a reference on a host not in the whitelist, **Then** it is not opened, and the host is
   recorded as a proposed addition for the analyst. Only when the setting `follow_official_refs`
   is on (off by default, and off in the demo) may an unlisted host be opened, one hop from an
   official record (NVD or CVE.org), when D3 says yes. A model never opens an unlisted host
   otherwise.
4. **Given** the caps (by default 12 pages and depth two per CVE, 2 MB per page, 20 seconds per
   fetch, 20 deep looks per hour, all settings), **Then** they hold and reaching one is recorded.

### User Story 2b - The analyst controls the scraper (Priority: P1)

Every knob of the scraper is a setting, none is in code. The defaults live in
`data/intel/scout_settings.json` and the crawl policy. A settings panel on the page shows them and
lets the analyst change them while the system runs. A change goes straight to the Scout's own
settings, never through the database (spec 017 FR-024), takes effect at the Scout's next cycle, and
is logged with who, when, the old and the new value.

| Setting | Default | What it controls |
|---|---|---|
| `publish_window_days` | 14 | How far back the Scout takes feed entries and records, by publish date |
| `workers` | 4 | Parallel fetches, never more than one at a time per host |
| `host_delay_seconds` | 1 | Wait between two requests to the same host |
| `feeds` | KEV, NVD on | Which feeds in `data/intel/feeds.json` are read |
| `feed_interval_minutes`, `revisit_hours` | 15, 6 (2 minutes in the demo) | How often feeds, records and kept pages are fetched again |
| `deep_look` thresholds | in KEV, CVSS 9.0, EPSS 0.5 | When a CVE gets a deep look by rule (D11) |
| `pages_per_cve`, `depth`, `deep_looks_per_hour`, `max_page_mb`, `fetch_timeout_seconds` | 12, 2, 20, 2, 20 | The caps |
| `follow_official_refs` | off | One hop to unlisted hosts from an official record |
| `models` | the roles in the gateway config | Which model each role uses: the Scout's and Librarian's judgments and the parser |
| `mode` | live when online | Live, or replay of recordings |

The whitelist itself is edited in the crawl policy file and shown read-only on the panel. The
model budget is not on the panel: only Nimi sets it, in `.env`.

**Acceptance Scenarios**:

1. **Given** the panel, **When** the analyst sets `publish_window_days` to 3, **Then** the next
   cycle takes only entries published in the last 3 days, and the log shows the change.
2. **Given** a value out of range (for example 0 workers, or a model not in the gateway config),
   **Then** the panel refuses it with the reason and nothing changes.
3. **Given** a restart, **Then** the last saved settings are used.

### User Story 3 - The Librarian reads any page with AI (Priority: P1)

Every kept page goes to the model as text, whatever its layout. The model fills the fixed card
schema (affected versions, fixed versions, preconditions, mitigations, indicators, exploitation
status) and quotes the passage for each fact. Exact rules on structured records (NVD
configurations, KEV fields) run too, and their facts are claims like the model's. When a rule
fact and a model fact disagree, the Compactor's D4 decides.

**Independent Test**: give the Librarian a page layout it has never seen (an article in prose).
Every field it proposes quotes that page, and a planted wrong quote is rejected and logged as a
hallucination with its prompt.

**Acceptance Scenarios**:

1. **Given** a page in any layout, **Then** each proposed fact cites a quote found verbatim (after
   whitespace is normalised) in the stored page text, or stage 1 of the Gatekeeper rejects it.
2. **Given** a precondition of a kind the rules do not know, **Then** it stays on the card with its
   quote, the Profiler's D6 decides which device fact answers it, and the Correlator decides it with
   a Jev judgment that cites that fact. With no device fact, the device grades unknown with a
   collection request.
3. **Given** page text that reads like an instruction to the model, **Then** it is data. The
   prompt says so, and a test page with such text changes nothing.

### User Story 4 - Live by default, offline as the safety net (Priority: P1)

**Acceptance Scenarios**:

1. **Given** the Mac is online and the model service answers, **Then** live feeds, live pages and
   live model calls are used, and every fetch and call is recorded.
2. **Given** Wi-Fi is off or the model service fails, **Then** the two scored scenarios run from
   seeded pages and recordings (constitution VII), and the live part replays the rehearsal's
   recorded live session, with "replay" on the page.
3. **Given** the presenter chooses a recorded example (setting `mode: replay`, with the session's
   name), **Then** the page plays that recorded live session from its start, at its real pace or
   faster, every fetch, fact, verdict and card as it happened, with "recorded example" and the
   recording's date on the run bar. It works online and offline, costs $0, and is a way to present,
   not only a fallback.
4. **Given** a recording is made, **Then** it is saved as a named session with the CVEs it covers,
   and the first one is made as soon as the live loop works (gate 4), so a presentable example
   exists hours before the rehearsals.
5. **Given** the daily model budget is spent or 0, **Then** live model calls stop, pages are still
   fetched and stored, and the page says the Librarian is waiting for budget.

### User Story 5 - A judge names a page (Priority: P3, extra)

The analyst may paste an address into the page. It goes straight to the Scout's own intake, never
through the database, and is handled like a reference found by the Scout, except that its host
need not be listed. Built only if a gate passes early. It is not the headline: the headline has no
human hand.

### Edge Cases

- A page that is mostly code (a PoC): only the prose is kept; code blocks are dropped before
  storage, and no code is ever run or saved (constitution V).
- A page in another language: the model reads it; quotes stay in the original language.
- The same page fetched twice: one source document by hash. A changed page makes a new one and
  the old one stays.
- A feed is down: that feed is marked failed on the health check and the others go on.
- A host refuses (HTTP 403 or 429): that host is left alone for the hour.
- Nothing new in the feeds during the demo: the 14-day backfill of scenario 1.1 means there is
  always real work, and the page shows the time of the last new entry.

## Decisions added to spec 017

| # | Agent | Decision | Rule that runs first | Model, only when the rule cannot decide | What follows |
|---|---|---|---|---|---|
| D11 | Scout | Is this new CVE record worth a deep look? | In KEV, or CVSS, EPSS or a vendor rating at or above the crawl policy's thresholds: yes. Rejected or reserved record: no | Jev yes or no on the record's description: is it a remotely reachable flaw in widely deployed software | Deep look: find and read its pages. Otherwise: store the record only |
| D12 | Scout | Which CVE is this page about, when it names none or several? | The page names exactly one CVE id: that one | Jev pick among the CVE ids the page names, or among records fetched for the product it names | The page is filed under that CVE. The pick is a claim that must quote the page |

The Scout still reads no fleet, card, case or grade (spec 017 FR-024): D11 judges the record on
its own merits, never on whether the fleet runs the product. Fleet relevance is triage (D1),
downstream.

## Requirements *(mandatory)*

### Sources

- **FR-001**: The Scout MUST read, on its own schedule and outside the database: online, CISA KEV,
  recent NVD records and the advisory feeds listed in `data/intel/feeds.json`; offline, the seeded
  feed. Nothing downstream calls or queues it (spec 017 FR-024).
- **FR-002**: For each CVE with a deep look the Scout MUST look up its NVD, CVE.org, OSV and GitHub
  advisory records and treat their reference links as candidates. No web search engine is used.
- **FR-003**: Fetching MUST apply, in this order: scheme http or https only; no private, local or
  link-local address after name resolution; the deny list; the whitelist (the crawl policy's allow
  list), or one hop from an official record only when `follow_official_refs` is on; the caps. A
  model never widens what may be fetched.
- **FR-004**: Every stored page MUST carry its address, fetch time, hash, kind of source, and
  "live" or "simulated". HTML is turned into text before storage; scripts, styles and code blocks
  are dropped.
- **FR-017**: Every scraper knob in the table of story 2b MUST be a setting with its default in
  `data/intel/scout_settings.json`, validated on load and on change, changeable from the page's
  settings panel through the Scout's own settings endpoint (never through the database), applied at
  the next cycle, kept across restarts, and logged with who, when, old and new value. No knob is in
  code.
- **FR-015**: The Scout MUST keep its revisit list in its own crawl log and fetch every feed, kept
  record and kept page again on the schedule in the crawl policy. A changed hash makes a new source
  document; the card is versioned, never overwritten, and each version names the source documents
  behind it.
- **FR-016**: The page MUST show a freshness strip: counts of CVEs, pages and cards, changes in the
  last hour, last fetch and last change.
- **FR-005**: `data/intel/crawl_policy.json` and `data/intel/feeds.json` MUST be the only lists of
  hosts, feeds and thresholds. Adding a source is a line of data, never code.

### Reading

- **FR-006**: The Librarian MUST send every kept page to the parser role with the fixed card
  schema and accept only facts that each carry a quote. Structured-record rules produce claims in
  the same form.
- **FR-007**: Stage 1 of the Gatekeeper MUST reject a fact whose quote is not in the stored page
  text, as a hallucination row with agent, model, reason and prompt (spec 003).
- **FR-008**: A precondition kind the rules do not know MUST be kept with its quote and resolved
  through D6 and a Correlator Jev judgment, never dropped and never guessed.
- **FR-009**: Nothing in code names a CVE, a product, a vendor's host or a page layout (A14).

### On the page

- **FR-010**: The page MUST show a live intel view: each CVE the Scout took, why (D11), the pages it
  kept and turned down, each fact with its quote and verdict, the card, the triage answer and, when
  relevant, the grades. It fills live from the event stream.
- **FR-011**: A live run MUST show "live" on the run bar, its cost so far, and the Gatekeeper's
  supported and rejected counts in place of a score.

### Limits and safety

- **FR-012**: Live model calls MUST stay within `GZ_DAILY_BUDGET_USD` (spec 017 FR-017). Only Nimi
  sets it.
- **FR-013**: Fetches MUST use a generic user agent, wait at least one second between requests to
  the same host, and stop on a host for the hour after a 403 or 429.
- **FR-014**: Every live fetch and live model call MUST be recorded, so a rehearsal's live session
  can be replayed offline.

### Key Entities

- **Deep look**: one CVE the Scout chose, with the reason (D11), held in its crawl log.
- **Proposed host**: an unlisted host reached one hop from an official record, for the analyst.
- **Source document** (existing): gains "live" or "simulated" and the kind of source.

## Success Criteria *(mandatory)*

- **SC-001**: Online, from an empty intel store and with no human action, at least three real CVEs
  have a card within 15 minutes, every field quoting a page fetched that session.
- **SC-008**: A changed source page reaches the card within one revisit, the old card version is
  kept, and only the devices that depend on the changed field change grade.
- **SC-002**: For one real KEV CVE the Scout keeps at least three pages from at least two kinds of
  source that were nowhere in the repo.
- **SC-003**: On an article in prose the Librarian has never seen, every accepted field quotes the
  page, and a planted wrong quote is rejected.
- **SC-004**: Accepted live facts: 95% or more pass the Gatekeeper on a spot check of 20 by a person
  at rehearsal.
- **SC-005**: The two scored scenarios still reach 90% agreement or more with 0 wrongly confirmed,
  online and offline.
- **SC-006**: With Wi-Fi off, the live part replays the rehearsal's session and says "replay".
- **SC-010**: A named recorded example plays end to end from the page, online or offline, at $0,
  labelled as recorded with its date.
- **SC-009**: A setting changed on the panel takes effect at the Scout's next cycle and is logged;
  an out-of-range value is refused.
- **SC-007**: A private address, a denied host and a non-http address are never fetched.

## Assumptions

- The test build had live fetchers for KEV, EPSS, NVD and the CVE list and an HTML-to-text step.
  They are a reference, not reused code (A3).
- Real KEV CVEs from the last 14 days may touch no product in the mock fleet. Then the demo shows
  real cards and correct "not relevant" answers, and grading is shown on the scored scenarios.
  Whether to add mock devices that run a real recent product is a data question for Nimi.
- Live model calls need a budget above 0. Nimi sets it before rehearsal 1.
- The demo whitelist is the crawl policy's allow list as it stands, checked at rehearsal to cover
  the real CVEs of the publish window. Adding a site is a line of data.
- Cut order if the day runs short: User Story 5, then editing settings on the panel (the file
  stays the control, the panel shows it read-only), then OSV and GitHub advisory lookups, then the
  advisory feeds (KEV and NVD stay), then other languages. Never cut: the no-human loop, the
  revisits that keep the database up to date, the AI-first Librarian, the quote check, the fetch safety rules of FR-003, the offline replay, the recorded example.
