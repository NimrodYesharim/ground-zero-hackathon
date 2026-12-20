# Data brought to the hackathon

Copied from the test repo on Dec 20, 2026, with three additions made the same day for spec 017: each scenario's manifest now holds the links between its pages and its feed entry, each scenario has three more pages that carry nothing for the intel card, and `intel/scout_reference.json` is new. No answer-key field is in any of these files.

| Path | What it is | Who may read it |
|---|---|---|
| `sources/php2shell/` | Seeded source pages for PHP2Shell, with a manifest | The Scout |
| `sources/java4shell/` | Seeded source pages for Java4Shell, with a manifest | The Scout |
| `detection/` | Recorded attack and clean log lines for the detection test. PHP2Shell only | The detection test |
| `intel/crawl_policy.json` | Which sources may be fetched and how often | The Scout |
| `sources/*/release_notes.txt`, `other_cve.txt`, `weekly_digest.txt` | Pages a careful collector turns down. Their names do not say so on purpose | The Scout |
| `intel/scout_reference.json` | Which pages should be kept, turned down or never fetched | Only the test that scores the Scout's decisions. Never a source, never in a prompt |
| `intel/golden_record.json` | The intel reference | Only the evaluation that compares a finished card with it. Never a source, never in a prompt |

The database is `db/groundzero_seed.sql`. The answer key is not in this repo.
