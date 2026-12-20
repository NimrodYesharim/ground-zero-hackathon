# Splunk: what the test build knows

Written Dec 20, 2026 from the test repo (`ground-zero`, commit `ba77620`). That build never started
Splunk: its two acceptance variables stayed empty, as they must until Nimi reads the terms. So almost
everything below was written and never run against a real Splunk. Each line says which:

- **[run]** it was executed and the result is stated.
- **[written]** code or configuration exists in the test build, never run against Splunk.
- **[not checked]** a belief or a known risk nobody has tested. Treat it as a question for slice 1.

No code from the test build is copied into this repo. These notes record facts and pitfalls only.

## Image

| | Fact | State |
|---|---|---|
| 1 | `splunk/splunk:10.2@sha256:e41ac00d00ca141e5bdc0fcae0f50da91a6a23c4cb495e97c38cafb942db0a0b` | [run] pulled on Windows, Dec 18 |
| 2 | The image index behind that digest lists **one platform only: `linux/amd64`**. There is no arm64 build. On the Mac it runs under emulation | [run] read with `docker buildx imagetools inspect`, Dec 20 |
| 3 | Size on disk after the pull: **8.19 GB**. Pull it on the Mac before the venue, not on venue Wi-Fi | [run] `docker images`, Windows, Dec 20 |
| 4 | The Compose service pins `platform: linux/amd64`. No other service has a platform line | [written] |
| 5 | Acceptance variables passed from `.env`: `SPLUNK_START_ARGS`, `SPLUNK_GENERAL_TERMS`. Both empty in `.env.example`; Nimi fills them after reading the terms | [written]. Never filled, never started |
| 6 | Admin password from `.env` as `SPLUNK_PASSWORD`. The image's provisioning wants a password of 8 or more characters | [written]. The length rule is [not checked] |
| 7 | With the acceptance variables empty, the container does not start | [not checked]. The test build's health check assumed it and said so (see 26) |

## Ports

| | Fact | State |
|---|---|---|
| 8 | `127.0.0.1:8000` web interface, `127.0.0.1:8089` management REST API, both published on the local machine only | [written] |
| 9 | `8088` HTTP Event Collector (HEC), not published: only containers on the Compose network reach it | [written] |
| 10 | All three use the container's self-signed certificate. Clients turn certificate checks off for the local container name only (`GZ_SPLUNK_VERIFY=0`) | [written] |

## Index, source type, fields

| | Fact | State |
|---|---|---|
| 11 | Index `gz_web`, created at start through the image's `SPLUNK_ADD: "index gz_web"` setting | [written] |
| 12 | Source type `gz:web` for every stored log line | [written] |
| 13 | Event `host` = the line's `device_id`; event time = the stored line's `ts` as epoch seconds | [written] |
| 14 | Event fields = the stored log columns: `log_id, device_id, ts, src_ip, method, path, status, user_agent, upload_filename`, plus two copies under the Sigma web field names `c-ip` (= `src_ip`) and `cs-user-agent` (= `user_agent`), because the converted search uses those names | [written] |
| 15 | 843 stored log lines in `sim_logs`, the same in the seeded database file | [run] counted after restore, Dec 20 |

## HEC load

| | Fact | State |
|---|---|---|
| 16 | A one-shot loader container, started after Splunk is healthy and the seed step has finished | [written] |
| 17 | It reads every stored line, asks Splunk which `log_id` values the index already holds (`stats count by log_id` over REST), and sends only the missing ones to `/services/collector/event` in one batch | [written] |
| 18 | It prints `nothing loaded` on a second run, or `N new lines` | [written]. Logic [run] in a unit test with a fake Splunk (skips ids already held) |
| 19 | HEC token from `.env` as `SPLUNK_HEC_TOKEN`; the image creates the HEC input from it | [written]. A random token was generated into the Windows `.env`; it does not travel |
| 20 | Whether the HEC token created that way may write to `gz_web`, or only to `main` | [not checked]. First thing to check in slice 1: load, then count lines in `gz_web` |

## Health check

| | Fact | State |
|---|---|---|
| 21 | Container health: `curl -ksf https://localhost:8089/services/server/health`, every 15 s, 40 retries (10 minutes) | [written] |
| 22 | Health check line, when Splunk is on: lines indexed = lines stored, and one indicator search returns the same `log_id` set from Splunk and from stored logs | [written] |
| 23 | That line named the test scenario's user agent in code. The rebuild must not: compare per-device line counts instead, and leave per-indicator equality to the Hunter's own cross-check | [written], and wrong for the rebuild (CLAUDE.md rule 8) |
| 24 | Searches go to `/services/search/v2/jobs/export` with `exec_mode=oneshot`, `output_mode=json`; results come back one JSON object per line | [written]. Parsing [run] in a unit test with a fake response |
| 25 | The REST search had no time range; the test build assumed "all time" | [not checked]. Set `earliest_time=0` explicitly (see 37) |
| 26 | If any of the acceptance variables or the password is empty, the health line fails and names the empty variables and the command to start Splunk | [run] in a unit test |

## How Splunk and stored-log searches match

| | Fact | State |
|---|---|---|
| 27 | One search interface, two backends, same row shape (the nine columns of 14). A switch picks the backend | [written]. Stored-log backend [run] in every test build run |
| 28 | Stored-log search: a line matches if its user agent contains any indicator (case-insensitive `ILIKE`), or its upload file name matches the regex (`~`), or its source address equals an indicator address. Optional device filter. Ordered by time then `log_id`, capped at 500 | [run] |
| 29 | Splunk search: `search index=gz_web sourcetype=gz:web` + optional `(device_id="…" OR …)` + the pySigma conversion of the indicator rule + `\| sort 0 _time log_id \| head 500 \| table <nine columns>` | [written]. Text generation [run] in a unit test |
| 30 | pySigma 2.5.0 with `pysigma-backend-splunk` 3.3.0 converts the rule to: `*` then `\| rex field=upload_filename "(?<upload_filenameMatch>^(?:…)$)"` then `\| eval …Condition=if(isnotnull(…),"true","false")` then `\| search "cs-user-agent"="*ua*" OR "c-ip"="a.b.c.d" OR …Condition="true"` | [run] converted; the text was stored as a draft rule |
| 31 | The leading `*` must be dropped before prefixing `search index=…`, or the search is malformed | [written] |
| 32 | Case: Splunk's `field="*x*"` match is case-insensitive, like `ILIKE`. `rex` (PCRE) and Postgres `~` (POSIX) are both case-sensitive | [not checked] against a real Splunk |
| 33 | Regex dialect: PCRE and Postgres differ on some syntax (lookarounds, named groups). The card's file name pattern uses only classes, counts and anchors, which mean the same in both | [not checked] |
| 34 | File name patterns are anchored `^(?:…)$` before both searches, so a pattern names the whole file name | [run] stored-log side |
| 35 | Better for the rebuild: a pySigma field mapping to the stored column names (`user_agent`, `src_ip`), so events need no copied Sigma-named fields (14) | [not checked] idea |
| 36 | Equality was never proven: no Splunk hit set was ever compared with a stored-log hit set | not run |

## Pitfalls, most of them on Apple silicon

| | Pitfall | State |
|---|---|---|
| 37 | Splunk's web interface defaults to a recent time range. The stored log lines are dated October 2026, so a dashboard on "last 24 hours" shows nothing. Every search and dashboard needs an all-time range | [not checked] |
| 38 | Emulation: Docker Desktop's "Use Rosetta for x86_64/amd64 emulation on Apple Silicon" must be on | [written] in the Dec 17 handoff; never tried on this Mac |
| 39 | First start provisions itself (Ansible inside the image) and is slow; under emulation more so. The test build's target was ready within 5 minutes, or Splunk stays off | [not checked] |
| 40 | Splunk's KV store runs a MongoDB that, in recent Splunk versions, needs CPU instructions (AVX) that emulation may not provide. If the KV store fails, search still works, but anything that uses it may not | [not checked]. Watch the startup log for KV store errors |
| 41 | Memory: give Docker at least 8 GB on a 16 GB Mac; Splunk alone wants several GB | [not checked]. The figure is a suggestion |
| 42 | No other service may wait for Splunk's health, or a slow or failed Splunk blocks the whole stack. Only Splunk's own one-shots wait for it | [written] for the loader. A rule for the rebuild |
| 43 | Splunk may try outside calls (update checks, usage data). With Wi-Fi off it must still start and search | [not checked]. Part of the offline rehearsal |
| 44 | The REST API and HEC take the admin password and token from `.env`. They must never appear in logs, run events or the page | [written] |

## What the test build never had

Dashboards, run results sent to Splunk, saved searches made from rules, enabling or disabling a saved
search on approval, and a detection test inside Splunk. Specs 015 and 016 describe them new.

The detection test outside Splunk did run: the PHP2Shell rule fired on 5 of 5 recorded attack lines and
on 0 of 8 clean lines (`data/detection/CVE-2026-109618.jsonl`, fields `label, why, user_agent, src_ip,
upload_filename`). No recorded detection set exists for Java4Shell (amendment T083).
