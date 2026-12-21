# STATUS

Updated at the end of every slice. Read this first in a new session.

## Now

- **Slice 1 (platform skeleton): gate 1 passed** on the Mac, Mon Dec 21, except the lines that wait for
  Nimi's `.env` values (model keys and Splunk's settings).
- **Next:** slice 2, intel card (specs 003, 004, 017, 018). Tasks T017 to T024, T073, T074, T081, T082,
  T087, T088, T090 in `specs/001-ground-zero-demo/tasks.md`.

## Commands

```
docker compose up -d --build          # start everything
docker compose run --rm smoke         # health check, one line per check
docker compose run --rm demo php2shell
docker compose run --rm demo java4shell
docker compose run --rm test          # pytest on the test database groundzero_test
```

## What works (slice 1)

| Task | State | Check shown |
|---|---|---|
| T001 read docs | done | CLAUDE.md, constitution, specs README, amendments, build plan, prep, tasks, specs 001/002/010 + notes, tech stack. Specs 003-009, 011-018 are read at the start of their slices |
| T002 Spec Kit | done | `specify init --here --force --integration claude --script sh`; constitution copied to `.specify/memory/` |
| T003 data present | done | `shasum -a 256 db/groundzero_seed.sql` = `6dad8cb9…52ff`; key folder at `../ground-zero-key/lab/answer_key`, never opened; `.env` ignored by git |
| T004 Splunk image | done | `splunk/splunk:10.2@sha256:e41ac00d…0a0b`, 8.19 GB, on the Mac |
| T005 Splunk settings | **waiting for Nimi** | the four values are empty in `.env` |
| T006 Compose, pinned | done | every outside image `@sha256:`; `pip install --require-hashes` from `requirements.lock`; ports on 127.0.0.1 |
| T007 seed | done | restores once into `groundzero` and `groundzero_test`; second start prints "already restored, nothing loaded"; 345 CVEs, 127 devices, 843 logs, 244 links |
| T008 CyFleet | done | 127 devices; a POST gets 405 |
| T009 gz-tools | done | 9 read-only tools over MCP (SDK 2.4.0, `MCPServer`), role `gz_reader` with read-only transactions; a write on that role is refused |
| T010 model client | done | `src/groundzero/llm.py`; tests: replay costs $0 with same content, offline miss and refusal are pending, budget 0 blocks live calls (5 passed) |
| T011 health check | done | one line per check; answer key hidden across both databases' columns, data files, the image and mounts; names empty keys without printing values |
| T012 runs + demo skeleton | done | `demo php2shell` and `demo java4shell` exit 0, run rows carry the scenario; `grep -rniE "php2shell\|java4shell\|CVE-20" src/` finds nothing |
| T013 restart heals | done | after quitting and reopening Docker Desktop every service came back by itself (`restart: always`; `unless-stopped` did not survive Docker Desktop's quit) |
| T014/T015 Splunk service + line | done | starts with the stack, `platform: linux/amd64`, ports 8000/8089 on 127.0.0.1, HEC unpublished, app `groundzero` with indexes `gz_web`, `gz_runs`, `gz_detect`. With the settings empty the container waits and says why, and the health line names the empty settings |

Gate 1 output (Mac):

```
PASS  database seeded: 345 CVEs, 127 devices, 843 log lines, 244 links
PASS  test database separate: groundzero_test holds its own copy (127 devices)
PASS  answer key hidden: searched groundzero (45 tables), groundzero_test (45 tables), 22 data files, app image, mounts
PASS  fleet API read-only: 127 devices served; a write got 405
PASS  read-only tools: 9 tools, 127 devices through the tools, write on the tools' role refused
FAIL  model gateway or recordings: gateway up, but empty in .env: OPENROUTER_API_KEY, TYPESAFE_API_KEY; 0 recordings; daily budget $0.00
PASS  analyst page: page answers 200
PASS  scorer waiting: scorer is listening for finished runs
FAIL  splunk: settings empty in .env: SPLUNK_START_ARGS, SPLUNK_GENERAL_TERMS, SPLUNK_PASSWORD, SPLUNK_HEC_TOKEN
run 3  php2shell  mode=online  status=finished
run 4  java4shell  mode=online  status=finished
```

## Broken or waiting

- **Nimi:** put `OPENROUTER_API_KEY` and `TYPESAFE_API_KEY` into `.env`, and the four Splunk values after
  reading Splunk's terms. `LITELLM_MASTER_KEY` was generated locally (a random string between our own
  containers). Then `docker compose up -d` and the two FAIL lines should turn PASS (Splunk under emulation
  may take several minutes).
- Splunk has never started on this Mac yet, so the HEC token's index rights are unchecked (notes item 20).

## Decisions and defaults taken

- Docker Desktop set to 10 GB memory and Rosetta on (Nimi said "you do everything").
- `GZ_OFFLINE=0` by default: live by default, with the daily budget at $0 so answers come from recordings.
- Text models: `deepseek/deepseek-v4-flash` (parser) and `deepseek/deepseek-v4-pro` (reasoner, judge) on
  OpenRouter; judgments: TypeSafe `jev-1.16.0` called directly by `llm.py`.
- Pushing goes to `ground-zero-hackathon` (the repo of the day), not the old `ground-zero` repo the
  constitution names.

## Not built yet (by plan)

Everything from slice 2 on.
