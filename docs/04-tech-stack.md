# Tech stack

Versions are the ones the test build ran on. Pin them exactly in the first commit, images by digest and Python packages by a hashed lock file.

## Build tools

| Tool | Use |
|---|---|
| Claude Code | Writes the code, on the Mac |
| GitHub Spec Kit | Spec, plan, tasks and audit commands inside Claude Code. The test repo used version 1.5.2 |
| Git and GitHub | The `ground-zero-hackathon` repo. Commit per task, push per slice |
| Docker Desktop for Mac | Runs everything. Nothing else is installed on the Mac for the demo path |
| uv | Python packaging and the hashed lock file |

## Runtime

| Layer | Choice | Version in the test build | Why |
|---|---|---|---|
| Language | Python | 3.12 | One language for every service |
| Database | Postgres | 16 | Tables, JSON columns, and built-in change notices that replace a message bus |
| Database driver | psycopg | 3.2 or newer | |
| Orchestration | LangGraph | 1.3 or newer, below 2 | One fixed graph per run, with state in the database |
| Read-only tools | Official MCP Python SDK | 2.3 or newer, below 3 | Agents reach data only through one tool server |
| Web services | FastAPI with uvicorn | 0.115 and 0.30 or newer | Mock CyFleet API, the analyst page and its live stream |
| Model gateway | LiteLLM proxy, its own container | 1.108.32 | One file maps role names to models |
| Text models | OpenRouter | DeepSeek V4 Flash as "parser", DeepSeek V4 Pro as "reasoner" and "judge" | Cheap extraction, stronger reasoning only where needed |
| Typed judgments | TypeSafe Jev | 1.16 | Yes or no and pick-one answers with a probability. Code makes the decision |
| Detection rules | pySigma with the Splunk backend | 2.5 and 3.3 | A vendor-neutral rule turned into SPL, then created in Splunk as a saved search |
| HTTP client | requests | 2.31 or newer | |
| Tests | pytest | 8 or newer | Offline by default, with their own database |
| Analyst page | Plain HTML, CSS and JavaScript | | No outside fonts, scripts or images, so it works offline |
| Live updates | Server-sent events fed by Postgres notices | | The page updates within a second |
| Status format | OpenVEX | | The exploitability status per device |
| Splunk | Splunk Enterprise in a container | 10.2, Intel only, emulated on the Mac | The hunt's search, one dashboard and the saved searches. Trial licence, terms accepted by Nimi |

## Services in the Compose stack

| Service | Port on 127.0.0.1 | Job |
|---|---|---|
| db | 5432 | Postgres 16 |
| seed | none, runs once | Restores the database and loads data |
| cyfleet | 8100 | Read-only fleet API: device list, detail, links |
| tools | 8200 | gz-tools, the read-only MCP tool server |
| litellm | 4000 | Model gateway |
| page | 8501 | Analyst page |
| scorer | none | Listens for finished runs, the only service that mounts the answer key |
| smoke | none, on demand | Health check |
| demo | none, on demand | Runs a scenario and prints the score |

## The seven read-only tools

Device list, device detail, source list for a CVE, exact passage of a source, intel card for a CVE, one proof row, and log search by indicators. An eighth, replaying a rule on recorded logs, belongs to the detection test stretch item.

## Settings

Every tunable is an environment variable with a safe default. The `.env` file holds the two model keys and the gateway key and is never committed. The main switches:

| Setting | Meaning |
|---|---|
| Offline switch | Seeded pages and recorded answers only, no outside calls |
| Autonomy switch | On. Off means beats are recorded and nothing starts by itself |
| Beat length | 30 seconds, 10 in the demo |
| Daily model budget | $0 until Nimi sets one, so answers come from recordings |
| Splunk switch | On. Without a healthy Splunk the run falls back to the stored logs |
| Planted claim | On in every run |
| Judgment thresholds | Yes at 0.7 or more, no at 0.3 or less, stage 2 needs 0.80 |
| Source precedence | Vendor, NVD, distro, KEV, write-up |

## Data that is carried over

| Data | Size | Notes |
|---|---|---|
| Database dump | | 345 CVEs with exploit events, 127 devices with their profiles, 244 links, 843 log lines |
| Fleet files | about 4.6 MB | Only if the seed is rebuilt from files instead of the dump |
| Seeded source pages | about 56 KB | Per scenario |
| Intel reference and crawl policy | under 1 MB | The reference is for tests only, never shown to a model |
| Detection log set | 8 KB | Labelled attack and clean lines for PHP2Shell |
| Recorded model answers | about 360 KB | Will not replay with new prompts. Kept as a reference for cost only |
| Answer key | | Only the scorer may read it |

## Cost

- A fresh PHP2Shell run cost about one cent or less in the test build. A replayed run costs $0.
- The whole test build spent under one cent on models.
- TypeSafe's input price doubles after Dec 31, 2026, which does not matter for tomorrow.
