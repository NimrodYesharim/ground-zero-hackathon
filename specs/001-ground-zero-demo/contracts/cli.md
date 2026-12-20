# Contract: one-command operations (Compose)

| Command | Behaviour | Exit code |
|---------|-----------|-----------|
| `docker compose up -d --build` | starts db → seed (one-shot) → cyfleet, litellm, tools, page, scorer; Splunk only with `COMPOSE_PROFILES=splunk`; live Scout only with `live` | — |
| `docker compose run --rm smoke` | one `PASS`/`FAIL` line per check: database seeded (≥345 CVEs, 127 devices), answer key hidden, CyFleet answers, gateway answers or recordings load (offline), tools server answers, page answers, Splunk search (only `GZ_SPLUNK=on`); last line `ALL PASS` or `N FAILED` | 0 only if all pass |
| `docker compose run --rm demo php2shell` | starts a run, streams agent messages to stdout, waits for the scorer, prints the score block and cost | 0 when the run finishes and is scored; 1 otherwise |
| `docker compose run --rm demo php2shell --plant-off` | same run without the planted claim (for checks only) | as above |

Score block (stdout):

```
run 7  php2shell  mode=offline  1m48s  cost=$0.00 (replayed 37/37 calls)
agreement 0.94  precision 1.00  recall 0.92  false-confirmed 0
gatekeeper: 1 planted claim rejected; hallucination rate librarian 0/41, correlator 1/22
```
(numbers illustrative)
