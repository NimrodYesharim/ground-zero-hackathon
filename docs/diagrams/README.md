# Diagrams

All 30 diagrams use the style of the full-flow diagram: the same boxes, lanes, icons, colours and font. Each has a PNG to look at and a draw.io file to edit.

| Diagram | Shows | Used in |
|---|---|---|
| `full-flow` | The whole system on one page | `docs/02-architecture.md` |
| `data-flow` | Which tables each step reads and writes | `docs/02-architecture.md` |
| `run-order` | The ten steps of one run, in order, from the feed entry to the score | `docs/02-architecture.md` |
| `claim-lifecycle` | How the Gatekeeper decides one claim | `docs/02-architecture.md` |
| `trust-design` | Who may read and who may write | `docs/02-architecture.md` |
| `demo-scenarios` | The two exploits of the demo, PHP2Shell and Java4Shell, and what decides exposure in each | `README.md`, `docs/02-architecture.md` |
| `agents-deck` | One slide with a card per agent: name, model type, what it decides, its model and its tools | `docs/02-architecture.md`, the presentation |
| `autonomy` | How it runs by itself: what each heartbeat watches, what is decided and what follows | `docs/02-architecture.md`, the presentation |
| `splunk` | Splunk in the demo: the hunt, the dashboard, the rule and the fallback | `README.md`, `docs/02-architecture.md` |
| `what-we-bring` | What comes to the hackathon and what is built there | `README.md` |
| `time-plan` | Mon Dec 21 from 10:00 AM to 8:45 PM, slices and gates | `docs/06-time-plan.md` |
| `team-tasks` | Three roles and their tasks by time | `docs/07-team-tasks.md` |
| `step-00` to `step-17` | One per step: what it reads, its parts, what it writes, model use, done when | `docs/03-steps.md` |
