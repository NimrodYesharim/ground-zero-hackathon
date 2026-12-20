# Start prompt for Claude Code, Mon Dec 21 at 10:00 AM

Paste this as the first message, in the root of `ground-zero-hackathon` on the Mac.

```
We are rebuilding Ground Zero today from zero, in this repo, on this Mac. Build ends at 8:45 PM.
The code is new. The database and data files are given. Never copy code from anywhere else.

Before writing anything, read in this order and then tell me in five lines what you will build first:
1. CLAUDE.md
2. docs/constitution.md
3. specs/README.md, then every spec under specs/
4. specs/AMENDMENTS.md
5. docs/05-build-plan.md and docs/08-prep-today.md

Then:
- Initialise Spec Kit here for Claude with shell scripts, keeping the existing files, and adopt
  docs/constitution.md as the constitution.
- The specs are final. Do not rewrite them. Where a spec and specs/AMENDMENTS.md differ, the
  amendment wins. Produce the plan and the task list from them, following the slice order and
  time boxes in docs/05-build-plan.md.
- Build slice by slice. After each slice run the health check and the demo command on this Mac,
  show their output, check the slice against its spec and the amendments, update STATUS.md,
  commit and push. Then stop and give me a five-line report before the next slice.
- Ask me only what docs/08-prep-today.md does not already decide, one question at a time, with
  your recommended default. If I do not answer in five minutes, take the default and log it.
- Never open the answer key folder. Never spend on a paid model run without my yes.
- Splunk is off. Seeded pages only. The planted claim is on in every run.
- The demo plays two exploits: PHP2Shell first, Java4Shell in slice 6 on the same code. Keep
  everything that belongs to one scenario in data. Only the demo command takes a scenario name.

The database file groundzero_seed.sql is at: <path on this Mac>. Load it once with psql into an
empty database whose user is gz.
The data files are at: <path>
The answer key folder is at: <path>. Mount it read-only into the scorer only.
```

Fill in the three paths before pasting.

Spec Kit on the Mac, as checked at its source on Dec 17: `uv tool install specify-cli`, then inside the repo `specify init --here --force --integration claude --script sh`. `--force` is needed because the folder is not empty.

## Start of each later slice

Open a new Claude Code session for each slice, so nothing depends on a long conversation:

```
Read CLAUDE.md and STATUS.md. Continue with the next slice in docs/05-build-plan.md.
Its gate is at <time>. Report in five lines when the gate passes or when you are 15 minutes late.
```
