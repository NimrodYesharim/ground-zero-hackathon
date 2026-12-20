# Start prompt for Claude Code, Mon Dec 21 at 10:00 AM

On the Mac, pull `ground-zero-hackathon`, open Claude Code in its root and paste this as the first message. Nothing has to be filled in: the database and the data come with the pull.

```
We are rebuilding Ground Zero today from zero, in this repo, on this Mac. Build ends at 8:45 PM.
The code is new. The database and data files are given. Never copy code from anywhere else.

First, check this Mac and tell me the result as one PASS or FAIL line each. Install nothing and
change no setting: if something is missing, tell me the exact command or setting and wait.
1. Docker Desktop is running: `docker run --rm hello-world` works.
2. Docker has 8 GB of memory or more, and Rosetta for Intel images is switched on.
3. `git pull` is clean, and db/groundzero_seed.sql and the data/ folders are present.
4. Spec Kit is installed: `specify version`.
5. A file .env exists, made from the example, with the two model keys and the gateway key set.
   Check only that each is non-empty. Never print a value.
6. Splunk's two acceptance settings, its password and its log-input token are set in .env.
   Check only that each is non-empty. If one is empty, tell me. They are mine to fill in after
   reading Splunk's terms. Never set them yourself.
7. The Splunk image named in specs/010-splunk/notes-from-test-build.md is already on this Mac.
   It is about 8 GB. If it is missing, tell me, then pull it in the background and go on.

Second, fetch the answer key folder to ../ground-zero-key, outside this repo, without opening
or listing any file in it:
  git clone --filter=blob:none --no-checkout https://github.com/NimrodYesharim/ground-zero ../ground-zero-key
  git -C ../ground-zero-key sparse-checkout set --no-cone '/lab/answer_key/'
  git -C ../ground-zero-key checkout main
That checks out the key folder and nothing else from the old repo. Its path for the scorer is
../ground-zero-key/lab/answer_key, mounted read-only into the scorer only. Never read it.

Then, before writing anything, read in this order and tell me in five lines what you will build first:
1. CLAUDE.md
2. docs/constitution.md
3. specs/README.md, then every spec under specs/
4. specs/AMENDMENTS.md
5. docs/05-build-plan.md and docs/08-prep-today.md
6. specs/001-ground-zero-demo/tasks.md, if it is there

Then:
- Initialise Spec Kit here for Claude with shell scripts, keeping the existing files, and adopt
  docs/constitution.md as the constitution.
- The specs are final. Do not rewrite them. Where a spec and specs/AMENDMENTS.md differ, the
  amendment wins. If specs/001-ground-zero-demo/tasks.md is there, use it as the task list.
  If not, produce the plan and the task list from the specs, following the slice order and
  time boxes in docs/05-build-plan.md.
- Build slice by slice. After each slice run the health check and the demo command on this Mac,
  show their output, check the slice against its spec and the amendments, update STATUS.md,
  commit and push. Then stop and give me a five-line report before the next slice.
- Ask me only what docs/08-prep-today.md does not already decide, one question at a time, with
  your recommended default. If I do not answer in five minutes, take the default and log it.
- Never open the answer key folder. Never spend on a paid model run without my yes.
- Seeded pages only. The planted claim is on in every run.
- The demo plays two exploits: PHP2Shell first, Java4Shell in slice 6 on the same code. Keep
  everything that belongs to one scenario in data. Only the demo command takes a scenario name.
- The system runs by itself (specs/017-autonomy/spec.md). Build the heartbeat, the queue and the
  decision log in slice 3, and each agent's decisions in its own slice. The demo command only
  publishes a feed entry and watches. The model budget is 0 unless I set one.
- Splunk is in the demo: started in slice 1, searched in slice 4, dashboard and rule creation in
  slice 7. A run never depends on it: without a healthy Splunk it uses the stored logs and says so.

The database file is db/groundzero_seed.sql. Load it once with psql into an empty database whose
user is gz. Copy the file into the database container first. Do not pipe it through a redirect.
```

Spec Kit on the Mac, as checked at its source on Dec 17: `uv tool install specify-cli`, then inside the repo `specify init --here --force --integration claude --script sh`. `--force` is needed because the folder is not empty.

Three things in that prompt are yours and nobody else's:

1. **Splunk's terms.** Read them, then put the two acceptance settings, a password of 8 characters or more and a token into `.env`. The names are in the example file the builder makes.
2. **The model keys** in `.env`.
3. **Docker's settings**, if the check asks for Rosetta or more memory.

One thing saves time if it happens before the venue: the Splunk image is about 8 GB, and the venue's Wi-Fi may be slow. On the Mac, at home:

```
docker pull --platform linux/amd64 splunk/splunk:10.2
```

Pulling the image accepts nothing. Splunk's terms are accepted only when it is started with the two settings filled in.

## Start of each later slice

Open a new Claude Code session for each slice, so nothing depends on a long conversation:

```
Read CLAUDE.md and STATUS.md. Continue with the next slice in docs/05-build-plan.md.
Its gate is at <time>. Report in five lines when the gate passes or when you are 15 minutes late.
```
