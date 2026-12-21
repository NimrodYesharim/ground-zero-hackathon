# Prep for Sunday Dec 20

Four things to finish today, in this order. The first needs the Windows machine while the stack is still up.

## 1. Export the database from the Windows machine

**Done on Dec 20, 10:54 AM.** The Ground-Zero-General session made the file and tested it:

- **File:** `groundzero_seed.sql`, plain SQL, about 7.7 MB, in the `ground-zero-seed` folder beside the old repo on the Windows D: drive. It is outside any repo, so it cannot land in git.
- **Holds:** 345 CVEs, 127 devices with their profile tables, 244 links, 843 log lines, the views and triggers, and a header that creates the read-only role. Every table a run fills is empty.
- **Tested by that session:** restored into a scratch database and into a brand-new Postgres 16 container, same counts both times. It did not run the app or the tests against the restored database.
- **To restore tomorrow:** the database must be empty and its user must be called `gz`. Copy the file into the database container and load it with `psql`. Do not pipe it through a shell redirect.
- **Moved for you on Dec 20:** the file is in this repo as `db/groundzero_seed.sql`, pushed by the Ground-Zero-General session, byte for byte the same as the original, after it found no answer-key field and no secret in it. The data folders are in `data/`. The answer key is not in this repo: the start prompt fetches its folder from the old private repo to a place outside this one, without opening it. A pull on the Mac brings the rest.

One thing that session flagged: the intel reference file is not used by tests only. The old demo also read it to print "card versus reference" and as a Scout source. See decision 12 below.

The steps that were sent, for the record:

Tomorrow's build starts from the database, so it has to leave Windows as one file. Paste this into the Ground-Zero-General Claude Code session on Windows:

```
Prepare the database for tomorrow's rebuild in a new repo. Do not change any code.
1. Make a clean copy of the database as it is right after seeding: schema, roles, views, triggers,
   the 345 CVEs with exploit events, the 127 devices with all their profile tables, the links and
   the 843 log lines. Leave out everything a run creates: runs, run events, claims, proofs, cases,
   intel cards, hunt hits, model calls, hallucinations, scores, rules, reports, decisions.
2. Write it to one dump file with pg_dump inside the db container, then copy the file out of the
   container. Do not pipe the dump through PowerShell, which can corrupt it.
3. Prove the file works: restore it into a new scratch database and show the row counts for CVEs,
   devices, links and log lines. Then drop the scratch database.
4. Tell me the file's name, size and the exact restore command for a fresh Postgres 16 container.
5. List the data files tomorrow's build needs besides the dump: seeded source pages, the detection
   log set, the crawl policy, the intel reference used only by tests. Do not open the answer key.
```

Then bring three things to the Mac: the dump file, the data files it lists, and the answer key folder. Copy the answer key yourself, as a folder, without opening it in any tool the builder can see.

If you prefer to do it by hand, these are the usual commands. I have not run them against your stack, so let the builder check them:

```
docker compose exec -T db pg_dump -U gz -d groundzero -Fc -f /tmp/groundzero.dump
docker compose cp db:/tmp/groundzero.dump ./groundzero.dump
```

A dump made this way holds the run tables too. That is fine if the first task tomorrow empties them.

## 2. Check the Mac

The start prompt now runs this check by itself as its first step on Monday, so nothing here has to be done today. Doing it today only moves a surprise from 10:00 AM on Monday to today. The Mac has not run this stack yet, and it has never run Splunk. The one step that is better done at home than at the venue is pulling the Splunk image, about 8 GB: the command is in `docs/09-start-prompt.md`.

1. Docker Desktop for Mac starts and `docker run --rm hello-world` works.
2. Run the old stack once with the Mac run list from this morning. It proves Docker, the Apple silicon images and the first-build time on your Mac. The code is not reused tomorrow, the experience is.
3. Claude Code is installed and signed in on the Mac. Spec Kit is installed (`uv tool install specify-cli`, then `specify version`).
4. Your Claude usage has room for a full day of building. If it resets at a known time, note it in the time plan.
5. The two model keys are at hand for the `.env` file. Not in a chat, not in the repo.

## 3. Settle the open decisions

Each has a default. If you change nothing, the builder uses the default tomorrow.

| # | Decision | Default | Why |
|---|---|---|---|
| 1 | Splunk | In the demo, with a dashboard and rule creation | Your decision today, after first saying off. Without a healthy Splunk the run uses the stored logs. Its terms are yours to accept |
| 2 | How agents read data | Only through the read-only tools, from the first task | In the test build they read the database directly, which bent your own rule |
| 3 | Gatekeeper stage 2 | The typed Jev judgment is the check; no separate quote step | Jev returns a choice, not a quote. The spec line that asks for a quote is amended |
| 4 | CVEs that have no intel card | Rules only | $0, every device still gets a grade, and both demo scenarios have full cards |
| 5 | Scans that start themselves on new intel or a new device | Core, as spec 017 | Your decision today: the whole process runs by itself, and each agent makes real decisions. The heartbeat and the main decisions are on the never-cut list |
| 6 | Default text size on the page | 18px, with a compact switch | It is shown on a projector |
| 7 | Opening view of the page | The device queue | It is the view that looks like a real product. The spec is amended |
| 8 | Switch that turns the planted claim off | Kept for checks only, on in every demo run | Spec 003 asks for a switch, the umbrella spec asks for the claim in every run |
| 9 | Report view | Tied to its own run | The old one showed the newest rule whatever the run |
| 10 | Live crawling on stage | Off. Seeded pages only | Three public sources were blocked on the test network |
| 11 | Model budget for the day, and the system's own daily budget | **Nimi, Dec 21: $2, then raised to $15 a day on OpenRouter at 16:05 for the constant live flow** (`GZ_DAILY_BUDGET_USD=15`). A local model or Groq's free API is allowed too | The whole test build spent under one cent. A written budget lets the builder record without waiting for you |
| 12 | The intel reference file | Used only to measure the card after it is built, never as a source and never shown to a model | Spec 004 says the reference is the Librarian's evaluation, so feeding it in as a source would make the score meaningless |
| 13 | Exploits in the demo | Two: PHP2Shell, then Java4Shell in slice 6 on the same code | Your decision today. Both have seeded pages, fleet facts and answer-key entries already. A third would need all three made new on the Windows machine today |

## 4. Confirm with the organizers

1. Whether "the DB" covers data files beside the database itself: seeded source pages, the detection log set, the answer key.
2. Whether specs, diagrams and a rules file for the coding assistant may be in the repo at 10:00 AM.
3. When and where the presentation is, and how long.
4. Whether the venue network reaches outside model services.

## 5. Put this package in the repo

Done on Dec 20. The package, the database file and the data folders are in the private `ground-zero-hackathon` repo. Only the answer key stays out of it.
