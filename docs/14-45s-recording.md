# The 45-second recording

Nimi asked on Dec 21 at 17:25 for a 45-second plan that shows the best features. It replaces the 40-second
storyboard in `docs/12-30s-recording.md`. Everything is still in Splunk, in one take, with no voice-over. Each
caption has at most 8 words.

## Before you press record (2 minutes)

1. Splunk is healthy, and `gz_command` is open, full screen, in the dark theme. Leave it on screen for 1 minute
   so every panel has loaded.
2. The stack has been running online for at least 10 minutes, so the "Scout now" line and "New intel" are
   live.
3. Have a terminal ready, off screen, with `docker compose run --rm demo php2shell`. Start it at 0:06. The demo
   command only publishes a feed entry. The heartbeat starts the run on its own.
4. Close notifications, and set the screen recorder to 60 fps on the Splunk window only.

## Storyboard

| Time | On screen (gz_command) | Caption |
|---|---|---|
| 0:00–0:06 | Wide shot. The **Scout now** line says what it reads ("reading page 2 for CVE-…: nvd.nist.gov"), the Scout box pulses, and real CVEs arrive in **New intel** with "card created / updated". | Agents read the live web, nonstop |
| 0:06–0:12 | Start the PHP2Shell demo (off screen). PHP2Shell pops into New intel, and the **agent pipeline** arrows light up: Scout → Librarian → Profiler → Correlator → Hunter. | A new exploit. Nobody pressed a button. |
| 0:12–0:18 | The **fleet map** fills: 127 devices take their grade. Alerts pop: confirmed and likely devices. | 127 devices graded in seconds |
| 0:18–0:24 | Click a **confirmed device**. The side panel shows its grade, the reason, and the proof behind each fact (version, config line). | Every grade cites its proof |
| 0:24–0:29 | Click its **hit** label. It jumps to the attack lines in the device's own web log. | Exploited here, caught in our logs |
| 0:29–0:35 | Click **PHP2Shell**. Next steps, then the **detection rule as SPL**, tested 5 of 5 attacks with 0 false alarms, waiting for analyst approval. | A tested SOC rule, ready to approve |
| 0:35–0:40 | Click the **hallucinations** tile. The planted false claim is shown as rejected, with the Gatekeeper's reason, the prompt and the model's answer. | Lies caught before they act |
| 0:40–0:45 | Pull back to the **cost strip**: cost per CVE (about $0.001), share decided by rules (98%), tokens. Hold on the logo. | Under a cent per CVE |

## If there's time for a second take

Swap 0:35–0:40 for Java4Shell: run `docker compose run --rm demo java4shell` at 0:06 as well. Click a Linux
server that is **confirmed because its CPU has AVX-512** (lscpu proof), next to an aarch64 one that is not
affected. Caption: "Same code, a hardware-bound exploit." It proves that a scenario is data, not code.

## What not to do

- Don't wait on screen for Splunk to load: record only after the 1-minute warm-up.
- Don't show the terminal or `.env`.
- Don't record in the 3 minutes after a `docker compose down`: Splunk is still empty then.
- Don't use the analyst page: the whole video is in Splunk.

## Safety net

If a take fails, rerun the same demo command. The run replays from recordings at $0, with the same score
(PHP2Shell 91%, Java4Shell 100%), so every take shows the same numbers.
