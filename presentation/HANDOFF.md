# Handoff: Ground Zero hackathon deck

Written Dec 21, 2026, about 15:00, by the Claude session "Tal-Session", for the next agent.

**The next agent runs on a different computer.** Everything needed is in git. Nothing here depends on a local folder. All paths below are relative to the repo root.

## Start here

```bash
git clone https://github.com/NimrodYesharim/ground-zero-hackathon.git
cd ground-zero-hackathon
git checkout presentation          # the deck lives on this branch
```

1. **Read these first:**
   - `CLAUDE.md`. Its project rules apply: never open the answer key, never read a `story` field, never print secrets, no exploit code.
   - This file.
   - `docs/superpowers/specs/2026-12-21-presentation-design.md`, the design spec in Hebrew. It is partly stale; see "Spec drift" below.
2. **Install the `frontend-slides` plugin (v2.1.0)** if it is not there:
   - `claude plugin marketplace add https://github.com/zarazhangrui/frontend-slides`
   - Then install `frontend-slides@frontend-slides`.
   - The deck was built from its fixed-stage rules. The full `viewport-base.css` is already inlined in `index.html`.
3. **Pull request:** https://github.com/NimrodYesharim/ground-zero-hackathon/pull/1 (from `presentation` to `main`). It is open and not yet merged by the user.

## Who and what

- **The user:** Nimi, the builder of Ground Zero. The teammates are Tal, Nimrod and Ofek.
- **Language:** write to the user in Hebrew.
- **Questions:** ask every question through the AskUserQuestion dialog, never in prose.
- **The job:** a 6-minute Hebrew pitch deck for the "AI Agents" hackathon of ועדת חדשנות.
  - It must contain every field of the committee's 3-slide template, `presentation/reference/committee-template.pptx`, but not follow its layout.
  - The spec's section 6 maps every template field to a slide.
- **Fixed parts:**
  - One CyFleet slide, 30 s at most.
  - A Splunk video of 30-40 s.

## User rules for this job

- **Never open anything on the user's screen.** No `open`, no visible browser. Screenshots are headless only.
- **Everything goes through git:**
  - Commit by path and push after every change.
  - The user browses GitHub on `main`, so changes reach main through the PR. Always give a GitHub link.
  - If the repo's local `main` has another session's staged files, do not commit on main; work on `presentation`.
- **The user views remotely**, from a Windows machine. To show the deck in the chat:
  1. Build one self-contained file with `python3 presentation/tools/build_standalone.py`. It writes `presentation/dist/ground-zero-deck.html`, about 1.5 MB, with the fonts and logo inlined.
  2. Send it with the `SendUserFile` tool (load it with ToolSearch `select:SendUserFile`), with `display: "render"`.
- **Last request, not done yet:** "just bring me the presentation here". Do this first: build the standalone file and send it, together with a few screenshots from `presentation/screenshots/`.

## Files

| Path | What |
|---|---|
| `presentation/index.html` | The deck. Loads `assets/fonts.css`, `assets/fonts/*.woff2` (Rubik and JetBrains Mono, offline) and `assets/logo.png` |
| `presentation/tools/build_standalone.py` | Builds the single-file deck into `presentation/dist/` (git-ignored) |
| `presentation/tools/shoot.sh` | Headless Chrome screenshots: `presentation/tools/shoot.sh s07 7.9 s07a 7.0`. Set `CHROME=` on non-mac machines |
| `presentation/screenshots/` | Current renders. `s00`–`s11` are the slides with all steps shown; `s07a`–`s07d` are the build steps of the architecture slide |
| `presentation/reference/committee-template.pptx` | The committee's template: project details, architecture, MVP/demo |
| `presentation/reference/style-c-preview.html` | The style preview the user picked: "war room", SOC console |
| `docs/superpowers/specs/2026-12-21-presentation-design.md` | Design spec: content, sources, slide 7 layout, character table |
| `STATUS.md` (on `main`) | The source of the numbers on slide 10. Re-read it before updating them |

## How the deck works

- **Stage:** a fixed 1920×1080 stage, scaled to the window. Hebrew RTL (`<html dir="rtl">`).
- **Keys:**
  - Arrows, space or Enter go forward; each slide's `data-step="n"` elements appear one click at a time, before the deck moves to the next slide.
  - N shows the speaker notes (`<aside class="notes">` on every slide).
  - E toggles inline text editing; Ctrl+S downloads the edited copy.
- **Deep links:** `index.html#7.3` opens slide 7 with 3 steps shown. The screenshot tool uses this.
- **Hebrew RTL rules:**
  - Wrap Latin runs in `<span class="ltr">`.
  - Write "פחות מ-" instead of the `<` sign, which mirrors in RTL text.
  - Mixed Hebrew/Latin text in the slide 7 SVG needs `unicode-bidi:plaintext`, which is already set on `.arch text`.
- **Video:** slide 6 plays `presentation/assets/demo.mp4` when the slide is entered. Until that file exists it shows a placeholder.

## The deck as built (12 slides, about 5:55, commit 59c93b2 and later)

| Slide | Content |
|---|---|
| 0 | Title: GROUND_ZERO and one sentence, with a radar. The team introduction is spoken only; the header shows the placeholder ‹שם הצוות› |
| 1 | Threat, 2026: under an hour from patch to exploit, ~$2,000, 93%→50%, the first AI-built 0-day mass-exploited. Then the punch line |
| 2 | Then vs now: Mandiant TTE (63/44/32/5/-1/-7 days), VulnCheck KEV (884 vs 1,664), the defender (DBIR: 32 days, 54%) |
| 3 | Fleet grid: a CVE lands, then the GROUND_ZERO stamp |
| 4 | CyFleet: profile card, and "CyFleet says what the component is; Ground Zero says whether it is exposed, now" |
| 5 | The product in one line: two outputs, plus the values ~15 s (amber placeholder), $0 and human approval |
| 6 | Video slot |
| 7 | Architecture SVG, built in 4 clicks (details below) |
| 8 | Trust: four layers, the planted claim that is caught, the human decides |
| 9 | Resilience: three switches turn off (internet, Splunk, model) |
| 10 | What works: 91%·100%, 0 wrongly confirmed, $0 replay, 11 real CVEs, the capabilities and the stack |
| 11 | Next step (the real CyFleet), then thanks |

Slide 7 in detail:
- **Zones:** INTERNET, EDGE and INTERNAL NETWORK.
- **Funnel:** it starts at the trusted sites, with a blocked list.
- **Crossings:**
  - ① fetch rules.
  - ② a one-way diode.
  - ③ one model gateway, which sends zero bytes offline.
  - ④ Splunk receives and returns nothing.
  - ⑤ the analyst approves.
- **Agent characters:** they share one SVG body (`#ag`) and each carries a prop: the Scout has binoculars, the Hunter a rifle and crosshair.
- **Gatekeeper:** the hub.
- **Manager:** a conductor with a heartbeat.
- **Isolated Scorer.**
- **Devil's Advocate and Narrator:** dashed and labelled "בבנייה", because neither is built in `src`.

## Open items

1. **The user's critique of the deck.** None given yet; the next step after sending the deck.
2. **Team name:** the header still shows ‹שם הצוות›.
3. **The "~15 s" on slide 5:** measure it from the recorded run.
4. **Slide 2:** verify every Mandiant point against the original reports. Some values came only from secondary sources.
5. **PDF backup:** run the plugin's `scripts/export-pdf.sh`, which needs Playwright and Chromium.
6. **Spec drift:** update the spec doc for the new title slide, style C, the removed kitsch line and the current numbers. The spec's slide 1 title is the rejected one.
7. **Output format:** unknown whether the organizers need a PPTX or the talk runs on our own machine. The default is HTML plus a PDF backup.

## Rejected by the user (do not bring back)

- Iranian or IRGC examples.
- GPT-4, which the user called too old.
- XBOW.
- The line "התוקף צריך רכיב אחד. אנחנו צריכים להכיר את כולם", which is too vague.
- The kitsch opening line "התוקף כבר לא צריך צוות. הוא צריך מנוי".
- Style previews A and B.
