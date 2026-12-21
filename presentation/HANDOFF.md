# Handoff: Ground Zero hackathon deck

Written Dec 21, 2026 (about 14:55) by the Claude session "Tal-Session", for the next agent to pick up the work.

## Who and what

- **The user:** Nimi, the builder of Ground Zero. The teammates are Tal, Nimrod and Ofek.
- **Language:** write to the user in Hebrew.
- **Questions:** ask every question through the AskUserQuestion dialog, never in prose.
- **The job:** a 6-minute Hebrew pitch deck for the "AI Agents" hackathon of ועדת חדשנות, built with the `frontend-slides` plugin (v2.1.0). It must cover every field of the committee's 3-slide PPTX template without following that template's layout.
- **Slide budget:** one CyFleet slide (30 s at most) and a 30-40 s Splunk video.
- **Design spec:** `docs/superpowers/specs/2026-12-21-presentation-design.md`, already on main. It is partly out of date; see "Spec drift" below.

## Where things are

- **Worktree:** `/Users/djnimrod/Documents/ground-zero-presentation`, on branch `presentation`, pushed to origin.
  - Work here, never in the main checkout `/Users/djnimrod/Documents/ground-zero`.
  - Another builder session works on main and has staged files in the index.
- **Deck:** `presentation/index.html`. It is one HTML file, but it loads `assets/fonts.css`, `assets/fonts/*.woff2` (Rubik and JetBrains Mono, offline) and `assets/logo.png`.
- **Pull request:** https://github.com/NimrodYesharim/ground-zero-hackathon/pull/1, from `presentation` to `main`. The user has not merged it yet.
- **Last commit on the branch:** `59c93b2`.
- **Screenshots:** headless renders are in `/private/tmp/claude-502/s/970093232256/scratchpad/shots/`.
  - `s00.png` to `s11.png` are the slides with all steps shown.
  - `s07a.png` to `s07d.png` are the build steps of the architecture slide.
- **Screenshot script:** `/private/tmp/claude-502/s/970093232256/scratchpad/shoot.sh`, used as `./shoot.sh <label> <slide.step> ...`.
  - It runs Chrome `--headless=new` against `index.html#<slide>.<step>` and shrinks the result to 1280 px.
  - The deck supports deep links like `#7.3`, which opens slide 7 with 3 steps shown.

## User rules for this job

- **Never open anything on the user's Mac:** no `open`, and no visible browser. Screenshots are taken headless only.
- **Work with git:**
  - Commit by path and push after each change.
  - The user wants to see the deck on GitHub (they browse the `main` view), so changes reach main through the PR.
  - Always give the user a GitHub link.
- **Delivery:** the user's last request was "just bring me the presentation here", meaning in the chat. They are viewing remotely from a Windows machine.
  - Send the deck with the `SendUserFile` tool (load it with ToolSearch `select:SendUserFile`).
  - Use `display: "render"` and `status: "normal"`.
- **Project rules from CLAUDE.md still apply:**
  - Never open the answer key.
  - Never read a `story` field.
  - Never print secrets.
  - No exploit code.

## Step that was interrupted

A single self-contained file was being built for SendUserFile, with the fonts and logo inlined as base64. The script failed only on its own final check: `assert 'assets/fonts' not in s`. The cause is the HTML comment `<!-- Fonts are local (assets/fonts), ... -->`, which also contains that string.

To fix it, drop that check or change it to `'url(\'fonts/' not in s and 'src="assets/logo' not in s`. Then:

```python
# run from presentation/
import base64,re
s=open('index.html',encoding='utf8').read()
css=open('assets/fonts.css',encoding='utf8').read()
css=re.sub(r"url\('fonts/([^']+)'\)",lambda m:"url(data:font/woff2;base64,"+base64.b64encode(open('assets/fonts/'+m.group(1),'rb').read()).decode()+")",css)
s=s.replace('<link rel="stylesheet" href="assets/fonts.css">','<style>'+css+'</style>')
s=s.replace('src="assets/logo.png"','src="data:image/png;base64,'+base64.b64encode(open('assets/logo.png','rb').read()).decode()+'"')
open('<scratchpad>/ground-zero-deck.html','w',encoding='utf8').write(s)
```

Send the result with SendUserFile and tell the user in Hebrew:
- Arrows or space move forward, including the steps inside a slide.
- N shows the speaker notes.
- E edits text.

The video slide shows a placeholder until `assets/demo.mp4` exists.

The screenshots in `shots/` are a good second thing to send.

## The deck as built

The deck is in war-room style (SOC console): dark grid, scanlines, red for the attacker and teal for the defender. It has 12 slides and runs about 5:55. Each slide has its speaker notes in `<aside class="notes">`.

| Slide | Content |
|---|---|
| 0 | Title: GROUND_ZERO and one sentence, with a radar. The team introduction is spoken only; the chrome shows the placeholder ‹שם הצוות› |
| 1 | Threat: four cards (speed under an hour, ~$2,000, 93%→50%, AI-built 0-day in the wild) and a punch line |
| 2 | Then vs now: Mandiant TTE chart (63/44/32/5/-1/-7), VulnCheck KEV bars (884 vs 1,664), defender line (DBIR: 32 days, 54%) |
| 3 | Fleet grid: a CVE lands, then the Ground Zero stamp |
| 4 | CyFleet: profile card and the bridge line |
| 5 | One-line product: internet → GZ → exposure map and Splunk rule; values ~15 s (an amber placeholder), $0, human approval |
| 6 | Video slot `assets/demo.mp4`; it autoplays when the slide is entered |
| 7 | Architecture SVG, in four clicks (details below) |
| 8 | Trust: four layers, the planted claim that is caught, the human decides |
| 9 | Resilience: three switches turn off (internet, Splunk, model) |
| 10 | What works: 91%·100%, 0 wrongly confirmed, $0 replay, 11 real CVEs, the capabilities and the stack |
| 11 | Next step (real CyFleet), then thanks |

Slide 7 in detail:
- **Zones:** INTERNET, EDGE and INTERNAL NETWORK.
- **Funnel:** it starts at the trusted sites, with a blocked list.
- **Crossings:** ① fetch rules, ② a one-way diode, ③ one model gateway, ④ Splunk receives and returns nothing, ⑤ the analyst approves.
- **Agent characters:** drawn in SVG, all with the same `#ag` body symbol plus a prop: the Scout has binoculars and the Hunter has a rifle and crosshair.
- **Gatekeeper:** a hub.
- **Manager:** shown as a conductor with a heartbeat.
- **Isolated Scorer.**
- **Devil's Advocate and Narrator:** dashed and labelled "בבנייה", because neither is built in `src`.

SVG mixed Hebrew/Latin text needs `unicode-bidi:plaintext` on `.arch text`; that rule is already set.

Hebrew RTL notes:
- Wrap Latin runs in `<span class="ltr">`.
- Write "פחות מ-" instead of the `<` sign, which mirrors in RTL text.

## Open items (the user has not answered yet)

1. **The user's critique of the deck.** None given yet; the next step is to collect it.
2. **Team name:** the chrome still shows ‹שם הצוות›.
3. **The "~15 s" on slide 5:** measure it from the recorded run (gz:metric).
4. **Slide 2:** verify every Mandiant point against the original reports. Some values came only from secondary sources.
5. **PDF backup:** the plugin's `scripts/export-pdf.sh` needs Playwright and Chromium, which have not been run yet.
6. **Spec drift:** update the spec doc for the new title slide, style C, the removed kitsch line and the current numbers.
7. **Output format:** it is still unknown whether the organizers need a PPTX or whether the talk runs from our own machine. The default is HTML plus a PDF backup.

## Rejected by the user (do not bring back)

- Iranian or IRGC examples.
- GPT-4, which the user called too old.
- XBOW.
- The line "התוקף צריך רכיב אחד. אנחנו צריכים להכיר את כולם", which is too vague.
- The kitsch opening line about a subscription.
- Style previews A and B.
