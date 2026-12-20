import re,sys
sys.argv=['x']
import builtins
# reuse the step data without re-rendering
src=open(__import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)),'steps.py'), encoding='utf-8').read().split("names=[]")[0]
exec(src)
extra={
0:('Core','002 Platform skeleton','Tomorrow the seed is a restore of the database dump. Keep it safe to run twice. Make the test database here, not later.'),
1:('Core','004 Intel card and 017 decisions D1 to D3','In the test build it only downloaded. Tomorrow it chooses, on seeded pages and their links. Live crawling stays behind a switch: three public sources were blocked on the test network.'),
2:('Core','004 Intel card','The reference answer for the card must never reach the model. Compare against it only in a test.'),
3:('Core','003 Evidence ledger and Gatekeeper','Count the planted claim apart from real agents. Decide today whether stage 2 must quote the text or whether the typed judgment is enough.'),
4:('Core','004 Intel card and 017 decisions D4 and D5','In the test build the higher source always won. Tomorrow it first judges whether the two really conflict, and the card records which it was.'),
5:('Core','002 Platform skeleton','In the test build agents read the database directly with the full-rights role. Route every agent read through these doors from the first task.'),
6:('Core','005 Exposure correlation and 017 decisions D6 and D7','A fact that could not be read is recorded as "not collected". It later becomes an "unknown" grade with a collection request.'),
7:('Core','005 Exposure correlation','A "no" from the model must pass the Gatekeeper just like a "yes". A re-run keeps the analyst\'s decision when the grade did not change.'),
8:('Extra','011 Devil\'s Advocate','Every outcome goes through the Gatekeeper, including the ones with no value attached.'),
9:('Core','008 Hunter and 017 decisions D8 to D10','Skip and name an invalid pattern instead of crashing. Anchor file-name patterns. Report hits on a device graded "not affected" as a contradiction.'),
10:('Core, slice 7','012 Detection engineering and 016 Splunk rules','This test found a real false positive in the test build. In slice 7 the rule is tested on the recorded logs, on the stored logs and in Splunk.'),
11:('Extra','013 Narrator and approval','The approval of a detection rule is built in slice 7. The write-up is taken only if a gate passes early. No line without a claim behind it.'),
12:('Core','007 Demo run and offline mode, 017 heartbeat','Scans that start themselves were asked for during the test build and never specified. Tomorrow the heartbeat is core. Save after each step so progress shows live, and name the failed step on the run.'),
13:('Core','002 Platform skeleton','Recordings are tied to the exact prompt. Record once, after the prompts are final. If the service drops mid-run, switch the run to offline and say so.'),
14:('Core','009 Analyst page','Build the console layout from the start. Decide the default text size and the opening view today.'),
15:('Core','006 Scoring','Wait for the database before starting, and retry. The demo command waits for the score and prints it.'),
16:('Core, slices 1, 4 and 7','010 Splunk, 015 dashboard, 016 rules','Never run in the test build. Start it in slice 1 so a failure on the Mac shows early, make every load skip what is already there, and leave its terms to Nimi.'),
17:('Core','002 and 007','The health check also proves the answer key is hidden: no key fields in any table or data file, no key files in any image.'),
}
def plain(b): return f"{b[0]} ({b[1]})"
out=["# The steps, one by one","",
"Each step has a diagram in `docs/diagrams/`, as an image and as an editable draw.io file, in the same style as the full-flow diagram.","",
"| # | Step | What it is | Core or extra | Uses a model |","|---|---|---|---|---|"]
for a,k in S:
    n,name,kind=a[0],a[1],a[2]
    m=k.get('model','')
    uses='No' if m.startswith('None') else 'Yes'
    out.append(f"| {n} | {name} | {kind.replace(' · ',', ')} | {extra[n][0]} | {uses} |")
out.append("")
for a,k in S:
    n,name,kind,purpose,reads,center,writes=a[:7]
    stem=f"step-{n:02d}-"+re.sub(r'[^a-z0-9]+','-',name.lower()).strip('-')
    lanes=k.get('lanes',('Reads','The step','Writes'))
    out+= [f"## Step {n}: {name}","",f"![Step {n}](diagrams/{stem}.png)","",
      f"- **What it is:** {kind.replace(' · ',', ')}.",
      f"- **Purpose:** {purpose}",
      f"- **{lanes[0]}:** "+"; ".join(plain(b) for b in reads)+".",
      f"- **Parts:** "+"; ".join(plain(b) for b in center)+".",
      f"- **{lanes[2]}:** "+"; ".join(plain(b) for b in writes)+"."]
    if k.get('gk'): out.append(f"- **Gatekeeper:** {k['gk'][0].upper()+k['gk'][1:]}")
    m=k.get('model','')
    out.append(f"- **Model use:** {m[0].upper()+m[1:]}")
    out.append(f"- **Done when:** {k['done'][0].upper()+k['done'][1:]}")
    out.append(f"- **Spec:** {extra[n][1]}. **Priority:** {extra[n][0]}.")
    out.append(f"- **From the test build:** {extra[n][2]}")
    out.append("")
open(__import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)),'..','..','docs','03-steps.md'),'w',encoding='utf-8').write("\n".join(out))
print(len(out))
