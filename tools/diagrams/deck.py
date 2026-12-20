"""Agents deck: one 16:9 slide with a card per agent, in the full-flow style."""
from gen import *
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs', 'diagrams'))

BADGE = {  # fill, stroke, text colour
    'LLM': ('#2b6cb8', '#1f5596', '#ffffff'),
    'LLM + Jev': ('#3f62c0', '#2f4c9c', '#ffffff'),
    'Jev': ('#5b57c9', '#4541a8', '#ffffff'),
    'No model': ('#ffffff', '#aeb8c3', '#4d5b6a'),
}

AGENTS = [
 # name, what it is, pal, icon, badge, description, decides, model line, tools, extra
 ('Scout', '1 · agent, crawl policy first', 'blue', 'scout', 'Jev',
  'Scrapes the live web on its own: new CVEs from the feeds, then digs into a whitelist of sites, and revisits. Data flows only into the database.',
  'Deep look? Which CVE is a page about? Which links to open? Keep the page?',
  'Jev yes, no or a pick, only where the crawl policy and its thresholds cannot decide',
  'Live KEV, NVD, CVE.org, whitelisted sites, settings, its own crawl log, Jev', False),
 ('Librarian', '2 · agent, AI on every page', 'blue', 'lib', 'LLM',
  'Reads any page the Scout kept, live or seeded, whatever its layout, into the fixed card schema. Every fact quotes its page. It proposes and never decides.',
  'Which facts does this page state, and which exact words say so?',
  'Parser role, DeepSeek V4 Flash, on every page. Record rules (NVD, KEV) give claims in the same form',
  'intel_get_sources, intel_get_passage, the model client', False),
 ('Gatekeeper', '3 · checker on every claim', 'amber', 'gk', 'Jev',
  'Decides whether a claim is backed by its proof. No field, grade, hit or decision counts without passing here.',
  'Does this passage support the claim, contradict it or say nothing?',
  'Stage 1 is rules. Stage 2 is one Jev pick on the cited text: 0.80 to decide, else pending',
  'evidence_get_proof, intel_get_passage, Jev', False),
 ('Compactor', '4 · agent, rules first', 'blue', 'comp', 'Jev',
  'Builds the intel card from the fields that passed the Gatekeeper, and a new version whenever a source changes. A gap is marked, so dependent devices grade unknown.',
  'Do two sources really conflict? Is the card good enough to grade on?',
  'Jev pick: same value, different scope or real conflict. Source order settles a real one',
  'Supported claims from the evidence ledger, the source order, Jev', False),
 ('Profiler', '5 · agent, known kinds by table', 'green', 'prof', 'LLM + Jev',
  'Reads each of the 127 devices and records the facts the card needs: versions, settings, CPU, reachability.',
  'Does a CVE the Scout stored concern our fleet? Which facts does this card need? What does this raw output say?',
  'Jev yes or no on the product, a pick for an unknown kind. Parser role for raw output',
  'fleet_list_devices, fleet_get_device, intel_get_card, the model client', False),
 ('Correlator', '6 · agent, rules first', 'green', 'rules', 'Jev',
  'Grades every device for the CVE: confirmed, likely, mitigated, unknown or not affected, each with its rule trace and proof.',
  'Does this device meet a precondition the rules cannot verify?',
  'One Jev yes or no per unverified precondition: yes at 0.7, no at 0.3. Code sets the grade',
  'intel_get_card, evidence_get_proof, the rules engine, Jev', False),
 ('Devil\'s Advocate', '7 · agent, extra', 'red', 'da', 'Jev',
  'Tries to disprove each confirmed or likely grade before it is final, using three known traps: backported fix, blocking setting, hardware.',
  'Is there proof that this grade is wrong?',
  'Trap rules first, then one Jev yes or no for what they cannot decide',
  'fleet_get_device, evidence_get_proof, the trap rules, Jev', True),
 ('Hunter', '8 · agent, fixed search', 'teal', 'hunt', 'Jev',
  'Searches the 843 web log lines for the card\'s indicators, in Splunk or on the stored logs, and writes the detection rule.',
  'Did this hit succeed? Is a new address worth a search on all devices?',
  'Jev pick for a hit the rules cannot settle, Jev yes or no before a follow-up search',
  'intel_get_card, logs_search, pySigma, Jev', False),
 ('Narrator', '9 · agent, extra', 'teal', 'narr', 'LLM',
  'Writes the short case write-up and an exploitability status per device. A line whose claims are not all supported is left out.',
  'How to word what the supported claims say?',
  'Reasoner role, DeepSeek V4 Pro, for wording only. Counts come from the database',
  'intel_get_card, evidence_get_proof, the model client', True),
]

W, H = 1920, 1080
d = D('Agents', W, H)
d.title('Ground Zero', 'the agents: what each one decides, with which model and which tools')
d.zone(20, 76, W - 40, H - 96, 'Nine agents, each with decisions of its own', 'a rule first, a model where no rule can decide, code acting on the answer, and the Gatekeeper before anything counts.')

CW, CH, GX, GY = 596, 236, 26, 18
X0, Y0 = 40, 136
TXT = 'text;html=1;whiteSpace=wrap;align=left;verticalAlign=top;fontColor=#33404d;'
for i, (name, kind, pal, icon, badge, desc, decides, model, tools, extra) in enumerate(AGENTS):
    x = X0 + (i % 3) * (CW + GX); y = Y0 + (i // 3) * (CH + GY)
    bf, bs, _, _ = PAL[pal]
    d.v('', f'rounded=1;arcSize=5;whiteSpace=wrap;html=1;fillColor={bf};strokeColor={bs};' + ('dashed=1;' if extra else ''), x, y, CW, CH)
    d.v('', f'shape=image;html=1;imageAspect=1;aspect=fixed;image={icon_uri(icon)};', x + 18, y + 16, 40, 40)
    d.v(f'<b>{name}</b>', 'text;html=1;align=left;verticalAlign=middle;fontSize=20;fontColor=#1f2b38;', x + 70, y + 10, 330, 30)
    d.v(f'<font color="{GRAY}">{kind}</font>', 'text;html=1;align=left;verticalAlign=middle;fontSize=12;', x + 70, y + 38, 330, 20)
    f, s, c = BADGE[badge]
    bw = 104 if len(badge) > 3 else 64
    d.v(f'<b>{badge}</b>', f'rounded=1;arcSize=50;whiteSpace=wrap;html=1;align=center;fontSize=13;fontColor={c};fillColor={f};strokeColor={s};', x + CW - 18 - bw, y + 16, bw, 28)
    d.v(desc, TXT + 'fontSize=14;', x + 16, y + 66, CW - 32, 58)
    rows = [('Decides', decides), ('Model', model), ('Tools', tools)]
    yy = y + 128
    for lab, val in rows:
        d.v(f'<b>{lab}</b>', 'text;html=1;align=left;verticalAlign=top;fontSize=12;fontColor=#33404d;', x + 16, yy, 60, 20)
        d.v(f'<font color="#4d5b6a">{val}</font>', TXT + 'fontSize=12;', x + 76, yy, CW - 92, 34)
        yy += 34

yb = Y0 + 3 * CH + 2 * GY + 16
d.bar('gk', 'The Gatekeeper is the trust point', 'a field, a grade, a hit or a model\'s decision counts only after its proof is checked. One labelled made-up claim is planted in every run, and it is rejected in every run', X0, yb, W - 80)
d.bar('orch', 'It runs by itself', 'the Scout writes into the database and nothing flows back. A heartbeat watches the database and starts the work when a new CVE, page or device appears. Agents read only through the read-only tools, and every model call is recorded, replayed and costed', X0, yb + 58, W - 80)
d.note('Model types', 'LLM is a text model reached through OpenRouter, used to read prose. Jev is TypeSafe\'s typed judgment: it answers yes, no or one pick, with a probability, and code acts on it. A dashed card is an extra, built only if a gate passes early.', X0 + 6, yb + 116, W - 92, 30)
save(d, OUT, 'agents-deck', 2)
print('done')
