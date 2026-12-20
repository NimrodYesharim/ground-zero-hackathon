from gen import *
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs', 'diagrams'))

def multi(stem, name, tbold, trest, zbold, zrest, lanes, lw=300, gap=110, arrows=None, chain=True,
          bars=(), note=None, gates=None, scale=2, lane_gap_labels=True):
    """lanes: [(title, palette, [(title, sub, pal, icon[, dashed])...])]"""
    rows = max(len(b) for _, _, b in lanes)
    body = rows * BH + (rows - 1) * BG
    lane_h = 32 + 22 + body + 22
    W = 40 + len(lanes) * lw + (len(lanes) - 1) * gap + 40
    y0 = 140
    y = y0 + lane_h + 22
    gate_h = 62 if gates else 0
    H = y + gate_h + len(bars) * 62 + (44 if note else 0) + 30
    d = D(name, W, H)
    d.title(tbold, trest)
    d.zone(20, 76, W - 40, H - 96, zbold, zrest)
    ids = []
    for i, (t, p, boxes) in enumerate(lanes):
        x = 40 + i * (lw + gap)
        lid = d.lane(t, p, x, y0, lw, lane_h); ids.append(lid)
        prev = None
        for j, b in enumerate(boxes):
            tt, s, bp, ic = b[:4]; dashed = len(b) > 4 and b[4]
            bid = d.box(lid, tt, s, bp, ic, 14, 32 + 22 + j * (BH + BG), lw - 28, BH, dashed)
            if chain and prev: d.e(prev, bid)
            prev = bid
    for i in range(len(lanes) - 1):
        lab = arrows[i] if arrows else ''
        if lab is None: continue
        d.e(ids[i], ids[i + 1], lab, 'exitX=1;exitY=0.5;entryX=0;entryY=0.5;')
    if gates:
        for i, g in enumerate(gates):
            if not g: continue
            x = 40 + i * (lw + gap)
            d.box('1', g[0], g[1], 'amber', 'gk', x, y, lw, 50)
        y += 62
    for k, bold, rest in bars:
        d.bar(k, bold, rest, 40, y, W - 80); y += 62
    if note: d.note(note[0], note[1], 46, y, W - 92, 40)
    save(d, OUT, stem, scale)
    return d

if __name__ == '__main__':
    # 1. Time plan
    multi('time-plan', 'Time plan', 'Ground Zero', 'time plan for Mon Dec 21, 2026: 10:00 AM to 8:45 PM, seven slices, each ending in a gate',
          'One build machine', 'Nimi\'s Mac. Claude Code builds, the team checks every gate by eye. Nobody presses run from 3:05 PM on. Core first on PHP2Shell, then Java4Shell, then the Splunk dashboard.',
          [('10:00 to 10:20 · Setup', 'gray', [('Start prompt', 'Claude Code reads the package', 'gray', 'seed'), ('Spec Kit', 'adopt the constitution', 'gray', 'data'), ('Data in place', 'database file, data, answer key', 'gray', 'db')]),
           ('10:20 to 11:30 · Slice 1', 'purple', [('Compose, seed, Splunk', 'pinned images, database loaded once', 'purple', 'db'), ('Read-only doors', 'CyFleet API and gz-tools', 'purple', 'tools'), ('Model client', 'record, replay, cost log', 'purple', 'llm'), ('Health check', 'key hidden, Splunk line', 'purple', 'reader')]),
           ('11:30 to 1:10 · Slice 2', 'blue', [('Evidence ledger', 'proofs and claims', 'blue', 'ledger'), ('Gatekeeper stage 1', 'rules on every claim', 'blue', 'gk1'), ('Scout decides', 'which pages to open and keep', 'blue', 'scout'), ('Librarian', 'pages to cited facts', 'blue', 'lib'), ('Compactor decides', 'conflicts, then the intel card', 'blue', 'comp')]),
           ('1:10 to 3:05 · Slice 3', 'green', [('Profiler decides', 'what to collect, reads raw output', 'green', 'prof'), ('Correlator', 'rules, then Jev judgments', 'green', 'rules'), ('Stage 2 and planted claim', 'the trust moment', 'green', 'jev'), ('Scorer', 'isolated, prints the score', 'red', 'scorer'), ('Heartbeat', 'the run starts by itself', 'blue', 'rec')]),
           ('3:05 to 4:55 · Slice 4', 'teal', [('Log search', 'bad patterns skipped', 'teal', 'hunt'), ('Sigma to SPL', 'rule text as a draft', 'teal', 'sigma'), ('Hunter in Splunk', 'same hits as stored logs', 'teal', 'hunt'), ('Hunter decides', 'outcomes, follow-up searches', 'teal', 'hunt'), ('Analyst page', 'console, live stream', 'amber', 'page')]),
           ('5:05 to 5:35 · Slice 5', 'gray', [('Freeze prompts', 'then one recording pass', 'gray', 'rec'), ('Offline mode', 'no outside calls', 'gray', 'llm'), ('Two offline runs', 'same score, $0', 'gray', 'rec')]),
           ('5:35 to 6:05 · Slice 6', 'green', [('Java4Shell arrives', 'its feed entry starts the run', 'green', 'prof'), ('Three CPU cases', 'present, absent, unknown', 'green', 'rules'), ('Record, then offline', 'same score, $0', 'gray', 'rec'), ('Page switch', 'both runs open', 'amber', 'page'), ('A device joins', 'graded within two beats', 'green', 'prof')]),
           ('6:05 to 6:50 · Slice 7', 'amber', [('Run rows to Splunk', 'grades, hits, score', 'amber', 'spl'), ('Dashboard', 'from a definition file', 'amber', 'spl'), ('Rule as saved search', 'off while a draft', 'teal', 'sigma'), ('Approve on the page', 'switches it on in Splunk', 'amber', 'ana')]),
           ('6:50 to 8:45 · Finish', 'amber', [('Second audit', 'fix gaps, polish the page', 'amber', 'ana'), ('7:15 feature freeze', 'fixes only from here', 'amber', 'gk'), ('Two rehearsals', 'one with Wi-Fi off, backup video', 'amber', 'page'), ('Push and tag', '8:30 to 8:45 is buffer', 'amber', 'seed')])],
          lw=236, gap=34, chain=True,
          gates=[('Builder confirms', 'what it read'), ('Gate 11:30 AM', 'health check all PASS'), ('Gate 1:10 PM', 'card from pages the Scout chose'), ('Gate 3:05 PM', 'starts by itself, score 90%'),
                 ('Gate 4:55 PM', 'decisions live, hits in Splunk'), ('Gate 5:35 PM', 'two identical offline runs'), ('Gate 6:05 PM', 'both exploits score, 0 wrong'), ('Gate 6:50 PM', 'dashboard, an approved rule'), ('Gate 8:00 PM', 'clean start, demo runs twice')],
          bars=[('orch', 'Checkpoint 4:55 to 5:05 PM', 'audit slices 1 to 4 against the specs and the amendments, fix gaps before anything new. Lunch is 1:10 to 1:40 PM, in turns'),
                ('gk', 'If a gate is missed', '15 minutes late: keep going. 30 minutes: cut the next item on the cut list. 60 minutes: stop new work and cut from the list until the core fits before 7:15 PM')],
          note=('Rules of the day', 'gates decide. Builder questions get an answer within five minutes or the default is taken. Commit after each task, push at each gate.'))

    # 2. Team tasks
    multi('team-tasks', 'Team tasks', 'Ground Zero', 'team tasks for three people and one build machine, Mon Dec 21',
          'Three roles', 'the build runs on Nimi\'s Mac. The two teammates own checking, timing, the story and the slides.',
          [('Builder · Nimi', 'blue', [('10:00 · Start prompt', 'then Splunk\'s terms and settings', 'blue', 'lib'), ('All day · Drive the build', 'read each slice report, run both commands', 'blue', 'scout'), ('Each gate · Run the checks', 'health check and demo on the Mac', 'blue', 'gk1'), ('5:05 and 5:35 · Approve recordings', 'PHP2Shell, then Java4Shell', 'blue', 'comp'), ('7:15 · Call the freeze', 'fixes only from here', 'blue', 'gk1'), ('8:00 · Final start, push, tag', 'the repo matches what was shown', 'blue', 'comp')]),
           ('Demo and quality lead · Teammate 2', 'green', [('10:00 · Read steps and lessons', 'start the decisions log', 'green', 'prof'), ('10:30 · Write the demo script', 'five minutes, two exploits', 'green', 'rules'), ('Each gate · Check by eye', 'open fields, devices, proofs, decisions', 'green', 'jev'), ('3:05 · Test the page', 'text size, every click, no dead ends', 'green', 'prof'), ('5:35 · Check Java4Shell, then Splunk', 'other CPU, other grade; dashboard equals the page', 'green', 'rules'), ('7:15 · Rehearse and record', 'backup video of rehearsal 1', 'green', 'jev')]),
           ('Presentation lead · Teammate 3', 'amber', [('10:00 · Draft the story', 'ten sentences', 'amber', 'page'), ('11:00 · Slide skeleton', 'ten slides, using these diagrams', 'amber', 'ana'), ('1:30 · Speaker notes', 'one idea per slide', 'amber', 'page'), ('3:00 · Judges\' questions', 'sixteen likely questions, answered', 'amber', 'ana'), ('5:05 · Real numbers and screenshots', 'as each gate passes', 'amber', 'page'), ('6:15 · Dry run, final slides at 7:15', 'then present in both rehearsals', 'amber', 'ana')])],
          lw=420, gap=60, arrows=[None, None],
          bars=[('gk', 'Timekeeper', 'the demo and quality lead raises a missed gate at 15, 30 and 60 minutes. Nimi decides the cuts'),
                ('orch', 'Five-minute answers', 'when the builder asks, someone answers within five minutes, or it takes its stated default and logs it')],
          note=('If a teammate has a laptop with Docker', 'clone the repo after each gate and run the offline demo there, as a second machine and a live backup.'))

    # 3. Run order
    multi('run-order', 'Run order', 'Ground Zero', 'the order of one run: one feed entry, ten steps, one score',
          'One run', 'the Scout stores a feed entry on its own, the heartbeat sees it and starts the run. The steps run in a fixed order for one CVE, and each saves an event that the page shows live.',
          [('Intel', 'blue', [('1 · Scout', 'on its own: chooses and stores the pages', 'blue', 'scout'), ('Triage · Profiler', 'does this CVE concern this fleet', 'green', 'prof'), ('2 · Librarian', 'proposes facts, each citing a passage', 'blue', 'lib'), ('3 · Gatekeeper', 'checks each fact against its proof', 'amber', 'gk1'), ('4 · Compactor', 'judges conflicts, builds the intel card', 'blue', 'comp')]),
           ('Devices', 'green', [('5 · Profiler', 'decides what to collect, records the facts', 'green', 'prof'), ('6 · Correlator', 'grades 127 devices, rules first', 'green', 'rules'), ('Planted claim', 'one made-up claim, for the Gatekeeper', 'amber', 'gk', True), ('7 · Devil\'s Advocate', 'extra: tries to disprove', 'red', 'da', True)]),
           ('Hunt', 'teal', [('8 · Hunter', 'searches 843 log lines, judges each hit', 'teal', 'hunt'), ('Sigma to SPL', 'the detection rule as text', 'teal', 'sigma'), ('9 · Narrator', 'extra: write-up and status', 'teal', 'narr', True)]),
           ('Score', 'red', [('Run finished', 'the database signals the scorer', 'purple', 'ledger'), ('10 · Scorer', 'compares grades with the hidden key', 'red', 'scorer'), ('Score on the page', 'agreement, wrongly confirmed, cost', 'amber', 'page')])],
          lw=340, gap=90,
          bars=[('orch', 'LangGraph orchestrator', 'one run at a time. A failed run names the step that failed'),
                ('gk', 'Gatekeeper', 'checks every claim and every model-made decision, from every step'),
                ('llm', 'groundzero.llm', 'every agent may call a model, only where no rule can decide, always recorded and replayed')],
          note=('In the test build', 'this run took about 14 seconds offline and scored 98% agreement with no device wrongly confirmed.'))

    # 4. Life of a claim
    multi('claim-lifecycle', 'Life of a claim', 'Ground Zero', 'the life of one claim: how the Gatekeeper decides',
          'Proof before claim', 'every statement an agent makes is stored as a claim that points to proof rows. Nothing counts until it is checked.',
          [('1   A claim is made', 'gray', [('An agent proposes', 'statement, value, cited proofs', 'blue', 'lib'), ('Proof rows', 'written only by deterministic code', 'purple', 'ledger'), ('Planted claim', 'one labelled test claim per run', 'amber', 'gk', True)]),
           ('2   Stage 1: rules', 'amber', [('Does the proof exist?', 'a missing proof ends it here', 'amber', 'gk1'), ('Same subject?', 'same device and same CVE', 'amber', 'gk1'), ('Is the value there?', 'versions compared as versions', 'amber', 'gk1')]),
           ('3   Stage 2: judgment', 'amber', [('Only if stage 1 cannot decide', 'for example a paraphrase', 'amber', 'jev'), ('Jev Choice', 'supports, contradicts, says nothing', 'amber', 'jev'), ('0.80 or pending', 'a refusal also stays pending', 'amber', 'jev')]),
           ('4   Outcome', 'purple', [('Supported', 'becomes a card field, a grade or a hit', 'green', 'rules'), ('Unsupported', 'logged with agent, model and prompt', 'red', 'hdb'), ('Pending', 'open until new proof or the analyst', 'gray', 'rec')])],
          lw=330, gap=100, chain=False, arrows=['every claim', 'undecided', 'verdict'],
          bars=[('gk', 'A flag never clears by itself', 'an agent saying "it is fine" changes nothing. Only new proof or a recorded analyst decision does'),
                ('llm', 'Cost', 'most claims are decided at stage 1 with no model call')],
          note=('On stage', 'the planted claim is rejected live, with its reason. That is the trust moment of the demo.'))

    # 5. Who may read and write
    multi('trust-design', 'Trust design', 'Ground Zero', 'the trust design: who may read and who may write',
          'Four rules', 'proof before claim · rules before models · agents can only read · the score uses a key no agent can see.',
          [('Agents', 'blue', [('Librarian', 'reads source passages', 'blue', 'lib'), ('Correlator', 'reads the card and device proofs', 'green', 'rules'), ('Hunter', 'searches the logs', 'teal', 'hunt'), ('Narrator', 'reads supported claims', 'teal', 'narr', True)]),
           ('Read-only doors', 'purple', [('gz-tools (MCP)', 'the only tool server', 'purple', 'tools'), ('Mock CyFleet API', 'device profiles', 'purple', 'cyf'), ('gz_reader role', 'can select, cannot write', 'purple', 'reader')]),
           ('Database', 'purple', [('Proofs', 'written by deterministic code only', 'purple', 'ledger'), ('Claims and drafts', 'what agents may add', 'purple', 'ledger'), ('Verdicts', 'written by the Gatekeeper only', 'amber', 'gk1'), ('Decisions', 'written by the analyst only', 'amber', 'ana')]),
           ('Isolated', 'red', [('Answer key', 'in no image, no table, no data file', 'red', 'key', True), ('Scorer', 'the only service that mounts the key', 'red', 'scorer'), ('Health check', 'proves the key is hidden, every start', 'gray', 'seed')])],
          lw=330, gap=100, chain=False, arrows=['read only', 'select only', None],
          bars=[('gk', 'Gatekeeper', 'a claim counts only after its proof checks out, whoever made it, model or rule'),
                ('orch', 'Analyst', 'nothing leaves the system and no draft becomes final without a recorded yes')],
          note=('From the test build', 'agents once read the database directly with full rights. Tomorrow every agent read goes through the doors from the first task.'))

    # 6. What is brought
    multi('what-we-bring', 'What we bring', 'Ground Zero', 'what comes to the hackathon and what is built there',
          'The rule', 'the database and data are reused. Every line of code is written new on Dec 21, on one Mac.',
          [('Brought', 'purple', [('Database file', '345 CVEs, 127 devices, 843 log lines', 'purple', 'db'), ('Data files', 'source pages, detection logs, crawl policy', 'gray', 'data'), ('Answer key', 'for the scorer only, never opened', 'red', 'key', True), ('Specs and amendments', '14 specs, 41 gaps as requirements', 'blue', 'lib'), ('Diagrams and plans', 'this package', 'amber', 'page')]),
           ('Built new on Dec 21', 'green', [('Services', 'Compose, seed, fleet API, tools, gateway', 'green', 'prof'), ('Agents and checks', 'Scout to Narrator, Gatekeeper, scorer', 'green', 'rules'), ('Analyst page', 'console with a live stream', 'amber', 'page'), ('Tests', 'with their own database', 'green', 'jev'), ('New recordings', 'one pass after the prompts are final', 'gray', 'rec'), ('Splunk parts', 'log load, dashboard, saved search', 'amber', 'spl')]),
           ('Left behind', 'red', [('Old code', 'nothing is copied', 'red', 'da', True), ('Old recordings', 'tied to the old prompts', 'gray', 'rec', True)])],
          lw=380, gap=110, chain=False, arrows=['starts from', None],
          bars=[('gk', 'To confirm with the organizers', 'whether the data files and the answer key count as "the DB", and whether a prepared repo with specs is allowed at 10:00 AM')],
          note=('Why', 'the test build showed where a one-day build loses time. The package carries those lessons in, without carrying code.'))
    # 8. Splunk in the demo
    multi('splunk', 'Splunk', 'Ground Zero', 'Splunk in the demo: the hunt, the dashboard and the rule',
          'The SOC\'s own tool', 'the demo ends in Splunk. Each row below is one thing that crosses from the run into Splunk and on to the analyst.',
          [('From the run', 'purple', [('Web logs', '843 lines, loaded once', 'purple', 'db'), ('Hunter', 'a search built from the card\'s indicators', 'teal', 'hunt'), ('Run rows', 'grades, cases, hits, decisions, score', 'purple', 'ledger'), ('Detection rule', 'the Sigma rule turned into SPL', 'teal', 'sigma')]),
           ('Splunk on the Mac', 'amber', [('Log index', 'same fields and line ids', 'amber', 'spl'), ('Hunt search', 'same hits as the stored logs', 'amber', 'spl'), ('Dashboard', 'exposure, hunt hits, Gatekeeper, score', 'amber', 'spl'), ('Saved search', 'switched off while a draft', 'amber', 'spl')]),
           ('What the analyst sees', 'green', [('Loaded once', 'a second load adds nothing', 'green', 'prof'), ('Hits on the page', 'and which search ran', 'amber', 'page'), ('Both exploits', 'one dashboard, a scenario filter', 'amber', 'page'), ('Approve on the page', 'only then it is switched on', 'amber', 'ana')])],
          lw=400, gap=150, chain=False, arrows=['load and send', 'shows'],
          gates=[('Slice 1 · gate 11:30 AM', 'Splunk starts, health check line'), ('Slice 4 · gate 4:55 PM', 'logs loaded, same hits'), ('Slice 7 · gate 6:50 PM', 'dashboard and an approved rule')],
          bars=[('gk', 'Never blocks a run', 'without a healthy Splunk the Hunter searches the stored logs, the page shows the SPL as text, and the run says so'),
                ('orch', 'A person decides', 'a rule is switched on in Splunk only when the analyst approves it on the page. Reject or undo switches it off')],
          note=('Not tested yet', 'Splunk\'s image is for Intel chips and has never run on this Mac. Its terms and settings are Nimi\'s to accept and fill in.'))
    # 9. The autonomous loop
    multi('autonomy', 'Autonomy', 'Ground Zero', 'it runs by itself: what each heartbeat watches, decides and does',
          'Nobody presses run', 'the Scout writes into the database on its own and nothing flows back. A heartbeat watches the database. Each row below is one kind of change, the decision it leads to, and what follows.',
          [('What a beat watches', 'purple', [('Stored entries', 'a newly exploited CVE the Scout stored', 'gray', 'data'), ('Stored pages', 'a new page for a CVE with a card', 'gray', 'data'), ('The fleet', 'a device joins or changes', 'purple', 'cyf'), ('Hunt results', 'a hit that contradicts a grade', 'teal', 'hunt'), ('Pending work', 'a decision a model left open', 'purple', 'ledger')]),
           ('What it decides', 'blue', [('Profiler: does it concern this fleet', 'exact product match, else Jev yes or no', 'green', 'prof'), ('Which card fields it touches', 'Librarian, Gatekeeper, Compactor', 'blue', 'lib'), ('Which cards the device needs', 'every open card, by rule', 'green', 'prof'), ('Re-check that device', 'by rule, once per contradiction', 'green', 'rules'), ('Try again', 'three times, then the analyst', 'amber', 'gk')]),
           ('What follows', 'green', [('A run starts by itself', 'or "not relevant", with the reason', 'blue', 'ledger'), ('Only affected grades change', 'the page goes through the Librarian', 'blue', 'lib'), ('Graded within two beats', 'no other case changes', 'green', 'prof'), ('Shown until settled', 'the page marks the contradiction', 'amber', 'page'), ('The rule path meanwhile', 'never a guess', 'green', 'rules')])],
          lw=420, gap=150, chain=False, arrows=['leads to', 'then'],
          gates=[('Every beat is recorded', 'also when nothing is new'), ('Rule first, then a typed answer', 'code acts, the Gatekeeper checks'), ('One run at a time', 'the rest wait in a queue')],
          bars=[('gk', 'Inside limits', 'the model budget is 0 until Nimi sets one, so answers come from recordings. Every loop has a cap. Nothing takes effect outside the system without the analyst'),
                ('orch', 'In the demo', 'the demo command only publishes a feed entry and watches. The beat is 10 seconds. Two unrelated CVEs arrive too, and the system turns them down')],
          note=('Switch', 'with autonomy off, beats are still recorded and nothing starts by itself.'))
    print('done')

    # 7. The two demo exploits
    multi('demo-scenarios', 'Demo exploits', 'Ground Zero', 'the two exploits of the demo: one pipeline, two scenarios',
          'A scenario is data', 'the demo command publishes its feed entry. Its pages, rule facts, recordings and logs are data. No code names it.',
          [('Exploit 1 · PHP2Shell', 'blue', [('CVE-2026-109618 and 109619', 'the main scenario, slices 1 to 5', 'blue', 'lib'), ('What decides exposure', 'version, settings, modules, reachability', 'blue', 'comp'), ('Where version matching fails', 'backported fix, blocking setting, hidden version', 'green', 'rules'), ('Test build result', '98% agreement, 0 wrongly confirmed, card 100%', 'red', 'scorer')]),
           ('Exploit 2 · Java4Shell', 'green', [('CVE-2026-114938', 'the second scenario, slice 6', 'blue', 'lib'), ('What decides exposure', 'Java release line, CPU feature, workaround flag', 'blue', 'comp'), ('What the demo shows', 'same Java version, other CPU, other grade', 'green', 'rules'), ('Test build result', '98% agreement, 0 wrongly confirmed, card 80%', 'red', 'scorer')])],
          lw=440, gap=200, arrows=['same code'],
          gates=[('Gate 5:35 PM', 'two identical offline runs, $0'), ('Gate 6:05 PM', 'score prints, PHP2Shell unchanged')],
          bars=[('gk', 'In both runs', 'the Gatekeeper rejects the planted claim, and the isolated scorer compares the grades with the hidden answer key'),
                ('orch', 'In the demo', 'each run starts by itself when its feed entry arrives: PHP2Shell live from 0:45, Java4Shell from recordings at 2:50. If the 6:05 PM gate is missed, PHP2Shell runs alone')],
          note=('Known gap', 'the Java4Shell card matched its reference on 80% in the test build, because its seeded pages leave out one disputed detail of the fix. Say it in the demo.'))
