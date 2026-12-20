"""Full flow and data flow for the two-phase design (autonomous OSINT, one-way stream)."""
from gen import *
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs', 'diagrams'))

def lanes_diagram(stem, name, subtitle, zone_rest, lanes, labels, bars, note, LWd=300, GAPd=200):
    rows = max(len(l[2]) for l in lanes); body = rows*BH+(rows-1)*BG; lane_h = 32+22+body+22
    W = 40+len(lanes)*LWd+(len(lanes)-1)*GAPd+40; y0 = 140; y = y0+lane_h+22; H = y+62*len(bars)+44+30
    d = D(name, W, H)
    d.title('Ground Zero', subtitle)
    d.zone(20, 76, W-40, H-96, 'One Compose stack on the Mac', zone_rest)
    ids = []
    for i, (t, p, boxes) in enumerate(lanes):
        x = 40+i*(LWd+GAPd); lid = d.lane(t, p, x, y0, LWd, lane_h); ids.append(lid)
        for j, b in enumerate(boxes):
            tt, s, bp, ic = b[:4]
            d.box(lid, tt, s, bp, ic, 14, 32+22+j*(BH+BG), LWd-28, BH, len(b) > 4 and b[4])
    for i, l in enumerate(labels):
        d.e(ids[i], ids[i+1], l, 'exitX=1;exitY=0.5;entryX=0;entryY=0.5;')
    for k, b, r in bars:
        d.bar(k, b, r, 40, y, W-80); y += 62
    d.note(note[0], note[1], 46, y, W-92, 40)
    save(d, OUT, stem)

if __name__ == '__main__':
    lanes_diagram('full-flow', 'Full flow', 'full flow: phase 1 scrapes the internet into the database, phase 2 turns it into exposure, hunts and Splunk',
        'the live web, OpenRouter and TypeSafe are outside it; offline, seeded pages and recorded answers stand in',
        [('1   Internet', 'gray', [('Live KEV and NVD', 'new CVEs in the publish window', 'gray', 'src'),
                                   ('Advisory feeds', 'listed in feeds.json', 'gray', 'src'),
                                   ('Whitelisted sites', 'the crawl policy allow list', 'gray', 'src'),
                                   ('Seeded pages', 'offline safety net, PHP2Shell, Java4Shell', 'gray', 'data', True)]),
         ('2   Phase 1 · autonomous OSINT', 'blue', [('Scout', 'deep look? which CVE? which links? keep?', 'blue', 'scout'),
                                   ('Librarian', 'AI reads any page, a quote per fact', 'blue', 'lib'),
                                   ('Gatekeeper', 'quote on the page, then Jev', 'amber', 'gk1'),
                                   ('Compactor', 'card versions, source conflicts', 'blue', 'comp')]),
         ('3   Postgres', 'purple', [('intel_cards', 'versioned, supported fields only', 'purple', 'db'),
                                   ('Evidence ledger', 'proofs, claims, hallucinations', 'purple', 'ledger'),
                                   ('Fleet', '127 devices, via the CyFleet API', 'purple', 'cyf'),
                                   ('Web logs', '843 lines', 'purple', 'db')]),
         ('4   Phase 2 · exposure and hunt', 'green', [('Triage', 'Profiler: does it concern our fleet?', 'green', 'prof'),
                                   ('Correlator', 'rules first, Jev for the rest', 'green', 'rules'),
                                   ("Devil's Advocate", 'proof that a grade is wrong?', 'green', 'da', True),
                                   ('Hunter', 'log hits, Sigma to SPL', 'teal', 'hunt'),
                                   ('Narrator', 'write-up and OpenVEX', 'teal', 'narr', True)]),
         ('5   SOC', 'amber', [('Analyst page', 'live run, settings, approve or reject', 'amber', 'page'),
                                   ('Splunk', 'hunt, dashboard, saved search', 'amber', 'spl'),
                                   ('Scorer', 'scenarios only, answer key', 'red', 'scorer'),
                                   ('Recorded example', 'replay a live session at $0', 'amber', 'rec', True)])],
        ['crawl, whitelist only', 'writes only, one way', 'heartbeat, read-only tools', 'grades, hits, drafts'],
        [('orch', 'Heartbeat and LangGraph orchestrator', 'watches the database only; a new card or card version starts triage; one run at a time'),
         ('llm', 'Model gateway', 'LiteLLM to OpenRouter for prose, TypeSafe Jev for typed judgments; every call recorded, replay offline at $0')],
        ('Rules', 'nothing reads back into the Scout. Agents read through read-only tools. A rule goes live only on the analyst\'s approval. Only the scorer reads the answer key.'))

    lanes_diagram('data-flow', 'Data flow', 'data flow: what each step reads and writes, left to right',
        'every step writes rows; nothing passes between agents except through these tables',
        [('1   Sources', 'gray', [('Live web', 'KEV, NVD, feeds, whitelisted sites', 'white', 'src'),
                                  ('Seeded source pages', 'offline safety net', 'gray', 'data', True),
                                  ('Fleet', '127 devices, 244 links, via CyFleet API', 'purple', 'cyf'),
                                  ('Web logs', '843 simulated log lines', 'purple', 'db')]),
         ('2   Intel', 'blue', [('Crawl log, revisit list', "the Scout's own, never read downstream", 'purple', 'scout'),
                                  ('source_docs', 'page text, origin, hash, version', 'purple', 'db'),
                                  ('intel_cards', 'versioned, supported fields only', 'purple', 'db'),
                                  ('Exploit DB', '345 CVEs and exploit events', 'purple', 'db')]),
         ('3   Evidence ledger', 'purple', [('proofs', 'passages, device facts, log lines', 'purple', 'ledger'),
                                  ('claims', 'statement, quote, cited proofs, verdict', 'purple', 'ledger'),
                                  ('hallucinations', 'rejected claims with reason and prompt', 'purple', 'hdb'),
                                  ('llm_calls', 'tokens, cost, request and answer', 'purple', 'db')]),
         ('4   Decisions', 'green', [('cases', 'one grade per device and CVE', 'green', 'rules'),
                                  ('hunt_hits', 'success or attempt, per log line', 'teal', 'hunt'),
                                  ('rules', 'Sigma and SPL, drafts', 'teal', 'sigma'),
                                  ('reports', 'write-up and OpenVEX, drafts', 'teal', 'narr', True)]),
         ('5   Analyst and score', 'amber', [('run_events', 'live stream to the page', 'amber', 'page'),
                                  ('Decision log', 'approve, reject, undo, settings changes', 'amber', 'ana'),
                                  ('scores', 'scenarios only; live runs show counts', 'red', 'scores'),
                                  ('Answer key', 'scorer only, in no image', 'red', 'key', True)])],
        ['Scout, Librarian, Compactor', 'Gatekeeper', 'Profiler, Correlator, Hunter', 'Narrator, page, Scorer'],
        [('orch', 'Heartbeat and LangGraph orchestrator', 'watches the database only and queues triage for each new card or version'),
         ('gk', 'Gatekeeper', 'a claim becomes a card field, a grade or a hit only after its quote and cited proof check out; rejected claims go to hallucinations'),
         ('llm', 'Model gateway', 'every model call is recorded and replayed; offline mode uses seeded pages and recordings only')],
        ('One way', 'phase 1 writes intel, phase 2 reads it; no table flows back into the Scout. Only deterministic code writes proofs.'))
