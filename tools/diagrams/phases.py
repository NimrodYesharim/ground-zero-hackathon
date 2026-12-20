from more import multi
# Overview: the two phases and the one-way boundary
multi('two-phases', 'Two phases', 'Ground Zero', 'two phases: autonomous OSINT fills the intel database, then exposure, hunt and Splunk read it',
      'One way', 'phase 1 scrapes the internet into the intel database with no human hand. Phase 2 watches the database. Nothing flows back to the Scout.',
      [('The internet', 'gray', [('CISA KEV', 'newly exploited CVEs', 'gray', 'data'), ('NVD and CVE.org', 'records and their references', 'gray', 'data'), ('Whitelisted sites', 'vendors, distros, lists, researchers', 'gray', 'data'), ('Advisory feeds', 'listed in feeds.json', 'gray', 'data')]),
       ('Phase 1 · Autonomous OSINT', 'blue', [('Scout', 'new CVEs, digs into the whitelist, revisits', 'blue', 'scout'), ('Librarian', 'reads any page with AI, quotes each fact', 'blue', 'lib'), ('Gatekeeper', 'rejects a quote not on the page', 'amber', 'gk1'), ('Compactor', 'a versioned intel card', 'blue', 'comp')]),
       ('Intel database', 'purple', [('source_docs', 'every page, live or simulated', 'purple', 'db'), ('claims and proofs', 'each fact, its quote, its verdict', 'purple', 'ledger'), ('intel_cards', 'versioned as sources change', 'purple', 'db'), ('hallucinations', 'rejected facts with the prompt', 'purple', 'hdb')]),
       ('Phase 2 · Exposure and hunt', 'green', [('Triage · Profiler', 'does this CVE concern our fleet', 'green', 'prof'), ('Correlator', 'grades 127 devices, rules first', 'green', 'rules'), ('Hunter', 'searches the logs in Splunk', 'teal', 'hunt'), ('Scorer', 'the two scored scenarios', 'red', 'scorer')]),
       ('Splunk and the analyst', 'amber', [('Splunk dashboard', 'exposure, hits, Gatekeeper, score', 'amber', 'spl'), ('Saved search', 'the rule, off until approved', 'amber', 'spl'), ('Analyst page', 'live intel, freshness, settings', 'amber', 'page'), ('Approve', 'a person switches the rule on', 'amber', 'ana')])],
      lw=300, gap=90, chain=False, arrows=['scrape', 'write', 'watched', 'send'],
      bars=[('orch', 'The boundary is the database', 'phase 1 only writes into it, phase 2 only reads it. A heartbeat wakes phase 2 when the Scout stores something new'),
            ('gk', 'Proof on both sides', 'a fact, a grade, a hit or a model decision counts only after the Gatekeeper checks its proof')],
      note=('Safety net', 'offline, phase 1 reads seeded pages and models replay recordings; PHP2Shell and Java4Shell are the scored, seeded scenarios.'))
# Phase 1 in detail
multi('phase-1-osint', 'Phase 1', 'Ground Zero', 'phase 1, autonomous OSINT: from the internet to a checked intel card, with no human hand',
      'Keeps itself up to date', 'the Scout runs on its own schedule and goes back to every feed, record and page it kept. A changed page makes a new card version.',
      [('What drives it', 'gray', [('Live feeds', 'KEV, recent NVD, feeds.json', 'gray', 'data'), ('Whitelist', 'the sites it may dig into', 'gray', 'data'), ('Settings', 'window, workers, models, caps', 'gray', 'data'), ('Revisit list', 'its own crawl log', 'gray', 'rec')]),
       ('Scout decides', 'blue', [('D11 · Deep look?', 'KEV or thresholds, else Jev', 'blue', 'scout'), ('D12 · Which CVE?', 'one id by rule, else a Jev pick', 'blue', 'scout'), ('D3 · Which links?', 'whitelist first, then Jev', 'blue', 'scout'), ('D2 · Keep the page?', 'CVE named, else Jev', 'blue', 'scout')]),
       ('Read and check', 'blue', [('Librarian', 'any page, fixed card schema, a quote per fact', 'blue', 'lib'), ('Stage 1 · quote check', 'the quote must be on the page', 'amber', 'gk1'), ('Stage 2 · Jev', 'supports, contradicts or says nothing', 'amber', 'jev'), ('Compactor', 'D4 conflicts, D5 gaps, card version', 'blue', 'comp')]),
       ('Intel database', 'purple', [('source_docs', 'address, time, hash, live or simulated', 'purple', 'db'), ('claims and proofs', 'every fact and its verdict', 'purple', 'ledger'), ('intel_cards', 'versions, each naming its sources', 'purple', 'db'), ('Freshness', 'counts, last fetch, last change', 'purple', 'page')])],
      lw=340, gap=100, chain=True, arrows=['drives', 'kept pages', 'supported facts'],
      bars=[('gk', 'Fetch rules', 'http or https only, no private address, the deny list, the whitelist, caps. A model never widens what may be fetched. Code is dropped from pages'),
            ('orch', 'Settings on the page', 'publish window, workers, feeds, intervals, thresholds, caps and the model per role; each change logged')],
      note=('No hand in it', 'nobody pastes, picks or presses anything. Every fetch and model call is recorded, so a rehearsal replays offline.'))
# Phase 2 in detail
multi('phase-2-exposure', 'Phase 2', 'Ground Zero', 'phase 2, exposure and hunt: from a card in the database to grades, hits and Splunk',
      'Watches the database', 'a heartbeat sees a new entry, a new card version or a changed device, and starts the work. It never calls the Scout.',
      [('From the database', 'purple', [('Stored entry', 'a new CVE from phase 1', 'purple', 'db'), ('Card version', 'new, or changed fields', 'purple', 'db'), ('Fleet', '127 devices via CyFleet', 'purple', 'cyf'), ('Web logs', '843 lines', 'purple', 'db')]),
       ('Devices', 'green', [('D1 · Triage', 'does this CVE concern our fleet', 'green', 'prof'), ('Profiler', 'D6 facts to collect, D7 raw output', 'green', 'prof'), ('Correlator', 'rules first, Jev for the rest', 'green', 'rules'), ('Planted claim', 'caught by the Gatekeeper', 'amber', 'gk')]),
       ('Hunt', 'teal', [('Hunter', 'D8 outcome, D9 follow-up, D10 contradiction', 'teal', 'hunt'), ('Sigma to SPL', 'the detection rule', 'teal', 'sigma'), ('Splunk search', 'stored logs when Splunk is down', 'amber', 'spl')]),
       ('Splunk and the analyst', 'amber', [('Dashboard', 'both exploits and the live CVEs', 'amber', 'spl'), ('Saved search', 'off until approved', 'amber', 'spl'), ('Analyst page', 'queue, proofs, decisions', 'amber', 'page'), ('Scorer', 'hidden key, scored scenarios only', 'red', 'scorer')])],
      lw=340, gap=100, chain=True, arrows=['heartbeat', 'grades', 'hits and rules'],
      bars=[('gk', 'Only what changed', 'a new card version re-grades only the devices that rest on a changed field'),
            ('orch', 'Splunk never blocks', 'without a healthy Splunk the Hunter searches the stored logs and the run says so')],
      note=('Live or scored', 'live CVEs show the Gatekeeper counts; PHP2Shell and Java4Shell also show a score against the hidden key.'))
