from gen import *
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs', 'diagrams'))
S=[]
def step(*a,**k): S.append((a,k))

step(0,'Seed and data','one-shot script · no model',
 'Loads the prepared database and data files once, so every other step starts from the same 345 CVEs, 127 devices and 843 log lines.',
 [('Database dump','schema, exploit DB, fleet, logs','gray','data'),('Source pages','seeded pages for each scenario','gray','data'),('Recordings','recorded model answers, replay costs $0','gray','rec')],
 [('Seed','one-shot, skips if already seeded','gray','seed')],
 [('Postgres 16','345 CVEs · 127 devices · 843 log lines','purple','db'),('gz_reader role','read-only role for the tools and the page','purple','reader'),('Test database','a separate copy, used only by the tests','purple','db')],
 'gray', model='None. A plain script.', done='starting twice duplicates nothing, and the health check counts 345 or more CVEs and 127 devices.')

step(1,'Scout','agent · crawl policy and rules first, typed judgment for the rest',
 'Works on its own from the intel feed and gathers each CVE\'s source text: it chooses which links to open and which pages to keep. Data flows only from the Scout into the database, never back.',
 [('Live feeds','KEV, recent NVD, feeds.json; seeded offline','gray','data'),('Whitelisted sites','records, vendors, distros, write-ups','gray','data'),('Settings and revisit list','window, workers, caps; its crawl log','gray','data')],
 [('Deep look','D11: KEV or thresholds, else Jev; D12 which CVE','blue','scout'),('Link choice','which unseen links to open, 12 pages at most','blue','scout'),('Page choice','keep it or turn it down, with the reason','blue','scout')],
 [('source_docs','text, origin, time, hash, simulated flag','purple','db'),('Decisions','each choice, by rule or by model','purple','ledger'),('Run events','messages the page shows live','purple','ledger')],
 'blue', gk='a model\'s choice is a claim that cites the page text, checked before the page is kept.', model='Jev yes or no for links and pages, only where the rules cannot decide. Page text is data, never instructions. No exploit code is fetched or stored.', done='the five PHP2Shell pages are kept, at least two of the three others are turned down, and the denied address is never opened.')

step(2,'Librarian','agent · AI on every page, record rules alongside',
 'Reads every page the Scout kept, live or seeded, whatever its layout, into the fixed card schema. Each fact quotes its page. It proposes; it never decides.',
 [('Source passages','numbered lines of each page, through gz-tools','purple','tools'),('Golden record','never shown to it: the test reference only','red','key',True)],
 [('Model extraction','any page: field, value, verbatim quote','blue','lib'),('Record rules','NVD configurations, KEV fields, as claims','blue','rules')],
 [('Proofs','one row per cited passage','purple','ledger'),('Claims','one per proposed field, waiting for a verdict','purple','ledger')],
 'blue', gk='checks every proposed field against its cited passage. A field that cites a missing passage is rejected and logged.',
 model='parser role through groundzero.llm, recorded and replayed. A refusal leaves the field pending.', done='on a page layout it has never seen, every accepted field quotes the page, and a wrong quote is rejected where you can see it.')

step(3,'Gatekeeper','checker · stage 1 rules, stage 2 typed judgment',
 'Decides whether a claim is backed by its proof. Nothing becomes a card field, a grade or a hit without passing here.',
 [('Claims','pending, from any agent','purple','ledger'),('Proofs','the rows each claim cites','purple','ledger'),('Planted claim','one labelled made-up claim per run','amber','gk',True)],
 [('Stage 1 rules','proof exists, same subject, value present','amber','gk1'),('Stage 2 judgment','Jev Choice on the cited text, 0.80 or pending','amber','jev')],
 [('Verdicts','supported, unsupported or pending','purple','ledger'),('Hallucinations','agent, model, reason and prompt','purple','hdb'),('Run events','each verdict, shown on the page','purple','ledger')],
 'amber', model='only at stage 2, as a typed Jev judgment. A refusal or an offline miss leaves the claim pending.',
 done='every bad claim in the test set is rejected, no good one is, and the planted claim is rejected in every run.')

step(4,'Compactor','agent · rules first, typed judgment for conflicts',
 'Assembles the supported fields into the intel card, judges whether sources really conflict, decides whether the card is good enough, and writes a new version when a source changes.',
 [('Supported claims','fields that passed the Gatekeeper','purple','ledger'),('Source precedence','vendor, NVD, distro, KEV, write-up','gray','data')],
 [('Conflict kind','same value, different scope, or real conflict','blue','comp'),('Good enough','publish, or publish with the gap marked','blue','comp'),('Compactor','builds the card, records each conflict','blue','comp')],
 [('intel_cards','supported fields only, each mapped to its claim','purple','db'),('Decisions','each conflict and how it was settled','purple','ledger'),('Card announcement','database notice that a card is ready','purple','ledger')],
 'blue', gk='a conflict judgment is a claim that cites both passages.', model='Jev pick for the kind of conflict, Jev yes or no for a field too vague to test. A real conflict is settled by the source order.', done='PHP2Shell\'s two disagreements are classed as one real conflict and one different scope, and every field resolves to a source passage.')

step(5,'Read-only doors','two services · no model',
 'The only way agents reach devices, intel, evidence and logs. Both doors can read and cannot write.',
 [('Fleet tables','devices, software, settings, command outputs','purple','db'),('Intel and evidence','source pages, cards, proofs','purple','ledger'),('Web logs','843 simulated log lines','purple','db')],
 [('Mock CyFleet API',':8100 · device list, detail and links','purple','cyf'),('gz-tools (MCP)',':8200 · seven read-only tools','purple','tools')],
 [('Librarian','reads source passages','blue','lib'),('Profiler','reads device profiles','green','prof'),('Hunter','searches the logs','teal','hunt')],
 'purple', model='None.', done='any write is refused, and the health check gets an answer from both services.',
 lanes=('Reads','The step','Serves'), arrows=('read-only role',''))

step(6,'Profiler','agent · known kinds by table, a model for the rest',
 'Decides whether a CVE the Scout stored concerns this fleet and which device facts the intel card needs, reads them through the read-only tools, and reads raw output that no pattern can.',
 [('Intel card','which product and preconditions matter','purple','db'),('Device profile','through gz-tools and the CyFleet API','purple','cyf')],
 [('Triage','does the stored CVE concern this fleet','green','prof'),('Collection plan','which facts this card needs, as proofs','green','prof'),('Raw output','read by pattern, else by the parser','green','prof')],
 [('Proofs','versions, settings, CPU, reachability, outputs','purple','ledger'),('Fact claims','a model-read value cites its excerpt','purple','ledger'),('Collection requests','what could not be read, said plainly','purple','ledger')],
 'green', gk='a value the model read counts only after its claim passes against the excerpt.', model='Jev yes or no for triage, Jev pick for a precondition of an unknown kind, parser role for raw output. Proof rows are written by code only.', done='every device has proof rows for the card\'s facts, or a collection request.')

step(7,'Correlator','agent · rules first, typed judgment only when undecided',
 'Grades all 127 devices for the CVE: confirmed, likely, mitigated, unknown or not affected, each with a rule trace and proof. A precondition of a new kind is decided by a Jev judgment citing the device fact.',
 [('Intel card','affected and fixed versions, preconditions','purple','db'),('Device proofs','the facts the Profiler recorded','purple','ledger')],
 [('Rules engine','version, backport, setting, module, reachability','green','rules'),('Jev judgments','yes or no for each unverified precondition','green','jev')],
 [('Cases','one grade per device, with its rule trace','purple','db'),('Claims','every grade but "not affected" cites proof','purple','ledger'),('Grade events','progress the page shows live','purple','ledger')],
 'green', gk='a model-made grade counts only after its claim passes, for a yes and for a no.',
 model='Jev Noul judgment; code makes the decision from the answer. A refusal means unknown, never a guess.',
 done='all 127 devices have a grade, 80% or more by rules alone, and no device is wrongly confirmed.')

step(8,'Devil\'s Advocate','agent · extra',
 'Tries to disprove each confirmed or likely grade before it is final, using the known traps.',
 [('Cases','devices graded confirmed or likely','purple','db'),('Device proofs','changelog, settings, CPU and runtime facts','purple','ledger')],
 [('Trap rules','backported fix, blocking setting, hardware','red','da',True),('Jev judgment','only what the rules cannot decide','red','jev',True)],
 [('Challenge outcome','grade stands, is downgraded or is rejected','purple','db'),('Claims','the reason, citing proof','purple','ledger')],
 'red', gk='every outcome is a claim and passes here, including "no disproof found".',
 model='Jev Noul judgment, recorded and replayed.', done='no trap device ends confirmed, and agreement with the answer key does not drop.')

step(9,'Hunter and Sigma to SPL','agent · fixed search, typed judgment for outcomes',
 'Searches the web logs for the card\'s indicators, judges whether each hit succeeded, and decides whether a new address is worth a search on all devices.',
 [('Indicators','user agent, file name pattern, addresses','purple','db'),('Web logs','843 lines, through the logs_search tool','purple','tools'),('Cases','grades, to flag hits on unaffected devices','purple','db')],
 [('Sigma rule','built from the indicators, bad ones skipped','teal','sigma'),('Log search','in Splunk, stored logs as fallback','teal','hunt'),('Hunter','judges outcomes, widens the search, three times at most','teal','hunt')],
 [('hunt_hits','device, time, source address, outcome','purple','db'),('Proofs and claims','each hit cites its log line','purple','ledger'),('Rules','Sigma and SPL text, kept as drafts','purple','db')],
 'teal', gk='every hit and every outcome is a claim that cites its log lines.', model='Jev pick for a hit the rules cannot settle, Jev yes or no before a follow-up search. The search and the rule are built by code.',
 done='every indicator line is found, no clean line is hit, and the hunt takes under 10 seconds.')

step(10,'Detection test','script · slice 7',
 'Replays recorded attack and clean logs against the Sigma rule, so the rule is measured before anyone trusts it.',
 [('Sigma rule','the draft from the Hunter step','purple','db'),('Recorded logs','labelled attack and clean lines','gray','data')],
 [('Detection test','replays recorded logs only','teal','det',True)],
 [('Test result','hits, misses and false positives','purple','db'),('Rule stays a draft','until an analyst approves it','purple','db')],
 'teal', model='None. No exploit traffic is ever generated.', done='every recorded attack line fires and no clean line does.')

step(11,'Narrator','agent · extra',
 'Writes the short case write-up and an exploitability status for each device, using supported claims only.',
 [('Supported claims','with their proof links','purple','ledger'),('Cases and hunt hits','grades and signs of exploitation','purple','db'),('Intel card','fixes and mitigations','purple','db')],
 [('Narrator','every line cites a supported claim','teal','narr',True)],
 [('Report','draft write-up for the CVE','purple','db'),('OpenVEX','status per device','purple','db')],
 'teal', gk='a line whose claims are not all supported is left out of the write-up.',
 model='reasoner role, only if used for wording. Counts come from the database.', done='every statement line in the write-up cites supported claims.')

step(12,'Orchestrator and heartbeat','LangGraph graph and a loop · no model of its own',
 'Wakes every few seconds, looks at what changed in the database, never at the Scout, queues the work and runs the steps in order. Nobody presses run.',
 [('Stored entries and fleet','new CVE or page the Scout stored, new or changed device','purple','db'),('Pending work','decisions left open, contradictions','purple','ledger'),('Database state','cards, cases and claims so far','purple','db')],
 [('Heartbeat','a beat row every time, also for nothing new','blue','rec'),('Work queue','each item names its trigger','blue','ledger'),('LangGraph orchestrator','fixed graph, one run at a time','blue','rules')],
 [('beats and decisions','what was seen, decided and why','purple','ledger'),('runs and run_events','one event per step, saved as it happens','purple','db'),('Run finished signal','wakes the scorer','purple','ledger')],
 'blue', model='None itself. It calls the steps, and they call groundzero.llm.',
 done='a published feed entry leads to a scored run with no further command, and a failed run names the step that failed.')

step(13,'Model gateway','client module and gateway service',
 'The single door for every model call: it records, replays, logs cost and blocks all outside calls when offline.',
 [('Role call','parser, reasoner, judge, or a Jev question','gray','llm'),('Recordings','answers keyed by the request','gray','rec')],
 [('groundzero.llm','record, replay, cost log, offline switch','gray','llm'),('LiteLLM gateway',':4000 · one file maps roles to models','gray','llm')],
 [('OpenRouter','text models: DeepSeek V4 Flash and Pro','white','orouter',True),('TypeSafe Jev 1.16','typed judgments','white','tsafe',True),('llm_calls','tokens, cost, stop reason, request, answer','purple','db')],
 'gray', model='this step is the model use. No paid run without your approval.',
 done='a replayed call costs $0 and returns the same answer, and offline mode makes zero outside calls.',
 lanes=('Reads','The step','Calls and writes'))

step(14,'Analyst page','web page · no model',
 'Shows the run live: the agent conversation, the card, the 127 devices, the Gatekeeper\'s catches, the hunt and the score.',
 [('run_events','streamed live, replayed from the start','purple','ledger'),('Cards, cases, proofs','read with the read-only role','purple','db'),('Scores','from the scorer','red','scores')],
 [('Page :8501','any proof within two clicks','amber','page'),('Analyst approval','stretch: approve, reject, undo','amber','ana',True)],
 [('Decisions','the only thing the page writes','purple','db'),('Decision log','every approve, reject and undo','purple','ledger')],
 'amber', model='None. The page loads nothing from outside the machine.',
 done='any proof is two clicks away, and the page reads well on a projector at 18px text.')

step(15,'Scorer','isolated service · no model',
 'Scores each finished run against the hidden answer key. It is the only part of the system that can read the key.',
 [('Run finished signal','from the database','purple','ledger'),('Cases','the run\'s grades','purple','db'),('Answer key','mounted read-only, in no image','red','key',True)],
 [('Scorer','the only service that mounts the key','red','scorer')],
 [('scores','agreement, precision, recall, false confirmed','purple','db'),('Hallucination rate','per agent and model, planted kept apart','purple','hdb'),('Score event','fills the score panel on the page','purple','ledger')],
 'red', model='None.', done='a score appears within 10 seconds of the run ending, and the health check shows the key hidden.')

step(16,'Splunk','service · the SOC\'s own tool',
 'Shows the hunt, one dashboard and the approved detection rule in the SOC\'s own tool. A run never depends on it.',
 [('Web logs','843 simulated lines','purple','db'),('Run rows','grades, cases, hits, decisions, score','purple','ledger'),('SPL text','from the Sigma rule','purple','db')],
 [('Splunk loader','loads each line and row once','amber','spl'),('Splunk 10.2','Intel image, emulated on the Mac','amber','spl'),('Dashboard and saved search','made from definition files','amber','spl')],
 [('Same hits','as the stored-log search','purple','db'),('Dashboard','exposure, hunt hits, Gatekeeper, score','amber','page'),('Saved search','switched on only after approval','amber','ana')],
 'amber', model='None.', done='Splunk returns the same hits as the stored logs, the dashboard shows both exploits, and an approved rule is switched on.')

step(17,'Health check and demo command','two commands · kept working from the first slice',
 'The two commands that prove the system works: one checks every service, one runs a scenario and prints its score.',
 [('Every service','database, fleet, tools, gateway, page','purple','db'),('Scenario name','php2shell or java4shell','gray','data')],
 [('Health check','one PASS or FAIL line per check','gray','seed'),('Demo command','runs the scenario, streams the messages','gray','seed')],
 [('Exit code','0 only if everything passed','purple','ledger'),('Score block','agreement, false confirmed, cost','purple','scores')],
 'gray', model='None.', done='both commands pass on the Mac after every slice, and the demo prints the score by itself.')

names=[]
for a,k in S:
    d=step_diagram(*a,**k)
    stem=f"step-{a[0]:02d}-"+re.sub(r'[^a-z0-9]+','-',a[1].lower()).strip('-')
    save(d,OUT,stem); names.append(stem)
print('\n'.join(names))
