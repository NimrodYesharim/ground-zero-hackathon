from gen import *
OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs', 'diagrams'))
LWd, GAPd = 262, 180
lanes=[
 ('1   Sources','gray',[('Seeded source pages','advisory, CVE record, KEV, distro notes','gray','data'),('Public feeds','online only, allow and deny list','white','scout',True),('Fleet','127 devices, 244 links, via CyFleet API','purple','cyf'),('Web logs','843 simulated log lines','purple','db')]),
 ('2   Intel','blue',[('Exploit DB','345 CVEs and exploit events','purple','db'),('source_docs','page text, origin, hash','purple','db'),('intel_cards','supported fields only','purple','db')]),
 ('3   Evidence ledger','purple',[('proofs','passages, device facts, log lines','purple','ledger'),('claims','statement, value, cited proofs, verdict','purple','ledger'),('hallucinations','rejected claims with reason and prompt','purple','hdb'),('llm_calls','tokens, cost, request and answer','purple','db')]),
 ('4   Decisions','green',[('cases','one grade per device and CVE','green','rules'),('hunt_hits','success or attempt, per log line','teal','hunt'),('rules','Sigma and SPL, drafts','teal','sigma'),('reports','write-up and OpenVEX, drafts','teal','narr',True)]),
 ('5   Analyst and score','amber',[('run_events','live stream to the page','amber','page'),('Decision log','approve, reject, undo','amber','ana',True),('scores','agreement, false confirmed','red','scores'),('Answer key','scorer only, in no image','red','key',True)]),
]
rows=4; body=rows*BH+(rows-1)*BG; lane_h=32+22+body+22
W=40+5*LWd+4*GAPd+40; y0=140; y=y0+lane_h+22; H=y+62*3+44+30
d=D('Data flow',W,H)
d.title('Ground Zero','data flow: what each step reads and writes, left to right')
d.zone(20,76,W-40,H-96,'One Postgres database','every step writes rows; nothing passes between agents except through these tables')
ids=[]
for i,(t,p,boxes) in enumerate(lanes):
    x=40+i*(LWd+GAPd); lid=d.lane(t,p,x,y0,LWd,lane_h); ids.append(lid)
    for j,b in enumerate(boxes):
        tt,s,bp,ic=b[:4]; dashed=len(b)>4 and b[4]
        d.box(lid,tt,s,bp,ic,14,32+22+j*(BH+BG),LWd-28,BH,dashed)
labels=['Scout','Librarian, Profiler','Correlator, Hunter','Narrator, Scorer']
for i,l in enumerate(labels):
    d.e(ids[i],ids[i+1],l,'exitX=1;exitY=0.5;entryX=0;entryY=0.5;')
d.bar('orch','LangGraph orchestrator','runs the steps in a fixed order, one run at a time, and saves an event for each step',40,y,W-80); y+=62
d.bar('gk','Gatekeeper','a claim becomes a card field, a grade or a hit only after its cited proof checks out; rejected claims go to hallucinations',40,y,W-80); y+=62
d.bar('llm','groundzero.llm','every model call is recorded and replayed; offline mode uses seeded pages and recordings only',40,y,W-80); y+=62
d.note('Read-only rule','agents read through gz-tools and the CyFleet API. Only deterministic code writes proofs. Only the scorer reads the answer key.',46,y,W-92,40)
save(d,OUT,'data-flow')
import shutil
t=open(SRC).read()
a='full flow, hackathon build (Dec 2026): one Compose stack on the demo Mac'; b='full flow, hackathon build (Dec 21, 2026): one Compose stack on the Mac'
c='built on Windows, demonstrated on Apple silicon'; e='built and demonstrated on one Apple silicon Mac'
assert a in t and c in t
open(OUT+'/full-flow.drawio','w').write(t.replace(a,b).replace(c,e)); render(OUT+'/full-flow.drawio',OUT+'/full-flow.png',3)
