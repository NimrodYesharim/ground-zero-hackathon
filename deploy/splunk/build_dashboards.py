"""Writes the two Dashboard Studio definitions in deploy/splunk/dashboards/ (docs/13, spec 015).

Run once after a change: python deploy/splunk/build_dashboards.py. The JSON files are what Splunk gets at
start (groundzero.splunk.setup). No scenario, CVE or product is named here: every picker and table reads
them from the rows.
"""
from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).parent / "dashboards"
GRADE_COLORS = {"confirmed": "#E5484D", "likely": "#F5A623", "unknown": "#8B8D98", "mitigated": "#3E8EF7",
                "not_affected": "#30A46C"}
STATE_COLORS = [{"match": "working", "value": "#3E8EF7"}, {"match": "done", "value": "#30A46C"},
                {"match": "rejected", "value": "#E5484D"}, {"match": "idle", "value": "#3A3B42"}]
ALL_TIME = {"earliest": "0", "latest": "now"}
LOGO = "/en-US/static/app/groundzero/gz_logo_light.png"
# Splunk Web extracts only the fields a base search names, so every base search ends with this explicit table
FIELDS = ("_time event_key rev sent_at sourcetype scenario run_id latest_run cve_id device hostname os device_type exposure "
          "grade exposed decided_by variant reason rule_trace collect facts approved log_id src_ip indicator "
          "outcome path status claim_id agent model statement verdict stage planted agreement precision recall "
          "false_confirmed keyed_devices rule_id state saved_search spl tp fp attack_lines clean_lines splunk_equals_stored "
          "kind feed name vendor product deep_look why pages in_kev cvss date_added card_version changed fixed question "
          "action seconds started mode step search_backend order cites date origin note ours approx domain kept seeded "
          "card_action whats_new times_seen cost_grade cost_grade_live tokens_grade cost_checks cost_checks_live cost_hunt cost_hunt_live "
          "cost_intel cost_intel_live cost_total cost_total_live phase role replayed tokens_in tokens_out cost_usd live_price_usd latency_ms")
TABLE = " | table " + FIELDS


class Dash:
    def __init__(self, title: str, description: str, height: int):
        self.d = {"title": title, "description": description, "inputs": {}, "visualizations": {}, "dataSources": {},
                  "defaults": {"dataSources": {"ds.search": {"options": {"queryParameters": ALL_TIME}}}},
                  "layout": {"type": "absolute", "options": {"width": 1920, "height": height, "display": "auto-scale"},
                             "structure": [], "globalInputs": []}}

    def base(self, key: str, query: str, refresh: str = "5s") -> None:
        self.d["dataSources"][key] = {"type": "ds.search", "name": key,
                                      "options": {"query": query, "queryParameters": ALL_TIME, "refresh": refresh,
                                                  "refreshType": "delay"}}

    def chain(self, key: str, extend: str, query: str) -> None:
        self.d["dataSources"][key] = {"type": "ds.chain", "name": key, "options": {"extend": extend, "query": query}}

    def viz(self, key: str, vtype: str, pos: tuple[int, int, int, int], ds: str | None = None, title: str = "",
            options: dict | None = None, context: dict | None = None, handlers: list | None = None,
            description: str = "") -> None:
        v: dict = {"type": vtype, "options": options or {}}
        if title:
            v["title"] = title
        if description:
            v["description"] = description
        if ds:
            v["dataSources"] = {"primary": ds}
        if context:
            v["context"] = context
        if handlers:
            v["eventHandlers"] = handlers
        self.d["visualizations"][key] = v
        x, y, w, h = pos
        self.d["layout"]["structure"].append({"item": key, "type": "block", "position": {"x": x, "y": y, "w": w, "h": h}})

    def dropdown(self, key: str, token: str, title: str, ds: str, default: str | None, statics: list | None) -> None:
        opts: dict = {"token": token}
        ctx: dict = {"formattedConfig": {"number": {"prefix": ""}},
                     "label": '> primary | seriesByName("label") | renameSeries("label") | formatByType(formattedConfig)',
                     "value": '> primary | seriesByName("value") | renameSeries("value") | formatByType(formattedConfig)'}
        if statics:
            opts["items"] = ">frame(label, value) | prepend(formattedStatics) | objects()"
            ctx["formattedStatics"] = ">statics | formatByType(formattedConfig)"
            ctx["statics"] = statics
        else:
            opts["items"] = ">frame(label, value) | objects()"
            opts["selectFirstSearchResult"] = True
        if default is not None:
            opts["defaultValue"] = default
        self.d["inputs"][key] = {"type": "input.dropdown", "title": title, "options": opts, "context": ctx,
                                 "dataSources": {"primary": ds}}
        self.d["layout"]["globalInputs"].append(key)

    def logo(self, key: str = "t_logo", pos: tuple[int, int, int, int] = (20, 8, 200, 37)) -> None:
        """The Ground Zero logo in place of the name: the orange and grey version reads on light and dark."""
        self.viz(key, "splunk.image", pos, options={"src": LOGO, "preserveAspectRatio": True})

    def text(self, key: str, md: str, pos: tuple[int, int, int, int], size: int = 14) -> None:
        self.viz(key, "splunk.markdown", pos, options={"markdown": md, "fontSize": "custom", "customFontSize": size})


def single(d: Dash, key: str, ds: str, title: str, pos, under: str = "", color: str | None = None,
           ctx_colors: list | None = None) -> None:
    opts: dict = {"majorFontSize": 44, "underLabel": under}
    if color:
        opts["majorColor"] = color
    ctx = None
    if ctx_colors:
        opts["backgroundColor"] = "> majorValue | matchValue(stateColors)"
        ctx = {"stateColors": ctx_colors}
    d.viz(key, "splunk.singlevalue", pos, ds, title, opts, ctx)


def table(d: Dash, key: str, ds: str, title: str, pos, handlers=None, grade_col: str | None = None, rows: int = 10,
          description: str = "") -> None:
    opts: dict = {"count": rows}
    ctx: dict = {}
    if grade_col:
        opts["columnFormat"] = {grade_col: {"rowBackgroundColors": f'> table | seriesByName("{grade_col}") | matchValue(gradeColors)'}}
        ctx["gradeColors"] = [{"match": k, "value": v} for k, v in GRADE_COLORS.items()] + \
            [{"match": "hit: success", "value": "#B42318"}, {"match": "hit: attempt", "value": "#7A5AF8"}]
    d.viz(key, "splunk.table", pos, ds, title, opts, ctx or None, handlers, description)


# ============================================================================================ dashboard 1
def live() -> dict:
    d = Dash("Live", "How open the organization is to exploited CVEs, and whether we can see the attack. "
             "Latest run of every scenario; every number comes from our database.", 2910)
    d.base("ds_scen", 'index=gz_runs sourcetype="gz:run" | stats count by scenario | eval label=scenario, value=scenario '
           '| table label value', "60s")
    d.dropdown("in_scen", "scenario", "Scenario", "ds_scen", "*", [["All"], ["*"]])
    # one base search: the newest row per key, the latest run of each scenario
    d.base("ds_b", 'index=gz_runs sourcetype!="gz:llm" | sort 0 - sent_at | dedup event_key '
                   '| eval scenario=coalesce(scenario, "live") '
                   '| eventstats max(eval(if(sourcetype="gz:run", run_id, null()))) AS latest_run by scenario '
                   '| where isnull(run_id) OR run_id=latest_run | search scenario="$scenario$"' + TABLE)
    d.base("ds_llm", 'index=gz_runs sourcetype="gz:llm" | sort 0 - sent_at | dedup event_key | eval scenario=coalesce(scenario, "intel") '
                     '| search scenario="$scenario$"' + TABLE, "5s")
    case = '| search sourcetype="gz:case"'
    # ---- row A: how open are we
    y = 60
    d.logo(pos=(20, 10, 200, 37))
    d.text("t_title", "## How open are we to exploited CVEs", (240, 8, 1080, 50), 22)
    tiles = [
        ("a_exposed", f'{case} exposed="true" | stats dc(device) AS exposed', "Devices exposed", "confirmed or likely", "#E5484D"),
        ("a_share", f'{case} | stats dc(device) AS fleet dc(eval(if(exposed="true", device, null()))) AS ex | eval share=round(100*ex/fleet, 0)."%" | fields share',
         "Share of the fleet", "exposed ÷ devices graded", None),
        ("a_rules", f'{case} | stats count AS n count(eval(decided_by="rule")) AS r | eval share=round(100*r/n, 0)."%" | fields share',
         "Decided by rules", "grades with no model call", "#30A46C"),
        ("a_unknown", f'{case} grade="unknown" | stats dc(device) AS n', "Unknown", "a fact to collect", "#8B8D98"),
        ("a_cves", f'{case} exposed="true" | stats dc(cve_id) AS n', "Exploited CVEs hitting us", "with an exposed device", None),
        ("a_cover", '| search sourcetype="gz:case" OR sourcetype="gz:rule" | eval ex=if(sourcetype="gz:case" AND exposed="true", 1, 0), '
                    'on=if(sourcetype="gz:rule" AND state="enabled", 1, 0) | stats max(ex) AS ex max(on) AS on by cve_id | where ex=1 '
                    '| stats sum(on) AS covered count AS n | eval coverage=covered." of ".n | fields coverage',
         "Rule coverage", "exposed CVEs with an enabled rule", None),
        ("a_seen", '| search sourcetype="gz:hit" | stats count AS hits sum(eval(if(outcome="success", 1, 0))) AS ok '
                   '| eval seen=hits." (".ok." success)" | fields seen', "Attacks seen", "log lines the hunt found", "#E5484D"),
    ]
    w = 1880 // 8
    for i, (k, q, t, u, c) in enumerate(tiles):
        d.chain(f"ds_{k}", "ds_b", q)
        single(d, k, f"ds_{k}", t, (20 + i * w, y, w - 10, 130), u, c)
    d.chain("ds_a_cost", "ds_llm", '| stats sum(cost_usd) AS paid sum(live_price_usd) AS live '
                                   '| eval cost="USD ".printf("%.4f", live) | fields cost')
    single(d, "a_cost", "ds_a_cost", "Model cost at live price", (20 + 7 * w, y, w - 10, 130), "replays themselves pay $0", None)
    # ---- row P: the risk register
    y = 205
    d.chain("ds_p1", "ds_b",
            '| search sourcetype="gz:case" OR sourcetype="gz:rule" OR sourcetype="gz:hit" OR (sourcetype="gz:intel" kind="card") '
            '| eval c=if(sourcetype="gz:case" AND grade="confirmed", 1, 0), l=if(sourcetype="gz:case" AND grade="likely", 1, 0), '
            'u=if(sourcetype="gz:case" AND grade="unknown", 1, 0), '
            'h=if(sourcetype="gz:hit", 1, 0), rs=if(sourcetype="gz:rule", state, null()), cv=if(sourcetype="gz:intel", card_version, null()), '
            'pr=if(sourcetype="gz:intel", product, null()) '
            '| stats sum(c) AS confirmed sum(l) AS likely sum(u) AS unknown values(rs) AS rule '
            'sum(h) AS "attacks seen" max(cv) AS card first(pr) AS product by cve_id | where confirmed + likely + unknown > 0 '
            '| eval rule=coalesce(rule, "none") | sort - confirmed - likely | rename cve_id AS CVE')
    table(d, "p1", "ds_p1", "Exposure by CVE · the risk register (click a CVE for its full view)", (20, y, 1180, 260),
          [{"type": "drilldown.linkToDashboard", "options": {"app": "groundzero", "dashboard": "gz_vulnerability",
                                                              "tokens": [{"token": "cve", "value": "row.CVE.value"}], "newTab": False}}])
    d.base("ds_p2", 'index=gz_runs sourcetype="gz:case" | sort 0 - sent_at | dedup event_key | eval scenario=coalesce(scenario, "live") '
                    '| search scenario="$scenario$" exposed="true" | timechart span=1m dc(device) AS exposed', "30s")
    d.viz("p2", "splunk.line", (1210, y, 690, 260), "ds_p2", "Exposure over time",
          {"seriesColors": ["#E5484D"], "nullValueDisplay": "connect"})
    # ---- row B: new intel, agent flow, now
    y = 480
    d.chain("ds_b1", "ds_b", '| search sourcetype="gz:intel" kind="entry" deep_look="true" | sort - _time | dedup cve_id | head 8 '
                             '| eval arrived=strftime(_time, "%H:%M:%S"), action=card_action.if(times_seen > 1, " (seen ".times_seen."×)", "") '
                             '| table arrived cve_id name action whats_new pages facts | rename cve_id AS CVE, whats_new AS "what is new"')
    table(d, "b1", "ds_b1", "New intel · the Scout's deep looks, newest first", (20, y, 900, 330),
          [{"type": "drilldown.linkToDashboard", "options": {"app": "groundzero", "dashboard": "gz_vulnerability",
                                                              "tokens": [{"token": "cve", "value": "row.CVE.value"}], "newTab": False}}], rows=8)
    flow = ["scout", "librarian", "gatekeeper", "compactor", "profiler", "correlator", "hunter", "scorer"]
    d.text("t_flow", "**Agent flow** · grey idle · blue working · green done · red rejected", (930, y, 970, 30), 14)
    fw = 970 // 8
    for i, a in enumerate(flow):
        d.chain(f"ds_flow_{a}", "ds_b", f'| search sourcetype="gz:agent" agent="{a}" | sort - _time | head 1 | eval state=coalesce(state, "idle") '
                                         '| append [| makeresults | eval state="idle"] | head 1 | fields state')
        single(d, f"flow_{a}", f"ds_flow_{a}", a.capitalize(), (930 + i * fw, y + 40, fw - 12, 110), "→" if i < 7 else "",
               None, STATE_COLORS)
    d.chain("ds_b3", "ds_b", '| search sourcetype="gz:run" | eval now=if(status="running", "working · ".step, status." · ".mode." · search ".coalesce(search_backend, "none: no indicators")) '
                             '| sort scenario | table scenario now run_id')
    table(d, "b3", "ds_b3", "Now", (930, y + 165, 970, 165))
    # ---- row C: grades, alerts, funnel
    y = 825
    d.chain("ds_c1", "ds_b", f'{case} | chart count over scenario by grade | fields scenario confirmed likely unknown mitigated not_affected')
    d.viz("c1", "splunk.bar", (20, y, 520, 380), "ds_c1", "Exposure by grade",
          {"stackMode": "stacked", "seriesColorsByField": GRADE_COLORS,
           "legendDisplay": "bottom"})
    d.chain("ds_c2", "ds_b", '| search (sourcetype="gz:case" exposed="true") OR sourcetype="gz:hit" '
                             '| eval what=if(sourcetype="gz:hit", "hit: ".outcome, grade), reason=if(sourcetype="gz:hit", indicator." on ".path, reason), '
                             'time=strftime(_time, "%H:%M:%S") | sort - _time '
                             '| table time cve_id hostname device what reason decided_by | rename cve_id AS CVE')
    table(d, "c2", "ds_c2", "Alerts · newest first (click a row for the device)", (550, y, 840, 380),
          [{"type": "drilldown.setToken", "options": {"tokens": [{"token": "device", "key": "row.device.value"}]}}],
          grade_col="what", rows=10)
    d.chain("ds_c3", "ds_b", f'{case} | stats count AS "devices graded" '
                             'sum(eval(if(reason!="the product is not installed", 1, 0))) AS "run the product" '
                             'sum(eval(if(like(rule_trace, "%in an affected range%"), 1, 0))) AS "in an affected range" '
                             'sum(eval(if(decided_by!="rule", 1, 0))) AS "judged by the model" '
                             'sum(eval(if(exposed="true", 1, 0))) AS "confirmed or likely" by scenario')
    d.viz("c3", "splunk.bar", (1400, y, 500, 380), "ds_c3", "Funnel per scenario",
          {"legendDisplay": "bottom",
           "seriesColors": ["#5B5BD6", "#3E8EF7", "#7A5AF8", "#F5A623", "#E5484D"]})
    # ---- row D: device detail
    y = 1220
    d.d["defaults"]["tokens"] = {"default": {"device": {"value": "none"}}}
    d.text("t_dev", "**Device detail** · $device$ (click a device in Alerts)", (20, y, 1880, 30), 15)
    d.chain("ds_d1", "ds_b", f'{case} device="$device$" | table hostname device device_type os exposure grade reason collect cve_id '
                             '| transpose 0 column_name="field" header_field=cve_id')
    table(d, "d1", "ds_d1", "Device and grade", (20, y + 35, 560, 330), rows=12)
    d.chain("ds_d2", "ds_b", f'{case} device="$device$" | eval fact=split(facts, " | ") | mvexpand fact | table fact')
    table(d, "d2", "ds_d2", "Facts with their proof excerpts", (590, y + 35, 640, 330), rows=10)
    d.chain("ds_d3", "ds_b", '| search (sourcetype="gz:verdict" device="$device$") OR (sourcetype="gz:hit" device="$device$") '
                             '| eval what=if(sourcetype="gz:hit", "hit: ".outcome." · ".indicator, agent." claim: ".verdict), detail=coalesce(reason, path) '
                             '| table what statement detail')
    table(d, "d3", "ds_d3", "Gatekeeper verdicts and hunt hits", (20, y + 375, 1880, 200), rows=5)
    d.chain("ds_d4", "ds_b", f'{case} device="$device$" | head 1 '
                             '| eval l1="This device\'s grade|".if(decided_by="rule", "decided by rule, no model call", "its variant\'s model call, its share")."|".cost_grade."|".cost_grade_live, '
                             'l2="Gatekeeper checks on its claims|model checks that name this device|".cost_checks."|".cost_checks_live, '
                             'l3="Its hunt|the run\'s hunt calls ÷ devices searched|".cost_hunt."|".cost_hunt_live, '
                             'l4="Share of the intel (shared)|the card\'s calls ÷ devices graded|".cost_intel."|".cost_intel_live, '
                             'l5="TOTAL|".tokens_grade." tokens for its grade|".cost_total."|".cost_total_live '
                             '| eval line=mvappend(l1, l2, l3, l4, l5) | mvexpand line | eval p=split(line, "|") '
                             '| eval what=mvindex(p, 0), how=mvindex(p, 1), "paid (USD)"=printf("%.8f", tonumber(mvindex(p, 2))), '
                             '"at live price (USD)"=printf("%.8f", tonumber(mvindex(p, 3))) '
                             '| table what how "paid (USD)" "at live price (USD)"')
    table(d, "d4", "ds_d4", "Cost of this grade", (1240, y + 35, 660, 330), rows=5)
    # ---- row E: cost
    y = 1810
    d.text("t_e", "**How we got there** · cost, agents, steps", (20, y, 1880, 30), 15)
    d.chain("ds_e1", "ds_llm", '| sort 0 _time | streamstats sum(cost_usd) AS paid sum(live_price_usd) AS live '
                               '| timechart span=1m max(paid) AS "paid" max(live) AS "live price"')
    d.viz("e1", "splunk.line", (20, y + 35, 620, 300), "ds_e1", "Model cost over time (cumulative, USD)",
          {"seriesColors": ["#30A46C", "#8B8D98"], "nullValueDisplay": "connect"})
    d.chain("ds_e2", "ds_llm", '| stats sum(live_price_usd) AS "cost at live price (USD)" count AS calls by agent')
    d.viz("e2", "splunk.column", (650, y + 35, 620, 300), "ds_e2", "Model calls and cost per agent",
          {"overlayFields": "calls", "seriesColors": ["#7A5AF8", "#F5A623"]})
    d.chain("ds_e3", "ds_b", '| search sourcetype="gz:agent" run_id=* | eval run=scenario." run ".run_id | chart sum(seconds) over run by agent')
    d.viz("e3", "splunk.bar", (1280, y + 35, 620, 300), "ds_e3", "Step durations per run (s)",
          {"stackMode": "stacked", "legendDisplay": "bottom"})
    # ---- row F: the Gatekeeper
    y = 2170
    d.chain("ds_f1", "ds_b", '| search sourcetype="gz:verdict" | chart count over agent by verdict')
    d.viz("f1", "splunk.bar", (20, y, 940, 330), "ds_f1", "Gatekeeper verdicts per agent",
          {"stackMode": "stacked", "legendDisplay": "bottom",
           "seriesColorsByField": {"supported": "#30A46C", "unsupported": "#E5484D", "pending": "#8B8D98"}})
    d.chain("ds_f2", "ds_b", '| search sourcetype="gz:verdict" planted="true" | table scenario statement verdict stage reason')
    table(d, "f2", "ds_f2", "The planted claim: a labelled made-up claim the Gatekeeper must reject", (970, y, 930, 330),
          grade_col=None, rows=4)
    d.chain("ds_f3", "ds_b", '| search sourcetype="gz:decision" | eval at=strftime(_time, "%H:%M:%S") | sort - _time | head 40 '
                             '| table at agent kind question decided_by action reason')
    table(d, "f3", "ds_f3", "Agent decisions (D1 to D12): rule first, a model only where no rule can decide",
          (20, y + 345, 1880, 330), rows=10)
    return d.d


# ============================================================================================ dashboard 2
def vulnerability() -> dict:
    d = Dash("Vulnerability", "Everything about one exploited CVE: exposure, next steps, the detection rule, "
             "the attack in our logs and its history.", 1900)
    d.base("ds_cves", 'index=gz_runs sourcetype="gz:intel" kind="card" | stats max(_time) AS t by cve_id '
                      '| join type=left cve_id [search index=gz_runs sourcetype="gz:case" exposed="true" | stats dc(device) AS ex by cve_id] '
                      '| sort - ex - t | eval label=cve_id, value=cve_id | table label value', "60s")
    d.dropdown("in_cve", "cve", "CVE", "ds_cves", None, None)
    d.base("ds_v", 'index=gz_runs cve_id="$cve$" | sort 0 - sent_at | dedup event_key '
                   '| eventstats max(eval(if(sourcetype="gz:run", run_id, null()))) AS latest_run '
                   '| where isnull(run_id) OR run_id=latest_run OR sourcetype="gz:llm"' + TABLE, "10s")
    d.logo(pos=(20, 8, 200, 37))
    d.text("t_back", "[← Live](/app/groundzero/gz_live) · **$cve$**", (240, 8, 980, 40), 20)
    y = 55
    d.chain("ds_v1", "ds_v", '| search sourcetype="gz:intel" | eval name=coalesce(name, product) | stats latest(name) AS name '
                             'latest(product) AS product max(card_version) AS card latest(date_added) AS kev latest(cvss) AS cvss '
                             '| eval title=coalesce(name, "")." · ".coalesce(product, "") | fields title')
    single(d, "v1", "ds_v1", "Vulnerability", (20, y, 560, 120), "name · product")
    for i, (k, q, t, u) in enumerate([
        ("v1_cvss", '| search sourcetype="gz:intel" | stats count AS n max(cvss) AS cvss | eval cvss=coalesce(cvss, "not in the feed") | fields cvss', "CVSS", "from the feed"),
        ("v1_kev", '| search sourcetype="gz:intel" | stats min(date_added) AS kev | eval kev=coalesce(kev, "-") | fields kev', "In KEV since", "CISA KEV"),
        ("v1_card", '| search sourcetype="gz:intel" kind="card" | stats max(card_version) AS v | eval v="v".v', "Card version", "facts quote pages"),
        ("v1_exposed", '| search sourcetype="gz:case" exposed="true" | stats dc(device) AS n', "Devices exposed", "confirmed or likely"),
        ("v1_cost", '| search sourcetype="gz:llm" | stats sum(cost_usd) AS paid sum(live_price_usd) AS live count AS calls '
                    '| eval cost="USD ".printf("%.5f", live)." live · ".printf("%.4f", paid)." paid" | fields cost', "Cost of this CVE", "all phases: paid · at live price"),
    ]):
        d.chain(f"ds_{k}", "ds_v", q)
        single(d, k, f"ds_{k}", t, (590 + i * 262, y, 252, 120), u)
    y = 190
    d.chain("ds_v2", "ds_v", '| search sourcetype="gz:next" | sort order | table order action cites')
    table(d, "v2", "ds_v2", "Next steps (built by code from the card, the grades and the rule)", (20, y, 940, 300), rows=8)
    d.chain("ds_v3", "ds_v", '| search sourcetype="gz:rule" | eval tested=attack_lines." attack + ".clean_lines." clean lines", '
                             'result=tp." of ".attack_lines." attack lines fired · ".fp." false alarms" '
                             '| table state saved_search result splunk_equals_stored spl')
    table(d, "v3", "ds_v3", "Recommended detection rule (SPL, tested on the recorded logs)", (970, y, 930, 300), rows=3)
    y = 505
    d.chain("ds_v4", "ds_v", '| search sourcetype="gz:timeline" ours="false" | sort - date | eval date=substr(date, 1, 10) '
                             '| table date stage origin note')
    table(d, "v4", "ds_v4", "Exploited in the wild", (20, y, 620, 330), rows=8)
    d.chain("ds_v5", "ds_v", '| search sourcetype="gz:hit" | timechart span=1m count by outcome')
    d.viz("v5", "splunk.column", (650, y, 620, 160), "ds_v5", "Exploited here: hits on our devices",
          {"stackMode": "stacked", "seriesColorsByField": {"success": "#E5484D", "attempt": "#7A5AF8"}})
    d.chain("ds_v5t", "ds_v", '| search sourcetype="gz:hit" | stats count AS lines values(outcome) AS outcome values(src_ip) AS source by hostname')
    table(d, "v5t", "ds_v5t", "", (650, y + 165, 620, 165), rows=4)
    for i, (k, q, t) in enumerate([
        ("v6_poc", '| search sourcetype="gz:timeline" stage="poc" | stats count AS n', "Public PoC repositories"),
        ("v6_first", '| search sourcetype="gz:timeline" stage="poc" | stats min(date) AS d | eval d=coalesce(substr(d, 1, 10), "-") | fields d', "First PoC"),
        ("v6_weap", '| search sourcetype="gz:timeline" | stats count(eval(stage="weaponized" OR stage="itw")) AS n | eval v=if(n>0, "yes", "no") | fields v', "Exploited in the wild"),
        ("v6_ransom", '| search sourcetype="gz:timeline" | stats count(eval(stage="ransomware")) AS n | eval v=if(n>0, "yes", "no") | fields v', "Used by ransomware"),
    ]):
        d.chain(f"ds_{k}", "ds_v", q)
        single(d, k, f"ds_{k}", t, (1280 + (i % 2) * 310, y + (i // 2) * 168, 300, 160), "no links shown")
    y = 850
    d.chain("ds_v7", "ds_v", '| search sourcetype="gz:timeline" | eval who=if(ours="true", "ours", "world") '
                             '| sort date | eval date=substr(date, 1, 19) | table date who stage origin note')
    table(d, "v7", "ds_v7", "History: the world's events and ours", (20, y, 1880, 330), rows=10)
    y = 1195
    d.chain("ds_v8", "ds_v", '| search sourcetype="gz:intel" kind="card" | eval made=strftime(_time, "%H:%M:%S") '
                             '| sort - card_version | table card_version made changed fixed')
    table(d, "v8", "ds_v8", "Card versions", (20, y, 940, 300), rows=6)
    d.chain("ds_v9", "ds_v", '| search sourcetype="gz:source" | table domain kind kept seeded facts')
    table(d, "v9", "ds_v9", "Sources: pages kept and the facts quoted from each", (970, y, 930, 300), rows=8)
    d.chain("ds_v0", "ds_v", '| search sourcetype="gz:llm" | eval order=case(phase="finding and reading the intel", 1, '
                             'phase="grading the fleet", 2, true(), 3) '
                             '| stats count AS calls sum(tokens_in) AS "tokens in" sum(tokens_out) AS "tokens out" '
                             'sum(cost_usd) AS paid sum(live_price_usd) AS live sum(eval(if(replayed="true", 1, 0))) AS replayed '
                             'values(agent) AS agents min(order) AS order by phase | sort order '
                             '| appendpipe [stats sum(calls) AS calls sum("tokens in") AS "tokens in" sum("tokens out") AS "tokens out" '
                             'sum(paid) AS paid sum(live) AS live sum(replayed) AS replayed | eval phase="TOTAL, all phases", agents="all"] '
                             '| eval "paid (USD)"=round(paid, 6), "at live price (USD)"=round(live, 6) '
                             '| table phase agents calls "tokens in" "tokens out" "paid (USD)" "at live price (USD)" replayed')
    table(d, "v0", "ds_v0", "Cost of this view: every model call behind this CVE, per phase, and the total", (20, y + 315, 1880, 260), rows=6)
    return d.d


# ============================================================================================ dashboard 3
def fleet() -> dict:
    """One screen: the whole fleet, filtered by grade and by vulnerability; a device click shows its data, a CVE
    click opens the vulnerability view (drill-down, detection rule, full info); live alerts in a box."""
    d = Dash("Fleet", "The whole fleet against every exploited CVE: filter by grade and vulnerability, "
             "click a device for its data and a CVE for its full view.", 1080)
    d.d["defaults"]["tokens"] = {"default": {"device": {"value": "none"}}}
    d.base("ds_cvelist", 'index=gz_runs sourcetype="gz:case" | stats count by cve_id scenario '
                         '| eval label=cve_id." (".scenario.")", value=cve_id | table label value', "60s")
    d.dropdown("in_cve", "cve", "Vulnerability", "ds_cvelist", "*", [["All"], ["*"]])
    d.d["inputs"]["in_grade"] = {"type": "input.dropdown", "title": "Grade", "options": {
        "token": "grade", "defaultValue": "*", "items": [
            {"label": "All", "value": "*"}, {"label": "Exposed (confirmed or likely)", "value": "exposed"},
            {"label": "Confirmed", "value": "confirmed"}, {"label": "Likely", "value": "likely"},
            {"label": "Unknown", "value": "unknown"}, {"label": "Mitigated", "value": "mitigated"},
            {"label": "Not affected", "value": "not_affected"}]}}
    d.d["layout"]["globalInputs"].append("in_grade")
    # every device's case for every CVE, latest run of each scenario
    d.base("ds_f", 'index=gz_runs sourcetype="gz:case" OR sourcetype="gz:run" | sort 0 - sent_at | dedup event_key '
                   '| eventstats max(eval(if(sourcetype="gz:run", run_id, null()))) AS latest_run by scenario '
                   '| where sourcetype="gz:case" AND run_id=latest_run'
                   ' | table _time device hostname device_type os exposure cve_id scenario grade exposed '
                   'reason collect decided_by facts rule_trace')
    rank = ('| eval rank=case(grade="confirmed", 5, grade="likely", 4, grade="unknown", 3, grade="mitigated", 2, true(), 1) ')
    d.logo(pos=(20, 8, 200, 37))
    d.text("t_title", "## Fleet", (240, 4, 380, 46), 22)
    # grade tiles
    for i, (g, label) in enumerate([("confirmed", "Confirmed"), ("likely", "Likely"), ("unknown", "Unknown"),
                                    ("mitigated", "Mitigated"), ("not_affected", "Not affected")]):
        d.chain(f"ds_t_{g}", "ds_f", f'| search cve_id="$cve$" {rank}| stats max(rank) AS rank by device '
                                     f'| stats count(eval(rank={5 - i if i < 4 else 1})) AS n')
        single(d, f"t_{g}", f"ds_t_{g}", label, (20 + i * 254, 55, 244, 105), "devices (worst grade)", GRADE_COLORS[g])
    # the fleet
    d.chain("ds_fleet", "ds_f", f'| search cve_id="$cve$" {rank}'
                                '| eventstats max(rank) AS worst_rank by device '
                                '| eval exposed_cve=if(rank >= 4, cve_id, null()) '
                                '| stats max(worst_rank) AS r values(exposed_cve) AS "exposed to" first(hostname) AS hostname '
                                'first(device_type) AS type first(os) AS os first(exposure) AS exposure by device '
                                '| eval grade=case(r=5, "confirmed", r=4, "likely", r=3, "unknown", r=2, "mitigated", true(), "not_affected"), '
                                'exposed_flag=if(r >= 4, "exposed", "-") '
                                '| search grade="$grade$" OR exposed_flag="$grade$" | sort - r hostname '
                                '| table device hostname grade "exposed to" type os exposure')
    table(d, "fleet", "ds_fleet", "Fleet · click a device for its data", (20, 170, 1270, 560),
          [{"type": "drilldown.setToken", "options": {"tokens": [{"token": "device", "key": "row.device.value"}]}}],
          grade_col="grade", rows=14)
    # the selected device
    d.chain("ds_dev", "ds_f", f'| search device="$device$" grade!="not_affected" {rank}| sort - rank '
                              '| table cve_id scenario grade reason collect decided_by | rename cve_id AS CVE '
                              '| appendpipe [stats count AS n | where n=0 | eval CVE="none", grade="not_affected", '
                              'reason="no exploited CVE on record affects this device" | fields - n]')
    table(d, "dev", "ds_dev", "Vulnerabilities of $device$ · click a CVE for its drill-down, detection rule and full info",
          (20, 740, 1270, 160),
          [{"type": "drilldown.linkToDashboard", "options": {"app": "groundzero", "dashboard": "gz_vulnerability",
                                                              "tokens": [{"token": "cve", "value": "row.CVE.value"}], "newTab": False}}],
          grade_col="grade", rows=4)
    d.chain("ds_facts", "ds_f", '| search device="$device$" | head 1 | eval fact=split(facts, " | ") | mvexpand fact '
                                '| table fact')
    table(d, "facts", "ds_facts", "What the device's own record shows (the proofs)", (20, 910, 1270, 160), rows=4)
    # live alerts, in a box
    d.base("ds_alerts", 'index=gz_runs (sourcetype="gz:hit" OR (sourcetype="gz:case" exposed="true")) | sort 0 - sent_at '
                        '| dedup event_key | eval what=if(sourcetype="gz:hit", "hit: ".outcome, grade), '
                        'detail=if(sourcetype="gz:hit", indicator." from ".src_ip, reason), at=strftime(_time, "%m-%d %H:%M") '
                        '| sort - _time | head 30 | table at what hostname device cve_id detail | rename cve_id AS CVE')
    table(d, "alerts", "ds_alerts", "Live alerts · newest first", (1300, 55, 600, 1015),
          [{"type": "drilldown.setToken", "options": {"tokens": [{"token": "device", "key": "row.device.value"}]}}],
          grade_col="what", rows=24)
    return d.d


LATEST = ('index=gz_runs sourcetype!="gz:llm" | sort 0 - sent_at | dedup event_key | eval scenario=coalesce(scenario, "live") '
          '| eventstats max(eval(if(sourcetype="gz:run", run_id, null()))) AS latest_run by scenario '
          '| where isnull(run_id) OR run_id=latest_run')
TO_DEVICE = [{"type": "drilldown.linkToDashboard", "options": {"app": "groundzero", "dashboard": "gz_device",
                                                                "tokens": [{"token": "device", "value": "row.device.value"}], "newTab": False}}]
TO_CVE = [{"type": "drilldown.linkToDashboard", "options": {"app": "groundzero", "dashboard": "gz_vulnerability",
                                                             "tokens": [{"token": "cve", "value": "row.CVE.value"}], "newTab": False}}]
WORST = ('| eval rank=case(grade="confirmed", 5, grade="likely", 4, grade="unknown", 3, grade="mitigated", 2, true(), 1) '
         '| stats max(rank) AS r first(device_type) AS device_type by device '
         '| eval grade=case(r=5, "confirmed", r=4, "likely", r=3, "unknown", r=2, "mitigated", true(), "not_affected") ')


# ============================================================================================ overview
def overview() -> dict:
    """The manager's one screen: how exposed we are, the alerts, new intel, exposure, cost."""
    d = Dash("Overview", "For a manager: exposure, rule coverage, exploited CVEs, alerts, new intel and cost.", 1080)
    d.base("ds_o", LATEST + TABLE)
    d.base("ds_ollm", 'index=gz_runs sourcetype="gz:llm" | sort 0 - sent_at | dedup event_key' + TABLE, "5s")
    d.logo(pos=(20, 8, 200, 37))
    d.text("t_title", "## Overview", (240, 4, 480, 46), 22)
    d.text("t_links", "[Tiles](/app/groundzero/gz_tiles) · [Fleet](/app/groundzero/gz_fleet) · [Live](/app/groundzero/gz_live) · "
           "[Vulnerability](/app/groundzero/gz_vulnerability)", (1100, 14, 800, 36), 16)
    case = '| search sourcetype="gz:case"'
    for i, (k, q, t, u, c) in enumerate([
        ("o_exposed", f'{case} exposed="true" | stats dc(device) AS n', "Devices exposed", "confirmed or likely, across every exploited CVE", "#E5484D"),
        ("o_cover", '| search sourcetype="gz:case" OR sourcetype="gz:rule" | eval ex=if(sourcetype="gz:case" AND exposed="true", 1, 0), '
                    'on=if(sourcetype="gz:rule" AND state="enabled", 1, 0) | stats max(ex) AS ex max(on) AS on by cve_id | where ex=1 '
                    '| stats sum(on) AS covered count AS n | eval coverage=round(100*covered/n, 0)."% (".covered." of ".n.")" | fields coverage',
         "Rule coverage", "exposed CVEs with an enabled detection rule", "#3E8EF7"),
        ("o_kev30", '| search sourcetype="gz:intel" kind="entry" in_kev="true" | eval t=strptime(date_added, "%Y-%m-%d") '
                    '| where t >= relative_time(now(), "-30d@d") | stats dc(cve_id) AS n', "Exploited CVEs, last 30 days",
         "added to CISA KEV in the last 30 days", "#F5A623"),
    ]):
        d.chain(f"ds_{k}", "ds_o", q)
        single(d, k, f"ds_{k}", t, (20 + i * 630, 55, 620, 150), u, c)
    d.chain("ds_oal", "ds_o", '| search (sourcetype="gz:case" exposed="true") OR sourcetype="gz:hit" '
                              '| eval what=if(sourcetype="gz:hit", "hit: ".outcome, grade), '
                              'detail=if(sourcetype="gz:hit", indicator." from ".src_ip, reason), at=strftime(_time, "%m-%d %H:%M") '
                              '| sort - _time | table at what hostname device cve_id detail | rename cve_id AS CVE')
    table(d, "o_alerts", "ds_oal", "Alerts · click a device for its intel", (20, 215, 1150, 470), TO_DEVICE,
          grade_col="what", rows=11)
    d.chain("ds_oin", "ds_o", '| search sourcetype="gz:intel" kind="entry" deep_look="true" | sort - _time | head 12 '
                              '| eval arrived=strftime(_time, "%m-%d %H:%M") | table arrived name CVE why '
                              '| rename name AS "intel card" | eval CVE=cve_id')
    d.d["dataSources"]["ds_oin"]["options"]["query"] = ('| search sourcetype="gz:intel" kind="entry" deep_look="true" '
        '| sort - _time | dedup cve_id | head 12 | eval arrived=strftime(_time, "%m-%d %H:%M"), '
        'action=card_action.if(times_seen > 1, " (seen ".times_seen."×)", "") '
        '| rename cve_id AS CVE, name AS "intel card", whats_new AS "what is new" | table arrived "intel card" CVE action "what is new"')
    table(d, "o_intel", "ds_oin", "New intel · click a card or CVE for its full details", (1180, 215, 720, 470), TO_CVE, rows=11)
    d.chain("ds_odonut", "ds_o", f'{case} {WORST}| stats count by grade')
    d.viz("o_donut", "splunk.pie", (20, 695, 600, 270), "ds_odonut", "Exposure of the fleet (worst grade per device)",
          {"showDonutHole": True, "seriesColorsByField": GRADE_COLORS, "labelDisplay": "valuesAndPercentage"})
    d.chain("ds_omap", "ds_o", f'{case} {WORST}| chart count over device_type by grade '
                               '| fields device_type confirmed likely unknown mitigated not_affected')
    d.viz("o_map", "splunk.column", (630, 695, 1270, 270), "ds_omap", "Exposure map · devices by type and grade",
          {"stackMode": "stacked", "seriesColorsByField": GRADE_COLORS, "legendDisplay": "right"})
    # cost strip
    for i, (k, q, t) in enumerate([
        ("c_live", '| stats sum(live_price_usd) AS v | eval v="USD ".printf("%.4f", v)', "Cost of the work (live price)"),
        ("c_paid", '| stats sum(cost_usd) AS v | eval v="USD ".printf("%.4f", v)', "Paid (replays are free)"),
        ("c_per", '| stats sum(live_price_usd) AS v dc(cve_id) AS n | eval v="USD ".printf("%.5f", v / max(n, 1)) | fields v', "Per exploited CVE (live price)"),
        ("c_tokens", '| stats sum(eval(tokens_in + tokens_out)) AS v max(_time) AS t '
                     '| eval v=tostring(v, "commas")." · last call ".strftime(t, "%H:%M:%S") | fields v', "Tokens · last model call"),
        ("c_replayed", '| stats count(eval(replayed="true")) AS r count AS n | eval v=round(100*r/n, 0)."%" | fields v', "Replayed from recordings"),
    ]):
        d.chain(f"ds_{k}", "ds_ollm", q)
        single(d, k, f"ds_{k}", t, (20 + i * 316, 975, 306, 95), "")
    d.chain("ds_c_rules", "ds_o", f'{case} | stats count AS n count(eval(decided_by="rule")) AS r | eval v=round(100*r/n, 0)."%" | fields v')
    single(d, "c_rules", "ds_c_rules", "Grades decided by rules ($0)", (20 + 5 * 316, 975, 300, 95), "", "#30A46C")
    return d.d


# ============================================================================================ device
def device() -> dict:
    """Device intel: everything about one device, opened from an alert or the fleet."""
    d = Dash("Device", "One device: its exploited CVEs, the facts and proofs behind each grade, checks, hits and cost.", 1080)
    d.base("ds_devlist", 'index=gz_runs sourcetype="gz:case" | stats first(hostname) AS h by device '
                         '| eval label=device." · ".h, value=device | table label value', "60s")
    d.dropdown("in_dev", "device", "Device", "ds_devlist", None, None)
    d.base("ds_d", LATEST + ' | search device="$device$"' + TABLE)
    d.logo(pos=(20, 8, 200, 37))
    d.text("t_back", "[← Overview](/app/groundzero/gz_overview) · [Fleet](/app/groundzero/gz_fleet) · [Tiles](/app/groundzero/gz_tiles) · **$device$**", (240, 6, 980, 40), 20)
    case = '| search sourcetype="gz:case"'
    for i, (k, q, t) in enumerate([
        ("h_host", f'{case} | head 1 | eval v=hostname | fields v', "Hostname"),
        ("h_os", f'{case} | head 1 | eval v=device_type." · ".os | fields v', "Type and OS"),
        ("h_exp", f'{case} | head 1 | eval v=exposure | fields v', "Exposure"),
        ("h_worst", f'{case} {WORST}| fields grade', "Worst grade"),
    ]):
        d.chain(f"ds_{k}", "ds_d", q)
        single(d, k, f"ds_{k}", t, (20 + i * 472, 55, 462, 110), "")
    d.chain("ds_dv", "ds_d", f'{case} | eval rank=case(grade="confirmed", 5, grade="likely", 4, grade="unknown", 3, grade="mitigated", 2, true(), 1) '
                             '| sort - rank | table cve_id scenario grade reason collect decided_by | rename cve_id AS CVE')
    table(d, "dv", "ds_dv", "Exploited CVEs and this device's grade · click a CVE for the intel card", (20, 175, 1880, 230),
          TO_CVE, grade_col="grade", rows=5)
    d.chain("ds_df", "ds_d", f'{case} | head 1 | eval fact=split(facts, " | ") | mvexpand fact | table fact')
    table(d, "df", "ds_df", "What the device's own record shows (the proofs)", (20, 415, 940, 300), rows=8)
    d.chain("ds_dh", "ds_d", '| search sourcetype="gz:verdict" OR sourcetype="gz:hit" '
                             '| eval what=if(sourcetype="gz:hit", "hit: ".outcome." · ".indicator, agent." claim: ".verdict), detail=coalesce(reason, path) '
                             '| table what statement detail')
    table(d, "dh", "ds_dh", "Gatekeeper verdicts and hunt hits", (970, 415, 930, 300), rows=8)
    d.chain("ds_dc", "ds_d", f'{case} | stats sum(cost_grade) AS g sum(cost_grade_live) AS gl sum(cost_checks) AS c '
                             'sum(cost_checks_live) AS cl sum(cost_hunt) AS h sum(cost_hunt_live) AS hl sum(cost_intel) AS i '
                             'sum(cost_intel_live) AS il sum(tokens_grade) AS tok count(eval(decided_by="rule")) AS byrule count AS n '
                             '| eval l1="Its grades|".byrule." of ".n." decided by rule ($0)|".g."|".gl, l2="Gatekeeper checks on its claims||".c."|".cl, '
                             'l3="Its share of the hunts||".h."|".hl, l4="Its share of the intel (shared)||".i."|".il, '
                             'l5="TOTAL|".tok." tokens for its grades|".(g + c + h + i)."|".(gl + cl + hl + il) '
                             '| eval line=mvappend(l1, l2, l3, l4, l5) | mvexpand line | eval p=split(line, "|") '
                             '| eval what=mvindex(p, 0), how=mvindex(p, 1), "paid (USD)"=printf("%.8f", tonumber(mvindex(p, 2))), '
                             '"at live price (USD)"=printf("%.8f", tonumber(mvindex(p, 3))) | table what how "paid (USD)" "at live price (USD)"')
    table(d, "dc", "ds_dc", "Cost of this device's intel", (20, 725, 1880, 250), rows=5)
    return d.d


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for name, defn in (("gz_overview", overview()), ("gz_live", live()), ("gz_vulnerability", vulnerability()),
                       ("gz_fleet", fleet()), ("gz_device", device())):
        (OUT / f"{name}.json").write_text(json.dumps(defn, indent=1) + "\n")
        print(name, len(defn["visualizations"]), "panels,", len(defn["dataSources"]), "searches")
