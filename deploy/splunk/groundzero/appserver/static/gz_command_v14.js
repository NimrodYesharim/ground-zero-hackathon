/* Ground Zero command (gz_command view): the live screen.
 * Headline numbers, the agent pipeline, new intel, every graded device by its worst grade, alerts and the
 * vulnerabilities, redrawn every 5 s from the gz_runs index. Only what changed animates.
 * Reads the newest row per event_key and the latest run per CVE. Names no scenario, CVE or product. Every
 * text from the rows is inserted as text, never as markup.
 */
require([
    'jquery', 'splunkjs/mvc', 'splunkjs/mvc/searchmanager', 'splunkjs/mvc/simplexml/ready!'
], function ($, mvc, SearchManager) {
    'use strict';

    var RANK = {confirmed: 5, likely: 4, unknown: 3, mitigated: 2, not_affected: 1};
    var LABEL = {confirmed: 'Confirmed', likely: 'Likely', unknown: 'Unknown', mitigated: 'Mitigated',
                 not_affected: 'Not affected'};
    var GRADES = ['confirmed', 'likely', 'unknown', 'mitigated', 'not_affected'];
    var PIPELINE = ['scout', 'librarian', 'gatekeeper', 'compactor', 'profiler', 'correlator', 'hunter', 'scorer'];
    var ROLE = {scout: 'finds', librarian: 'reads', gatekeeper: 'checks', compactor: 'builds the card',
                profiler: 'profiles', correlator: 'grades', hunter: 'hunts', scorer: 'scores'};
    // fixed icons per device type (no row data in them)
    var SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">';
    var ICON = {
        linux_server: '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.25" stroke-linejoin="round" stroke-linecap="round">' +
            '<path d="M12.2 3.6C10.3 3.6 9.6 5.2 9.7 7c.1 1.5-.5 2.5-1.2 3.7-.9 1.6-1.4 3.2-1 4.7l-2 1.3c-.6.4-.4 1.4 0 2l.6 1' +
            'c.4.6 1.4.6 2.4.3l1.4-.5c1.3-.2 2.7-.2 4 0l1.4.5c1 .3 2.2.1 2.8-.4.6-.5.4-1.5-.2-1.9l-1.2-1.3c.4-1.7-.2-3.7-1.2-5.3' +
            '-.8-1.2-1-2.4-1-3.8 0-1.8-.6-3.4-2.4-3.4z"/>' +
            '<path d="M10.2 10.4c-1.1 1.6-1.5 3.6-1 5.4.4 1.6 1.5 2.4 2.9 2.4s2.5-.9 2.8-2.6c.3-1.8-.4-4-1.4-5.2"/>' +
            '<ellipse cx="11" cy="6.9" rx=".8" ry="1.05" fill="#fff" stroke="none"/><ellipse cx="13.4" cy="6.9" rx=".8" ry="1.05" fill="#fff" stroke="none"/>' +
            '<circle cx="11.25" cy="7.15" r=".38" fill="#111" stroke="none"/><circle cx="13.15" cy="7.15" r=".38" fill="#111" stroke="none"/>' +
            '<path d="M10.5 8.6c.9-.4 2.5-.5 3.4.1-.5.8-1.3 1.3-1.8 1.4-.6-.2-1.3-.8-1.6-1.5z" fill="#fff" stroke="none"/></svg>',
        windows_server: SVG + '<rect x="4" y="3" width="16" height="6" rx="1.5"/><rect x="4" y="10" width="16" height="6" rx="1.5"/><path d="M7 6h.01M7 13h.01M8 20h8M12 16v4"/></svg>',
        hypervisor: SVG + '<path d="M12 3l9 4.5-9 4.5-9-4.5z"/><path d="M3 12l9 4.5 9-4.5"/><path d="M3 16.5L12 21l9-4.5"/></svg>',
        firewall: SVG + '<rect x="3" y="4" width="18" height="16" rx="1.5"/><path d="M3 9.3h18M3 14.7h18M9 4v5.3M15 4v5.3M6 9.3v5.4M12 9.3v5.4M18 9.3v5.4M9 14.7V20M15 14.7V20"/></svg>',
        router: SVG + '<circle cx="12" cy="12" r="9"/><path d="M12 7v10M7 12h10M10 9l2-2 2 2M10 15l2 2 2-2M9 10l-2 2 2 2M15 10l2 2-2 2"/></svg>',
        switch: SVG + '<rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h9l-2-2M18 14H9l2 2"/></svg>',
        vpn_gateway: SVG + '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><rect x="9" y="11" width="6" height="5" rx="1"/><path d="M10 11V9.5a2 2 0 0 1 4 0V11"/></svg>',
        load_balancer: SVG + '<circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="19" r="2.2"/><circle cx="12" cy="19" r="2.2"/><circle cx="19" cy="19" r="2.2"/><path d="M12 7.2v9.6M11 7l-5 10M13 7l5 10"/></svg>',
        windows_workstation: SVG + '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
        other: SVG + '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>'
    };
    var TYPE_LABEL = {linux_server: 'Linux server', windows_server: 'Windows server', hypervisor: 'Hypervisor',
                      firewall: 'Firewall', router: 'Router', switch: 'Switch', vpn_gateway: 'VPN gateway',
                      load_balancer: 'Load balancer', windows_workstation: 'Workstation', other: 'Other'};
    function typeOf(t) { return ICON[t] ? t : 'other'; }
    function icon(t) { return $(ICON[typeOf(t)]); }

    var LATEST = ' | sort 0 - sent_at | dedup event_key | eventstats max(run_id) AS lr by cve_id ' +
                 '| where isnull(run_id) OR run_id=lr ';

    var root = $('#gz-command');
    var data = {}, failed = {}, managers = {}, running = {}, sigs = {};
    var prev = {kpi: {}, fleet: null, intel: null, alerts: null};

    // ------------------------------------------------------------------ helpers
    function el(tag, cls, text) {
        var e = $('<' + tag + '>');
        if (cls) { e.addClass(cls); }
        if (text !== undefined && text !== null) { e.text(String(text)); }
        return e;
    }
    // every click opens the details panel on this page; nothing navigates away
    function opener(e, kind, id) {
        return e.attr('href', '#').addClass('gzc-open').on('click', function (ev) { ev.preventDefault(); openDrawer(kind, id); });
    }
    function cveLink(cls, cve) { return opener(el('a', cls, cve), 'cve', cve); }
    function devLink(cls, text, dev) { return opener(el('a', cls, text), 'device', dev); }
    function hhmmss(t) {
        var d = t ? new Date(t) : new Date();
        if (isNaN(d.getTime())) { d = new Date(Number(t) * 1000); }
        return isNaN(d.getTime()) ? '' : d.toTimeString().slice(0, 8);
    }
    function exposedGrade(g) { return g === 'confirmed' || g === 'likely'; }
    function money(v) { return '$' + (Number(v) || 0).toFixed(4); }

    // ------------------------------------------------------------------ searches
    function search(key, spl) {
        var sm = new SearchManager({id: 'gzc_' + key, search: 'index=gz_runs ' + spl, earliest_time: '0',
                                    latest_time: 'now', preview: false, cache: false, autostart: true});
        managers[key] = sm;
        var res = sm.data('results', {count: 0, output_mode: 'json_rows'});
        res.on('data', function () {
            var d = res.data(), rows = [];
            if (d && d.rows) {
                d.rows.forEach(function (r) {
                    var o = {};
                    d.fields.forEach(function (f, i) { o[f] = r[i]; });
                    rows.push(o);
                });
            }
            data[key] = rows; failed[key] = false; render();
        });
        sm.on('search:done', function (props) {
            if (props.content.resultCount === 0) { data[key] = []; failed[key] = false; render(); }
        });
        sm.on('search:start', function () { running[key] = true; });
        sm.on('search:done search:cancelled', function () { running[key] = false; });
        sm.on('search:error search:fail', function () { running[key] = false; failed[key] = true; render(); });
    }

    search('cases', 'sourcetype="gz:case"' + LATEST + '| table _time cve_id device hostname device_type grade ' +
           'decided_by reason os criticality rule_trace facts collect run_id variant cost_grade cost_grade_live cost_checks ' +
           'cost_checks_live cost_hunt cost_hunt_live cost_intel cost_intel_live cost_total cost_total_live');
    search('hits', 'sourcetype="gz:hit"' + LATEST + '| table _time cve_id device hostname outcome indicator src_ip log_id');
    search('rules', 'sourcetype="gz:rule"' + LATEST + '| table cve_id state spl saved_search tp fp');
    search('intel', 'sourcetype="gz:intel" kind="entry" deep_look="true" | sort 0 - sent_at | dedup event_key ' +
           '| sort 0 - _time | dedup cve_id | head 30 | table _time cve_id name product why card_action');
    search('cards', 'sourcetype="gz:intel" | sort 0 - sent_at | dedup event_key | sort 0 - _time | stats first(name) AS name '
           + 'first(product) AS product first(vendor) AS vendor first(cvss) AS cvss first(in_kev) AS in_kev '
           + 'first(date_added) AS date_added first(fixed) AS fixed first(description) AS description first(link) AS link '
           + 'first(status) AS status by cve_id');
    search('sources', 'sourcetype="gz:source" | sort 0 - sent_at | dedup event_key | table cve_id url domain kind kept reason facts');
    search('next', 'sourcetype="gz:next"' + LATEST + '| sort 0 cve_id order | table cve_id order action cites');
    search('agents', 'sourcetype="gz:agent" | sort 0 - sent_at | dedup event_key | sort 0 - _time | dedup agent ' +
           '| table agent state activity doing cve_id url');
    search('llm', 'sourcetype="gz:llm" | sort 0 - sent_at | dedup event_key ' +
           '| eval model=coalesce(model_name, model) | fillnull value="none" agent model cve_id phase replayed ' +
           '| stats count AS calls sum(tokens_in) AS tin ' +
           'sum(tokens_out) AS tout sum(cost_usd) AS paid sum(live_price_usd) AS live avg(latency_ms) AS ms ' +
           'by agent model cve_id phase replayed');
    search('scores', 'sourcetype="gz:score" | sort 0 - sent_at | dedup event_key | sort 0 run_id | table _time run_id ' +
           'scenario cve_id agreement precision recall false_confirmed keyed_devices planted_caught devices variants ' +
           'model_variants cost_usd tokens_in tokens_out');
    search('verdicts', 'sourcetype="gz:verdict" | sort 0 - sent_at | dedup event_key | fillnull value="none" agent ' +
           '| stats count by agent verdict planted');
    search('decisions', 'sourcetype="gz:decision" | sort 0 - sent_at | dedup event_key | fillnull value="none" agent ' +
           'decided_by | stats count by agent decided_by');
    search('timeline', 'sourcetype="gz:timeline" | sort 0 - sent_at | dedup event_key | sort 0 date ' +
           '| table cve_id stage date origin note ours');
    search('intelstats', 'sourcetype="gz:intel" | sort 0 - sent_at | dedup event_key | stats count(eval(kind="entry")) AS entries ' +
           'count(eval(kind="entry" AND deep_look="true")) AS deep count(eval(kind="card")) AS cards dc(cve_id) AS cves');
    search('runs', 'sourcetype="gz:run" | sort 0 - sent_at | dedup event_key | sort 0 - run_id ' +
           '| table run_id scenario status step mode search_backend started finished');

    setInterval(function () {
        // a search still running under a slow Splunk is left to finish, never cancelled by the next tick
        Object.keys(managers).forEach(function (k) { if (!running[k]) { managers[k].startSearch(); } });
    }, 5000);

    // ------------------------------------------------------------------ the page skeleton
    var S = {};
    function skeleton() {
        root.empty();
        var head = el('div', 'gzc-head');
        head.append(el('div', 'gzc-brand').append($('<img class="gzc-logo" alt="Ground Zero">').attr('src', '/static/app/groundzero/gz_logo_dark.png?v=2'),
            el('span', 'gzc-sub', 'How open are we to exploited CVEs')));
        S.clock = el('span', 'gzc-clock');
        head.append(el('div', 'gzc-right').append(el('span', 'gzc-live-dot'), el('span', 'gzc-live', 'LIVE'), S.clock,
            opener(el('a', 'gzc-nav', 'Statistics'), 'stats', null), opener(el('a', 'gzc-nav', 'Costs'), 'kpi', 'cost')));
        S.kpis = el('div', 'gzc-kpis');
        S.pipe = el('div', 'gzc-pipe gzc-panel');
        S.intel = el('div', 'gzc-col gzc-panel').append(el('h3', null, 'New intel'), el('div', 'gzc-body'));
        S.fleet = el('div', 'gzc-col gzc-panel').append(el('h3', null, 'Fleet · every device by its worst grade'),
                                                    el('div', 'gzc-body'));
        S.alerts = el('div', 'gzc-col gzc-panel').append(el('h3', null, 'Alerts'), el('div', 'gzc-body'));
        S.vulns = el('div', 'gzc-vulns gzc-panel').append(el('h3', null, 'Vulnerabilities · devices by grade'),
                                                     el('div', 'gzc-body'));
        root.append(head, S.kpis, S.pipe, el('div', 'gzc-cols').append(S.intel, S.fleet, S.alerts), S.vulns);
        S.shade = el('div', 'gzc-shade').on('click', closeDrawer);
        S.drawer = el('div', 'gzc-drawer');
        root.append(S.shade, S.drawer);
        S.grip = grip();
        root.append(S.grip);
        if (drawerW) { setDrawerW(drawerW); }
        $(document).on('keydown', function (ev) { if (ev.key === 'Escape') { closeDrawer(); } });
        var defs = [['exposed', 'Devices exposed', 'confirmed or likely', 'gzc-red'],
                    ['cves', 'Exploited CVEs hitting us', 'with an exposed device', 'gzc-orange'],
                    ['unknown', 'Unknown', 'a fact to collect', 'gzc-grey'],
                    ['cover', 'Rule coverage', 'exposed CVEs with an enabled rule', 'gzc-blue'],
                    ['seen', 'Attacks seen', 'log lines the hunt found', 'gzc-red'],
                    ['cost', 'Model cost · live price', '', 'gzc-green']];
        S.kpi = {};
        defs.forEach(function (d) {
            var v = el('div', 'gzc-kv', '–'), u = el('div', 'gzc-ku', d[2]);
            S.kpi[d[0]] = {v: v, u: u};
            S.kpis.append(opener(el('a', 'gzc-kpi gzc-panel ' + d[3]), 'kpi', d[0]).append(el('div', 'gzc-kt', d[1]), v, u));
        });
    }
    function body(sec) { return sec.find('.gzc-body'); }
    function waitOrFail(sec, key, waiting) {
        if (failed[key]) { body(sec).empty().append(el('div', 'gzc-empty gzc-fail', 'Search failed: ' + key)); return true; }
        if (data[key] === undefined) { body(sec).empty().append(el('div', 'gzc-empty', 'Loading…')); return true; }
        if (!data[key].length) { body(sec).empty().append(el('div', 'gzc-empty', waiting)); return true; }
        return false;
    }

    // ------------------------------------------------------------------ derived state
    function worstByDevice() {
        var dev = {};
        (data.cases || []).forEach(function (c) {
            var d = dev[c.device] || (dev[c.device] = {device: c.device, hostname: c.hostname, grade: 'not_affected',
                                                       type: c.device_type, cves: []});
            if ((RANK[c.grade] || 0) > (RANK[d.grade] || 0)) { d.grade = c.grade; }
            if (exposedGrade(c.grade)) { d.cves.push(c.cve_id); }
        });
        return dev;
    }

    // ------------------------------------------------------------------ sections
    function setKpi(key, value, numeric, under) {
        var k = S.kpi[key], old = prev.kpi[key];
        if (under !== undefined) { k.u.text(under); }
        if (old === value) { return; }
        prev.kpi[key] = value;
        if (numeric && typeof old === 'number') {
            var t0 = null, from = old;
            var step = function (ts) {
                if (t0 === null) { t0 = ts; }
                var p = Math.min(1, (ts - t0) / 600);
                k.v.text(Math.round(from + (value - from) * p));
                if (p < 1) { window.requestAnimationFrame(step); }
            };
            window.requestAnimationFrame(step);
        } else {
            k.v.text(value);
        }
        if (old !== undefined) {
            var card = k.v.parent();
            card.removeClass('gzc-bump');
            void card[0].offsetWidth;
            card.addClass('gzc-bump');
        }
    }

    function renderKpis() {
        if (data.cases) {
            var dev = worstByDevice(), ids = Object.keys(dev);
            var ex = ids.filter(function (i) { return exposedGrade(dev[i].grade); });
            setKpi('exposed', ex.length, true, 'confirmed or likely · of ' + ids.length + ' graded');
            var hitCves = {};
            data.cases.forEach(function (c) { if (exposedGrade(c.grade)) { hitCves[c.cve_id] = 1; } });
            setKpi('cves', Object.keys(hitCves).length, true);
            setKpi('unknown', ids.filter(function (i) { return dev[i].grade === 'unknown'; }).length, true);
            if (data.rules) {
                var exCves = {}, on = {};
                data.cases.forEach(function (c) { if (exposedGrade(c.grade)) { exCves[c.cve_id] = 1; } });
                data.rules.forEach(function (r) { if (r.state === 'enabled') { on[r.cve_id] = 1; } });
                var n = Object.keys(exCves).length;
                var covered = Object.keys(exCves).filter(function (c) { return on[c]; }).length;
                setKpi('cover', covered + ' / ' + n, false);
            }
        }
        if (data.hits) {
            var ok = data.hits.filter(function (h) { return h.outcome === 'success'; }).length;
            setKpi('seen', data.hits.length, true, ok + ' succeeded · ' + (data.hits.length - ok) + ' attempts');
        }
        if (data.llm) {
            var l = llmTotals(data.llm);
            setKpi('cost', money(l.live), false, 'paid ' + money(l.paid) + ' · ' + l.calls + ' model calls');
        }
    }

    // what each agent has done so far, as one number and a short label, from the rows
    function agentWork(a) {
        var cases = data.cases || [], ver = data.verdicts || [], is = (data.intelstats || [])[0] || {};
        var vsum = function (pred) { return sum(ver.filter(pred), 'count'); };
        var n = function (v) { return String(Number(v) || 0); };
        switch (a) {
        case 'scout': return [n(is.entries), 'entries found · ' + n(is.deep) + ' read closely'];
        case 'librarian': return [n(vsum(function (v) { return v.agent === 'librarian'; })), 'facts read · ' +
            n(vsum(function (v) { return v.agent === 'librarian' && v.verdict === 'supported'; })) + ' accepted'];
        case 'gatekeeper': return [n(vsum(function () { return true; })), 'claims checked · ' +
            n(vsum(function (v) { return v.verdict === 'unsupported'; })) + ' rejected'];
        case 'compactor': return [n(is.cards), 'intel cards · ' + n(is.cves) + ' CVEs'];
        case 'profiler': return [n(Object.keys(worstByDevice()).length), 'devices profiled'];
        case 'correlator':
            var rl = cases.filter(function (c) { return c.decided_by === 'rule'; }).length;
            return [n(cases.length), 'grades · ' + Math.round(100 * rl / Math.max(cases.length, 1)) + '% by rules'];
        case 'hunter': return [n((data.hits || []).length), 'attacks found in the logs'];
        case 'scorer':
            var sc = (data.scores || []).filter(function (x) { return x.agreement !== undefined && x.agreement !== ''; });
            return [sc.length ? pct(sc[sc.length - 1].agreement) : '–', 'agreement, latest run'];
        }
        return ['', ''];
    }


    // the Scout's live line: what it is reading right now (state working, idle, or stopped after 90 s without word)
    function scoutNow(P) {
        var s = (data.agents || []).filter(function (a) { return a.agent === 'scout'; })[0];
        var line = el('div', P + '-scout');
        if (!s) { return line.addClass(P + '-scout-off').append(el('span', P + '-scout-dot'), el('span', null, 'Scout now: no word yet')); }
        var st = s.state || 'idle', host = '';
        var m = /^https?:\/\/([^\/?#]+)/.exec(String(s.url || ''));
        if (m) { host = m[1]; }
        line.addClass(P + '-scout-' + st).attr('title', (s.activity || st) + (s.url ? ' · ' + s.url : ''));
        line.append(el('span', P + '-scout-dot'), el('b', null, 'Scout now'),
                    el('span', P + '-scout-doing', st === 'stopped' ? 'stopped: no word for 90 s' : (s.doing || s.activity || st)));
        if (s.cve_id) { line.append(cveLink(P === 'gzk' ? 'gzk-cve-sm' : 'gzc-cve-sm', s.cve_id)); }
        if (host && String(s.doing || '').indexOf(host) < 0) { line.append(el('span', P + '-scout-host', host)); }
        return line;
    }
    function renderPipeline() {
        var state = {};
        (data.agents || []).forEach(function (a) { state[a.agent] = a.state || 'idle'; });
        S.pipe.empty().append(el('div', 'gzc-pipe-cap').append(
            el('span', 'gzc-pipe-title', 'How a new CVE becomes a graded fleet'),
            el('span', 'gzc-dsub', ' · each agent: what it did so far and what it cost · click one for its decisions and checks')),
            scoutNow('gzc'));
        var row = el('div', 'gzc-pipe-row');
        PIPELINE.forEach(function (a, i) {
            var s = state[a] || 'idle', w = agentWork(a);
            var t = llmTotals((data.llm || []).filter(function (m) { return m.agent === a; }));
            if (i) {
                var arrow = el('div', 'gzc-arrow' + (s === 'working' ? ' gzc-arrow-on' : ''));
                for (var k = 0; k < 3; k++) { arrow.append(el('span', 'gzc-dotflow').css('animation-delay', (k * 0.5) + 's')); }
                row.append(arrow);
            }
            row.append(opener(el('a', 'gzc-node gzc-' + s), 'agent', a).append(
                el('div', 'gzc-node-head').append(el('span', 'gzc-node-name', a.charAt(0).toUpperCase() + a.slice(1)),
                                                  el('span', 'gzc-state gzc-state-' + s, s === 'working' ? 'working' : s)),
                el('div', 'gzc-node-num', w[0]),
                el('div', 'gzc-node-role', w[1]),
                el('div', 'gzc-node-cost', t.calls ? money(t.live) + ' · ' + t.calls + ' calls' : 'no model · $0')));
        });
        S.pipe.append(row);
    }

    function renderIntel() {
        if (waitOrFail(S.intel, 'intel', 'Waiting for the first feed entry…')) { return; }
        var first = prev.intel === null, seen = prev.intel || {}, now = {};
        var b = body(S.intel), keep = b.scrollTop();
        b.empty();
        data.intel.forEach(function (r, i) {
            now[r.cve_id] = 1;
            var card = el('div', 'gzc-card');
            if (first || !seen[r.cve_id]) { card.addClass('gzc-enter').css('animation-delay', (first ? i * 90 : 0) + 'ms'); }
            card.append(el('div', 'gzc-card-top').append(cveLink('gzc-cve', r.cve_id),
                                                         el('span', 'gzc-time', hhmmss(r._time))),
                        el('div', 'gzc-card-name', r.name || r.product || ''),
                        el('div', 'gzc-chips').append(r.why ? el('span', 'gzc-chip', r.why) : null,
                                                      r.card_action ? el('span', 'gzc-chip gzc-chip-ok', r.card_action) : null));
            b.append(card);
        });
        b.scrollTop(keep);
        prev.intel = now;
    }

    var zoom = 34;
    function setZoom(z) {
        zoom = Math.max(18, Math.min(72, z));
        S.fleet.find('.gzc-grid').css('--z', zoom + 'px');
        S.fleet.find('.gzc-zoom-val').text(Math.round(100 * zoom / 34) + '%');
    }
    function renderFleet() {
        if (waitOrFail(S.fleet, 'cases', 'Waiting for the first grades…')) { return; }
        var vpOld = S.fleet.find('.gzc-vp'), top = vpOld.scrollTop() || 0, left = vpOld.scrollLeft() || 0;
        var dev = worstByDevice(), first = prev.fleet === null, old = prev.fleet || {}, now = {};
        var list = Object.keys(dev).map(function (k) { return dev[k]; }).sort(function (a, b) {
            return (RANK[b.grade] - RANK[a.grade]) || String(a.hostname).localeCompare(String(b.hostname));
        });
        var counts = {};
        var grid = el('div', 'gzc-grid').css('--z', zoom + 'px');
        list.forEach(function (d) {
            now[d.device] = d.grade;
            counts[d.grade] = (counts[d.grade] || 0) + 1;
            var sq = devLink('gzc-sq gzc-bg-' + d.grade, null, d.device)
                .attr('title', d.hostname + ' · ' + TYPE_LABEL[typeOf(d.type)] + ' · ' + LABEL[d.grade]).append(icon(d.type));
            if (!first && old[d.device] !== d.grade) { sq.addClass('gzc-pulse'); }
            grid.append(sq);
        });
        var legend = el('div', 'gzc-legend');
        GRADES.forEach(function (g) {
            legend.append(opener(el('a', 'gzc-key'), 'grade', g).append(el('span', 'gzc-dot gzc-bg-' + g),
                                                     el('span', null, LABEL[g] + ' ' + (counts[g] || 0))));
        });
        var types = {};
        list.forEach(function (d) { types[typeOf(d.type)] = (types[typeOf(d.type)] || 0) + 1; });
        var tl = el('div', 'gzc-legend gzc-types');
        Object.keys(TYPE_LABEL).forEach(function (t) {
            if (types[t]) { tl.append(el('span', 'gzc-key').append(el('span', 'gzc-ticon').append(icon(t)), el('span', null, TYPE_LABEL[t] + ' ' + types[t]))); }
        });
        var tools = el('div', 'gzc-zoom').append(
            el('button', 'gzc-zbtn', '−').attr('title', 'Zoom out').on('click', function () { setZoom(zoom - 8); }),
            el('span', 'gzc-zoom-val', Math.round(100 * zoom / 34) + '%'),
            el('button', 'gzc-zbtn', '+').attr('title', 'Zoom in').on('click', function () { setZoom(zoom + 8); }),
            el('button', 'gzc-zbtn gzc-zfit', 'Fit').attr('title', 'Back to the whole fleet').on('click', function () { setZoom(34); }));
        var vp = el('div', 'gzc-vp').append(grid).on('wheel', function (ev) {
            var e = ev.originalEvent;
            if (e.ctrlKey || e.metaKey) { e.preventDefault(); setZoom(zoom + (e.deltaY < 0 ? 4 : -4)); }
        });
        body(S.fleet).empty().append(el('div', 'gzc-fleet-top').append(legend, tools), vp, tl);
        vp.scrollTop(top); vp.scrollLeft(left);
        prev.fleet = now;
    }

    function renderAlerts() {
        if (failed.cases || failed.hits) { body(S.alerts).empty().append(el('div', 'gzc-empty gzc-fail', 'Search failed: alerts')); return; }
        if (data.cases === undefined || data.hits === undefined) { body(S.alerts).empty().append(el('div', 'gzc-empty', 'Loading…')); return; }
        var rows = [];
        data.cases.forEach(function (c) {
            if (exposedGrade(c.grade)) {
                rows.push({key: 'c|' + c.cve_id + '|' + c.device, t: c._time, what: c.grade, label: LABEL[c.grade],
                           cve: c.cve_id, device: c.device, host: c.hostname, detail: c.reason});
            }
        });
        data.hits.forEach(function (h) {
            rows.push({key: 'h|' + h.cve_id + '|' + h.device + '|' + h.log_id, t: h._time, what: 'hit-' + h.outcome,
                       label: 'Hit · ' + h.outcome, cve: h.cve_id, device: h.device, host: h.hostname, log: h.log_id,
                       detail: (h.indicator || '') + (h.src_ip ? ' from ' + h.src_ip : '')});
        });
        if (!rows.length) {
            body(S.alerts).empty().append(el('div', 'gzc-empty', failed.cases || failed.hits ? 'Search failed: alerts'
                                                                                         : 'No alerts yet. Quiet is good.'));
            return;
        }
        rows.sort(function (a, b) { return String(b.t).localeCompare(String(a.t)); });
        var first = prev.alerts === null, seen = prev.alerts || {}, now = {};
        var b = body(S.alerts), keep = b.scrollTop();
        b.empty();
        rows.slice(0, 60).forEach(function (r, i) {
            now[r.key] = 1;
            var row = el('div', 'gzc-alert');
            if (first || !seen[r.key]) { row.addClass('gzc-enter').css('animation-delay', (first ? i * 70 : 0) + 'ms'); }
            if (r.what === 'hit-success' && !first && !seen[r.key]) { row.addClass('gzc-flash'); }
            row.append(gradeChip(r.what, r.cve, r.device, r.log).text(r.label),
                       el('div', 'gzc-alert-main').append(
                           el('div').append(devLink('gzc-host', r.host || r.device, r.device), ' ',
                                            cveLink('gzc-cve-sm', r.cve)),
                           el('div', 'gzc-alert-detail', r.detail || '')),
                       el('span', 'gzc-time', hhmmss(r.t)));
            b.append(row);
        });
        b.scrollTop(keep);
        prev.alerts = now;
    }

    function renderVulns() {
        if (waitOrFail(S.vulns, 'cases', 'Waiting for the first exploited CVE…')) { return; }
        var by = {}, rule = {}, hits = {}, card = {};
        (data.rules || []).forEach(function (r) { rule[r.cve_id] = r.state; });
        (data.hits || []).forEach(function (h) { hits[h.cve_id] = (hits[h.cve_id] || 0) + 1; });
        (data.cards || []).forEach(function (c) { card[c.cve_id] = c; });
        data.cases.forEach(function (c) {
            var v = by[c.cve_id] || (by[c.cve_id] = {cve: c.cve_id, confirmed: 0, likely: 0, unknown: 0});
            if (v[c.grade] !== undefined) { v[c.grade] += 1; }
        });
        var list = Object.keys(by).map(function (k) { return by[k]; })
            .filter(function (v) { return v.confirmed + v.likely + v.unknown > 0; })
            .sort(function (a, b) { return (b.confirmed - a.confirmed) || (b.likely - a.likely) || (b.unknown - a.unknown); });
        var max = Math.max.apply(null, list.map(function (v) { return v.confirmed + v.likely + v.unknown; }).concat([1]));
        var b = body(S.vulns).empty();
        if (!list.length) { b.append(el('div', 'gzc-empty', 'No exploited CVE reaches the fleet.')); return; }
        list.slice(0, 4).forEach(function (v) {
            var bar = el('div', 'gzc-bar');
            ['confirmed', 'likely', 'unknown'].forEach(function (g) {
                if (v[g]) { bar.append(el('span', 'gzc-seg gzc-bg-' + g, v[g]).css('width', (100 * v[g] / max) + '%')); }
            });
            var c = card[v.cve] || {}, st = rule[v.cve] || 'none';
            b.append(el('div', 'gzc-vrow').append(
                el('div', 'gzc-vname').append(cveLink('gzc-cve', v.cve),
                                              el('div', 'gzc-vprod', c.name || c.product || '')),
                bar,
                el('span', 'gzc-rule gzc-rule-' + st, 'Rule: ' + st),
                el('span', 'gzc-vhits' + (hits[v.cve] ? ' gzc-vhits-on' : ''), (hits[v.cve] || 0) + ' hits')));
        });
    }


    // ------------------------------------------------------------------ details panel (on this page)
    var DO_FIRST = {
        confirmed: 'Patch now, or take it off the network until patched. Check its hits for a past attack.',
        likely: 'Patch soon. Until then apply the mitigation, or collect the missing fact to settle it.',
        unknown: 'Collect the missing fact. The device is graded again by itself when it arrives.',
        mitigated: 'Keep the blocking setting in place, and patch in the next maintenance window.',
        not_affected: 'No action for this vulnerability.'
    };
    var drawerView = null;
    function openDrawer(kind, id) {
        drawerView = {kind: kind, id: id};
        S.drawer.scrollTop(0);
        renderDrawer();
        S.drawer.addClass('gzc-drawer-open'); S.shade.addClass('gzc-shade-on');
        placeGrip();
    }
    function closeDrawer() {
        drawerView = null;
        S.drawer.removeClass('gzc-drawer-open'); S.shade.removeClass('gzc-shade-on');
        if (S.grip) { S.grip.removeClass('gzc-grip-on'); }
    }

    // the side panel can be stretched: drag its left edge (or arrow keys on it); double-click resets; the width is kept
    var drawerW = null;
    try { drawerW = Number(window.localStorage.getItem('gz.drawerW')) || null; } catch (e) { drawerW = null; }
    function setDrawerW(w) {
        drawerW = w === null ? null : Math.round(Math.max(380, Math.min(window.innerWidth - 40, w)));
        S.drawer.css(drawerW ? {width: drawerW + 'px', maxWidth: 'none'} : {width: '', maxWidth: ''});
        try { if (drawerW) { window.localStorage.setItem('gz.drawerW', drawerW); } else { window.localStorage.removeItem('gz.drawerW'); } } catch (e) {}
        placeGrip();
    }
    function placeGrip() {
        if (!S.grip || !S.drawer.hasClass('gzc-drawer-open')) { return; }
        S.grip.addClass('gzc-grip-on').css('right', (S.drawer.outerWidth() - 5) + 'px');
    }
    function grip() {
        return el('div', 'gzc-grip').attr({title: 'Drag to resize · double-click to reset', role: 'separator',
                                          'aria-orientation': 'vertical', 'aria-label': 'Resize the panel', tabindex: 0})
            .on('mousedown', function (ev) {
                ev.preventDefault();
                var move = function (e) { setDrawerW(window.innerWidth - e.clientX); };
                var up = function () { $(document).off('mousemove', move).off('mouseup', up); $('body').removeClass('gzc-resizing'); };
                $('body').addClass('gzc-resizing');
                $(document).on('mousemove', move).on('mouseup', up);
            })
            .on('dblclick', function () { setDrawerW(null); })
            .on('keydown', function (ev) {
                if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
                    ev.preventDefault();
                    setDrawerW(S.drawer.outerWidth() + (ev.key === 'ArrowLeft' ? 40 : -40));
                }
            });
    }
    $(window).on('resize', function () { if (drawerW) { setDrawerW(drawerW); } else { placeGrip(); } });
    function section(title) { return el('div', 'gzc-dsec').append(el('h3', null, title)); }
    function kv(k, v) { return el('div', 'gzc-kvrow').append(el('span', 'gzc-k', k), el('span', 'gzc-v', v)); }
    // every grade or hit label opens the event behind it: what it means, why, and the log lines for a hit
    function gradeChip(g, cve, dev, logId) {
        var e = el('a', 'gzc-badge gzc-bg-' + g, LABEL[g] || g);
        if (cve && dev) { return opener(e, 'event', {grade: g, cve: cve, device: dev, log: logId}); }
        return LABEL[g] ? opener(e, 'grade', g) : e;
    }

    function renderDrawer() {
        if (!drawerView || !S.drawer) { return; }
        var top = S.drawer.scrollTop(), evTop = S.drawer.find('.gzc-evlist').scrollTop() || 0;
        S.drawer.empty().append(el('button', 'gzc-close', '×').attr('title', 'Close (Esc)').on('click', closeDrawer));
        ({device: drawDevice, cve: drawCve, kpi: drawKpi, agent: drawAgent, stats: drawStats, event: drawEvent,
          grade: drawGrade})[drawerView.kind](drawerView.id);
        if (drawerView.kind === 'event') {
            var hit = S.drawer.find('.gzc-ev-focus').first(), lst = S.drawer.find('.gzc-evlist');
            if (hit.length && !drawerView.jumped) {
                // jump to the events: the exploit line in view inside the list, and the list in view in the panel
                drawerView.jumped = true;
                lst.scrollTop(Math.max(0, hit[0].offsetTop - 80));
                S.drawer.scrollTop(S.drawer.scrollTop() + lst.position().top - 120);
                return;
            }
            lst.scrollTop(evTop);
        }
        S.drawer.scrollTop(top);
    }

    function drawDevice(id) {
        var rows = (data.cases || []).filter(function (c) { return c.device === id; })
            .sort(function (a, b) { return (RANK[b.grade] || 0) - (RANK[a.grade] || 0); });
        var hits = (data.hits || []).filter(function (h) { return h.device === id; });
        var d = rows[0] || {};
        var worst = d.grade || 'not_affected';
        S.drawer.append(el('div', 'gzc-dkind', 'Device'),
                        el('div', 'gzc-dtitle').append(el('span', 'gzc-dicon gzc-bg-' + worst).append(icon(d.device_type)),
                                                       el('span', null, d.hostname || id), ' ', gradeChip(worst)),
                        el('div', 'gzc-dsub', [String(d.device_type || '').replace(/_/g, ' '), d.os,
                            d.criticality ? 'criticality ' + d.criticality : null]
                            .filter(Boolean).join(' · ')),
                        el('div', 'gzc-dofirst', DO_FIRST[worst]));
        var exposed = rows.filter(function (r) { return RANK[r.grade] >= 3; });
        var sec = section('Its exploited CVEs (' + exposed.length + ' need attention, ' + rows.length + ' checked)');
        (exposed.length ? exposed : rows.slice(0, 3)).forEach(function (r) {
            var box = el('div', 'gzc-dbox gzc-bl-' + r.grade);
            var c = cardOf(r.cve_id);
            box.append(el('div', 'gzc-dbox-top').append(cveLink('gzc-cve', r.cve_id), gradeChip(r.grade, r.cve_id, id)),
                       el('div', 'gzc-dsub', c.name || c.product || ''),
                       el('div', 'gzc-why', r.reason || ''),
                       el('div', 'gzc-dsub', r.decided_by === 'rule' ? 'Decided by a rule · $0' : 'Decided by the model, checked by the Gatekeeper'));
            var steps = String(r.rule_trace || '').split(' → ').filter(Boolean);
            if (steps.length) {
                var tr = el('div', 'gzc-trace');
                steps.forEach(function (st, i) { if (i) { tr.append(el('span', 'gzc-trace-arrow', '→')); } tr.append(el('span', 'gzc-step', st)); });
                box.append(tr);
            }
            var facts = String(r.facts || '').split(' | ').filter(Boolean);
            if (facts.length) {
                var ul = el('ul', 'gzc-facts');
                facts.forEach(function (f) { ul.append(el('li', null, f)); });
                box.append(el('div', 'gzc-label', 'What the device\'s record shows'), ul);
            }
            if (r.collect) { box.append(el('div', 'gzc-label', 'Collect on this device'), el('div', 'gzc-collect', r.collect)); }
            sec.append(box);
        });
        S.drawer.append(sec);
        var hs = section('Attacks seen on it (' + hits.length + ')');
        if (!hits.length) { hs.append(el('div', 'gzc-empty', 'No exploit attempt in its logs.')); }
        hits.forEach(function (h) {
            hs.append(el('div', 'gzc-alert').append(gradeChip('hit-' + h.outcome, h.cve_id, id, h.log_id).text('Hit · ' + h.outcome),
                el('div', 'gzc-alert-main').append(cveLink('gzc-cve-sm', h.cve_id),
                    el('div', 'gzc-alert-detail', (h.indicator || '') + (h.src_ip ? ' from ' + h.src_ip : ''))),
                el('span', 'gzc-time', hhmmss(h._time))));
        });
        S.drawer.append(hs);
        var cs = section('Cost of this device\'s view');
        var parts = [['Its grades', 'cost_grade'], ['Checks on its claims', 'cost_checks'], ['Its share of the hunt', 'cost_hunt'],
                     ['Its share of the intel (shared)', 'cost_intel']];
        var rowsC = parts.map(function (p) {
            var paid = sum(rows, p[1]), live = sum(rows, p[1] + '_live');
            return [p[0], money(live), money(paid)];
        });
        rowsC.push(['Total', money(sum(rows, 'cost_total_live')), money(sum(rows, 'cost_total'))]);
        var byRule = rows.filter(function (r) { return r.decided_by === 'rule'; }).length;
        cs.append(table(['Part', 'Live price', 'Paid'], rowsC),
                  el('div', 'gzc-dsub', byRule + ' of ' + rows.length + ' grades decided by a rule, at $0'));
        S.drawer.append(cs);
    }

    function cardOf(cve) {
        return (data.cards || []).filter(function (c) { return c.cve_id === cve; })[0] || {};
    }

    function drawCve(cve) {
        var c = cardOf(cve);
        var rows = (data.cases || []).filter(function (r) { return r.cve_id === cve; });
        var rule = (data.rules || []).filter(function (r) { return r.cve_id === cve; })[0];
        var next = (data.next || []).filter(function (n) { return n.cve_id === cve; })
            .sort(function (a, b) { return Number(a.order) - Number(b.order); });
        var hits = (data.hits || []).filter(function (h) { return h.cve_id === cve; });
        var counts = {};
        rows.forEach(function (r) { counts[r.grade] = (counts[r.grade] || 0) + 1; });
        S.drawer.append(el('div', 'gzc-dkind', 'Exploited vulnerability'),
                        el('div', 'gzc-dtitle gzc-mono', cve),
                        el('div', 'gzc-dname', c.name || ''),
                        el('div', 'gzc-dsub', [c.vendor, c.product].filter(Boolean).join(' · ')));
        // the record itself, so a CVE with little data still says what it is and where to read it
        if (c.description) { S.drawer.append(el('div', 'gzc-desc', c.description)); }
        if (/^https:\/\//.test(String(c.link || ''))) {
            S.drawer.append(el('a', 'gzc-record', 'Open the record ↗').attr({href: c.link, target: '_blank', rel: 'noopener noreferrer'})
                .attr('title', c.link));
        }
        var facts = el('div', 'gzc-dfacts');
        if (c.status) { facts.append(kv('Record status', c.status)); }
        if (c.cvss) { facts.append(kv('CVSS', c.cvss)); }
        facts.append(kv('In CISA KEV', String(c.in_kev) === 'true' ? 'yes' + (c.date_added ? ', since ' + c.date_added : '') : 'no'));
        if (c.fixed) { facts.append(kv('Fixed in', c.fixed)); }
        facts.append(kv('Attacks seen', String(hits.length)));
        S.drawer.append(facts);
        var gs = el('div', 'gzc-legend');
        GRADES.forEach(function (g) {
            if (counts[g]) { gs.append(el('span', 'gzc-key').append(el('span', 'gzc-dot gzc-bg-' + g), el('span', null, LABEL[g] + ' ' + counts[g]))); }
        });
        var ns = section('What to do next');
        if (!next.length) { ns.append(el('div', 'gzc-empty', 'No next step yet.')); }
        var ol = el('ol', 'gzc-next');
        next.forEach(function (n) { ol.append(el('li').append(el('div', null, n.action), n.cites ? el('div', 'gzc-dsub', 'From: ' + n.cites) : null)); });
        S.drawer.append(ns.append(ol));
        var ds = section('Devices · ' + rows.length + ' checked').append(gs);
        rows.filter(function (r) { return RANK[r.grade] >= 3; })
            .sort(function (a, b) { return (RANK[b.grade] - RANK[a.grade]) || String(a.hostname).localeCompare(String(b.hostname)); })
            .forEach(function (r) {
                ds.append(el('div', 'gzc-alert').append(gradeChip(r.grade, cve, r.device),
                    el('div', 'gzc-alert-main').append(devLink('gzc-host', r.hostname || r.device, r.device),
                                                       el('div', 'gzc-alert-detail', r.reason || ''))));
            });
        S.drawer.append(ds);
        var rs = section('Detection rule');
        if (!rule) {
            // why there is no rule: it is drafted only for a CVE in our fleet, from indicators a source published
            var inFleet = rows.some(function (r) { return exposedGrade(r.grade); });
            var hasIocs = next.some(function (n) { return String(n.cites || '').indexOf('iocs') >= 0; });
            rs.append(el('div', 'gzc-empty', !inFleet ? 'No rule: not in our fleet.'
                : hasIocs ? 'No rule yet: the card has indicators; the Hunter drafts it in the next run.'
                : 'No rule yet: no source has published indicators; drafted when one does.'));
        } else {
            rs.append(el('div', 'gzc-dfacts').append(kv('State', rule.state || ''), kv('Saved search', rule.saved_search || ''),
                                                    kv('On the recorded logs', (rule.tp || 0) + ' attacks found · ' + (rule.fp || 0) + ' false alarms')),
                      el('pre', 'gzc-spl', rule.spl || ''));
        }
        S.drawer.append(rs);
        var calls = (data.llm || []).filter(function (m) { return m.cve_id === cve; });
        var t = llmTotals(calls);
        var cs = section('Cost of this CVE · ' + money(t.live) + ' live, ' + money(t.paid) + ' paid');
        cs.append(table(['Phase', 'Calls', 'Tokens', 'Live price', 'Paid'], groupLlm(calls, 'phase')),
                  table(['Agent', 'Calls', 'Tokens', 'Live price', 'Paid'], groupLlm(calls, 'agent')));
        var nd = rows.length || 1;
        cs.append(el('div', 'gzc-dsub', 'Per device checked: ' + money(t.live / nd) + ' live · ' +
                     rows.filter(function (r) { return r.decided_by === 'rule'; }).length + ' of ' + rows.length + ' grades decided by a rule'));
        S.drawer.append(cs);
        var sc = (data.scores || []).filter(function (x) { return x.cve_id === cve; });
        if (sc.length) {
            S.drawer.append(section('Accuracy of its runs').append(scoreTable(sc)));
        }
        var pages = (data.sources || []).filter(function (x) { return x.cve_id === cve; });
        var ps = section('Pages read · ' + pages.length);
        if (!pages.length) { ps.append(el('div', 'gzc-empty', 'No page read yet.')); }
        pages.forEach(function (x) {
            var ok = /^https:\/\//.test(String(x.url || '')), kept = String(x.kept) === 'true';
            ps.append(el('div', 'gzc-page' + (kept ? '' : ' gzc-page-off')).append(
                ok ? el('a', 'gzc-page-url', x.domain || x.url).attr({href: x.url, target: '_blank', rel: 'noopener noreferrer', title: x.url})
                   : el('span', 'gzc-page-url', x.domain || x.kind || 'page'),
                el('span', 'gzc-dsub', [kept ? 'kept' : 'turned down', x.facts ? x.facts + ' facts' : null, kept ? null : x.reason]
                    .filter(Boolean).join(' · '))));
        });
        S.drawer.append(ps);
        var tl = (data.timeline || []).filter(function (x) { return x.cve_id === cve; });
        var ts = section('Timeline · the world\'s events and ours');
        if (!tl.length) { ts.append(el('div', 'gzc-empty', 'No events recorded.')); }
        tl.forEach(function (x) {
            ts.append(el('div', 'gzc-tl' + (String(x.ours) === 'true' ? ' gzc-tl-ours' : '')).append(
                el('span', 'gzc-time', String(x.date || '').slice(0, 16).replace('T', ' ')),
                el('span', 'gzc-step', x.stage), el('span', 'gzc-dsub', [x.origin, x.note].filter(Boolean).join(' · '))));
        });
        S.drawer.append(ts);
    }

    // ------------------------------------------------------------------ an event: a grade or a hit, and its log lines
    var MEANING = {
        confirmed: 'Vulnerable. The version is affected and every condition the attack needs is verified on this device.',
        likely: 'Probably vulnerable. The version is affected, but not every condition could be verified.',
        unknown: 'Cannot tell yet. A fact the decision needs is missing from this device\'s record.',
        mitigated: 'The version is affected, but a setting or mitigation on this device blocks the attack.',
        not_affected: 'Not affected. The product here is outside the affected versions or lacks what the flaw needs.',
        'hit-success': 'An exploit attempt in this device\'s web log that the server answered as if it worked. Treat the device as compromised.',
        'hit-attempt': 'An exploit attempt in this device\'s web log that did not succeed. Someone is trying.'
    };
    var evCache = {}, evSeq = 0;
    function deviceEvents(dev) {
        var safe = String(dev || '').replace(/[^\w.:-]/g, '');
        if (!safe) { return {rows: [], failed: false}; }
        if (evCache[safe]) { return evCache[safe]; }
        var c = evCache[safe] = {rows: null, failed: false};
        evSeq += 1;
        var sm = new SearchManager({id: 'gzc_ev_' + evSeq, search: 'index=gz_web sourcetype="gz:web" host="' + safe + '" ' +
            '| sort 0 _time | head 300 | table _time log_id src_ip method path status user_agent upload_filename',
            earliest_time: '0', latest_time: 'now', preview: false, cache: false, autostart: true});
        var res = sm.data('results', {count: 0, output_mode: 'json_rows'});
        var done = function () { if (drawerView && drawerView.kind === 'event') { renderDrawer(); } };
        res.on('data', function () {
            var d = res.data(), rows = [];
            (d && d.rows || []).forEach(function (row) { var o = {}; d.fields.forEach(function (f, i) { o[f] = row[i]; }); rows.push(o); });
            c.rows = rows; done();
        });
        sm.on('search:done', function (props) { if (props.content.resultCount === 0) { c.rows = []; done(); } });
        sm.on('search:error search:fail', function () { c.failed = true; delete evCache[safe]; done(); });
        return c;
    }

    function drawEvent(ev) {
        var c = (data.cases || []).filter(function (x) { return x.cve_id === ev.cve && x.device === ev.device; })[0] || {};
        var hits = (data.hits || []).filter(function (h) { return h.cve_id === ev.cve && h.device === ev.device; });
        var isHit = String(ev.grade).indexOf('hit-') === 0, card = cardOf(ev.cve);
        var title = isHit ? 'Hit · ' + ev.grade.slice(4) : (LABEL[ev.grade] || ev.grade);
        S.drawer.append(el('div', 'gzc-dkind', isHit ? 'Attack seen in the logs' : 'Grade'),
            el('div', 'gzc-dtitle').append(gradeChip(ev.grade).text(title), devLink('gzc-host', c.hostname || ev.device, ev.device),
                                           cveLink('gzc-cve-sm', ev.cve)),
            el('div', 'gzc-dsub', card.name || ''),
            el('div', 'gzc-dofirst', MEANING[ev.grade] || ''));
        if (c.grade) {
            var why = section('Why this device is ' + (LABEL[c.grade] || c.grade).toLowerCase() + ' for this CVE');
            why.append(el('div', 'gzc-why', c.reason || ''),
                       el('div', 'gzc-dsub', c.decided_by === 'rule' ? 'Decided by a rule · $0' : 'Decided by the model, checked by the Gatekeeper'));
            var steps = String(c.rule_trace || '').split(' → ').filter(Boolean);
            if (steps.length) {
                var tr = el('div', 'gzc-trace');
                steps.forEach(function (st, i) { if (i) { tr.append(el('span', 'gzc-trace-arrow', '→')); } tr.append(el('span', 'gzc-step', st)); });
                why.append(el('div', 'gzc-label', 'The rule path'), tr);
            }
            var facts = String(c.facts || '').split(' | ').filter(Boolean);
            if (facts.length) {
                var ul = el('ul', 'gzc-facts');
                facts.forEach(function (f) { ul.append(el('li', null, f)); });
                why.append(el('div', 'gzc-label', 'What the device\'s record shows'), ul);
            }
            if (c.collect) { why.append(el('div', 'gzc-label', 'Collect on this device'), el('div', 'gzc-collect', c.collect)); }
            why.append(el('div', 'gzc-label', 'What to do'), el('div', null, DO_FIRST[c.grade] || ''));
            S.drawer.append(why);
        }
        var es = section('Events · this device\'s web log' + (hits.length ? ' · ' + hits.length + ' exploit line(s) highlighted' : ''));
        if (!hits.length && !isHit) {
            es.append(el('div', 'gzc-empty', 'The hunt found no exploit attempt for this CVE in this device\'s logs.'));
            S.drawer.append(es);
            return;
        }
        var evs = deviceEvents(ev.device), hitIds = {};
        hits.forEach(function (h) { hitIds[String(h.log_id)] = h; });
        if (evs.failed) { es.append(el('div', 'gzc-empty gzc-fail', 'Search failed: the web log')); }
        else if (evs.rows === null) { es.append(el('div', 'gzc-empty', 'Reading the log lines from Splunk…')); }
        else if (!evs.rows.length) { es.append(el('div', 'gzc-empty', 'No log lines stored for this device.')); }
        else {
            var focus = ev.log !== undefined && ev.log !== null ? String(ev.log) : (hits[0] ? String(hits[0].log_id) : null);
            var list = el('div', 'gzc-evlist');
            evs.rows.forEach(function (x) {
                var h = hitIds[String(x.log_id)];
                var line = el('div', 'gzc-ev' + (h ? ' gzc-ev-hit gzc-ev-' + h.outcome : '') + (String(x.log_id) === focus ? ' gzc-ev-focus' : ''));
                line.append(el('span', 'gzc-ev-time', String(x._time || '').slice(0, 19).replace('T', ' ')),
                            el('span', 'gzc-ev-status', x.status || ''),
                            el('span', 'gzc-ev-req', [x.method, x.path].filter(Boolean).join(' ')),
                            el('span', 'gzc-ev-src', x.src_ip || ''));
                if (h) {
                    line.append(el('div', 'gzc-ev-note', (h.outcome === 'success' ? 'Exploit succeeded' : 'Exploit attempt') +
                        (h.indicator ? ' · matched ' + h.indicator : '') + (x.upload_filename ? ' · upload ' + x.upload_filename : '') +
                        (x.user_agent ? ' · ' + x.user_agent : '')));
                }
                list.append(line);
            });
            es.append(list);
        }
        S.drawer.append(es);
    }

    function drawGrade(g) {
        var dev = worstByDevice(), list = Object.keys(dev).map(function (i) { return dev[i]; })
            .filter(function (d) { return d.grade === g; });
        S.drawer.append(el('div', 'gzc-dkind', 'Grade'), el('div', 'gzc-dtitle').append(gradeChip(g)),
                        el('div', 'gzc-dofirst', MEANING[g] || ''), el('div', 'gzc-dsub', 'What to do: ' + (DO_FIRST[g] || '')));
        var rows = (data.cases || []).filter(function (c) { return c.grade === g; });
        S.drawer.append(section(list.length + ' devices have this as their worst grade · ' + rows.length + ' device–CVE pairs').append(
            table(['Device', 'CVE', 'Why'], rows.slice(0, 200).map(function (c) {
                return [devLink('gzc-host', c.hostname || c.device, c.device), cveLink('gzc-cve-sm', c.cve_id),
                        gradeChip(g, c.cve_id, c.device).text(c.reason || LABEL[g])];
            }))));
    }

    // ------------------------------------------------------------------ tables, totals, the other panels
    function sum(rows, f) { return rows.reduce(function (a, r) { return a + (Number(r[f]) || 0); }, 0); }
    function table(head, rows) {
        var t = el('table', 'gzc-table'), tr = el('tr');
        head.forEach(function (h) { tr.append(el('th', null, h)); });
        t.append(el('thead').append(tr));
        var tb = el('tbody');
        rows.forEach(function (r) {
            var row = el('tr');
            r.forEach(function (c) { row.append(c instanceof $ ? el('td').append(c) : el('td', null, c)); });
            tb.append(row);
        });
        if (!rows.length) { tb.append(el('tr').append(el('td', 'gzc-empty', 'Nothing yet.').attr('colspan', head.length))); }
        return t.append(tb);
    }
    function llmTotals(rows) {
        return {calls: sum(rows || [], 'calls'), live: sum(rows || [], 'live'), paid: sum(rows || [], 'paid'),
                tokens: sum(rows || [], 'tin') + sum(rows || [], 'tout')};
    }
    function groupLlm(rows, field) {
        var g = {};
        rows.forEach(function (m) { (g[m[field]] = g[m[field]] || []).push(m); });
        return Object.keys(g).map(function (k) { var t = llmTotals(g[k]); return [k, t, g[k]]; })
            .sort(function (a, b) { return b[1].live - a[1].live; })
            .map(function (x) { return [x[0], String(x[1].calls), String(x[1].tokens), money(x[1].live), money(x[1].paid)]; });
    }
    function pct(v) { return v === undefined || v === null || v === '' ? '–' : Math.round(Number(v) * (Number(v) <= 1 ? 100 : 1)) + '%'; }
    function scoreTable(sc) {
        return table(['Run', 'CVE', 'Agreement', 'Precision', 'Recall', 'False confirmed', 'Planted claim caught'],
            sc.map(function (x) {
                return [String(x.run_id), x.cve_id || '', pct(x.agreement), pct(x.precision), pct(x.recall),
                        String(x.false_confirmed || 0), String(x.planted_caught === undefined ? '–' : x.planted_caught)];
            }));
    }
    function deviceList(devs) {
        return table(['Device', 'Grade', 'CVEs'], devs.map(function (d) {
            return [devLink('gzc-host', d.hostname || d.device, d.device), gradeChip(d.grade),
                    el('span').append(d.cves.slice(0, 4).map(function (c) { return cveLink('gzc-cve-sm', c); }))];
        }));
    }

    function drawKpi(k) {
        var dev = worstByDevice(), list = Object.keys(dev).map(function (i) { return dev[i]; });
        var titles = {exposed: 'Devices exposed', cves: 'Exploited CVEs hitting us', unknown: 'Unknown devices',
                      cover: 'Rule coverage', seen: 'Attacks seen', cost: 'Model cost'};
        S.drawer.append(el('div', 'gzc-dkind', 'Headline number'), el('div', 'gzc-dtitle', titles[k]));
        if (k === 'exposed') {
            S.drawer.append(section('Confirmed or likely on at least one exploited CVE').append(
                deviceList(list.filter(function (d) { return exposedGrade(d.grade); }))));
        } else if (k === 'unknown') {
            var rows = (data.cases || []).filter(function (c) { return c.grade === 'unknown'; });
            S.drawer.append(section('A fact is missing; collect it and the device is graded again').append(
                table(['Device', 'CVE', 'Collect'], rows.map(function (c) {
                    return [devLink('gzc-host', c.hostname || c.device, c.device), cveLink('gzc-cve-sm', c.cve_id), c.collect || c.reason || ''];
                }))));
        } else if (k === 'cves' || k === 'cover') {
            var by = {}, rule = {};
            (data.rules || []).forEach(function (x) { rule[x.cve_id] = x; });
            (data.cases || []).forEach(function (c) {
                var v = by[c.cve_id] || (by[c.cve_id] = {confirmed: 0, likely: 0, unknown: 0});
                if (v[c.grade] !== undefined) { v[c.grade] += 1; }
            });
            var cves = Object.keys(by).filter(function (c) { return by[c].confirmed + by[c].likely > 0; });
            S.drawer.append(section(cves.length + ' exploited CVEs reach the fleet').append(
                table(['CVE', 'Confirmed', 'Likely', 'Unknown', 'Rule', 'True / false positives'], cves.map(function (c) {
                    var r = rule[c];
                    return [cveLink('gzc-cve-sm', c), String(by[c].confirmed), String(by[c].likely), String(by[c].unknown),
                            r ? r.state : 'none', r ? (r.tp || 0) + ' / ' + (r.fp || 0) : '–'];
                }))));
        } else if (k === 'seen') {
            S.drawer.append(section('Every exploit attempt the hunt found in the logs').append(
                table(['Time', 'Outcome', 'Device', 'CVE', 'Indicator', 'From'], (data.hits || []).map(function (h) {
                    return [hhmmss(h._time), gradeChip('hit-' + h.outcome, h.cve_id, h.device, h.log_id).text(h.outcome), devLink('gzc-host', h.hostname || h.device, h.device),
                            cveLink('gzc-cve-sm', h.cve_id), h.indicator || '', h.src_ip || ''];
                }))));
        } else if (k === 'cost') {
            var t = llmTotals(data.llm), rep = (data.llm || []).filter(function (m) { return String(m.replayed) === 'true'; });
            var cases = data.cases || [], nc = Object.keys((data.llm || []).reduce(function (a, m) { if (m.cve_id !== 'none') { a[m.cve_id] = 1; } return a; }, {})).length;
            S.drawer.append(el('div', 'gzc-dfacts').append(
                kv('At live price', money(t.live)), kv('Paid', money(t.paid) + ' (replays are free)'),
                kv('Saving', money(t.live - t.paid)), kv('Model calls', t.calls + ' · ' + sum(rep, 'calls') + ' replayed from recordings'),
                kv('Tokens', String(t.tokens)), kv('Per exploited CVE', money(t.live / Math.max(nc, 1)) + ' live'),
                kv('Per device graded', money(t.live / Math.max(cases.length, 1)) + ' live'),
                kv('Grades decided by rules', cases.filter(function (c) { return c.decided_by === 'rule'; }).length + ' of ' + cases.length + ' ($0)')));
            S.drawer.append(section('By phase').append(table(['Phase', 'Calls', 'Tokens', 'Live price', 'Paid'], groupLlm(data.llm || [], 'phase'))),
                            section('By agent').append(table(['Agent', 'Calls', 'Tokens', 'Live price', 'Paid'], groupLlm(data.llm || [], 'agent'))),
                            section('By model').append(table(['Model', 'Calls', 'Tokens', 'Live price', 'Paid'], groupLlm(data.llm || [], 'model'))),
                            section('By CVE (click for its view)').append(table(['CVE', 'Calls', 'Tokens', 'Live price', 'Paid'],
                                groupLlm(data.llm || [], 'cve_id').map(function (r) { if (r[0] !== 'none') { r[0] = cveLink('gzc-cve-sm', r[0]); } return r; }))));
        }
    }

    function drawAgent(a) {
        var calls = (data.llm || []).filter(function (m) { return m.agent === a; }), t = llmTotals(calls);
        var ver = (data.verdicts || []).filter(function (v) { return v.agent === a; });
        var dec = (data.decisions || []).filter(function (d) { return d.agent === a; });
        var st = ((data.agents || []).filter(function (x) { return x.agent === a; })[0] || {}).state || 'idle';
        S.drawer.append(el('div', 'gzc-dkind', 'Agent'), el('div', 'gzc-dtitle', a.charAt(0).toUpperCase() + a.slice(1)),
                        el('div', 'gzc-dsub', ROLE[a] + ' · now ' + st),
                        el('div', 'gzc-dfacts').append(kv('Model calls', String(t.calls)), kv('Tokens', String(t.tokens)),
                                                       kv('Cost', money(t.live) + ' live · ' + money(t.paid) + ' paid')));
        S.drawer.append(section('Decisions').append(table(['Decided by', 'Count'], dec.map(function (d) { return [d.decided_by, String(d.count)]; }))));
        S.drawer.append(section('Its claims, checked by the Gatekeeper').append(table(['Verdict', 'Planted test claim', 'Count'],
            ver.map(function (v) { return [v.verdict, String(v.planted) === 'true' ? 'yes' : 'no', String(v.count)]; }))));
        S.drawer.append(section('Its calls by model').append(table(['Model', 'Calls', 'Tokens', 'Live price', 'Paid'], groupLlm(calls, 'model'))));
    }

    function drawStats() {
        var cases = data.cases || [], sc = data.scores || [], t = llmTotals(data.llm);
        var rule = cases.filter(function (c) { return c.decided_by === 'rule'; }).length;
        var ver = data.verdicts || [], vc = {};
        ver.forEach(function (v) { vc[v.verdict] = (vc[v.verdict] || 0) + Number(v.count); });
        var planted = ver.filter(function (v) { return String(v.planted) === 'true'; });
        var caught = sum(planted.filter(function (v) { return v.verdict === 'unsupported'; }), 'count');
        S.drawer.append(el('div', 'gzc-dkind', 'The whole process so far'), el('div', 'gzc-dtitle', 'Statistics'),
            el('div', 'gzc-dfacts').append(
                kv('Runs', String((data.runs || []).length)),
                kv('Grades', cases.length + ' · ' + Math.round(100 * rule / Math.max(cases.length, 1)) + '% decided by rules, no model'),
                kv('Gatekeeper', (vc.supported || 0) + ' supported · ' + (vc.unsupported || 0) + ' rejected · ' + (vc.pending || 0) + ' pending'),
                kv('Planted test claim', 'caught ' + caught + ' of ' + sum(planted, 'count')),
                kv('Model cost', money(t.live) + ' live · ' + money(t.paid) + ' paid · ' + t.calls + ' calls')));
        S.drawer.append(section('Accuracy per run (from the scorer, aggregates only)').append(scoreTable(sc)));
        S.drawer.append(section('Efficiency per run').append(table(['Run', 'CVE', 'Devices', 'Variants', 'Sent to the model', 'Cost', 'Tokens'],
            sc.map(function (x) {
                return [String(x.run_id), x.cve_id || '', String(x.devices || ''), String(x.variants || ''), String(x.model_variants || ''),
                        money(x.cost_usd), String((Number(x.tokens_in) || 0) + (Number(x.tokens_out) || 0))];
            }))));
        S.drawer.append(section('Runs').append(table(['Run', 'Scenario', 'Status', 'Mode', 'Log search', 'Started'],
            (data.runs || []).map(function (r) {
                return [String(r.run_id), r.scenario || '', r.status || '', r.mode || '', r.search_backend || '', String(r.started || '').slice(0, 19).replace('T', ' ')];
            }))));
    }

    // ------------------------------------------------------------------ render
    var pending = false;
    function render() {
        if (pending) { return; }
        pending = true;
        window.requestAnimationFrame(function () {
            pending = false;
            S.clock.text('updated ' + hhmmss());
            // a section is rebuilt only when its own rows changed, so running animations play to their end
            [['kpis', renderKpis, ['cases', 'rules', 'hits', 'llm']],
             ['pipe', renderPipeline, ['agents', 'llm', 'verdicts', 'intelstats', 'cases', 'hits', 'scores']],
             ['intel', renderIntel, ['intel']], ['fleet', renderFleet, ['cases']], ['alerts', renderAlerts, ['cases', 'hits']],
             ['vulns', renderVulns, ['cases', 'rules', 'hits', 'cards']], ['drawer', renderDrawer, Object.keys(managers)]
            ].forEach(function (x) {
                var sig = x[2].map(function (k) { return (failed[k] ? 'F' : '') + JSON.stringify(data[k]); }).join('|');
                if (sigs[x[0]] === sig) { return; }
                sigs[x[0]] = sig;
                try { x[1](); } catch (e) { if (window.console) { window.console.warn('gz_command ' + x[0] + ': ' + e); } }
            });
        });
    }
    skeleton();
});
