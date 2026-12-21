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
    var LATEST = ' | sort 0 - sent_at | dedup event_key | eventstats max(run_id) AS lr by cve_id ' +
                 '| where isnull(run_id) OR run_id=lr ';

    var root = $('#gz-command');
    var data = {}, failed = {}, managers = {};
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
        sm.on('search:error search:fail', function () { failed[key] = true; render(); });
    }

    search('cases', 'sourcetype="gz:case"' + LATEST + '| table _time cve_id device hostname device_type grade ' +
           'internet_facing decided_by reason os criticality rule_trace facts collect');
    search('hits', 'sourcetype="gz:hit"' + LATEST + '| table _time cve_id device hostname outcome indicator src_ip log_id');
    search('rules', 'sourcetype="gz:rule"' + LATEST + '| table cve_id state spl saved_search tp fp');
    search('intel', 'sourcetype="gz:intel" kind="entry" deep_look="true" | sort 0 - sent_at | dedup event_key ' +
           '| sort 0 - _time | dedup cve_id | head 6 | table _time cve_id name product why card_action');
    search('cards', 'sourcetype="gz:intel" | sort 0 - _time | stats first(name) AS name first(product) AS product first(vendor) AS vendor first(cvss) AS cvss '
           + 'first(in_kev) AS in_kev first(date_added) AS date_added first(fixed) AS fixed by cve_id');
    search('next', 'sourcetype="gz:next"' + LATEST + '| sort 0 cve_id order | table cve_id order action cites');
    search('agents', 'sourcetype="gz:agent" | sort 0 - sent_at | dedup event_key | sort 0 - _time | dedup agent ' +
           '| table agent state');
    search('llm', 'sourcetype="gz:llm" | sort 0 - sent_at | dedup event_key ' +
           '| stats sum(live_price_usd) AS live sum(cost_usd) AS paid count AS calls');

    setInterval(function () {
        Object.keys(managers).forEach(function (k) { managers[k].startSearch(); });
    }, 5000);

    // ------------------------------------------------------------------ the page skeleton
    var S = {};
    function skeleton() {
        root.empty();
        var head = el('div', 'gzc-head');
        head.append(el('div', 'gzc-brand').append(el('span', 'gzc-mark', 'GROUND ZERO'),
            el('span', 'gzc-sub', 'How open are we to exploited CVEs')));
        S.clock = el('span', 'gzc-clock');
        head.append(el('div', 'gzc-right').append(el('span', 'gzc-live-dot'), el('span', 'gzc-live', 'LIVE'), S.clock,
            ));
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
        $(document).on('keydown', function (ev) { if (ev.key === 'Escape') { closeDrawer(); } });
        var defs = [['exposed', 'Devices exposed', 'confirmed or likely', 'gzc-red'],
                    ['inet', 'Internet-facing exposed', 'reachable from outside', 'gzc-orange'],
                    ['unknown', 'Unknown', 'a fact to collect', 'gzc-grey'],
                    ['cover', 'Rule coverage', 'exposed CVEs with an enabled rule', 'gzc-blue'],
                    ['seen', 'Attacks seen', 'log lines the hunt found', 'gzc-red'],
                    ['cost', 'Model cost · live price', '', 'gzc-green']];
        S.kpi = {};
        defs.forEach(function (d) {
            var v = el('div', 'gzc-kv', '–'), u = el('div', 'gzc-ku', d[2]);
            S.kpi[d[0]] = {v: v, u: u};
            S.kpis.append(el('div', 'gzc-kpi gzc-panel ' + d[3]).append(el('div', 'gzc-kt', d[1]), v, u));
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
                                                       inet: false, cves: []});
            if ((RANK[c.grade] || 0) > (RANK[d.grade] || 0)) { d.grade = c.grade; }
            if (exposedGrade(c.grade)) { d.cves.push(c.cve_id); }
            if (String(c.internet_facing) === 'true') { d.inet = true; }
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
            setKpi('inet', ex.filter(function (i) { return dev[i].inet; }).length, true);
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
            var l = data.llm[0] || {};
            setKpi('cost', money(l.live), false, 'paid ' + money(l.paid) + ' · ' + (l.calls || 0) + ' model calls');
        }
    }

    function renderPipeline() {
        var state = {};
        (data.agents || []).forEach(function (a) { state[a.agent] = a.state || 'idle'; });
        S.pipe.empty();
        PIPELINE.forEach(function (a, i) {
            var s = state[a] || 'idle';
            if (i) { S.pipe.append(el('div', 'gzc-arrow' + (s === 'working' ? ' gzc-arrow-on' : ''))); }
            S.pipe.append(el('div', 'gzc-node gzc-' + s).append(
                el('div', 'gzc-node-name', a.charAt(0).toUpperCase() + a.slice(1)),
                el('div', 'gzc-node-role', s === 'working' ? 'working…' : ROLE[a])));
        });
    }

    function renderIntel() {
        if (waitOrFail(S.intel, 'intel', 'Waiting for the first feed entry…')) { return; }
        var first = prev.intel === null, seen = prev.intel || {}, now = {};
        var b = body(S.intel).empty();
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
        prev.intel = now;
    }

    function renderFleet() {
        if (waitOrFail(S.fleet, 'cases', 'Waiting for the first grades…')) { return; }
        var dev = worstByDevice(), first = prev.fleet === null, old = prev.fleet || {}, now = {};
        var list = Object.keys(dev).map(function (k) { return dev[k]; }).sort(function (a, b) {
            return (RANK[b.grade] - RANK[a.grade]) || String(a.hostname).localeCompare(String(b.hostname));
        });
        var counts = {};
        var grid = el('div', 'gzc-grid');
        list.forEach(function (d) {
            now[d.device] = d.grade;
            counts[d.grade] = (counts[d.grade] || 0) + 1;
            var sq = devLink('gzc-sq gzc-bg-' + d.grade, null, d.device)
                .attr('title', d.hostname + ' · ' + LABEL[d.grade] + (d.inet ? ' · internet-facing' : ''));
            if (d.inet && exposedGrade(d.grade)) { sq.addClass('gzc-sq-inet'); }
            if (!first && old[d.device] !== d.grade) { sq.addClass('gzc-pulse'); }
            grid.append(sq);
        });
        var legend = el('div', 'gzc-legend');
        GRADES.forEach(function (g) {
            legend.append(el('span', 'gzc-key').append(el('span', 'gzc-dot gzc-bg-' + g),
                                                     el('span', null, LABEL[g] + ' ' + (counts[g] || 0))));
        });
        body(S.fleet).empty().append(legend, grid);
        prev.fleet = now;
    }

    function renderAlerts() {
        if (data.cases === undefined || data.hits === undefined) { return; }
        var rows = [];
        data.cases.forEach(function (c) {
            if (exposedGrade(c.grade)) {
                rows.push({key: 'c|' + c.cve_id + '|' + c.device, t: c._time, what: c.grade, label: LABEL[c.grade],
                           cve: c.cve_id, device: c.device, host: c.hostname, detail: c.reason});
            }
        });
        data.hits.forEach(function (h) {
            rows.push({key: 'h|' + h.cve_id + '|' + h.device + '|' + h.log_id, t: h._time, what: 'hit-' + h.outcome,
                       label: 'Hit · ' + h.outcome, cve: h.cve_id, device: h.device, host: h.hostname,
                       detail: (h.indicator || '') + (h.src_ip ? ' from ' + h.src_ip : '')});
        });
        if (!rows.length) {
            body(S.alerts).empty().append(el('div', 'gzc-empty', failed.cases || failed.hits ? 'Search failed: alerts'
                                                                                         : 'No alerts yet. Quiet is good.'));
            return;
        }
        rows.sort(function (a, b) { return String(b.t).localeCompare(String(a.t)); });
        var first = prev.alerts === null, seen = prev.alerts || {}, now = {};
        var b = body(S.alerts).empty();
        rows.slice(0, 10).forEach(function (r, i) {
            now[r.key] = 1;
            var row = el('div', 'gzc-alert');
            if (first || !seen[r.key]) { row.addClass('gzc-enter').css('animation-delay', (first ? i * 70 : 0) + 'ms'); }
            if (r.what === 'hit-success' && !first && !seen[r.key]) { row.addClass('gzc-flash'); }
            row.append(el('span', 'gzc-badge gzc-bg-' + r.what, r.label),
                       el('div', 'gzc-alert-main').append(
                           el('div').append(devLink('gzc-host', r.host || r.device, r.device), ' ',
                                            cveLink('gzc-cve-sm', r.cve)),
                           el('div', 'gzc-alert-detail', r.detail || '')),
                       el('span', 'gzc-time', hhmmss(r.t)));
            b.append(row);
        });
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
    }
    function closeDrawer() {
        drawerView = null;
        S.drawer.removeClass('gzc-drawer-open'); S.shade.removeClass('gzc-shade-on');
    }
    function section(title) { return el('div', 'gzc-dsec').append(el('h3', null, title)); }
    function kv(k, v) { return el('div', 'gzc-kvrow').append(el('span', 'gzc-k', k), el('span', 'gzc-v', v)); }
    function gradeChip(g) { return el('span', 'gzc-badge gzc-bg-' + g, LABEL[g] || g); }

    function renderDrawer() {
        if (!drawerView || !S.drawer) { return; }
        var top = S.drawer.scrollTop();
        S.drawer.empty().append(el('button', 'gzc-close', '×').attr('title', 'Close (Esc)').on('click', closeDrawer));
        if (drawerView.kind === 'device') { drawDevice(drawerView.id); } else { drawCve(drawerView.id); }
        S.drawer.scrollTop(top);
    }

    function drawDevice(id) {
        var rows = (data.cases || []).filter(function (c) { return c.device === id; })
            .sort(function (a, b) { return (RANK[b.grade] || 0) - (RANK[a.grade] || 0); });
        var hits = (data.hits || []).filter(function (h) { return h.device === id; });
        var d = rows[0] || {};
        var worst = d.grade || 'not_affected';
        S.drawer.append(el('div', 'gzc-dkind', 'Device'),
                        el('div', 'gzc-dtitle').append(el('span', null, d.hostname || id), ' ', gradeChip(worst)),
                        el('div', 'gzc-dsub', [String(d.device_type || '').replace(/_/g, ' '), d.os,
                            d.criticality ? 'criticality ' + d.criticality : null,
                            String(d.internet_facing) === 'true' ? 'internet-facing' : 'internal']
                            .filter(Boolean).join(' · ')),
                        el('div', 'gzc-dofirst', DO_FIRST[worst]));
        var exposed = rows.filter(function (r) { return RANK[r.grade] >= 3; });
        var sec = section('Its exploited CVEs (' + exposed.length + ' need attention, ' + rows.length + ' checked)');
        (exposed.length ? exposed : rows.slice(0, 3)).forEach(function (r) {
            var box = el('div', 'gzc-dbox gzc-bl-' + r.grade);
            var c = cardOf(r.cve_id);
            box.append(el('div', 'gzc-dbox-top').append(cveLink('gzc-cve', r.cve_id), gradeChip(r.grade)),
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
            hs.append(el('div', 'gzc-alert').append(gradeChip('hit-' + h.outcome).text('Hit · ' + h.outcome),
                el('div', 'gzc-alert-main').append(cveLink('gzc-cve-sm', h.cve_id),
                    el('div', 'gzc-alert-detail', (h.indicator || '') + (h.src_ip ? ' from ' + h.src_ip : ''))),
                el('span', 'gzc-time', hhmmss(h._time))));
        });
        S.drawer.append(hs);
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
        var facts = el('div', 'gzc-dfacts');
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
                ds.append(el('div', 'gzc-alert').append(gradeChip(r.grade),
                    el('div', 'gzc-alert-main').append(devLink('gzc-host', r.hostname || r.device, r.device),
                                                       el('div', 'gzc-alert-detail', r.reason || '')),
                    String(r.internet_facing) === 'true' ? el('span', 'gzc-chip', 'internet-facing') : null));
            });
        S.drawer.append(ds);
        var rs = section('Detection rule');
        if (!rule) {
            rs.append(el('div', 'gzc-empty', 'No rule drafted yet.'));
        } else {
            rs.append(el('div', 'gzc-dfacts').append(kv('State', rule.state || ''), kv('Saved search', rule.saved_search || ''),
                                                    kv('On the recorded logs', (rule.tp || 0) + ' attacks found · ' + (rule.fp || 0) + ' false alarms')),
                      el('pre', 'gzc-spl', rule.spl || ''));
        }
        S.drawer.append(rs);
    }

    // ------------------------------------------------------------------ render
    var pending = false;
    function render() {
        if (pending) { return; }
        pending = true;
        window.requestAnimationFrame(function () {
            pending = false;
            S.clock.text('updated ' + hhmmss());
            renderKpis(); renderPipeline(); renderIntel(); renderFleet(); renderAlerts(); renderVulns(); renderDrawer();
        });
    }
    skeleton();
});
