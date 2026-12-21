/* Ground Zero command, calm (gz_command_calm view): a redesign of gz_command on the dashboard-design rules.
 *
 * Question: which devices are exposed to an exploited CVE right now, and are we seeing attacks on them?
 * Numbers:  exposed devices · attacks seen (succeeded) · unknown · rule coverage · model cost.
 * Problems: a successful hit; a confirmed device; an exposed CVE with no enabled rule; an unknown device.
 * Actions:  open the hit's log lines; open the device; open the CVE and its rule; open what to collect.
 * Layout:   Monitor grid. KPI strip (one card, hairline tiles) → CVE × device-type matrix + needs attention →
 *           fleet + agents → intel + alerts. Every number and label opens its detail in the side panel.
 * Look:     follows the viewer's Splunk theme (light or dark tokens, read from the page background); grey and one
 *           accent for healthy data, warm only on problems; no count-up, no glow, nothing loops but the live dot.
 *
 * The original header follows.
 *
 * Ground Zero command (gz_command view): the live screen.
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
        linux_server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" stroke-linecap="round">' +
            '<path d="M12.2 3.6C10.3 3.6 9.6 5.2 9.7 7c.1 1.5-.5 2.5-1.2 3.7-.9 1.6-1.4 3.2-1 4.7l-2 1.3c-.6.4-.4 1.4 0 2l.6 1' +
            'c.4.6 1.4.6 2.4.3l1.4-.5c1.3-.2 2.7-.2 4 0l1.4.5c1 .3 2.2.1 2.8-.4.6-.5.4-1.5-.2-1.9l-1.2-1.3c.4-1.7-.2-3.7-1.2-5.3' +
            '-.8-1.2-1-2.4-1-3.8 0-1.8-.6-3.4-2.4-3.4z"/>' +
            '<path d="M10.2 10.4c-1.1 1.6-1.5 3.6-1 5.4.4 1.6 1.5 2.4 2.9 2.4s2.5-.9 2.8-2.6c.3-1.8-.4-4-1.4-5.2"/>' +
            '<ellipse cx="11" cy="6.9" rx=".8" ry="1.05" fill="currentColor" stroke="none"/><ellipse cx="13.4" cy="6.9" rx=".8" ry="1.05" fill="currentColor" stroke="none"/>' +
            '<circle cx="11.25" cy="7.15" r=".38" fill="#111" stroke="none"/><circle cx="13.15" cy="7.15" r=".38" fill="#111" stroke="none"/>' +
            '<path d="M10.5 8.6c.9-.4 2.5-.5 3.4.1-.5.8-1.3 1.3-1.8 1.4-.6-.2-1.3-.8-1.6-1.5z" fill="currentColor" stroke="none"/></svg>',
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

    var root = $('#gz-calm');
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
        var sm = new SearchManager({id: 'gzk_' + key, search: 'index=gz_runs ' + spl, earliest_time: '0',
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
    search('rejected', 'sourcetype="gz:verdict" verdict="unsupported" | sort 0 - sent_at | dedup event_key | sort 0 - _time ' +
           '| table _time claim_id agent model cve_id statement reason planted prompt model_answer');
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

    // ------------------------------------------------------------------ the page: Monitor grid
    var S = {};
    function card(key, title, tip) {
        var h = el('header', 'gzk-card-h').append(el('h2', null, title).attr('title', tip || ''));
        return el('section', 'gzk-card gzk-c-' + key).append(h, el('div', 'gzc-body'));
    }
    var KPIS = [['exposed', 'Exposed', 'Devices confirmed or likely vulnerable to at least one exploited CVE'],
                ['seen', 'Attacks', 'Exploit lines the hunt found in the web logs'],
                ['unknown', 'Unknown', 'Devices missing a fact the grade needs; collect it and they are graded again'],
                ['cover', 'Rule coverage', 'Exposed CVEs with an enabled detection rule'],
                ['cost', 'Model cost', 'At the live price; replayed calls cost $0']];
    function skeleton() {
        root.empty();
        S.clock = el('span', 'gzk-time');
        root.append(el('div', 'gzk-head').append(
            el('div', 'gzk-title').append(el('h1', 'gzk-brand').append(S.logo = $('<img class="gzk-logo" alt="Ground Zero">')),
                                         el('span', 'gzk-q', 'Exposure to exploited CVEs')),
            el('div', 'gzk-tools').append(
                el('span', 'gzk-pill').attr('title', 'Refreshes every 5 seconds').append(el('span', 'gzk-live'), S.clock),
                opener(el('a', 'gzk-pill gzk-btn', 'Statistics'), 'stats', null),
                opener(el('a', 'gzk-pill gzk-btn', 'Costs'), 'kpi', 'cost'))));
        S.kpis = el('div', 'gzk-card gzk-strip');
        S.kpi = {};
        KPIS.forEach(function (d) {
            var v = el('div', 'gzk-kv', '—'), u = el('div', 'gzk-ku', '');
            S.kpi[d[0]] = {v: v, u: u};
            S.kpis.append(opener(el('a', 'gzk-tile'), 'kpi', d[0]).attr('title', d[2]).append(el('div', 'gzk-kt', d[1]), v, u));
        });
        S.matrix = card('matrix', 'Exploited CVEs × device type', 'Devices confirmed or likely exposed, per CVE and device type');
        S.attn = card('attn', 'Needs attention');
        S.fleet = card('fleet', 'Fleet', 'Every device by its worst grade');
        S.agents = card('agents', 'Agents', 'What each agent has done so far, and its model cost');
        S.intel = card('intel', 'Intel', 'The Scout\'s newest deep looks');
        S.alerts = card('alerts', 'Alerts', 'Exposed devices and attacks, newest first');
        root.append(S.kpis,
            el('div', 'gzk-row gzk-row-main').append(S.matrix, S.attn),
            el('div', 'gzk-row gzk-row-fleet').append(S.fleet, S.agents),
            el('div', 'gzk-row gzk-row-feed').append(S.intel, S.alerts));
        S.quality = el('div', 'gzk-card gzk-strip gzk-qstrip');
        root.append(S.quality);
        S.shade = el('div', 'gzc-shade').on('click', closeDrawer);
        S.drawer = el('div', 'gzc-drawer');
        root.append(S.shade, S.drawer);
        S.grip = grip();
        root.append(S.grip);
        if (drawerW) { setDrawerW(drawerW); }
        $(document).on('keydown', function (ev) { if (ev.key === 'Escape') { closeDrawer(); } });
    }
    function body(sec) { return sec.find('.gzc-body'); }
    function waitOrFail(sec, key, waiting) {
        if (failed[key]) { body(sec).empty().append(el('div', 'gzc-empty gzc-fail', 'Search failed: ' + key)); return true; }
        if (data[key] === undefined) { body(sec).empty().append(el('div', 'gzk-skel')); return true; }
        if (!data[key].length) { body(sec).empty().append(el('div', 'gzc-empty', waiting)); return true; }
        return false;
    }

    // the viewer's Splunk theme, read from the page behind the view
    function theme() {
        var c = (window.getComputedStyle(document.body).backgroundColor || '').match(/\d+(\.\d+)?/g) || [255, 255, 255];
        var lum = (0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]) / 255;
        var t = c.length > 3 && Number(c[3]) === 0 ? 'light' : (lum < 0.5 ? 'dark' : 'light');
        root.attr('data-theme', t);
        // the logo that reads on this background: grey text on light, white text on dark
        if (S.logo) { S.logo.attr('src', '/static/app/groundzero/gz_logo_' + (t === 'dark' ? 'dark' : 'light') + '.png?v=2'); }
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
    function exposedCves() {
        var ex = {};
        (data.cases || []).forEach(function (c) { if (exposedGrade(c.grade)) { ex[c.cve_id] = 1; } });
        return Object.keys(ex);
    }
    function ruleOf(cve) { return ((data.rules || []).filter(function (r) { return r.cve_id === cve; })[0] || {}).state || 'none'; }

    // ------------------------------------------------------------------ KPI strip
    function setKpi(key, value, base, state) {
        var k = S.kpi[key], tile = k.v.parent(), old = prev.kpi[key];
        k.u.text(base || '');
        tile.toggleClass('gzk-bad', state === 'bad').toggleClass('gzk-warn', state === 'warn');
        if (old === value) { return; }
        prev.kpi[key] = value;
        k.v.text(value);
        if (old !== undefined) { tile.removeClass('gzk-changed'); void tile[0].offsetWidth; tile.addClass('gzk-changed'); }
    }
    function renderKpis() {
        if (data.cases) {
            var dev = worstByDevice(), ids = Object.keys(dev);
            var ex = ids.filter(function (i) { return exposedGrade(dev[i].grade); }).length;
            var unk = ids.filter(function (i) { return dev[i].grade === 'unknown'; }).length;
            setKpi('exposed', String(ex), 'of ' + ids.length, ex ? 'bad' : '');
            setKpi('unknown', String(unk), 'to collect', unk ? 'warn' : '');
            if (data.rules) {
                var cv = exposedCves(), on = cv.filter(function (c) { return ruleOf(c) === 'enabled'; }).length;
                setKpi('cover', cv.length ? on + ' of ' + cv.length : '—', 'CVEs', on < cv.length ? 'warn' : '');
            }
        }
        if (data.hits) {
            var ok = data.hits.filter(function (h) { return h.outcome === 'success'; }).length;
            setKpi('seen', String(data.hits.length), ok + ' succeeded', ok ? 'bad' : (data.hits.length ? 'warn' : ''));
        }
        if (data.llm) {
            var l = llmTotals(data.llm);
            setKpi('cost', money(l.live), 'paid ' + money(l.paid), '');
        }
    }

    // ------------------------------------------------------------------ main view: CVE × device type
    function renderMatrix() {
        if (waitOrFail(S.matrix, 'cases', 'No exploited CVE checked yet')) { return; }
        var types = {}, rows = {}, hitsBy = {};
        (data.hits || []).forEach(function (h) { hitsBy[h.cve_id + '|' + h.device] = (hitsBy[h.cve_id + '|' + h.device] || '') + h.outcome; });
        data.cases.forEach(function (c) {
            var t = typeOf(c.device_type), r = rows[c.cve_id] || (rows[c.cve_id] = {cve: c.cve_id, cells: {}, c: 0, l: 0, u: 0});
            var cell = r.cells[t] || (r.cells[t] = {confirmed: 0, likely: 0, unknown: 0, n: 0, hit: '', success: false});
            cell.n += 1;
            if (cell[c.grade] !== undefined) { cell[c.grade] += 1; }
            if (c.grade === 'confirmed') { r.c += 1; } else if (c.grade === 'likely') { r.l += 1; } else if (c.grade === 'unknown') { r.u += 1; }
            var hk = hitsBy[c.cve_id + '|' + c.device];
            if (hk) { cell.hit = 'hit'; if (hk.indexOf('success') >= 0) { cell.success = true; } }
            types[t] = 1;
        });
        var list = Object.keys(rows).map(function (k) { return rows[k]; })
            .filter(function (r) { return r.c + r.l + r.u > 0; })
            .sort(function (a, b) { return (b.c - a.c) || (b.l - a.l) || (b.u - a.u); });
        var b = body(S.matrix).empty();
        if (!list.length) { b.append(el('div', 'gzc-empty', 'No exploited CVE reaches the fleet')); return; }
        var cols = Object.keys(TYPE_LABEL).filter(function (t) { return types[t]; });
        var g = el('div', 'gzk-matrix').css('grid-template-columns', 'minmax(220px, 1.4fr) repeat(' + cols.length + ', minmax(52px, 1fr)) 92px');
        g.append(el('div', 'gzk-mh'));
        cols.forEach(function (t) { g.append(el('div', 'gzk-mh gzk-mh-type').attr('title', TYPE_LABEL[t]).append(icon(t), el('span', null, TYPE_LABEL[t]))); });
        g.append(el('div', 'gzk-mh gzk-mh-rule', 'Rule'));
        list.forEach(function (r) {
            var cd = cardOf(r.cve);
            g.append(el('div', 'gzk-mrow').append(cveLink('gzk-cve', r.cve), el('span', 'gzk-mprod', cd.name || cd.product || '')));
            cols.forEach(function (t) {
                var c = r.cells[t];
                if (!c) { g.append(el('div', 'gzk-cell gzk-cell-none')); return; }
                var ex = c.confirmed + c.likely;
                var tier = c.success ? 'hot' : (c.confirmed ? 'bad' : (c.likely ? 'warn' : (c.unknown ? 'missing' : 'ok')));
                var tip = r.cve + ' · ' + TYPE_LABEL[t] + ' · ' + [c.confirmed && c.confirmed + ' confirmed', c.likely && c.likely + ' likely',
                    c.unknown && c.unknown + ' unknown'].filter(Boolean).join(', ') + (ex || c.unknown ? '' : 'none exposed') +
                    ' · ' + c.n + ' checked' + (c.hit ? (c.success ? ' · attack succeeded' : ' · attack attempted') : '');
                var txt = ex ? String(ex) : (c.unknown ? '?' + c.unknown : '');
                var cell = opener(el('a', 'gzk-cell gzk-t-' + tier), 'cell', {cve: r.cve, type: t}).attr('title', tip)
                    .append(el('span', 'gzk-cell-n', txt));
                if (c.hit) { cell.append(el('span', 'gzk-cell-hit', c.success ? '▲' : '△')); }
                g.append(cell);
            });
            var st = ruleOf(r.cve);
            g.append(opener(el('a', 'gzk-rule gzk-rule-' + st, st === 'none' ? 'No rule' : st), 'cve', r.cve)
                .attr('title', st === 'enabled' ? 'Detection rule enabled' : 'Open the CVE to review its detection rule'));
        });
        var legend = el('div', 'gzk-legend').append(
            el('span').append(el('i', 'gzk-sw gzk-t-bad'), 'Confirmed'), el('span').append(el('i', 'gzk-sw gzk-t-warn'), 'Likely'),
            el('span').append(el('i', 'gzk-sw gzk-t-missing'), 'Unknown'), el('span').append(el('b', 'gzk-sw-hit', '▲'), 'Attack'));
        S.matrix.find('.gzk-card-h .gzk-legend').remove();
        S.matrix.find('.gzk-card-h').append(legend);
        b.append(g);
    }

    function drawCell(x) {
        var rows = (data.cases || []).filter(function (c) { return c.cve_id === x.cve && typeOf(c.device_type) === x.type; })
            .sort(function (a, b) { return (RANK[b.grade] - RANK[a.grade]) || String(a.hostname).localeCompare(String(b.hostname)); });
        var hits = {};
        (data.hits || []).filter(function (h) { return h.cve_id === x.cve; }).forEach(function (h) { (hits[h.device] = hits[h.device] || []).push(h); });
        S.drawer.append(el('div', 'gzc-dkind', TYPE_LABEL[x.type] + 's'), el('div', 'gzc-dtitle').append(cveLink('gzc-cve', x.cve)),
                        el('div', 'gzc-dsub', cardOf(x.cve).name || ''));
        S.drawer.append(section(rows.length + ' checked').append(table(['Device', 'Grade', 'Attack', 'Why'], rows.map(function (c) {
            var h = (hits[c.device] || [])[0];
            return [devLink('gzc-host', c.hostname || c.device, c.device), gradeChip(c.grade, c.cve_id, c.device),
                    h ? gradeChip('hit-' + h.outcome, c.cve_id, c.device, h.log_id).text(h.outcome) : '—', c.reason || ''];
        }))));
    }

    // ------------------------------------------------------------------ needs attention: noun · number · action
    function renderAttention() {
        if (waitOrFail(S.attn, 'cases', 'No exploited CVE checked yet')) { return; }
        var items = [], dev = worstByDevice();
        (data.hits || []).filter(function (h) { return h.outcome === 'success'; }).forEach(function (h) {
            items.push(['bad', 'Attack succeeded', h.hostname || h.device, h.cve_id, 'Logs', 'event', {grade: 'hit-success', cve: h.cve_id, device: h.device, log: h.log_id}]);
        });
        var att = {};
        (data.hits || []).filter(function (h) { return h.outcome !== 'success'; }).forEach(function (h) {
            var k = h.device + '|' + h.cve_id;
            att[k] = att[k] || {h: h, n: 0}; att[k].n += 1;
        });
        Object.keys(att).forEach(function (k) {
            var a = att[k];
            items.push(['warn', a.n + ' attack attempt' + (a.n > 1 ? 's' : ''), a.h.hostname || a.h.device, a.h.cve_id, 'Logs', 'event',
                        {grade: 'hit-attempt', cve: a.h.cve_id, device: a.h.device, log: a.h.log_id}]);
        });
        (data.cases || []).filter(function (c) { return c.grade === 'confirmed'; }).forEach(function (c) {
            items.push(['bad', 'Confirmed', c.hostname || c.device, c.cve_id, 'Why', 'event', {grade: 'confirmed', cve: c.cve_id, device: c.device}]);
        });
        exposedCves().filter(function (c) { return ruleOf(c) !== 'enabled'; }).forEach(function (c) {
            items.push(['warn', ruleOf(c) === 'draft' ? 'Rule draft' : 'No rule', '', c, 'Rule', 'cve', c]);
        });
        var likely = Object.keys(dev).filter(function (i) { return dev[i].grade === 'likely'; }).length;
        if (likely) { items.push(['warn', likely + ' likely', '', '', 'List', 'grade', 'likely']); }
        var unk = Object.keys(dev).filter(function (i) { return dev[i].grade === 'unknown'; }).length;
        if (unk) { items.push(['muted', unk + ' unknown', '', '', 'Collect', 'kpi', 'unknown']); }
        var b = body(S.attn).empty();
        S.attn.find('.gzk-count').remove();
        S.attn.find('.gzk-card-h').append(el('span', 'gzk-count', String(items.length)));
        if (!items.length) { b.append(el('div', 'gzc-empty', 'Nothing exposed')); return; }
        items.forEach(function (it) {
            b.append(opener(el('a', 'gzk-attn gzk-attn-' + it[0]), it[5], it[6]).append(
                el('span', 'gzk-attn-mark'),
                el('span', 'gzk-attn-what', it[1]),
                el('span', 'gzk-attn-on').append(it[2] ? el('span', 'gzk-attn-host', it[2]) : null, it[3] ? el('span', 'gzk-attn-cve', it[3]) : null),
                el('span', 'gzk-attn-act', it[4])));
        });
    }

    // ------------------------------------------------------------------ fleet (zoom and scroll)
    var zoom = 30, fleetView = 'map';
    function fleetSwitch() {
        var seg = el('div', 'gzk-seg').attr('role', 'tablist');
        [['map', 'Map'], ['donut', 'Donut']].forEach(function (v) {
            seg.append(el('button', 'gzk-seg-b' + (fleetView === v[0] ? ' gzk-seg-on' : ''), v[1])
                .attr({'aria-pressed': fleetView === v[0], type: 'button'})
                .on('click', function () { if (fleetView !== v[0]) { fleetView = v[0]; sigs.fleet = null; renderFleet(); } }));
        });
        S.fleet.find('.gzk-card-h .gzk-seg').remove();
        S.fleet.find('.gzk-card-h').append(seg);
    }
    // a donut of devices by worst grade; slices and legend rows open the grade's device list
    var NS = 'http://www.w3.org/2000/svg';
    function svgEl(tag, attrs) {
        var e = document.createElementNS(NS, tag);
        Object.keys(attrs).forEach(function (k) { e.setAttribute(k, String(attrs[k])); });
        return e;
    }
    function renderDonut(dev) {
        var counts = {}, total = 0;
        Object.keys(dev).forEach(function (i) { counts[dev[i].grade] = (counts[dev[i].grade] || 0) + 1; total += 1; });
        var R = 64, C = 2 * Math.PI * R, gap = total > 1 ? 2 : 0, at = 0;
        var svg = svgEl('svg', {viewBox: '0 0 180 180', 'class': 'gzk-donut', role: 'img'});
        svg.appendChild(svgEl('circle', {cx: 90, cy: 90, r: R, 'class': 'gzk-dtrack'}));
        GRADES.forEach(function (g) {
            var n = counts[g] || 0;
            if (!n) { return; }
            var len = Math.max(C * n / total - gap, 1.5);
            var c = svgEl('circle', {cx: 90, cy: 90, r: R, 'class': 'gzk-dseg gzk-ds-' + g,
                                     'stroke-dasharray': len + ' ' + (C - len), 'stroke-dashoffset': -at, transform: 'rotate(-90 90 90)'});
            var t = svgEl('title', {});
            t.textContent = LABEL[g] + ': ' + n + ' of ' + total;
            c.appendChild(t);
            $(c).on('click', function () { openDrawer('grade', g); });
            svg.appendChild(c);
            at += C * n / total;
        });
        var ex = (counts.confirmed || 0) + (counts.likely || 0);
        var big = svgEl('text', {x: 90, y: 88, 'class': 'gzk-dbig', 'text-anchor': 'middle'});
        big.textContent = String(ex);
        var small = svgEl('text', {x: 90, y: 108, 'class': 'gzk-dsmall', 'text-anchor': 'middle'});
        small.textContent = 'exposed of ' + total;
        svg.appendChild(big); svg.appendChild(small);
        var list = el('div', 'gzk-dlist');
        GRADES.forEach(function (g) {
            var n = counts[g] || 0;
            list.append(opener(el('a', 'gzk-drow' + (n ? '' : ' gzk-drow-zero')), 'grade', g).append(
                el('i', 'gzk-sw gzk-g-' + g), el('span', 'gzk-dname', LABEL[g]),
                el('span', 'gzk-dn', String(n)), el('span', 'gzk-dpct', total ? Math.round(100 * n / total) + '%' : '—'),
                el('span', 'gzk-dbar').append(el('span', 'gzk-g-' + g).css('width', (total ? 100 * n / total : 0) + '%'))));
        });
        body(S.fleet).empty().append(el('div', 'gzk-dwrap').append($(svg), list));
    }
    function setZoom(z) {
        zoom = Math.max(18, Math.min(64, z));
        S.fleet.find('.gzc-grid').css('--z', zoom + 'px');
        S.fleet.find('.gzc-zoom-val').text(Math.round(100 * zoom / 30) + '%');
    }
    function renderFleet() {
        fleetSwitch();
        if (waitOrFail(S.fleet, 'cases', 'No device graded yet')) { return; }
        if (fleetView === 'donut') { renderDonut(worstByDevice()); prev.fleet = null; return; }
        var vpOld = S.fleet.find('.gzc-vp'), top = vpOld.scrollTop() || 0, left = vpOld.scrollLeft() || 0;
        var dev = worstByDevice(), first = prev.fleet === null, old = prev.fleet || {}, now = {};
        var list = Object.keys(dev).map(function (k) { return dev[k]; }).sort(function (a, b) {
            return (RANK[b.grade] - RANK[a.grade]) || String(a.hostname).localeCompare(String(b.hostname));
        });
        var counts = {}, grid = el('div', 'gzc-grid').css('--z', zoom + 'px');
        list.forEach(function (d) {
            now[d.device] = d.grade;
            counts[d.grade] = (counts[d.grade] || 0) + 1;
            var sq = devLink('gzc-sq gzk-g-' + d.grade, null, d.device)
                .attr('title', d.hostname + ' · ' + TYPE_LABEL[typeOf(d.type)] + ' · ' + LABEL[d.grade]).append(icon(d.type));
            if (!first && old[d.device] !== d.grade) { sq.addClass('gzk-changed'); }
            grid.append(sq);
        });
        var legend = el('div', 'gzk-legend');
        GRADES.forEach(function (g) {
            if (counts[g]) { legend.append(opener(el('a'), 'grade', g).append(el('i', 'gzk-sw gzk-g-' + g), LABEL[g] + ' ', el('b', null, String(counts[g])))); }
        });
        var tools = el('div', 'gzc-zoom').append(
            el('button', 'gzc-zbtn', '−').attr('title', 'Zoom out').on('click', function () { setZoom(zoom - 6); }),
            el('span', 'gzc-zoom-val', Math.round(100 * zoom / 30) + '%'),
            el('button', 'gzc-zbtn', '+').attr('title', 'Zoom in').on('click', function () { setZoom(zoom + 6); }),
            el('button', 'gzc-zbtn', 'Fit').attr('title', 'Whole fleet').on('click', function () { setZoom(30); }));
        var vp = el('div', 'gzc-vp').append(grid).on('wheel', function (ev) {
            var e = ev.originalEvent;
            if (e.ctrlKey || e.metaKey) { e.preventDefault(); setZoom(zoom + (e.deltaY < 0 ? 3 : -3)); }
        });
        body(S.fleet).empty().append(el('div', 'gzc-fleet-top').append(legend, tools), vp);
        vp.scrollTop(top); vp.scrollLeft(left);
        prev.fleet = now;
    }

    // ------------------------------------------------------------------ agents: state by shape, the work as a number
    function agentWork(a) {
        var cases = data.cases || [], ver = data.verdicts || [], is = (data.intelstats || [])[0] || {};
        var vsum = function (pred) { return sum(ver.filter(pred), 'count'); };
        var n = function (v) { return String(Number(v) || 0); };
        switch (a) {
        case 'scout': return [n(is.entries), 'entries', n(is.deep) + ' read closely'];
        case 'librarian': return [n(vsum(function (v) { return v.agent === 'librarian'; })), 'facts',
            n(vsum(function (v) { return v.agent === 'librarian' && v.verdict === 'supported'; })) + ' accepted'];
        case 'gatekeeper': return [n(vsum(function () { return true; })), 'checks',
            n(vsum(function (v) { return v.verdict === 'unsupported'; })) + ' rejected'];
        case 'compactor': return [n(is.cards), 'cards', n(is.cves) + ' CVEs'];
        case 'profiler': return [n(Object.keys(worstByDevice()).length), 'devices', 'profiled'];
        case 'correlator':
            var rl = cases.filter(function (c) { return c.decided_by === 'rule'; }).length;
            return [n(cases.length), 'grades', Math.round(100 * rl / Math.max(cases.length, 1)) + '% by rules'];
        case 'hunter': return [n((data.hits || []).length), 'hits', 'in the logs'];
        case 'scorer':
            var sc = (data.scores || []).filter(function (x) { return x.agreement !== undefined && x.agreement !== ''; });
            return [sc.length ? pct(sc[sc.length - 1].agreement) : '—', 'agreement', 'latest run'];
        }
        return ['', '', ''];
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
    function renderAgents() {
        var state = {};
        (data.agents || []).forEach(function (a) { state[a.agent] = a.state || 'idle'; });
        var b = body(S.agents).empty().append(scoutNow('gzk'));
        PIPELINE.forEach(function (a, i) {
            var s = state[a] || 'idle', w = agentWork(a);
            var t = llmTotals((data.llm || []).filter(function (m) { return m.agent === a; }));
            b.append(opener(el('a', 'gzk-agent gzk-s-' + s), 'agent', a).attr('title', ROLE[a] + ' · ' + s).append(
                el('span', 'gzk-step-n', String(i + 1)),
                el('span', 'gzk-state'),
                el('span', 'gzk-agent-name', a.charAt(0).toUpperCase() + a.slice(1)),
                el('span', 'gzk-agent-num').append(el('b', null, w[0]), ' ' + w[1]),
                el('span', 'gzk-agent-sub', w[2]),
                el('span', 'gzk-agent-cost', t.calls ? money(t.live) : '$0')));
        });
    }

    // ------------------------------------------------------------------ bottom strip: hallucinations and statistics
    function claimStats() {
        var ver = (data.verdicts || []).filter(function (v) { return String(v.planted) !== 'true'; });
        var planted = (data.verdicts || []).filter(function (v) { return String(v.planted) === 'true'; });
        return {checked: sum(ver, 'count'),
                rejected: sum(ver.filter(function (v) { return v.verdict === 'unsupported'; }), 'count'),
                pending: sum(ver.filter(function (v) { return v.verdict === 'pending'; }), 'count'),
                planted: sum(planted, 'count'),
                caught: sum(planted.filter(function (v) { return v.verdict === 'unsupported'; }), 'count')};
    }
    function latestScores() {
        var by = {};
        (data.scores || []).forEach(function (x) {
            if (x.agreement !== undefined && x.agreement !== '' && x.agreement !== null) { by[x.cve_id] = x; }
        });
        return Object.keys(by).sort().map(function (k) { return by[k]; });
    }
    function renderQuality() {
        var c = claimStats(), sc = latestScores(), cases = data.cases || [];
        var rules = cases.filter(function (x) { return x.decided_by === 'rule'; }).length;
        var fc = sum(sc, 'false_confirmed');
        var tiles = [
            ['Hallucinations', String(c.rejected), c.checked ? (c.rejected / c.checked * 100).toFixed(1) + '% of ' + c.checked : '—',
             'Claims the Gatekeeper rejected as unsupported by their source' + (c.pending ? ' · ' + c.pending + ' still pending' : ''), 'halluc', null, ''],
            ['Planted claim', c.planted ? c.caught + ' of ' + c.planted : '—', 'caught',
             'A made-up claim planted in each run to test the Gatekeeper', 'halluc', null, c.planted && c.caught < c.planted ? 'bad' : ''],
            ['Agreement', sc.length ? sc.map(function (x) { return pct(x.agreement); }).join(' · ') : '—', 'latest run per CVE',
             sc.map(function (x) { return x.cve_id + ': ' + pct(x.agreement) + ', precision ' + pct(x.precision) + ', recall ' + pct(x.recall); }).join('\n')
             || 'No scored run yet', 'stats', null, ''],
            ['False confirmed', sc.length ? String(fc) : '—', 'target 0', 'Devices we called confirmed that the answer key does not', 'stats', null, fc ? 'bad' : ''],
            ['By rules', cases.length ? Math.round(100 * rules / cases.length) + '%' : '—', 'no model',
             rules + ' of ' + cases.length + ' grades decided by a rule, at $0', 'stats', null, ''],
            ['Runs', String((data.runs || []).length), sc.length + ' scored', 'Runs so far', 'stats', null, '']
        ];
        S.quality.empty();
        tiles.forEach(function (t) {
            S.quality.append(opener(el('a', 'gzk-tile gzk-qtile' + (t[6] ? ' gzk-' + t[6] : '')), t[4], t[5]).attr('title', t[3])
                .append(el('div', 'gzk-kt', t[0]), el('div', 'gzk-qv', t[1]), el('div', 'gzk-ku', t[2])));
        });
    }
    function drawHalluc() {
        var c = claimStats(), by = {};
        (data.verdicts || []).forEach(function (v) {
            var a = String(v.planted) === 'true' ? 'planted test claim' : v.agent;
            var x = by[a] || (by[a] = {checked: 0, rejected: 0, pending: 0});
            x.checked += Number(v.count) || 0;
            if (v.verdict === 'unsupported') { x.rejected += Number(v.count) || 0; }
            if (v.verdict === 'pending') { x.pending += Number(v.count) || 0; }
        });
        S.drawer.append(el('div', 'gzc-dkind', 'Gatekeeper'), el('div', 'gzc-dtitle', 'Hallucinations'),
            el('div', 'gzc-dfacts').append(
                kv('Rejected', c.rejected + ' of ' + c.checked + ' claims' + (c.checked ? ' (' + (c.rejected / c.checked * 100).toFixed(1) + '%)' : '')),
                kv('Still pending', String(c.pending)),
                kv('Planted test claim', c.planted ? 'caught ' + c.caught + ' of ' + c.planted : '—')));
        S.drawer.append(section('By agent').append(table(['Agent', 'Checked', 'Rejected', 'Pending', 'Rate'],
            Object.keys(by).sort(function (a, b) { return by[b].rejected - by[a].rejected || by[b].checked - by[a].checked; }).map(function (a) {
                var x = by[a];
                return [a === 'planted test claim' ? a : opener(el('a', 'gzc-host', a.charAt(0).toUpperCase() + a.slice(1)), 'agent', a),
                        String(x.checked), String(x.rejected), String(x.pending), x.checked ? (x.rejected / x.checked * 100).toFixed(1) + '%' : '—'];
            }))));
        var rej = data.rejected || [], real = rej.filter(function (x) { return String(x.planted) !== 'true'; });
        var rs = section('Rejected claims · ' + real.length + ' (click one for its prompt)');
        if (!real.length) { rs.append(el('div', 'gzc-empty', failed.rejected ? 'Search failed: rejected claims' : 'No claim rejected.')); }
        real.forEach(function (x) {
            rs.append(opener(el('a', 'gzc-claim'), 'claim', x.claim_id).append(
                el('div', 'gzc-claim-top').append(el('span', 'gzc-host', x.agent ? x.agent.charAt(0).toUpperCase() + x.agent.slice(1) : ''),
                    x.cve_id ? el('span', 'gzc-cve-sm', x.cve_id) : null, el('span', 'gzc-time', hhmmss(x._time))),
                el('div', 'gzc-claim-st', x.statement || ''),
                el('div', 'gzc-dsub', 'Rejected: ' + (x.reason || ''))));
        });
        var pl = rej.filter(function (x) { return String(x.planted) === 'true'; }).length;
        if (pl) { rs.append(el('div', 'gzc-dsub', '+ ' + pl + ' planted test claims, made up by code, all rejected')); }
        S.drawer.append(rs);
    }
    function drawClaim(id) {
        var x = (data.rejected || []).filter(function (c) { return String(c.claim_id) === String(id); })[0];
        S.drawer.append(opener(el('a', 'gzc-back', '← Hallucinations'), 'halluc', null));
        if (!x) { S.drawer.append(el('div', 'gzc-empty', 'Loading the claim…')); return; }
        var planted = String(x.planted) === 'true';
        S.drawer.append(el('div', 'gzc-dkind', 'Rejected claim #' + x.claim_id),
            el('div', 'gzc-dtitle').append(gradeChip('confirmed').text('Unsupported'),
                x.cve_id ? cveLink('gzc-cve-sm', x.cve_id) : null),
            el('div', 'gzc-dfacts').append(kv('Agent', x.agent || ''), kv('Model', x.model || '—'), kv('When', hhmmss(x._time))));
        S.drawer.append(section('What the model claimed').append(el('div', 'gzc-quote', x.statement || '')),
                        section('Why the Gatekeeper rejected it').append(el('div', 'gzc-why', x.reason || '')));
        if (planted) {
            S.drawer.append(section('Prompt').append(el('div', 'gzc-empty', 'A test claim made up by code, not by a model: there is no prompt.')));
            return;
        }
        S.drawer.append(section('Prompt').append(x.prompt ? el('pre', 'gzc-spl gzc-prompt', x.prompt) : el('div', 'gzc-empty', 'No prompt recorded for this claim.')),
                        section('Model answer').append(x.model_answer ? el('pre', 'gzc-spl gzc-prompt', x.model_answer) : el('div', 'gzc-empty', '—')));
    }

    // ------------------------------------------------------------------ intel and alerts: recent activity
    function renderIntel() {
        if (waitOrFail(S.intel, 'intel', 'Intel appears here when the Scout reads its first entry')) { return; }
        var first = prev.intel === null, seen = prev.intel || {}, now = {};
        var b = body(S.intel), keep = b.scrollTop();
        b.empty();
        data.intel.forEach(function (r) {
            now[r.cve_id] = 1;
            var row = el('div', 'gzk-feed');
            if (!first && !seen[r.cve_id]) { row.addClass('gzk-new'); }
            row.append(el('span', 'gzk-feed-t', hhmmss(r._time)), cveLink('gzk-cve', r.cve_id),
                       el('span', 'gzk-feed-name', r.name || r.product || ''),
                       r.why ? el('span', 'gzk-chip', String(r.why).replace(/^rule:\s*/, '')).attr('title', r.why) : el('span'));
            b.append(row);
        });
        b.scrollTop(keep);
        prev.intel = now;
    }
    function renderAlerts() {
        if (failed.cases || failed.hits) { body(S.alerts).empty().append(el('div', 'gzc-empty gzc-fail', 'Search failed: alerts')); return; }
        if (data.cases === undefined || data.hits === undefined) { body(S.alerts).empty().append(el('div', 'gzk-skel')); return; }
        var rows = [];
        data.cases.forEach(function (c) {
            if (exposedGrade(c.grade)) {
                rows.push({key: 'c|' + c.cve_id + '|' + c.device, t: c._time, what: c.grade, label: LABEL[c.grade],
                           cve: c.cve_id, device: c.device, host: c.hostname});
            }
        });
        data.hits.forEach(function (h) {
            rows.push({key: 'h|' + h.cve_id + '|' + h.device + '|' + h.log_id, t: h._time, what: 'hit-' + h.outcome,
                       label: h.outcome === 'success' ? 'Attack' : 'Attempt', cve: h.cve_id, device: h.device, host: h.hostname, log: h.log_id});
        });
        if (!rows.length) { body(S.alerts).empty().append(el('div', 'gzc-empty', 'No exposed device and no attack')); return; }
        rows.sort(function (a, b) { return String(b.t).localeCompare(String(a.t)); });
        var first = prev.alerts === null, seen = prev.alerts || {}, now = {};
        var b = body(S.alerts), keep = b.scrollTop();
        b.empty();
        rows.slice(0, 60).forEach(function (r) {
            now[r.key] = 1;
            var row = el('div', 'gzk-feed');
            if (!first && !seen[r.key]) { row.addClass('gzk-new'); }
            row.append(el('span', 'gzk-feed-t', hhmmss(r.t)), gradeChip(r.what, r.cve, r.device, r.log).text(r.label),
                       devLink('gzk-host', r.host || r.device, r.device), cveLink('gzk-cve gzk-cve-sm', r.cve));
            b.append(row);
        });
        b.scrollTop(keep);
        prev.alerts = now;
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
          grade: drawGrade, cell: drawCell, halluc: drawHalluc, claim: drawClaim})[drawerView.kind](drawerView.id);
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
        var sm = new SearchManager({id: 'gzk_ev_' + evSeq, search: 'index=gz_web sourcetype="gz:web" host="' + safe + '" ' +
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
            theme();
            S.clock.text(hhmmss());
            // a section is rebuilt only when its own rows changed
            [['kpis', renderKpis, ['cases', 'rules', 'hits', 'llm']],
             ['matrix', renderMatrix, ['cases', 'hits', 'rules', 'cards']],
             ['attn', renderAttention, ['cases', 'hits', 'rules']],
             ['fleet', renderFleet, ['cases']],
             ['agents', renderAgents, ['agents', 'llm', 'verdicts', 'intelstats', 'cases', 'hits', 'scores']],
             ['intel', renderIntel, ['intel']], ['alerts', renderAlerts, ['cases', 'hits']],
             ['quality', renderQuality, ['verdicts', 'scores', 'cases', 'runs']],
             ['drawer', renderDrawer, Object.keys(managers)]
            ].forEach(function (x) {
                var sig = x[2].map(function (k) { return (failed[k] ? 'F' : '') + JSON.stringify(data[k]); }).join('|');
                if (sigs[x[0]] === sig) { return; }
                sigs[x[0]] = sig;
                try { x[1](); } catch (e) { if (window.console) { window.console.warn('gz_command_calm ' + x[0] + ': ' + e); } }
            });
        });
    }
    skeleton();
    theme();
});
