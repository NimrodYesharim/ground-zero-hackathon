/* Ground Zero tiles (gz_tiles view).
 * Level 1: one tile per vulnerability, coloured by the worst grade among the devices that run its product.
 * Level 2: one tile per such device, coloured by its own grade, with an icon for its kind.
 * Level 3: the device: what it is, why it got its grade (the rule path and the facts), what to do.
 * Reads only the gz_runs index, the newest row per event_key and the latest run per CVE. Names no scenario,
 * CVE or product. Every text from the rows is inserted as text, never as HTML.
 */
require([
    'jquery', 'splunkjs/mvc', 'splunkjs/mvc/searchmanager', 'splunkjs/mvc/simplexml/ready!'
], function ($, mvc, SearchManager) {
    'use strict';

    var GRADES = ['confirmed', 'likely', 'unknown', 'mitigated', 'not_affected'];
    var RANK = {confirmed: 5, likely: 4, unknown: 3, mitigated: 2, not_affected: 1};
    var LABEL = {confirmed: 'Confirmed', likely: 'Likely', unknown: 'Unknown', mitigated: 'Mitigated',
                 not_affected: 'Not affected'};
    var MEANING = {
        confirmed: 'Vulnerable. The version is affected and every condition the attack needs is verified on this device.',
        likely: 'Probably vulnerable. The version is affected, but not every condition could be verified.',
        unknown: 'Cannot tell yet. A fact the decision needs is missing from this device\'s record.',
        mitigated: 'The version is affected, but a setting or mitigation on this device blocks the attack.',
        not_affected: 'Not affected. The product here is outside the affected versions or lacks what the flaw needs.'
    };
    var DO_FIRST = {
        confirmed: 'Patch now, or take it off the network until patched. Check the hits below for a past attack.',
        likely: 'Patch soon. Until then apply the mitigation below, or collect the missing fact to settle it.',
        unknown: 'Collect the missing fact below. The device is graded again by itself when it arrives.',
        mitigated: 'Keep the blocking setting in place, and patch in the next maintenance window.',
        not_affected: 'No action for this vulnerability.'
    };
    var KIND = {
        linux_server: 'server', windows_server: 'server', hypervisor: 'server',
        firewall: 'network', router: 'network', switch: 'network', vpn_gateway: 'network', load_balancer: 'network',
        windows_workstation: 'endpoint'
    };
    var ICON = {
        server: '<svg viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01"/></svg>',
        network: '<svg viewBox="0 0 24 24"><path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="M8.5 12h7M12 8.5v7"/></svg>',
        endpoint: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
        other: '<svg viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4"/></svg>'
    };
    var KIND_LABEL = {server: 'Server', network: 'Network edge', endpoint: 'Workstation', other: 'Other'};

    var root = $('#gz-tiles');
    var data = {cases: null, intel: null, next: null, hits: null};
    var view = {cve: null, device: null};

    function search(id, spl, key) {
        var sm = new SearchManager({id: id, search: spl, earliest_time: '0', latest_time: 'now', preview: false,
                                    cache: false, autostart: true});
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
            data[key] = rows;
            render();
        });
        sm.on('search:done', function (props) {
            if (props.content.resultCount === 0) { data[key] = []; render(); }
        });
        sm.on('search:error search:fail', function () {
            root.empty().append($('<div class="gz-loading">').text('A search failed: ' + key + '. Is Splunk healthy?'));
        });
    }

    var LATEST = ' | sort 0 - sent_at | dedup event_key | eventstats max(run_id) AS lr by cve_id | where run_id=lr ';
    search('gz_t_cases', 'search index=gz_runs sourcetype="gz:case"' + LATEST +
        '| where rule_trace!="product absent" | table cve_id device hostname os device_type grade reason rule_trace ' +
        'facts collect decided_by variant internet_facing criticality approved contradiction run_id', 'cases');
    search('gz_t_intel', 'search index=gz_runs sourcetype="gz:intel" | sort 0 - _time ' +
        '| stats first(name) AS name first(product) AS product first(vendor) AS vendor first(cvss) AS cvss ' +
        'first(in_kev) AS in_kev first(fixed) AS fixed max(card_version) AS card_version by cve_id', 'intel');
    search('gz_t_next', 'search index=gz_runs sourcetype="gz:next"' + LATEST +
        '| sort 0 cve_id order | table cve_id order action cites', 'next');
    search('gz_t_hits', 'search index=gz_runs sourcetype="gz:hit" | dedup event_key ' +
        '| eval cve_id=split(cve_id, ",") | mvexpand cve_id ' +
        '| stats count(eval(outcome="success")) AS success count(eval(outcome="attempt")) AS attempt ' +
        'max(_time) AS last values(src_ip) AS src by cve_id device', 'hits');

    // ------------------------------------------------------------------------------------------ helpers
    function worst(devs) {
        var w = null;
        devs.forEach(function (d) { if (!w || (RANK[d.grade] || 0) > (RANK[w] || 0)) { w = d.grade; } });
        return w;
    }
    function counts(devs) {
        var c = {};
        GRADES.forEach(function (g) { c[g] = 0; });
        devs.forEach(function (d) { if (c[d.grade] !== undefined) { c[d.grade] += 1; } });
        return c;
    }
    function kindOf(t) { return KIND[t] || 'other'; }
    function el(tag, cls, text) {
        var e = $('<' + tag + '>');
        if (cls) { e.addClass(cls); }
        if (text !== undefined && text !== null) { e.text(text); }
        return e;
    }
    function pill(grade) { return el('span', 'gz-pill gz-g-' + grade, LABEL[grade] || grade); }
    function asList(v) { return v === undefined || v === null ? [] : ($.isArray(v) ? v : [v]); }

    function groups() {
        var by = {};
        (data.cases || []).forEach(function (c) { (by[c.cve_id] = by[c.cve_id] || []).push(c); });
        var info = {};
        (data.intel || []).forEach(function (i) { info[i.cve_id] = i; });
        var ids = Object.keys(info);
        Object.keys(by).forEach(function (k) { if (!info[k]) { ids.push(k); } });
        var list = ids.map(function (id) {
            var devs = by[id] || [];
            return {id: id, info: info[id] || {}, devs: devs, worst: worst(devs), counts: counts(devs)};
        });
        list.sort(function (a, b) {
            var r = (RANK[b.worst] || 0) - (RANK[a.worst] || 0);
            if (r) { return r; }
            var e = (b.counts.confirmed + b.counts.likely) - (a.counts.confirmed + a.counts.likely);
            return e || b.devs.length - a.devs.length || (a.id < b.id ? -1 : 1);
        });
        return list;
    }

    // ------------------------------------------------------------------------------------------ render
    function render() {
        if (data.cases === null || data.intel === null) { return; }
        var list = groups();
        root.empty();
        root.append(crumbs(list));
        if (view.cve && view.device) {
            var g = list.filter(function (x) { return x.id === view.cve; })[0];
            var d = g && g.devs.filter(function (x) { return x.device === view.device; })[0];
            if (d) { root.append(deviceView(g, d)); return; }
            view.device = null;
        }
        if (view.cve) {
            var gg = list.filter(function (x) { return x.id === view.cve; })[0];
            if (gg) { root.append(cveView(gg)); return; }
            view.cve = null;
        }
        root.append(topView(list));
    }

    function crumbs(list) {
        var bar = el('div', 'gz-crumbs');
        var all = el('a', 'gz-crumb', 'All vulnerabilities').attr('href', '#').on('click', function (e) {
            e.preventDefault(); view = {cve: null, device: null}; render();
        });
        bar.append(all);
        if (view.cve) {
            bar.append(el('span', 'gz-sep', '›'));
            var g = list.filter(function (x) { return x.id === view.cve; })[0];
            bar.append(el('a', 'gz-crumb', (g && g.info.name) || view.cve).attr('href', '#').on('click', function (e) {
                e.preventDefault(); view.device = null; render();
            }));
        }
        if (view.device) {
            bar.append(el('span', 'gz-sep', '›'));
            var host = '';
            (data.cases || []).forEach(function (c) { if (c.device === view.device) { host = c.hostname; } });
            bar.append(el('span', 'gz-crumb gz-here', host || view.device));
        }
        bar.append(legend());
        return bar;
    }

    function legend() {
        var l = el('span', 'gz-legend');
        GRADES.forEach(function (g) { l.append(el('span', 'gz-key').append(el('i', 'gz-dot gz-bg-' + g), LABEL[g])); });
        return l;
    }

    function topView(list) {
        var wrap = el('div');
        var exposedCves = list.filter(function (g) { return g.counts.confirmed + g.counts.likely > 0; }).length;
        var exposedDevs = {};
        list.forEach(function (g) {
            g.devs.forEach(function (d) { if (d.grade === 'confirmed' || d.grade === 'likely') { exposedDevs[d.device] = 1; } });
        });
        wrap.append(el('div', 'gz-summary').append(
            el('b', null, list.length + ' vulnerabilities'), ' · ',
            el('b', null, exposedCves + ' reach our fleet'), ' · ',
            el('b', null, Object.keys(exposedDevs).length + ' devices exposed'),
            el('span', 'gz-muted', ' · a tile takes the colour of its most exposed device')));
        var grid = el('div', 'gz-grid');
        list.forEach(function (g) {
            var t = el('div', 'gz-tile gz-cve ' + (g.worst ? 'gz-bg-' + g.worst : 'gz-none'));
            t.append(el('div', 'gz-cve-id', g.id));
            t.append(el('div', 'gz-cve-name', g.info.name || g.info.product || g.id));
            if (!g.devs.length) {
                t.append(el('div', 'gz-cve-foot', 'No device in our fleet runs it'));
            } else {
                var foot = el('div', 'gz-cve-foot');
                foot.append(el('span', null, g.devs.length + ' relevant device' + (g.devs.length === 1 ? '' : 's')));
                var bar = el('div', 'gz-bar');
                GRADES.forEach(function (gr) {
                    if (g.counts[gr]) {
                        bar.append(el('i', 'gz-bg-' + gr).css('flex-grow', g.counts[gr])
                            .attr('title', g.counts[gr] + ' ' + LABEL[gr]));
                    }
                });
                t.append(foot, bar);
                t.addClass('gz-click').on('click', function () { view = {cve: g.id, device: null}; render(); });
            }
            if (String(g.info.in_kev) === 'true' || String(g.info.in_kev) === '1') {
                t.append(el('span', 'gz-tag', 'exploited (KEV)'));
            }
            grid.append(t);
        });
        wrap.append(grid);
        return wrap;
    }

    function cveView(g) {
        var wrap = el('div');
        var head = el('div', 'gz-head');
        head.append(el('div', 'gz-h1').append(el('span', null, g.info.name || g.id), ' ', pill(g.worst)));
        var sub = [g.id];
        if (g.info.product) { sub.push('product: ' + g.info.product); }
        if (g.info.cvss) { sub.push('CVSS ' + g.info.cvss); }
        if (g.info.fixed) { sub.push('fixed in ' + g.info.fixed); }
        head.append(el('div', 'gz-muted', sub.join(' · ')));
        var cnt = el('div', 'gz-counts');
        GRADES.forEach(function (gr) {
            cnt.append(el('span', 'gz-count').append(el('i', 'gz-dot gz-bg-' + gr), el('b', null, g.counts[gr]), ' ' + LABEL[gr]));
        });
        head.append(cnt);
        wrap.append(head);
        var grid = el('div', 'gz-grid gz-grid-dev');
        var devs = g.devs.slice().sort(function (a, b) {
            return (RANK[b.grade] || 0) - (RANK[a.grade] || 0) || (a.hostname < b.hostname ? -1 : 1);
        });
        var hits = hitsFor(g.id);
        devs.forEach(function (d) {
            var k = kindOf(d.device_type);
            var t = el('div', 'gz-tile gz-dev gz-click gz-bg-' + d.grade);
            t.append($('<span class="gz-icon">').html(ICON[k]));
            t.append(el('div', 'gz-dev-name', d.hostname));
            t.append(el('div', 'gz-dev-sub', KIND_LABEL[k] + ' · ' + LABEL[d.grade]));
            var h = hits[d.device];
            if (h && Number(h.success)) { t.append(el('span', 'gz-tag gz-tag-hit', 'attack seen')); }
            else if (h && Number(h.attempt)) { t.append(el('span', 'gz-tag', 'attempt seen')); }
            t.on('click', function () { view.device = d.device; render(); });
            grid.append(t);
        });
        wrap.append(grid);
        return wrap;
    }

    function hitsFor(cve) {
        var m = {};
        (data.hits || []).forEach(function (h) { if (h.cve_id === cve) { m[h.device] = h; } });
        return m;
    }

    function section(title, body) {
        return el('div', 'gz-card').append(el('div', 'gz-card-title', title), body);
    }

    function deviceView(g, d) {
        var k = kindOf(d.device_type);
        var wrap = el('div', 'gz-detail');
        // header
        var head = el('div', 'gz-dhead gz-bl-' + d.grade);
        head.append($('<span class="gz-icon gz-icon-big">').html(ICON[k]));
        var ht = el('div');
        ht.append(el('div', 'gz-h1').append(el('span', null, d.hostname), ' ', pill(d.grade)));
        var facts = [KIND_LABEL[k] + ' (' + String(d.device_type || 'unknown').replace(/_/g, ' ') + ')'];
        if (d.os) { facts.push(d.os); }
        if (d.criticality) { facts.push('criticality ' + d.criticality); }
        facts.push(String(d.internet_facing) === 'true' ? 'internet-facing' : 'internal');
        ht.append(el('div', 'gz-muted', facts.join(' · ')));
        ht.append(el('div', 'gz-meaning', MEANING[d.grade] || ''));
        head.append(ht);
        wrap.append(head);

        var cols = el('div', 'gz-cols');
        var left = el('div', 'gz-col'), right = el('div', 'gz-col');

        // why
        var why = el('div');
        why.append(el('p', 'gz-reason', d.reason || ''));
        var steps = String(d.rule_trace || '').split(' → ').filter(Boolean);
        if (steps.length) {
            var path = el('ol', 'gz-path');
            steps.forEach(function (s) { path.append(el('li', null, s)); });
            why.append(el('div', 'gz-label', 'How it was decided'), path);
        }
        var by = d.decided_by === 'model'
            ? 'A typed model judgment, asked once for this device\'s variant and checked by the Gatekeeper against the facts'
            : (d.decided_by === 'rule' ? 'Rules alone, no model ($0)' : (d.decided_by || ''));
        why.append(el('div', 'gz-label', 'Decided by'), el('div', null, by));
        if (String(d.contradiction) === 'true') {
            why.append(el('div', 'gz-warn', 'A hit in the logs contradicts this grade: the device is checked again.'));
        }
        if (d.approved && d.approved !== 'none') {
            why.append(el('div', 'gz-label', 'Analyst'), el('div', null, String(d.approved)));
        }
        left.append(section('Why it got this grade', why));

        // facts
        var fl = el('ul', 'gz-facts');
        String(d.facts || '').split(' | ').filter(Boolean).forEach(function (f) { fl.append(el('li', null, f)); });
        left.append(section('What the device\'s own record shows', fl.children().length ? fl : el('div', 'gz-muted', 'No facts recorded.')));

        // actions
        var act = el('div');
        act.append(el('div', 'gz-first gz-bl-' + d.grade, DO_FIRST[d.grade] || ''));
        if (d.collect) {
            act.append(el('div', 'gz-label', 'Collect on this device'), el('div', 'gz-collect', d.collect));
        }
        var nx = (data.next || []).filter(function (n) { return n.cve_id === g.id; });
        if (nx.length && d.grade !== 'not_affected') {
            var ol = el('ol', 'gz-next');
            nx.forEach(function (n) {
                ol.append(el('li').append(el('span', null, n.action), el('span', 'gz-cite', n.cites ? ' · ' + n.cites : '')));
            });
            act.append(el('div', 'gz-label', 'Next steps for this vulnerability'), ol);
        }
        right.append(section('What to do', act));

        // hits
        var h = hitsFor(g.id)[d.device];
        var hb = el('div');
        if (h) {
            hb.append(el('div', Number(h.success) ? 'gz-warn' : null,
                (Number(h.success) || 0) + ' successful and ' + (Number(h.attempt) || 0) + ' attempted exploit line(s) in the logs'));
            var src = asList(h.src);
            if (src.length) { hb.append(el('div', 'gz-muted', 'from ' + src.join(', '))); }
            if (h.last) { hb.append(el('div', 'gz-muted', 'last seen ' + new Date(Number(h.last) * 1000).toLocaleString())); }
        } else {
            hb.append(el('div', 'gz-muted', 'No exploit line found for this device in the logs.'));
        }
        right.append(section('Seen in our logs', hb));

        cols.append(left, right);
        wrap.append(cols);
        return wrap;
    }

    // refresh the data every 30 seconds without losing the place
    setInterval(function () {
        ['gz_t_cases', 'gz_t_intel', 'gz_t_next', 'gz_t_hits'].forEach(function (id) {
            var sm = mvc.Components.get(id);
            if (sm) { sm.startSearch(); }
        });
    }, 30000);
});
