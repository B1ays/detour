'use strict';
'require baseclass';
'require dom';
'require poll';
'require rpc';
'require detour.chart as chart';
'require detour.policyutil as pu';

// How the checks of an exit went over time (detourd exit_history): the delay of the good ones as a line, the
// failed ones as red bands. Two windows: the last 10 minutes (10 s slots) and the day (10 min slots).
// A WireGuard / AmneziaWG exit also shows how old its last handshake is.

const callHistory = rpc.declare({ object: 'detour', method: 'exit_history', params: [ 'name' ] });

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const WIN = {
	min10: { slot: 10, n: 60 },
	day: { slot: 600, n: 144 }
};

function ago(s) {
	if (s < 90) return _('%d s ago').format(s);
	if (s < 5400) return _('%d min ago').format(Math.round(s / 60));
	return _('%d h ago').format(Math.round(s / 3600));
}

// the samples into fixed slots ending now: { ms: average of the good ones | null, ok, bad, t }
function slots(h, win) {
	const w = WIN[win], end = h.now - h.now % w.slot + w.slot, start = end - w.n * w.slot;
	const out = [];
	for (let i = 0; i < w.n; i++) out.push({ t: start + i * w.slot, sum: 0, ok: 0, bad: 0 });
	const put = function(t, sum, ok, bad) {
		const i = Math.floor((t - start) / w.slot);
		if (i < 0 || i >= w.n) return;
		out[i].sum += sum; out[i].ok += ok; out[i].bad += bad;
	};
	if (win == 'min10') (h.raw || []).forEach(function(r) { if (r[1] >= 0) put(r[0], r[1], 1, 0); else put(r[0], 0, 0, 1); });
	else (h.minutes || []).forEach(function(m) { put(m[0], (m[1] || 0) * m[2], m[2], m[3]); });
	return out.map(function(s) { return { t: s.t, ok: s.ok, bad: s.bad, ms: s.ok ? Math.round(s.sum / s.ok) : null }; });
}

return baseclass.extend({
	// names: the exits, in order; returns the element (it polls while it is shown; box.redraw() when it is shown again)
	render: function(names) {
		if (!names.length) return E('div');
		const st = { name: names[0], win: 'min10', h: null };
		const c = chart.create(function() { draw(); });
		const head = E('div', { 'class': 'detour-chart-head detour-probe-count' });
		const foot = E('div', { 'class': 'detour-muted' });
		const pick = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Exit'), 'change': function() { st.name = pick.value; st.h = null; load(); } },
			names.map(function(n) { return E('option', { 'value': n }, pu.exitLabel(n)); }));
		const winSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Period'), 'change': function() { st.win = winSel.value; draw(); } }, [
			E('option', { 'value': 'min10' }, _('the last 10 minutes')), E('option', { 'value': 'day' }, _('the last 24 hours')) ]);
		const box = E('div', { 'class': 'detour-probe-history' }, [ E('div', { 'class': 'detour-probe-pick' }, [ names.length > 1 ? pick : '', winSel ]), head, c.el, foot ]);

		const draw = function() {
			if (!box.offsetParent) return;
			const h = st.h;
			if (!h) return chart.draw(c, { n: 0, series: [], empty: _('Loading…') });
			// only the slots that had checks: every point of the chart is a real measurement (a check every 30 s
			// leaves most 10 s slots empty, and a point there would only say "no checks")
			const sl = slots(h, st.win).filter(function(s) { return s.ok || s.bad; });
			const good = sl.filter(function(s) { return s.ms != null; }), bad = sl.reduce(function(a, s) { return a + s.bad; }, 0);
			const all = sl.reduce(function(a, s) { return a + s.ok + s.bad; }, 0);
			const fmt = function(t) { return new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); };
			chart.draw(c, {
				n: sl.length, fmt: function(v) { return _('%d ms').format(Math.round(v)); }, minTop: 100,
				series: [ { cls: 'acc', vals: sl.map(function(s) { return s.ms; }) } ], spanGaps: true,
				marks: sl.map(function(s, i) { return s.bad ? i : -1; }).filter(function(i) { return i >= 0; }),
				// a label at the first point of each minute (10 minutes) or of each 2 hours (the day); twice as rare on a
				// narrow screen (the points are not evenly spaced in time: the time of the point itself is shown)
				labels: (function() {
					const every = (st.win == 'day' ? 7200 : 60) * (box.clientWidth < 560 ? 2 : 1);
					const l = sl.map(function(s, i) { return i && Math.floor(s.t / every) == Math.floor(sl[i - 1].t / every) ? '' : fmt(s.t); });
					// the first point is mostly late in its minute: its label would sit on the next one
					if (l.length > 6 && (l[1] || l[2])) l[0] = '';
					return l;
				})(), sparse: true,
				empty: _('No checks yet'),
				tip: function(i) {
					const s = sl[i];
					return [ E('div', { 'class': 'detour-muted' }, fmt(s.t)),
						E('div', {}, s.ms != null ? _('%d ms').format(s.ms) : (s.bad ? '' : _('no checks'))),
						s.bad ? E('div', { 'class': 'detour-bad' }, _('failed: %d').format(s.bad)) : '' ];
				}
			});
			const avg = good.length ? Math.round(good.reduce(function(a, s) { return a + s.ms; }, 0) / good.length) : null;
			dom.content(head, [ all ? _('Checks: %d, failed: %d').format(all, bad) : _('No checks in this period'), avg != null ? ' · ' + _('average %d ms').format(avg) : '' ]);
			const hs = h.handshake;
			dom.content(foot, hs ? (hs.age != null ? _('Last handshake: %s').format(ago(hs.age)) : _('No handshake yet')) : '');
		};
		const load = function() {
			// the page drew itself anew without this box: it stops asking
			if (!document.body.contains(box)) { if (st.h) poll.remove(load); return Promise.resolve(); }
			// hidden (another tab of the Overview): nothing to ask until it is shown
			if (!box.offsetParent && st.h) return Promise.resolve();
			return L.resolveDefault(callHistory(st.name), null).then(function(h) { if (h) { st.h = h; draw(); } });
		};
		box.redraw = function() { if (st.h) draw(); load(); };
		poll.add(load, 10);
		window.setTimeout(load, 0);
		return box;
	}
});
