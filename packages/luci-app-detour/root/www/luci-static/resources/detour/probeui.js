'use strict';
'require baseclass';
'require dom';
'require poll';
'require rpc';
'require detour.chart as chart';
'require detour.policyutil as pu';

// How the checks of an exit went over time (detourd exit_history): the delay of the good ones as a line, the
// failed ones as red bands. The windows: 10 minutes (10 s slots, from the checks as they came), an hour, 6 hours and
// the day (from the minutes the daemon keeps), the week and 30 days (from its hours, kept on flash).
// A WireGuard / AmneziaWG exit also shows how old its last handshake is.

const callHistory = rpc.declare({ object: 'detour', method: 'exit_history', params: [ 'name', 'long' ] });

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

// slot: seconds a point covers; src: raw (each check), min (the minutes of the last day), hour (the last 30 days);
// every: a label at most this often (seconds); date: the labels are dates
const WIN = {
	min10: { slot: 10, n: 60, src: 'raw', every: 60 },
	h1: { slot: 60, n: 60, src: 'min', every: 600 },
	h6: { slot: 300, n: 72, src: 'min', every: 3600 },
	day: { slot: 600, n: 144, src: 'min', every: 7200 },
	d7: { slot: 3600, n: 168, src: 'hour', every: 86400, date: true },
	d30: { slot: 21600, n: 120, src: 'hour', every: 4 * 86400, date: true }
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
	if (w.src == 'raw') (h.raw || []).forEach(function(r) { if (r[1] >= 0) put(r[0], r[1], 1, 0); else put(r[0], 0, 0, 1); });
	else (w.src == 'hour' ? (h.hours || []) : (h.minutes || [])).forEach(function(m) { put(m[0], (m[1] || 0) * m[2], m[2], m[3]); });
	return out.map(function(s) { return { t: s.t, ok: s.ok, bad: s.bad, ms: s.ok ? Math.round(s.sum / s.ok) : null }; });
}

return baseclass.extend({
	// names: the exits, in order; first: the one shown first (by default the first of them); returns the element (it polls while it is shown; box.redraw() when it is shown again)
	render: function(names, first) {
		if (!names.length) return E('div');
		const st = { name: (first && names.indexOf(first) >= 0) ? first : names[0], win: 'min10', h: null };
		const c = chart.create(function() { draw(); });
		const head = E('div', { 'class': 'detour-chart-head detour-probe-count' });
		const foot = E('div', { 'class': 'detour-muted' });
		const pick = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Exit'), 'change': function() { st.name = pick.value; st.h = null; load(); } },
			names.map(function(n) { return E('option', { 'value': n, 'selected': n == st.name ? '' : null }, pu.exitLabel(n)); }));
		// the week and the month need the hours: asked for at once when chosen
		const winSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Period'), 'change': function() {
			st.win = winSel.value;
			if (WIN[st.win].src == 'hour' && st.h && !st.h.hours) { st.h = null; load(); }
			draw();
		} }, [
			E('option', { 'value': 'min10' }, _('the last 10 minutes')), E('option', { 'value': 'h1' }, _('the last hour')),
			E('option', { 'value': 'h6' }, _('the last 6 hours')), E('option', { 'value': 'day' }, _('the last 24 hours')),
			E('option', { 'value': 'd7' }, _('the last 7 days')), E('option', { 'value': 'd30' }, _('the last 30 days')) ]);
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
			const w = WIN[st.win];
			const fmt = function(t) { return new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); };
			const fmtDate = function(t) { return new Date(t * 1000).toLocaleDateString([], { day: '2-digit', month: '2-digit' }); };
			// the tip of a point: its time, or for the week and the month the span it covers ("04.12 06:00–12:00")
			const fmtTip = function(t) { return w.date ? fmtDate(t) + ' ' + fmt(t) + '–' + fmt(t + w.slot) : fmt(t); };
			chart.draw(c, {
				n: sl.length, fmt: function(v) { return _('%d ms').format(Math.round(v)); }, minTop: 100,
				series: [ { cls: 'acc', vals: sl.map(function(s) { return s.ms; }) } ], spanGaps: true,
				marks: sl.map(function(s, i) { return s.bad ? i : -1; }).filter(function(i) { return i >= 0; }),
				// a label at the first point of each period of the window (a minute for 10 minutes ... 4 days for the month);
				// twice as rare on a narrow screen (the points are not evenly spaced in time: the time of the point itself
				// is shown; a date for the week and the month)
				labels: (function() {
					const every = w.every * (box.clientWidth < 560 ? 2 : 1);
					// whole days by the browser's clock (its time zone), not by UTC
					const off = w.date ? -new Date().getTimezoneOffset() * 60 : 0;
					const l = sl.map(function(s, i) { return i && Math.floor((s.t + off) / every) == Math.floor((sl[i - 1].t + off) / every) ? '' : (w.date ? fmtDate(s.t) : fmt(s.t)); });
					// the first point is mostly late in its minute: its label would sit on the next one
					if (l.length > 6 && (l[1] || l[2])) l[0] = '';
					return l;
				})(), sparse: true,
				empty: _('No checks yet'),
				tip: function(i) {
					const s = sl[i];
					return [ E('div', { 'class': 'detour-muted' }, fmtTip(s.t)),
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
			const long = WIN[st.win].src == 'hour';
			return L.resolveDefault(callHistory(st.name, long), null).then(function(h) {
				// an answer for a window no longer chosen (without the hours the week needs) is not drawn over it
				if (!h || (WIN[st.win].src == 'hour' && !h.hours)) return;
				st.h = h; draw();
			});
		};
		box.redraw = function() { if (st.h) draw(); load(); };
		poll.add(load, 10);
		window.setTimeout(load, 0);
		return box;
	}
});
