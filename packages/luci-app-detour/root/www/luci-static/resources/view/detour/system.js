'use strict';
'require view';
'require rpc';
'require ui';

// Settings → System: what Detour and the programs it runs take - memory (one bar for the whole RAM: Detour's groups,
// the rest of the system, what is available; below, each group's parts), flash (the components' packages and
// /etc/detour), the tables that grow with the lists, the processes, and what could be done about it.
// The data: ubus detour sysdiag (sysdiag.uc), read-only and local.

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callState = rpc.declare({ object: 'detour', method: 'sysdiag', expect: { '': {} } });

// a colour per group, the same in both bars (categorical, validated for neighbours that differ - also for
// colour-blind eyes - in the order the bars use)
const GROUPS = {
	engines: { color: '#338ced' }, dns: { color: '#e76624' }, files: { color: '#00a888' }, daemon: { color: '#d28e05' },
	kernel: { color: '#e24d8b' }, traffic: { color: '#0aac23' }, socks: { color: '#9887ef' },
	data: { color: '#00a888' }, detour: { color: '#d28e05' }, awg: { color: '#e24d8b' }, utils: { color: '#0aac23' }
};
function gname(id) {
	return ({ engines: _('Exit engines'), dns: _('DNS'), files: _('Files in /tmp'), daemon: _('Detour daemon'),
		kernel: _('Kernel: rules and tables'), traffic: _('Traffic counting and logs'), socks: _('SOCKS5 proxy'),
		data: _('Detour data'), detour: _('Detour'), awg: _('AmneziaWG'), utils: _('Utilities') })[id] || id;
}
// the component of Detour -> its group on flash, the program that shows it runs
const COMP = {
	singbox: [ 'engines', 'sing-box' ], xray: [ 'engines', 'xray' ], trusttunnel: [ 'engines', 'trusttunnel_client' ],
	dnsproxy: [ 'dns', 'dnsproxy' ], detour: [ 'detour' ], awg: [ 'awg' ], socks: [ 'socks', 'hev-socks5-server' ],
	zlib: [ 'utils' ], qrencode: [ 'utils' ], tcpdump: [ 'utils', 'tcpdump' ], nlbwmon: [ 'utils', 'nlbwmon' ]
};
const REMOVABLE = [ 'singbox', 'xray', 'trusttunnel', 'awg', 'dnsproxy', 'socks' ];

function num(v, d) { return v.toLocaleString(undefined, { minimumFractionDigits: d, maximumFractionDigits: d }); }
function mb(b) { const m = b / 1048576; return (m > 0 && m < .01) ? _('%s MB').format('<' + num(.01, 2)) : _('%s MB').format(num(m, m >= 100 ? 0 : (m >= 10 ? 1 : 2))); }
function size(b) { return b >= 1073741824 ? _('%s GB').format(num(b / 1073741824, 1)) : mb(b); }
function pct(a, b) { return b > 0 ? num(a / b * 100, a / b < .1 ? 1 : 0) + '%' : '—'; }
function dur(s) {
	s = Math.floor(s);
	const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
	if (d) return _('%d d %d h').format(d, h);
	if (h) return _('%d h %d min').format(h, m);
	if (m) return _('%d min').format(m);
	return _('%d s').format(s);
}
function cpu(s) { return s < 1 ? _('<1 s') : (s < 60 ? _('%d s').format(Math.round(s)) : _('%d min %d s').format(Math.floor(s / 60), Math.round(s % 60))); }
function sum(g) { return g.items.reduce(function(a, x) { return a + x.v; }, 0); }

return view.extend({
	load: function() { return callState().catch(function(e) { return { error: e.message }; }); },

	// RAM: [ { id, items: [ { name, v, note } ], est } ] in the order of the bar
	ram: function(d) {
		const out = {}, add = function(g, name, v, note, est) {
			if (!(v > 0)) return;
			(out[g] = out[g] || { id: g, items: [], est: false }).items.push({ name: name, v: v, note: note || '' });
			if (est) out[g].est = true;
		};
		const code = {};
		(d.code || []).forEach(function(c) { code[c.name] = c; });
		(d.procs || []).forEach(function(p) {
			const c = code[p.name], label = p.detail ? (p.group == 'traffic' ? '%s · %s' : '%s · «%s»').format(p.name, p.detail) : p.name;
			// a program of one process: its own memory and its code together; of several: the code once, apart
			if (c && c.procs > 1) add(p.group, label, p.anon, _('own memory: connections, buffers'));
			else add(p.group, label, p.anon + p.file, '');
		});
		Object.keys(code).forEach(function(n) {
			const c = code[n];
			if (c.procs > 1) add(c.group, _('%s program (shared)').format(n), c.bytes, _('its code, once for its %d processes').format(c.procs));
		});
		add('files', '/tmp/detour', d.files.run, _('engine configs, state, statistics'));
		add('files', _('dnsmasq rules'), d.files.rules, _('the files of the domain lists'));
		add('kernel', _('nftables sets and conntrack'), d.kernel.bytes, _('estimated from the number of entries'), true);
		return [ 'engines', 'dns', 'files', 'daemon', 'kernel', 'traffic', 'socks' ].filter(function(g) { return out[g]; }).map(function(g) { return out[g]; });
	},

	// flash: the same groups where they are the same; a component nothing uses is marked
	flash: function(d) {
		const self = this, out = {}, running = {};
		this.unused = [];
		(d.procs || []).forEach(function(p) { running[p.name] = true; });
		const add = function(g, name, v, note, unused) {
			if (!(v > 0)) return;
			(out[g] = out[g] || { id: g, items: [], est: false }).items.push({ name: name, v: v, note: note || '', unused: !!unused });
		};
		(d.flash.components || []).forEach(function(c) {
			const m = COMP[c.id] || [ 'utils' ];
			const unused = REMOVABLE.indexOf(c.id) >= 0 && !(c.used || []).length && !(m[1] && running[m[1]]);
			const used = (c.used || []).map(function(u) { return u.kind == 'exit' ? _('exit «%s»').format(u.name) : (u.kind == 'socks' ? _('SOCKS5 proxy') : _('router DNS')); }).join(', ');
			c.packages.forEach(function(p) { add(m[0], p.name, p.size, used, unused); });
			if (unused) self.unused.push({ name: c.packages.map(function(p) { return p.name; }).join(', '), v: c.packages.reduce(function(a, p) { return a + p.size; }, 0) });
		});
		add('data', _('list snapshots'), d.flash.data.lists, _('/etc/detour/lists, to start without the network'));
		add('data', _('settings and state'), Math.max(0, d.flash.data.all - d.flash.data.lists), '');
		return [ 'engines', 'dns', 'data', 'detour', 'awg', 'utils', 'socks' ].filter(function(g) { return out[g]; }).map(function(g) { return out[g]; });
	},

	bar: function(segs, total, label) {
		const ticks = [ 0, .25, .5, .75, 1 ].map(function(f) { return E('span', {}, f ? mb(total * f) : '0'); });
		return [
			E('div', { 'class': 'detour-sys-bar', 'role': 'img', 'aria-label': label + ': ' + segs.map(function(s) { return s.name + ' ' + s.val; }).join(', ') },
				segs.map(function(s) {
					return E('div', { 'class': 'detour-sys-seg' + (s.free ? ' free' : ''), 'title': s.name + ': ' + s.val + ' · ' + pct(s.v, total),
						'style': 'flex-grow:' + s.v + (s.free ? '' : ';background:' + s.color) });
				})),
			E('div', { 'class': 'detour-sys-ticks' }, ticks),
			E('div', { 'class': 'detour-sys-legend' }, segs.map(function(s) {
				return E('span', {}, [ E('i', { 'class': s.free ? 'free' : '', 'style': s.free ? '' : 'background:' + s.color }), s.name + ' ', E('b', {}, s.val) ]);
			}))
		];
	},

	rows: function(groups, total, of) {
		let max = 0;
		groups.forEach(function(g) { g.items.forEach(function(x) { max = Math.max(max, x.v); }); });
		const rows = [];
		groups.forEach(function(g) {
			const c = GROUPS[g.id].color, pre = g.est ? '≈ ' : '';
			rows.push(E('div', { 'class': 'detour-sys-row head' }, [
				E('span', { 'class': 'n' }, [ E('i', { 'style': 'background:' + c }), gname(g.id) ]),
				E('span', { 'class': 'v' }, pre + mb(sum(g))), E('span'), E('span', { 'class': 'note' }, _('%s of %s').format(pct(sum(g), total), of)) ]));
			g.items.slice().sort(function(a, b) { return b.v - a.v; }).forEach(function(x) {
				rows.push(E('div', { 'class': 'detour-sys-row' }, [
					E('span', { 'class': 'n' }, [ E('span', {}, x.name), x.unused ? E('span', { 'class': 'detour-badge warn' }, _('not used')) : '' ]),
					E('span', { 'class': 'v' }, pre + mb(x.v)),
					E('span', { 'class': 'track' }, E('span', { 'style': 'width:' + (x.v / max * 100).toFixed(1) + '%;background:' + c })),
					E('span', { 'class': 'note' }, x.note) ]));
			});
		});
		return E('div', { 'class': 'detour-sys-rows' }, rows);
	},

	section: function(title, sub, body) {
		return E('div', { 'class': 'cbi-section detour-sys-section' }, [ E('h3', {}, title), sub ? E('p', { 'class': 'detour-muted' }, sub) : '' ].concat(body));
	},

	advice: function(d, flash, own) {
		const out = [];
		this.unused.forEach(function(x) {
			out.push({ level: 'warn', title: _('Installed but not used: %s').format(x.name),
				text: _('No exit, the DNS or the proxy runs on it. Removing it frees %s of flash.').format(mb(x.v)),
				href: L.url('admin/services/detour/settings/components'), btn: _('Components') });
		});
		const dm = (d.procs || []).filter(function(p) { return p.name == 'dnsmasq'; }).reduce(function(a, p) { return a + p.anon + p.file; }, 0);
		if (dm > 20 * 1048576 && d.tables.domains > 10000)
			out.push({ level: 'info', title: _('dnsmasq takes %s of RAM').format(mb(dm)),
				text: _('Most of it are the rules for %s domains of the lists. Fewer lists - less memory.').format(d.tables.domains.toLocaleString()),
				href: L.url('admin/services/detour/policies'), btn: _('Routing') });
		const ct = d.tables.conntrack;
		if (ct.max && ct.count / ct.max > .8)
			out.push({ level: 'warn', title: _('The connection table is %s full').format(pct(ct.count, ct.max)),
				text: _('New connections are dropped when it is full.') });
		const m = d.mem;
		if (m.total && m.avail / m.total < .1)
			out.push({ level: 'bad', title: _('Little memory left: %s').format(mb(m.avail)),
				text: _('Detour and its programs take %s. Fewer lists or exits on another engine free memory.').format(mb(own)) });
		else
			out.push({ level: 'ok', title: _('Enough memory'), text: _('%s available (%s of the RAM).').format(mb(m.avail), pct(m.avail, m.total)) });
		const icon = { ok: '✓', info: 'i', warn: '!', bad: '!' };
		return out.map(function(a) {
			return E('div', { 'class': 'detour-sys-advice ' + a.level }, [
				E('span', { 'class': 'ic', 'aria-hidden': 'true' }, icon[a.level]),
				E('span', { 'class': 'tx' }, [ E('b', {}, a.title), E('span', { 'class': 'detour-muted' }, a.text) ]),
				a.href ? E('a', { 'class': 'btn cbi-button', 'href': a.href }, a.btn) : '' ]);
		});
	},

	render: function(d) {
		const self = this;
		this.handleSave = this.handleSaveApply = this.handleReset = null;
		const css = E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') });
		const head = [ css, E('a', { 'class': 'detour-nav-back', 'href': L.url('admin/services/detour/settings') }, '← ' + _('All settings')), E('h2', {}, _('System')) ];
		if (!d || d.error || !d.mem) return E('div', {}, head.concat([ E('p', { 'class': 'detour-bad' }, _('Could not read the state: %s').format((d && d.error) || '?')) ]));

		const ram = this.ram(d), flash = this.flash(d);
		const own = ram.reduce(function(a, g) { return a + sum(g); }, 0);
		const rest = Math.max(0, d.mem.total - d.mem.avail - own);
		const ramSegs = ram.map(function(g) { return { name: gname(g.id), v: sum(g), val: (g.est ? '≈ ' : '') + mb(sum(g)), color: GROUPS[g.id].color }; })
			.concat([ { name: _('Rest of the system'), v: rest, val: mb(rest), color: '#8a95ab' }, { name: _('Available'), v: d.mem.avail, val: mb(d.mem.avail), free: true } ]);
		const ftotal = flash.reduce(function(a, g) { return a + sum(g); }, 0);
		const flSegs = flash.map(function(g) { return { name: gname(g.id), v: sum(g), val: mb(sum(g)), color: GROUPS[g.id].color }; });
		let unused = 0;
		flash.forEach(function(g) { g.items.forEach(function(x) { if (x.unused) unused += x.v; }); });
		const sp = d.flash.space, t = d.tables;

		const tile = function(k, v, n) { return E('div', { 'class': 'detour-sys-tile' }, [ E('span', { 'class': 'k' }, k), E('span', { 'class': 'v' }, v), E('span', { 'class': 'detour-muted' }, n) ]); };
		const meter = function(a, b) { return E('span', { 'class': 'detour-sys-meter' }, E('span', { 'style': 'width:' + Math.min(100, b ? a / b * 100 : 0).toFixed(1) + '%' })); };
		const fact = function(k, v, n, m) { return E('div', { 'class': 'detour-sys-fact' }, [ E('div', {}, [ E('span', {}, k), E('b', {}, v) ]), m || '', E('span', { 'class': 'detour-muted' }, n) ]); };

		return E('div', { 'class': 'detour-sys' }, head.concat([
			E('div', { 'class': 'detour-sys-top' }, [
				E('p', { 'class': 'detour-muted' }, _('What Detour and the programs it runs take: memory, flash, the processor. Taken at %s, the router runs for %s.').format(new Date(d.ts * 1000).toLocaleTimeString(), dur(d.uptime))),
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, function() {
					return callState().then(function(n) { const v = self.render(n); const root = document.querySelector('.detour-sys'); if (root && v) root.replaceWith(v); });
				}) }, _('Refresh')) ]),
			E('div', { 'class': 'detour-sys-tiles' }, [
				tile(_('RAM: Detour and components'), mb(own), _('%s of %s').format(pct(own, d.mem.total), mb(d.mem.total))),
				tile(_('RAM: available'), mb(d.mem.avail), _('%s of the router\'s memory').format(pct(d.mem.avail, d.mem.total))),
				tile(_('Flash: Detour and components'), mb(ftotal), unused ? _('%s of it unused').format(mb(unused)) : _('all of it in use')),
				tile(_('Processor'), String(d.load), _('average load, 1 min')) ]),
			this.section(_('RAM'), _('All the memory of the router, %s: Detour\'s groups, the rest of the system and what is available.').format(mb(d.mem.total)),
				this.bar(ramSegs, d.mem.total, _('RAM')).concat([ this.rows(ram, d.mem.total, _('all the memory')),
					E('p', { 'class': 'detour-muted' }, _('The code of a program with several processes is in memory once and shown apart. The files in /tmp are in RAM too. ≈ - an estimate.')) ])),
			this.section(_('Flash'), sp ? _('The packages of Detour and its components and the data in /etc/detour - %s. Free where packages go: %s of %s.').format(mb(ftotal), size(sp.free), size(sp.total)) : '',
				this.bar(flSegs, ftotal, _('Flash')).concat([ this.rows(flash, ftotal, _('Detour\'s space')) ])),
			E('div', { 'class': 'detour-sys-two' }, [
				this.section(_('Tables and rules'), _('What Detour keeps in the kernel and in dnsmasq: the memory of the DNS and the kernel grows with it.'), [
					fact(_('Connections (conntrack)'), _('%s of %s').format(t.conntrack.count.toLocaleString(), t.conntrack.max.toLocaleString()), _('the table is %s full').format(pct(t.conntrack.count, t.conntrack.max)), meter(t.conntrack.count, t.conntrack.max)),
					fact(_('nftables sets'), String(t.sets), _('%s addresses and networks of the lists').format(t.cidr.toLocaleString())),
					fact(_('Domains of the lists'), t.domains.toLocaleString(), _('in %d lists, as rules of dnsmasq').format(t.lists)),
					t.tmp ? fact(_('/tmp (RAM)'), _('%s of %s').format(mb(t.tmp.used), mb(t.tmp.total)), _('Detour\'s files: %s').format(mb(d.files.run)), meter(t.tmp.used, t.tmp.total)) : '' ]),
				this.section(_('Processes'), _('Running for, processor time since the start, threads.'), [
					E('div', { 'class': 'detour-sys-procs' }, [ E('div', { 'class': 'h' }, [ E('span', {}, _('Process')), E('span', {}, _('Running')), E('span', {}, _('CPU')), E('span', {}, _('Threads')) ]) ].concat(
						(d.procs || []).slice().sort(function(a, b) { return (b.anon + b.file) - (a.anon + a.file); }).map(function(p) {
							return E('div', {}, [ E('span', { 'class': 'n' }, [ E('i', { 'style': 'background:' + GROUPS[p.group].color }), p.detail ? '%s · %s'.format(p.name, p.detail) : p.name ]),
								E('span', {}, dur(p.uptime)), E('span', {}, cpu(p.cpu)), E('span', {}, String(p.threads)) ]);
						}))) ]) ]),
			this.section(_('What could be done'), '', this.advice(d, flash, own))
		]));
	}
});
