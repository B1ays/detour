'use strict';
'require view';
'require detour.menufresh';
'require rpc';
'require ui';
'require poll';
'require uci';
'require detour.msg as msg';
'require detour.policyutil as pu';
'require detour.data as pdata';
'require detour.apply as dapply';

// "Ads": ad blocking for every device of the home network. A "Block" policy of its own (option ads '1', hidden on the
// other pages) whose lists are ad block lists: lists-update merges them into one dnsmasq file (address=/x/ - "no such
// name"), without the sites allowed here (list allow), the exceptions of the lists themselves (@@ rules) and the hosts
// Detour needs. The switch applies at once (like the VPN switch of the Overview); the rest is staged until «Save and
// apply». The statistics: the DNS answers the devices get (detour.adstats in the daemon).

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callAds = rpc.declare({ object: 'detour', method: 'ads_state', params: [ 'period' ] });
const callUpdate = rpc.declare({ object: 'detour', method: 'lists_update', params: [ 'name' ] });
const callPause = rpc.declare({ object: 'detour', method: 'ads_pause', params: [ 'minutes' ] });

const HZ = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/';
// n: about how many domains (when the catalogue was made; the router's own count once downloaded)
const CATALOG = [
	{ id: 'hl', name: 'HaGeZi Light', src: 'hagezi/dns-blocklists · light', url: HZ + 'light-onlydomains.txt', n: 81000, rec: true,
		desc: _('Ads, trackers, malicious sites. Breaks almost nothing.') },
	{ id: 'hn', name: 'HaGeZi Normal', src: 'hagezi/dns-blocklists · multi', url: HZ + 'multi-onlydomains.txt', n: 180000,
		desc: _('More trackers and metrics. Now and then breaks links in newsletters.') },
	{ id: 'hp', name: 'HaGeZi Pro', src: 'hagezi/dns-blocklists · pro', url: HZ + 'pro-onlydomains.txt', n: 227000,
		desc: _('Stricter: app telemetry, small ad networks. Breaks sites more often.') },
	{ id: 'adg', name: 'AdGuard DNS filter', src: 'AdguardTeam/AdGuardSDNSFilter', url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt', n: 199000,
		desc: _('Ads and trackers, with the big Russian ad networks.') },
	{ id: 'ru', name: 'AdGuard Russian filter', src: _('AdguardTeam · Russian, ad servers'), url: 'https://filters.adtidy.org/extension/ublock/filters/1.txt', n: 600, addon: true,
		desc: _('Only the ads of the Russian internet. An add-on to the other lists.') }
];
const CONF_PAGE = 10;   // matches with the policies shown at once
const EVERY = [ [ '12', _('every 12 h') ], [ '24', _('once a day') ], [ '72', _('every 3 days') ] ];
const PERIODS = [ [ 'day', _('Today') ], [ 'week', _('7 days') ], [ 'month', _('30 days') ] ];
const AUTO_GROUPS = {
	exits: _('Servers of the exits'), subscriptions: _('Subscriptions'), lists: _('Where the lists are downloaded from'),
	speed: _('The speed test'), checks: _('Checks of the exits'), ntp: _('Time'), notify: _('Notifications'),
	dns: _('DNS servers'), packages: _('Packages'), detour: _('Updates of Detour and of the lists'), warp: 'WARP'
};

function css() { return E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') }); }
function arr(v) { return Array.isArray(v) ? v : (v ? String(v).split(/\s+/) : []); }
function num(n) { return String(Math.round(n || 0)).replace(/\B(?=(\d{3})+(?!\d))/g, ' '); }
function mb(b) { return _('%s MB').format(Math.max(0.1, b / 1048576).toFixed(b < 10485760 ? 1 : 0)); }
function when(t) {
	const d = new Date(t * 1000), now = new Date(), hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
	if (d.toDateString() == now.toDateString()) return _('today at %s').format(hm);
	const y = new Date(now.getTime() - 86400000), tm = new Date(now.getTime() + 86400000);
	if (d.toDateString() == y.toDateString()) return _('yesterday at %s').format(hm);
	if (d.toDateString() == tm.toDateString()) return _('tomorrow at %s').format(hm);
	return d.toLocaleDateString([], { day: 'numeric', month: 'long' }) + ' ' + hm;
}
function siteOf(x) { const d = pu.asciiDomain(String(x).trim().replace(/^https?:\/\//, '').replace(/[\/:].*$/, '')); return pu.isDomain(d) ? d : null; }

// uci.sections() of LuCI keeps an option that is unset but not yet saved (uci.get() does not): without it a list
// switched off once (enabled '0') could not be switched on again, nor the last allowed site removed
function sections(type) {
	return uci.sections('detour', type).map(function(s) {
		Object.keys(s).forEach(function(k) { if (k.charAt(0) != '.' && uci.get('detour', s['.name'], k) == null) delete s[k]; });
		return s;
	});
}
function adsPolicy() { return sections('policy').filter(function(p) { return msg.isAds(p); })[0] || null; }
function adsLists(pol) { return pol ? sections('list').filter(function(l) { return l.policy == pol['.name']; }) : []; }
function catOf(l) { return CATALOG.filter(function(c) { return arr(l.url)[0] == c.url; })[0] || null; }

// the ad blocking policy, made on the first switch-on: a "Block" policy last in order (the order does not matter for
// it: it covers no device, address or port - only domains through DNS)
function makePolicy() {
	let n = 'ads';
	for (let i = 2; uci.get('detour', n); i++) n = 'ads' + i;
	const used = {};
	uci.sections('detour', 'policy').forEach(function(s) { used[+s.id] = true; });
	let id = 1; while (used[id] && id <= 250) id++;
	if (id > 250) throw new Error(_('No free policy id: 250 policies is the limit'));
	uci.add('detour', 'policy', n);
	uci.set('detour', n, 'id', String(id));
	uci.set('detour', n, 'action', 'block');
	uci.set('detour', n, 'ads', '1');
	uci.set('detour', n, 'label', _('Ads'));
	return n;
}
function addList(pol, name, url, label, every) {
	uci.add('detour', 'list', name);
	uci.set('detour', name, 'policy', pol);
	uci.set('detour', name, 'url', [ url ]);
	uci.set('detour', name, 'kind', 'domain');
	uci.set('detour', name, 'every', every || '24');
	if (label) uci.set('detour', name, 'label', label);
}

return view.extend({
	period: 'day',

	load: function() { return pdata.all({ ads: L.resolveDefault(callAds('day'), {}), cfg: uci.load('detour') }); },

	// what is staged here and not applied yet
	dirty: false,
	touch: function() { this.dirty = true; this.drawAll(); },

	render: function(data) {
		const self = this;
		this.st = data.ads || {};
		this.hidden = {};   // conflicts answered here (until applied)
		this.head = E('div');
		this.stats = E('div', { 'class': 'cbi-section' });
		this.listsBox = E('div', { 'class': 'cbi-section' });
		this.allowBox = E('div', { 'class': 'cbi-section' });
		this.confBox = E('div', { 'class': 'cbi-section' });
		this.foot = E('div', { 'class': 'cbi-section' });
		this.body = E('div', {}, [ this.stats, this.listsBox, this.allowBox, this.confBox, this.limits(), this.foot ]);
		this.drawAll();
		poll.add(function() { return self.refresh(); }, 30);
		return E('div', { 'class': 'detour-ads-page' }, [ css(),
			E('h2', {}, _('Ad blocking')),
			E('div', { 'class': 'cbi-map-descr' }, _('The router blocks the addresses of ad and tracking domains: it works for every device of the network.')),
			this.head, this.body ]);
	},

	refresh: function() {
		const self = this;
		return L.resolveDefault(callAds(this.period), null).then(function(s) {
			if (!s) return;
			self.st = s;
			self.drawHead(); self.drawStats();
			// the lists' states: not while something is typed there
			if (!self.listsBox.contains(document.activeElement)) self.drawLists();
		});
	},

	on: function() { const p = adsPolicy(); return !!p && p.enabled != '0'; },

	drawAll: function() {
		this.drawHead(); this.drawStats(); this.drawLists(); this.drawAllow(); this.drawConflicts(); this.drawFoot();
		this.body.classList.toggle('detour-ads-off', !this.on());
	},

	// the switch: applied at once
	drawHead: function() {
		const self = this, st = this.st, on = this.on();
		const box = E('input', { 'type': 'checkbox', 'checked': on ? '' : null });
		box.addEventListener('change', function() {
			let p = adsPolicy();
			if (!p) {
				const n = makePolicy();
				const c = CATALOG[0];
				addList(n, 'ads_' + c.id, c.url, c.name, '24');
			}
			else uci.set('detour', p['.name'], 'enabled', box.checked ? '1' : '0');
			return uci.save().then(function() { return dapply.apply(); });
		});
		const per = (st.mem && st.mem.per && st.mem.per.block) || 100;
		let status, cls = 'detour-muted';
		const paused = on && st.paused_until > Date.now() / 1000;
		if (!on) status = _('Ads are not blocked: the devices get the addresses of all domains.');
		else if (paused) { status = _('Paused until %s: ads are not blocked.').format(new Date(st.paused_until * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })); cls = 'detour-warn-text'; }
		else if (st.busy) { status = _('Works · the lists are being updated, the old ones act until it ends'); cls = 'detour-ok'; }
		else if (st.block && st.block.n) { status = _('Works · ≈ %s domains after merging · dnsmasq ≈ +%s').format(num(st.block.n), mb(st.block.n * per)); cls = 'detour-ok'; }
		else status = _('The lists are being downloaded: blocking starts when they are in.');
		const failed = on ? (st.lists || []).filter(function(l) { return l.enabled && l.ok === false; }) : [];
		const warn = failed.length ? E('div', { 'class': 'alert-message warning' }, failed.map(function(l) {
			return E('div', {}, (l.count ? _('The list «%s» did not download: its previous version works. The next try in an hour.') : _('The list «%s» did not download. The next try in an hour.')).format(l.label || l.name) + (l.message ? ' (' + l.message + ')' : ''));
		})) : '';
		// a pause: applied at once (the router's DNS restarts without the lists, and again with them when it is over)
		const pause = function(m) { return ui.createHandlerFn(self, function() {
			return callPause(m).then(function(r) {
				if (r && r.error) ui.addNotification(null, E('p', {}, r.error), 'warning');
				return self.refresh();
			});
		}); };
		const pauseRow = !on ? '' : paused
			? E('div', { 'class': 'detour-ads-pause' }, E('button', { 'class': 'btn cbi-button-action', 'click': pause(0) }, _('Resume now')))
			: E('div', { 'class': 'detour-ads-pause' }, [ E('span', { 'class': 'detour-muted' }, _('Pause:')),
				E('button', { 'class': 'btn', 'click': pause(5) }, _('5 min')),
				E('button', { 'class': 'btn', 'click': pause(30) }, _('30 min')),
				E('button', { 'class': 'btn', 'click': pause(60) }, _('1 hour')) ]);
		L.dom.content(this.head, E('div', { 'class': 'cbi-section' }, E('div', { 'class': 'detour-ads-head' }, [
			E('label', { 'class': 'detour-switch' }, [ box, E('span', { 'class': 'detour-switch-slider' }), E('strong', {}, on ? _('Ad blocking is on') : _('Ad blocking is off')) ]),
			E('div', { 'class': cls }, status),
			pauseRow,
			warn ])));
	},

	drawStats: function() {
		const self = this, st = this.st, s = st.stats || { q: 0, b: 0, bars: [], top: [], devices: [] };
		const tabs = E('div', { 'class': 'detour-period' }, PERIODS.map(function(p) {
			return E('button', { 'class': 'btn' + (p[0] == self.period ? ' cbi-button-action detour-on' : ''), 'aria-pressed': String(p[0] == self.period), 'click': function() {
				self.period = p[0]; return self.refresh();
			} }, p[1]);
		}));
		const devs = s.devices || [], top = devs.filter(function(d) { return d.b > 0; })[0];
		const tile = function(t, v, sub) { return E('div', { 'class': 'detour-ads-tile' }, [ E('div', { 'class': 'detour-muted' }, t), E('strong', {}, v), sub ? E('div', { 'class': 'detour-muted' }, sub) : '' ]); };
		const tiles = E('div', { 'class': 'detour-ads-tiles' }, [
			tile(_('Requests blocked'), num(s.b)),
			tile(_('Share of all requests'), s.q ? Math.round(s.b / s.q * 100) + '%' : '-', _('of %s').format(num(s.q))),
			tile(_('Most of all at'), top ? (top.name || top.ip || top.mac) : '-')
		]);
		const max = Math.max.apply(null, (s.bars || []).map(function(x) { return x.b; }).concat([ 1 ]));
		const lab = function(x) {
			if (self.period == 'day') return x.k;
			const m = /^(\d+)-(\d+)-(\d+)$/.exec(x.k);
			return m ? (+m[3]) + '.' + m[2] : x.k;
		};
		const bars = E('div', { 'class': 'detour-ads-bars', 'role': 'img', 'aria-label': self.period == 'day' ? _('Requests blocked: by the hour, today') : _('Requests blocked: by the day') },
			(s.bars || []).map(function(x) {
				return E('div', { 'class': 'detour-ads-bar', 'title': lab(x) + ': ' + num(x.b) }, E('div', { 'style': 'height:' + Math.max(2, Math.round(x.b / max * 100)) + '%' }));
			}));
		const n = (s.bars || []).length, idx = n ? [ 0, Math.floor((n - 1) / 2), n - 1 ] : [];
		const xl = E('div', { 'class': 'detour-ads-xl' }, idx.map(function(i) { return E('span', {}, lab(s.bars[i])); }));
		const allow = this.allowList();
		const doms = E('div', { 'class': 'detour-ads-col' }, [ E('h4', {}, _('Domains')),
			(s.top || []).length ? E('div', { 'class': 'detour-ads-rows' }, s.top.map(function(r) {
				const ok = allow.indexOf(r.name) >= 0;
				return E('div', { 'class': 'detour-ads-row' }, [
					E('div', { 'class': 'detour-ads-name' }, [ E('span', {}, r.name), (r.lists || []).length ? E('div', { 'class': 'detour-muted' }, r.lists.join(', ')) : '' ]),
					E('span', { 'class': 'detour-ads-n' }, num(r.n)),
					ok ? E('span', { 'class': 'detour-muted' }, _('allowed')) : E('button', { 'class': 'btn', 'click': function() { self.setAllow(allow.concat([ r.name ])); } }, _('Allow'))
				]);
			})) : E('em', { 'class': 'detour-muted' }, _('Nothing blocked yet'))
		]);
		const dmax = Math.max.apply(null, devs.map(function(d) { return d.b; }).concat([ 1 ]));
		const dv = E('div', { 'class': 'detour-ads-col' }, [ E('h4', {}, _('Devices')),
			devs.filter(function(d) { return d.b > 0; }).length ? E('div', { 'class': 'detour-ads-rows' }, devs.filter(function(d) { return d.b > 0; }).slice(0, 10).map(function(d) {
				return E('div', { 'class': 'detour-ads-row' }, [
					E('div', { 'class': 'detour-ads-name' }, [ E('span', {}, d.name || d.ip || d.mac), E('div', { 'class': 'detour-share' }, E('div', { 'style': 'width:' + Math.round(d.b / dmax * 100) + '%' })) ]),
					E('span', { 'class': 'detour-ads-n' }, num(d.b)) ]);
			})) : E('em', { 'class': 'detour-muted' }, _('Nothing blocked yet'))
		]);
		const note = !st.tcpdump ? _('The statistics need tcpdump: install it on the Components page.')
			: this.on() ? _('Based on the DNS answers; kept for 30 days.') : _('Blocking is off: nothing is counted now.');
		L.dom.content(this.stats, [ E('h3', {}, _('Statistics')), tabs, tiles,
			E('div', { 'class': 'detour-ads-chart' }, [ bars, xl ]),
			E('div', { 'class': 'detour-ads-cols' }, [ doms, dv ]),
			E('div', { 'class': 'cbi-section-descr detour-ads-note' }, note) ]);
	},

	allowList: function() { const p = adsPolicy(); return p ? arr(p.allow) : []; },
	setAllow: function(v) {
		const p = adsPolicy();
		if (!p) return;
		if (v.length) uci.set('detour', p['.name'], 'allow', v); else uci.unset('detour', p['.name'], 'allow');
		this.touch();
	},

	// the size of the chosen lists and what the router lets them take (listmem: each list counts in full, as the router
	// checks it - the merged file is smaller)
	memory: function(lists) {
		const st = this.st, per = (st.mem && st.mem.per && st.mem.per.block) || 100, have = {};
		(st.lists || []).forEach(function(l) { have[l.name] = l; });
		let cur = 0, need = 0, raw = [], unknown = 0;
		(st.lists || []).forEach(function(l) { if (l.enabled && l.count) cur += l.count * per; });
		lists.forEach(function(l) {
			if (l.enabled == '0') return;
			const h = have[l['.name']], c = catOf(l), n = (h && h.count) || (c ? c.n : 0);
			if (!n) unknown++;
			raw.push(n); need += n * per;
		});
		const cap = st.mem ? st.mem.left + cur : Infinity;
		return { need: need, cap: cap, over: need > cap, unknown: unknown, sum: raw.reduce(function(a, b) { return a + b; }, 0) };
	},

	drawLists: function() {
		const self = this, st = this.st, pol = adsPolicy(), lists = adsLists(pol), stOf = {};
		(st.lists || []).forEach(function(l) { stOf[l.name] = l; });
		const every = (lists[0] && lists[0].every) || '24';
		const state = function(l) {
			const s = stOf[l['.name']];
			if (!s || !s.ts) return [ _('downloads after applying'), 'detour-muted' ];
			if (st.busy) return [ _('updating…'), 'detour-muted' ];
			if (s.ok === false) return [ s.count ? _('did not download · the previous one works') : _('did not download'), 'detour-warn-text' ];
			return [ _('updated %s').format(when(s.ts)), 'detour-ok' ];
		};
		const cards = CATALOG.map(function(c) {
			const l = lists.filter(function(x) { return catOf(x) === c; })[0], on = !!l && l.enabled != '0';
			const box = E('input', { 'type': 'checkbox', 'checked': on ? '' : null, 'disabled': pol ? null : '' });
			box.addEventListener('change', function() {
				// (off: kept switched off - its section stays, so on and off again in one go needs no new section)
				if (box.checked) { if (l) uci.unset('detour', l['.name'], 'enabled'); else addList(pol['.name'], 'ads_' + c.id, c.url, c.name, every); }
				else if (l) uci.set('detour', l['.name'], 'enabled', '0');
				self.touch();
			});
			const s = on ? state(l) : null, real = l && stOf[l['.name']] && stOf[l['.name']].count;
			const n = real || c.n, per = (st.mem && st.mem.per && st.mem.per.block) || 100;
			return E('label', { 'class': 'detour-ads-list' + (on ? ' on' : '') }, [ box,
				E('div', {}, [
					E('div', {}, [ E('strong', {}, c.name), c.rec ? E('span', { 'class': 'detour-badge ok' }, _('recommended')) : '', c.addon ? E('span', { 'class': 'detour-badge' }, _('add-on')) : '' ]),
					E('div', { 'class': 'detour-muted' }, c.src),
					E('div', {}, c.desc),
					E('div', { 'class': 'detour-muted' }, _('≈ %s domains · ≈ %s').format(num(n), mb(n * per))),
					s ? E('div', { 'class': s[1] }, s[0]) : ''
				]) ]);
		});
		// own lists: any list by its address
		const own = lists.filter(function(l) { return !catOf(l); });
		const url = E('input', { 'class': 'cbi-input-text', 'placeholder': 'https://…', 'disabled': pol ? null : '' });
		const err = E('div', { 'class': 'detour-field-error', 'role': 'alert' });
		const add = function() {
			const u = url.value.trim();
			if (!/^https?:\/\/\S+$/.test(u)) { err.textContent = _('Not a source: %s').format(u || '-'); return; }
			if (lists.some(function(l) { return arr(l.url).indexOf(u) >= 0; })) { err.textContent = _('This list is already here'); return; }
			let i = 1; while (uci.get('detour', 'ads_c' + i)) i++;
			addList(pol['.name'], 'ads_c' + i, u, null, every);
			self.touch();
		};
		url.addEventListener('keydown', function(ev) { if (ev.key == 'Enter') { ev.preventDefault(); add(); } });
		const ownRows = own.map(function(l) {
			const s = state(l);
			return E('div', { 'class': 'detour-ads-row' }, [
				E('div', { 'class': 'detour-ads-name' }, [ E('span', {}, arr(l.url)[0] || l['.name']), E('div', { 'class': s[1] }, s[0]) ]),
				E('button', { 'class': 'btn cbi-button-negative', 'click': function() { uci.remove('detour', l['.name']); self.touch(); } }, _('Remove')) ]);
		});
		const m = this.memory(lists);
		const pct = m.cap == Infinity ? 0 : Math.min(100, Math.round(m.need / Math.max(1, m.cap) * 100));
		const memBox = E('div', { 'class': 'detour-ads-mem' }, [
			// what the router holds now (the lists, and the names after merging); with changes not applied, what the chosen
			// lists add up to (merged it is less: they overlap)
			E('div', {}, [ E('strong', {}, _('Memory')), ' ', (!this.dirty && st.block && st.block.n)
				? _('≈ %s domains, after merging ≈ %s').format(num(st.block.raw), num(st.block.n))
				: _('≈ %s domains · ≈ %s').format(num(m.sum), mb(m.sum * ((st.mem && st.mem.per && st.mem.per.block) || 100))) ]),
			E('div', { 'class': 'detour-share' }, E('div', { 'style': 'width:' + pct + '%;background:' + (m.over ? '#c62828' : pct > 75 ? '#f9a825' : '#2e7d32') })),
			E('div', { 'class': 'detour-muted' }, m.cap == Infinity ? _('needs ≈ %s').format(mb(m.need)) : _('needs ≈ %s of %s free for the lists').format(mb(m.need), mb(m.cap))),
			m.over ? E('div', { 'class': 'alert-message warning' }, _('This will not fit: the router\'s DNS may stop starting. Remove one of the big lists - it cannot be applied while the memory is short.')) : ''
		]);
		const sel = E('select', { 'class': 'cbi-input-select', 'disabled': pol ? null : '' }, EVERY.map(function(e) { return E('option', { 'value': e[0], 'selected': every == e[0] ? '' : null }, e[1]); }));
		sel.addEventListener('change', function() { lists.forEach(function(l) { uci.set('detour', l['.name'], 'every', sel.value); }); self.touch(); });
		// the next update: the hourly run (:47) after the list's time has come (lists-update --due)
		let next = null;
		lists.forEach(function(l) {
			const s = stOf[l['.name']];
			if (l.enabled == '0' || !s || !s.ts) return;
			let t = s.ok === false ? s.ts + 3300 : s.ts + (+l.every || 24) * 3600 - 900;
			t = Math.max(t, Date.now() / 1000);
			const d = new Date(t * 1000);
			if (d.getMinutes() > 47) d.setHours(d.getHours() + 1);
			d.setMinutes(47, 0, 0);
			if (next == null || d.getTime() < next) next = d.getTime();
		});
		const upd = E('button', { 'class': 'btn', 'disabled': (!lists.some(function(l) { return l.enabled != '0'; }) || this.dirty || st.busy) ? '' : null,
			'title': this.dirty ? _('Apply the changes first') : null, 'click': ui.createHandlerFn(this, function() {
				return callUpdate(lists.filter(function(l) { return l.enabled != '0'; }).map(function(l) { return l['.name']; }).join(' ')).then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', {}, r.error), 'warning');
					return self.refresh();
				});
			}) }, _('Update now'));
		L.dom.content(this.listsBox, [ E('h3', {}, _('Lists')),
			E('div', { 'class': 'cbi-section-descr' }, _('The chosen lists are merged; subdomains of domains already blocked are left out.')),
			E('div', { 'class': 'detour-ads-lists' }, cards),
			E('h4', {}, _('Own list')),
			E('div', { 'class': 'detour-ads-rows' }, ownRows),
			E('div', { 'class': 'detour-tag-add' }, [ url, E('button', { 'class': 'btn', 'disabled': pol ? null : '', 'click': function(ev) { ev.preventDefault(); add(); } }, '+ ' + _('Add a list')) ]), err,
			memBox,
			E('div', { 'class': 'detour-ads-upd' }, [ E('strong', {}, _('Update')), sel, next ? E('span', { 'class': 'detour-muted' }, _('next: %s').format(when(next / 1000))) : '', upd ])
		]);
	},

	drawAllow: function() {
		const self = this, st = this.st, pol = adsPolicy();
		const field = pol ? pu.tagField({ values: this.allowList(), placeholder: _('add a site, for example example.com'), bad: _('Not a site: %s'), check: siteOf,
			textHelp: _('One per line. A site includes its subdomains: example.com covers www.example.com.'),
			onChange: function(v) { self.setAllow(v); } }) : E('em', { 'class': 'detour-muted' }, _('none yet'));
		const groups = Object.keys(st.autoallow || {});
		// folded by default: a box with its title as the button, the groups as a two-column list
		const autoBody = this.autoOpen ? E('dl', { 'class': 'detour-ads-auto' }, [].concat.apply([], groups.map(function(g) {
			return [ E('dt', {}, AUTO_GROUPS[g] || g), E('dd', {}, st.autoallow[g].join(' · ')) ];
		}))) : '';
		const fold = E('button', { 'type': 'button', 'class': 'detour-ads-fold-head', 'aria-expanded': this.autoOpen ? 'true' : 'false', 'click': function(ev) {
			ev.preventDefault(); self.autoOpen = !self.autoOpen; self.drawAllow();
		} }, [ E('span', { 'class': 'detour-ads-fold-title' }, [ E('strong', {}, _('Needed by Detour itself')), E('span', { 'class': 'detour-muted' }, _('never blocked, made automatically')) ]),
			E('span', { 'class': 'detour-ads-chev', 'aria-hidden': 'true' }, this.autoOpen ? '▴' : '▾') ]);
		L.dom.content(this.allowBox, [ E('h3', {}, _('Allowed sites')),
			E('div', { 'class': 'cbi-section-descr' }, _('A site and all its subdomains are taken out of the block lists. For what broke because of the blocking.')),
			field,
			st.exceptions ? E('div', { 'class': 'detour-muted' }, _('%d exceptions from the lists themselves (@@ rules) are not blocked either.').format(st.exceptions)) : '',
			groups.length ? E('div', { 'class': 'detour-ads-fold' }, [ fold, autoBody ]) : ''
		]);
	},

	drawConflicts: function() {
		const self = this, pol = adsPolicy(), keep = pol ? arr(pol.keep) : [], allow = this.allowList();
		const rows = (this.st.conflicts || []).filter(function(c) { return keep.indexOf(c.domain) < 0 && allow.indexOf(c.domain) < 0; });
		if (!rows.length || !pol) { L.dom.content(this.confBox, ''); this.confBox.hidden = true; return; }
		this.confBox.hidden = false;
		// a page at a time: a big list in a policy can match hundreds of blocked names
		const pages = Math.ceil(rows.length / CONF_PAGE);
		this.confPage = Math.min(this.confPage || 0, pages - 1);
		const from = this.confPage * CONF_PAGE, page = rows.slice(from, from + CONF_PAGE);
		const go = function(d) { return function(ev) { ev.preventDefault(); self.confPage += d; self.drawConflicts(); }; };
		const pager = pages > 1 ? E('div', { 'class': 'detour-ads-pager' }, [
			E('button', { 'class': 'btn', 'disabled': this.confPage > 0 ? null : '', 'click': go(-1) }, '‹ ' + _('Back')),
			E('span', { 'class': 'detour-muted' }, _('%d–%d of %d').format(from + 1, from + page.length, rows.length) + (this.st.conflicts_capped ? '+' : '')),
			E('button', { 'class': 'btn', 'disabled': this.confPage < pages - 1 ? null : '', 'click': go(1) }, _('Next') + ' ›') ]) : '';
		L.dom.content(this.confBox, [ E('h3', {}, _('Matches with policies') + ' · ' + rows.length + (this.st.conflicts_capped ? '+' : '')),
			// what the router does with them (dnsmasq: the block's address=/x/ answers before the policy's nftset gets an
			// address - checked: no A record, nothing in the policy's set)
			E('div', { 'class': 'cbi-section-descr' }, [
				E('p', {}, _('These domains are both in the ad lists and in policies (or the ad lists block a domain above one of a policy).')),
				E('p', {}, _('The blocking wins: the router answers them with no address, so the devices cannot open them, and their policy gets nothing to route - it does not matter which exit it has.')),
				E('p', {}, _('«Allow» takes the domain out of the blocking: it opens again and goes by its policy. «Let it be blocked» leaves it blocked and only removes it from this list.')) ]),
			E('div', { 'class': 'detour-ads-rows' }, page.map(function(c) {
				return E('div', { 'class': 'detour-ads-row' }, [
					E('div', { 'class': 'detour-ads-name' }, [ E('span', {}, c.domain), E('div', { 'class': 'detour-muted' },
						_('in the policy «%s»').format(c.policy_label) + ' · ' + (c.list ? _('list %s').format(c.list) : _('its own sites'))) ]),
					E('button', { 'class': 'btn', 'click': function() { self.setAllow(allow.concat([ c.domain ])); } }, _('Allow')),
					E('button', { 'class': 'btn', 'click': function() { uci.set('detour', pol['.name'], 'keep', keep.concat([ c.domain ])); self.touch(); } }, _('Let it be blocked'))
				]);
			})), pager ]);
	},

	limits: function() {
		return E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Not blocked')), E('ul', { 'class': 'detour-ads-limits' }, [
			E('li', {}, _('ads inside YouTube and Twitch videos, and ads from the same domain as the site itself;')),
			E('li', {}, _('apps and browsers with their own encrypted DNS - the known DoH servers are closed by «DNS interception» in the settings;')),
			E('li', {}, _('devices that go to the internet past the router (mobile network, their own VPN).'))
		]) ]);
	},

	drawFoot: function() {
		const self = this, m = this.memory(adsLists(adsPolicy()));
		L.dom.content(this.foot, [
			E('div', { 'class': 'detour-muted detour-ads-foot-note' }, _('On applying, the router\'s DNS restarts: sites do not open for a few seconds.')),
			E('div', { 'class': 'detour-actions detour-ads-foot-actions' }, [
				E('button', { 'class': 'btn', 'disabled': this.dirty ? null : '', 'click': function() {
					uci.unload('detour');
					return uci.load('detour').then(function() { self.dirty = false; self.drawAll(); });
				} }, _('Reset')),
				E('button', { 'class': 'btn cbi-button-positive', 'disabled': (this.dirty && !m.over) ? null : '', 'click': function() {
					return uci.save().then(function() { return dapply.apply(); });
				} }, _('Save and apply'))
			]) ]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
