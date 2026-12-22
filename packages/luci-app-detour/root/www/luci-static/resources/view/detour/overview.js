'use strict';
'require view';
'require detour.menufresh';
'require detour.data as pdata';
'require rpc';
'require ui';
'require poll';
'require dom';
'require uci';
'require detour.msg as msg';
'require detour.chart as chart';
'require detour.trafficui as trafficui';
'require detour.wizard as wizard';
'require detour.probeui as probeui';
'require detour.apply as dapply';

// Text from the router (names of exits and servers come from subscriptions and links) never becomes HTML:
// LuCI's E() puts a string child in with innerHTML, here it always goes in as a text node.
const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callStatus = rpc.declare({ object: 'detour', method: 'status' });
const callRates = rpc.declare({ object: 'detour', method: 'rates' });
const callRatesHist = rpc.declare({ object: 'detour', method: 'rates_history' });
const callCheck = rpc.declare({ object: 'detour', method: 'syscheck' });
const callAdsBrief = rpc.declare({ object: 'detour', method: 'ads_brief' });

// the country a name says: a flag (two regional indicator letters) or a two-letter code at its start ("DE-1")
function nameCountry(s) {
	const cps = Array.from(s || '').map(function(c) { return c.codePointAt(0); });
	for (let i = 0; i + 1 < cps.length; i++)
		if (cps[i] >= 0x1F1E6 && cps[i] <= 0x1F1FF && cps[i + 1] >= 0x1F1E6 && cps[i + 1] <= 0x1F1FF)
			return String.fromCharCode(65 + cps[i] - 0x1F1E6, 65 + cps[i + 1] - 0x1F1E6);
	const m = /^\s*\[?([A-Z]{2})(?![A-Za-z])/.exec(s || '');
	return m ? m[1] : null;
}

const RATE_EVERY = 5;          // s between two readings of the counters (as the daemon keeps them)
const RATE_POINTS = 120;       // 120 x 5 s = 10 min

// bytes in LuCI's own units (as on the Traffic page)
function bytes(b) { return '%1024.2mB'.format(b || 0); }

// a total under a chart, and a value in its head
function chartStat(label, value) { return E('div', { 'class': 'detour-chart-stat' }, [ E('div', { 'class': 'detour-chart-label' }, label), E('div', { 'class': 'detour-chart-value' }, value) ]); }
function chartPill(cls, arrow, label, value) {
	return E('span', {}, [ E('span', { 'class': 'detour-c-' + cls }, arrow + ' '), label + ' ', E('strong', {}, value) ]);
}

// a country code -> its flag (regional indicator letters); nothing for anything else
function flag(cc) {
	if (!/^[A-Z]{2}$/.test(cc || '') || cc == 'XX' || cc == 'T1') return '';
	return String.fromCodePoint(0x1F1E6 + cc.charCodeAt(0) - 65, 0x1F1E6 + cc.charCodeAt(1) - 65) + ' ';
}
function mbit(bps) { return bps >= 1e6 ? (bps / 1e6).toFixed(bps >= 1e8 ? 0 : 1) + ' ' + _('Mbit/s') : Math.round(bps / 1e3) + ' ' + _('kbit/s'); }

function badge(ok, yes, no) {
	return E('span', { 'class': 'detour-badge ' + (ok ? 'ok' : 'bad') }, ok ? yes : no);
}

// a table cell with its column title: narrow layouts (Argon < 1153 px) hide the title row and show this
function td(title, content) {
	return E('td', { 'class': 'td', 'data-title': title }, content);
}

function css() {
	return E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') });
}

function fmtTime(ts) {
	if (!ts) return '-';
	return new Date(ts * 1000).toLocaleString();
}

return view.extend({
	load: function() {
		const self = this;
		// the last 10 minutes of the counters the daemon keeps: the speed chart starts with them, not empty
		return pdata.all({ status: callStatus().catch(function() { return null; }), cfg: L.resolveDefault(uci.load('detour'), null),
			rhist: L.resolveDefault(callRatesHist(), null) }).then(function(r) { self.rhist = r.rhist; self.admin = r.cfg != null; return r.status; });
	},

	// names people gave to exits and policies (internal names otherwise)
	labels: function() {
		const out = {};
		[ 'exit', 'policy' ].forEach(function(t) { uci.sections('detour', t).forEach(function(s) { out[s['.name']] = s.label || s['.name']; }); });
		return out;
	},
	lab: function(n) { return (this.labels()[n]) || n; },

	// "VPN is on": main.enabled. Off = Detour takes everything down and all traffic goes directly - not blocked
	vpnSwitch: function(on) {
		const box = E('input', { 'type': 'checkbox', 'checked': on ? '' : null });
		box.addEventListener('change', function() {
			if (!box.checked) {
				const t = _('Switch the VPN off?\n\nAll traffic will go directly through your provider - also the sites, devices and lists of your policies. Nothing is blocked while it is off: the kill-switch is off too.');
				if (!confirm(t)) { box.checked = true; return; }
			}
			uci.set('detour', 'main', 'enabled', box.checked ? '1' : '0');
			return uci.save().then(function() { return dapply.apply(); });
		});
		return E('div', { 'class': 'detour-vpn-switch' }, [
			E('label', { 'class': 'detour-switch' }, [ box, E('span', { 'class': 'detour-switch-slider' }), E('strong', {}, on ? _('VPN is on') : _('VPN is off')) ]),
			E('div', { 'class': 'detour-muted' }, on ? _('Traffic goes by your policies: through the exits, blocked when they are down.') : _('Everything goes directly through your provider: no policy, no exit, no blocking.'))
		]);
	},

	// the outside address: directly and through the exit each policy uses now
	// the outside addresses are hidden until the eye is clicked (a screenshot for support shows no address);
	// an exit whose name says a country (a flag, "DE-1") and that comes out elsewhere is pointed out
	renderIp: function(st) {
		const self = this;
		const x = st.extip || {};
		const shown = localStorage.getItem('detour-ip-shown') == '1';
		const one = function(r, want) {
			if (!r) return E('em', {}, _('checking…'));
			if (r.error || !r.ip) return E('span', { 'class': 'detour-muted' }, _('no answer'));
			const odd = want && r.loc && /^[A-Z]{2}$/.test(r.loc) && want != r.loc;
			return E('span', { 'title': r.colo ? _('Cloudflare point: %s').format(r.colo) : null }, [ flag(r.loc), E('strong', { 'class': 'detour-secret' }, r.ip), r.loc ? ' (' + r.loc + ')' : '',
				odd ? E('span', { 'class': 'detour-warn-text' }, ' ⚠ ' + _('the name says %s, it comes out in %s').format(want, r.loc)) : '' ]);
		};
		const eye = E('button', { 'class': 'btn detour-eye', 'aria-pressed': shown ? 'true' : 'false', 'title': shown ? _('Hide the addresses') : _('Show the addresses'),
			'aria-label': shown ? _('Hide the addresses') : _('Show the addresses'), 'click': function() {
				localStorage.setItem('detour-ip-shown', shown ? '0' : '1');
				const ip = document.getElementById('detour-ip');
				if (ip) ip.replaceWith(self.renderIp(self.lastSt || st));
			} }, shown ? '🙈' : '👁');
		this.lastSt = st;
		const rows = [ E('div', {}, [ _('Directly:') + ' ', one(x.direct), ' ', eye ]) ];
		const seen = {};
		(st.policies || []).forEach(function(p) {
			if (!p.enabled || p.block || !p.active || seen[p.active]) return;
			seen[p.active] = true;
			rows.push(E('div', {}, [ _('Through «%s»:').format(self.lab(p.active)) + ' ', one((x.exits || {})[p.active], nameCountry(self.lab(p.active))) ]));
		});
		return E('div', { 'id': 'detour-ip', 'class': 'detour-ip' + (shown ? ' shown' : '') }, rows);
	},

	// "System check": what the daemon found (syscheck), the lines that are not fine first, each with what to do
	checkText: function(c) {
		const a = c.args || {}, j = function(l) { return (l || []).join(', '); };
		switch (c.id) {
		case 'rules': return c.level == 'ok' ? _('Detour\'s rules are loaded') : _('Detour\'s rules are not loaded in the kernel: the policies do not work. Restart Detour; the system log says why.');
		case 'lan': return c.level == 'ok' ? _('The home networks exist') : _('The home network %s named in the settings does not exist: its devices go by no policy.').format(j(a.missing));
		case 'br_netfilter': return c.level == 'ok' ? _('br_netfilter is off') : _('br_netfilter is on (bridge-nf-call-iptables): traffic between the devices of one bridge passes the router\'s rules. Usually left by Docker; switch it off: sysctl net.bridge.bridge-nf-call-iptables=0.');
		case 'exit_zone':
			if (c.level == 'ok') return _('The exits are in firewall zones with NAT');
			return [ (a.nozone || []).length ? _('Exits in no firewall zone (the firewall drops their traffic): %s.').format(j(a.nozone)) : '',
				(a.nonat || []).length ? _('Exits in a firewall zone without NAT (masquerading; their traffic gets no answer): %s.').format(j(a.nonat)) : '',
				(a.nofwd || []).length ? _('The home network may not forward to the zone of these exits: %s.').format(j(a.nofwd)) : '' ].filter(function(x) { return x; }).join(' ');
		case 'dns_extra': return c.level == 'ok' ? _('dnsmasq asks only Detour\'s DNS servers') : _('dnsmasq also has DNS servers of its own (%s): part of the queries go to them past Detour\'s DNS. Usually another package added them (https-dns-proxy, Stubby): remove them in Network → DHCP and DNS.').format(j(a.servers));
		case 'others': return c.level == 'ok' ? _('No other proxy or DNS service is running') : _('Also running: %s. Two programs that take over traffic or DNS get in each other\'s way: switch one off.').format(j(a.names));
		case 'clock': return c.level == 'ok' ? _('The clock is right') : _('The router\'s clock is wrong (%s): the checks of the exits fail on TLS. Check the time synchronisation (NTP).').format(new Date((a.now || 0) * 1000).toLocaleString());
		case 'ipv6': return c.level == 'ok' ? _('IPv6 does not go past the tunnels') : _('The provider gives IPv6, which is not tunnelled: sites with IPv6 addresses are reached directly. Switch on «refuse all IPv6 of the network» in a policy if that matters.');
		case 'dns_plain': return c.level == 'ok' ? _('The router\'s DNS works as set') : (a.tunnel
			? _('The encrypted DNS servers do not answer: meanwhile the router looks up the names of the VPN servers (and all names while the exits are down) at the provider\'s DNS.')
			: _('The encrypted DNS servers do not answer: the router asks the provider\'s DNS meanwhile.'));
		case 'lists': return c.level == 'ok' ? _('The lists are up to date') : _('Lists that failed to update (the previous data stay): %s.').format(j(a.names));
		case 'dns_redirected': return c.level == 'ok' ? _('No device asked other DNS servers') : _('Devices asked other DNS servers %d times: the router answered instead, so the site policies see those queries.').format(a.packets || 0);
		}
		return c.id;
	},
	renderChecks: function(r) {
		const self = this;
		const all = (r && r.checks) || [];
		const rank = { bad: 0, warn: 1, info: 2, ok: 3 };
		const bad = all.filter(function(c) { return c.level == 'bad' || c.level == 'warn'; });
		const list = all.slice().sort(function(a, b) { return rank[a.level] - rank[b.level]; });
		const icon = { bad: '✕', warn: '⚠', info: 'i', ok: '✓' };
		const items = list.filter(function(c) { return c.level != 'ok'; }).map(function(c) {
			return E('div', { 'class': 'detour-check-line ' + c.level }, [ E('span', { 'class': 'detour-check-icon', 'aria-hidden': 'true' }, icon[c.level]), E('span', {}, self.checkText(c)) ]);
		});
		const oks = list.filter(function(c) { return c.level == 'ok'; });
		// how many checks are fine of how many (a note - "info" - is not a problem)
		const more = oks.length ? E('details', { 'class': 'detour-details' }, [ E('summary', {}, _('Fine: %d/%d').format(all.length - bad.length, all.length)),
			E('div', {}, oks.map(function(c) { return E('div', { 'class': 'detour-check-line ok' }, [ E('span', { 'class': 'detour-check-icon', 'aria-hidden': 'true' }, '✓'), E('span', {}, self.checkText(c)) ]); })) ]) : '';
		return E('div', { 'id': 'detour-checks' }, [
			E('h3', {}, bad.length ? _('System check · %d to look at').format(bad.length) : _('System check')),
			r ? (items.length ? E('div', {}, items) : E('div', { 'class': 'detour-muted' }, _('Nothing to look at.'))) : E('em', {}, _('Checking…')),
			more,
			// what Detour and its programs take (Settings → System)
			E('div', { 'class': 'detour-check-more' }, E('a', { 'href': L.url('admin/services/detour/settings/system') }, _('System statistics: memory, flash, processes →'))) ]);
	},

	// the speed of the last 5 minutes of one source (all the traffic, or an exit): download and upload as two
	// smooth curves (detour.chart), the speed now in the head, the totals of its counters and the window average below
	rateBox: function() {
		const self = this;
		this.hist = [];       // [ { t (router uptime, ms), at (browser clock), wan: [rx, tx], exits: { name: [rx, tx] } } ] - bits per second
		this.last = null;     // the last answer: the counters (bytes) for the totals
		this.src = '';        // '' all the traffic (the provider's line), '@direct' what goes past the exits, else an exit's name
		this.srcSel = E('select', { 'class': 'cbi-input-select', 'change': function() { self.src = self.srcSel.value; self.drawRates(); } },
			[ E('option', { 'value': '' }, _('All the traffic')), E('option', { 'value': '@direct' }, _('Directly')) ]);
		this.rateNow = E('div', { 'class': 'detour-chart-now' });
		this.rateSub = E('div', { 'class': 'detour-chart-sub' }, _('the last 10 minutes, every %d s').format(RATE_EVERY));
		this.rateFoot = E('div', { 'class': 'detour-chart-foot' });
		this.chart = chart.create(function() { self.drawRates(); });
		this.seedRates(this.rhist);
		return E('div', { 'class': 'detour-chart-card' }, [
			E('div', { 'class': 'detour-chart-head' }, [
				E('div', {}, [ E('div', { 'class': 'detour-chart-title' }, _('Speed')), this.rateSub ]),
				this.rateNow ]),
			E('div', { 'class': 'detour-chart-bar' }, this.srcSel),
			this.chart.el, this.rateFoot ]);
	},

	// a reading of the counters -> a point of the chart (bits per second since the reading before); at: the clock
	// of the browser (the router's t is its uptime)
	addRate: function(r, at) {
		if (this.last && r.t > this.last.t) {
			const last = this.last, dt = (r.t - last.t) / 1000;
			const d = function(a, b) { return (a && b && a[0] >= b[0] && a[1] >= b[1]) ? [ (a[0] - b[0]) * 8 / dt, (a[1] - b[1]) * 8 / dt ] : null; };
			const p = { t: r.t, at: at, wan: r.wan && last.wan ? d([ r.wan.rx, r.wan.tx ], [ last.wan.rx, last.wan.tx ]) : null, exits: {} };
			for (const n in r.exits) { const v = d(r.exits[n], (last.exits || {})[n]); if (v) p.exits[n] = v; }
			// directly: the provider's line less what the exits carry (an exit riding through another is in that one's
			// already); the tunnels' own overhead stays in it, so it is a little high
			if (p.wan) {
				const x = [ 0, 0 ];
				for (const n in p.exits) if (!uci.get('detour', n + '_eng', 'via')) { x[0] += p.exits[n][0]; x[1] += p.exits[n][1]; }
				p.direct = [ Math.max(0, p.wan[0] - x[0]), Math.max(0, p.wan[1] - x[1]) ];
			}
			this.hist.push(p);
			if (this.hist.length > RATE_POINTS) { this.hist.shift(); if (this.chart.hover != null) this.chart.hover = Math.max(0, this.chart.hover - 1); }
		}
		this.last = r;
	},

	// the history the daemon kept: its times from the newest reading back, by the router's uptime
	seedRates: function(h) {
		const s = (h && h.samples) || [];
		if (!s.length) return;
		const newest = s[s.length - 1].t, now = Date.now();
		s.forEach(function(r) { if (r && r.t) this.addRate(r, now - (newest - r.t)); }, this);
	},

	pollRates: function() {
		const self = this;
		return callRates().then(function(r) {
			if (!r || !r.t) return;
			self.addRate(r, Date.now());
			self.drawRates();
		});
	},

	// the exits seen in the counters, in the select (kept as they come and go)
	rateSources: function() {
		const sel = this.srcSel, have = {};
		Array.prototype.forEach.call(sel.options, function(o) { have[o.value] = o; });
		const names = Object.keys((this.last && this.last.exits) || {}).sort();
		names.forEach(function(n) { if (!have[n]) sel.appendChild(E('option', { 'value': n }, _('Exit «%s»').format(this.lab(n)))); }, this);
		Array.prototype.slice.call(sel.options).forEach(function(o) { if (o.value && o.value != '@direct' && names.indexOf(o.value) < 0) o.remove(); });
		this.src = sel.value;
	},

	drawRates: function() {
		// hidden (the statistics are shown): the readings go on, the picture waits
		if (!this.chart.el.offsetParent) return;
		const self = this, h = this.hist, src = this.src;
		this.rateSources();
		const direct = src == '@direct';
		const vals = h.map(function(p) { return direct ? (p.direct || null) : src ? (p.exits[src] || null) : p.wan; });
		// the totals: the counters of the source, since its interface came up (none for directly: the line and the
		// tunnels came up at different times - the Traffic tab counts it)
		const cnt = this.last && !direct ? (src ? (this.last.exits || {})[src] : (this.last.wan ? [ this.last.wan.rx, this.last.wan.tx ] : null)) : null;
		const seen = vals.filter(function(v) { return v; });
		const avg = function(k) { return seen.reduce(function(a, v) { return a + v[k]; }, 0) / seen.length; };
		dom.content(this.rateFoot, [
			chartStat(_('Received'), cnt ? bytes(cnt[0]) : '—'),
			chartStat(_('Sent'), cnt ? bytes(cnt[1]) : '—'),
			chartStat(_('Average speed'), seen.length ? '↓ ' + mbit(avg(0)) + '  ↑ ' + mbit(avg(1)) : '—') ]);
		const hv = this.chart.hover;
		const show = hv != null ? vals[hv] : vals[vals.length - 1];
		dom.content(this.rateNow, [ chartPill('mute', '↓', _('Downloading'), show ? mbit(show[0]) : '—'), chartPill('acc', '↑', _('Uploading'), show ? mbit(show[1]) : '—') ]);
		let max = 0;
		seen.forEach(function(v) { max = Math.max(max, v[0], v[1]); });
		if (h.length > 1) this.rateSub.textContent = _('the last 10 minutes, every %d s').format(RATE_EVERY) + ' · ' + _('peak %s').format(mbit(max));
		chart.draw(this.chart, {
			n: h.length, slots: RATE_POINTS, minTop: 1e5, fmt: mbit,
			series: [ { cls: 'mute', vals: vals.map(function(v) { return v ? v[0] : null; }) }, { cls: 'acc', vals: vals.map(function(v) { return v ? v[1] : null; }) } ],
			tip: function(i) {
				const v = vals[i];
				return [ E('div', { 'class': 'detour-muted' }, new Date(h[i].at).toLocaleTimeString()),
					E('div', {}, [ E('span', { 'class': 'detour-c-mute' }, '↓ '), v ? mbit(v[0]) : '—' ]),
					E('div', {}, [ E('span', { 'class': 'detour-c-acc' }, '↑ '), v ? mbit(v[1]) : '—' ]) ];
			}
		});
	},

	renderExits: function(st) {
		const self = this;
		const rows = [ E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Exit')),
			E('th', { 'class': 'th' }, _('Device')),
			E('th', { 'class': 'th' }, _('State')),
			E('th', { 'class': 'th' }, _('Last good probe')),
			E('th', { 'class': 'th' }, _('Blocked leaks'))
		]) ];
		// the active first: those a policy's traffic goes through now, then the others started, then those no policy
		// uses, the switched off last; within each, the order of the configuration (a stable sort)
		const now = {};
		(st.policies || []).forEach(function(p) {
			if (!p.enabled || p.block) return;
			(p.spread && p.spread.length ? p.spread : [ p.active ]).forEach(function(n) { if (n) now[n] = true; });
		});
		const rank = function(x) { return !x.enabled ? 3 : x.idle ? 2 : now[x.name] ? 0 : 1; };
		const list = (st.exits || []).map(function(x, i) { return [ rank(x), i, x ]; })
			.sort(function(a, b) { return a[0] - b[0] || a[1] - b[1]; }).map(function(r) { return r[2]; });
		list.forEach(function(x) {
			rows.push(E('tr', { 'class': 'tr' }, [
				td(_('Exit'), self.lab(x.name)),
				td(_('Device'), x.colo ? [ x.device, ' ', E('small', { 'title': _('Cloudflare point the WARP tunnel lands on') }, '(' + x.colo + ')') ] : x.device),
				td(_('State'), !x.enabled ? _('switched off') : x.via_off ? _('stopped: «%s» is switched off').format(self.lab(x.via_off)) : x.idle ? _('not in use') : (x.checking && !x.healthy) ? E('span', { 'class': 'detour-badge off', 'title': _('Started, the first checks are running') }, _('checking…')) : badge(x.healthy, _('working'), x.up ? _('not responding') : _('down'))),
				td(_('Last good probe'), x.probe ? fmtTime(x.last_ok) : _('device state only')),
				td(_('Blocked leaks'), String(x.drops || 0))
			]));
		});
		return E('table', { 'class': 'table', 'id': 'detour-exits' }, rows);
	},

	// what needs attention, under the switch: configuration errors and an open way to log in
	renderAlerts: function(st) {
		const items = [];
		if (st.auth && st.auth.twofa && st.auth.http_login_open)
			items.push(E('div', { 'class': 'alert-message warning' }, _('Two-factor login') + ': ' + _('password-only login over /ubus is open')));
		if (st.auth && st.auth.ssh_lan_password_only && !st.auth.root_keys)
			items.push(E('div', { 'class': 'alert-message warning' }, _('SSH') + ': ' + _('no SSH key for root: SSH from outside is impossible until you add one (System → Administration → SSH-Keys)')));
		// dnsmasq refused Detour's files at its last restart (set aside): the DNS settings and domain policies are not in force
		if (st.dns_refused && st.dns_refused.length)
			items.push(E('div', { 'class': 'alert-message warning' }, _('dnsmasq refused Detour\'s DNS files (%s): the DNS settings and the domain policies are not in force. The system log says why.').format(st.dns_refused.join(', '))));
		// what is in force when the rules did not load (fw.state): closed by fail-closed, open, the saved or the previous rules
		const fws = st.fw && st.fw.state;
		if (fws == 'closed')
			items.push(E('div', { 'class': 'alert-message danger' }, [ E('strong', {}, _('The devices have no internet.')), ' ',
				_('Detour\'s rules did not load, and the protection against faults closed the way out (Settings → If the rules do not load). The router itself is reachable: fix the configuration (the errors are below) or switch Detour off.') ]));
		else if (fws == 'open')
			items.push(E('div', { 'class': 'alert-message danger' }, [ E('strong', {}, _('Detour\'s rules are not in force.')), ' ',
				_('The devices go to the internet directly, without the VPN. With the protection against faults on (Settings → If the rules do not load) they would have no internet instead.') ]));
		else if (fws == 'fallback')
			items.push(E('div', { 'class': 'alert-message warning' }, _('The last working rules are in force: the configuration did not load. Fix it (the errors are below).')));
		else if (fws == 'kept')
			items.push(E('div', { 'class': 'alert-message warning' }, _('The previous rules are in force: the new configuration was refused (the errors are below).')));
		const labels = this.labels();
		(st.errors || []).forEach(function(e) {
			items.push(E('div', { 'class': 'alert-message warning' }, _('Configuration') + ': ' + msg.configError(e, labels)));
		});
		return E('div', { 'id': 'detour-alerts', 'class': 'detour-lines' }, items);
	},

	// the chart in two modes: the speed now (the last 5 minutes) or the traffic statistics of a period
	chartBox: function(st) {
		const self = this;
		this.mode = 'speed';
		this.period = 'day';
		this.stats = trafficui.statsChart();
		const rate = this.rateBox();
		const statsPart = E('div', { 'style': 'display:none' }, [ trafficui.periodTabs(this.period, function(p) { return self.loadTraffic(p); }), this.stats.el, this.stats.notes ]);
		// the checks of the exits: the delay of each one's checks and its failures (detour.probeui)
		const names = uci.sections('detour', 'exit').filter(function(e) { return e.enabled != '0'; }).map(function(e) { return e['.name']; });
		// opened on the exit that carries traffic: the one in use by the first policy that has one (the order of the
		// policies), else the first that is started, else the first of the list
		const used = ((st && st.policies) || []).map(function(p) { return p.active; }).filter(function(n) { return n && names.indexOf(n) >= 0; })[0]
			|| ((st && st.exits) || []).filter(function(e) { return !e.idle && names.indexOf(e.name) >= 0; }).map(function(e) { return e.name; })[0];
		const probeBox = names.length ? probeui.render(names, used) : null;
		const probes = E('div', { 'class': 'detour-chart-card', 'style': 'display:none' }, [
			E('div', { 'class': 'detour-chart-head' }, [ E('div', {}, [ E('div', { 'class': 'detour-chart-title' }, _('Checks of the exits')),
				E('div', { 'class': 'detour-chart-sub' }, _('The delay of the checks that got through; red: checks that failed.')) ]) ]),
			probeBox || E('em', {}, _('No exits yet.')) ]);
		const modes = E('div', { 'class': 'detour-period' });
		const show = function(m) {
			self.mode = m;
			modes.querySelectorAll('.btn').forEach(function(b) { const on = b.getAttribute('data-mode') == m; b.classList.toggle('cbi-button-action', on); b.classList.toggle('detour-on', on); b.setAttribute('aria-pressed', on); });
			rate.style.display = m == 'speed' ? '' : 'none';
			statsPart.style.display = m == 'stats' ? '' : 'none';
			probes.style.display = m == 'probes' ? '' : 'none';
			// "By exit" belongs to the statistics: shown with them only
			if (self.exitsCard) self.exitsCard.style.display = m == 'stats' ? '' : 'none';
			if (m == 'speed') self.drawRates(); else if (m == 'stats') self.stats.draw(); else if (probeBox) probeBox.redraw();
		};
		[ [ 'speed', _('Speed') ], [ 'stats', _('Traffic') ], [ 'probes', _('Exits') ] ].forEach(function(x) {
			modes.appendChild(E('button', { 'class': 'btn' + (x[0] == 'speed' ? ' cbi-button-action detour-on' : ''), 'aria-pressed': String(x[0] == 'speed'), 'data-mode': x[0], 'click': function() { show(x[0]); } }, x[1]));
		});
		this.exitsTraffic = E('div', {}, E('em', {}, _('Loading…')));
		this.exitsSub = E('div', { 'class': 'cbi-section-descr' });
		return [ modes, rate, statsPart, probes ];
	},

	// the statistics of a period: the chart and "By exit"
	loadTraffic: function(period) {
		const self = this;
		if (period) this.period = period;
		const p = this.period;
		return trafficui.fetch(p).then(function(r) {
			if (p != self.period) return;   // a period no longer chosen (a poll that started before a click)
			self.stats.set(r, self.period);
			self.exitsSub.textContent = trafficui.periodLabel(self.period);
			dom.content(self.exitsTraffic, trafficui.exits(r));
		});
	},

	renderEvents: function(st) {
		const evl = this.labels();
		const ev = (st.events || []).slice().reverse().map(function(l) {
			const i = l.indexOf(' ');
			return fmtTime(+l.substr(0, i)) + '  ' + msg.event(l.substr(i + 1), evl);
		});
		return E('pre', { 'id': 'detour-events', 'class': 'detour-log' }, ev.length ? ev.join('\n') : _('No events yet.'));
	},

	// ad blocking in one line: today's blocked share, a link to the "Ads" page; only while it is on
	renderAds: function(r) {
		const box = this.adsBox;
		if (!box) return;
		if (!r || !r.policy || !r.on) { box.style.display = 'none'; return; }
		let text, cls = '';
		if (r.paused_until > Date.now() / 1000) {
			text = _('paused until %s, not blocked').format(new Date(r.paused_until * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
			cls = 'detour-warn-text';
		}
		else if (r.counting && r.q > 0)
			text = _('blocked today: %d of %d requests (%d%%)').format(r.b, r.q, Math.round(r.b * 100 / r.q));
		else if (r.counting) text = _('nothing blocked yet today');
		else text = _('being blocked');
		dom.content(box, [ _('Ads') + ': ', E('span', { 'class': cls }, text), ' ',
			E('a', { 'href': L.url('admin/services/detour/ads') }, _('More →')) ]);
		box.style.display = '';
	},

	render: function(st) {
		const self = this;
		const on = uci.get('detour', 'main', 'enabled') != '0';
		// switched off: only the switch (the daemon may still be idling until procd stops it)
		if (!st || !on)
			return E('div', {}, [ css(), E('h2', {}, _('Detour')),
				E('div', { 'class': 'cbi-section' }, [ E('div', { 'class': 'detour-node' }, [ E('div', { 'class': 'detour-result' }, this.vpnSwitch(on)) ]) ]),
				on ? E('div', { 'class': 'alert-message warning' }, _('The Detour service is not running.')) : '' ]);
		// the setup wizard: by itself while nothing is set up, or asked for (#wizard); the overview is not drawn meanwhile
		if (this.admin && (location.hash == '#wizard' || wizard.wanted()))
			return E('div', {}, [ css(), E('h2', {}, _('Detour')), wizard.render({ status: st, onClose: function() {
				history.replaceState(null, '', location.pathname + location.search);
				location.reload();
			} }) ]);
		// the wizard's button: at the end of the switch's row, across from the VPN state; on a narrow screen at the bottom
		// of the card (the same button twice, CSS shows one)
		const wzOpen = function() { location.hash = 'wizard'; location.reload(); };
		const wzButton = this.admin ? E('button', { 'class': 'btn detour-wz-open', 'click': wzOpen }, _('Setup wizard')) : '';
		const wzButtonLow = this.admin ? E('div', { 'class': 'detour-wz-open-low' }, E('button', { 'class': 'btn', 'click': wzOpen }, _('Setup wizard'))) : '';
		const body = E('div', {}, [
			css(),
			E('h2', {}, _('Detour')),
			E('div', { 'class': 'cbi-section' }, [ E('div', { 'class': 'detour-node' }, [ E('div', { 'class': 'detour-result detour-lines' }, [ E('div', { 'class': 'detour-vpn-row' }, [ this.vpnSwitch(on), wzButton ]), this.renderIp(st), this.adsBox = E('div', { 'style': 'display:none' }), this.renderAlerts(st), wzButtonLow ]) ]) ]),
			E('div', { 'class': 'cbi-section' }, this.chartBox(st)),
			this.exitsCard = E('div', { 'class': 'cbi-section', 'style': 'display:none' }, [ E('h3', {}, _('By exit')), this.exitsSub, this.exitsTraffic ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Exits')), this.renderExits(st) ]),
			this.checksBox = E('div', { 'class': 'cbi-section' }, this.renderChecks(null)),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Events')), this.renderEvents(st) ])
		]);
		const checks = function() { return L.resolveDefault(callCheck(), null).then(function(r) { if (r) dom.content(self.checksBox, self.renderChecks(r)); }); };
		checks();
		poll.add(checks, 60);
		const ads = function() { return L.resolveDefault(callAdsBrief(), null).then(function(r) { self.renderAds(r); }); };
		ads();
		poll.add(ads, 60);
		this.loadTraffic();
		poll.add(function() { return self.loadTraffic(); }, 60);
		poll.add(function() {
			return callStatus().then(function(s) {
				if (!s) return;
				dom.content(document.getElementById('detour-exits').parentNode, [ E('h3', {}, _('Exits')), self.renderExits(s) ]);
				const al = document.getElementById('detour-alerts');
				if (al) al.replaceWith(self.renderAlerts(s));
				document.getElementById('detour-events').textContent = self.renderEvents(s).textContent;
				const ip = document.getElementById('detour-ip');
				if (ip) ip.replaceWith(self.renderIp(s));
			});
		}, 5);
		this.pollRates();
		poll.add(function() { return self.pollRates(); }, RATE_EVERY);
		return body;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
