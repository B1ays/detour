'use strict';
'require view';
'require detour.menufresh';
'require rpc';
'require ui';
'require poll';
'require dom';
'require detour.pkg as pkg';
'require uci';
'require detour.msg as msg';
'require detour.data as pdata';

// "Connections": what the devices of the home network have open right now - where to, through which policy and exit,
// how much went each way. A connection (or all of a device's) can be closed: the device opens it anew, by the rules as
// they are now. The kernel's own table (conntrack), read by the daemon; the biggest 300 by traffic.
// The tab "Failed": the sites whose connections did not work (detour.failed in the daemon) - no answer, or cut off at
// the start - by the way they went; one click puts a site into a policy.

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callConns = rpc.declare({ object: 'detour', method: 'connections', params: [ 'ip', 'limit' ] });
const callClose = rpc.declare({ object: 'detour', method: 'conn_close', params: [ 'src', 'dst', 'proto', 'sport', 'dport' ] });
const callFailed = rpc.declare({ object: 'detour', method: 'conn_failed', params: [ 'ip' ] });
const callFailedClear = rpc.declare({ object: 'detour', method: 'conn_failed_clear' });

// the policies a site can be put into: those with exits (VPN)
function pols() { return uci.sections('detour', 'policy').filter(function(p) { return msg.policyKind(p) == 'vpn'; }); }
// today: the time; earlier: the date too
function fmtAgo(t) {
	if (!t) return '';
	const d = new Date(t * 1000);
	return d.toDateString() == new Date().toDateString() ? d.toLocaleTimeString() : d.toLocaleString();
}

function css() { return E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') }); }
// the rows drawn at once (more on a click): a table of hundreds of rows takes seconds to lay out on a phone
const STEP = 100;
function more(shown, total, onclick) {
	return shown < total ? E('div', { 'class': 'detour-actions' }, E('button', { 'class': 'btn', 'click': onclick },
		_('Show more (%d of %d shown)').format(shown, total))) : '';
}

function size(b) { return '%1024.1mB'.format(b || 0); }
// an IPv4 address as a number, for sorting (192.168.1.10 after 192.168.1.9)
function ipn(s) { return (s || '').split('.').reduce(function(a, b) { return a * 256 + (+b || 0); }, 0); }

// the columns that sort: a key of a connection (strings compare by locale, numbers as numbers)
const SORT = {
	device: function(x) { return (x.device || '').toLowerCase() + ' ' + String(ipn(x.src)).padStart(10, '0'); },
	// by the name when there is one (the sites from A to Z), then by the address
	dst: function(x) { return (x.name && !x.name_reverse ? '0' + x.name : '1') + ' ' + String(ipn(x.dst)).padStart(10, '0') + ':' + String(x.dport || 0).padStart(5, '0'); },
	via: function(x) { return x.direct ? '1' : x.pol ? '0' + (x.policy || '') + ' ' + (x.exit_label || '') : '2'; },
	traffic: function(x) { return (x.up || 0) + (x.down || 0); }
};

return view.extend({
	load: function() { return pdata.all({ conns: L.resolveDefault(callConns('', 300), {}), cfg: uci.load('detour') }); },

	render: function(data) {
		const self = this;
		this.data = data.conns || {};
		this.dev = '';
		this.paused = false;
		// the biggest first, as the router sends them; a click on a column's title sorts by it, again - the other way
		this.sort = { key: 'traffic', desc: true };
		this.body = E('div');
		this.head = E('div', { 'class': 'detour-actions' });
		// the tabs: what is open now, what failed
		this.tab = 'open';
		this.fdata = null;
		this.choice = {};      // site -> the policy chosen for it (kept across redraws)
		this.fdev = '';        // the device whose failures are shown ('' - all)
		this.shown = STEP; this.fshown = STEP;
		this.ftick = 0;
		this.fbody = E('div', { 'style': 'display:none' });
		const openPart = E('div', {}, [ this.head, this.body ]);
		const tabs = E('div', { 'class': 'detour-period' });
		[ [ 'open', _('Open') ], [ 'failed', _('Failed') ] ].forEach(function(x) {
			tabs.appendChild(E('button', { 'class': 'btn' + (x[0] == 'open' ? ' cbi-button-action detour-on' : ''), 'aria-pressed': String(x[0] == 'open'), 'data-tab': x[0], 'click': function() {
				self.tab = x[0];
				tabs.querySelectorAll('.btn').forEach(function(b) { const on = b.getAttribute('data-tab') == x[0]; b.classList.toggle('cbi-button-action', on); b.classList.toggle('detour-on', on); b.setAttribute('aria-pressed', on); });
				openPart.style.display = x[0] == 'open' ? '' : 'none';
				self.fbody.style.display = x[0] == 'failed' ? '' : 'none';
				// what is known is shown at once, the router is asked after
				if (x[0] == 'open') return self.refresh();
				if (self.fdata) self.drawFailed();
				return self.refreshFailed();
			} }, x[1]));
		});
		// the failed ones: every 15 s (the router reads them as often)
		poll.add(function() {
			// a tab in the background: nothing asked, nothing drawn
			if (document.hidden) return Promise.resolve();
			if (self.tab == 'failed') return (self.ftick++ % 3) ? Promise.resolve() : self.refreshFailed();
			return self.paused ? Promise.resolve() : self.refresh();
		}, 5);
		this.draw();
		return E('div', { 'class': 'cbi-map detour-conns-page' }, [ css(),
			E('h2', {}, _('Connections')),
			E('div', { 'class': 'cbi-map-descr' }, _('What the devices of the home network have open right now: where to, through which policy and exit, and how much went each way. A closed connection is opened anew by the device, by the rules as they are now - useful after changing a policy.')),
			tabs,
			E('div', { 'class': 'cbi-section' }, [ openPart, this.fbody ]) ]);
	},

	refreshFailed: function() {
		const self = this;
		const dev = this.fdev;
		return L.resolveDefault(callFailed(dev), null).then(function(d) {
			if (!d || dev != self.fdev) return;
			// the same as drawn: not drawn anew
			const sig = JSON.stringify(d);
			if (sig == self.fsig) return;
			self.fsig = sig; self.fdata = d; self.drawFailed();
		});
	},

	// a site into a policy: by its name (what the device asked DNS for), else by its address
	addTo: function(btn, x, sec) {
		const self = this;
		const key = (x.name && !x.name_reverse) ? 'domain' : 'dst', val = key == 'domain' ? x.name : x.ip;
		const p = uci.get('detour', sec) || {};
		btn.disabled = true;
		msg.moveTo(uci, sec, key, val);
		return uci.save().then(function() { return uci.apply(); }).then(function() { return uci.load('detour'); }).then(function() {
			ui.addNotification(null, E('p', _('%s is in the policy «%s» now.').format(val, p.label || sec)), 'info');
			return self.refreshFailed();
		}, function(e) { btn.disabled = false; ui.addNotification(null, E('p', String(e)), 'danger'); });
	},

	drawFailed: function() {
		const self = this, d = this.fdata || {}, items = d.items || [];
		// a policy being chosen: the list is not drawn anew under the pointer
		const act = document.activeElement;
		if (act && act.classList.contains('detour-pol') && this.fbody.contains(act)) { this.fsig = null; return; }
		const clear = E('button', { 'class': 'btn', 'click': function(ev) { ev.target.disabled = true; return callFailedClear().then(function() { return self.refreshFailed(); }); } }, _('Clear'));
		// the devices that had failures, this one too while it has none (just cleared)
		const devs = (d.all_devices || []).slice();
		if (this.fdev && !devs.some(function(v) { return v.ip == self.fdev; })) devs.push({ ip: this.fdev });
		devs.sort(function(a, b) { return (a.name || '~').localeCompare(b.name || '~') || ipn(a.ip) - ipn(b.ip); });
		const dsel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Device'), 'change': function() {
			self.fdev = dsel.value; self.fshown = STEP; self.fsig = null;
			dsel.disabled = true;
			return self.refreshFailed().then(function() { dsel.disabled = false; });
		} }, [ E('option', { 'value': '' }, _('All devices')) ].concat(devs.map(function(v) {
			return E('option', { 'value': v.ip, 'selected': v.ip == self.fdev ? '' : null }, v.name ? v.name + ' (' + v.ip + ')' : v.ip);
		})));
		const head = E('div', { 'class': 'detour-actions' }, [ dsel, ' ', clear, ' ', E('span', { 'class': 'detour-muted' },
			d.since ? _('since %s').format(new Date(d.since * 1000).toLocaleString()) : '') ]);
		const descr = E('div', { 'class': 'cbi-value-description' }, _('Sites whose connections did not work. No answer: the server never answered (its address is blocked, or it is down). Cut off: the server took the connection but sent nothing back to the request - typical of blocking by the site\'s name (DPI). The connections that worked are counted too: a site that fails now and then is not blocked. A site that does not open directly can be put into a policy here.'));
		// (conntrack comes with Detour: missing only when removed by hand)
		if (d.available === false) return dom.content(this.fbody, [ E('em', { 'class': 'detour-muted' }, _('Finding the failed connections needs conntrack.')) ]);
		if (d.on === false) return dom.content(this.fbody, [ E('em', { 'class': 'detour-muted' }, _('Off in the settings (conn_failed).')) ]);
		if (!items.length) return dom.content(this.fbody, [ head, descr, E('em', { 'class': 'detour-muted' }, !this.fdata ? _('Loading…') : this.fdev ? _('No failed connections of this device.') : _('No failed connections.')) ]);
		const ps = pols();
		const rows = [ E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Site')), E('th', { 'class': 'th' }, _('How it went')), E('th', { 'class': 'th' }, _('What happened')),
			E('th', { 'class': 'th' }, _('Devices')), E('th', { 'class': 'th' }, _('Last time')), E('th', { 'class': 'th' }, '') ]) ];
		items.slice(0, this.fshown).forEach(function(x) {
			const site = (x.name && !x.name_reverse) ? x.name : x.ip;
			const how = x.pol ? (x.exit_label ? _('%s → %s').format(x.policy, x.exit_label) : x.policy) : _('directly');
			const what = [];
			if (x.no_answer) what.push(E('span', { 'class': 'detour-chip bad', 'title': _('The server never answered the connection: its address is blocked, or the server is down') }, _('no answer ×%d').format(x.no_answer)));
			if (x.cut) what.push(E('span', { 'class': 'detour-chip bad', 'title': _('The server took the connection but sent nothing back to the request: typical of blocking by the site\'s name (DPI)') }, _('cut off ×%d').format(x.cut)));
			what.push(E('span', { 'class': 'detour-muted' }, ' ' + _('worked: %d').format(x.ok || 0)));
			let actCell = '';
			if (ps.length) {
				const sel = E('select', { 'class': 'cbi-input-select detour-pol', 'aria-label': _('Policy for %s').format(site), 'change': function() { self.choice[site] = sel.value; } },
					ps.map(function(p) { return E('option', { 'value': p['.name'], 'selected': self.choice[site] == p['.name'] ? '' : null }, p.label || p['.name']); }));
				actCell = E('span', { 'class': 'detour-failed-act' }, [ sel, E('button', { 'class': 'btn cbi-button-action', 'title': (x.name && !x.name_reverse) ? _('The site and its subdomains go through the policy') : _('The address goes through the policy'),
					'click': function(ev) { return self.addTo(ev.target, x, sel.value); } }, _('Into the policy')) ]);
			}
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'data-title': _('Site') }, [
					x.name ? E('div', x.name_reverse ? { 'class': 'detour-muted', 'title': _('The reverse record of the address: it names the server, not always the site') } : {}, x.name + (x.name_reverse ? ' *' : '')) : '',
					E('code', {}, x.ip), ' ', E('span', { 'class': 'detour-muted' }, (x.ports || []).map(function(p) { return 'TCP ' + p; }).join(', ')) ]),
				E('td', { 'class': 'td', 'data-title': _('How it went') }, how),
				E('td', { 'class': 'td', 'data-title': _('What happened') }, what),
				E('td', { 'class': 'td', 'data-title': _('Devices') }, (x.devices || []).map(function(v) { return E('div', {}, v.name ? v.name + ' (' + v.ip + ')' : v.ip); })),
				E('td', { 'class': 'td', 'data-title': _('Last time') }, fmtAgo(x.last_fail)),
				E('td', { 'class': 'td' }, actCell) ]));
		});
		dom.content(this.fbody, [ head, descr, ps.length ? '' : E('div', { 'class': 'alert-message' }, _('No VPN policy yet: create one on the Routing page to put sites into it.')),
			E('table', { 'class': 'table detour-conns' }, rows),
			more(Math.min(this.fshown, items.length), items.length, function() { self.fshown += STEP; self.drawFailed(); }) ]);
	},

	refresh: function() {
		const self = this;
		return L.resolveDefault(callConns(this.dev, 300), null).then(function(d) { if (d) { self.data = d; self.draw(); } });
	},

	close: function(btn, args) {
		const self = this;
		btn.disabled = true;
		return callClose(args.src, args.dst || '', args.proto || '', args.sport || 0, args.dport || 0).then(function(r) {
			if (!r || r.error) ui.addNotification(null, E('p', (r && r.error) || _('No answer from the router')), 'danger');
			return self.refresh();
		});
	},

	// one connection: the same row across refreshes (the kernel's 5-tuple)
	rowKey: function(x) { return [ x.proto, x.src, x.sport, x.dst, x.dport ].join('|'); },

	// the head (device, pause, close all, how many) is made once and changed in place: an open device list is not
	// closed under the pointer by a refresh
	drawHead: function() {
		const self = this, d = this.data || {}, items = d.items || [];
		if (!this.devSel) {
			this.devSel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Device'), 'change': function() { self.dev = self.devSel.value; self.shown = STEP; self.refresh(); } });
			this.pauseBtn = E('button', { 'class': 'btn', 'click': function() { self.paused = !self.paused; self.drawHead(); } });
			this.closeAllBtn = E('button', { 'class': 'btn cbi-button-negative', 'click': function(ev) {
				if (confirm(_('Close every connection of %s?').format(self.seen[self.dev] || self.dev))) self.close(ev.target, { src: self.dev });
			} }, _('Close all of this device'));
			this.countEl = E('span', { 'class': 'detour-muted' });
			dom.content(this.head, [ this.devSel, ' ', this.pauseBtn, ' ', this.closeAllBtn, ' ', this.countEl ]);
		}
		// the devices seen (this page's filter): the address with its name
		this.seen = this.seen || {};
		items.forEach(function(x) { self.seen[x.src] = x.device || self.seen[x.src] || ''; });
		const ips = Object.keys(this.seen).sort();
		const sig = this.dev + '\n' + ips.map(function(ip) { return ip + '=' + self.seen[ip]; }).join('\n');
		// not while the list is open (it has the focus then)
		if (sig != this.devSig && document.activeElement !== this.devSel) {
			this.devSig = sig;
			dom.content(this.devSel, [ E('option', { 'value': '' }, _('All devices')) ].concat(ips.map(function(ip) {
				return E('option', { 'value': ip, 'selected': ip == self.dev ? '' : null }, self.seen[ip] ? self.seen[ip] + ' (' + ip + ')' : ip);
			})));
		}
		this.pauseBtn.textContent = this.paused ? _('Resume') : _('Pause');
		this.pauseBtn.setAttribute('aria-pressed', this.paused ? 'true' : 'false');
		this.closeAllBtn.style.display = this.dev ? '' : 'none';
		this.countEl.textContent = d.error ? d.error : (d.shown < d.total
			? _('%d of %d connections of the home network: those with the most traffic').format(d.shown || 0, d.total || 0)
			: N_(d.total || 0, '%d connection of the home network', '%d connections of the home network').format(d.total || 0));
	},

	draw: function() {
		const self = this, d = this.data || {}, items = d.items || [];
		this.drawHead();
		// where the names come from: the DNS answers the devices get (tcpdump, all the time or while this page is open), else reverse records
		const nm = d.names || {};
		const hsig = (nm.available === false) + '/' + nm.mode;
		if (hsig != this.howSig) {
			this.howSig = hsig;
			this.howEl = nm.available === false ? pkg.offer('tcpdump', _('The names of the sites need tcpdump: without it only the reverse records of the addresses are shown (marked *).'))
				: E('div', { 'class': 'cbi-value-description' }, nm.mode == 'page'
					? _('The names are what the devices asked DNS for while this page is open; for connections opened before, the reverse record of the address (marked *) - it names the server, not always the site.')
					: _('The names are what the devices asked DNS for (the router reads the answers since it started); an address asked past the router\'s DNS (DoH in a browser) has the reverse record of the address (marked *) - it names the server, not always the site.'));
			this.table = null;
		}
		if (!items.length) {
			this.table = null; this.rows = {};
			return dom.content(this.body, [ this.howEl, E('em', { 'class': 'detour-muted' }, _('No connections.')) ]);
		}
		const s = this.sort, key = SORT[s.key];
		const list = items.slice().sort(function(a, b) {
			const ka = key(a), kb = key(b);
			const r = (typeof ka == 'number') ? ka - kb : String(ka).localeCompare(String(kb));
			return s.desc ? -r : r;
		});
		// the table is made once; a refresh changes the rows in place: the same connection keeps its row (only its
		// traffic, state and way are written again), new ones are made, gone ones removed - not hundreds of rows
		// thrown away and laid out anew every 5 s
		if (!this.table) {
			this.rows = {};
			this.titles = E('tr', { 'class': 'tr table-titles' });
			this.table = E('table', { 'class': 'table detour-conns' }, [ this.titles ]);
			this.moreEl = E('div');
			dom.content(this.body, [ this.howEl, this.table, this.moreEl ]);
			this.sortSig = null;
		}
		const ssig = s.key + '/' + s.desc;
		if (ssig != this.sortSig) {
			this.sortSig = ssig;
			const th = function(k, title) {
				const on = s.key == k;
				return E('th', { 'class': 'th', 'aria-sort': on ? (s.desc ? 'descending' : 'ascending') : 'none' },
					E('button', { 'class': 'detour-sort' + (on ? ' on' : ''), 'click': function() {
						// numbers (traffic) start with the biggest, words from A
						self.sort = on ? { key: k, desc: !s.desc } : { key: k, desc: k == 'traffic' };
						self.draw();
					} }, [ title, E('span', { 'class': 'detour-sort-arrow', 'aria-hidden': 'true' }, on ? (s.desc ? ' ▾' : ' ▴') : '') ]));
			};
			dom.content(this.titles, [ th('device', _('Device')), th('dst', _('Where to')), th('via', _('Policy and exit')),
				th('traffic', _('Sent / received')), E('th', { 'class': 'th' }, '') ]);
		}
		const want = list.slice(0, this.shown), keep = {};
		const trs = want.map(function(x) {
			const k = self.rowKey(x);
			let r = self.rows[k];
			if (!r) {
				r = self.rows[k] = { x: x };
				r.dev = E('div'); r.name = E('div'); r.meta = E('span', { 'class': 'detour-muted' }); r.via = E('td', { 'class': 'td', 'data-title': _('Policy and exit') });
				r.traffic = E('td', { 'class': 'td', 'data-title': _('Sent / received') });
				r.tr = E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'data-title': _('Device') }, [ r.dev, E('div', { 'class': 'detour-muted' }, x.src) ]),
					E('td', { 'class': 'td', 'data-title': _('Where to') }, [ r.name, E('code', {}, x.dst + (x.dport ? ':' + x.dport : '')), ' ', r.meta ]),
					r.via, r.traffic,
					E('td', { 'class': 'td' }, E('button', { 'class': 'btn', 'title': _('Close this connection'), 'aria-label': _('Close this connection'), 'click': function(ev) {
						const y = r.x;
						self.close(ev.target, { src: y.src, dst: y.dst, proto: y.proto, sport: y.sport, dport: y.dport });
					} }, '×')) ]);
			}
			r.x = x;
			keep[k] = true;
			// only what changed is written (a text node set to the same text still costs a layout)
			const set = function(el, t) { if (el.textContent !== t) el.textContent = t; };
			set(r.dev, x.device || '');
			set(r.name, x.name ? x.name + (x.name_reverse ? ' *' : '') : '');
			if (r.rev !== !!x.name_reverse) {
				r.rev = !!x.name_reverse;
				r.name.className = r.rev ? 'detour-muted' : '';
				if (r.rev) r.name.title = _('The reverse record of the address: it names the server, not always the site'); else r.name.removeAttribute('title');
			}
			set(r.meta, x.proto.toUpperCase() + (x.state ? ' · ' + x.state : ''));
			set(r.via, x.direct ? _('directly') : x.pol ? (x.exit_label ? _('%s → %s').format(x.policy, x.exit_label) : x.policy) : _('not classified'));
			set(r.traffic, (x.up || x.down) ? '↑ ' + size(x.up) + '  ↓ ' + size(x.down) : '—');
			return r.tr;
		});
		Object.keys(this.rows).forEach(function(k) {
			if (keep[k]) return;
			const tr = self.rows[k].tr;
			if (tr.parentNode) tr.parentNode.removeChild(tr);
			delete self.rows[k];
		});
		// the order: rows moved only where it changed
		let at = this.titles;
		trs.forEach(function(tr) {
			if (at.nextSibling !== tr) at.parentNode.insertBefore(tr, at.nextSibling);
			at = tr;
		});
		dom.content(this.moreEl, more(Math.min(this.shown, list.length), list.length, function() { self.shown += STEP; self.draw(); }));
	},

	handleSave: null, handleSaveApply: null, handleReset: null
});
