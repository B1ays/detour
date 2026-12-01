'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';
'require detour.pkg as pkg';

// "Connections": what the devices of the home network have open right now - where to, through which policy and exit,
// how much went each way. A connection (or all of a device's) can be closed: the device opens it anew, by the rules as
// they are now. The kernel's own table (conntrack), read by the daemon; the biggest 300 by traffic.

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callConns = rpc.declare({ object: 'detour', method: 'connections', params: [ 'ip', 'limit' ] });
const callClose = rpc.declare({ object: 'detour', method: 'conn_close', params: [ 'src', 'dst', 'proto', 'sport', 'dport' ] });

function css() { return E('link', { 'rel': 'stylesheet', 'href': L.resource('detour/detour.css') + '?v=' + encodeURIComponent(L.env.resource_version || '') }); }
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
	load: function() { return L.resolveDefault(callConns('', 300), {}); },

	render: function(data) {
		const self = this;
		this.data = data || {};
		this.dev = '';
		this.paused = false;
		// the biggest first, as the router sends them; a click on a column's title sorts by it, again - the other way
		this.sort = { key: 'traffic', desc: true };
		this.body = E('div');
		this.head = E('div', { 'class': 'detour-actions' });
		poll.add(function() { return self.paused ? Promise.resolve() : self.refresh(); }, 5);
		this.draw();
		return E('div', { 'class': 'cbi-map' }, [ css(),
			E('h2', {}, _('Connections')),
			E('div', { 'class': 'cbi-map-descr' }, _('What the devices of the home network have open right now: where to, through which policy and exit, and how much went each way. A closed connection is opened anew by the device, by the rules as they are now - useful after changing a policy.')),
			E('div', { 'class': 'cbi-section' }, [ this.head, this.body ]) ]);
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

	draw: function() {
		const self = this, d = this.data || {}, items = d.items || [];
		// the devices seen (this page's filter): the address with its name
		this.seen = this.seen || {};
		items.forEach(function(x) { self.seen[x.src] = x.device || self.seen[x.src] || ''; });
		const sel = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Device'), 'change': function() { self.dev = sel.value; self.refresh(); } },
			[ E('option', { 'value': '' }, _('All devices')) ].concat(Object.keys(this.seen).sort().map(function(ip) {
				return E('option', { 'value': ip, 'selected': ip == self.dev ? '' : null }, self.seen[ip] ? self.seen[ip] + ' (' + ip + ')' : ip);
			})));
		const pause = E('button', { 'class': 'btn', 'aria-pressed': this.paused ? 'true' : 'false', 'click': function() { self.paused = !self.paused; self.draw(); } },
			this.paused ? _('Resume') : _('Pause'));
		const closeAll = this.dev ? E('button', { 'class': 'btn cbi-button-negative', 'click': function(ev) {
			if (confirm(_('Close every connection of %s?').format(self.seen[self.dev] || self.dev))) self.close(ev.target, { src: self.dev });
		} }, _('Close all of this device')) : '';
		dom.content(this.head, [ sel, ' ', pause, ' ', closeAll,
			E('span', { 'class': 'detour-muted' }, ' ' + (d.error ? d.error : (d.shown < d.total
			? _('%d of %d connections of the home network: those with the most traffic').format(d.shown || 0, d.total || 0)
			: N_(d.total || 0, '%d connection of the home network', '%d connections of the home network').format(d.total || 0)))) ]);
		// where the names come from: the DNS answers the devices get (tcpdump, all the time or while this page is open), else reverse records
		const nm = d.names || {};
		const how = nm.available === false ? pkg.offer('tcpdump', _('The names of the sites need tcpdump: without it only the reverse records of the addresses are shown (marked *).'))
			: E('div', { 'class': 'cbi-value-description' }, nm.mode == 'page'
				? _('The names are what the devices asked DNS for while this page is open; for connections opened before, the reverse record of the address (marked *) - it names the server, not always the site.')
				: _('The names are what the devices asked DNS for (the router reads the answers since it started); an address asked past the router\'s DNS (DoH in a browser) has the reverse record of the address (marked *) - it names the server, not always the site.'));
		if (!items.length) return dom.content(this.body, [ how, E('em', { 'class': 'detour-muted' }, _('No connections.')) ]);
		const s = this.sort, key = SORT[s.key];
		const list = items.slice().sort(function(a, b) {
			const ka = key(a), kb = key(b);
			const r = (typeof ka == 'number') ? ka - kb : String(ka).localeCompare(String(kb));
			return s.desc ? -r : r;
		});
		const th = function(k, title) {
			const on = s.key == k;
			return E('th', { 'class': 'th', 'aria-sort': on ? (s.desc ? 'descending' : 'ascending') : 'none' },
				E('button', { 'class': 'detour-sort' + (on ? ' on' : ''), 'click': function() {
					// numbers (traffic) start with the biggest, words from A
					self.sort = on ? { key: k, desc: !s.desc } : { key: k, desc: k == 'traffic' };
					self.draw();
				} }, [ title, E('span', { 'class': 'detour-sort-arrow', 'aria-hidden': 'true' }, on ? (s.desc ? ' ▾' : ' ▴') : '') ]));
		};
		const rows = [ E('tr', { 'class': 'tr table-titles' }, [
			th('device', _('Device')), th('dst', _('Where to')), th('via', _('Policy and exit')),
			th('traffic', _('Sent / received')), E('th', { 'class': 'th' }, '') ]) ];
		list.forEach(function(x) {
			const how = x.direct ? _('directly') : x.pol ? (x.exit_label ? _('%s → %s').format(x.policy, x.exit_label) : x.policy) : _('not classified');
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'data-title': _('Device') }, [ x.device ? E('div', {}, x.device) : '', E('div', { 'class': 'detour-muted' }, x.src) ]),
				E('td', { 'class': 'td', 'data-title': _('Where to') }, [
					x.name ? E('div', x.name_reverse ? { 'class': 'detour-muted', 'title': _('The reverse record of the address: it names the server, not always the site') } : {}, x.name + (x.name_reverse ? ' *' : '')) : '',
					E('code', {}, x.dst + (x.dport ? ':' + x.dport : '')), ' ', E('span', { 'class': 'detour-muted' }, x.proto.toUpperCase() + (x.state ? ' · ' + x.state : '')) ]),
				E('td', { 'class': 'td', 'data-title': _('Policy and exit') }, how),
				E('td', { 'class': 'td', 'data-title': _('Sent / received') }, (x.up || x.down) ? '↑ ' + size(x.up) + '  ↓ ' + size(x.down) : '—'),
				E('td', { 'class': 'td' }, E('button', { 'class': 'btn', 'title': _('Close this connection'), 'aria-label': _('Close this connection'), 'click': function(ev) {
					self.close(ev.target, { src: x.src, dst: x.dst, proto: x.proto, sport: x.sport, dport: x.dport });
				} }, '×'))
			]));
		});
		dom.content(this.body, [ how, E('table', { 'class': 'table detour-conns' }, rows) ]);
	},

	handleSave: null, handleSaveApply: null, handleReset: null
});
